#!/usr/bin/env python3
"""
CSCAN — Web Crawler & Discovery Engine
Spiders a target site to discover real pages, forms, parameters,
and endpoints BEFORE vulnerability testing begins.

This replaces the "guess parameter names" approach with real discovery.
"""

import re
import time
import random
import hashlib
from urllib.parse import urlparse, urljoin, parse_qs, urlencode
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser

import requests
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

from modules.stealth import StealthSession
from modules.ui import (
    section, sub_header, ok, warn, alert, info, critical, bold, divider,
    kv_card, pill_grid, LiveProgress, progress_bar, progress_done,
    truncate_plain, term_width, G, R, Y, C, M, W, BR, DM, RS
)

_stealth_session = None
_insecure_ssl = False
TIMEOUT = 8
_last_http_error = None

# curl_cffi (optional) impersonates a real browser at the TLS + HTTP/2 level,
# so WAFs that fingerprint non-browser clients can't tell us apart — no
# Camoufox/browser needed. Lazily loaded to keep the import chain dependency-free.
_curl_cffi = None          # None = not attempted yet, False = unavailable
_curl_session = None
_plain_session = None

_UA_CHROME = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36')

# Full modern-Chrome request header profile. WAFs flag thin clients (single UA
# header) more often than they flag anything else, so always send this set.
_BROWSER_HEADERS = {
    'User-Agent': _UA_CHROME,
    'Accept': ('text/html,application/xhtml+xml,application/xml;q=0.9,image/'
               'avif,image/webp,image/apng,*/*;q=0.8,application/signed-'
               'exchange;v=b3;q=0.7'),
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate, br, zstd',
    'Cache-Control': 'no-cache',
    'Pragma': 'no-cache',
    'sec-ch-ua': '"Chromium";v="124", "Google Chrome";v="124", "Not.A/Brand";v="99"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'Sec-Fetch-Dest': 'document',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-User': '?1',
    'Upgrade-Insecure-Requests': '1',
    'Connection': 'keep-alive',
}


def set_stealth_session(s):
    global _stealth_session
    _stealth_session = s

def set_insecure_ssl(flag):
    global _insecure_ssl
    _insecure_ssl = flag


# ── HTTP helper ───────────────────────────────────────────────────────────────
def curl_impersonation_available():
    """True when curl_cffi is importable (real Chrome TLS/HTTP2 impersonation)."""
    global _curl_cffi
    if _curl_cffi is None:
        try:
            from curl_cffi import requests as _curl_requests
            _curl_cffi = _curl_requests
        except Exception:
            _curl_cffi = False
    return bool(_curl_cffi)


def _impersonation_name():
    """Name of the active browser-fingerprint layer (for logging)."""
    if curl_impersonation_available():
        return 'curl_cffi (Chrome TLS+HTTP2)'
    return 'requests + full Chrome headers (HTTP/1.1)'


def _curl_get(url, timeout, allow_redirects, cookies, headers):
    global _curl_session
    if _curl_session is None:
        _curl_session = _curl_cffi.Session(impersonate='chrome')
    return _curl_session.get(url, timeout=timeout, allow_redirects=allow_redirects,
                             cookies=cookies, headers=headers,
                             verify=not _insecure_ssl)


def _plain_get(url, timeout, allow_redirects, cookies, headers):
    global _plain_session
    if _plain_session is None:
        _plain_session = requests.Session()
        _plain_session.headers.update(_BROWSER_HEADERS)
    return _plain_session.get(url, timeout=timeout, allow_redirects=allow_redirects,
                              cookies=cookies, headers=headers, verify=not _insecure_ssl)


def _get(url, timeout=TIMEOUT, allow_redirects=True, cookies=None, headers=None):
    global _last_http_error
    try:
        _last_http_error = None
        if _stealth_session:
            # Stealth layer owns its own identity (rotating UA / proxy / jitter).
            kw = {'timeout': timeout, 'allow_redirects': allow_redirects}
            if cookies:
                kw['cookies'] = cookies
            if headers:
                kw['headers'] = headers
            return _stealth_session.get(url, **kw)
        bh = dict(_BROWSER_HEADERS)
        if headers:
            bh.update(headers)
        if curl_impersonation_available():
            return _curl_get(url, timeout, allow_redirects, cookies, bh)
        return _plain_get(url, timeout, allow_redirects, cookies, bh)
    except Exception as e:
        _last_http_error = f"{type(e).__name__}: {e}"
        return None


# ── HTML Parser for forms, links, and inputs ──────────────────────────────────
class _PageParser(HTMLParser):
    """Extract links, forms, input fields, and meta info from HTML."""

    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.links = set()
        self.forms = []
        self.scripts = []
        self.comments = []
        self.meta = {}
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attrs_d = dict(attrs)
        tag = tag.lower()

        # Links
        if tag == 'a':
            href = attrs_d.get('href', '')
            if href and not href.startswith(('#', 'javascript:', 'mailto:', 'tel:')):
                self.links.add(urljoin(self.base_url, href))

        # Forms
        elif tag == 'form':
            self._current_form = {
                'action': urljoin(self.base_url, attrs_d.get('action', '')),
                'method': attrs_d.get('method', 'GET').upper(),
                'inputs': [],
                'selects': [],
                'textareas': [],
            }

        # Inputs inside forms
        elif tag == 'input' and self._current_form is not None:
            self._current_form['inputs'].append({
                'name': attrs_d.get('name', ''),
                'type': attrs_d.get('type', 'text'),
                'value': attrs_d.get('value', ''),
                'id': attrs_d.get('id', ''),
            })

        elif tag == 'select' and self._current_form is not None:
            self._current_form['selects'].append({
                'name': attrs_d.get('name', ''),
                'id': attrs_d.get('id', ''),
            })

        elif tag == 'textarea' and self._current_form is not None:
            self._current_form['textareas'].append({
                'name': attrs_d.get('name', ''),
                'id': attrs_d.get('id', ''),
            })

        # Standalone inputs (not in form)
        elif tag == 'input' and self._current_form is None:
            name = attrs_d.get('name', '')
            if name:
                self.links.add(f'__param__:{name}')

        # Script sources
        elif tag == 'script':
            src = attrs_d.get('src', '')
            if src:
                self.scripts.append(urljoin(self.base_url, src))

        # Meta tags
        elif tag == 'meta':
            name = attrs_d.get('name', attrs_d.get('property', ''))
            content = attrs_d.get('content', '')
            if name and content:
                self.meta[name] = content

        # iframes, embeds
        elif tag in ('iframe', 'embed', 'object'):
            src = attrs_d.get('src', attrs_d.get('data', ''))
            if src:
                self.links.add(urljoin(self.base_url, src))

    def handle_endtag(self, tag):
        if tag.lower() == 'form' and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_comment(self, data):
        data = data.strip()
        if len(data) > 5:
            self.comments.append(data)

    def handle_data(self, data):
        pass


# ── JS endpoint extractor ────────────────────────────────────────────────────
_JS_ENDPOINT_PATTERNS = [
    # API paths in strings
    re.compile(r'''['"](/api/[a-zA-Z0-9_/\-]+)['"]'''),
    re.compile(r'''['"](/v[123]/[a-zA-Z0-9_/\-]+)['"]'''),
    # fetch/axios/XMLHttpRequest calls
    re.compile(r'''(?:fetch|axios\.(?:get|post|put|delete)|\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*)['"]((?:https?://)?/[a-zA-Z0-9_/\-?.=&]+)['"]'''),
    # Relative paths in strings
    re.compile(r'''['"](/[a-zA-Z0-9_\-]+(?:/[a-zA-Z0-9_\-]+){1,6})['"]'''),
    # GraphQL endpoints
    re.compile(r'''['"](/graphql[a-zA-Z0-9_/\-]*)['"]'''),
    # Webpack chunk paths
    re.compile(r'''['"](/static/[a-zA-Z0-9_/.\-]+)['"]'''),
    re.compile(r'''['"](/assets/[a-zA-Z0-9_/.\-]+)['"]'''),
]

_JS_SECRET_PATTERNS = [
    re.compile(r'''(?:api[_-]?key|apikey|api_secret|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer)\s*[=:]\s*['"]([a-zA-Z0-9_\-]{16,})['"]''', re.I),
    re.compile(r'''(?:AWS_ACCESS_KEY_ID|aws_secret)\s*[=:]\s*['"]([A-Z0-9]{16,})['"]''', re.I),
    re.compile(r'''(?:password|passwd|pwd)\s*[=:]\s*['"]([^'"]{4,})['"]''', re.I),
]


def _extract_js_endpoints(js_text: str) -> list:
    """Extract API endpoints and paths from JavaScript source."""
    endpoints = set()
    for pattern in _JS_ENDPOINT_PATTERNS:
        for match in pattern.finditer(js_text[:200_000]):  # cap at 200KB
            ep = match.group(1)
            if len(ep) > 3 and not ep.endswith(('.png', '.jpg', '.gif', '.svg', '.css', '.woff', '.woff2', '.ttf')):
                endpoints.add(ep)
    return list(endpoints)


def _extract_js_secrets(js_text: str) -> list:
    """Extract potential secrets/keys from JavaScript source."""
    secrets = []
    for pattern in _JS_SECRET_PATTERNS:
        for match in pattern.finditer(js_text[:200_000]):
            secrets.append({
                'pattern': pattern.pattern[:40],
                'value': '[REDACTED]',
                'length': len(match.group(1)),
                'sha256_12': hashlib.sha256(match.group(1).encode('utf-8')).hexdigest()[:12],
                'context': js_text[max(0, match.start()-20):match.end()+20]
                    .replace(match.group(1), '[REDACTED]')[:100],
            })
    return secrets


# ── URL parameter extractor ───────────────────────────────────────────────────
def _extract_params_from_url(url: str) -> dict:
    """Extract query parameters from a URL."""
    parsed = urlparse(url)
    return parse_qs(parsed.query)


# ── Main Crawler ──────────────────────────────────────────────────────────────
class WebCrawler:
    """
    Spider a website to discover pages, forms, parameters, and JS endpoints.

    Returns a CrawlResult with all discovered attack surface data.
    """

    def __init__(self, base_url: str, max_depth: int = 3, max_pages: int = 100,
                 cookies: dict = None, auth_header: str = None,
                 workers: int = 5, respect_robots: bool = True):
        self.base_url = base_url.rstrip('/')
        self.parsed_base = urlparse(self.base_url)
        self.domain = self.parsed_base.hostname
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.cookies = cookies or {}
        self.auth_header = auth_header
        self.workers = workers

        # Results
        self.visited = set()
        self.pages = {}            # url -> {status, size, title}
        self.forms = []            # list of form dicts
        self.parameters = {}       # param_name -> set of urls where found
        self.js_endpoints = set()
        self.js_secrets = []
        self.comments = []
        self.technologies = set()
        self.emails = set()
        self.error_pages = {}      # url -> status_code
        self.disallowed = set()    # from robots.txt

        # Content hashing for catch-all detection
        self._content_hashes = {}
        self._catch_all_hash = None

        if respect_robots:
            self._parse_robots()

    def _parse_robots(self):
        """Parse robots.txt for disallowed paths (useful recon data)."""
        r = _get(f'{self.base_url}/robots.txt', timeout=5)
        if r and r.status_code == 200:
            for line in r.text.splitlines():
                line = line.strip()
                if line.lower().startswith('disallow:'):
                    path = line.split(':', 1)[1].strip()
                    if path and path != '/':
                        self.disallowed.add(path)
                elif line.lower().startswith('sitemap:'):
                    sitemap_url = line.split(':', 1)[1].strip()
                    # If sitemap has a colon in the URL part, rejoin
                    if not sitemap_url.startswith('http'):
                        sitemap_url = 'http:' + sitemap_url
                    self._parse_sitemap(sitemap_url)

    def _parse_sitemap(self, url: str):
        """Parse sitemap.xml for additional URLs."""
        r = _get(url, timeout=5)
        if not r or r.status_code != 200:
            return
        # Simple regex extraction — works for both XML sitemaps and sitemap indexes
        for match in re.finditer(r'<loc>\s*(https?://[^<]+)\s*</loc>', r.text):
            found_url = match.group(1)
            if self.domain in found_url:
                self.visited.discard(found_url)  # ensure we visit it

    def _is_same_domain(self, url: str) -> bool:
        """Check whether a URL has the same origin as the crawl target."""
        try:
            parsed = urlparse(url)
            if parsed.scheme not in ('http', 'https'):
                return False
            return (
                parsed.hostname == self.parsed_base.hostname
                and parsed.port == self.parsed_base.port
                and parsed.scheme == self.parsed_base.scheme
            )
        except Exception:
            return False

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for dedup."""
        parsed = urlparse(url)
        # Remove fragments, normalize path
        path = parsed.path.rstrip('/') or '/'
        query = '&'.join(sorted(parsed.query.split('&'))) if parsed.query else ''
        return f'{parsed.scheme}://{parsed.hostname}{path}{"?" + query if query else ""}'

    def _detect_catch_all(self):
        """Detect catch-all routing by requesting a random nonexistent path."""
        rand_path = f'/cscan_probe_{random.randint(100000, 999999)}'
        r = _get(f'{self.base_url}{rand_path}', cookies=self.cookies)
        if r and r.status_code == 200:
            self._catch_all_hash = hashlib.md5(r.content).hexdigest()

    def _is_catch_all(self, content: bytes) -> bool:
        """Check if response matches the catch-all page."""
        if not self._catch_all_hash:
            return False
        return hashlib.md5(content).hexdigest() == self._catch_all_hash

    def _crawl_page(self, url: str, depth: int) -> list:
        """Crawl a single page and return discovered URLs."""
        if len(self.visited) >= self.max_pages:
            return []

        norm = self._normalize_url(url)
        if norm in self.visited:
            return []
        self.visited.add(norm)

        # Skip non-HTML resources
        skip_ext = ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.css',
                    '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar',
                    '.gz', '.mp4', '.mp3', '.avi', '.mov')
        if any(url.lower().endswith(ext) for ext in skip_ext):
            return []

        headers = {}
        if self.auth_header:
            headers['Authorization'] = self.auth_header

        r = _get(url, cookies=self.cookies, headers=headers if headers else None)
        if not r:
            return []

        # Track error pages
        if r.status_code >= 400:
            self.error_pages[url] = r.status_code
            return []

        # Skip catch-all pages
        if self._is_catch_all(r.content):
            return []

        content_type = r.headers.get('Content-Type', '')

        # Track page info
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', r.text, re.I)
        self.pages[url] = {
            'status': r.status_code,
            'size': len(r.content),
            'title': title_match.group(1).strip() if title_match else '',
            'content_type': content_type,
        }

        # Technology detection from headers
        server = r.headers.get('Server', '')
        if server:
            self.technologies.add(f'Server: {server}')
        powered = r.headers.get('X-Powered-By', '')
        if powered:
            self.technologies.add(f'X-Powered-By: {powered}')
        for cookie_name in r.cookies.keys():
            if 'PHPSESSID' in cookie_name.upper():
                self.technologies.add('PHP')
            elif 'JSESSIONID' in cookie_name.upper():
                self.technologies.add('Java/Servlet')
            elif 'ASP.NET' in cookie_name.upper():
                self.technologies.add('ASP.NET')
            elif 'laravel' in cookie_name.lower():
                self.technologies.add('Laravel')

        # Extract URL parameters
        params = _extract_params_from_url(url)
        for param_name in params:
            if param_name not in self.parameters:
                self.parameters[param_name] = set()
            self.parameters[param_name].add(url)

        # Email extraction
        email_re = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
        self.emails.update(email_re.findall(r.text[:50000]))

        # Don't parse non-HTML
        if 'html' not in content_type and 'text' not in content_type:
            return []

        # Parse HTML
        new_urls = []
        try:
            parser = _PageParser(url)
            parser.feed(r.text)

            # Collect forms
            for form in parser.forms:
                form['page_url'] = url
                # Extract all parameter names from form
                all_params = []
                for inp in form.get('inputs', []):
                    name = inp.get('name', '')
                    if name:
                        all_params.append(name)
                        if name not in self.parameters:
                            self.parameters[name] = set()
                        self.parameters[name].add(url)
                for sel in form.get('selects', []):
                    name = sel.get('name', '')
                    if name:
                        all_params.append(name)
                for ta in form.get('textareas', []):
                    name = ta.get('name', '')
                    if name:
                        all_params.append(name)
                form['all_param_names'] = all_params
                self.forms.append(form)

            # Collect comments
            self.comments.extend(parser.comments[:20])

            # Collect links for further crawling
            if depth < self.max_depth:
                for link in parser.links:
                    if link.startswith('__param__:'):
                        continue
                    if self._is_same_domain(link):
                        norm_link = self._normalize_url(link)
                        if norm_link not in self.visited:
                            new_urls.append((link, depth + 1))

            # Process JS files
            for js_url in parser.scripts[:20]:  # cap JS files per page
                # Never send authenticated crawler state to third-party scripts.
                if not self._is_same_domain(js_url):
                    continue
                headers = {'Authorization': self.auth_header} if self.auth_header else None
                js_r = _get(js_url, timeout=5, cookies=self.cookies, headers=headers)
                if js_r and js_r.status_code == 200 and len(js_r.content) < 2_000_000:
                    endpoints = _extract_js_endpoints(js_r.text)
                    for ep in endpoints:
                        full = urljoin(self.base_url, ep)
                        if self._is_same_domain(full):
                            self.js_endpoints.add(full)
                    secrets = _extract_js_secrets(js_r.text)
                    self.js_secrets.extend(secrets)

            # Also check inline scripts
            inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', r.text, re.S | re.I)
            for script_body in inline_scripts[:10]:
                if len(script_body) > 20:
                    endpoints = _extract_js_endpoints(script_body)
                    for ep in endpoints:
                        full = urljoin(self.base_url, ep)
                        self.js_endpoints.add(full)
                    secrets = _extract_js_secrets(script_body)
                    self.js_secrets.extend(secrets)

        except Exception:
            pass

        return new_urls

    def crawl(self) -> dict:
        """
        Run the full crawl. Returns a structured result dict.
        """
        section("WEB CRAWLER", subtitle="Attack Surface Discovery")

        scope_items = [
            ("Target", f"{BR}{W}{self.base_url}{RS}"),
            ("Scope", f"{W}depth {self.max_depth}  {DM}·{RS}  {W}max {self.max_pages} pages{RS}"),
            ("Client", f"{C}{_impersonation_name()}{RS}"),
        ]
        if self.cookies or self.auth_header:
            auth_parts = []
            if self.cookies:
                auth_parts.append(f"{len(self.cookies)} cookie(s)")
            if self.auth_header:
                auth_parts.append("auth header")
            scope_items.append(("Auth", f"{G}{', '.join(auth_parts)}{RS}"))
        if self.disallowed:
            scope_items.append(("robots.txt", f"{Y}{len(self.disallowed)} disallowed path(s){RS}"))
        kv_card("CRAWL CONFIG", scope_items, accent=C)
        print()

        # Detect catch-all routing
        self._detect_catch_all()
        if self._catch_all_hash:
            warn("Catch-all routing detected — duplicate content will be filtered.")

        # Verify the target is reachable before burning time on the BFS crawl
        seed_headers = {'Authorization': self.auth_header} if self.auth_header else None
        seed = _get(self.base_url, cookies=self.cookies, headers=seed_headers)
        if seed is None:
            alert(f"Target unreachable — {_last_http_error or 'connection failed'}.")
            warn("No pages were crawled. Check the URL, DNS/firewall, WAF blocking,"
                 " proxy settings, or your network connectivity.")
            return self._build_result()
        if seed.status_code >= 400:
            warn(f"Target seed URL returned HTTP {seed.status_code}."
                 " The page may exist but block automated clients.")

        # BFS crawl with deduplicated queue and smooth single-line LiveProgress
        queue = deque([(self.base_url, 0)])
        queued = {self._normalize_url(self.base_url)}

        with LiveProgress(total=self.max_pages, label="starting crawl") as prog:
            while queue and len(self.visited) < self.max_pages:
                url, depth = queue.popleft()
                norm = self._normalize_url(url)
                if norm in self.visited:
                    continue

                path_hint = urlparse(url).path or '/'
                prog.update(
                    current=min(len(self.visited) + 1, self.max_pages),
                    total=self.max_pages,
                    label=f"d{depth} {path_hint}",
                )

                new_urls = self._crawl_page(url, depth)
                for new_url, new_depth in new_urls:
                    norm_new = self._normalize_url(new_url)
                    if norm_new not in self.visited and norm_new not in queued:
                        queued.add(norm_new)
                        queue.append((new_url, new_depth))

            prog.update(current=len(self.visited), total=max(len(self.visited), 1))
            prog.finish(f"Crawled {BR}{W}{len(self.pages)}{RS} page(s) in {C}{prog.elapsed:.1f}s{RS}")

        # Probe JS-discovered endpoints only if any exist
        js_to_probe = [
            ep for ep in list(self.js_endpoints)[:50]
            if self._normalize_url(ep) not in self.visited
        ]
        if js_to_probe:
            with LiveProgress(total=len(js_to_probe), label="JS endpoints") as prog:
                for idx, ep_url in enumerate(js_to_probe, 1):
                    prog.update(current=idx, label=f"JS {urlparse(ep_url).path or '/'}")
                    self._crawl_page(ep_url, self.max_depth)
                prog.finish(f"Probed {len(js_to_probe)} JS-discovered endpoint(s)")

        # Probe unvisited robots.txt disallowed paths
        disallowed_to_probe = [
            f'{self.base_url}{path}' for path in self.disallowed
            if self._normalize_url(f'{self.base_url}{path}') not in self.visited
        ]
        if disallowed_to_probe:
            with LiveProgress(total=len(disallowed_to_probe), label="robots.txt paths") as prog:
                for idx, full in enumerate(disallowed_to_probe, 1):
                    prog.update(current=idx, label=f"robots {urlparse(full).path or '/'}")
                    self._crawl_page(full, self.max_depth)
                prog.finish(f"Checked {len(disallowed_to_probe)} robots.txt disallowed path(s)")

        print()
        self._print_summary()

        return self._build_result()

    def _deduplicated_forms(self) -> list:
        """Group identical (method, action, params) forms and count occurrences."""
        grouped = {}
        order = []
        for f in self.forms:
            method = str(f.get('method', 'GET')).upper()
            action = f.get('action', '')
            params = tuple(sorted(set(f.get('all_param_names', []))))
            key = (method, action, params)
            if key not in grouped:
                grouped[key] = {'form': f, 'method': method, 'action': action, 'params': list(params), 'count': 0}
                order.append(key)
            grouped[key]['count'] += 1
        return [grouped[k] for k in order]

    def _print_summary(self):
        unique_forms = self._deduplicated_forms()
        filtered_emails = {e for e in self.emails if 'example.com' not in e}

        forms_val = (
            f"{BR}{W}{len(unique_forms)}{RS} {DM}({len(self.forms)}×){RS}"
            if len(self.forms) > len(unique_forms)
            else f"{BR}{W}{len(unique_forms)}{RS}"
        )
        summary_items = [
            ("Pages",        f"{BR}{G}{len(self.pages)}{RS}"),
            ("Forms",        forms_val),
            ("Parameters",   f"{BR}{C}{len(self.parameters)}{RS}"),
            ("JS Endpoints", f"{BR}{W}{len(self.js_endpoints)}{RS}"),
        ]
        if self.disallowed:
            summary_items.append(("Disallowed", f"{BR}{Y}{len(self.disallowed)}{RS}"))
        if filtered_emails:
            summary_items.append(("Emails", f"{BR}{G}{len(filtered_emails)}{RS}"))

        kv_card("ATTACK SURFACE SUMMARY", summary_items, accent=G, compact_pairs=True)

        if unique_forms:
            sub_header("Discovered Forms", f"{len(unique_forms)} unique")
            w = term_width()
            path_budget = max(16, min(32, w - 22))
            for entry in unique_forms[:15]:
                method = entry['method']
                m_col = Y if method == 'POST' else C
                parsed = urlparse(entry['action'])
                display_path = parsed.path or entry['action']
                if parsed.query:
                    display_path = f"{display_path}?{parsed.query}"
                display_path = truncate_plain(display_path, path_budget)
                cnt_badge = f" {DM}×{entry['count']}{RS}" if entry['count'] > 1 else ""
                params_str = ', '.join(entry['params'][:6])
                if len(entry['params']) > 6:
                    params_str += f" +{len(entry['params']) - 6}"
                print(f"  {BR}{m_col}{method:<4}{RS} {W}{display_path}{RS}{cnt_badge}")
                if params_str:
                    print(f"       {DM}params: {truncate_plain(params_str, max(18, w - 16))}{RS}")
            if len(unique_forms) > 15:
                print(f"  {DM}… +{len(unique_forms) - 15} more unique form(s){RS}")

        if self.parameters:
            sub_header("Parameters", f"{len(self.parameters)} unique")
            ranked = sorted(
                ((name, len(pages)) for name, pages in self.parameters.items()),
                key=lambda item: (-item[1], item[0]),
            )
            pill_grid(ranked, max_items=24)

        if self.js_endpoints:
            sub_header("JS-Discovered Endpoints", str(len(self.js_endpoints)))
            w = term_width()
            for ep in sorted(self.js_endpoints)[:12]:
                ep_path = urlparse(ep).path or ep
                print(f"  {C}▸{RS} {W}{truncate_plain(ep_path, max(20, w - 6))}{RS}")
            if len(self.js_endpoints) > 12:
                print(f"  {DM}… +{len(self.js_endpoints) - 12} more endpoint(s){RS}")

        if self.js_secrets:
            sub_header("Potential Secrets in JS", str(len(self.js_secrets)))
            for s in self.js_secrets[:8]:
                val = str(s.get('value', ''))
                print(f"  {BR}{R}◆{RS} {W}{truncate_plain(val, 36)}{RS}")

        if self.disallowed:
            sub_header("robots.txt Disallowed", str(len(self.disallowed)))
            pill_grid(sorted(self.disallowed), max_items=15)

        if self.technologies:
            sub_header("Technologies", str(len(self.technologies)))
            pill_grid(sorted(self.technologies), max_items=12)

        if filtered_emails:
            sub_header("Emails Found", str(len(filtered_emails)))
            for email in sorted(filtered_emails)[:10]:
                print(f"  {G}▸{RS} {W}{email}{RS}")

        if self.comments:
            interesting = [c for c in self.comments if any(w_tok in c.lower() for w_tok in
                          ('todo', 'fixme', 'hack', 'bug', 'password', 'secret',
                           'admin', 'debug', 'test', 'key', 'token', 'api'))]
            if interesting:
                sub_header("Interesting HTML Comments", str(len(interesting)))
                w = term_width()
                for c in interesting[:5]:
                    print(f"  {Y}!{RS} {DM}{truncate_plain(c.strip(), max(22, w - 6))}{RS}")

    def _build_result(self) -> dict:
        return {
            'base_url': self.base_url,
            'pages_crawled': len(self.pages),
            'pages': {url: info for url, info in list(self.pages.items())[:200]},
            'forms': self.forms[:100],
            'parameters': {k: list(v)[:5] for k, v in self.parameters.items()},
            'js_endpoints': list(self.js_endpoints)[:200],
            'js_secrets': self.js_secrets[:50],
            'technologies': list(self.technologies),
            'emails': list(self.emails)[:50],
            'disallowed_paths': list(self.disallowed),
            'comments': self.comments[:50],
            'error_pages': self.error_pages,
        }


# ── Public interface ──────────────────────────────────────────────────────────
def crawl_target(target: str, use_ssl: bool = False, max_depth: int = 3,
                 max_pages: int = 100, cookies: dict = None,
                 auth_header: str = None) -> dict:
    """
    Crawl a target website and return all discovered attack surface data.
    This should be run BEFORE any active vulnerability testing.
    """
    if target.startswith(('http://', 'https://')):
        base = target.rstrip('/')
    else:
        proto = 'https' if use_ssl else 'http'
        base = f'{proto}://{target.rstrip("/")}'

    crawler = WebCrawler(
        base_url=base,
        max_depth=max_depth,
        max_pages=max_pages,
        cookies=cookies,
        auth_header=auth_header,
    )
    return crawler.crawl()
