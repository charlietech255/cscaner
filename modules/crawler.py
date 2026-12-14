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
import threading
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
    kv_card, pill_grid, print_table, LiveProgress, progress_bar, progress_done,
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


_thread_local = threading.local()


def _curl_get(url, timeout, allow_redirects, cookies, headers):
    sess = getattr(_thread_local, 'curl_session', None)
    if sess is None:
        sess = _curl_cffi.Session(impersonate='chrome')
        _thread_local.curl_session = sess
    return sess.get(url, timeout=timeout, allow_redirects=allow_redirects,
                    cookies=cookies, headers=headers,
                    verify=not _insecure_ssl)


def _plain_get(url, timeout, allow_redirects, cookies, headers):
    sess = getattr(_thread_local, 'plain_session', None)
    if sess is None:
        sess = requests.Session()
        sess.headers.update(_BROWSER_HEADERS)
        _thread_local.plain_session = sess
    return sess.get(url, timeout=timeout, allow_redirects=allow_redirects,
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
                 workers: int = 8, respect_robots: bool = True):
        self.base_url = base_url.rstrip('/')
        self.parsed_base = urlparse(self.base_url)
        self.domain = self.parsed_base.hostname
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.cookies = cookies or {}
        self.auth_header = auth_header
        self.workers = max(1, int(workers or 1))
        self._lock = threading.Lock()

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

    def _crawl_page(self, url: str, depth: int, enforce_budget: bool = True) -> list:
        """Crawl a single page thread-safely and return newly discovered URLs."""
        norm = self._normalize_url(url)
        with self._lock:
            if enforce_budget and len(self.visited) >= self.max_pages:
                return []
            if norm in self.visited:
                return []
            self.visited.add(norm)

        # Skip non-HTML resources
        skip_ext = ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.css',
                    '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar',
                    '.gz', '.mp4', '.mp3', '.avi', '.mov')
        if any(url.lower().endswith(ext) for ext in skip_ext):
            return []

        headers = {'Authorization': self.auth_header} if self.auth_header else None
        r = _get(url, cookies=self.cookies, headers=headers)
        if not r:
            return []

        # Track error pages
        if r.status_code >= 400:
            with self._lock:
                self.error_pages[url] = r.status_code
            return []

        # Skip catch-all pages
        if self._is_catch_all(r.content):
            return []

        content_type = r.headers.get('Content-Type', '')

        # Track page info & headers outside lock first
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', r.text, re.I)
        page_info = {
            'status': r.status_code,
            'size': len(r.content),
            'title': title_match.group(1).strip() if title_match else '',
            'content_type': content_type,
        }

        techs = set()
        server = r.headers.get('Server', '')
        if server:
            techs.add(f'Server: {server}')
        powered = r.headers.get('X-Powered-By', '')
        if powered:
            techs.add(f'X-Powered-By: {powered}')
        for cookie_name in r.cookies.keys():
            if 'PHPSESSID' in cookie_name.upper():
                techs.add('PHP')
            elif 'JSESSIONID' in cookie_name.upper():
                techs.add('Java/Servlet')
            elif 'ASP.NET' in cookie_name.upper():
                techs.add('ASP.NET')
            elif 'laravel' in cookie_name.lower():
                techs.add('Laravel')

        url_params = _extract_params_from_url(url)
        email_re = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
        found_emails = email_re.findall(r.text[:50000])

        with self._lock:
            self.pages[url] = page_info
            self.technologies.update(techs)
            for param_name in url_params:
                self.parameters.setdefault(param_name, set()).add(url)
            self.emails.update(found_emails)

        # Don't parse non-HTML
        if 'html' not in content_type and 'text' not in content_type:
            return []

        # Parse HTML & fetch scripts without holding the lock
        new_urls = []
        local_forms = []
        local_param_names = []
        local_comments = []
        local_js_endpoints = set()
        local_js_secrets = []

        try:
            parser = _PageParser(url)
            parser.feed(r.text)

            for form in parser.forms:
                form['page_url'] = url
                all_params = []
                for inp in form.get('inputs', []):
                    name = inp.get('name', '')
                    if name:
                        all_params.append(name)
                        local_param_names.append(name)
                for sel in form.get('selects', []):
                    name = sel.get('name', '')
                    if name:
                        all_params.append(name)
                for ta in form.get('textareas', []):
                    name = ta.get('name', '')
                    if name:
                        all_params.append(name)
                form['all_param_names'] = all_params
                local_forms.append(form)

            local_comments.extend(parser.comments[:20])

            if depth < self.max_depth:
                with self._lock:
                    visited_snapshot = set(self.visited)
                for link in parser.links:
                    if link.startswith('__param__:'):
                        continue
                    if self._is_same_domain(link):
                        norm_link = self._normalize_url(link)
                        if norm_link not in visited_snapshot:
                            new_urls.append((link, depth + 1))

            for js_url in parser.scripts[:20]:
                if not self._is_same_domain(js_url):
                    continue
                js_r = _get(js_url, timeout=5, cookies=self.cookies, headers=headers)
                if js_r and js_r.status_code == 200 and len(js_r.content) < 2_000_000:
                    for ep in _extract_js_endpoints(js_r.text):
                        full = urljoin(self.base_url, ep)
                        if self._is_same_domain(full):
                            local_js_endpoints.add(full)
                    local_js_secrets.extend(_extract_js_secrets(js_r.text))

            inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', r.text, re.S | re.I)
            for script_body in inline_scripts[:10]:
                if len(script_body) > 20:
                    for ep in _extract_js_endpoints(script_body):
                        full = urljoin(self.base_url, ep)
                        local_js_endpoints.add(full)
                    local_js_secrets.extend(_extract_js_secrets(script_body))
        except Exception:
            pass

        with self._lock:
            self.forms.extend(local_forms)
            for pname in local_param_names:
                self.parameters.setdefault(pname, set()).add(url)
            self.comments.extend(local_comments)
            self.js_endpoints.update(local_js_endpoints)
            self.js_secrets.extend(local_js_secrets)

        return new_urls

    def crawl(self) -> dict:
        """
        Run the full concurrent crawl. Returns a structured result dict.
        """
        section("WEB CRAWLER", subtitle="Attack Surface Discovery")

        scope_items = [
            ("Target", f"{BR}{W}{self.base_url}{RS}"),
            ("Scope", f"{W}depth {self.max_depth}  {DM}·{RS}  {W}max {self.max_pages} pages  {DM}·{RS}  {W}{self.workers} workers{RS}"),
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

        # Concurrent BFS crawl with deduplicated frontier and single-line LiveProgress
        queue = deque([(self.base_url, 0)])
        queued = {self._normalize_url(self.base_url)}

        with LiveProgress(total=self.max_pages, label="starting crawl") as prog:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                while queue and len(self.visited) < self.max_pages:
                    remaining_budget = self.max_pages - len(self.visited)
                    batch = []
                    while queue and len(batch) < min(self.workers, remaining_budget):
                        url, depth = queue.popleft()
                        if self._normalize_url(url) not in self.visited:
                            batch.append((url, depth))
                    if not batch:
                        break

                    futures = {
                        pool.submit(self._crawl_page, url, depth, True): (url, depth)
                        for url, depth in batch
                    }
                    for fut in as_completed(futures):
                        url, depth = futures[fut]
                        path_hint = urlparse(url).path or '/'
                        prog.update(
                            current=min(len(self.visited), self.max_pages),
                            total=self.max_pages,
                            label=f"d{depth} {path_hint}",
                        )
                        try:
                            new_urls = fut.result()
                        except Exception:
                            new_urls = []
                        for new_url, new_depth in new_urls:
                            norm_new = self._normalize_url(new_url)
                            if norm_new not in self.visited and norm_new not in queued:
                                queued.add(norm_new)
                                queue.append((new_url, new_depth))

            prog.update(current=len(self.visited), total=max(len(self.visited), 1))
            prog.finish(f"Crawled {BR}{W}{len(self.pages)}{RS} page(s) in {C}{prog.elapsed:.1f}s{RS}")

        # Probe JS-discovered endpoints concurrently if any exist
        js_to_probe = [
            ep for ep in list(self.js_endpoints)[:50]
            if self._normalize_url(ep) not in self.visited
        ]
        if js_to_probe:
            with LiveProgress(total=len(js_to_probe), label="JS endpoints") as prog:
                with ThreadPoolExecutor(max_workers=self.workers) as pool:
                    futures = {
                        pool.submit(self._crawl_page, ep_url, self.max_depth, False): ep_url
                        for ep_url in js_to_probe
                    }
                    for idx, fut in enumerate(as_completed(futures), 1):
                        ep_url = futures[fut]
                        prog.update(current=idx, label=f"JS {urlparse(ep_url).path or '/'}")
                        try:
                            fut.result()
                        except Exception:
                            pass
                prog.finish(f"Probed {len(js_to_probe)} JS-discovered endpoint(s)")

        # Probe unvisited robots.txt disallowed paths concurrently
        disallowed_to_probe = [
            f'{self.base_url}{path}' for path in self.disallowed
            if self._normalize_url(f'{self.base_url}{path}') not in self.visited
        ]
        if disallowed_to_probe:
            with LiveProgress(total=len(disallowed_to_probe), label="robots.txt paths") as prog:
                with ThreadPoolExecutor(max_workers=self.workers) as pool:
                    futures = {
                        pool.submit(self._crawl_page, full, self.max_depth, False): full
                        for full in disallowed_to_probe
                    }
                    for idx, fut in enumerate(as_completed(futures), 1):
                        full = futures[fut]
                        prog.update(current=idx, label=f"robots {urlparse(full).path or '/'}")
                        try:
                            fut.result()
                        except Exception:
                            pass
                prog.finish(f"Checked {len(disallowed_to_probe)} robots.txt disallowed path(s)")

        print()
        self._print_summary()

        return self._build_result()

    _HIGH_VALUE_PARAMS = frozenset({
        'id', 'q', 'query', 'search', 'url', 'uri', 'next', 'redirect', 'return',
        'file', 'path', 'page', 'template', 'view', 'include', 'dir',
        'user', 'username', 'email', 'login', 'pass', 'password', 'passwd',
        'token', 'csrf', 'key', 'api_key', 'auth', 'session',
        'cmd', 'exec', 'command', 'order', 'sort', 'filter', 'callback',
        'code', 'coupon', 'flag', 'product_id', 'account', 'uid', 'admin',
    })

    def _deduplicated_forms(self) -> list:
        """
        Group forms by (method, clean_path) — stripping noisy query strings like
        ?add=10 or ?q=foo — and merge their discovered parameter sets with counts.
        """
        grouped = {}
        order = []
        for f in self.forms:
            method = str(f.get('method', 'GET')).upper()
            action = f.get('action', '')
            parsed = urlparse(action)
            clean_path = parsed.path or '/'
            clean_action = f"{parsed.scheme}://{parsed.netloc}{clean_path}" if parsed.netloc else clean_path
            params = [p for p in f.get('all_param_names', []) if p]
            key = (method, clean_path)
            if key not in grouped:
                grouped[key] = {
                    'form': f,
                    'method': method,
                    'action': clean_action,
                    'path': clean_path,
                    'params': set(params),
                    'count': 0,
                }
                order.append(key)
            else:
                grouped[key]['params'].update(params)
            grouped[key]['count'] += 1

        result = []
        for k in order:
            item = grouped[k]
            item['params'] = sorted(item['params'])
            result.append(item)
        return result

    def _print_summary(self):
        unique_forms = self._deduplicated_forms()
        filtered_emails = {e for e in self.emails if 'example.com' not in e}

        forms_val = (
            f"{BR}{W}{len(unique_forms)}{RS} {DM}({len(self.forms)}×){RS}"
            if len(self.forms) > len(unique_forms)
            else f"{BR}{W}{len(unique_forms)}{RS}"
        )
        summary_items = [
            ("Pages",      f"{BR}{G}{len(self.pages)}{RS}"),
            ("Forms",      forms_val),
            ("Parameters", f"{BR}{C}{len(self.parameters)}{RS}"),
            ("JS APIs",    f"{BR}{W}{len(self.js_endpoints)}{RS}"),
        ]
        if self.disallowed:
            summary_items.append(("Disallow", f"{BR}{Y}{len(self.disallowed)}{RS}"))
        if filtered_emails:
            summary_items.append(("Emails", f"{BR}{G}{len(filtered_emails)}{RS}"))

        kv_card("ATTACK SURFACE SUMMARY", summary_items, accent=G, compact_pairs=True)

        # ── 1. Clean Form Endpoints Table ──────────────────────────────────────
        if unique_forms:
            sub_header("Form Endpoints", f"{len(unique_forms)} unique")
            rows = []
            for entry in unique_forms[:14]:
                method = entry['method']
                m_badge = f"{BR}{Y}{method}{RS}" if method == 'POST' else f"{BR}{C}{method}{RS}"
                p_list = entry['params']
                if p_list:
                    p_str = ', '.join(p_list[:3])
                    if len(p_list) > 3:
                        p_str += f" +{len(p_list) - 3}"
                else:
                    p_str = f"{DM}—{RS}"
                if entry['count'] > 1:
                    p_str = f"{p_str} {DM}×{entry['count']}{RS}"
                rows.append([m_badge, f"{W}{entry['path']}{RS}", p_str])
            print_table(["Type", "Endpoint", "Params"], rows)
            if len(unique_forms) > 14:
                print(f"  {DM}… +{len(unique_forms) - 14} more unique form endpoint(s){RS}")

        # ── 2. Scannable 2-Column Parameters Card ──────────────────────────────
        if self.parameters:
            print()
            ranked = sorted(
                ((name, len(pages)) for name, pages in self.parameters.items()),
                key=lambda item: (-item[1], item[0]),
            )
            max_show = 20
            param_items = []
            for name, cnt in ranked[:max_show]:
                is_hot = name.lower() in self._HIGH_VALUE_PARAMS
                lbl = f"{BR}{Y}! {W}{name}{RS}" if is_hot else f"  {W}{name}{RS}"
                val = f"{BR}{C}{cnt}{RS}" if cnt >= 10 else f"{DM}{cnt}{RS}"
                param_items.append((lbl, val))
            tag = f"{len(self.parameters)} total"
            if len(ranked) > max_show:
                tag = f"top {max_show}/{len(self.parameters)}"
            kv_card("PARAMETERS", param_items, right_tag=tag, accent=M, compact_pairs=True)
            print(f"  {DM}{Y}!{RS} {DM}= high-interest injection/auth target{RS}")

        # ── 3. Consolidated Recon Intel Card ───────────────────────────────────
        intel_items = []
        if self.technologies:
            intel_items.append(("Tech", [f"{C}{t}{RS}" for t in sorted(self.technologies)[:6]]))
        if filtered_emails:
            intel_items.append(("Emails", [f"{G}{e}{RS}" for e in sorted(filtered_emails)[:6]]))
        if self.disallowed:
            dis_list = sorted(self.disallowed)
            shown = [f"{Y}{p}{RS}" for p in dis_list[:8]]
            if len(dis_list) > 8:
                shown.append(f"{DM}+{len(dis_list) - 8} more{RS}")
            intel_items.append(("Disallow", shown))
        if self.js_endpoints:
            eps = sorted(self.js_endpoints)
            shown = [f"{C}{urlparse(ep).path or ep}{RS}" for ep in eps[:8]]
            if len(eps) > 8:
                shown.append(f"{DM}+{len(eps) - 8} more{RS}")
            intel_items.append(("JS APIs", shown))
        if self.js_secrets:
            shown = [f"{BR}{R}{truncate_plain(str(s.get('value', '')), 28)}{RS}" for s in self.js_secrets[:5]]
            intel_items.append(("Secrets", shown))
        if self.comments:
            interesting = [c for c in self.comments if any(w_tok in c.lower() for w_tok in
                          ('todo', 'fixme', 'hack', 'bug', 'password', 'secret',
                           'admin', 'debug', 'test', 'key', 'token', 'api'))]
            if interesting:
                intel_items.append(("Comments", [f"{DM}{truncate_plain(c.strip(), 32)}{RS}" for c in interesting[:3]]))

        if intel_items:
            print()
            kv_card("RECON INTEL", intel_items, accent=C)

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
                 auth_header: str = None, workers: int = 8) -> dict:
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
        workers=workers,
    )
    return crawler.crawl()
