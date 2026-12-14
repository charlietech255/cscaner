#!/usr/bin/env python3
"""
CSCAN — Path / API Endpoint Enumerator (v2.2 — Smart False-Positive Filtering)

Discovers REAL API endpoints and accessible paths on a target.
Uses baseline fingerprinting to detect custom 404 pages that return HTTP 200,
ensuring only genuinely valid endpoints are reported.
"""

import re
import time
import json
import random
import hashlib
import string
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import requests
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

from modules.stealth import StealthSession
from modules.ui import (
    section, sub_header, ok, warn, alert, info, bold, divider,
    kv_card, LiveProgress, progress_bar, print_table, truncate_plain,
    G, R, Y, C, M, W, B, BR, DM, RS
)

_stealth_session = None
_insecure_ssl = False
TIMEOUT = 8
_last_http_error = None
_thread_local = threading.local()


# ── Stealth integration ───────────────────────────────────────────────────────
def set_stealth_session(s):
    global _stealth_session
    _stealth_session = s


def set_insecure_ssl(flag):
    global _insecure_ssl
    _insecure_ssl = flag


# ── Default API path wordlist ─────────────────────────────────────────────────
DEFAULT_API_PATHS = [
    "/api", "/api/", "/api/v1", "/api/v2", "/api/v3",
    "/api.php", "/apiv1.php", "/api/v1.php", "/rest.php",
    "/v1", "/v2", "/v3",
    "/rest", "/rest/v1", "/rest/v2",
    "/graphql", "/graphql/console", "/gql",
    "/swagger.json", "/swagger/", "/swagger-ui/", "/swagger-ui.html",
    "/openapi.json", "/openapi.yaml", "/openapi/",
    "/api-docs", "/api-docs/", "/docs", "/docs/",
    "/redoc", "/redoc/", "/.well-known/openapi.yaml",
    "/api/auth", "/api/login", "/api/register", "/api/signup",
    "/api/token", "/api/refresh", "/api/logout",
    "/auth/login", "/auth/register", "/auth/token",
    "/oauth/token", "/oauth/authorize",
    "/api/v1/auth", "/api/v1/login", "/login", "/register", "/signup",
    "/api/users", "/api/user", "/api/me", "/api/profile",
    "/api/accounts", "/api/account",
    "/api/products", "/api/items", "/api/orders",
    "/api/posts", "/api/comments", "/api/categories",
    "/api/files", "/api/upload", "/api/uploads",
    "/api/images", "/api/media",
    "/api/settings", "/api/config", "/api/configuration",
    "/api/notifications", "/api/messages",
    "/api/search", "/api/query",
    "/api/payments", "/api/billing", "/api/invoices",
    "/api/admin", "/admin/api", "/internal/api",
    "/api/health", "/api/status", "/api/ping",
    "/health", "/healthz", "/ready", "/readyz",
    "/status", "/ping", "/info",
    "/metrics", "/prometheus/metrics",
    "/api/metrics", "/api/stats", "/api/analytics",
    "/api/logs", "/api/events", "/api/audit",
    "/debug", "/debug/vars", "/debug/pprof",
    "/env", "/environment", "/api/debug", "/api/env",
    "/_debug", "/__debug__",
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/info",
    "/actuator/beans", "/actuator/mappings",
    "/v1/users", "/v1/auth", "/v1/health", "/v1/status",
    "/v2/users", "/v2/auth", "/v2/health", "/v2/status",
    "/api/webhooks", "/api/webhook", "/webhooks", "/hooks",
    "/api/callbacks",
    "/graphql/schema", "/graphql/playground", "/graphiql", "/__graphql",
    "/api/storage", "/api/bucket", "/api/download",
    "/api/export", "/api/import",
    "/api/version", "/api/info",
    "/api/countries", "/api/languages", "/api/timezones",
    "/sitemap.xml", "/robots.txt",
    "/.env", "/wp-json/", "/wp-json/wp/v2/",
    "/jsonapi", "/jsonapi/node",
]

_DEFAULT_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                  'AppleWebKit/537.36 (KHTML, like Gecko) '
                  'Chrome/124.0.0.0 Safari/537.36',
    'Accept': 'application/json, text/html, */*',
}


# ── HTTP helper ───────────────────────────────────────────────────────────────
def _get_session() -> requests.Session:
    sess = getattr(_thread_local, 'session', None)
    if sess is None:
        sess = requests.Session()
        sess.headers.update(_DEFAULT_HEADERS)
        _thread_local.session = sess
    return sess


def _request(method, url, timeout=TIMEOUT, allow_redirects=False, cookies=None, headers=None):
    """Make an HTTP request respecting stealth settings and optional auth."""
    global _last_http_error
    try:
        _last_http_error = None
        kw = {
            'timeout': timeout,
            'allow_redirects': allow_redirects,
        }
        if cookies:
            kw['cookies'] = cookies
        if headers:
            kw['headers'] = headers
        if _stealth_session:
            fn = getattr(_stealth_session, method.lower(), _stealth_session.get)
            return fn(url, **kw)

        sess = _get_session()
        return sess.request(method.upper(), url, verify=not _insecure_ssl, **kw)
    except Exception as exc:
        _last_http_error = f"{type(exc).__name__}: {exc}"
        return None


# ── Soft-404 / Baseline Fingerprinting ────────────────────────────────────────
_SOFT404_KEYWORDS = (
    'not found', 'page not found', '404', 'does not exist', 'no such page',
    'nothing here', 'page you requested', 'could not be found',
    'doesn\'t exist', 'resource not found', 'the page you are looking for',
    'we couldn\'t find', 'page is not available', 'error 404',
    'page cannot be found', 'oops', 'sorry, we can\'t find',
)


def _random_path() -> str:
    """Generate a clearly non-existent random path for baseline probing."""
    rand = ''.join(random.choices(string.ascii_lowercase + string.digits, k=12))
    templates = [
        f'/cscan_baseline_{rand}',
        f'/api/cscan_{rand}_nonexistent',
        f'/v1/cscan_{rand}',
        f'/{rand}/does/not/exist',
    ]
    return random.choice(templates)


def _body_hash(text: str) -> str:
    """Hash the normalized body content for comparison."""
    normalized = re.sub(r'\s+', ' ', text.strip().lower())
    normalized = re.sub(r'[0-9a-f]{32,}', 'HASH', normalized)
    normalized = re.sub(r'\d{10,}', 'TIMESTAMP', normalized)
    return hashlib.md5(normalized.encode()).hexdigest()


def _extract_title(html: str) -> str:
    """Extract page title from HTML."""
    m = re.search(r'<title[^>]*>(.*?)</title>', html, re.I | re.S)
    return m.group(1).strip().lower() if m else ''


class BaselineFingerprint:
    """
    Captures what the target returns for non-existent pages.
    Used to detect soft-404s (custom 404 pages that return 200).
    """

    def __init__(self, base_url: str, num_probes: int = 4,
                 cookies: dict = None, headers: dict = None):
        self.base_url = base_url
        self.cookies = cookies
        self.headers = headers
        self.fingerprints = []
        self._calibrate(num_probes)

    def _calibrate(self, num_probes: int):
        """Send probes to non-existent paths and record response fingerprints."""
        for _ in range(num_probes):
            path = _random_path()
            url = f'{self.base_url}{path}'
            r = _request('GET', url, allow_redirects=True,
                         cookies=self.cookies, headers=self.headers)
            if not r:
                continue

            body = r.text or ''
            fp = {
                'status': r.status_code,
                'size': len(r.content or b''),
                'hash': _body_hash(body),
                'title': _extract_title(body),
                'content_type': r.headers.get('Content-Type', '').lower(),
                'has_soft404_keywords': any(kw in body.lower() for kw in _SOFT404_KEYWORDS),
            }
            self.fingerprints.append(fp)

    def is_soft_404(self, resp) -> bool:
        """
        Determine if a 200 OK response is a soft-404 (custom not-found page disguised as 200).
        Only compares against baseline probes that also returned HTTP 200 so legitimate
        200 OK endpoints are never falsely dropped because a 404 page happens to be similar in size.
        """
        if not resp or not self.fingerprints:
            return False

        soft_fps = [fp for fp in self.fingerprints if fp.get('status') == 200]
        body = resp.text or ''
        resp_hash = _body_hash(body)
        resp_size = len(getattr(resp, 'content', None) or body.encode('utf-8', errors='ignore'))
        resp_title = _extract_title(body)
        resp_ct = resp.headers.get('Content-Type', '').lower()

        for fp in soft_fps:
            if resp_hash == fp['hash']:
                return True

            if fp['title'] and resp_title == fp['title']:
                if fp['size'] > 0:
                    ratio = resp_size / fp['size']
                    if 0.85 <= ratio <= 1.15:
                        return True

            if abs(resp_size - fp['size']) < 50 and resp_ct == fp['content_type']:
                if fp['size'] > 100:
                    return True

        body_lower = body[:2000].lower()
        if any(kw in body_lower for kw in _SOFT404_KEYWORDS):
            if 'html' in resp_ct:
                return True

        return False

    def get_baseline_info(self) -> dict:
        """Return summary of baseline fingerprints for reporting."""
        if not self.fingerprints:
            return {
                'probes': 0,
                'statuses': [],
                'avg_size': 0,
                'has_catch_all': False,
                'soft404_detected': False,
            }
        statuses = [fp['status'] for fp in self.fingerprints]
        sizes = [fp['size'] for fp in self.fingerprints]
        return {
            'probes': len(self.fingerprints),
            'statuses': list(set(statuses)),
            'avg_size': sum(sizes) // len(sizes) if sizes else 0,
            'has_catch_all': any(s == 200 for s in statuses),
            'soft404_detected': any(fp['has_soft404_keywords'] for fp in self.fingerprints),
        }


# ── Response validation helpers ───────────────────────────────────────────────
def _is_api_response(resp) -> bool:
    """Determine if a response looks like a real API endpoint."""
    if not resp:
        return False
    ct = resp.headers.get('Content-Type', '').lower()
    if any(t in ct for t in ('json', 'xml', 'graphql')):
        return True
    try:
        json.loads((resp.text or '')[:5000])
        return True
    except (json.JSONDecodeError, ValueError):
        pass
    return False


def _classify_endpoint(path, resp) -> str:
    """Classify what kind of endpoint this is."""
    ct = resp.headers.get('Content-Type', '').lower() if resp else ''
    path_lower = path.lower()

    if 'swagger' in path_lower or 'openapi' in path_lower or 'api-docs' in path_lower:
        return 'DOCUMENTATION'
    if 'graphql' in path_lower or 'gql' in path_lower:
        return 'GRAPHQL'
    if any(w in path_lower for w in ('auth', 'login', 'token', 'oauth', 'register')):
        return 'AUTHENTICATION'
    if any(w in path_lower for w in ('admin', 'internal', 'debug', 'actuator')):
        return 'ADMIN/DEBUG'
    if any(w in path_lower for w in ('health', 'status', 'ping', 'ready', 'metrics')):
        return 'HEALTH/MONITORING'
    if any(w in path_lower for w in ('upload', 'file', 'storage', 'media', 'image')):
        return 'FILE HANDLING'
    if any(w in path_lower for w in ('webhook', 'hook', 'callback')):
        return 'WEBHOOK'
    if 'json' in ct or 'xml' in ct:
        return 'API'
    if 'html' in ct:
        return 'WEB PAGE'
    return 'ENDPOINT'


def _probe_methods(url, include_unsafe: bool = False, cookies: dict = None, headers: dict = None) -> list:
    """Discover methods without mutating state unless explicitly requested."""
    allowed = []
    r = _request('OPTIONS', url, timeout=5, cookies=cookies, headers=headers)
    if r and r.status_code < 400:
        allow_header = r.headers.get('Allow', '')
        if allow_header:
            advertised = [m.strip().upper() for m in allow_header.split(',')]
            safe = {'GET', 'HEAD', 'OPTIONS'}
            allowed.extend(method for method in advertised if method in safe or include_unsafe)

    methods = ('GET', 'HEAD')
    if include_unsafe:
        methods += ('POST', 'PUT', 'DELETE', 'PATCH')
    for method in methods:
        r = _request(method, url, timeout=5, cookies=cookies, headers=headers)
        if r and r.status_code < 405:
            allowed.append(method)
    return list(dict.fromkeys(allowed))


def _normalize_origin(base_url: str) -> str:
    """Strip path/query/fragment so endpoint paths always append to the target origin."""
    parsed = urlparse(base_url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return base_url.rstrip('/')


def _normalize_wordlist(wordlist: list | None) -> list[str]:
    seen = set()
    normalized = []
    for raw in wordlist or DEFAULT_API_PATHS:
        item = str(raw or '').strip()
        if not item or item.startswith('#'):
            continue
        if not item.startswith('/'):
            item = '/' + item
        if item not in seen:
            seen.add(item)
            normalized.append(item)
    return normalized


# ── Main enumeration logic ────────────────────────────────────────────────────
class APIEnumerator:
    """
    Enumerates API endpoints and paths on a target with smart
    false-positive filtering via baseline fingerprinting.
    """

    def __init__(self, base_url: str, wordlist: list = None,
                 workers: int = 15, probe_methods: bool = False,
                 probe_unsafe_methods: bool = False,
                 timeout: int = TIMEOUT,
                 cookies: dict = None, auth_header: str = None):
        self.base_url = _normalize_origin(base_url)
        self.wordlist = _normalize_wordlist(wordlist)
        self.workers = max(1, int(workers or 1))
        self.probe_methods = probe_methods
        self.probe_unsafe_methods = probe_unsafe_methods
        self.timeout = timeout
        self.cookies = cookies or None
        self.headers = {'Authorization': auth_header} if auth_header else None

        # Results
        self.found_endpoints = []
        self.soft404_filtered = 0
        self.spec_urls = []
        self.total_checked = 0
        self.start_time = None
        self.baseline = None
        self._lock = threading.Lock()

    def _check_path(self, path: str) -> dict | None:
        """Check a single path. Returns endpoint info or None."""
        url = f'{self.base_url}{path}'
        r = _request('GET', url, timeout=self.timeout, cookies=self.cookies, headers=self.headers)
        if not r:
            return None

        status = r.status_code
        if status in (404, 410, 502, 503, 504):
            return None

        if status == 200 and self.baseline and self.baseline.is_soft_404(r):
            with self._lock:
                self.soft404_filtered += 1
            return None

        ct = r.headers.get('Content-Type', '').lower()

        if status == 200:
            body = r.text or ''
            body_lower = body[:3000].lower()

            if 'html' in ct and len(body.strip()) < 50:
                with self._lock:
                    self.soft404_filtered += 1
                return None

            if 'html' in ct and '<meta http-equiv="refresh"' in body_lower:
                if any(kw in body_lower for kw in _SOFT404_KEYWORDS):
                    with self._lock:
                        self.soft404_filtered += 1
                    return None

        endpoint = {
            'path': path,
            'url': url,
            'status': status,
            'content_type': ct,
            'size': len(getattr(r, 'content', None) or b''),
            'is_api': _is_api_response(r),
            'category': _classify_endpoint(path, r),
            'methods': ['GET'],
            'headers': dict(r.headers),
        }

        interesting_headers = {}
        for h in ('X-Powered-By', 'Server', 'X-Request-Id', 'X-RateLimit-Limit',
                  'X-API-Version', 'Access-Control-Allow-Origin',
                  'Access-Control-Allow-Methods', 'WWW-Authenticate'):
            val = r.headers.get(h)
            if val:
                interesting_headers[h] = val
        endpoint['interesting_headers'] = interesting_headers

        if any(w in path.lower() for w in ('swagger', 'openapi', 'api-docs')) and status == 200:
            with self._lock:
                self.spec_urls.append(url)
            try:
                spec = json.loads(r.text)
                paths = spec.get('paths', {})
                endpoint['spec_routes'] = list(paths.keys())[:50]
            except (json.JSONDecodeError, ValueError):
                pass

        return endpoint

    def enumerate(self) -> dict:
        """Run the full API enumeration scan."""
        self.start_time = time.time()
        section("PATH / API ENDPOINT ENUMERATOR")
        cfg_items = [
            ("Target", f"{BR}{W}{self.base_url}{RS}"),
            ("Scope", f"{W}{len(self.wordlist)} paths  {DM}·{RS}  {W}{self.workers} workers{RS}"),
            ("Methods", f"{C}{'ON' if self.probe_methods else 'OFF'}{RS}"),
        ]
        if self.cookies or self.headers:
            cfg_items.append(("Auth", f"{G}Configured{RS}"))
        kv_card("API SCAN CONFIG", cfg_items, accent=C)
        print()

        # ── Phase 0: Baseline calibration (anti-false-positive) ───────────────
        info("Calibrating baseline (detecting soft-404 / catch-all routing)...")
        self.baseline = BaselineFingerprint(
            self.base_url, num_probes=4, cookies=self.cookies, headers=self.headers
        )
        bl_info = self.baseline.get_baseline_info()

        if bl_info['probes'] == 0:
            seed = _request('GET', self.base_url, timeout=self.timeout,
                            cookies=self.cookies, headers=self.headers)
            if seed is None:
                alert(f"Target unreachable — {_last_http_error or 'connection failed'}.")
                warn("Verify the target URL/port, TLS flag (--insecure), or network connectivity.")
                return self._build_result(time.time() - self.start_time, set())
            warn("Baseline probes failed, but target root responded — continuing with path scan.")
        elif bl_info['has_catch_all']:
            warn("Catch-all / soft-404 detected (non-existent paths return HTTP 200).")
            info(f"Baseline: {bl_info['probes']} probes, avg {bl_info['avg_size']}B — filtering active.")
        else:
            ok("Baseline calibrated (target returns clean 404s for missing paths).")
        print()

        # ── Phase 1: Path discovery ───────────────────────────────────────────
        with LiveProgress(total=len(self.wordlist), label="scanning paths") as prog:
            with ThreadPoolExecutor(max_workers=self.workers) as executor:
                futures = {executor.submit(self._check_path, path): path for path in self.wordlist}
                total = len(futures)
                for done, future in enumerate(as_completed(futures), 1):
                    path = futures[future]
                    self.total_checked += 1
                    prog.update(current=done, total=total, label=path)
                    try:
                        result = future.result()
                    except Exception:
                        result = None
                    if result:
                        self.found_endpoints.append(result)
            prog.finish(f"Checked {self.total_checked} path(s) in {C}{prog.elapsed:.1f}s{RS}")

        if self.soft404_filtered:
            info(f"Filtered {self.soft404_filtered} soft-404 false positive(s)")

        # ── Phase 2: Method probing on discovered endpoints ───────────────────
        if self.probe_methods and self.found_endpoints:
            with LiveProgress(total=len(self.found_endpoints), label="probing methods") as prog:
                for i, ep in enumerate(self.found_endpoints, 1):
                    prog.update(current=i, total=len(self.found_endpoints), label=ep['path'])
                    methods = _probe_methods(
                        ep['url'], self.probe_unsafe_methods,
                        cookies=self.cookies, headers=self.headers,
                    )
                    if methods:
                        ep['methods'] = methods
                prog.finish(f"Probed HTTP methods for {len(self.found_endpoints)} endpoint(s)")

        # ── Phase 3: Extract routes from discovered API specs ─────────────────
        spec_routes = set()
        if self.spec_urls:
            info("Extracting routes from discovered OpenAPI/Swagger specs...")
            for spec_url in self.spec_urls:
                r = _request('GET', spec_url, cookies=self.cookies, headers=self.headers)
                if r and r.status_code == 200:
                    try:
                        spec = json.loads(r.text)
                        for route in spec.get('paths', {}).keys():
                            spec_routes.add(route)
                    except (json.JSONDecodeError, ValueError):
                        pass
            if spec_routes:
                ok(f"Extracted {len(spec_routes)} route(s) from API specification(s)")
                live_set = {ep['path'] for ep in self.found_endpoints}
                new_paths = [p for p in spec_routes if p not in live_set]
                if new_paths:
                    with ThreadPoolExecutor(max_workers=self.workers) as executor:
                        futures = {executor.submit(self._check_path, p): p for p in new_paths[:100]}
                        for future in as_completed(futures):
                            try:
                                result = future.result()
                            except Exception:
                                result = None
                            if result:
                                self.found_endpoints.append(result)

        elapsed = time.time() - self.start_time
        print()
        self._print_report(elapsed, spec_routes)
        return self._build_result(elapsed, spec_routes)

    def _print_report(self, elapsed: float, spec_routes: set):
        """Print a responsive Termux-friendly report of API findings."""
        summary_items = [
            ("Checked",   f"{BR}{W}{self.total_checked}{RS}"),
            ("Found",     f"{BR}{G}{len(self.found_endpoints)}{RS}"),
            ("Soft-404s", f"{DM}{self.soft404_filtered}{RS}"),
            ("Specs",     f"{BR}{C}{len(self.spec_urls)}{RS}"),
        ]
        if spec_routes:
            summary_items.append(("Spec Routes", f"{BR}{W}{len(spec_routes)}{RS}"))
        summary_items.append(("Elapsed", f"{C}{elapsed:.1f}s{RS}"))
        kv_card("API ENUMERATION SUMMARY", summary_items, accent=G if self.found_endpoints else Y, compact_pairs=True)

        if not self.found_endpoints:
            warn("No live API endpoints discovered in this wordlist.")
            return

        sub_header("Discovered Endpoints", str(len(self.found_endpoints)))
        rows = []
        for ep in sorted(self.found_endpoints, key=lambda e: (e['status'], e['path'])):
            status = ep['status']
            col = G if status == 200 else (Y if status in (301, 302, 307, 308) else (R if status in (401, 403) else W))
            code_cell = f"{BR}{col}{status}{RS}"
            path_cell = f"{W}{ep['path']}{RS}" + (f" {C}[API]{RS}" if ep.get('is_api') else "")
            meth_cell = f"{DM}{','.join(ep.get('methods', ['GET']))}{RS}"
            rows.append([code_cell, path_cell, meth_cell])
        print_table(["Code", "Endpoint", "Methods"], rows)

        sensitive = [
            ep for ep in self.found_endpoints
            if ep['category'] in ('ADMIN/DEBUG', 'AUTHENTICATION')
            or (ep['status'] == 200 and any(w in ep['path'].lower() for w in ('.env', 'debug', 'actuator', 'internal')))
        ]
        if sensitive:
            sub_header("Security-Sensitive Endpoints", str(len(sensitive)))
            for ep in sensitive:
                print(f"  {BR}{R}◆{RS} {W}{ep['path']}{RS} {DM}→ HTTP {ep['status']} ({ep['category']}){RS}")

        if spec_routes:
            live_paths = {ep['path'] for ep in self.found_endpoints}
            documented_only = spec_routes - live_paths
            if documented_only:
                sub_header("Documented Spec Routes (Unchecked/404)", str(len(documented_only)))
                for route in sorted(documented_only)[:15]:
                    print(f"  {DM}•{RS} {W}{truncate_plain(route, 40)}{RS}")

    def _build_result(self, elapsed: float, spec_routes: set) -> dict:
        """Build structured result dict for session storage."""
        return {
            'target': self.base_url,
            'timestamp': datetime.now().isoformat(),
            'paths_checked': self.total_checked,
            'endpoints_found': len(self.found_endpoints),
            'soft404_filtered': self.soft404_filtered,
            'elapsed_seconds': round(elapsed, 2),
            'baseline_info': self.baseline.get_baseline_info() if self.baseline else {},
            'endpoints': [
                {
                    'path': ep['path'],
                    'url': ep['url'],
                    'status': ep['status'],
                    'content_type': ep['content_type'],
                    'size': ep['size'],
                    'is_api': ep['is_api'],
                    'category': ep['category'],
                    'methods': ep['methods'],
                    'interesting_headers': ep.get('interesting_headers', {}),
                }
                for ep in self.found_endpoints
            ],
            'spec_urls': self.spec_urls,
            'spec_routes': list(spec_routes),
            'categories': {
                cat: len([e for e in self.found_endpoints if e['category'] == cat])
                for cat in set(e['category'] for e in self.found_endpoints)
            },
        }


# ── Public interface ──────────────────────────────────────────────────────────
def enumerate_api(target: str, use_ssl: bool = False, wordlist: list = None,
                  workers: int = 15, probe_methods: bool = False,
                  probe_unsafe_methods: bool = False,
                  cookies: dict = None, auth_header: str = None) -> dict:
    """
    Enumerate API endpoints and paths on a target.
    Uses baseline fingerprinting to eliminate false positives from
    custom 404 pages that return HTTP 200.
    """
    if target.startswith(('http://', 'https://')):
        base = target.rstrip('/')
    else:
        proto = 'https' if use_ssl else 'http'
        base = f'{proto}://{target.rstrip("/")}'

    enumerator = APIEnumerator(
        base_url=base,
        wordlist=wordlist,
        workers=workers,
        probe_methods=probe_methods,
        probe_unsafe_methods=probe_unsafe_methods,
        cookies=cookies,
        auth_header=auth_header,
    )
    return enumerator.enumerate()
