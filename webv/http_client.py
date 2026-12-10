"""Shared HTTP session used by the crawler and every check module.

One client == one cookie jar == one auth state, so an authenticated session
(static header/cookie or a form login) is applied once and reused everywhere.
Concurrency is a thread pool over this client rather than asyncio — simpler to
reason about for a learner-facing codebase, and plenty fast for scan traffic.
"""

import logging
import threading
import time
from urllib.parse import urljoin, urlsplit

import httpx

from . import __version__
from .config import AuthConfig
from .reproduce import curl_command


class Transcript:
    """A redacted-enough record of one request/response pair, for the report."""

    def __init__(self, request: httpx.Request, response: httpx.Response):
        self.method = request.method
        self.url = str(request.url)
        self.request_headers = dict(request.headers)
        self.status_code = response.status_code
        body = response.text
        self.response_snippet = body[:2000]
        self.curl = curl_command(request)

    def as_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "response_snippet": self.response_snippet,
            "curl": self.curl,
        }


RETRY_STATUSES = {429, 503}
MAX_RELOGINS = 3
MAX_REDIRECTS = 10
BACKOFF_BASE = 0.5
MAX_RETRY_AFTER = 30.0

DEFAULT_USER_AGENT = f"webv/{__version__} (+https://github.com/go3-14/webv)"


def parse_header(raw: str) -> tuple[str, str]:
    """'Name: value' -> ('Name', 'value')."""
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError(f"Invalid header {raw!r} (expected 'Name: value')")
    return name.strip(), value.strip()


def _dig(res: httpx.Response, dotted: str):
    """Value at a dotted path ("authentication.token") in a JSON response, or None."""
    try:
        node = res.json()
    except ValueError:
        return None
    for part in dotted.split("."):
        if isinstance(node, dict):
            node = node.get(part)
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node if isinstance(node, (str, int)) else None


def _path_key(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.lower()}{parts.path or '/'}"


def _cookie_pairs(raw: str):
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            yield k.strip(), v.strip()


class WebvClient:
    def __init__(self, auth: AuthConfig | None = None, delay: float = 0.0, timeout: float = 10.0,
                 headers: dict | None = None, cookie: str | None = None, user_agent: str | None = None,
                 proxy: str | None = None, verify_tls: bool = True, retries: int = 2):
        self.delay = delay
        self._conn_opts = {"timeout": timeout, "proxy": proxy or None, "verify": verify_tls}
        self._lock = threading.Lock()
        self._last_request_time = 0.0
        self.client = httpx.Client(
            timeout=timeout, follow_redirects=False, proxy=proxy or None, verify=verify_tls,
            headers={"User-Agent": user_agent or DEFAULT_USER_AGENT},
        )
        # Header names that carry credentials. They are only sent to trusted hosts.
        self.credential_headers: set[str] = {"authorization", "cookie", "proxy-authorization"}
        for name, value in (headers or {}).items():
            self.client.headers[name] = value
            self.credential_headers.add(name.lower())  # a -H header may be an API key
        # The scanner sets these from its Scope. None means "same host only" for
        # redirects and "anywhere" for credentials (standalone use, tests).
        self.trusted_host = None     # callable(url) -> bool: may credentials go there?
        self.follow_allowed = None   # callable(url) -> bool: may a redirect be followed there?
        self.secure_only = False     # never send credentials over plain http (https target)
        self._ok_paths: set[str] = set()  # paths that answered something other than 401
        for k, v in _cookie_pairs(cookie or ""):
            self.client.cookies.set(k, v)
        self.retries = retries
        self.stats = {"requests": 0, "errors": 0, "throttled": 0}
        self.authenticated = False
        self.auth: AuthConfig | None = None
        self._relogins = 0
        self._login_lock = threading.Lock()
        if auth:
            self._apply_auth(auth)

    def send_isolated(self, method: str, url: str, headers: dict | None = None,
                      cookies: dict | None = None) -> httpx.Response | None:
        """One request with exactly the given headers and cookies: no shared
        cookie jar, no session headers, no retries and no automatic re-login.
        For checks that must control the credentials precisely (e.g. sending a
        forged token, or none at all). Throttled and counted like any request."""
        hdrs = {"User-Agent": self.client.headers.get("User-Agent", DEFAULT_USER_AGENT), **(headers or {})}
        self._throttle()
        with self._lock:
            self.stats["requests"] += 1
        try:
            with httpx.Client(follow_redirects=False, cookies=cookies or {}, **self._conn_opts) as c:
                return c.request(method, url, headers=hdrs)
        except httpx.RequestError as e:
            with self._lock:
                self.stats["errors"] += 1
            logging.debug("Isolated request failed: %s %s -> %s", method, url, e)
            return None

    def _apply_auth(self, auth: AuthConfig) -> None:
        self.auth = auth
        if auth.is_static:
            for k, v in _cookie_pairs(auth.cookie or ""):
                self.client.cookies.set(k, v)
            if auth.bearer:
                self.client.headers["Authorization"] = f"Bearer {auth.bearer}"
            for name, value in auth.headers.items():
                self.client.headers[name] = str(value)
                self.credential_headers.add(name.lower())
            if auth.header_name and auth.header_value:
                self.client.headers[auth.header_name] = auth.header_value
                self.credential_headers.add(auth.header_name.lower())
            self.authenticated = True
            logging.info("Applied static auth credential to session.")
        if auth.is_form_login:
            self.login()

    def _login_form_hidden_fields(self, auth: AuthConfig) -> dict:
        """GET the login page and return the default values of the login form's
        other fields (hidden CSRF token, 'remember me', ...)."""
        from bs4 import BeautifulSoup  # local import: only needed for form logins

        from .crawler import _parse_forms

        page_url = auth.login_page_url or auth.login_url
        try:
            res = self.client.get(page_url, follow_redirects=True)
        except httpx.RequestError:
            return {}
        if "html" not in res.headers.get("content-type", "").lower():
            return {}
        forms = _parse_forms(BeautifulSoup(res.text, "html.parser"), str(res.url))
        login_path = urlsplit(auth.login_url).path
        form = next((f for f in forms if auth.password_field in f.fields), None) or \
            next((f for f in forms if urlsplit(f.action).path == login_path), None)
        if form is None:
            return {}
        return {k: v for k, v in form.fields.items() if k not in (auth.username_field, auth.password_field)}

    def _looks_logged_out(self, res: httpx.Response) -> bool:
        auth = self.auth
        if not (auth and auth.is_form_login and self.authenticated):
            return False
        if res.status_code == 401:
            # Only a path that worked before signals an expired session; many
            # probes (protected files, APIs) expect a 401 and must not burn re-logins.
            return _path_key(str(res.url)) in self._ok_paths
        login_paths = {urlsplit(u).path for u in (auth.login_url, auth.login_page_url) if u}
        if res.is_redirect and urlsplit(urljoin(str(res.url), res.headers.get("Location", ""))).path in login_paths:
            return True
        if res.history and urlsplit(str(res.url)).path in login_paths:
            return True
        return bool(auth.logged_out_indicator and auth.logged_out_indicator in res.text)

    def login(self) -> bool:
        """Run the configured login flow. Returns True on success."""
        auth = self.auth
        payload = {}
        if auth.login_format == "form":
            payload.update(self._login_form_hidden_fields(auth))
        payload.update({auth.username_field: auth.username, auth.password_field: auth.password})
        payload.update(auth.extra_fields)
        body = {"json": payload} if auth.login_format == "json" else {"data": payload}
        try:
            res = self.client.post(auth.login_url, timeout=self.client.timeout, follow_redirects=True, **body)
        except httpx.RequestError as e:
            logging.error("Login request failed: %s", e)
            self.authenticated = False
            return False

        if res.status_code >= 400:
            logging.error("Login failed: %s returned HTTP %d.", auth.login_url, res.status_code)
            self.authenticated = False
            return False
        if auth.success_indicator and auth.success_indicator not in res.text:
            logging.error("Login submitted but success indicator %r not found in the response — "
                          "session may not be authenticated.", auth.success_indicator)
            self.authenticated = False
            return False
        if auth.token_path:
            token = _dig(res, auth.token_path)
            if not token:
                logging.error("Login response has no token at %r.", auth.token_path)
                self.authenticated = False
                return False
            self.client.headers[auth.token_header] = f"{auth.token_prefix}{token}"
            self.credential_headers.add(auth.token_header.lower())
        self.authenticated = True
        logging.info("Login succeeded (%d cookie(s)%s).", len(self.client.cookies),
                     ", token header set" if auth.token_path else "")
        return True

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        with self._lock:
            now = time.monotonic()
            wait = self.delay - (now - self._last_request_time)
            if wait > 0:
                time.sleep(wait)
            self._last_request_time = time.monotonic()

    def _retry_wait(self, res: httpx.Response, attempt: int) -> float:
        retry_after = res.headers.get("Retry-After", "")
        if retry_after.isdigit():
            return min(float(retry_after), MAX_RETRY_AFTER)
        return min(BACKOFF_BASE * (2 ** attempt), MAX_RETRY_AFTER)

    def request(self, method: str, url: str, capture: bool = False, follow_redirects: bool = True, **kwargs):
        """Send one request. Network errors and 429/503 responses are retried
        (up to self.retries, with backoff / Retry-After). Returns
        (response, transcript) or (None, None) if the request ultimately failed."""
        relogged = False
        for attempt in range(self.retries + 2):  # +1 leaves room for one re-login retry
            if attempt > self.retries and not relogged:
                break
            self._throttle()
            try:
                req = self._build(method, url, **kwargs)
                res = self._send_following(req, follow_redirects, kwargs)
            except httpx.RequestError as e:
                with self._lock:
                    self.stats["errors"] += 1
                logging.debug("Request failed (attempt %d): %s %s -> %s", attempt + 1, method, url, e)
                if attempt < self.retries and not isinstance(e, httpx.UnsupportedProtocol):
                    time.sleep(BACKOFF_BASE * (2 ** attempt))
                    continue
                return None, None
            with self._lock:
                self.stats["requests"] += 1
            if res.status_code != 401:
                self._ok_paths.add(_path_key(str(res.url)))
            if self._looks_logged_out(res) and self._relogins < MAX_RELOGINS and not relogged:
                with self._login_lock:
                    self._relogins += 1
                    logging.info("Session looks expired (%s %s -> %d) — logging in again.", method, url,
                                 res.status_code)
                    self.login()
                relogged = True
                continue
            if res.status_code in RETRY_STATUSES and attempt < self.retries:
                wait = self._retry_wait(res, attempt)
                logging.info("HTTP %d from %s — backing off %.1fs.", res.status_code, url, wait)
                with self._lock:
                    self.stats["throttled"] += 1
                time.sleep(wait)
                continue
            transcript = Transcript(req, res) if capture else None
            return res, transcript
        return None, None

    def trusted(self, url: str) -> bool:
        """May the session's credentials be sent to `url`?"""
        if self.secure_only and urlsplit(url).scheme.lower() == "http":
            return False
        return self.trusted_host is None or self.trusted_host(url)

    def _build(self, method: str, url: str, **kwargs) -> httpx.Request:
        req = self.client.build_request(method, url, **kwargs)
        if not self.trusted(url):
            for name in self.credential_headers:
                req.headers.pop(name, None)
        return req

    def _send_following(self, req: httpx.Request, follow: bool, kwargs: dict) -> httpx.Response:
        """Send `req`, following redirects only where follow_allowed permits
        (by default the same host:port). A redirect can't take the scan, or
        its credentials, off target or onto a logout/delete URL."""
        res = self.client.send(req, follow_redirects=False)
        if not follow:
            return res
        history = []
        origin = urlsplit(str(req.url)).netloc.lower()
        method = req.method
        extra = {k: v for k, v in kwargs.items() if k != "params"}
        for _ in range(MAX_REDIRECTS):
            if not res.is_redirect:
                break
            target = urljoin(str(res.url), res.headers.get("Location", ""))
            if self.follow_allowed is not None:
                allowed = self.follow_allowed(target)
            else:
                allowed = urlsplit(target).netloc.lower() == origin
            if not allowed:
                logging.debug("Not following redirect %s -> %s (out of scope)", res.url, target)
                break
            if res.status_code in (301, 302, 303) and method != "HEAD":
                method = "GET"
                extra = {k: v for k, v in extra.items() if k not in ("data", "json", "content", "files")}
            history.append(res)
            res = self.client.send(self._build(method, target, **extra), follow_redirects=False)
        res.history = history
        return res

    def get(self, url: str, capture: bool = False, **kwargs):
        return self.request("GET", url, capture=capture, **kwargs)

    def post(self, url: str, capture: bool = False, **kwargs):
        return self.request("POST", url, capture=capture, **kwargs)

    def close(self) -> None:
        self.client.close()
