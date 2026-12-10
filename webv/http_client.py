"""Shared HTTP session used by the crawler and every check module.

One client == one cookie jar == one auth state, so an authenticated session
(static header/cookie or a form login) is applied once and reused everywhere.
Concurrency is a thread pool over this client rather than asyncio — simpler to
reason about for a learner-facing codebase, and plenty fast for scan traffic.
"""

import logging
import threading
import time

import httpx

from . import __version__
from .config import AuthConfig


class Transcript:
    """A redacted-enough record of one request/response pair, for the report."""

    def __init__(self, request: httpx.Request, response: httpx.Response):
        self.method = request.method
        self.url = str(request.url)
        self.request_headers = dict(request.headers)
        self.status_code = response.status_code
        body = response.text
        self.response_snippet = body[:2000]

    def as_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "response_snippet": self.response_snippet,
        }


RETRY_STATUSES = {429, 503}
BACKOFF_BASE = 0.5
MAX_RETRY_AFTER = 30.0

DEFAULT_USER_AGENT = f"webv/{__version__} (+https://github.com/go3-14/webv)"


def parse_header(raw: str) -> tuple[str, str]:
    """'Name: value' -> ('Name', 'value')."""
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError(f"Invalid header {raw!r} (expected 'Name: value')")
    return name.strip(), value.strip()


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
        self._lock = threading.Lock()
        self._last_request_time = 0.0
        self.client = httpx.Client(
            timeout=timeout, follow_redirects=False, proxy=proxy or None, verify=verify_tls,
            headers={"User-Agent": user_agent or DEFAULT_USER_AGENT},
        )
        for name, value in (headers or {}).items():
            self.client.headers[name] = value
        for k, v in _cookie_pairs(cookie or ""):
            self.client.cookies.set(k, v)
        self.retries = retries
        self.stats = {"requests": 0, "errors": 0, "throttled": 0}
        self.authenticated = False
        if auth:
            self._apply_auth(auth)

    def _apply_auth(self, auth: AuthConfig) -> None:
        if auth.is_static:
            if auth.cookie:
                # Accepts "name=value" or a raw Cookie header value.
                for k, v in _cookie_pairs(auth.cookie):
                    self.client.cookies.set(k, v)
            if auth.header_name and auth.header_value:
                self.client.headers[auth.header_name] = auth.header_value
            self.authenticated = True
            logging.info("Applied static auth credential to session.")
        elif auth.is_form_login:
            self._form_login(auth)

    def _form_login(self, auth: AuthConfig) -> None:
        payload = {auth.username_field: auth.username, auth.password_field: auth.password}
        payload.update(auth.extra_fields)
        try:
            res = self.client.post(auth.login_url, data=payload, timeout=10.0, follow_redirects=True)
            if auth.success_indicator and auth.success_indicator not in res.text:
                logging.error(
                    "Login submitted but success indicator %r not found in response — "
                    "session may not be authenticated.",
                    auth.success_indicator,
                )
                self.authenticated = False
                return
            self.authenticated = True
            logging.info("Form login succeeded (%s cookies set).", len(self.client.cookies))
        except httpx.RequestError as e:
            logging.error("Login request failed: %s", e)
            self.authenticated = False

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
        for attempt in range(self.retries + 1):
            self._throttle()
            try:
                req = self.client.build_request(method, url, **kwargs)
                res = self.client.send(req, follow_redirects=follow_redirects)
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

    def get(self, url: str, capture: bool = False, **kwargs):
        return self.request("GET", url, capture=capture, **kwargs)

    def post(self, url: str, capture: bool = False, **kwargs):
        return self.request("POST", url, capture=capture, **kwargs)

    def close(self) -> None:
        self.client.close()
