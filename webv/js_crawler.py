"""Browser-rendered crawl for JavaScript-heavy sites (--js).

Uses Playwright (optional: `pip install 'webv[js]' && playwright install
chromium`). Each page is rendered in headless Chromium so links and forms
built by JavaScript are found, and every XHR/fetch request the page makes is
recorded: GET calls with query parameters become crawlable URLs, and POST
calls with JSON bodies become JSON injection points.

Rendered pages are re-fetched with webv's own HTTP client afterwards, so
passive checks see the real server response headers.
"""

from __future__ import annotations

import json
import logging
from collections import deque
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .crawler import Page, _is_asset, _parse_forms, normalize_url
from .http_client import WebvClient
from .params import InjectionPoint
from .scope import Scope


class JSCrawlUnavailable(RuntimeError):
    pass


def playwright_available() -> bool:
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return True


def _cookies_for(client: WebvClient, url: str) -> list[dict]:
    parts = urlsplit(url)
    return [{"name": c.name, "value": c.value, "domain": c.domain or parts.hostname, "path": c.path or "/"}
            for c in client.client.cookies.jar]


def new_browser_context(browser, client: WebvClient, start: str, verify_tls: bool):
    """A browser context carrying the session, with credential headers sent
    only to hosts the client trusts. A page also loads CDNs, analytics and
    fonts, and none of them may receive the user's token or API key."""
    headers = dict(client.client.headers)
    creds = {k: v for k, v in headers.items() if k.lower() in client.credential_headers}
    plain = {k: v for k, v in headers.items() if k not in creds}
    context = browser.new_context(ignore_https_errors=not verify_tls, extra_http_headers=plain)
    if creds:
        origin = urlsplit(start).netloc.lower()

        def trusted(url: str) -> bool:
            if client.trusted_host is None and not client.secure_only:
                return urlsplit(url).netloc.lower() == origin
            return client.trusted(url)

        def add_credentials(route, request):
            if trusted(request.url):
                route.continue_(headers={**request.headers, **creds})
            else:
                route.continue_()

        context.route("**/*", add_credentials)
    cookies = _cookies_for(client, start)
    if cookies:
        context.add_cookies(cookies)
    return context


def js_crawl(client: WebvClient, start_url: str, scope: Scope, max_depth: int = 2, max_pages: int = 25,
             verify_tls: bool = True, timeout_ms: int = 15000, on_page=None) -> tuple[list[Page], list[InjectionPoint]]:
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise JSCrawlUnavailable("Playwright is not installed: pip install 'webv[js]' && "
                                 "playwright install chromium") from e

    start = normalize_url(start_url) or start_url
    seen = {start}
    queue = deque([(start, 0)])
    rendered: list[str] = []
    page_forms: dict[str, list] = {}
    api_points: dict[tuple, InjectionPoint] = {}
    redirected_params: set[str] = set()

    def enqueue(raw: str, base: str, depth: int) -> None:
        full = normalize_url(urljoin(base, raw))
        if full and full not in seen and not _is_asset(full) and scope.allows(full):
            seen.add(full)
            queue.append((full, depth))

    def on_request(request) -> None:
        if request.resource_type not in ("xhr", "fetch") or not scope.allows(request.url):
            return
        if request.method == "GET" and urlsplit(request.url).query:
            enqueue(request.url, request.url, 1)
        elif request.method == "POST":
            try:
                body = json.loads(request.post_data or "")
            except (ValueError, TypeError):
                return
            if not isinstance(body, dict):
                return
            scalars = {k: v for k, v in body.items() if isinstance(v, (str, int, float, bool))}
            for name, value in scalars.items():
                others = tuple((k, v) for k, v in scalars.items() if k != name)
                key = (request.url, name)
                api_points.setdefault(key, InjectionPoint(url=request.url, method="post", param=name,
                                                          location="json", original_value=str(value),
                                                          other_fields=others))

    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
        except PlaywrightError as e:
            raise JSCrawlUnavailable(f"Could not start Chromium ({e}). Run: playwright install chromium") from e
        try:
            context = new_browser_context(browser, client, start, verify_tls)
            page = context.new_page()
            page.on("request", on_request)
            while queue and len(rendered) < max_pages:
                url, depth = queue.popleft()
                try:
                    page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                except PlaywrightError as e:
                    logging.debug("JS crawl could not load %s: %s", url, e)
                    continue
                final = normalize_url(page.url) or page.url
                if final != url and urlsplit(url).query:
                    redirected_params.add(url)  # e.g. /go?next=/ : keep ?next= testable
                if final != start and not scope.allows(final):
                    continue
                if final in rendered:
                    continue
                html = page.content()
                rendered.append(final)
                soup = BeautifulSoup(html, "html.parser")
                page_forms[final] = [f for f in _parse_forms(soup, final) if scope.allows(f.action)]
                if on_page:
                    on_page(len(rendered), len(queue), final)
                if depth < max_depth:
                    for href in page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)"):
                        enqueue(href, final, depth + 1)
        finally:
            browser.close()

    # Re-fetch with the normal client so passive checks see real headers/cookies.
    pages = []
    for url in rendered:
        res, _ = client.get(url)
        if res is None:
            continue
        html = res.text if "html" in res.headers.get("content-type", "").lower() else ""
        pages.append(Page(url=url, status_code=res.status_code, html=html, forms=page_forms.get(url, []),
                          response=res))
    known = {p.url for p in pages}
    pages += [Page(url=u, status_code=302, html="") for u in sorted(redirected_params) if u not in known]
    logging.info("JS crawl rendered %d page(s) and recorded %d JSON API field(s).", len(pages), len(api_points))
    return pages, list(api_points.values())
