"""DOM-based XSS (needs --js).

Here the server never reflects anything: the page's own JavaScript reads
attacker-controlled input (location.search, location.hash) and writes it
into the DOM through a dangerous sink (innerHTML, document.write, ...).
An HTTP-only scanner can't see it; a browser can.

For each crawled URL webv loads it in headless Chromium with a payload in
every query parameter and in the #fragment, and listens for the payload's
alert() — so a finding is proof that script ran, not a guess. If the raw
payload is also in the server's HTTP response it's ordinary reflected XSS
(reported by the xss check) and is skipped here.
"""

from __future__ import annotations

import logging
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..findings import Finding

MAX_NAVIGATIONS = 40
NAV_TIMEOUT_MS = 10000
SETTLE_MS = 300


def payload(token: str) -> str:
    return f"\"'><img src=x onerror=alert('{token}')>"


def candidates(urls: list[str]) -> list[tuple[str, str, str]]:
    """[(test URL, where, token)]: each query parameter, then the fragment."""
    out = []
    for url in urls:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        for i, (name, _) in enumerate(pairs):
            token = "wvd" + secrets.token_hex(4)
            new = pairs[:i] + [(name, payload(token))] + pairs[i + 1:]
            out.append((urlunsplit(parts._replace(query=urlencode(new), fragment="")), name, token))
        token = "wvd" + secrets.token_hex(4)
        out.append((urlunsplit(parts._replace(fragment=payload(token))), "#fragment", token))
    return out


def check_dom_xss(ctx) -> list:
    if not ctx.config.use_playwright:
        return []
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return []
    from ..js_crawler import _cookies_for

    client = ctx.client
    urls = list(dict.fromkeys(p.url for p in ctx.pages if p.response is not None))
    tests = candidates(urls)[:MAX_NAVIGATIONS]
    if not tests:
        return []
    fired: set[str] = set()
    findings = []
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
        except PlaywrightError as e:
            logging.warning("DOM XSS check skipped: Chromium won't start (%s).", e)
            return []
        try:
            context = browser.new_context(ignore_https_errors=not ctx.config.verify_tls,
                                          extra_http_headers=dict(client.client.headers))
            cookies = _cookies_for(client, ctx.config.url)
            if cookies:
                context.add_cookies(cookies)
            page = context.new_page()

            def on_dialog(dialog) -> None:
                fired.add(dialog.message)
                dialog.dismiss()

            page.on("dialog", on_dialog)
            for test_url, where, token in tests:
                if ctx.cancelled.is_set():
                    break
                try:
                    page.goto(test_url, wait_until="load", timeout=NAV_TIMEOUT_MS)
                    page.wait_for_timeout(SETTLE_MS)
                except PlaywrightError as e:
                    logging.debug("DOM XSS: could not load %s: %s", test_url, e)
                    continue
                if token not in fired:
                    continue
                res, _ = client.get(test_url.split("#", 1)[0])
                if where != "#fragment" and res is not None and payload(token) in res.text:
                    continue  # the server reflected it: that's reflected XSS, reported elsewhere
                findings.append(Finding(
                    type="DOM XSS", url=test_url.split("?", 1)[0].split("#", 1)[0],
                    param=None if where == "#fragment" else where, cwe=79, severity="High", confidence="High",
                    detail=f"The page's own JavaScript wrote the value of {where} into the DOM and the browser "
                           f"executed it (alert('{token}') fired). Proof URL: {test_url}",
                    evidence=test_url,
                ))
        finally:
            browser.close()
    return findings
