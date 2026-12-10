"""Login brute-force protection (opt-in: --enable-bruteforce-check).

Sends a burst of failed logins for the configured test account and looks
for any sign of throttling: HTTP 429/423/403, a CAPTCHA or "too many
attempts" message, a lockout notice, or responses slowing down sharply.
No sign at all means an attacker can guess passwords as fast as the
server answers.

It deliberately sends wrong passwords for your test account, which may
lock that account — that's why it is opt-in and runs last in the scan.
"""

from __future__ import annotations

import re
import secrets
import time

from ..findings import Finding
from ..http_client import WebvClient

ATTEMPTS = 12
THROTTLE_STATUSES = {429, 423, 403, 503}
THROTTLE_TEXT = re.compile(r"too many|try again (later|in)|locked|lockout|temporarily (blocked|disabled)|"
                           r"captcha|recaptcha|hcaptcha|turnstile|rate.?limit|slow down", re.IGNORECASE)
SLOWDOWN_FACTOR = 3.0
SLOWDOWN_MIN_SECONDS = 1.5


def check_login_rate_limit(ctx) -> list:
    auth = ctx.client.auth
    if auth is None or not auth.is_form_login:
        if ctx.coverage is not None:
            ctx.coverage.skip("login_rate_limit", "needs a login flow in --auth (login_url + fields)")
        return []
    cfg = ctx.config
    probe = WebvClient(timeout=cfg.timeout, proxy=cfg.proxy, verify_tls=cfg.verify_tls, retries=0, delay=cfg.delay,
                       user_agent=cfg.user_agent)
    wrong = "webv-wrong-" + secrets.token_hex(6)
    timings, statuses, signal = [], [], None
    try:
        for attempt in range(ATTEMPTS):
            if ctx.cancelled.is_set():
                return []
            payload = probe._login_form_hidden_fields(auth) if auth.login_format == "form" else {}
            payload.update({auth.username_field: auth.username, auth.password_field: wrong})
            payload.update(auth.extra_fields)
            body = {"json": payload} if auth.login_format == "json" else {"data": payload}
            start = time.monotonic()
            res, _ = probe.request("POST", auth.login_url, follow_redirects=True, **body)
            elapsed = time.monotonic() - start
            if res is None:
                signal = f"the server stopped answering after {attempt + 1} attempt(s)"
                break
            timings.append(elapsed)
            statuses.append(res.status_code)
            if res.status_code in THROTTLE_STATUSES and attempt > 0:
                signal = f"HTTP {res.status_code} after {attempt + 1} attempts"
                break
            m = THROTTLE_TEXT.search(res.text)
            if m:
                signal = f"'{m.group(0)}' in the response after {attempt + 1} attempts"
                break
    finally:
        ctx.client.stats["requests"] += probe.stats["requests"]
        probe.close()

    if signal is None and len(timings) >= 4:
        first = sum(timings[:2]) / 2
        last = sum(timings[-2:]) / 2
        if last > max(first * SLOWDOWN_FACTOR, SLOWDOWN_MIN_SECONDS):
            signal = f"responses slowed from {first:.2f}s to {last:.2f}s"
    if signal is not None:
        return []
    return [Finding(
        type="No Login Rate Limiting", url=auth.login_url, key=auth.login_url, cwe=307, severity="Low",
        confidence="Medium",
        detail=f"{len(timings)} wrong passwords in a row for '{auth.username}' were all processed normally "
               f"(statuses {sorted(set(statuses))}, no CAPTCHA, lockout or slowdown) — passwords can be guessed "
               f"as fast as the server answers.",
    )]
