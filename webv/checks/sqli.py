"""SQL injection check: error-based (v1, unchanged signatures) + new
boolean-based and time-based blind techniques.

Each finding is tagged with which technique actually fired, since that's
useful to a learner trying to understand *why* sqlmap-style tools bother with
three different approaches instead of one.
"""

import difflib
import re
import time

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint, send_point

# Real database error strings — only appear on actual SQL errors, not on any
# page that happens to mention the word 'sql' or 'error'.
DB_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql_fetch",
    "warning: mysqli_fetch",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query(): query failed",
    "sqlstate[42000]",
    "ora-01756",
    "microsoft ole db provider for sql server",
    "sqlite3.operationalerror",
    "syntax error or access violation",
    "division by zero in",
    "supplied argument is not a valid mysql",
]

# (true, false) condition pairs appended to the parameter's real value, for
# numeric and quoted-string contexts. AND-only on purpose: "OR 1=1" can turn
# an UPDATE/DELETE into one that touches every row.
BOOLEAN_PAIRS = [
    (" AND {a}={a}", " AND {a}={b}"),                  # numeric:  id=5 AND 1=1
    ("' AND '{a}'='{a}", "' AND '{a}'='{b}"),          # string:   name='x' AND '1'='1'
    ("' AND {a}={a}-- -", "' AND {a}={b}-- -"),        # string, comment out the rest
]

SIMILAR = 0.95      # "same page"
DIFFERENT = 0.90    # "meaningfully different page"
_VOLATILE_RE = re.compile(r"[0-9a-fA-F]{8,}|\d{4,}")  # tokens, nonces, timestamps, ids


def _normalise(text: str, *strip: str) -> str:
    text = text[:50_000]
    for s in strip:
        if s:
            text = text.replace(s, "")
    return _VOLATILE_RE.sub("#", text)


def _similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    if sm.real_quick_ratio() < DIFFERENT:
        return sm.real_quick_ratio()
    if sm.quick_ratio() < DIFFERENT:
        return sm.quick_ratio()
    return sm.ratio()


# Appended to the parameter's real value. {n} = seconds to sleep.
TIME_PAYLOADS = [
    " AND (SELECT 1 FROM (SELECT SLEEP({n}))x)",            # MySQL, numeric
    "' AND (SELECT 1 FROM (SELECT SLEEP({n}))x)-- -",       # MySQL, string
    " AND 1=(SELECT 1 FROM pg_sleep({n}))",                 # PostgreSQL, numeric
    "' AND 1=(SELECT 1 FROM pg_sleep({n}))-- -",            # PostgreSQL, string
    "; WAITFOR DELAY '0:0:{n}'-- -",                        # MSSQL, stacked
    "'; WAITFOR DELAY '0:0:{n}'-- -",                       # MSSQL, string stacked
]

SLEEP_SECONDS = 5
def _error_based(client: WebvClient, point: InjectionPoint, payloads: list):
    for payload in payloads:
        res, transcript = send_point(client, point, payload, capture=True)
        if res is None:
            continue
        text_lower = res.text.lower()
        for sig in DB_ERROR_SIGNATURES:
            if sig in text_lower:
                return Finding(
                    type="SQL Injection",
                    url=point.url,
                    param=point.param,
                    cwe=89,
                    detail=f"[error-based] DB error signature '{sig}' triggered via {point.param}= with payload: {payload}",
                    severity="High",
                    confidence="High",
                    transcript=transcript.as_dict() if transcript else None,
                )
    return None


def _boolean_based(client: WebvClient, point: InjectionPoint):
    base_value = point.original_value or "1"
    b1, _ = send_point(client, point, base_value)
    b2, _ = send_point(client, point, base_value)
    if b1 is None or b2 is None:
        return None
    base1, base2 = _normalise(b1.text, base_value), _normalise(b2.text, base_value)
    if b1.status_code != b2.status_code or _similarity(base1, base2) < SIMILAR:
        return None  # page is too unstable to compare reliably

    def probe(suffix: str):
        value = base_value + suffix
        res, transcript = send_point(client, point, value, capture=True)
        if res is None:
            return None, None, None
        return res.status_code, _normalise(res.text, value, base_value), transcript

    for true_tpl, false_tpl in BOOLEAN_PAIRS:
        confirmed = 0
        transcript = None
        # Two rounds with different constants, so a one-off fluke doesn't count.
        for a, b in (("1", "2"), ("7", "3")):
            t_status, t_body, t_tr = probe(true_tpl.format(a=a, b=b))
            f_status, f_body, _ = probe(false_tpl.format(a=a, b=b))
            if t_body is None or f_body is None:
                break
            true_matches_base = t_status == b1.status_code and _similarity(t_body, base1) >= SIMILAR
            false_differs = f_status != t_status or _similarity(f_body, t_body) < DIFFERENT
            if not (true_matches_base and false_differs):
                break
            confirmed += 1
            transcript = transcript or t_tr
        if confirmed == 2:
            true_example = base_value + true_tpl.format(a="1", b="2")
            false_example = base_value + false_tpl.format(a="1", b="2")
            return Finding(
                type="SQL Injection",
                url=point.url,
                param=point.param,
                cwe=89,
                detail=(
                    f"[boolean-based blind] {point.param}={true_example!r} returned the same page as the "
                    f"original value while {point.param}={false_example!r} did not (confirmed twice) — "
                    "the injected condition is being evaluated inside a query."
                ),
                severity="High",
                confidence="Medium",
                transcript=transcript.as_dict() if transcript else None,
            )
    return None


def _timed(client: WebvClient, point: InjectionPoint, value: str, capture: bool = False):
    start = time.monotonic()
    res, transcript = send_point(client, point, value, capture=capture)
    return res, transcript, time.monotonic() - start


def _time_based(client: WebvClient, point: InjectionPoint):
    """Slow endpoints are the classic false positive here, so: measure the
    normal latency first, require the delay to exceed it by most of the sleep
    time, then confirm with SLEEP(0) (fast) and SLEEP(n) again (slow)."""
    n = SLEEP_SECONDS
    base_value = point.original_value or "1"
    baseline = []
    for _ in range(2):
        res, _, elapsed = _timed(client, point, base_value)
        if res is None:
            return None
        baseline.append(elapsed)
    slowest_normal = max(baseline)
    needed = slowest_normal + 0.8 * n

    for template in TIME_PAYLOADS:
        payload = base_value + template.format(n=n)
        res, transcript, elapsed = _timed(client, point, payload, capture=True)
        if res is None or elapsed < needed:
            continue
        _, _, zero = _timed(client, point, base_value + template.format(n=0))
        _, _, again = _timed(client, point, payload)
        if zero < slowest_normal + 0.5 * n and again >= needed:
            return Finding(
                type="SQL Injection",
                url=point.url,
                param=point.param,
                cwe=89,
                detail=(
                    f"[time-based blind] {point.param}={payload!r} delayed the response by {elapsed:.1f}s "
                    f"(normal: {slowest_normal:.1f}s; reproduced at {again:.1f}s, and the 0-second variant "
                    f"took {zero:.1f}s) — consistent with an injected sleep executing in the database."
                ),
                severity="High",
                confidence="Medium",
                transcript=transcript.as_dict() if transcript else None,
            )
    return None


def check_sql_point(client: WebvClient, point: InjectionPoint, payloads: list, deep: bool = False) -> list:
    finding = _error_based(client, point, payloads)
    if finding:
        return [finding]

    finding = _boolean_based(client, point)
    if finding:
        return [finding]

    # Time-based probing is slow (adds real seconds per param) — only worth it
    # in deep mode, where thoroughness is explicitly the trade-off being made.
    if deep:
        finding = _time_based(client, point)
        if finding:
            return [finding]

    return []


def check_sql(client: WebvClient, url: str, payloads: list, param: str = "id", deep: bool = False) -> list:
    """Back-compat single-param entry point."""
    point = InjectionPoint(url=url, method="get", param=param, location="query")
    return check_sql_point(client, point, payloads, deep=deep)
