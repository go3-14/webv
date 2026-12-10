"""Passive/heuristic SSRF param flagger.

Deliberately does NOT attempt to reach cloud metadata endpoints or any real
internal target — that would be an active exploitation step requiring much
stronger authorization context than "the user ran a scan". Instead this
flags parameters that *look* like they might cause a server-side fetch, so a
learner knows exactly where to go investigate (and understand) manually.
"""

import re
from urllib.parse import unquote

from ..findings import Finding
from ..params import InjectionPoint

SUSPICIOUS_NAMES = {
    "url", "uri", "link", "src", "source", "dest", "destination", "callback",
    "webhook", "feed", "fetch", "load", "path", "continue", "file", "page",
    "proxy", "target", "redirect_uri",
}


_URLISH_RE = re.compile(r"^(https?:)?//|^[a-z0-9.-]+\.[a-z]{2,}(/|:\d|$)", re.IGNORECASE)


def check_ssrf_point(point: InjectionPoint) -> list:
    name_hit = point.param.lower() in SUSPICIOUS_NAMES
    value = unquote(point.original_value or "").strip()
    value_hit = bool(value and _URLISH_RE.search(value))
    if not (name_hit or value_hit):
        return []
    if value_hit:
        why = f"currently carries a URL/host value ({value[:80]!r})"
        confidence = "Medium" if name_hit else "Low"
    else:
        why = "has a name commonly used for server-side fetches"
        confidence = "Low"
    return [Finding(
        type="Potential SSRF",
        url=point.url,
        param=point.param,
        cwe=918,
        detail=(
            f"Parameter '{point.param}' on {point.method.upper()} {point.url} {why}. Not confirmed — verify "
            "manually with a listener you control (e.g. a request-bin style endpoint) that the server fetches it."
        ),
        severity="Low",
        confidence=confidence,
    )]
