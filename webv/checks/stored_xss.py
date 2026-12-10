"""Stored (persistent) XSS.

Reflected XSS shows up in the response to your own request; stored XSS is
saved by the server and served to *other* visitors later — comments,
profiles, support tickets. webv submits a unique marker element through
every POST form field, then re-reads the crawled pages (and wherever the
submission landed) looking for that element unescaped.

The marker is an inert custom element (<wvs-xxxx data-webv="...">), not a
script: scanning a real staging site leaves harmless markup instead of an
alert() popping up for every visitor. If an arbitrary element survives,
the output isn't being escaped or sanitised, so script injection is very
likely — confirm it by hand before calling it exploited.
"""

from __future__ import annotations

import secrets

from ..findings import Finding
from ..params import send_point

MAX_FIELDS = 40
MAX_PAGES_RECHECKED = 60


def marker(token: str) -> str:
    return f'<wvs-{token} data-webv="stored-xss-probe"></wvs-{token}>'


def check_stored_xss(ctx) -> list:
    if ctx.config.read_only:
        return []
    client = ctx.client
    planted: dict[str, object] = {}       # token -> InjectionPoint
    landed: list[str] = []                # URLs the submissions ended up on
    for point in [p for p in ctx.points if p.method == "post" and p.location in ("form", "json")][:MAX_FIELDS]:
        if ctx.cancelled.is_set():
            return []
        token = secrets.token_hex(4)
        res, _ = send_point(client, point, marker(token), follow_redirects=True)
        if res is None:
            continue
        planted[token] = point
        landed.append(str(res.url))
    if not planted:
        return []

    urls = list(dict.fromkeys(landed + [p.url for p in ctx.pages if p.response is not None]))
    findings, found = [], set()
    for url in urls[:MAX_PAGES_RECHECKED]:
        if ctx.cancelled.is_set():
            break
        res, transcript = client.get(url, capture=True)
        if res is None or "html" not in res.headers.get("content-type", "").lower():
            continue
        for token, point in planted.items():
            if token in found or marker(token) not in res.text:
                continue
            found.add(token)
            findings.append(Finding(
                type="Stored XSS", url=point.url, param=point.param, cwe=79, severity="High", confidence="Medium",
                detail=f"HTML submitted via {point.method.upper()} {point.param}= was stored and is served unescaped "
                       f"on {url} — every visitor of that page receives the attacker's markup. "
                       f"(webv left an inert marker element there; you may want to delete it.)",
                evidence=marker(token),
                transcript=transcript.as_dict() if transcript else None,
            ))
    return findings
