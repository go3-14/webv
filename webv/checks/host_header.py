"""Host header injection.

Many apps build absolute URLs (password-reset links, redirects, canonical
tags) from the Host / X-Forwarded-Host header. If an attacker-supplied value
is reflected, reset emails can point victims at the attacker's site and
caches can be poisoned. webv only adds forwarding headers; it does not
change the real Host header, so the request still reaches the same site.
"""

from ..findings import Finding
from ..http_client import WebvClient

ATTACKER_HOST = "evil-attacker.com"
HEADERS = ["X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-Original-Host"]


def check_host_header(client: WebvClient, url: str) -> list:
    base, _ = client.get(url, follow_redirects=False)
    if base is None or ATTACKER_HOST in base.text or ATTACKER_HOST in base.headers.get("Location", ""):
        return []
    for header in HEADERS:
        res, transcript = client.get(url, headers={header: ATTACKER_HOST}, capture=True, follow_redirects=False)
        if res is None:
            continue
        location = res.headers.get("Location", "")
        where = None
        if ATTACKER_HOST in location:
            where = f"the Location header ({location})"
        elif f"//{ATTACKER_HOST}" in res.text or f"{ATTACKER_HOST}/" in res.text:
            where = "absolute URLs in the page body"
        if where:
            return [Finding(
                type="Host Header Injection", url=url, param=header, site_wide=True, cwe=644,
                detail=f"A {header}: {ATTACKER_HOST} request header was used to build {where}. "
                       "Password-reset links or cached pages may point at an attacker's domain.",
                evidence=ATTACKER_HOST, severity="Medium", confidence="High",
                transcript=transcript.as_dict() if transcript else None,
            )]
    return []
