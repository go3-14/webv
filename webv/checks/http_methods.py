"""Risky HTTP methods.

Only non-destructive requests are sent: OPTIONS (to read the Allow header)
and TRACE (which only echoes). webv never sends PUT or DELETE to find out
whether they work.
"""

from ..findings import Finding
from ..http_client import Transcript, WebvClient

_RISKY = ("PUT", "DELETE", "PATCH", "PROPFIND", "MKCOL", "MOVE", "COPY", "CONNECT")


def check_http_methods(client: WebvClient, url: str) -> list:
    findings = []

    # TRACE echoes the request headers into the body, and that body goes into
    # the report. Send it without session credentials so none can be echoed.
    res = client.send_isolated("TRACE", url, headers={"X-Webv-Trace": "wvtrace"})
    transcript = Transcript(res.request, res) if res is not None else None
    if res is not None and res.status_code == 200 and "x-webv-trace" in res.text.lower():
        findings.append(Finding(
            type="Risky HTTP Methods", url=url, key="TRACE", site_wide=True, cwe=693,
            detail="TRACE is enabled and echoes request headers back (Cross-Site Tracing); it can expose "
                   "HttpOnly cookies and auth headers to scripts in older clients and to proxies.",
            severity="Low", confidence="High", transcript=transcript.as_dict() if transcript else None,
        ))

    res, _ = client.request("OPTIONS", url)
    if res is not None and 200 <= res.status_code < 300:
        allow = res.headers.get("Allow", "") + "," + res.headers.get("Access-Control-Allow-Methods", "")
        advertised = sorted({m.strip().upper() for m in allow.split(",") if m.strip()}.intersection(_RISKY))
        if advertised:
            findings.append(Finding(
                type="Risky HTTP Methods", url=url, key="allow", site_wide=True, cwe=650,
                detail=f"OPTIONS advertises {', '.join(advertised)} on {url}. Fine for an API that "
                       "authorises them — on a website root it often means WebDAV or an unprotected handler.",
                evidence=allow.strip(","), severity="Info", confidence="Low",
            ))
    return findings
