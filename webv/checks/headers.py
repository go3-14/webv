"""Missing security headers.

X-Frame-Options isn't checked here: the clickjacking check already covers
framing protection (XFO *or* CSP frame-ancestors) without double-reporting.
Strict-Transport-Security is only meaningful — and only honoured by browsers —
on HTTPS responses, so it's only expected there.
"""

from ..findings import Finding

SECURITY_HEADERS = {
    "Content-Security-Policy": "Low",
    "X-Content-Type-Options": "Low",
    "Referrer-Policy": "Low",
}
HTTPS_ONLY_HEADERS = {
    "Strict-Transport-Security": "Medium",
}


def check_headers(response) -> list:
    url = str(response.url)
    expected = dict(SECURITY_HEADERS)
    if url.lower().startswith("https://"):
        expected.update(HTTPS_ONLY_HEADERS)

    findings = []
    for header, severity in expected.items():
        if header not in response.headers:
            findings.append(Finding(
                type="Missing Header",
                url=url,
                key=header,
                site_wide=True,
                cwe=693,
                detail=header,
                severity=severity,
                confidence="High",
            ))
    return findings
