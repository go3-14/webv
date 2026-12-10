"""Missing security headers.

X-Frame-Options isn't checked here: the clickjacking check already covers
framing protection (XFO *or* CSP frame-ancestors) without double-reporting.
Strict-Transport-Security is only meaningful — and only honoured by browsers —
on HTTPS responses, so it's only expected there.
"""

from ..findings import Finding

# header -> (severity, why it matters)
SECURITY_HEADERS = {
    "Content-Security-Policy": ("Low", "no Content-Security-Policy, the main browser-side defence that limits the "
                                       "damage of an XSS bug"),
    "X-Content-Type-Options": ("Low", "no X-Content-Type-Options: nosniff, so browsers may 'sniff' an upload or API "
                                      "response as HTML/JS and run it"),
    "Referrer-Policy": ("Low", "no Referrer-Policy, so full URLs (with tokens or IDs in them) can leak to other "
                               "sites in the Referer header"),
    "Permissions-Policy": ("Info", "no Permissions-Policy to switch off powerful browser features (camera, "
                                   "microphone, geolocation...) the site doesn't use"),
    "Cross-Origin-Opener-Policy": ("Info", "no Cross-Origin-Opener-Policy, so pages opened from other sites keep a "
                                           "window.opener handle to this one (cross-window attacks, XS-Leaks)"),
}
HTTPS_ONLY_HEADERS = {
    "Strict-Transport-Security": ("Medium", "no Strict-Transport-Security, so a network attacker can downgrade "
                                            "visitors to plain HTTP (SSL stripping)"),
}
# Only meaningful on documents a browser renders.
HTML_ONLY_HEADERS = {"Content-Security-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy"}


def check_headers(response) -> list:
    url = str(response.url)
    expected = dict(SECURITY_HEADERS)
    if url.lower().startswith("https://"):
        expected.update(HTTPS_ONLY_HEADERS)
    is_html = "html" in response.headers.get("content-type", "").lower()

    findings = []
    for header, (severity, why) in expected.items():
        if header in HTML_ONLY_HEADERS and not is_html:
            continue
        if header not in response.headers:
            findings.append(Finding(
                type="Missing Header",
                url=url,
                key=header,
                site_wide=True,
                cwe=693,
                detail=f"{header}: {why}.",
                severity=severity,
                confidence="High",
            ))
    return findings
