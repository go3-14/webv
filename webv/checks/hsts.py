"""Strict-Transport-Security quality (HTTPS responses only).

A missing HSTS header is reported by the headers check; this looks at a
present header that is too weak to protect against SSL-stripping.
"""

import re

from ..findings import Finding

SIX_MONTHS = 15_768_000  # seconds — the minimum the HSTS preload list accepts is one year


def check_hsts(response) -> list:
    url = str(response.url)
    if not url.lower().startswith("https://"):
        return []
    value = response.headers.get("Strict-Transport-Security")
    if not value:
        return []

    def finding(key: str, detail: str, severity: str) -> Finding:
        return Finding(type="Weak HSTS", url=url, key=key, site_wide=True, cwe=319,
                       detail=detail, severity=severity, confidence="High")

    lowered = value.lower()
    m = re.search(r"max-age\s*=\s*\"?(\d+)", lowered)
    if not m:
        return [finding("no-max-age", f"Strict-Transport-Security has no valid max-age ({value!r}); "
                        "browsers ignore it.", "Medium")]
    max_age = int(m.group(1))
    findings = []
    if max_age == 0:
        findings.append(finding("max-age-zero", "HSTS max-age=0 tells browsers to *forget* HSTS for this site.",
                                "Medium"))
    elif max_age < SIX_MONTHS:
        findings.append(finding("short-max-age", f"HSTS max-age is {max_age}s (< 6 months); protection lapses "
                                "quickly for returning visitors.", "Low"))
    if "includesubdomains" not in lowered:
        findings.append(finding("no-include-subdomains", "HSTS lacks includeSubDomains — subdomains can still "
                                "be reached over plain HTTP (and set cookies for the parent domain).", "Low"))
    return findings
