"""Inspect Set-Cookie headers for the Secure / HttpOnly / SameSite attributes.

httpx exposes raw Set-Cookie values via response.headers.get_list; the
attributes are parsed properly (split on ';' after the name=value pair) so a
cookie *value* that happens to contain "secure" isn't mistaken for the flag.
"""

import re

from ..findings import Finding

_SESSIONISH = re.compile(r"sess|sid|auth|token|jwt|login|remember|csrf|xsrf", re.IGNORECASE)


def parse_set_cookie(raw: str) -> tuple[str, dict]:
    """'name=value; Secure; SameSite=Lax' -> ('name', {'secure': '', 'samesite': 'lax'})"""
    first, *attrs = raw.split(";")
    name = first.split("=", 1)[0].strip()
    parsed = {}
    for attr in attrs:
        key, _, value = attr.strip().partition("=")
        if key:
            parsed[key.strip().lower()] = value.strip().lower()
    return name, parsed


def check_cookies(response) -> list:
    findings = []
    raw_cookies = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
    for raw in raw_cookies:
        name, attrs = parse_set_cookie(raw)
        if not name:
            continue
        missing = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")

        problems = []
        if missing:
            problems.append(f"missing: {', '.join(missing)}")
        if attrs.get("samesite") == "none" and "secure" not in attrs:
            problems.append("SameSite=None without Secure (browsers reject or downgrade it)")
        if not problems:
            continue

        sensitive = bool(_SESSIONISH.search(name))
        severity = "Medium" if sensitive and ("HttpOnly" in missing or "Secure" in missing) else "Low"
        findings.append(Finding(
            type="Insecure Cookie",
            url=str(response.url),
            key=name,
            site_wide=True,
            cwe=614 if "Secure" in missing else 1004,
            detail=f"Cookie '{name}' is {'; '.join(problems)}",
            severity=severity,
            confidence="High",
        ))
    return findings
