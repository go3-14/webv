"""Content-Security-Policy quality.

A CSP header that exists but allows inline scripts or any host gives little
XSS protection. (A *missing* CSP is reported by the headers check.)
"""

from ..findings import Finding

_WEAK_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            name = tokens[0].lower()
            directives.setdefault(name, [t.lower() for t in tokens[1:]])  # first occurrence wins
    return directives


def _is_html(response) -> bool:
    return "html" in response.headers.get("content-type", "").lower()


def check_csp(response) -> list:
    if not _is_html(response):
        return []
    url = str(response.url)
    csp = response.headers.get("Content-Security-Policy")
    report_only = response.headers.get("Content-Security-Policy-Report-Only")

    def finding(key: str, detail: str, severity: str) -> Finding:
        return Finding(type="Weak CSP", url=url, key=key, site_wide=True, cwe=693,
                       detail=detail, severity=severity, confidence="High")

    if not csp:
        if report_only:
            return [finding("report-only", "CSP is only in report-only mode "
                            "(Content-Security-Policy-Report-Only) — violations are logged, not blocked.", "Info")]
        return []

    d = parse_csp(csp)
    findings = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        findings.append(finding("no-script-src", "CSP has neither script-src nor default-src, so it doesn't "
                                "restrict where scripts load from.", "Medium"))
    else:
        has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
        strict_dynamic = "'strict-dynamic'" in script
        if "'unsafe-inline'" in script and not has_nonce_or_hash:
            findings.append(finding("unsafe-inline", "script-src allows 'unsafe-inline' — injected inline "
                                    "<script> and event handlers will still run.", "Medium"))
        weak = sorted(_WEAK_SOURCES.intersection(script))
        if weak and not strict_dynamic:
            findings.append(finding("wildcard-source", f"script-src allows scripts from {', '.join(weak)} — "
                                    "an attacker can load script from almost anywhere.", "Medium"))
        if "'unsafe-eval'" in script:
            findings.append(finding("unsafe-eval", "script-src allows 'unsafe-eval' (eval(), new Function()).", "Low"))

    default = d.get("default-src", [])
    if "object-src" not in d and default not in (["'none'"],):
        if default:
            detail = (f"CSP doesn't set object-src, so <object>/<embed> fall back to default-src "
                      f"({' '.join(default)}). Setting object-src 'none' is the recommended hardening.")
            sev = "Info"
        else:
            detail = ("CSP sets neither object-src nor default-src — legacy plugin content (<object>/<embed>) "
                      "isn't restricted at all.")
            sev = "Low"
        findings.append(finding("no-object-src", detail, sev))
    if "base-uri" not in d:
        findings.append(finding("no-base-uri", "CSP doesn't set base-uri — an injected <base href> can "
                                "redirect relative script URLs.", "Low"))
    return findings
