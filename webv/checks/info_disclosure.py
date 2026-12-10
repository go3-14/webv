"""Information disclosure in responses: software versions in headers, stack
traces / framework debug pages, and internal IP addresses in page bodies."""

import re

from ..findings import Finding

VERSION_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator",
                   "X-Runtime-Version", "X-Drupal-Cache", "X-Varnish-Version"]
_VERSION_RE = re.compile(r"\d+\.\d+")

# (framework, signature regex) — each only appears on real error/debug output.
DEBUG_SIGNATURES = [
    ("Python", r"Traceback \(most recent call last\)"),
    ("Django (DEBUG=True)", r"You're seeing this error because you have <code>DEBUG = True</code>"),
    ("Werkzeug/Flask debugger", r"Werkzeug Debugger|<title>.*// Werkzeug Debugger</title>"),
    ("Laravel / Whoops", r"Whoops, looks like something went wrong|Illuminate\\[A-Z][a-zA-Z]+\\"),
    ("PHP", r"<b>(Fatal error|Parse error|Warning)</b>:\s.*? on line <b>\d+</b>"),
    ("Java", r"\bat (java|javax|org\.springframework|org\.apache)\.[\w.$]+\([\w]+\.java:\d+\)"),
    ("ASP.NET", r"Server Error in '/[^']*' Application|<b>\s*Stack Trace:\s*</b>"),
    ("Node.js", r"\bat [\w.<>]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)"),
    ("Ruby on Rails", r"Action Controller: Exception caught"),
    ("ASP.NET YSOD", r"\[(NullReference|InvalidOperation|Argument)Exception: "),
]
_DEBUG_RES = [(name, re.compile(rx, re.IGNORECASE | re.DOTALL)) for name, rx in DEBUG_SIGNATURES]

_PRIVATE_IP_RE = re.compile(
    r"(?<![\d.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])"
)


def check_info_disclosure(response) -> list:
    url = str(response.url)
    findings = []

    for header in VERSION_HEADERS:
        value = response.headers.get(header)
        if value and _VERSION_RE.search(value):
            findings.append(Finding(
                type="Information Disclosure", url=url, key=f"header:{header}", site_wide=True, cwe=200,
                detail=f"{header} header reveals software version: {value!r}",
                evidence=value, severity="Low", confidence="High",
            ))

    ctype = response.headers.get("content-type", "").lower()
    if not any(t in ctype for t in ("html", "text", "json", "xml")):
        return findings
    body = response.text[:200_000]

    for name, rx in _DEBUG_RES:
        m = rx.search(body)
        if m:
            findings.append(Finding(
                type="Information Disclosure", url=url, key=f"debug:{name}", cwe=209,
                detail=f"{name} stack trace / debug output in the response — reveals code paths, "
                       "file locations and sometimes configuration.",
                evidence=m.group(0)[:200], severity="Medium", confidence="High",
            ))
            break

    ips = sorted({m.group(1) for m in _PRIVATE_IP_RE.finditer(body)})
    if ips:
        findings.append(Finding(
            type="Information Disclosure", url=url, key="private-ip", cwe=200,
            detail=f"Internal IP address(es) in the response body: {', '.join(ips[:5])}",
            evidence=", ".join(ips[:5]), severity="Low", confidence="Medium",
        ))
    return findings
