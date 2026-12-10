"""Server-side template injection.

Sends arithmetic in the syntax of common template engines and checks whether
the *result* comes back — proof the server evaluated the input as template
code, which usually leads to remote code execution.
"""

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint, send_point

A, B = 1337, 7331
RESULT = str(A * B)  # 9801547 — unlikely to appear by chance

# (payload, engines that evaluate it)
PAYLOADS = [
    (f"{{{{{A}*{B}}}}}", "Jinja2 / Twig / Nunjucks / Handlebars-like"),
    (f"${{{A}*{B}}}", "Freemarker / Velocity / Thymeleaf / JS template literals"),
    (f"<%= {A}*{B} %>", "ERB / EJS"),
    (f"#{{{A}*{B}}}", "Ruby / Pug / Slim interpolation"),
    (f"{{{A}*{B}}}", "Smarty"),
    (f"@({A}*{B})", "Razor"),
]


def check_ssti_point(client: WebvClient, point: InjectionPoint) -> list:
    base, _ = send_point(client, point, point.original_value or "test")
    if base is not None and RESULT in base.text:
        return []
    for payload, engines in PAYLOADS:
        value = (point.original_value or "") + payload
        res, transcript = send_point(client, point, value, capture=True)
        if res is None:
            continue
        if RESULT in res.text:
            return [Finding(
                type="Server-Side Template Injection", url=point.url, param=point.param, cwe=1336,
                detail=f"{point.param}={payload!r} came back as {RESULT} — the server evaluated it as a template "
                       f"expression (syntax of {engines}). Template injection typically allows remote code execution.",
                evidence=RESULT, severity="Critical", confidence="High",
                transcript=transcript.as_dict() if transcript else None,
            )]
    return []
