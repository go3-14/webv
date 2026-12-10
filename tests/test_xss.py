from urllib.parse import parse_qs, urlparse

import pytest

from webv.checks.xss import check_xss_point
from webv.http_client import WebvClient
from webv.params import InjectionPoint

PAYLOADS = ["<script>alert(1)</script>"]


def _qs_value(handler, name, default=""):
    qs = parse_qs(urlparse(handler.path).query)
    return qs.get(name, [default])[0]


def test_xss_detected_in_body_context(make_server):
    def handler(h):
        q = _qs_value(h, "q")
        body = f"<html><body><p>{q}</p></body></html>".encode()
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(body)

    base = make_server({"/": handler})
    client = WebvClient()
    point = InjectionPoint(url=base + "/", method="get", param="q", location="query")
    findings = check_xss_point(client, point, PAYLOADS)
    assert len(findings) == 1
    assert "body" in findings[0].detail


def test_xss_not_flagged_when_escaped(make_server):
    import html as _html

    def handler(h):
        q = _html.escape(_qs_value(h, "q"))
        body = f"<html><body><p>{q}</p></body></html>".encode()
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(body)

    base = make_server({"/": handler})
    client = WebvClient()
    point = InjectionPoint(url=base + "/", method="get", param="q", location="query")
    assert check_xss_point(client, point, PAYLOADS) == []


def test_xss_not_flagged_when_never_reflected(make_server):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html><body>static page</body></html>")

    base = make_server({"/": handler})
    client = WebvClient()
    point = InjectionPoint(url=base + "/", method="get", param="q", location="query")
    assert check_xss_point(client, point, PAYLOADS) == []


def _reflecting_server(make_server, template: str, escape_once: bool = False, ctype="text/html"):
    import html as _html

    def handler(h):
        q = _qs_value(h, "q")
        body = template.replace("{q}", q)
        if escape_once:
            body += "<p>You searched: " + _html.escape(q) + "</p>"
        h.send_response(200)
        h.send_header("Content-Type", ctype)
        h.end_headers()
        h.wfile.write(body.encode())

    return make_server({"/": handler})


def _scan(base):
    point = InjectionPoint(url=base + "/", method="get", param="q", location="query")
    return check_xss_point(WebvClient(), point, PAYLOADS)


def test_xss_found_even_when_escaped_copy_also_present(make_server):
    findings = _scan(_reflecting_server(make_server, "<html><body>{q}</body></html>", escape_once=True))
    assert len(findings) == 1


@pytest.mark.parametrize("template,context", [
    ('<input value="{q}">', "attr-double"),
    ("<input value='{q}'>", "attr-single"),
    ("<input value={q}>", "attr-unquoted"),
    ("<script>var s = '{q}';</script>", "script"),
    ("<textarea>{q}</textarea>", "rawtext:textarea"),
    ("<title>{q}</title>", "rawtext:title"),
    ("<!-- debug: {q} -->", "comment"),
])
def test_xss_context_breakouts(make_server, template, context):
    findings = _scan(_reflecting_server(make_server, "<html><body>" + template + "</body></html>"))
    assert len(findings) == 1
    assert f"context: {context}" in findings[0].detail


def test_xss_not_reported_for_json_response(make_server):
    base = _reflecting_server(make_server, '{"q": "{q}"}', ctype="application/json")
    assert _scan(base) == []
