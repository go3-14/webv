import re
from urllib.parse import parse_qs, urlparse

from webv.checks.sqli import check_sql_point
from webv.http_client import WebvClient
from webv.params import InjectionPoint

PAYLOADS = ["'", "' OR 1=1 --"]


def _qs_value(handler, name, default=""):
    qs = parse_qs(urlparse(handler.path).query)
    return qs.get(name, [default])[0]


def test_sqli_error_based_detected(make_server):
    def handler(h):
        v = _qs_value(h, "id")
        if "'" in v:
            body = b"Warning: mysql_fetch_array(): supplied argument is not a valid MySQL result"
        else:
            body = b"ok"
        h.send_response(200)
        h.end_headers()
        h.wfile.write(body)

    base = make_server({"/": handler})
    client = WebvClient()
    point = InjectionPoint(url=base + "/", method="get", param="id", location="query")
    findings = check_sql_point(client, point, PAYLOADS)
    assert len(findings) == 1
    assert "error-based" in findings[0].detail


def test_sqli_boolean_based_detected(make_server):
    """A toy 'vulnerable' endpoint: it actually evaluates `id <expr>` as a
    Python boolean expression server-side (never do this in real code) so the
    boolean-based technique has a genuine signal to find."""

    def handler(h):
        v = _qs_value(h, "id")
        expr = re.sub(r"(\d)=(\d)", r"\1==\2", v).replace("AND", "and").replace("OR", "or")
        try:
            truthy = eval(expr)  # noqa: S307 - test fixture only, never do this in real code
        except Exception:
            truthy = False
        body = b"row found" if truthy else b"no rows"
        h.send_response(200)
        h.end_headers()
        h.wfile.write(body)

    base = make_server({"/": handler})
    client = WebvClient()
    point = InjectionPoint(url=base + "/", method="get", param="id", location="query")
    findings = check_sql_point(client, point, [])  # no error-based payloads configured
    assert len(findings) == 1
    assert "boolean-based" in findings[0].detail


def test_sqli_no_finding_when_param_ignored(make_server):
    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"always the same")

    base = make_server({"/": handler})
    client = WebvClient()
    point = InjectionPoint(url=base + "/", method="get", param="id", location="query")
    assert check_sql_point(client, point, PAYLOADS) == []


def _dynamic_page(body: str) -> bytes:
    import secrets
    import time
    return (f"<html><input type=hidden name=csrf value={secrets.token_hex(16)}>"
            f"<p>rendered at {time.time_ns()}</p>{body}</html>").encode()


def test_sqli_boolean_not_fooled_by_dynamic_tokens(make_server):
    """Not injectable, but every response has a fresh CSRF token and timestamp."""
    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(_dynamic_page("static content"))

    base = make_server({"/": handler})
    point = InjectionPoint(url=base + "/", method="get", param="id", location="query", original_value="3")
    assert check_sql_point(WebvClient(), point, []) == []


def test_sqli_boolean_detected_on_dynamic_page_string_context(make_server):
    """name='<v>' context: the toy server answers like a DB would for a quoted string."""
    def handler(h):
        v = _qs_value(h, "name")
        if v == "alice" or v.endswith("' AND '1'='1") or v.endswith("' AND '7'='7"):
            body = "<table><tr><td>alice</td><td>admin</td></tr></table>" * 5
        else:
            body = "<p>No results.</p>"
        h.send_response(200)
        h.end_headers()
        h.wfile.write(_dynamic_page(body))

    base = make_server({"/": handler})
    point = InjectionPoint(url=base + "/", method="get", param="name", location="query", original_value="alice")
    findings = check_sql_point(WebvClient(), point, [])
    assert len(findings) == 1 and "boolean-based" in findings[0].detail


def test_sqli_boolean_ignores_param_that_only_changes_on_any_input(make_server):
    """A search box that echoes the term: different input -> different page,
    but true and false conditions are handled identically (not SQLi)."""
    def handler(h):
        v = _qs_value(h, "q")
        h.send_response(200)
        h.end_headers()
        h.wfile.write(f"<p>{'results' if v == 'shoes' else 'no results'} for your search</p>".encode())

    base = make_server({"/": handler})
    point = InjectionPoint(url=base + "/", method="get", param="q", location="query", original_value="shoes")
    assert check_sql_point(WebvClient(), point, []) == []


def _sleepy_handler(base_delay: float, honours_sleep: bool):
    import re as _re
    import time as _time

    def handler(h):
        v = _qs_value(h, "id")
        m = _re.search(r"SLEEP\((\d+)\)", v)
        _time.sleep(base_delay + (int(m.group(1)) if (m and honours_sleep) else 0))
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"same page")
    return handler


def test_sqli_time_based_detected(make_server, monkeypatch):
    import webv.checks.sqli as sqli
    monkeypatch.setattr(sqli, "SLEEP_SECONDS", 1)
    base = make_server({"/": _sleepy_handler(0.0, honours_sleep=True)})
    point = InjectionPoint(url=base + "/", method="get", param="id", location="query", original_value="4")
    findings = check_sql_point(WebvClient(), point, [], deep=True)
    assert len(findings) == 1 and "time-based" in findings[0].detail


def test_sqli_time_based_not_fooled_by_slow_endpoint(make_server, monkeypatch):
    """An endpoint that is always slow must not be reported."""
    import webv.checks.sqli as sqli
    monkeypatch.setattr(sqli, "SLEEP_SECONDS", 1)
    base = make_server({"/": _sleepy_handler(0.6, honours_sleep=False)})
    point = InjectionPoint(url=base + "/", method="get", param="id", location="query", original_value="4")
    assert check_sql_point(WebvClient(), point, [], deep=True) == []
