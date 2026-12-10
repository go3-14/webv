"""Headers / cookies / clickjacking — pure header-inspection checks."""

from webv.checks.clickjacking import check_clickjacking
from webv.checks.cookies import check_cookies
from webv.checks.headers import check_headers
from webv.http_client import WebvClient


def _plain(handler):
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html")
    handler.end_headers()
    handler.wfile.write(b"<html></html>")


def test_check_headers_flags_all_missing(make_server):
    base = make_server({"/": _plain})
    client = WebvClient()
    res, _ = client.get(base + "/")
    findings = check_headers(res)
    assert {f.key for f in findings} == {"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy",
                                         "Permissions-Policy", "Cross-Origin-Opener-Policy"}
    assert {f.severity.value for f in findings if f.key in ("Permissions-Policy", "Cross-Origin-Opener-Policy")} == \
        {"Info"}
    assert all(f.detail.startswith(f.key + ": ") for f in findings)
    assert all(f.type == "Missing Header" for f in findings)


def test_hsts_only_expected_over_https():
    import httpx

    res = httpx.Response(200, request=httpx.Request("GET", "https://example.test/"))
    assert "Strict-Transport-Security" in {f.key for f in check_headers(res)}
    res = httpx.Response(200, request=httpx.Request("GET", "http://example.test/"))
    assert "Strict-Transport-Security" not in {f.key for f in check_headers(res)}


def test_check_headers_none_missing(make_server):
    def handler(h):
        h.send_response(200)
        for name in [
            "X-Frame-Options", "Content-Security-Policy", "X-Content-Type-Options",
            "Strict-Transport-Security", "Referrer-Policy",
        ]:
            h.send_header(name, "set")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    res, _ = client.get(base + "/")
    assert check_headers(res) == []


def test_check_cookies_flags_missing_flags(make_server):
    def handler(h):
        h.send_response(200)
        h.send_header("Set-Cookie", "session=abc123")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    res, _ = client.get(base + "/")
    findings = check_cookies(res)
    assert len(findings) == 1
    assert "Secure" in findings[0].detail and "HttpOnly" in findings[0].detail


def test_check_cookies_all_flags_present(make_server):
    def handler(h):
        h.send_response(200)
        h.send_header("Set-Cookie", "session=abc123; Secure; HttpOnly; SameSite=Lax")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    res, _ = client.get(base + "/")
    assert check_cookies(res) == []


def test_check_clickjacking_flags_when_unprotected(make_server):
    base = make_server({"/": _plain})
    client = WebvClient()
    res, _ = client.get(base + "/")
    findings = check_clickjacking(res)
    assert len(findings) == 1
    assert findings[0].type == "Clickjacking"


def test_check_clickjacking_not_flagged_with_xfo(make_server):
    def handler(h):
        h.send_response(200)
        h.send_header("X-Frame-Options", "DENY")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    res, _ = client.get(base + "/")
    assert check_clickjacking(res) == []


def _cookie_server(make_server, value):
    def handler(h):
        h.send_response(200)
        h.send_header("Set-Cookie", value)
        h.end_headers()
    return make_server({"/": handler})


def test_cookie_value_containing_flag_words_is_not_mistaken_for_flags(make_server):
    base = _cookie_server(make_server, "pref=secure-httponly-samesite; Path=/")
    res, _ = WebvClient().get(base + "/")
    (finding,) = check_cookies(res)
    assert "Secure" in finding.detail and "HttpOnly" in finding.detail and "SameSite" in finding.detail


def test_cookie_samesite_none_without_secure_flagged(make_server):
    base = _cookie_server(make_server, "track=1; HttpOnly; SameSite=None")
    res, _ = WebvClient().get(base + "/")
    (finding,) = check_cookies(res)
    assert "SameSite=None without Secure" in finding.detail


def test_session_cookie_without_httponly_is_medium(make_server):
    base = _cookie_server(make_server, "sessionid=abc; Secure; SameSite=Lax")
    res, _ = WebvClient().get(base + "/")
    (finding,) = check_cookies(res)
    assert finding.severity == "Medium"


def test_document_only_headers_not_expected_on_api_responses():
    import httpx

    res = httpx.Response(200, headers={"content-type": "application/json"}, request=httpx.Request("GET", "http://x/api"))
    assert {f.key for f in check_headers(res)} == {"X-Content-Type-Options", "Referrer-Policy"}
