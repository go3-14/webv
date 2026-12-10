"""Site-level checks added in v3."""

import httpx

from webv.checks.https_redirect import check_https_redirect, http_counterpart


class FakeClient:
    """Answers requests from a dict of (method, url) -> httpx.Response."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.calls = []

    def request(self, method, url, capture=False, follow_redirects=True, **kwargs):
        self.calls.append((method, url, kwargs))
        res = self.responses.get((method, url))
        if callable(res):
            res = res(kwargs)
        if res is None:
            return None, None
        res.request = httpx.Request(method, url, headers=kwargs.get("headers"))
        return res, None

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def send_isolated(self, method, url, headers=None, cookies=None):
        self.calls.append((method, url, {"headers": headers, "isolated": True}))
        return self.request(method, url, headers=headers)[0]


def test_http_counterpart():
    assert http_counterpart("https://a.test/x?y=1") == "http://a.test/x?y=1"
    assert http_counterpart("https://a.test:8443/") is None
    assert http_counterpart("http://a.test/") is None


def test_https_redirect_ok_when_redirecting():
    client = FakeClient({("GET", "http://a.test/"): httpx.Response(301, headers={"Location": "https://a.test/"})})
    assert check_https_redirect(client, "https://a.test/") == []


def test_https_redirect_flags_plain_http_content():
    client = FakeClient({("GET", "http://a.test/"): httpx.Response(200, text="hello")})
    (f,) = check_https_redirect(client, "https://a.test/")
    assert f.severity == "Medium"


def test_https_redirect_nothing_listening_is_fine():
    assert check_https_redirect(FakeClient({}), "https://a.test/") == []


def test_http_methods_trace_echo_and_allow_header():
    from webv.checks.http_methods import check_http_methods
    client = FakeClient({
        ("TRACE", "https://a.test/"): lambda kw: httpx.Response(200, text="TRACE / HTTP/1.1\r\nX-Webv-Trace: wvtrace"),
        ("OPTIONS", "https://a.test/"): httpx.Response(200, headers={"Allow": "GET, POST, PUT, DELETE, OPTIONS"}),
    })
    findings = {f.key: f for f in check_http_methods(client, "https://a.test/")}
    assert set(findings) == {"TRACE", "allow"}
    assert "PUT" in findings["allow"].detail and findings["allow"].severity == "Info"
    assert not any(m in ("PUT", "DELETE") for m, _, _ in client.calls)  # never sends write methods
    # TRACE echoes headers into the report, so it must go without session credentials
    assert any(m == "TRACE" and kw.get("isolated") for m, _, kw in client.calls)


def test_https_redirect_probe_sends_no_credentials():
    client = FakeClient({("GET", "http://a.test/"): httpx.Response(200, text="hello")})
    check_https_redirect(client, "https://a.test/")
    assert client.calls[0][2].get("isolated")  # plain http: no cookies or tokens on the wire


def test_http_methods_clean_server():
    from webv.checks.http_methods import check_http_methods
    client = FakeClient({
        ("TRACE", "https://a.test/"): httpx.Response(405),
        ("OPTIONS", "https://a.test/"): httpx.Response(204, headers={"Allow": "GET, HEAD, OPTIONS"}),
    })
    assert check_http_methods(client, "https://a.test/") == []


def test_security_txt_present_missing_and_expired():
    from webv.checks.security_txt import check_security_txt
    good = FakeClient({("GET", "https://a.test/.well-known/security.txt"): httpx.Response(
        200, headers={"content-type": "text/plain"}, text="Contact: mailto:sec@a.test\nExpires: 2999-01-01T00:00:00Z\n")})
    assert check_security_txt(good, "https://a.test/page") == []

    (missing,) = check_security_txt(FakeClient({}), "https://a.test/")
    assert missing.key == "missing" and missing.severity == "Info"

    spa = FakeClient({("GET", "https://a.test/.well-known/security.txt"): httpx.Response(
        200, headers={"content-type": "text/html"}, text="<html>Contact: us</html>")})
    assert check_security_txt(spa, "https://a.test/")[0].key == "missing"

    old = FakeClient({("GET", "https://a.test/.well-known/security.txt"): httpx.Response(
        200, headers={"content-type": "text/plain"}, text="Contact: x\nExpires: 2001-01-01T00:00:00Z")})
    assert check_security_txt(old, "https://a.test/")[0].key == "expired"


def test_host_header_injection_detected_and_clean(make_server):
    from webv.checks.host_header import check_host_header
    from webv.http_client import WebvClient

    def vulnerable(h):
        host = h.headers.get("X-Forwarded-Host") or h.headers.get("Host")
        h.send_response(200)
        h.end_headers()
        h.wfile.write(f'<a href="https://{host}/reset?token=abc">reset</a>'.encode())

    def safe(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b'<a href="https://app.example/reset">reset</a>')

    base = make_server({"/v": vulnerable, "/s": safe})
    (f,) = check_host_header(WebvClient(), base + "/v")
    assert f.param == "X-Forwarded-Host"
    assert check_host_header(WebvClient(), base + "/s") == []
