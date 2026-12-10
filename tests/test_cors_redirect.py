from webv.checks.cors import check_cors
from webv.checks.redirect import check_open_redirect
from webv.http_client import WebvClient


def test_cors_wildcard_flagged(make_server):
    def handler(h):
        h.send_response(200)
        h.send_header("Access-Control-Allow-Origin", "*")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    findings = check_cors(client, base + "/")
    assert len(findings) == 1
    assert findings[0].severity == "Medium"


def test_cors_reflected_with_credentials_is_high(make_server):
    def handler(h):
        origin = h.headers.get("Origin", "")
        h.send_response(200)
        h.send_header("Access-Control-Allow-Origin", origin)
        h.send_header("Access-Control-Allow-Credentials", "true")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    findings = check_cors(client, base + "/")
    assert len(findings) == 1
    assert findings[0].severity == "High"


def test_cors_safe_config_no_finding(make_server):
    def handler(h):
        h.send_response(200)
        h.send_header("Access-Control-Allow-Origin", "https://trusted.example.com")
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    assert check_cors(client, base + "/") == []


def test_open_redirect_detected(make_server):
    def handler(h):
        if "redirect=" in h.path:
            h.send_response(302)
            h.send_header("Location", "https://evil-attacker.com")
            h.end_headers()
        else:
            h.send_response(200)
            h.end_headers()
            h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    findings = check_open_redirect(client, base + "/")
    assert len(findings) == 1
    assert findings[0].type == "Open Redirect"


def test_open_redirect_not_flagged_when_safe(make_server):
    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient()
    assert check_open_redirect(client, base + "/") == []


def test_open_redirect_not_flagged_when_attacker_url_only_in_query(make_server):
    """/login?next=https://evil... contains the host but redirects to our own page."""
    from urllib.parse import quote

    def handler(h):
        if "?" in h.path:
            h.send_response(302)
            h.send_header("Location", "/login?next=" + quote("https://evil-attacker.com/"))
            h.end_headers()
        else:
            h.send_response(200)
            h.end_headers()

    base = make_server({"/": handler})
    assert check_open_redirect(WebvClient(), base + "/") == []


def test_open_redirect_protocol_relative_bypass_detected(make_server):
    """An allow-list that only blocks http(s):// misses //evil.com."""
    from urllib.parse import parse_qs, urlparse

    def handler(h):
        dest = parse_qs(urlparse(h.path).query).get("next", [""])[0]
        if dest and not dest.startswith(("http://", "https://")):
            h.send_response(302)
            h.send_header("Location", dest)
            h.end_headers()
        else:
            h.send_response(200)
            h.end_headers()

    base = make_server({"/": handler})
    findings = check_open_redirect(WebvClient(), base + "/")
    assert len(findings) == 1 and findings[0].param == "next"


def test_redirect_point_check_uses_discovered_param(make_server):
    from urllib.parse import parse_qs, urlparse

    from webv.checks.redirect import check_open_redirect_point
    from webv.params import InjectionPoint

    def handler(h):
        dest = parse_qs(urlparse(h.path).query).get("to", [""])[0]
        h.send_response(302)
        h.send_header("Location", dest or "/")
        h.end_headers()

    base = make_server({"/go": handler})
    point = InjectionPoint(url=base + "/go?to=/home", method="get", param="to", location="query",
                           original_value="/home")
    assert len(check_open_redirect_point(WebvClient(), point)) == 1


def test_cors_null_origin_and_suffix_bypass(make_server):
    def handler(h):
        origin = h.headers.get("Origin", "")
        h.send_response(200)
        # naive allow-list: "ends with 127.0.0.1" or null
        if origin == "null" or origin.endswith("127.0.0.1"):
            h.send_header("Access-Control-Allow-Origin", origin)
            h.send_header("Access-Control-Allow-Credentials", "true")
        h.end_headers()

    base = make_server({"/": handler})
    (f,) = check_cors(WebvClient(), base + "/")
    assert f.severity == "High"
    assert "'null' origin" in f.detail and "suffix" in f.detail and "arbitrary" not in f.detail
