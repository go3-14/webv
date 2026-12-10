from urllib.parse import parse_qs

from webv.config import AuthConfig, ScanConfig
from webv.scanner import execute_scan


def _app(make_server, limit_after=None):
    state = {"fails": 0}

    def login(h):
        if h.command == "GET":
            h.send_response(200)
            h.send_header("Content-Type", "text/html")
            h.end_headers()
            h.wfile.write(b'<form method="post" action="/login"><input type="hidden" name="csrf" value="t">'
                          b'<input name="u"><input type="password" name="p"></form>')
            return
        form = {k: v[0] for k, v in parse_qs(h.body.decode()).items()}
        if form.get("p") == "right":
            h.send_response(200)
            h.send_header("Content-Type", "text/html")
            h.end_headers()
            h.wfile.write(b"<html>Welcome <a href='/logout'>Logout</a></html>")
            return
        state["fails"] += 1
        if limit_after and state["fails"] > limit_after:
            h.send_response(429)
            h.end_headers()
            return
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>Invalid username or password</html>")

    def home(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>home</html>")

    base = make_server({"/": home, "/login": login})
    auth = AuthConfig.from_dict({"login_url": base + "/login", "username_field": "u", "password_field": "p",
                                 "username": "tester", "password": "right", "success_indicator": "Welcome"})
    return base, auth, state


def _scan(base, auth, enabled=True):
    cfg = ScanConfig(url=base + "/", checks=None, auth=auth, enable_bruteforce=enabled, i_have_permission=True,
                     use_sitemap=False)
    cfg.checks = {"login_rate_limit"} if enabled else {"headers"}
    return [f for f in execute_scan(cfg).findings if f.type == "No Login Rate Limiting"]


def test_unlimited_login_is_reported(make_server):
    base, auth, state = _app(make_server)
    (f,) = _scan(base, auth)
    assert "12 wrong passwords" in f.detail and state["fails"] == 12


def test_throttled_login_is_clean(make_server):
    base, auth, state = _app(make_server, limit_after=5)
    assert _scan(base, auth) == []
    assert state["fails"] == 6  # stopped as soon as throttling showed


def test_opt_in_only(make_server):
    from webv.checks import select_checks
    assert "login_rate_limit" not in {c.name for c in select_checks("deep")}
    assert "login_rate_limit" in {c.name for c in select_checks("deep", extra={"login_rate_limit"})}
