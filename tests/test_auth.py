import json

import pytest

from webv.auth import load_auth
from webv.config import AuthConfig
from webv.http_client import WebvClient


def test_example_auth_file_loads(tmp_path):
    from pathlib import Path
    auth = load_auth(str(Path(__file__).parent.parent / "auth.json.example"))
    assert auth.login_format == "json" and auth.token_path == "authentication.token"


def test_unknown_auth_key_rejected():
    with pytest.raises(ValueError, match="usrename"):
        AuthConfig.from_dict({"login_url": "x", "usrename": "typo"})


def test_bearer_and_headers_static_auth(make_server):
    seen = {}

    def handler(h):
        seen.update({k.lower(): v for k, v in h.headers.items()})
        h.send_response(200)
        h.end_headers()

    base = make_server({"/": handler})
    client = WebvClient(auth=AuthConfig.from_dict({"bearer": "tok", "headers": {"X-Tenant": "t1"}}))
    client.get(base + "/")
    assert seen["authorization"] == "Bearer tok" and seen["x-tenant"] == "t1" and client.authenticated


def test_json_login_with_token_extraction(make_server):
    seen = {}

    def login(h):
        body = json.loads(h.body)
        ok = body == {"email": "a@b.c", "password": "pw"}
        h.send_response(200 if ok else 401)
        h.send_header("Content-Type", "application/json")
        h.end_headers()
        h.wfile.write(json.dumps({"authentication": {"token": "T123"}} if ok else {"error": "no"}).encode())

    def api(h):
        seen["auth"] = h.headers.get("Authorization")
        h.send_response(200)
        h.end_headers()

    base = make_server({"/login": login, "/api": api})
    auth = AuthConfig.from_dict({"login_url": base + "/login", "login_format": "json", "username_field": "email",
                                 "password_field": "password", "username": "a@b.c", "password": "pw",
                                 "token_path": "authentication.token"})
    client = WebvClient(auth=auth)
    assert client.authenticated
    client.get(base + "/api")
    assert seen["auth"] == "Bearer T123"


def test_failed_login_status_detected(make_server):
    def login(h):
        h.send_response(401)
        h.end_headers()

    base = make_server({"/login": login})
    auth = AuthConfig.from_dict({"login_url": base + "/login", "username_field": "u", "password_field": "p",
                                 "username": "x", "password": "y"})
    assert not WebvClient(auth=auth).authenticated


def test_login_test_command_reports_bad_file(tmp_path):
    from webv.cli import main
    bad = tmp_path / "auth.json"
    bad.write_text('{"nope": 1}')
    assert main(["login-test", "http://127.0.0.1:9/", "--auth", str(bad)]) == 2


def _csrf_login_app(make_server, expire_after=None):
    """Session app: GET /login sets a pre-session cookie + CSRF token; POST /login
    needs both; /account redirects to /login unless the session is valid."""
    import secrets
    from urllib.parse import parse_qs

    state = {"csrf": {}, "sessions": {}, "logins": 0}

    def cookie(h, name):
        for part in (h.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def login(h):
        if h.command == "GET":
            pre, tok = secrets.token_hex(4), secrets.token_hex(8)
            state["csrf"][pre] = tok
            h.send_response(200)
            h.send_header("Content-Type", "text/html")
            h.send_header("Set-Cookie", f"pre={pre}")
            h.end_headers()
            h.wfile.write(f'<form method="post" action="/login"><input type="hidden" name="csrf" value="{tok}">'
                          '<input name="user"><input type="password" name="pass"></form>'.encode())
            return
        form = {k: v[0] for k, v in parse_qs(h.body.decode()).items()}
        if form.get("csrf") != state["csrf"].get(cookie(h, "pre")) or form.get("pass") != "pw":
            h.send_response(403)
            h.end_headers()
            return
        sid = secrets.token_hex(8)
        state["sessions"][sid] = 0
        state["logins"] += 1
        h.send_response(302)
        h.send_header("Set-Cookie", f"sid={sid}")
        h.send_header("Location", "/account")
        h.end_headers()

    def account(h):
        sid = cookie(h, "sid")
        if sid in state["sessions"]:
            state["sessions"][sid] += 1
            if expire_after and state["sessions"][sid] > expire_after:
                del state["sessions"][sid]
                sid = None
        if sid not in state["sessions"]:
            h.send_response(302)
            h.send_header("Location", "/login")
            h.end_headers()
            return
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>Welcome back</html>")

    base = make_server({"/login": login, "/account": account})
    auth = AuthConfig.from_dict({"login_url": base + "/login", "username_field": "user", "password_field": "pass",
                                 "username": "u", "password": "pw", "success_indicator": "Welcome"})
    return base, auth, state


def test_form_login_submits_csrf_token_from_login_page(make_server):
    base, auth, state = _csrf_login_app(make_server)
    client = WebvClient(auth=auth)
    assert client.authenticated and state["logins"] == 1
    res, _ = client.get(base + "/account")
    assert "Welcome back" in res.text


def test_expired_session_triggers_relogin(make_server):
    base, auth, state = _csrf_login_app(make_server, expire_after=2)
    client = WebvClient(auth=auth)
    texts = [client.get(base + "/account")[0].text for _ in range(4)]
    assert all("Welcome back" in t for t in texts)
    assert state["logins"] >= 2
