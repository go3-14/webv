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
