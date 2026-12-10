"""Session credentials and redirects stay on target."""

from webv.config import AuthConfig
from webv.http_client import WebvClient
from webv.scanner import limit_client_to_scope
from webv.scope import Scope


def _recorder(seen: list):
    def handler(h):
        seen.append({k.lower(): v for k, v in h.headers.items()})
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>ok</html>")
    return handler


def _redirect(location):
    def handler(h):
        h.send_response(302)
        h.send_header("Location", location)
        h.end_headers()
    return handler


def test_credentials_only_go_to_in_scope_hosts(make_server):
    target_seen, other_seen = [], []
    target = make_server({"/": _recorder(target_seen)})
    other = make_server({"/lib.js": _recorder(other_seen)})
    client = WebvClient(auth=AuthConfig.from_dict({"bearer": "tok"}), headers={"X-Api-Key": "k1"}, cookie="s=1")
    limit_client_to_scope(client, Scope.build(target + "/"))

    client.get(target + "/")
    client.get(other + "/lib.js")  # e.g. a CDN script fetched by the js_libraries check
    assert target_seen[0]["authorization"] == "Bearer tok" and target_seen[0]["x-api-key"] == "k1"
    assert "s=1" in target_seen[0]["cookie"]
    leaked = {"authorization", "x-api-key", "cookie"} & set(other_seen[0])
    assert not leaked


def test_no_credentials_over_plain_http_when_target_is_https(make_server):
    seen = []
    base = make_server({"/": _recorder(seen)})  # plain http
    client = WebvClient(auth=AuthConfig.from_dict({"bearer": "tok"}))
    client.trusted_host = lambda url: True
    client.secure_only = True  # what limit_client_to_scope sets for an https:// target
    client.get(base + "/")
    assert "authorization" not in seen[0]


def test_redirect_off_target_is_not_followed(make_server):
    other_seen = []
    other = make_server({"/": _recorder(other_seen)})
    base = make_server({"/away": _redirect(other + "/"), "/old": _redirect("/new"), "/new": _recorder([])})
    client = WebvClient(headers={"X-Api-Key": "k1"})

    res, _ = client.get(base + "/away")
    assert res.status_code == 302 and other_seen == []

    res, _ = client.get(base + "/old")  # same host: followed, with history
    assert res.status_code == 200 and str(res.url).endswith("/new") and res.history[0].status_code == 302


def test_redirect_to_excluded_url_is_not_followed(make_server):
    hits = []
    base = make_server({"/go": _redirect("/logout"), "/logout": _recorder(hits)})
    client = WebvClient()
    limit_client_to_scope(client, Scope.build(base + "/"))
    res, _ = client.get(base + "/go")
    assert res.status_code == 302 and hits == []


def _login_app(make_server):
    state = {"logins": 0, "expired": False}

    def login(h):
        if h.command == "POST":  # the GET is the client reading the login form
            state["logins"] += 1
            state["expired"] = False
        h.send_response(200)
        h.send_header("Set-Cookie", "sid=ok; Path=/")
        h.end_headers()
        h.wfile.write(b"welcome")

    def api(h):
        ok = "sid=ok" in (h.headers.get("Cookie") or "") and not state["expired"]
        h.send_response(200 if ok else 401)
        h.end_headers()

    def basic_auth_file(h):
        h.send_response(401)
        h.end_headers()

    base = make_server({"/login": login, "/api": api, "/.htpasswd": basic_auth_file})
    auth = AuthConfig.from_dict({"login_url": base + "/login", "username_field": "u", "password_field": "p",
                                 "username": "a", "password": "b"})
    return base, auth, state


def test_expected_401_does_not_use_up_relogins(make_server):
    base, auth, state = _login_app(make_server)
    client = WebvClient(auth=auth)
    for _ in range(5):
        client.get(base + "/.htpasswd")  # a protected file: always 401, says nothing about the session
    assert state["logins"] == 1

    assert client.get(base + "/api")[0].status_code == 200
    state["expired"] = True  # now the session really expires
    res, _ = client.get(base + "/api")
    assert state["logins"] == 2 and res.status_code == 200
