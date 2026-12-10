import base64
import hashlib
import hmac
import json

import httpx

from webv.checks import ScanContext
from webv.checks.jwt import analyse, check_jwt, check_jwt_none_accepted, crack, decode, forge_none
from webv.config import AuthConfig, ScanConfig
from webv.http_client import WebvClient


def enc(d) -> str:
    raw = d if isinstance(d, bytes) else json.dumps(d, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(payload, secret="a-long-random-secret-nobody-guesses-0d9f8", alg="HS256"):
    head = enc({"alg": alg, "typ": "JWT"})
    body = enc(payload)
    if alg == "none":
        return f"{head}.{body}."
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{enc(sig)}"


def keys(findings):
    return {f.key for f in findings}


def test_strong_token_is_clean():
    assert analyse(make_jwt({"sub": "1", "exp": 4102444800}), "cookie 'a'", "http://h/") == []


def test_weak_secret_no_exp_and_sensitive_claims():
    tok = make_jwt({"sub": "1", "password": "hunter2"}, secret="secret")
    assert crack(tok, decode(tok)[0]) == "secret"
    assert keys(analyse(tok, "cookie 'a'", "http://h/")) == {"weak-secret", "no-exp", "sensitive-claims"}


def test_alg_none_issued():
    tok = make_jwt({"sub": "1", "exp": 4102444800}, alg="none")
    assert keys(analyse(tok, "body", "http://h/")) == {"alg-none-issued"}


def test_forge_none_keeps_payload():
    tok = make_jwt({"sub": "42"})
    forged = forge_none(tok, decode(tok)[0])
    assert forged.endswith(".") and decode(forged) == ({"alg": "none", "typ": "JWT"}, {"sub": "42"})


def test_tokens_found_in_cookies_and_bodies_once_per_scan():
    tok = make_jwt({"sub": "1"}, secret="secret")
    res = httpx.Response(200, headers=[("content-type", "application/json"), ("set-cookie", f"auth={tok}; Path=/")],
                         text=json.dumps({"token": tok}), request=httpx.Request("GET", "http://h/login"))
    ctx = ScanContext(client=None, config=None, payloads={})
    first = check_jwt(ctx, res)
    assert keys(first) == {"weak-secret", "no-exp"}
    assert check_jwt(ctx, res) == []  # same token: reported once


def _jwt_app(make_server, accepts_none: bool):
    token = make_jwt({"sub": "alice", "exp": 4102444800})

    def me(h):
        auth = h.headers.get("Authorization", "")
        tok = auth.removeprefix("Bearer ")
        ok = tok == token
        if accepts_none and tok.count(".") == 2:
            header = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
            ok = ok or header.get("alg", "").lower() == "none"
        h.send_response(200 if ok else 401)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>Hello alice, your orders: 3</html>" if ok else b"<html>Please log in</html>")

    base = make_server({"/me": me})
    client = WebvClient(auth=AuthConfig.from_dict({"bearer": token}))
    return ScanContext(client=client, config=ScanConfig(url=base + "/me"), payloads={})


def test_alg_none_accepted_is_critical(make_server):
    (f,) = check_jwt_none_accepted(_jwt_app(make_server, accepts_none=True))
    assert f.key == "alg-none-accepted" and f.severity == "Critical"


def test_alg_none_rejected_is_clean(make_server):
    assert check_jwt_none_accepted(_jwt_app(make_server, accepts_none=False)) == []


def test_needs_an_authenticated_jwt_session():
    ctx = ScanContext(client=WebvClient(), config=ScanConfig(url="http://127.0.0.1:9/"), payloads={})
    assert check_jwt_none_accepted(ctx) == []
