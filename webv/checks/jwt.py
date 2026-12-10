"""JSON Web Token weaknesses.

Tokens are collected from Set-Cookie headers, JSON/HTML bodies and the
scan's own Authorization header, then analysed *offline*:
- alg "none" issued by the server (tokens nobody signed)
- HMAC secret found in a bundled wordlist of weak/default secrets
  (verified locally — no extra requests)
- no expiry ("exp") claim
- passwords or other secrets stored in the readable payload
An active test (`check_jwt_none_accepted`) then checks whether the server
accepts an unsigned alg=none copy of the session's own token.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import hmac
import json
import re
import threading
from functools import lru_cache
from importlib import resources

from ..findings import Finding

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_HMAC = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
SENSITIVE_CLAIMS = re.compile(r"^(password|passwd|pwd|pass|secret|client_secret|api_?key|private_?key|ssn|"
                              r"credit_?card|card_?number|cvv)$", re.IGNORECASE)
_LOCK = threading.Lock()


def b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode(token: str) -> tuple[dict, dict] | None:
    try:
        head, body, _ = token.split(".")
        header, payload = json.loads(b64url_decode(head)), json.loads(b64url_decode(body))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


@lru_cache(maxsize=1)
def weak_secrets() -> tuple[str, ...]:
    text = resources.files("webv").joinpath("data/jwt_secrets.txt").read_text(encoding="utf-8")
    return tuple(line for line in text.splitlines() if line and not line.startswith("#"))


def crack(token: str, header: dict) -> str | None:
    """The HMAC secret if it is one of the known weak ones, else None."""
    digest = _HMAC.get(str(header.get("alg", "")).upper())
    if digest is None:
        return None
    signing_input, _, sig = token.rpartition(".")
    try:
        expected = b64url_decode(sig)
    except ValueError:
        return None
    for secret in weak_secrets():
        if hmac.compare_digest(hmac.new(secret.encode(), signing_input.encode(), digest).digest(), expected):
            return secret
    return None


def forge_none(token: str, header: dict, alg: str = "none") -> str:
    """Same payload, alg set to none, signature removed."""
    _, body, _ = token.split(".")
    new_header = {**header, "alg": alg}
    return f"{b64url_encode(json.dumps(new_header, separators=(',', ':')).encode())}.{body}."


def tokens_in(response) -> list[tuple[str, str]]:
    """[(token, where)] from Set-Cookie headers and the body."""
    found = []
    for raw in response.headers.get_list("set-cookie"):
        name, _, rest = raw.partition("=")
        for tok in JWT_RE.findall(rest.split(";", 1)[0]):
            found.append((tok, f"cookie '{name.strip()}'"))
    ctype = response.headers.get("content-type", "").lower()
    if any(t in ctype for t in ("json", "html", "text/plain", "javascript")):
        for tok in JWT_RE.findall(response.text[:500_000]):
            found.append((tok, "response body"))
    return found


def analyse(token: str, where: str, url: str) -> list[Finding]:
    decoded = decode(token)
    if decoded is None:
        return []
    header, payload = decoded
    alg = str(header.get("alg", ""))
    subject = f"JWT in {where}"

    def finding(key: str, severity: str, detail: str, cwe: int, confidence: str = "High") -> Finding:
        return Finding(type="Weak JWT", url=url, key=key, severity=severity, confidence=confidence, cwe=cwe,
                       detail=f"{subject}: {detail}", evidence=f"alg={alg}, claims={sorted(payload)}", site_wide=True)

    out = []
    if alg.lower() == "none":
        out.append(finding("alg-none-issued", "High", "the server issues unsigned tokens (alg=none) — anyone can "
                           "create or edit one.", 347))
    secret = crack(token, header)
    if secret is not None:
        out.append(finding("weak-secret", "Critical", f"signed with {alg} using the weak secret '{secret}' — "
                           "anyone can forge valid tokens for any user.", 1391))
    if "exp" not in payload:
        out.append(finding("no-exp", "Low", "no expiry ('exp') claim — a stolen token works forever.", 613))
    leaked = sorted(k for k in payload if SENSITIVE_CLAIMS.match(k))
    if leaked:
        out.append(finding("sensitive-claims", "Medium", f"the payload (readable by anyone, it is only base64) "
                           f"contains {', '.join(leaked)}.", 315))
    return out


def _first_time(ctx, token: str) -> bool:
    with _LOCK:
        seen = ctx.cache.setdefault("jwt_seen", set())
        if token in seen:
            return False
        seen.add(token)
        return True


def check_jwt(ctx, response) -> list:
    url = str(response.url)
    candidates = tokens_in(response)
    if ctx is not None and ctx.client is not None:
        auth = ctx.client.client.headers.get("Authorization", "")
        candidates += [(tok, "the Authorization header") for tok in JWT_RE.findall(auth)]
    findings = []
    for token, where in candidates:
        if ctx is None or _first_time(ctx, token):
            findings += analyse(token, where, url)
    return findings


# -- active: is an unsigned copy of our own token accepted? --------------------
def _similar(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a[:20000], b[:20000]).quick_ratio()


def check_jwt_none_accepted(ctx) -> list:
    """Needs an authenticated session whose credential is a JWT (bearer header
    or cookie). Compares: real token / no token / alg=none forgery."""
    client, url = ctx.client, ctx.config.url
    if not client.authenticated:
        return []
    headers = {k: v for k, v in client.client.headers.items() if k.lower() not in ("authorization", "cookie")}
    cookies = {c.name: c.value for c in client.client.cookies.jar}
    auth = client.client.headers.get("Authorization", "")

    slot = None  # (kind, name, token)
    m = JWT_RE.search(auth)
    if m:
        slot = ("header", "Authorization", m.group(0))
    else:
        for name, value in cookies.items():
            if JWT_RE.fullmatch(value):
                slot = ("cookie", name, value)
                break
    if slot is None:
        return []
    kind, name, token = slot
    decoded = decode(token)
    if decoded is None or str(decoded[0].get("alg", "")).lower() == "none":
        return []

    def send(tok: str | None):
        h, c = dict(headers), dict(cookies)
        if kind == "header":
            if tok is not None:
                h["Authorization"] = auth.replace(token, tok)
        elif tok is None:
            c.pop(name, None)
        else:
            c[name] = tok
        return client.send_isolated("GET", url, headers=h, cookies=c)

    real, anon = send(token), send(None)
    if real is None or anon is None or real.status_code >= 400:
        return []
    if anon.status_code == real.status_code and _similar(anon.text, real.text) > 0.95:
        return []  # the page looks the same logged-out: can't tell whether the token is checked here
    for alg in ("none", "None", "NONE"):
        forged = forge_none(token, decoded[0], alg)
        res = send(forged)
        if res is not None and res.status_code == real.status_code and _similar(res.text, real.text) > 0.95:
            return [Finding(
                type="Weak JWT", url=url, key="alg-none-accepted", severity="Critical", confidence="High", cwe=347,
                site_wide=True, evidence=f"{kind} {name}: alg={alg}",
                detail=f"The server accepted an unsigned copy of the session token (alg={alg}, signature removed) "
                       f"in the {kind} '{name}' — anyone can forge a token for any user.")]
    return []
