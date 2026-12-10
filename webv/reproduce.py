"""Build a copy-pasteable curl command that replays a request.

Every active finding carries one, so a developer can confirm the bug in
seconds and a learner can see exactly what was sent. Credentials are never
written into reports: Cookie / Authorization / API-key headers are replaced
by a placeholder the reader fills in with their own session.
"""

from __future__ import annotations

import shlex

import httpx

SENSITIVE_HEADERS = {"cookie", "authorization", "proxy-authorization"}
SENSITIVE_WORDS = ("token", "key", "auth", "secret", "session", "csrf", "xsrf", "password", "signature")
# Headers curl sets itself (or that only add noise).
SKIP_HEADERS = {"host", "content-length", "accept-encoding", "connection", "user-agent", "accept"}
MAX_BODY = 4000


def curl_command(request: httpx.Request) -> str:
    parts = ["curl", "-i", "-s"]
    if request.method != "GET":
        parts += ["-X", request.method]
    body = request.content.decode("utf-8", errors="replace") if request.content else ""
    for raw_name, raw_value in request.headers.raw:  # .raw keeps the original header-name casing
        name, value = raw_name.decode("latin-1"), raw_value.decode("latin-1")
        lname = name.lower()
        if lname in SKIP_HEADERS:
            continue
        if lname in SENSITIVE_HEADERS or any(w in lname for w in SENSITIVE_WORDS):
            value = f"<your {name}>"
        parts += ["-H", f"{name}: {value}"]
    if body:
        parts += ["--data-raw", body[:MAX_BODY]]
    parts.append(str(request.url))
    return " ".join(shlex.quote(p) for p in parts)
