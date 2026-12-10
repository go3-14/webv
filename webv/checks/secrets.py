"""Secrets leaked in pages and JavaScript bundles.

Front-end code is public: anything in a page or a .js file can be read by
anyone. This check looks for high-precision credential formats (provider
prefixes and fixed lengths, not generic "password=" strings) in HTML and in
same-origin scripts. Values are always masked in the report, and no
transcript is attached, so the report itself never re-leaks the secret.
"""

from __future__ import annotations

import re
import threading
from urllib.parse import urljoin

from ..findings import Finding
from .html_utils import host_of, is_html, soup_for

MAX_SCRIPTS_FETCHED = 20
MAX_SCRIPT_BYTES = 3_000_000

# (name, regex, severity, advice)
PATTERNS = [
    ("Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", "Critical",
     "Revoke the key pair and issue a new one."),
    ("Stripe secret key", r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b", "Critical",
     "Roll the key in the Stripe dashboard; secret keys belong on the server only."),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", "Critical",
     "Revoke the token in GitHub settings."),
    ("AWS secret access key", r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}\b", "Critical",
     "Deactivate the key in IAM and rotate it."),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "High",
     "Find where the matching secret is used and rotate the key pair in IAM."),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", "High", "Revoke the token in the Slack app settings."),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}", "Medium",
     "Regenerate the webhook URL."),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", "High", "Delete and recreate the key."),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{32,}", "High", "Revoke the key in the Anthropic console."),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}", "High",
     "Revoke the key in the OpenAI dashboard."),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b", "Low",
     "Often meant to be public (e.g. Maps) — make sure it is restricted by HTTP referrer and API."),
]
_COMPILED = [(name, re.compile(rx), sev, advice) for name, rx, sev, advice in PATTERNS]


def mask(value: str) -> str:
    value = value.strip()
    if value.startswith("-----BEGIN"):
        return value
    return f"{value[:6]}…{value[-4:]}" if len(value) > 14 else f"{value[:2]}…"


def find_secrets(text: str) -> list[tuple[str, str, str, str]]:
    """[(name, masked value, severity, advice)], one per distinct value."""
    out, seen = [], set()
    for name, rx, sev, advice in _COMPILED:
        for m in rx.finditer(text):
            value = m.group(0)
            if value in seen:
                continue
            seen.add(value)
            out.append((name, mask(value), sev, advice))
    return out


class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.scripts: set[str] = set()
        self.fetched = 0


_STATE_LOCK = threading.Lock()


def _state(ctx) -> _State:
    with _STATE_LOCK:
        return ctx.cache.setdefault("secrets", _State())


def _findings(text: str, where: str, page: str) -> list[Finding]:
    return [Finding(type="Exposed Secret", url=where, key=f"{name}:{masked}", cwe=798, severity=sev,
                    confidence="High" if sev != "Low" else "Medium",
                    detail=f"{name} found in {'a script loaded by ' + page if where != page else 'the page'}: "
                           f"{masked}. {advice}",
                    evidence=masked)
            for name, masked, sev, advice in find_secrets(text)]


def check_secrets(ctx, response) -> list:
    page = str(response.url)
    ctype = response.headers.get("content-type", "").lower()
    if "javascript" in ctype or "json" in ctype:
        return _findings(response.text[:MAX_SCRIPT_BYTES], page, page)
    if not is_html(response):
        return []
    findings = _findings(response.text, page, page)
    soup = soup_for(response)
    if soup is None or ctx is None or ctx.client is None:
        return findings
    state = _state(ctx)
    for tag in soup.find_all("script", src=True):
        src = urljoin(page, tag["src"].strip())
        if host_of(src) != host_of(page):
            continue  # third-party code isn't the site owner's secret to leak
        with state.lock:
            if src in state.scripts or state.fetched >= MAX_SCRIPTS_FETCHED:
                continue
            state.scripts.add(src)
            state.fetched += 1
        res, _ = ctx.client.get(src)
        if res is not None and res.status_code == 200:
            findings += _findings(res.text[:MAX_SCRIPT_BYTES], src, page)
    return findings
