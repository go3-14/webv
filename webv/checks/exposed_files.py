"""Probe for commonly-exposed sensitive files and directory listings.

Read-only (GET only) and limited to a curated list — reconnaissance, not a
path brute-forcer.

False-positive control matters a lot here: single-page apps and many
frameworks answer *every* path with HTTP 200 and the same HTML shell
("soft 404"). So each hit must (1) differ from the response to a random path
that certainly doesn't exist, and (2) match a content signature for that
file type — a status code alone is never enough.
"""

import difflib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from ..findings import Finding
from ..http_client import WebvClient

_HTMLISH = re.compile(rb"<\s*(!doctype|html|head|body|div|script)\b", re.IGNORECASE)


def _not_html(body: bytes) -> bool:
    return not _HTMLISH.search(body[:2048])


def _text(body: bytes) -> str:
    return body[:8192].decode("utf-8", "replace")


def _regex(pattern: str, flags=re.MULTILINE, min_matches: int = 1) -> Callable[[bytes], bool]:
    rx = re.compile(pattern, flags)
    return lambda body: _not_html(body) and len(rx.findall(_text(body))) >= min_matches


def _magic(prefix: bytes) -> Callable[[bytes], bool]:
    return lambda body: body.startswith(prefix)


@dataclass(frozen=True)
class SensitivePath:
    path: str
    matches: Callable[[bytes], bool]
    severity: str = "High"
    what: str = ""


SENSITIVE_PATHS = [
    SensitivePath(".git/config", _regex(r"^\[core\]"), what="Git repository config (source code can be downloaded)"),
    SensitivePath(".git/HEAD", _regex(r"^ref: refs/"), what="Git HEAD (source code can be downloaded)"),
    SensitivePath(".env", _regex(r"^[A-Z][A-Z0-9_]*\s*=", min_matches=2), what="Environment file (secrets)"),
    SensitivePath(".DS_Store", _magic(b"\x00\x00\x00\x01Bud1"), severity="Low", what="macOS folder metadata (leaks file names)"),
    SensitivePath("backup.zip", _magic(b"PK\x03\x04"), what="Backup archive"),
    SensitivePath("backup.sql", _regex(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump)", re.IGNORECASE),
                  what="Database dump"),
    SensitivePath("wp-config.php.bak", _regex(r"(DB_PASSWORD|DB_NAME|define\s*\()"), what="WordPress config backup"),
    SensitivePath(".htpasswd", _regex(r"^[\w.-]+:\S{8,}$"), what="Apache password file"),
    SensitivePath("config.php.bak", _regex(r"<\?php"), what="PHP config backup (source disclosure)"),
]

_DIR_LISTING_RE = re.compile(r"<title>\s*(Index of /|Directory listing for /)", re.IGNORECASE)


class SoftNotFound:
    """Fingerprint of how the server answers a path that doesn't exist."""

    def __init__(self, client: WebvClient, base: str):
        self.status = None
        self.body = b""
        res, _ = client.get(f"{base}/webv-{secrets.token_hex(6)}.txt")
        if res is not None:
            self.status = res.status_code
            self.body = res.content[:8192]

    def looks_like(self, status: int, body: bytes) -> bool:
        if self.status != status:
            return False
        a, b = self.body, body[:8192]
        if a == b:
            return True
        if not a or not b:
            return False
        if abs(len(a) - len(b)) > 0.2 * max(len(a), len(b)):
            return False
        return difflib.SequenceMatcher(None, a, b).quick_ratio() > 0.9


def check_exposed_files(client: WebvClient, base_url: str, paths: list[SensitivePath] | None = None) -> list:
    findings = []
    base = base_url.rstrip("/")
    soft404 = SoftNotFound(client, base)

    for entry in paths or SENSITIVE_PATHS:
        url = f"{base}/{entry.path}"
        res, transcript = client.get(url, capture=True)
        if res is None or res.status_code != 200:
            continue
        body = res.content
        if soft404.looks_like(res.status_code, body):
            continue
        if not entry.matches(body):
            continue
        findings.append(Finding(
            type="Exposed Sensitive File",
            url=url,
            key=entry.path,
            cwe=538,
            detail=f"Publicly reachable: /{entry.path} — {entry.what} (HTTP 200, content matches the file type)",
            severity=entry.severity,
            confidence="High",
            transcript=transcript.as_dict() if transcript else None,
        ))

    res, _ = client.get(base + "/")
    if res is not None and _DIR_LISTING_RE.search(res.text[:4000]):
        findings.append(Finding(
            type="Directory Listing",
            url=base + "/",
            cwe=548,
            detail="Root path returns a browsable directory index.",
            severity="Low",
            confidence="High",
        ))

    return findings
