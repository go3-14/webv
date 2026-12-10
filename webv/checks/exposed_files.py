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


def _contains(pattern: str, flags=re.IGNORECASE) -> Callable[[bytes], bool]:
    """Signature that may legitimately appear inside an HTML page (phpinfo, server-status)."""
    rx = re.compile(pattern, flags)
    return lambda body: bool(rx.search(_text(body)))


def _magic(prefix: bytes) -> Callable[[bytes], bool]:
    return lambda body: body.startswith(prefix)


@dataclass(frozen=True)
class SensitivePath:
    path: str
    matches: Callable[[bytes], bool]
    severity: str = "High"
    what: str = ""


_ENV = _regex(r"^[A-Z][A-Z0-9_]*\s*=", min_matches=2)

SENSITIVE_PATHS = [
    # Source control
    SensitivePath(".git/config", _regex(r"^\[core\]"), what="Git repository config (source code can be downloaded)"),
    SensitivePath(".git/HEAD", _regex(r"^ref: refs/"), what="Git HEAD (source code can be downloaded)"),
    SensitivePath(".git/index", _magic(b"DIRC"), what="Git index (lists every file in the repository)"),
    SensitivePath(".svn/wc.db", _magic(b"SQLite format 3\x00"), what="Subversion working copy database"),
    SensitivePath(".hg/requires", _regex(r"^(revlogv1|store|fncache|dotencode)$"), what="Mercurial repository"),
    # Secrets / configuration
    SensitivePath(".env", _ENV, what="Environment file (secrets)"),
    SensitivePath(".env.local", _ENV, what="Environment file (secrets)"),
    SensitivePath(".env.production", _ENV, what="Environment file (secrets)"),
    SensitivePath(".env.backup", _ENV, what="Environment file backup (secrets)"),
    SensitivePath(".npmrc", _regex(r"_authToken\s*="), what="npm credentials"),
    SensitivePath(".aws/credentials", _regex(r"^aws_access_key_id\s*=", re.MULTILINE | re.IGNORECASE),
                  severity="Critical", what="AWS access keys"),
    SensitivePath("id_rsa", _contains(r"-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"), severity="Critical",
                  what="SSH private key"),
    SensitivePath("wp-config.php.bak", _regex(r"(DB_PASSWORD|DB_NAME|define\s*\()"), what="WordPress config backup"),
    SensitivePath("wp-config.php~", _regex(r"(DB_PASSWORD|DB_NAME|define\s*\()"), what="WordPress config backup"),
    SensitivePath("config.php.bak", _regex(r"<\?php"), what="PHP config backup (source disclosure)"),
    SensitivePath("config/database.yml", _regex(r"^\s*(adapter|password)\s*:", min_matches=2),
                  what="Rails database config"),
    SensitivePath("web.config", _contains(r"<configuration[\s>]"), severity="Medium", what="IIS/ASP.NET config"),
    SensitivePath("docker-compose.yml", _regex(r"^services\s*:"), severity="Medium",
                  what="Docker Compose file (service layout, often credentials)"),
    SensitivePath(".htpasswd", _regex(r"^[\w.-]+:\S{8,}$"), what="Apache password file"),
    # Backups / dumps
    SensitivePath("backup.zip", _magic(b"PK\x03\x04"), what="Backup archive"),
    SensitivePath("backup.tar.gz", _magic(b"\x1f\x8b"), what="Backup archive"),
    SensitivePath("backup.sql", _regex(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump)", re.IGNORECASE),
                  what="Database dump"),
    SensitivePath("dump.sql", _regex(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump)", re.IGNORECASE),
                  what="Database dump"),
    # Diagnostics / admin endpoints
    SensitivePath("phpinfo.php", _contains(r"<title>phpinfo\(\)</title>|PHP Version \d"), severity="Medium",
                  what="phpinfo() page (full server configuration)"),
    SensitivePath("info.php", _contains(r"<title>phpinfo\(\)</title>"), severity="Medium",
                  what="phpinfo() page (full server configuration)"),
    SensitivePath("server-status", _contains(r"Apache Server Status for"), severity="Medium",
                  what="Apache mod_status (live requests, client IPs, URLs)"),
    SensitivePath("server-info", _contains(r"Apache Server Information"), severity="Medium",
                  what="Apache mod_info (full server configuration)"),
    SensitivePath("actuator/env", _contains(r'"(propertySources|activeProfiles)"'), what="Spring Boot actuator env"),
    SensitivePath("actuator/heapdump", _magic(b"JAVA PROFILE"), severity="Critical",
                  what="Spring Boot heap dump (memory contents, secrets)"),
    SensitivePath("actuator", _contains(r'"_links"\s*:'), severity="Low", what="Spring Boot actuator index"),
    # Metadata / API descriptions
    SensitivePath(".DS_Store", _magic(b"\x00\x00\x00\x01Bud1"), severity="Low", what="macOS folder metadata (leaks file names)"),
    SensitivePath(".idea/workspace.xml", _contains(r"<project version="), severity="Low", what="JetBrains IDE workspace"),
    SensitivePath("swagger.json", _contains(r'"(swagger|openapi)"\s*:'), severity="Info", what="API specification"),
    SensitivePath("openapi.json", _contains(r'"openapi"\s*:'), severity="Info", what="API specification"),
    SensitivePath("v3/api-docs", _contains(r'"openapi"\s*:'), severity="Info", what="API specification"),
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
        if transcript:
            # The file itself is the leak (.env, keys, dumps): copying it into
            # the report would leak it again. The curl command reproduces it.
            transcript.response_snippet = "(response body not stored: it may contain secrets)"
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
