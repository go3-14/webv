"""RFC 9116 security.txt: tells researchers how to report a vulnerability."""

import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from ..findings import Finding
from ..http_client import WebvClient

_CONTACT_RE = re.compile(r"^\s*Contact\s*:", re.IGNORECASE | re.MULTILINE)
_EXPIRES_RE = re.compile(r"^\s*Expires\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


def check_security_txt(client: WebvClient, url: str) -> list:
    parts = urlsplit(url)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    for path in ("/.well-known/security.txt", "/security.txt"):
        res, _ = client.get(origin + path)
        if res is None or res.status_code != 200 or "html" in res.headers.get("content-type", "").lower():
            continue
        if not _CONTACT_RE.search(res.text[:20_000]):
            continue
        m = _EXPIRES_RE.search(res.text)
        if m:
            try:
                expires = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                if expires < datetime.now(timezone.utc):
                    return [Finding(
                        type="Missing security.txt", url=origin + path, key="expired", site_wide=True,
                        detail=f"security.txt expired on {m.group(1)} — researchers may treat it as stale.",
                        severity="Info", confidence="High")]
            except ValueError:
                pass
        return []
    return [Finding(
        type="Missing security.txt", url=origin + "/.well-known/security.txt", key="missing", site_wide=True,
        detail="No /.well-known/security.txt — security researchers have no published way to report issues to you.",
        severity="Info", confidence="High",
    )]
