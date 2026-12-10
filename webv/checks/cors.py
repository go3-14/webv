"""CORS misconfiguration.

Sends requests with several hostile Origin values and checks whether the
server reflects them in Access-Control-Allow-Origin:

  - an arbitrary attacker origin
  - the literal `null` origin (sandboxed iframes, file:// pages)
  - prefix/suffix tricks that defeat naive allow-list matching
    (https://target.com.evil.com, https://eviltarget.com)
  - the target over plain http:// (lets a network attacker ride a trusted origin)

Reflection + Access-Control-Allow-Credentials: true means any such site can
read authenticated responses.
"""

from urllib.parse import urlsplit

from ..findings import Finding
from ..http_client import WebvClient

ATTACKER = "evil-attacker.com"


def _probe_origins(url: str) -> list[tuple[str, str]]:
    host = urlsplit(url).hostname or "target.test"
    return [
        (f"https://{ATTACKER}", "arbitrary origin"),
        ("null", "the 'null' origin"),
        (f"https://{host}.{ATTACKER}", "origin with the target as a prefix"),
        (f"https://{ATTACKER.split('.')[0]}{host}", "origin with the target as a suffix"),
        (f"http://{host}", "the target's own origin over plain HTTP"),
    ]


def check_cors(client: WebvClient, url: str) -> list:
    accepted = []
    with_credentials = False
    transcript_dict = None
    scheme = urlsplit(url).scheme

    for origin, label in _probe_origins(url):
        if origin == f"http://{urlsplit(url).hostname}" and scheme == "http":
            continue  # that's simply the site's own origin
        res, transcript = client.get(url, headers={"Origin": origin}, capture=True)
        if res is None:
            continue
        acao = res.headers.get("Access-Control-Allow-Origin", "")
        acac = res.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

        if acao == "*":
            return [Finding(
                type="CORS Misconfiguration", url=url, key="wildcard", cwe=942,
                detail="Wildcard Access-Control-Allow-Origin (*) — any site can read responses "
                       "(browsers withhold cookies, so this matters for data that's public-by-IP or token-free).",
                severity="Medium", confidence="High",
                transcript=transcript.as_dict() if transcript else None,
            )]
        if acao == origin:
            accepted.append(label)
            with_credentials = with_credentials or acac
            transcript_dict = transcript_dict or (transcript.as_dict() if transcript else None)

    if not accepted:
        return []
    only_http_self = accepted == ["the target's own origin over plain HTTP"]
    if with_credentials:
        severity = "Medium" if only_http_self else "High"
    else:
        severity = "Low" if only_http_self else "Medium"
    creds = " AND allows credentials — authenticated responses can be read cross-site" if with_credentials else ""
    return [Finding(
        type="CORS Misconfiguration", url=url, key="reflection", cwe=942,
        detail=f"Server trusts {', '.join(accepted)} in Access-Control-Allow-Origin{creds}.",
        severity=severity, confidence="High", transcript=transcript_dict,
    )]
