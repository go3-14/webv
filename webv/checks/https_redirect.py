"""Does the plain-HTTP version of an HTTPS site redirect to HTTPS?"""

from urllib.parse import urlsplit, urlunsplit

from ..findings import Finding
from ..http_client import Transcript, WebvClient


def http_counterpart(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    if parts.port not in (None, 443):
        return None  # can't guess which plain-HTTP port pairs with a custom HTTPS port
    host = parts.hostname if ":" not in parts.hostname else f"[{parts.hostname}]"
    return urlunsplit(("http", host, parts.path or "/", parts.query, ""))


def check_https_redirect(client: WebvClient, url: str) -> list:
    http_url = http_counterpart(url)
    if not http_url:
        return []
    # Plain HTTP: anyone on the path can read it, so no session credentials.
    res = client.send_isolated("GET", http_url)
    transcript = Transcript(res.request, res) if res is not None else None
    if res is None:
        return []  # nothing listening on :80 is fine
    if res.is_redirect and res.headers.get("Location", "").lower().startswith("https://"):
        return []
    if res.is_redirect:
        detail = (f"{http_url} redirects to {res.headers.get('Location')!r} instead of an https:// URL.")
    else:
        detail = (f"{http_url} answers HTTP {res.status_code} over plain HTTP instead of redirecting to HTTPS — "
                  "visitors who type the bare domain stay unencrypted.")
    return [Finding(
        type="No HTTP to HTTPS Redirect", url=http_url, site_wide=True, cwe=319, detail=detail,
        severity="Medium" if 200 <= res.status_code < 300 else "Low", confidence="High",
        transcript=transcript.as_dict() if transcript else None,
    )]
