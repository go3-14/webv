"""Open redirect check.

Sends an attacker-controlled destination in redirect-style parameters and
reports only when the server's `Location` header actually points the browser
at the attacker's host. A substring match is not enough: plenty of safe apps
redirect to `/login?next=https://evil...` — that URL *contains* the attacker
host but sends the user to the app's own login page.
"""

from urllib.parse import urljoin, urlsplit

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint, send_point

REDIRECT_PARAMS = ["redirect", "redirect_uri", "redirect_url", "url", "next", "return", "return_to",
                   "returnUrl", "goto", "redir", "destination", "target", "continue", "callback"]
ATTACKER_HOST = "evil-attacker.com"
# Browsers treat `//host` and `/\host` as absolute URLs; naive allow-lists often don't.
TEST_PAYLOADS = [f"https://{ATTACKER_HOST}/", f"//{ATTACKER_HOST}/", f"/\\{ATTACKER_HOST}/"]


def redirects_to_attacker(request_url: str, location: str) -> bool:
    if not location:
        return False
    # Normalise the way browsers do: backslashes act as slashes in the authority.
    normalised = location.strip().replace("\\", "/")
    host = (urlsplit(urljoin(request_url, normalised)).hostname or "").lower()
    return host == ATTACKER_HOST or host.endswith("." + ATTACKER_HOST)


def _finding(url: str, param: str, payload: str, location: str, transcript) -> Finding:
    return Finding(
        type="Open Redirect",
        url=url,
        param=param,
        cwe=601,
        detail=f"Server redirects to an attacker-controlled host via {param}={payload!r} (Location: {location}).",
        evidence=location,
        severity="Medium",
        confidence="High",
        transcript=transcript.as_dict() if transcript else None,
    )


def _probe(client: WebvClient, point: InjectionPoint) -> Finding | None:
    for payload in TEST_PAYLOADS:
        res, transcript = send_point(client, point, payload, capture=True, follow_redirects=False)
        if res is None or not res.is_redirect:
            continue
        location = res.headers.get("Location", "")
        if redirects_to_attacker(str(res.request.url), location):
            return _finding(point.url, point.param, payload, location, transcript)
    return None


def check_open_redirect(client: WebvClient, url: str) -> list:
    """Try the usual redirect parameter names against the target URL."""
    for param in REDIRECT_PARAMS:
        finding = _probe(client, InjectionPoint(url=url, method="get", param=param, location="query"))
        if finding:
            return [finding]
    return []


def _looks_like_redirect_param(point: InjectionPoint) -> bool:
    name = point.param.lower()
    value = point.original_value.lower()
    return (name in {p.lower() for p in REDIRECT_PARAMS}
            or value.startswith(("http://", "https://", "//"))
            or (value.startswith("/") and len(value) > 1))


def check_open_redirect_point(client: WebvClient, point: InjectionPoint) -> list:
    """Crawler-discovered params whose name or current value looks like a destination."""
    if not _looks_like_redirect_param(point):
        return []
    finding = _probe(client, point)
    return [finding] if finding else []
