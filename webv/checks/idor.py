"""Conservative IDOR heuristic.

Only runs when:
  - the scan is authenticated (client.authenticated is True), and
  - the user explicitly opted in via --enable-idor (idor.py itself does not
    enforce this — the caller in cli.py / run_scan does, so the gate is
    visible in one obvious place).

This swaps a numeric ID found in the URL/param for an adjacent value and
diffs the two *authenticated* responses. A real IDOR needs the second
response to belong to a different, unauthorized resource — this heuristic
cannot prove that on its own, so it's reported at Low confidence as
"needs manual confirmation", never as a settled finding.
"""

import re
from urllib.parse import parse_qs, urlparse

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint, send_point

_NUMERIC_RE = re.compile(r"^\d+$")


def check_idor_point(client: WebvClient, point: InjectionPoint) -> list:
    """Probe a point whose *current* value is a numeric ID: swap it for the
    adjacent ID and compare the two authenticated responses."""
    current_value = None
    if point.location == "query":
        qs = parse_qs(urlparse(point.url).query)
        current_value = (qs.get(point.param) or [None])[0]
    if not current_value or not _NUMERIC_RE.match(current_value):
        return []

    adjacent = str(int(current_value) + 1)
    res_current, _ = send_point(client, point, current_value)
    res_adjacent, _ = send_point(client, point, adjacent)
    if res_current is None or res_adjacent is None:
        return []

    if res_adjacent.status_code == 200 and res_adjacent.text != res_current.text:
        return [Finding(
            type="Potential IDOR",
            url=point.url,
            param=point.param,
            cwe=639,
            detail=(
                f"Authenticated request to {point.param}={adjacent} (adjacent to your own ID "
                f"{current_value}) returned a different HTTP 200 response. Manually confirm "
                "this is actually another user's data before treating it as confirmed."
            ),
            severity="Medium",
            confidence="Low",
        )]
    return []
