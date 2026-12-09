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

from ..findings import Finding
import re
from urllib.parse import parse_qs, urlparse

from ..http_client import WebvClient
from ..params import InjectionPoint

_NUMERIC_RE = re.compile(r"^\d+$")


def check_idor_point(client: WebvClient, point: InjectionPoint) -> list:
    """Probe a point whose *current* value is a numeric ID (from the query
    string, or a form field's default value)."""
    current_value = None
    if point.location == "query":
        qs = parse_qs(urlparse(point.url).query)
        current_value = (qs.get(point.param) or [None])[0]
    if not current_value or not _NUMERIC_RE.match(current_value):
        return []
    other = {f: "1" for f in point.other_fields}
    return check_idor_value(client, point.url, point.method, point.param, current_value, other)


def check_idor_value(client: WebvClient, url: str, method: str, param: str,
                      current_value: str, other_fields: dict | None = None) -> list:
    if not current_value.isdigit():
        return []

    adjacent = str(int(current_value) + 1)
    other_fields = other_fields or {}

    def fetch(value):
        if method == "get":
            return client.get(url, params={**other_fields, param: value})
        data = dict(other_fields)
        data[param] = value
        return client.post(url, data=data)

    res_current, _ = fetch(current_value)
    res_adjacent, _ = fetch(adjacent)
    if res_current is None or res_adjacent is None:
        return []

    if res_adjacent.status_code == 200 and res_adjacent.text != res_current.text:
        return [Finding(
            type="Potential IDOR",
            url=url,
            param=param,
            cwe=639,
            detail=(
                f"Authenticated request to {param}={adjacent} (adjacent to your own ID "
                f"{current_value}) returned a different HTTP 200 response. Manually confirm "
                "this is actually another user's data before treating it as confirmed."
            ),
            severity="Medium",
            confidence="Low",
        )]
    return []
