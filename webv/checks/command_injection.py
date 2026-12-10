"""OS command injection (time-based, blind).

Appends shell separators followed by a sleep to the parameter's value and
looks for the delay — with the same baseline/confirmation logic as
time-based SQL injection, so a slow endpoint isn't reported. Deep mode only:
each candidate costs several seconds.
"""

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint
from .timing import time_based_probe

SLEEP_SECONDS = 5

TEMPLATES = [
    ";sleep {n};",
    "|sleep {n}",
    "&&sleep {n}",
    "$(sleep {n})",
    "`sleep {n}`",
    "\nsleep {n}\n",
    "';sleep {n};'",
    '";sleep {n};"',
    "&ping -n {n} 127.0.0.1&",     # Windows (ping -n N waits ~N-1 s; close enough with the 80% rule)
]


def check_command_injection_point(client: WebvClient, point: InjectionPoint) -> list:
    hit = time_based_probe(client, point, TEMPLATES, SLEEP_SECONDS, base_value=point.original_value or "")
    if hit is None:
        return []
    return [Finding(
        type="OS Command Injection", url=point.url, param=point.param, cwe=78,
        detail=(f"{point.param}={hit.payload!r} delayed the response by {hit.elapsed:.1f}s (normal "
                f"{hit.normal:.1f}s; reproduced at {hit.again:.1f}s, 0-second variant {hit.zero:.1f}s) — "
                "the value appears to be passed to a system shell."),
        evidence=hit.payload, severity="Critical", confidence="Medium", transcript=hit.transcript,
    )]
