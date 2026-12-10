"""Shared time-based (blind) injection probing.

Slow or jittery endpoints are the classic false positive, so every probe:
  1. measures normal latency (two requests with the unmodified value),
  2. requires the sleep payload to exceed the slowest normal response by
     80% of the sleep time,
  3. confirms: the zero-second variant must be fast and the sleep payload
     slow again.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from ..http_client import WebvClient
from ..params import InjectionPoint, send_point


@dataclass
class TimingHit:
    payload: str
    elapsed: float
    normal: float
    zero: float
    again: float
    transcript: dict | None


def _timed(client: WebvClient, point: InjectionPoint, value: str, capture: bool = False):
    start = time.monotonic()
    res, transcript = send_point(client, point, value, capture=capture)
    return res, transcript, time.monotonic() - start


def time_based_probe(client: WebvClient, point: InjectionPoint, templates: list[str], seconds: int,
                     base_value: str | None = None) -> TimingHit | None:
    """templates contain {n}; each is appended to the parameter's current value."""
    base_value = base_value if base_value is not None else (point.original_value or "1")
    baseline = []
    for _ in range(2):
        res, _, elapsed = _timed(client, point, base_value)
        if res is None:
            return None
        baseline.append(elapsed)
    slowest_normal = max(baseline)
    needed = slowest_normal + 0.8 * seconds

    for template in templates:
        payload = base_value + template.format(n=seconds)
        res, transcript, elapsed = _timed(client, point, payload, capture=True)
        if res is None or elapsed < needed:
            continue
        _, _, zero = _timed(client, point, base_value + template.format(n=0))
        _, _, again = _timed(client, point, payload)
        if zero < slowest_normal + 0.5 * seconds and again >= needed:
            return TimingHit(payload, elapsed, slowest_normal, zero, again,
                             transcript.as_dict() if transcript else None)
    return None
