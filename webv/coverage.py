"""What a scan actually covered, and the blind spots that make "0 findings"
untrustworthy.

A clean report only means something if webv really looked: logged in,
reached the pages, found inputs to test, and wasn't blocked. This module
records that during the scan and turns the gaps into explicit warnings
(shown in the summary and every report; `--strict` makes them fatal).
"""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass, field

from bs4 import BeautifulSoup

ERROR_RATE_WARN = 0.20
SPA_TEXT_CHARS = 200


@dataclass
class Coverage:
    pages: int = 0
    forms: int = 0
    points: Counter = field(default_factory=Counter)  # by location: query/form/path/json
    fallback_points: bool = False                     # only the guessed ?q=/?id= were tested
    out_of_scope_links: int = 0
    auth: str = "none"                                # none | ok | failed
    js_rendering: bool = False
    looks_like_spa: bool = False
    checks_skipped: dict = field(default_factory=dict)  # name -> reason
    checks_failed: dict = field(default_factory=dict)   # name -> error
    requests: int = 0
    errors: int = 0
    throttled: int = 0
    warnings: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def skip(self, check: str, reason: str) -> None:
        self.checks_skipped[check] = reason

    def failed(self, check: str, error: str) -> None:
        with self._lock:
            self.checks_failed.setdefault(check, error)

    @property
    def total_points(self) -> int:
        return sum(self.points.values())

    def evaluate(self, mode: str) -> list[str]:
        """Fill and return `warnings` from what was recorded."""
        w: list[str] = []
        if self.auth == "failed":
            w.append("Authentication was configured but did not succeed — the scan ran logged-out, so pages "
                     "behind the login were not tested. Check it with `webv login-test`.")
        if mode != "fast" and self.pages <= 1:
            hint = " The start page looks like a JavaScript app — re-run with --js." \
                if self.looks_like_spa and not self.js_rendering else ""
            w.append(f"The crawl reached only {self.pages} page(s), so most of the site was not tested.{hint}")
        elif self.looks_like_spa and not self.js_rendering:
            w.append("The start page looks like a JavaScript-rendered app; links and forms built in the browser "
                     "were not seen. Re-run with --js (and/or --openapi) for full coverage.")
        if self.fallback_points and mode != "fast":
            w.append("No forms or parameters were discovered; only guessed parameters (?q=, ?id=) were tested "
                     "for injection.")
        if self.requests >= 20:
            bad = self.errors + self.throttled
            if bad / self.requests > ERROR_RATE_WARN:
                w.append(f"{bad} of {self.requests} requests failed or were rate-limited — results are incomplete. "
                         "Try --rate, a longer --timeout, or allow-listing the scanner.")
        if self.checks_failed:
            w.append("Some checks crashed and produced no results: " + ", ".join(sorted(self.checks_failed)) +
                     " (run with -v for details).")
        self.warnings = w
        return w

    def to_dict(self) -> dict:
        return {
            "pages": self.pages,
            "forms": self.forms,
            "injection_points": dict(self.points),
            "fallback_points_only": self.fallback_points,
            "out_of_scope_links": self.out_of_scope_links,
            "auth": self.auth,
            "js_rendering": self.js_rendering,
            "checks_skipped": dict(self.checks_skipped),
            "checks_failed": dict(self.checks_failed),
            "requests": self.requests,
            "errors": self.errors,
            "throttled": self.throttled,
            "warnings": list(self.warnings),
        }


def looks_like_spa(html: str) -> bool:
    """Little visible text but scripts present: probably rendered client-side."""
    if not html:
        return False
    soup = BeautifulSoup(html, "html.parser")
    has_script = soup.find("script") is not None
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    text = " ".join(soup.get_text(" ").split())
    return has_script and len(text) < SPA_TEXT_CHARS
