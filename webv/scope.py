"""What a scan is allowed to touch.

By default: the start URL's exact host:port, minus links that look like they
end the session or destroy data (logout, delete, ...). Users can widen it to
subdomains and narrow it further with include/exclude regexes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

DEFAULT_EXCLUDE = re.compile(
    r"log-?out|sign-?out|log_off|/exit\b|/delete|/remove|/destroy|/drop|/reset|/unsubscribe|action=(delete|remove)",
    re.IGNORECASE,
)


@dataclass
class Scope:
    start_url: str
    include: list[re.Pattern] = field(default_factory=list)
    exclude: list[re.Pattern] = field(default_factory=list)
    allow_subdomains: bool = False
    default_excludes: bool = True

    def __post_init__(self):
        parts = urlsplit(self.start_url)
        self._netloc = parts.netloc.lower()
        self._host = (parts.hostname or "").lower()

    @classmethod
    def build(cls, start_url: str, include=None, exclude=None, allow_subdomains=False,
              default_excludes=True) -> Scope:
        def compile_all(patterns):
            out = []
            for p in patterns or []:
                try:
                    out.append(re.compile(p, re.IGNORECASE))
                except re.error as e:
                    raise ValueError(f"Invalid scope regex {p!r}: {e}") from e
            return out
        return cls(start_url, compile_all(include), compile_all(exclude), allow_subdomains, default_excludes)

    def host_in_scope(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.netloc.lower() == self._netloc:
            return True
        if self.allow_subdomains:
            host = (parts.hostname or "").lower()
            return host == self._host or host.endswith("." + self._host)
        return False

    def excluded(self, url: str) -> bool:
        if self.default_excludes and DEFAULT_EXCLUDE.search(url):
            return True
        return any(p.search(url) for p in self.exclude)

    def allows(self, url: str) -> bool:
        """May the crawler fetch / the fuzzer target this URL?"""
        if not self.host_in_scope(url) or self.excluded(url):
            return False
        return not self.include or any(p.search(url) for p in self.include)
