"""The single shape every check returns.

A `Finding` carries enough structure (url, param, a stable fingerprint) for
de-duplication, baseline suppression and machine-readable output formats
(JSON / SARIF), while `detail` stays the human sentence shown in the report.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from urllib.parse import urlsplit, urlunsplit


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    # str's own comparison operators would compare alphabetically, so every
    # ordering operator is overridden to compare by rank instead.
    def __lt__(self, other):
        return self.rank < Severity.parse(other).rank

    def __le__(self, other):
        return self.rank <= Severity.parse(other).rank

    def __gt__(self, other):
        return self.rank > Severity.parse(other).rank

    def __ge__(self, other):
        return self.rank >= Severity.parse(other).rank

    __hash__ = str.__hash__

    def __str__(self) -> str:
        return self.value

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        for member in cls:
            if member.value.lower() == str(value).strip().lower():
                return member
        raise ValueError(f"Unknown severity: {value!r}")


_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class Confidence(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

    def __str__(self) -> str:
        return self.value


def _strip_query(url: str) -> str:
    if not url:
        return ""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _origin(url: str) -> str:
    if not url:
        return ""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


@dataclass
class Finding:
    type: str
    severity: Severity
    confidence: Confidence
    detail: str
    url: str = ""
    param: str | None = None
    evidence: str | None = None
    transcript: dict | None = None
    cwe: int | None = None
    # Sub-identifier that distinguishes findings of one type on one endpoint
    # (header name, cookie name, file path, ...). Part of the fingerprint.
    key: str | None = None
    # Site-wide issues (a missing header, a cookie flag) fingerprint on the
    # origin rather than the page, so they collapse across every crawled page.
    site_wide: bool = False
    # Other URLs the same issue was seen on (filled by de-duplication).
    also_seen_on: list = field(default_factory=list)
    # Set when a baseline file marks this finding as accepted.
    suppressed: bool = False
    # Set by --compare: "new" or "unchanged" relative to a previous report.
    diff: str | None = None

    def __post_init__(self):
        self.severity = Severity.parse(self.severity)
        if not isinstance(self.confidence, Confidence):
            self.confidence = Confidence(str(self.confidence).capitalize())

    @property
    def fingerprint(self) -> str:
        """Stable id: same issue type at the same endpoint/param == same fingerprint,
        regardless of payload, query values or wording of `detail`."""
        scope = _origin(self.url) if self.site_wide else _strip_query(self.url)
        key = self.key if self.key is not None else ("" if (self.param or self.url) else self.detail)
        raw = "|".join([self.type, scope, self.param or "", key])
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["fingerprint"] = self.fingerprint
        return d


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse findings with identical fingerprints, keeping the first and
    recording the other URLs it was seen on."""
    merged: dict[str, Finding] = {}
    for f in findings:
        existing = merged.get(f.fingerprint)
        if existing is None:
            merged[f.fingerprint] = f
        elif f.url and f.url != existing.url and f.url not in existing.also_seen_on:
            existing.also_seen_on.append(f.url)
    return list(merged.values())


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.type, f.url))
