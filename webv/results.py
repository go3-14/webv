"""The outcome of one scan, as handed to every reporter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .findings import Finding, Severity


@dataclass
class ScanResult:
    target: str
    mode: str
    findings: list[Finding] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    interrupted: bool = False
    tool_version: str = __version__
    report_paths: list = field(default_factory=list)
    request_stats: dict = field(default_factory=dict)
    coverage: object = None  # webv.coverage.Coverage
    diff: object = None      # webv.diff.ScanDiff when --compare was used

    @property
    def warnings(self) -> list[str]:
        return list(getattr(self.coverage, "warnings", []) or [])

    @property
    def active_findings(self) -> list[Finding]:
        """Findings not suppressed by a baseline."""
        return [f for f in self.findings if not f.suppressed]

    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in reversed(list(Severity))}
        for f in self.active_findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def overall_risk(self) -> str:
        active = self.active_findings
        return str(max(f.severity for f in active)) if active else "None"

    @property
    def duration_seconds(self) -> float | None:
        if not self.finished_at:
            return None
        return (self.finished_at - self.started_at).total_seconds()
