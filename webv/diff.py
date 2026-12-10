"""Compare two scans: what's new, what's fixed, what's unchanged.

Findings are matched by fingerprint (type + endpoint + parameter/key), the
same id baselines use, so wording or payload changes don't count as new.
Used by `webv diff old.json new.json` and `webv scan --compare old.json`.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .findings import Severity


class DiffError(ValueError):
    pass


@dataclass
class ScanDiff:
    new: list[dict] = field(default_factory=list)
    fixed: list[dict] = field(default_factory=list)
    unchanged: list[dict] = field(default_factory=list)
    previous: str = ""   # path of the older report

    def summary(self) -> str:
        return f"{len(self.new)} new, {len(self.fixed)} fixed, {len(self.unchanged)} unchanged"


def load_report(path: str | Path) -> dict:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise DiffError(f"Report not found: {path}") from None
    except (OSError, ValueError) as e:
        raise DiffError(f"Could not read {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise DiffError(f"{path} is not a webv JSON report (scan with --format json)")
    return data


def _active(findings: list[dict]) -> dict[str, dict]:
    return {f["fingerprint"]: f for f in findings if f.get("fingerprint") and not f.get("suppressed")}


def diff_reports(old: dict, new: dict, previous: str = "") -> ScanDiff:
    before, after = _active(old["findings"]), _active(new["findings"])
    return ScanDiff(
        new=[f for fp, f in after.items() if fp not in before],
        fixed=[f for fp, f in before.items() if fp not in after],
        unchanged=[f for fp, f in after.items() if fp in before],
        previous=previous,
    )


def apply_compare(result, previous_path: str) -> ScanDiff:
    """Mark each finding of a fresh ScanResult as new/unchanged against an older
    JSON report and remember what was fixed."""
    old = load_report(previous_path)
    before = _active(old["findings"])
    for f in result.findings:
        if not f.suppressed:
            f.diff = "unchanged" if f.fingerprint in before else "new"
    current = {f.fingerprint for f in result.findings if not f.suppressed}
    d = ScanDiff(new=[f.to_dict() for f in result.findings if f.diff == "new"],
                 fixed=[f for fp, f in before.items() if fp not in current],
                 unchanged=[f.to_dict() for f in result.findings if f.diff == "unchanged"],
                 previous=str(previous_path))
    result.diff = d
    return d


def print_diff(d: ScanDiff, stream=None) -> None:
    stream = stream or sys.stdout

    def line(f: dict) -> str:
        where = (f.get("url") or "") + (f" [{f['param']}]" if f.get("param") else "")
        label = f["type"] + (f" ({f['key']})" if f.get("key") and not f.get("param") else "")
        return f"  {f.get('severity', ''):<8} {label}  {where}"

    print(f"Compared with {d.previous}: {d.summary()}", file=stream)
    for title, items in (("New", d.new), ("Fixed", d.fixed)):
        if items:
            print(f"\n{title}:", file=stream)
            for f in sorted(items, key=lambda f: -Severity.parse(f.get("severity", "Info")).rank):
                print(line(f), file=stream)


def new_at_or_above(d: ScanDiff, threshold: str) -> list[dict]:
    if threshold == "none":
        return []
    limit = Severity.parse(threshold)
    return [f for f in d.new if Severity.parse(f.get("severity", "Info")) >= limit]
