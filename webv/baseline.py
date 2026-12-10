"""Baseline file: findings a team has reviewed and accepted.

Findings whose fingerprint is in the baseline are kept in machine-readable
reports (marked suppressed) but don't count toward --fail-on, the summary or
the HTML report — so CI only goes red for *new* issues.

    webv scan <url> --write-baseline .webv-baseline.json   # accept everything found now
    webv baseline create --from report.json                # ...or from an earlier JSON report
    webv scan <url> --baseline .webv-baseline.json --fail-on high
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from .findings import Finding
from .results import ScanResult

BASELINE_VERSION = 1
DEFAULT_BASELINE = ".webv-baseline.json"


class BaselineError(ValueError):
    pass


def _entry(fingerprint: str, ftype: str, url: str, param: str | None, severity: str, reason: str) -> dict:
    return {"fingerprint": fingerprint, "type": ftype, "url": url, "param": param,
            "severity": severity, "reason": reason}


def load_baseline(path: str | Path) -> dict[str, dict]:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BaselineError(f"Baseline file not found: {path}") from None
    except (OSError, json.JSONDecodeError) as e:
        raise BaselineError(f"Could not read baseline {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise BaselineError(f"{path} is not a webv baseline file")
    return {e["fingerprint"]: e for e in data["findings"] if isinstance(e, dict) and e.get("fingerprint")}


def apply_baseline(result: ScanResult, baseline: dict[str, dict]) -> tuple[int, int]:
    """Mark baselined findings as suppressed. Returns (suppressed, stale) counts,
    where stale = baseline entries no longer found (fixed, or not scanned)."""
    seen = set()
    for f in result.findings:
        if f.fingerprint in baseline:
            f.suppressed = True
            seen.add(f.fingerprint)
    return len(seen), len(set(baseline) - seen)


def _write(path: Path, target: str, entries: list[dict]) -> None:
    data = {
        "version": BASELINE_VERSION,
        "tool": "webv",
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target,
        "findings": sorted(entries, key=lambda e: (e["type"], e["url"] or "", e["param"] or "")),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def write_baseline_from_findings(path: str | Path, target: str, findings: list[Finding],
                                 reason: str = "accepted") -> int:
    entries = {f.fingerprint: _entry(f.fingerprint, f.type, f.url, f.param, f.severity.value, reason)
               for f in findings}
    _write(Path(path), target, list(entries.values()))
    return len(entries)


def write_baseline_from_report(path: str | Path, report_path: str | Path, reason: str = "accepted") -> int:
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise BaselineError(f"Could not read JSON report {report_path}: {e}") from e
    if not isinstance(report, dict) or "findings" not in report:
        raise BaselineError(f"{report_path} is not a webv JSON report (use --format json)")
    entries = {}
    for f in report["findings"]:
        fp = f.get("fingerprint")
        if fp:
            entries[fp] = _entry(fp, f.get("type", ""), f.get("url", ""), f.get("param"),
                                 f.get("severity", ""), reason)
    _write(Path(path), report.get("target", ""), list(entries.values()))
    logging.info("Baseline written: %s (%d finding(s))", path, len(entries))
    return len(entries)
