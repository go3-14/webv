"""Machine-readable JSON report (stable schema, versioned)."""

import json

from ..findings import sort_findings
from ..knowledge_base import get_info
from ..results import ScanResult

SCHEMA_VERSION = 1


def to_json_dict(result: ScanResult, include_lessons: bool = True) -> dict:
    findings = []
    for f in sort_findings(result.findings):
        d = f.to_dict()
        if include_lessons:
            info = get_info(f.type)
            d["owasp"] = info.get("owasp_category")
            d["fix"] = info.get("fix")
        findings.append(d)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "webv", "version": result.tool_version},
        "target": result.target,
        "mode": result.mode,
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat() if result.finished_at else None,
        "duration_seconds": result.duration_seconds,
        "interrupted": result.interrupted,
        "overall_risk": result.overall_risk,
        "counts": result.counts(),
        "checks_run": result.checks_run,
        "requests": result.request_stats,
        "endpoints": result.endpoints,
        "coverage": result.coverage.to_dict() if result.coverage is not None else None,
        "warnings": result.warnings,
        "compare": None if result.diff is None else {
            "previous": result.diff.previous, "new": len(result.diff.new), "unchanged": len(result.diff.unchanged),
            "fixed": [{k: f.get(k) for k in ("fingerprint", "type", "severity", "url", "param", "key")}
                      for f in result.diff.fixed],
        },
        "findings": findings,
    }


def render_json(result: ScanResult) -> str:
    return json.dumps(to_json_dict(result), indent=2, ensure_ascii=False)
