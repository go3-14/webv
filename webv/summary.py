"""End-of-scan summary printed to the terminal."""

import sys

from .findings import sort_findings
from .results import ScanResult

_COLOR = {"Critical": "\033[35m", "High": "\033[31m", "Medium": "\033[33m", "Low": "\033[32m", "Info": "\033[37m"}
_RESET, _BOLD, _DIM = "\033[0m", "\033[1m", "\033[2m"
MAX_LINES = 25


def print_summary(result: ScanResult, stream=None) -> None:
    stream = stream or sys.stdout
    color = hasattr(stream, "isatty") and stream.isatty()

    def c(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    findings = sort_findings(result.active_findings)
    counts = result.counts()
    out = [""]
    out.append(c(f"webv — {result.target}", _BOLD))
    risk = result.overall_risk
    duration = f" in {result.duration_seconds:.1f}s" if result.duration_seconds is not None else ""
    if result.request_stats.get("requests"):
        duration += f", {result.request_stats['requests']} requests"
    out.append(f"Overall risk: {c(risk, _COLOR.get(risk, ''))}  ({len(findings)} finding(s){duration})")
    out.append("  ".join(c(f"{sev}: {n}", _COLOR[sev]) for sev, n in counts.items()))
    suppressed = len(result.findings) - len(findings)
    if suppressed:
        out.append(c(f"{suppressed} finding(s) suppressed by baseline", _DIM))
    if result.interrupted:
        out.append(c("Scan interrupted — results are partial.", _COLOR["Medium"]))
    cov = result.coverage
    if cov is not None:
        pts = ", ".join(f"{n} {loc}" for loc, n in sorted(cov.points.items())) or "none"
        out.append(c(f"Coverage: {cov.pages} page(s), {cov.forms} form(s), injection points: {pts}"
                     + (f", auth: {cov.auth}" if cov.auth != "none" else ""), _DIM))
    if result.diff is not None:
        out.append(c(f"Compared with {result.diff.previous}: {result.diff.summary()}", _BOLD))
    for warning in result.warnings:
        out.append(c(f"⚠ {warning}", _COLOR["Medium"]))
    if findings:
        out.append("")
        def label(f) -> str:
            return f"{f.type} ({f.key})" if f.key and not f.param else f.type

        width = max(len(label(f)) for f in findings[:MAX_LINES])
        for f in findings[:MAX_LINES]:
            sev = c(f"{f.severity.value:<8}", _COLOR[f.severity.value])
            where = f.url + (f" [{f.param}]" if f.param else "")
            more = c(f" (+{len(f.also_seen_on)} more)", _DIM) if f.also_seen_on else ""
            new = c("NEW ", _BOLD) if f.diff == "new" else ""
            out.append(f"  {sev} {new}{label(f):<{width}}  {where}{more}")
        if len(findings) > MAX_LINES:
            out.append(c(f"  … and {len(findings) - MAX_LINES} more in the report", _DIM))
    if result.diff is not None and result.diff.fixed:
        out.append("")
        out.append(c(f"Fixed since {result.diff.previous}:", _COLOR["Low"]))
        for f in result.diff.fixed[:MAX_LINES]:
            out.append(f"  {f.get('severity', ''):<8} {f['type']}  {f.get('url', '')}"
                       + (f" [{f['param']}]" if f.get("param") else ""))
    if result.report_paths:
        out.append("")
        for p in result.report_paths:
            out.append(f"Report: {p}")
    print("\n".join(out), file=stream)
