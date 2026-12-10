"""GitHub-flavoured Markdown summary — sized for a PR comment or job summary."""

from ..findings import sort_findings
from ..knowledge_base import get_info
from ..results import ScanResult

_ICON = {"Critical": "🟣", "High": "🔴", "Medium": "🟠", "Low": "🟢", "Info": "⚪"}
MAX_DETAILED = 50


def _cell(text: str, limit: int = 160) -> str:
    text = " ".join(str(text).split()).replace("|", "\\|").replace("`", "'")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def render_markdown(result: ScanResult) -> str:
    findings = sort_findings(result.active_findings)
    counts = result.counts()
    lines = [
        f"## webv scan: `{result.target}`",
        "",
        f"**Overall risk:** {_ICON.get(result.overall_risk, '')} {result.overall_risk} · "
        f"**Mode:** {result.mode} · **webv** {result.tool_version}"
        + (f" · {result.duration_seconds:.0f}s" if result.duration_seconds is not None else ""),
        "",
        "| " + " | ".join(f"{_ICON[s]} {s}" for s in counts) + " |",
        "|" + "---|" * len(counts),
        "| " + " | ".join(str(n) for n in counts.values()) + " |",
        "",
    ]
    suppressed = len(result.findings) - len(findings)
    if suppressed:
        lines += [f"_{suppressed} finding(s) suppressed by the baseline._", ""]
    if result.interrupted:
        lines += ["> ⚠️ Scan was interrupted — results are partial.", ""]
    for warning in result.warnings:
        lines += [f"> ⚠️ **Blind spot:** {_cell(warning, 400)}", ""]
    if result.diff is not None:
        lines += [f"**Compared with previous scan:** {result.diff.summary()}", ""]
        if result.diff.fixed:
            lines += ["<details><summary>✅ Fixed since the previous scan</summary>", ""]
            lines += [f"- {f.get('severity', '')} {_cell(f['type'])} — {_cell(f.get('url', ''), 120)}"
                      + (f" (`{f['param']}`)" if f.get("param") else "") for f in result.diff.fixed]
            lines += ["", "</details>", ""]
    cov = result.coverage
    if cov is not None:
        pts = ", ".join(f"{n} {loc}" for loc, n in sorted(cov.points.items())) or "none"
        lines += [f"_Coverage: {cov.pages} page(s), {cov.forms} form(s), injection points: {pts}"
                  + (f", auth: {cov.auth}" if cov.auth != "none" else "") + "._", ""]

    if not findings:
        lines.append("✅ No findings.")
        return "\n".join(lines) + "\n"

    lines += ["| Severity | Finding | Where | Details |", "|---|---|---|---|"]
    for f in findings[:MAX_DETAILED]:
        where = f.url + (f" (`{f.param}`)" if f.param else "")
        if f.also_seen_on:
            where += f" +{len(f.also_seen_on)} more"
        new = "🆕 " if f.diff == "new" else ""
        lines.append(f"| {_ICON[f.severity.value]} {f.severity.value} | {new}{_cell(f.type)} | {_cell(where, 120)} "
                     f"| {_cell(f.detail)} |")
    if len(findings) > MAX_DETAILED:
        lines.append(f"\n_…and {len(findings) - MAX_DETAILED} more — see the full HTML/JSON report._")

    repro = [f for f in findings if f.transcript and f.transcript.get("curl")]
    if repro:
        lines += ["", "<details><summary>Reproduce</summary>", ""]
        for f in repro[:MAX_DETAILED]:
            lines += [f"**{f.type}** — {f.url}" + (f" (`{f.param}`)" if f.param else ""), "",
                      "```bash", f.transcript["curl"], "```", ""]
        lines += ["</details>"]

    lines += ["", "<details><summary>How to fix</summary>", ""]
    for ftype in dict.fromkeys(f.type for f in findings):
        info = get_info(ftype)
        if info.get("fix", "N/A") != "N/A":
            lines.append(f"- **{ftype}** ({info.get('owasp_category', '')}): {info['fix']}")
    lines += ["", "</details>"]
    return "\n".join(lines) + "\n"
