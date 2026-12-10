"""HTML report generation, now via Jinja2 (autoescape=True) instead of raw
f-strings. Autoescaping is load-bearing here: several findings embed
attacker-controlled strings (XSS/SQLi payloads, exposed file paths) that must
never render as live HTML in the report itself.
"""

from datetime import datetime, timezone

from jinja2 import Environment

from ..findings import sort_findings
from ..knowledge_base import get_info
from ..results import ScanResult

_ENV = Environment(autoescape=True)

_TEMPLATE = _ENV.from_string("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>webv report — {{ url }}</title>
<style>
:root { --bg:#0f172a; --panel:#1e293b; --line:#334155; --text:#e2e8f0; --muted:#94a3b8;
        --critical:#a21caf; --high:#ef4444; --medium:#f59e0b; --low:#22c55e; --info:#64748b; }
* { box-sizing: border-box; }
body { font-family: system-ui, 'Segoe UI', sans-serif; background: var(--bg); color: var(--text); margin: 0; }
a { color: #60a5fa; }
.header { background: var(--panel); padding: 20px; border-bottom: 2px solid var(--line); }
.header .inner, .container { max-width: 1040px; margin: 0 auto; }
.container { padding: 20px; }
.meta { color: var(--muted); font-size: .9em; display: flex; flex-wrap: wrap; gap: 6px 18px; }
.banner { background: #78350f; padding: 10px 14px; border-radius: 8px; margin-top: 12px; }
.summary { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 16px 0; }
.box { padding: 14px; border-radius: 10px; text-align: center; font-weight: bold; background: var(--panel);
       border-top: 4px solid var(--info); cursor: pointer; user-select: none; }
.box .n { font-size: 1.8em; display: block; }
.box.off { opacity: .35; }
.box.critical { border-color: var(--critical); } .box.high { border-color: var(--high); }
.box.medium { border-color: var(--medium); } .box.low { border-color: var(--low); }
.toolbar { display: flex; gap: 10px; align-items: center; margin: 8px 0 4px; }
.toolbar input { flex: 1; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--line);
                 background: var(--panel); color: var(--text); }
.card { background: var(--panel); padding: 14px 16px; margin: 12px 0; border-radius: 10px;
        border-left: 4px solid var(--info); }
.card.critical { border-left-color: var(--critical); } .card.high { border-left-color: var(--high); }
.card.medium { border-left-color: var(--medium); } .card.low { border-left-color: var(--low); }
.card h3 { margin: 0 0 6px; font-size: 1.05em; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.badge { padding: 2px 9px; border-radius: 5px; font-weight: bold; font-size: .8em; color: #fff; }
.badge.critical { background: var(--critical); } .badge.high { background: var(--high); }
.badge.medium { background: var(--medium); color: #000; } .badge.low { background: var(--low); color: #000; }
.badge.info, .badge.none { background: var(--info); }
.tag { background: var(--line); color: #cbd5e1; padding: 2px 8px; border-radius: 12px; font-size: .75em; }
.where { font-family: ui-monospace, monospace; font-size: .85em; color: #cbd5e1; word-break: break-all; }
.learn { background: var(--bg); border-radius: 8px; padding: 10px 14px; margin-top: 10px; font-size: .92em; }
details { margin-top: 8px; } summary { cursor: pointer; color: var(--muted); }
pre { background: var(--bg); padding: 10px; border-radius: 6px; overflow-x: auto; font-size: .8em;
      white-space: pre-wrap; word-break: break-all; }
code { background: var(--bg); padding: 1px 5px; border-radius: 4px; word-break: break-all; }
.legend { font-size: .85em; color: var(--muted); }
.empty { text-align: center; padding: 30px; }
@media print { .toolbar, .box { cursor: default; } details { display: block; } }
</style>
</head>
<body>
<div class="header"><div class="inner">
    <h1 style="margin:0 0 6px">webv report</h1>
    <div class="meta">
        <span><b>Target:</b> <code>{{ url }}</code></span>
        <span><b>Mode:</b> {{ mode }}</span>
        <span><b>Overall risk:</b> <span class="badge {{ risk|lower }}">{{ risk }}</span></span>
        <span><b>Generated:</b> {{ generated_at }}</span>
        {% if duration %}<span><b>Duration:</b> {{ duration }}</span>{% endif %}
        {% if requests %}<span><b>Requests:</b> {{ requests }}</span>{% endif %}
        <span><b>webv</b> {{ version }}</span>
    </div>
    {% if interrupted %}<div class="banner">&#9888; The scan was interrupted — this report is partial.</div>{% endif %}
    {% for w in warnings %}<div class="banner">&#9888; <b>Blind spot:</b> {{ w }}</div>{% endfor %}
    {% if diff %}<p><b>Compared with {{ diff.previous }}:</b> {{ diff.summary() }}</p>{% endif %}
</div></div>
<div class="container">
<div class="summary">
    {% for sev, n in counts.items() %}
    <div class="box {{ sev|lower }}" data-sev="{{ sev|lower }}" title="Click to show/hide {{ sev }} findings">
        <span class="n">{{ n }}</span>{{ sev }}</div>
    {% endfor %}
</div>
<p class="legend">
    Severity = how bad it is if exploited. Confidence = how sure webv is (High = directly confirmed, Medium = strong
    signal worth double-checking, Low = heuristic that needs manual confirmation).
    {% if suppressed_count %}<br>{{ suppressed_count }} accepted finding(s) hidden by the baseline.{% endif %}
</p>

<h2>Findings</h2>
{% if not vulns %}
<div class="card empty">&#10003; No vulnerabilities detected.</div>
{% else %}
<div class="toolbar"><input id="q" type="search" placeholder="Filter findings (type, URL, parameter, text)…"></div>
{% for v in vulns %}
<div class="card {{ v.severity|lower }}" data-sev="{{ v.severity|lower }}">
    <h3>{{ v.type }}{% if v.key and not v.param %} <span class="tag">{{ v.key }}</span>{% endif %}
        <span class="badge {{ v.severity|lower }}">{{ v.severity }}</span>
        <span class="tag">confidence: {{ v.confidence }}</span>
        {% if v.diff == "new" %}<span class="badge high">NEW</span>{% endif %}
        {% if v.info.owasp_category != "N/A" %}<span class="tag">{{ v.info.owasp_category }}</span>{% endif %}
        {% if v.cwe %}<a class="tag" href="https://cwe.mitre.org/data/definitions/{{ v.cwe }}.html"
            target="_blank" rel="noopener noreferrer">CWE-{{ v.cwe }}</a>{% endif %}
    </h3>
    {% if v.url %}<div class="where">{{ v.url }}{% if v.param %} &middot; parameter <b>{{ v.param }}</b>{% endif %}</div>{% endif %}
    <p>{{ v.detail }}</p>
    {% if v.also_seen_on %}
    <details><summary>Also seen on {{ v.also_seen_on|length }} other page(s)</summary>
        <ul>{% for u in v.also_seen_on %}<li class="where">{{ u }}</li>{% endfor %}</ul>
    </details>
    {% endif %}
    {% if v.info.description != "N/A" %}
    <div class="learn">
        <p><b>What it is:</b> {{ v.info.description }}</p>
        <p><b>Why it matters:</b> {{ v.info.risk }}</p>
        <p><b>How to fix:</b> {{ v.info.fix }}</p>
        <p><b>How webv detected it:</b> {{ v.info.how_detected }}</p>
        <p><b>Practice it legally:</b> {{ v.info.practice_target }}</p>
    </div>
    {% endif %}
    {% if v.transcript and v.transcript.curl %}
    <details><summary>Reproduce it yourself (curl)</summary>
<pre>{{ v.transcript.curl }}</pre>
    </details>
    {% endif %}
    {% if v.transcript %}
    <details><summary>Request / response</summary>
<pre>{{ v.transcript.method }} {{ v.transcript.url }}
HTTP {{ v.transcript.status_code }}

{{ v.transcript.response_snippet }}</pre>
    </details>
    {% endif %}
    <div class="legend">fingerprint {{ v.fingerprint }}</div>
</div>
{% endfor %}
{% endif %}

{% if diff and diff.fixed %}
<h2>Fixed since the previous scan</h2>
<div class="card low"><ul>{% for f in diff.fixed %}<li><b>{{ f.type }}</b>{% if f.key and not f.param %} ({{ f.key }}){% endif %}
    &middot; <span class="where">{{ f.url }}{% if f.param %} [{{ f.param }}]{% endif %}</span> &middot; was {{ f.severity }}</li>{% endfor %}</ul></div>
{% endif %}
{% if coverage %}
<h2>Coverage</h2>
<div class="card">
    <p class="legend">What webv actually tested. A clean report only means something if this looks complete.</p>
    <ul>
        <li>Pages crawled: <b>{{ coverage.pages }}</b>, forms found: <b>{{ coverage.forms }}</b>
            {% if coverage.out_of_scope_links %}({{ coverage.out_of_scope_links }} link(s) out of scope or excluded){% endif %}</li>
        <li>Injection points tested:
            {% for loc, n in coverage.injection_points.items() %}<b>{{ n }}</b> {{ loc }}{% if not loop.last %}, {% endif %}{% else %}none{% endfor %}
            {% if coverage.fallback_points_only %}(guessed parameters only){% endif %}</li>
        <li>Authentication: <b>{{ coverage.auth }}</b> &middot; JavaScript rendering: <b>{{ "on" if coverage.js_rendering else "off" }}</b></li>
        <li>Requests: {{ coverage.requests }} ({{ coverage.errors }} failed, {{ coverage.throttled }} rate-limited)</li>
        {% for name, why in coverage.checks_skipped.items() %}<li>Skipped <b>{{ name }}</b>: {{ why }}</li>{% endfor %}
        {% for name, err in coverage.checks_failed.items() %}<li>Check <b>{{ name }}</b> crashed: {{ err }}</li>{% endfor %}
    </ul>
</div>
{% endif %}
{% if endpoints %}
<details><summary><b>Discovered endpoints ({{ endpoints|length }})</b></summary>
<ul>{% for ep in endpoints %}<li class="where">{{ ep }}</li>{% endfor %}</ul>
</details>
{% endif %}
{% if checks_run %}<p class="legend">Checks run: {{ checks_run|join(", ") }}</p>{% endif %}
</div>
<script>
(function () {
  var hidden = {}, q = document.getElementById('q');
  function apply() {
    var term = q ? q.value.toLowerCase() : '';
    document.querySelectorAll('.card[data-sev]').forEach(function (c) {
      var show = !hidden[c.dataset.sev] && (!term || c.textContent.toLowerCase().indexOf(term) !== -1);
      c.style.display = show ? '' : 'none';
    });
  }
  document.querySelectorAll('.box[data-sev]').forEach(function (b) {
    b.addEventListener('click', function () {
      hidden[b.dataset.sev] = !hidden[b.dataset.sev];
      b.classList.toggle('off', !!hidden[b.dataset.sev]);
      apply();
    });
  });
  if (q) q.addEventListener('input', apply);
})();
</script>
</body>
</html>
""")


def render_html(result: ScanResult) -> str:
    findings = sort_findings(result.active_findings)
    duration = result.duration_seconds
    return _TEMPLATE.render(
        url=result.target,
        mode=result.mode.upper(),
        generated_at=(result.finished_at or datetime.now(timezone.utc)).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        risk=result.overall_risk,
        counts=result.counts(),
        endpoints=result.endpoints,
        vulns=[{**f.to_dict(), "info": get_info(f.type)} for f in findings],
        suppressed_count=len(result.findings) - len(findings),
        version=result.tool_version,
        interrupted=result.interrupted,
        duration=f"{duration:.1f}s" if duration is not None else None,
        requests=result.request_stats.get("requests"),
        checks_run=result.checks_run,
        warnings=result.warnings,
        diff=result.diff,
        coverage=result.coverage.to_dict() if result.coverage is not None else None,
    )
