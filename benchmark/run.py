#!/usr/bin/env python3
"""webv accuracy benchmark.

Scans known-vulnerable targets (and one known-clean control) with the real
`webv` CLI and checks the JSON report against benchmark/targets.toml:

- recall:          every expected finding was reported
- false positives: nothing matched a must_not rule / exceeded max_severity
- blind spots:     the scan reported no coverage warnings

    python benchmark/run.py                 # lab + clean (no Docker needed)
    python benchmark/run.py --all           # + Docker targets (start them first:
                                            #   docker compose -f benchmark/docker-compose.yml up -d)
    python benchmark/run.py juice-shop      # selected targets

Exits 1 if any target misses an expected finding, has a false positive or a
blind spot; 2 on setup errors. Reports land in benchmark/out/.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

import httpx

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
SEVERITY = ["Info", "Low", "Medium", "High", "Critical"]
CLEAN_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


# -- local targets -----------------------------------------------------------
class _CleanHandler(http.server.SimpleHTTPRequestHandler):
    server_version = "static"
    sys_version = ""

    def end_headers(self):
        for name, value in CLEAN_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def log_message(self, *args):
        pass


def _serve(server: http.server.HTTPServer) -> int:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def start_clean() -> int:
    handler = functools.partial(_CleanHandler, directory=str(HERE / "clean"))
    return _serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler))


def start_lab() -> int:
    from webv.lab import make_lab_server
    return _serve(make_lab_server(0))


def lab_target(port: int) -> dict:
    from webv.js_crawler import playwright_available
    from webv.lab import CHALLENGES
    js = playwright_available()
    return {
        "description": "webv practice lab (every challenge, plus /safe/ twins as false-positive guards)"
                       + ("" if js else " — without --js: install playwright for the browser-only challenges"),
        "url": f"http://127.0.0.1:{port}/",
        "args": ["--deep"] + (["--js"] if js else []),
        "must": [{"type": c.finding, "param": f"^{c.param}$" if c.param else None, "id": c.id}
                 for c in CHALLENGES if js or not c.needs_js],
        "must_not": [{"type": ".*", "url": "/safe/", "regex_type": True}],
    }


# -- Docker targets ----------------------------------------------------------
def wait_for(url: str, timeout: float = 180) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=5).status_code < 500:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(3)
    return False


def setup_dvwa(base: str) -> None:
    """Create DVWA's database (its own setup page) so the app is usable."""
    with httpx.Client(base_url=base, follow_redirects=True, timeout=30) as c:
        page = c.get("/setup.php").text
        token = re.search(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)", page)
        data = {"create_db": "Create / Reset Database"}
        if token:
            data["user_token"] = token.group(1)
        c.post("/setup.php", data=data)


# -- scoring -----------------------------------------------------------------
def _matches(finding: dict, rule: dict) -> bool:
    ftype = finding.get("type", "")
    if rule.get("regex_type"):
        if not re.search(rule["type"], ftype):
            return False
    elif ftype != rule["type"]:
        return False
    urls = [finding.get("url") or ""] + list(finding.get("also_seen_on") or [])
    if rule.get("url") and not any(re.search(rule["url"], u) for u in urls):
        return False
    return not (rule.get("param") and not re.search(rule["param"], finding.get("param") or ""))


def score(target: dict, report: dict) -> dict:
    findings = report.get("findings", [])
    missed = [r for r in target.get("must", []) if not any(_matches(f, r) for f in findings)]
    false_pos = [f for r in target.get("must_not", []) for f in findings if _matches(f, r)]
    if target.get("max_severity"):
        limit = SEVERITY.index(target["max_severity"])
        false_pos += [f for f in findings if SEVERITY.index(f["severity"]) > limit and f not in false_pos]
    return {
        "expected": len(target.get("must", [])),
        "found": len(target.get("must", [])) - len(missed),
        "missed": missed,
        "false_positives": false_pos,
        "warnings": report.get("warnings") or [],
        "findings": len(findings),
        "seconds": report.get("duration_seconds") or 0,
    }


def run_webv(name: str, target: dict) -> dict | None:
    OUT.mkdir(exist_ok=True)
    report = OUT / f"{name}.json"
    cmd = [sys.executable, "-m", "webv.cli", "scan", target["url"], "--i-have-permission", "-q",
           "-f", "json,html", "-o", str(report.with_suffix("")) + "/", *target.get("args", [])]
    if target.get("auth"):
        cmd += ["--auth", str(HERE / target["auth"])]
    out_dir = report.with_suffix("")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    reports = sorted(out_dir.glob("*.json"))
    if not reports:
        print(f"  webv produced no report (exit {proc.returncode}):\n{proc.stderr[-2000:]}")
        return None
    return json.loads(reports[-1].read_text())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="Targets to run (default: lab clean; --all adds Docker targets)")
    ap.add_argument("--all", action="store_true", help="Also run the Docker targets")
    args = ap.parse_args()

    config = tomllib.loads((HERE / "targets.toml").read_text())
    clean_port, lab_port = start_clean(), start_lab()
    config["clean"]["url"] = config["clean"]["url"].format(port=clean_port)
    targets = {"lab": lab_target(lab_port), **config}
    names = args.targets or [n for n, t in targets.items() if args.all or not t.get("docker")]
    unknown = [n for n in names if n not in targets]
    if unknown:
        print(f"Unknown target(s): {', '.join(unknown)}. Known: {', '.join(targets)}")
        return 2

    results, setup_failed = {}, False
    for name in names:
        target = targets[name]
        print(f"→ {name}: {target['description']}")
        if target.get("docker") and not wait_for(target["url"]):
            print(f"  {target['url']} is not up (start it with docker compose -f benchmark/docker-compose.yml up -d)")
            setup_failed = True
            continue
        if target.get("setup") == "dvwa":
            setup_dvwa(target["url"].rsplit("/", 1)[0])
        report = run_webv(name, target)
        if report is None:
            setup_failed = True
            continue
        results[name] = score(target, report)

    print(f"\n{'target':<12} {'recall':>8} {'false pos':>10} {'blind spots':>12} {'findings':>9} {'time':>7}")
    failed = False
    for name, r in results.items():
        recall = f"{r['found']}/{r['expected']}" if r["expected"] else "-"
        bad = r["missed"] or r["false_positives"] or r["warnings"]
        failed |= bool(bad)
        print(f"{name:<12} {recall:>8} {len(r['false_positives']):>10} {len(r['warnings']):>12} "
              f"{r['findings']:>9} {r['seconds']:>6.0f}s  {'FAIL' if bad else 'ok'}")
        for m in r["missed"]:
            print(f"    missed: {m.get('id') or m['type']}  {m.get('url') or ''} {m.get('param') or ''}")
        for f in r["false_positives"]:
            print(f"    false positive: {f['severity']} {f['type']}  {f.get('url')} {f.get('param') or ''}")
        for w in r["warnings"]:
            print(f"    blind spot: {w}")
    print(f"\nReports: {OUT}/")
    if setup_failed:
        return 2
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
