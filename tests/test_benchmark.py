"""The benchmark scorer itself (benchmark/run.py) — no Docker, no network."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("bench_run", ROOT / "benchmark" / "run.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def test_targets_file_parses_and_rules_are_valid():
    config = bench.tomllib.loads((ROOT / "benchmark" / "targets.toml").read_text())
    from webv.knowledge_base import VULN_INFO
    for name, target in config.items():
        assert target["url"].startswith("http://127.0.0.1"), name  # benchmark never leaves the machine
        for rule in target.get("must", []) + target.get("must_not", []):
            assert rule["type"] in VULN_INFO, (name, rule["type"])


def test_score_counts_recall_false_positives_and_blind_spots():
    target = {"must": [{"type": "XSS", "param": "^q$"}, {"type": "SQL Injection"}],
              "must_not": [{"type": "Exposed Sensitive File", "url": r"\.env$"}],
              "max_severity": "Medium"}
    report = {"findings": [
        {"type": "XSS", "param": "q", "url": "http://h/s", "severity": "High"},
        {"type": "Exposed Sensitive File", "url": "http://h/.env", "severity": "High"},
    ], "warnings": ["crawl reached 1 page"]}
    r = bench.score(target, report)
    assert (r["expected"], r["found"]) == (2, 1)
    assert [m["type"] for m in r["missed"]] == ["SQL Injection"]
    assert len(r["false_positives"]) == 2  # must_not match + XSS above max_severity (no double count)
    assert r["warnings"] == ["crawl reached 1 page"]


def test_rules_match_also_seen_on_urls():
    rule = {"type": "Missing Header", "url": "/admin"}
    assert bench._matches({"type": "Missing Header", "url": "http://h/", "also_seen_on": ["http://h/admin"]}, rule)
