import json

from webv.baseline import apply_baseline, load_baseline, write_baseline_from_findings
from webv.cli import EXIT_OK, main
from webv.findings import Finding
from webv.results import ScanResult


def test_baseline_roundtrip_suppresses_only_known_findings(tmp_path):
    old = Finding("XSS", "High", "High", "x", url="http://t/s?q=1", param="q")
    new = Finding("SQL Injection", "High", "High", "y", url="http://t/u?id=1", param="id")
    path = tmp_path / "b.json"
    write_baseline_from_findings(path, "http://t/", [old], reason="tracked in JIRA-1")
    baseline = load_baseline(path)
    assert next(iter(baseline.values()))["reason"] == "tracked in JIRA-1"

    # same issue, different payload/query value -> same fingerprint
    again = Finding("XSS", "High", "High", "other payload", url="http://t/s?q=2", param="q")
    result = ScanResult(target="http://t/", mode="fast", findings=[again, new])
    assert apply_baseline(result, baseline) == (1, 0)
    assert [f.type for f in result.active_findings] == ["SQL Injection"]
    assert result.overall_risk == "High"


def _ok_server(make_server):
    def ok(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>hi</html>")
    return make_server({"/": ok})


def test_cli_write_then_apply_baseline(make_server, tmp_path):
    base = _ok_server(make_server)
    bl = tmp_path / ".webv-baseline.json"
    common = ["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers,ssl",
              "-o", str(tmp_path) + "/", "--fail-on", "low"]
    assert main(common + ["--write-baseline", str(bl)]) == 1     # findings exist, baseline written anyway
    assert main(common + ["--baseline", str(bl)]) == EXIT_OK      # all accepted -> clean


def test_cli_baseline_create_from_json_report(make_server, tmp_path):
    base = _ok_server(make_server)
    report = tmp_path / "r.json"
    main(["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers", "-f", "json", "-o", str(report)])
    bl = tmp_path / "bl.json"
    assert main(["baseline", "create", "--from", str(report), "-o", str(bl)]) == EXIT_OK
    assert len(json.loads(bl.read_text())["findings"]) == 5  # one per missing header


def test_missing_baseline_file_is_an_error(tmp_path):
    assert main(["scan", "http://127.0.0.1:9/", "--i-have-permission", "--baseline", str(tmp_path / "nope")]) == 2
