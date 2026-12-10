
from webv.findings import Finding
from webv.report import generate_report


def test_report_escapes_attacker_controlled_detail(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    vulns = [Finding(
        type="XSS",
        detail="Unescaped payload reflected: <script>alert(1)</script>",
        severity="High",
        confidence="High",
    )]
    path = generate_report(vulns, "http://example.com", "FAST", [])
    content = (tmp_path / path).read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content


def test_report_no_findings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = generate_report([], "http://example.com", "FAST", [])
    content = (tmp_path / path).read_text(encoding="utf-8")
    assert "No vulnerabilities detected" in content


def test_report_written_to_output_directory(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    path = generate_report([], "http://example.com", "FAST", [], output=str(out_dir))
    assert path.startswith(str(out_dir)) and path.endswith(".html")


def test_report_written_to_explicit_file_creating_parents(tmp_path):
    target = tmp_path / "a" / "b" / "scan.html"
    assert generate_report([], "http://example.com", "FAST", [], output=str(target)) == str(target)
    assert target.exists()
