from webv.findings import Finding
from webv.reporters import output_paths, parse_formats, write_reports
from webv.reporters.html import render_html
from webv.results import ScanResult


def _result(findings=()):
    return ScanResult(target="http://example.com", mode="fast", findings=list(findings))


def test_report_escapes_attacker_controlled_detail():
    content = render_html(_result([Finding(
        type="XSS", detail="Unescaped payload reflected: <script>alert(1)</script>",
        severity="High", confidence="High",
    )]))
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content


def test_report_no_findings():
    assert "No vulnerabilities detected" in render_html(_result())


def test_report_written_to_output_directory(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    (path,) = write_reports(_result(), ["html"], str(out_dir))
    assert path.parent == out_dir and path.suffix == ".html"


def test_report_written_to_explicit_file_creating_parents(tmp_path):
    target = tmp_path / "a" / "b" / "scan.html"
    assert write_reports(_result(), ["html"], str(target)) == [target]
    assert target.exists()


def test_output_paths_for_multiple_formats_share_a_stem(tmp_path, monkeypatch):
    from webv import reporters
    monkeypatch.setitem(reporters.REPORTERS, "json", ("json", lambda r: "{}"))
    paths = output_paths(str(tmp_path / "scan.html"), ["html", "json"])
    assert paths == {"html": tmp_path / "scan.html", "json": tmp_path / "scan.json"}


def test_parse_formats_rejects_unknown():
    import pytest
    with pytest.raises(ValueError):
        parse_formats("html,pdf")
