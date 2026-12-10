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


def test_single_format_without_extension_gets_one(tmp_path):
    """The GitHub Action passes -o <dir>/webv and then looks for webv.sarif."""
    assert output_paths(str(tmp_path / "webv"), ["sarif"]) == {"sarif": tmp_path / "webv.sarif"}
    assert output_paths(str(tmp_path / "x.html"), ["html"]) == {"html": tmp_path / "x.html"}


def test_parse_formats_rejects_unknown():
    import pytest
    with pytest.raises(ValueError):
        parse_formats("html,pdf")


def test_json_report_schema():
    import json

    from webv.reporters.json_report import render_json

    r = _result([Finding(type="XSS", detail="d", severity="High", confidence="High", url="http://x/?q=1", param="q"),
                 Finding(type="Missing Header", detail="CSP", severity="Low", confidence="High")])
    data = json.loads(render_json(r))
    assert data["schema_version"] == 1 and data["tool"]["name"] == "webv"
    assert data["counts"]["High"] == 1 and data["counts"]["Low"] == 1
    assert data["overall_risk"] == "High"
    first = data["findings"][0]
    assert first["type"] == "XSS" and first["fingerprint"] and first["owasp"].startswith("A03")


def test_sarif_report_structure():
    import json

    from webv.reporters.sarif import render_sarif

    r = _result([
        Finding(type="XSS", detail="d", severity="High", confidence="High", url="http://x/s?q=1", param="q", cwe=79),
        Finding(type="XSS", detail="d2", severity="High", confidence="High", url="http://x/t", param="n", cwe=79),
        Finding(type="Insecure Cookie", detail="c", severity="Low", confidence="High", url="http://x/",
                suppressed=True),
    ])
    sarif = json.loads(render_sarif(r))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == ["webv/xss", "webv/insecure-cookie"]
    assert "external/cwe/cwe-79" in rules[0]["properties"]["tags"]
    assert len(run["results"]) == 3
    xss = run["results"][0]
    assert xss["level"] == "error" and xss["ruleIndex"] == 0
    assert xss["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://x/s?q=1"
    assert xss["partialFingerprints"]["webvFingerprint/v1"]
    assert run["results"][2]["suppressions"][0]["kind"] == "external"


def test_markdown_report_escapes_pipes_and_summarises():
    from webv.reporters.markdown import render_markdown

    r = _result([Finding(type="XSS", detail="payload a|b", severity="High", confidence="High",
                         url="http://x/s", param="q")])
    md = render_markdown(r)
    assert "## webv scan" in md and "| 🔴 High | XSS |" in md
    assert "a\\|b" in md
    assert "✅ No findings." in render_markdown(_result())


def test_html_report_shows_location_cwe_and_seen_on():
    f = Finding(type="Missing Header", detail="CSP", severity="Low", confidence="High", url="http://x/a",
                key="Content-Security-Policy", site_wide=True, cwe=693, also_seen_on=["http://x/b"])
    r = _result([f])
    r.interrupted = True
    html = render_html(r)
    assert "CWE-693" in html and "Also seen on 1 other page" in html and "http://x/b" in html
    assert "interrupted" in html and 'data-sev="low"' in html
