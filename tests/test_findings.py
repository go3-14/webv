import pytest

from webv.findings import Finding, Severity, dedupe, sort_findings


def test_severity_orders_by_rank_not_alphabetically():
    assert Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.parse("medium") == Severity.MEDIUM
    assert max([Severity.LOW, Severity.HIGH, Severity.MEDIUM]) == Severity.HIGH
    with pytest.raises(ValueError):
        Severity.parse("nope")


def test_severity_compares_equal_to_plain_string():
    assert Finding("XSS", "High", "High", "d").severity == "High"


def test_fingerprint_ignores_payload_and_query_values():
    a = Finding("XSS", "High", "High", "payload A", url="http://x/s?q=1", param="q")
    b = Finding("XSS", "High", "High", "payload B", url="http://x/s?q=2", param="q")
    c = Finding("XSS", "High", "High", "payload A", url="http://x/s?q=1", param="other")
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint != c.fingerprint


def test_site_wide_findings_collapse_across_pages():
    a = Finding("Missing Header", "Low", "High", "CSP", url="http://x/a", key="CSP", site_wide=True)
    b = Finding("Missing Header", "Low", "High", "CSP", url="http://x/b", key="CSP", site_wide=True)
    merged = dedupe([a, b])
    assert len(merged) == 1
    assert merged[0].also_seen_on == ["http://x/b"]


def test_sort_puts_most_severe_first():
    fs = [Finding("A", "Low", "High", ""), Finding("B", "Critical", "High", ""), Finding("C", "Medium", "High", "")]
    assert [f.type for f in sort_findings(fs)] == ["B", "C", "A"]


def test_to_dict_is_json_safe():
    import json
    d = Finding("XSS", "High", "Medium", "d", url="http://x/").to_dict()
    assert json.loads(json.dumps(d))["severity"] == "High"
    assert "fingerprint" in d
