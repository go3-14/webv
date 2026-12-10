import json

from webv.external.nuclei import build_command, parse_nuclei, rate_for_delay

LINE = json.dumps({
    "template-id": "git-config", "matched-at": "http://h/.git/config", "host": "http://h",
    "info": {"name": "Git Config Disclosure", "severity": "medium", "description": "Git config was exposed.",
             "reference": ["https://example.org/git"], "classification": {"cwe-id": ["cwe-200"]}},
    "extracted-results": ["[core]"],
})


def test_parse_jsonl():
    (f,) = parse_nuclei("[INF] banner line\n" + LINE + "\nnot json\n")
    assert f.type == "Nuclei Finding" and f.severity.value == "Medium" and f.cwe == 200
    assert f.url == "http://h/.git/config" and "git-config" in f.detail and "example.org/git" in f.detail
    assert f.evidence == "[core]"


def test_command_is_safe_by_default():
    cmd = build_command("http://h/", {"Authorization": "Bearer x"}, "http://127.0.0.1:8080", 5)
    assert cmd[cmd.index("-severity") + 1] == "medium,high,critical"
    assert "intrusive" in cmd[cmd.index("-exclude-tags") + 1] and "dos" in cmd[cmd.index("-exclude-tags") + 1]
    assert ["-H", "Authorization: Bearer x"] == cmd[cmd.index("-H"):cmd.index("-H") + 2]
    assert cmd[cmd.index("-proxy") + 1] == "http://127.0.0.1:8080" and cmd[cmd.index("-rate-limit") + 1] == "5"


def test_slow_delay_still_rate_limits_nuclei():
    assert rate_for_delay(0) == (None, None)
    assert rate_for_delay(0.25) == (4, None)
    assert rate_for_delay(2.5) == (1, 3)  # one request every 3s, never "no limit"
    cmd = build_command("http://h/", rate=1, rate_period=3)
    assert cmd[cmd.index("-rate-limit") + 1] == "1" and cmd[cmd.index("-rate-limit-duration") + 1] == "3s"


def test_unknown_severity_defaults_to_medium():
    (f,) = parse_nuclei(json.dumps({"template-id": "x", "info": {"severity": "weird"}}))
    assert f.severity.value == "Medium"
