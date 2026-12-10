import pytest

from webv.http_client import DEFAULT_USER_AGENT, WebvClient, parse_header


def test_parse_header():
    assert parse_header("Authorization: Bearer x:y") == ("Authorization", "Bearer x:y")
    with pytest.raises(ValueError):
        parse_header("no-colon")


def test_client_sends_headers_cookies_and_ua(make_server):
    seen = {}

    def handler(h):
        seen.update({k.lower(): v for k, v in h.headers.items()})
        h.send_response(200)
        h.end_headers()

    base = make_server({"/": handler})
    WebvClient(headers={"X-Api-Key": "k1"}, cookie="a=1; b=2").get(base + "/")
    assert seen["x-api-key"] == "k1" and "a=1" in seen["cookie"] and "b=2" in seen["cookie"]
    assert seen["user-agent"] == DEFAULT_USER_AGENT
    WebvClient(user_agent="custom/1").get(base + "/")
    assert seen["user-agent"] == "custom/1"


def test_cli_rejects_bad_header():
    from webv.cli import main
    assert main(["scan", "http://127.0.0.1:9/", "--i-have-permission", "-H", "bad"]) == 2


def test_config_headers_and_insecure(tmp_path):
    from webv.settings import load_scan_defaults
    cfg = tmp_path / "webv.toml"
    cfg.write_text('[scan]\nheaders = {"X-Env" = "staging"}\ninsecure = true\n')
    d = load_scan_defaults(cfg)
    assert d["header"] == ["X-Env: staging"] and d["verify_tls"] is False
