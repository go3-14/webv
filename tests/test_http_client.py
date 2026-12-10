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


def test_retries_on_429_honouring_retry_after(make_server, monkeypatch):
    import webv.http_client as hc
    sleeps = []
    monkeypatch.setattr(hc.time, "sleep", lambda s: sleeps.append(s))
    calls = []

    def handler(h):
        calls.append(1)
        if len(calls) < 3:
            h.send_response(429)
            h.send_header("Retry-After", "2")
            h.end_headers()
            return
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"ok")

    base = make_server({"/": handler})
    client = WebvClient(retries=2)
    res, _ = client.get(base + "/")
    assert res.status_code == 200 and len(calls) == 3
    assert sleeps.count(2.0) == 2 and client.stats["throttled"] == 2


def test_gives_up_after_retries_on_connection_error(monkeypatch):
    import webv.http_client as hc
    monkeypatch.setattr(hc.time, "sleep", lambda s: None)
    client = WebvClient(retries=1)
    assert client.get("http://127.0.0.1:9/") == (None, None)
    assert client.stats["errors"] == 2


def test_rate_flag_sets_delay(monkeypatch):
    from webv import cli
    captured = {}
    monkeypatch.setattr(cli, "run_scan", lambda cfg: captured.setdefault("cfg", cfg) and None)
    cli.main(["scan", "http://x.test/", "--i-have-permission", "--rate", "4"])
    assert captured["cfg"].delay == 0.25
