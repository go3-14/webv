import pytest

from webv.cli import EXIT_ERROR, EXIT_OK, main
from webv.settings import TEMPLATE, ConfigError, load_scan_defaults


def test_template_parses():
    from webv.settings import tomllib
    assert tomllib.loads(TEMPLATE)["scan"]["fail_on"] == "high"


def test_load_scan_defaults_normalises_lists_and_paths(tmp_path):
    cfg = tmp_path / "webv.toml"
    cfg.write_text('[scan]\nformat = ["html", "sarif"]\noutput = "reports/"\nfail-on = "HIGH"\n')
    d = load_scan_defaults(cfg)
    assert d["format"] == "html,sarif"
    assert d["output"] == str(tmp_path / "reports") + "/"
    assert d["fail_on"] == "high"


def test_unknown_key_and_permission_key_rejected(tmp_path):
    cfg = tmp_path / "webv.toml"
    cfg.write_text("[scan]\ni_have_permission = true\n")
    with pytest.raises(ConfigError, match="command line"):
        load_scan_defaults(cfg)
    cfg.write_text("[scan]\ncolour = 'red'\n")
    with pytest.raises(ConfigError, match="unknown"):
        load_scan_defaults(cfg)


def test_wrong_type_rejected(tmp_path):
    cfg = tmp_path / "webv.toml"
    cfg.write_text("[scan]\nconcurrency = 'lots'\n")
    with pytest.raises(ConfigError, match="wrong type"):
        load_scan_defaults(cfg)


def _ok_server(make_server):
    def ok(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>hi</html>")
    return make_server({"/": ok})


def test_scan_uses_config_file_and_cli_overrides(make_server, tmp_path, monkeypatch):
    base = _ok_server(make_server)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "webv.toml").write_text(
        f'[scan]\ntarget = "{base}/"\nmode = "fast"\nchecks = ["ssl"]\nformat = ["json"]\n'
        f'output = "out/"\nfail_on = "info"\n')
    # config: plain-http target + fail_on info (No HTTPS is Info on localhost) -> exit 1
    assert main(["scan", "--i-have-permission"]) == 1
    assert list((tmp_path / "out").glob("*.json"))
    # CLI flag overrides the config value
    assert main(["scan", "--i-have-permission", "--fail-on", "none"]) == EXIT_OK


def test_cli_delay_beats_rate_from_config(tmp_path, monkeypatch):
    from webv import cli
    captured = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_scan", lambda cfg: captured.setdefault("cfg", cfg) and None)
    (tmp_path / "webv.toml").write_text("[scan]\nrate = 10\n")
    main(["scan", "http://x.test/", "--i-have-permission"])
    assert captured.pop("cfg").delay == 0.1
    main(["scan", "http://x.test/", "--i-have-permission", "--delay", "5"])
    assert captured.pop("cfg").delay == 5


def test_init_writes_template_once(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == EXIT_OK
    assert (tmp_path / "webv.toml").read_text() == TEMPLATE
    assert main(["init"]) == EXIT_ERROR
    assert main(["init", "--force"]) == EXIT_OK


def test_missing_target_is_an_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "--i-have-permission"]) == EXIT_ERROR


def test_config_values_are_validated(tmp_path):
    import pytest

    from webv.settings import ConfigError, load_scan_defaults
    for bad in ('mode = "turbo"', 'fail_on = "severe"', 'format = ["pdf"]', 'checks = ["xss", "nope"]'):
        cfg = tmp_path / "webv.toml"
        cfg.write_text(f"[scan]\n{bad}\n")
        with pytest.raises(ConfigError):
            load_scan_defaults(cfg)
