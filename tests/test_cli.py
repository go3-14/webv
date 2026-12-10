import pytest

from webv.cli import EXIT_ERROR, EXIT_OK, build_parser, main


def test_fast_and_deep_are_mutually_exclusive(capsys):
    with pytest.raises(SystemExit) as e:
        build_parser().parse_args(["scan", "http://x", "--fast", "--deep"])
    assert e.value.code == 2


def test_scan_without_tty_and_without_permission_flag_fails_cleanly(monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["scan", "http://127.0.0.1:9/"]) == EXIT_ERROR


def test_unknown_check_is_an_error():
    assert main(["scan", "http://127.0.0.1:9/", "--i-have-permission", "--checks", "nope"]) == EXIT_ERROR


def test_unreachable_target_is_an_error():
    assert main(["scan", "http://127.0.0.1:9/", "--fast", "--i-have-permission"]) == EXIT_ERROR


def test_checks_command_lists_checks(capsys):
    assert main(["checks"]) == EXIT_OK
    assert "sqli" in capsys.readouterr().out


def test_explain_prints_how_each_check_works(make_server, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def ok(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>hi</html>")

    base = make_server({"/": ok})
    assert main(["scan", base + "/", "--fast", "--i-have-permission", "--explain", "--checks", "cors,xss"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "» cors" in out and "» xss" in out and "How:" in out


def _ok_server(make_server):
    def ok(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>hi</html>")
    return make_server({"/": ok})


def test_multiple_formats_written(make_server, tmp_path):
    base = _ok_server(make_server)
    rc = main(["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers",
               "-f", "html,json,sarif,md", "-o", str(tmp_path / "out" / "scan")])
    assert rc == EXIT_OK
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["scan.html", "scan.json", "scan.md", "scan.sarif"]


def test_unknown_format_is_an_error():
    assert main(["scan", "http://127.0.0.1:9/", "--i-have-permission", "-f", "pdf"]) == EXIT_ERROR


def test_fail_on_threshold(make_server, tmp_path):
    base = _ok_server(make_server)  # plain http -> "No HTTPS" (High) + missing headers (Low)
    common = ["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers,ssl", "-o", str(tmp_path) + "/"]
    assert main(common) == EXIT_OK
    assert main(common + ["--fail-on", "high"]) == 1
    assert main(common + ["--fail-on", "critical"]) == EXIT_OK
    assert main([*common[:-2], "--checks", "headers", "-o", str(tmp_path) + "/", "--fail-on", "medium"]) == EXIT_OK


def test_json_to_stdout_is_clean(make_server, capsys):
    import json
    base = _ok_server(make_server)
    rc = main(["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers", "-q",
               "-f", "json", "-o", "-"])
    assert rc == EXIT_OK
    captured = capsys.readouterr()
    data = json.loads(captured.out)  # nothing but the JSON document on stdout
    assert data["target"] == base + "/"
    assert "Overall risk" in captured.err


def test_summary_printed(make_server, tmp_path, capsys):
    base = _ok_server(make_server)
    main(["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers", "-o", str(tmp_path) + "/"])
    out = capsys.readouterr().out
    assert "Overall risk: Low" in out and "Missing Header" in out and "Report:" in out
