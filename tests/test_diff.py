import json

from webv.cli import EXIT_FINDINGS, EXIT_OK, main


def _server(make_server):
    state = {"csp": False}

    def page(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        if state["csp"]:
            h.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'")
        h.end_headers()
        h.wfile.write(b"<html>hi</html>")

    return make_server({"/": page}), state


def _scan(base, out, *extra):
    return main(["scan", base + "/", "--fast", "--i-have-permission", "--checks", "headers", "-q",
                 "-f", "json,html,md", "-o", str(out) + "/", *extra])


def test_diff_command_and_compare(make_server, tmp_path, capsys):
    base, state = _server(make_server)
    first, second = tmp_path / "a", tmp_path / "b"
    _scan(base, first)
    old = next(first.glob("*.json"))
    state["csp"] = True  # the CSP gets fixed between the scans
    assert _scan(base, second, "--compare", str(old)) == EXIT_OK
    new = next(second.glob("*.json"))
    data = json.loads(new.read_text())
    assert data["compare"]["new"] == 0 and [f["key"] for f in data["compare"]["fixed"]] == ["Content-Security-Policy"]
    assert all(f["diff"] == "unchanged" for f in data["findings"])
    assert "Fixed since the previous scan" in next(second.glob("*.html")).read_text()
    capsys.readouterr()

    assert main(["diff", str(old), str(new)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "0 new, 1 fixed" in out and "Content-Security-Policy" in out
    # reversed: the CSP finding is "new" -> --fail-on low fails
    assert main(["diff", str(new), str(old), "--fail-on", "low"]) == EXIT_FINDINGS


def test_bad_compare_file_is_an_error(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text("{}")
    assert main(["scan", "http://127.0.0.1:9/", "--i-have-permission", "--compare", str(bad)]) == 2
    assert main(["diff", str(bad), str(bad)]) == 2
