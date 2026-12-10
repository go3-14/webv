from webv.checks.exposed_files import check_exposed_files
from webv.http_client import WebvClient


def test_exposed_git_config_detected(make_server):
    def git_config(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"[core]\n\trepositoryformatversion = 0\n")

    def root(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"<html>home</html>")

    base = make_server({"/.git/config": git_config, "/": root})
    client = WebvClient()
    findings = check_exposed_files(client, base)
    types = [f.type for f in findings]
    assert "Exposed Sensitive File" in types


def test_exposed_file_contents_are_not_copied_into_the_report(make_server):
    def env(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"APP_ENV=prod\nDB_PASSWORD=hunter2\n")

    base = make_server({"/.env": env})
    found = [f for f in check_exposed_files(WebvClient(), base) if f.key == ".env"]
    assert found and found[0].transcript
    assert "hunter2" not in found[0].transcript["response_snippet"] and found[0].transcript["curl"]


def test_nothing_exposed_when_everything_404s(make_server):
    def root(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"<html>home</html>")

    base = make_server({"/": root})
    client = WebvClient()
    assert check_exposed_files(client, base) == []


def test_spa_catch_all_produces_no_exposed_file_findings(make_server):
    """A server that answers every path with the same HTML shell (like a React/Vue SPA)."""
    def spa(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<!doctype html><html><head><title>App</title></head><body><div id=root></div></body></html>")

    base = make_server({"*": spa})
    assert check_exposed_files(WebvClient(), base) == []


def test_catch_all_that_happens_to_match_signature_is_suppressed(make_server):
    """Even if every path returns text that matches a signature, the soft-404
    baseline (a random path returns the same thing) suppresses it."""
    def weird(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/plain")
        h.end_headers()
        h.wfile.write(b"[core]\nref: refs/heads/main\n")

    base = make_server({"*": weird})
    assert check_exposed_files(WebvClient(), base) == []


def test_env_signature_requires_real_env_content(make_server):
    def html_env(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b'<html><meta charset="utf-8">not an env file</html>')

    base = make_server({"/.env": html_env, "/": html_env})
    assert check_exposed_files(WebvClient(), base) == []


def test_real_env_file_detected(make_server):
    def env(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/plain")
        h.end_headers()
        h.wfile.write(b"DB_HOST=localhost\nDB_PASSWORD=hunter2\n")

    base = make_server({"/.env": env})
    findings = check_exposed_files(WebvClient(), base)
    assert [f.key for f in findings] == [".env"]


def _serve(body: bytes, ctype="text/plain"):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", ctype)
        h.end_headers()
        h.wfile.write(body)
    return handler


def test_more_sensitive_paths_detected(make_server):
    routes = {
        "/.git/index": _serve(b"DIRC\x00\x00\x00\x02", "application/octet-stream"),
        "/phpinfo.php": _serve(b"<html><head><title>phpinfo()</title></head></html>", "text/html"),
        "/id_rsa": _serve(b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"),
        "/openapi.json": _serve(b'{"openapi": "3.0.0", "paths": {}}', "application/json"),
        "/server-status": _serve(b"<html><h1>Apache Server Status for app</h1></html>", "text/html"),
    }
    base = make_server(routes)
    found = {f.key: f.severity for f in check_exposed_files(WebvClient(), base)}
    assert found == {".git/index": "High", "phpinfo.php": "Medium", "id_rsa": "Critical",
                     "openapi.json": "Info", "server-status": "Medium"}
