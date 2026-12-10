import json
import shlex
import subprocess

import httpx

from webv.reproduce import curl_command


def test_get_command_is_minimal():
    req = httpx.Request("GET", "http://x.test/search?q=%3Cscript%3E", headers={"User-Agent": "webv"})
    assert curl_command(req) == "curl -i -s 'http://x.test/search?q=%3Cscript%3E'"


def test_post_form_and_secrets_redacted():
    req = httpx.Request("POST", "http://x.test/comment", data={"name": "<b>'x'</b>"},
                        headers={"Cookie": "sid=SECRET", "Authorization": "Bearer SECRET", "X-Tenant-Key": "SECRET",
                                 "X-Request-Source": "ci"})
    cmd = curl_command(req)
    assert "SECRET" not in cmd
    argv = shlex.split(cmd)
    assert argv[argv.index("-X") + 1] == "POST"
    assert "Cookie: <your Cookie>" in argv and "Authorization: <your Authorization>" in argv
    assert "X-Request-Source: ci" in argv  # harmless custom headers are kept
    assert argv[argv.index("--data-raw") + 1] == "name=%3Cb%3E%27x%27%3C%2Fb%3E"


def test_json_body():
    req = httpx.Request("POST", "http://x.test/api", json={"term": "a'b"})
    argv = shlex.split(curl_command(req))
    assert json.loads(argv[argv.index("--data-raw") + 1]) == {"term": "a'b"}
    assert "Content-Type: application/json" in argv


def test_reproduce_command_really_reproduces(make_server):
    """The command in the report, run with real curl, triggers the same bug."""
    import shutil

    import pytest
    if not shutil.which("curl"):
        pytest.skip("curl not installed")
    from webv.config import ScanConfig
    from webv.scanner import execute_scan

    def search(h):
        from urllib.parse import parse_qs, urlsplit
        q = parse_qs(urlsplit(h.path).query).get("q", [""])[0]
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(f"<html>results for {q}</html>".encode())

    base = make_server({"/": search})
    result = execute_scan(ScanConfig(url=base + "/?q=hi", checks={"xss"}, i_have_permission=True, use_sitemap=False))
    (xss,) = [f for f in result.findings if f.type == "XSS"]
    out = subprocess.run(shlex.split(xss.transcript["curl"]), capture_output=True, text=True, timeout=10).stdout
    payload = xss.detail.rsplit(": ", 1)[-1]
    assert payload in out
