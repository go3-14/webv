"""Active (per injection point) checks added in v3, against local toy servers."""

from urllib.parse import parse_qs, urlparse

from webv.http_client import WebvClient
from webv.params import InjectionPoint


def _qs(h, name):
    return parse_qs(urlparse(h.path).query).get(name, [""])[0]


def _point(base, path, param, value=""):
    return InjectionPoint(url=f"{base}{path}?{param}={value}", method="get", param=param, location="query",
                          original_value=value)


def test_path_traversal_detected(make_server):
    import posixpath

    from webv.checks.path_traversal import check_path_traversal_point

    files = {"/srv/docs/intro.txt": "Welcome", "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}

    def handler(h):
        name = _qs(h, "file")
        path = posixpath.normpath(posixpath.join("/srv/docs", name))  # vulnerable: no base-dir check
        h.send_response(200)
        h.end_headers()
        h.wfile.write(files.get(path, "not found").encode())

    base = make_server({"/view": handler})
    (f,) = check_path_traversal_point(WebvClient(), _point(base, "/view", "file", "intro.txt"))
    assert f.type == "Path Traversal" and "root:x:0:0:" in f.evidence


def test_path_traversal_skips_non_file_params_and_safe_handlers(make_server):
    from webv.checks.path_traversal import check_path_traversal_point

    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"no such document")

    base = make_server({"/view": handler})
    assert check_path_traversal_point(WebvClient(), _point(base, "/view", "file", "intro.txt")) == []
    assert check_path_traversal_point(WebvClient(), _point(base, "/view", "q", "shoes")) == []


def test_ssti_detected_for_jinja_like_engine(make_server):
    import re

    from webv.checks.ssti import check_ssti_point

    def handler(h):
        name = _qs(h, "name")
        # toy "template engine": evaluates {{ a*b }}
        rendered = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), name)
        h.send_response(200)
        h.end_headers()
        h.wfile.write(f"<p>Hello {rendered}</p>".encode())

    base = make_server({"/hi": handler})
    (f,) = check_ssti_point(WebvClient(), _point(base, "/hi", "name", "bob"))
    assert f.severity == "Critical" and "Jinja2" in f.detail


def test_ssti_not_flagged_for_plain_reflection(make_server):
    from webv.checks.ssti import check_ssti_point

    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(f"<p>Hello {_qs(h, 'name')}</p>".encode())

    base = make_server({"/hi": handler})
    assert check_ssti_point(WebvClient(), _point(base, "/hi", "name", "bob")) == []


def test_command_injection_time_based(make_server, monkeypatch):
    import re
    import time

    import webv.checks.command_injection as cmdi

    monkeypatch.setattr(cmdi, "SLEEP_SECONDS", 1)

    def handler(h):
        host = _qs(h, "host")
        m = re.search(r";sleep (\d+);", host)  # toy: only the ';' separator "works"
        if m:
            time.sleep(int(m.group(1)))
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"PING ok")

    base = make_server({"/ping": handler})
    (f,) = cmdi.check_command_injection_point(WebvClient(), _point(base, "/ping", "host", "127.0.0.1"))
    assert f.type == "OS Command Injection" and ";sleep 1;" in f.detail


def test_cmdi_registered_for_deep_mode_only():
    from webv.checks import select_checks
    assert "cmdi" not in {c.name for c in select_checks("normal")}
    assert "cmdi" in {c.name for c in select_checks("deep")}
