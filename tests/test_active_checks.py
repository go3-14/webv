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
