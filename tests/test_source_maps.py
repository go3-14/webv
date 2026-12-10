import json

from webv.checks import ScanContext
from webv.checks.source_maps import check_source_maps, map_url_for, parse_source_map
from webv.http_client import WebvClient

MAP = json.dumps({"version": 3, "sources": ["src/a.ts", "src/b.ts"], "sourcesContent": ["x", "y"], "mappings": "AA"})


def _route(body, ctype):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", ctype)
        h.end_headers()
        h.wfile.write(body.encode())
    return handler


def _scan(base):
    client = WebvClient()
    res, _ = client.get(base + "/")
    return check_source_maps(ScanContext(client=client, config=None, payloads={}), res)


def test_map_url_resolution():
    assert map_url_for("http://h/js/app.js", "x\n//# sourceMappingURL=app.js.map", {}) == ("http://h/js/app.js.map", True)
    assert map_url_for("http://h/js/app.js", "x", {"sourcemap": "/maps/a.map"}) == ("http://h/maps/a.map", True)
    assert map_url_for("http://h/app.js?v=3", "x", {}) == ("http://h/app.js.map", False)
    assert map_url_for("http://h/a.js", "//# sourceMappingURL=data:application/json;base64,e30=", {})[1] is False


def test_declared_map_with_sources_is_medium(make_server):
    base = make_server({"/": _route('<script src="/app.js"></script>', "text/html"),
                        "/app.js": _route("x()\n//# sourceMappingURL=app.js.map", "application/javascript"),
                        "/app.js.map": _route(MAP, "application/json")})
    (f,) = _scan(base)
    assert f.type == "Exposed Source Map" and f.severity == "Medium" and "src/a.ts" in f.detail


def test_spa_fallback_html_is_not_a_source_map(make_server):
    """Catch-all servers return the app shell for /app.js.map — must not be reported."""
    shell = _route("<html><script src='/app.js'></script></html>", "text/html")
    base = make_server({"/": shell, "/app.js": _route("x()", "application/javascript"), "*": shell})
    assert _scan(base) == []


def test_parse_source_map_requires_real_structure():
    assert parse_source_map(MAP)
    assert parse_source_map('{"sources": []}') is None
    assert parse_source_map("<html>") is None
