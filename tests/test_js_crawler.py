import json

import pytest

from webv.js_crawler import js_crawl, playwright_available
from webv.scope import Scope

pytestmark = pytest.mark.skipif(not playwright_available(), reason="playwright not installed")


def _chromium_ok():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch().close()
        return True
    except Exception:
        return False


SPA = b"""<!doctype html><html><body><div id=app></div><script>
document.getElementById('app').innerHTML =
  '<a href="/products?cat=books">Books</a><form method="post" action="/feedback"><input name="comment"></form>';
fetch('/api/items?page=1');
fetch('/api/search', {method: 'POST', headers: {'Content-Type': 'application/json'},
                      body: JSON.stringify({term: 'shoes', limit: 5})});
</script></body></html>"""


def test_js_crawl_finds_js_links_forms_and_api_calls(make_server):
    if not _chromium_ok():
        pytest.skip("chromium not installed for playwright")
    from webv.http_client import WebvClient

    def html(body):
        def h(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.end_headers()
            handler.wfile.write(body)
        return h

    def api(handler):
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.end_headers()
        handler.wfile.write(json.dumps([]).encode())

    base = make_server({"/": html(SPA), "/products": html(b"<html>books</html>"), "/api/items": api,
                        "/api/search": api})
    pages, points = js_crawl(WebvClient(), base + "/", Scope.build(base + "/"), max_depth=2, max_pages=10)
    urls = {p.url for p in pages}
    assert base + "/products?cat=books" in urls
    assert base + "/api/items?page=1" in urls
    root = next(p for p in pages if p.url == base + "/")
    assert [f.action for f in root.forms] == [base + "/feedback"]
    assert {(p.param, p.location) for p in points} == {("term", "json"), ("limit", "json")}


def test_js_crawl_keeps_params_of_redirecting_links(make_server):
    if not _chromium_ok():
        pytest.skip("chromium not installed for playwright")
    from webv.http_client import WebvClient
    from webv.params import discover_injection_points

    def home(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b'<a href="/go?next=/">go</a>')

    def go(h):
        h.send_response(302)
        h.send_header("Location", "/")
        h.end_headers()

    base = make_server({"/": home, "/go": go})
    pages, _ = js_crawl(WebvClient(), base + "/", Scope.build(base + "/"), max_depth=2, max_pages=10)
    assert any(p.param == "next" and "/go" in p.url for p in discover_injection_points(pages))
