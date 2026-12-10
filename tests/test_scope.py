import pytest

from webv.crawler import crawl
from webv.http_client import WebvClient
from webv.scope import Scope


def test_scope_defaults_same_origin_and_skip_logout():
    s = Scope.build("https://app.test/")
    assert s.allows("https://app.test/a")
    assert not s.allows("https://api.app.test/a")
    assert not s.allows("https://app.test/logout")
    assert not s.allows("https://other.test/")


def test_scope_subdomains_include_exclude():
    s = Scope.build("https://app.test/", include=[r"/shop/"], exclude=[r"/shop/admin"], allow_subdomains=True)
    assert s.allows("https://api.app.test/shop/items")
    assert not s.allows("https://app.test/blog/")
    assert not s.allows("https://app.test/shop/admin/users")
    assert not s.allows("https://evilapp.test/shop/")


def test_scope_default_excludes_can_be_disabled():
    assert Scope.build("https://a.test/", default_excludes=False).allows("https://a.test/logout")


def test_invalid_regex_rejected():
    with pytest.raises(ValueError):
        Scope.build("https://a.test/", exclude=["("])


def test_crawler_respects_user_exclude(make_server):
    def page(body):
        def h(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.end_headers()
            handler.wfile.write(body.encode())
        return h

    base = make_server({"/": page('<a href="/admin/x">a</a><a href="/blog">b</a>'),
                        "/admin/x": page("admin"), "/blog": page("blog")})
    pages = crawl(WebvClient(), base + "/", scope=Scope.build(base + "/", exclude=[r"/admin"]))
    assert {p.url for p in pages} == {base + "/", base + "/blog"}
