import re

from webv.config import ScanConfig
from webv.discovery import parse_robots, parse_sitemap, robots_disallow_regexes
from webv.scanner import execute_scan


def test_parse_robots_only_wildcard_agent():
    info = parse_robots("User-agent: Googlebot\nDisallow: /g\n\nUser-agent: *\nDisallow: /admin/ # x\n"
                        "Disallow: /*.bak$\nSitemap: /s.xml\n", "https://a.test")
    assert info.disallowed == ["/admin/", "/*.bak$"]
    assert info.sitemaps == ["https://a.test/s.xml"]


def test_robots_patterns_become_regexes():
    rx = [re.compile(r) for r in robots_disallow_regexes(parse_robots("User-agent: *\nDisallow: /*.bak$", "x"))]
    assert rx[0].search("https://a.test/db.bak") and not rx[0].search("https://a.test/db.bak.txt")


def test_parse_sitemap_and_index():
    urlset = ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
              "<url><loc>https://a.test/hidden</loc></url></urlset>")
    assert parse_sitemap(urlset) == (["https://a.test/hidden"], [])
    index = ('<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
             "<sitemap><loc>https://a.test/s1.xml</loc></sitemap></sitemapindex>")
    assert parse_sitemap(index) == ([], ["https://a.test/s1.xml"])
    assert parse_sitemap("not xml") == ([], [])


def _page(body, ctype="text/html"):
    def h(handler):
        handler.send_response(200)
        handler.send_header("Content-Type", ctype)
        handler.end_headers()
        handler.wfile.write(body.encode())
    return h


def test_scan_crawls_sitemap_and_robots_pages(make_server):
    routes = {
        "/": _page("<html>home, no links</html>"),
        "/robots.txt": _page("User-agent: *\nDisallow: /internal\n", "text/plain"),
        "/internal": _page("<html>internal</html>"),
        "/hidden": _page("<html>hidden</html>"),
    }
    base = make_server(routes)
    routes["/sitemap.xml"] = _page(f"<urlset><url><loc>{base}/hidden</loc></url></urlset>", "application/xml")
    cfg = ScanConfig(url=base + "/", mode="normal", checks={"headers"}, i_have_permission=True)
    assert set(execute_scan(cfg).endpoints) == {base + "/hidden", base + "/internal"}

    cfg = ScanConfig(url=base + "/", mode="normal", checks={"headers"}, i_have_permission=True, respect_robots=True)
    assert set(execute_scan(cfg).endpoints) == {base + "/hidden"}


def test_parse_sitemap_refuses_entities():
    evil = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>'
            "<urlset><url><loc>&a;</loc></url></urlset>")
    assert parse_sitemap(evil) == ([], [])
