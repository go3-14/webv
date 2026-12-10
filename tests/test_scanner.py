from webv.config import ScanConfig
from webv.scanner import execute_scan


def _page(body: str, cookie: str | None = None):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        if cookie:
            h.send_header("Set-Cookie", cookie)
        h.end_headers()
        h.wfile.write(body.encode())
    return handler


def test_passive_checks_run_on_every_crawled_page_and_dedupe(make_server):
    base = make_server({
        "/": _page('<html><a href="/account">acct</a></html>'),
        "/account": _page("<html>acct</html>", cookie="sessionid=abc"),
    })
    cfg = ScanConfig(url=base + "/", mode="normal", checks={"headers", "cookies"}, i_have_permission=True)
    result = execute_scan(cfg)
    cookie = [f for f in result.findings if f.type == "Insecure Cookie"]
    assert len(cookie) == 1 and cookie[0].url == base + "/account"
    csp = [f for f in result.findings if f.type == "Missing Header" and f.key == "Content-Security-Policy"]
    assert len(csp) == 1 and csp[0].also_seen_on  # seen on both pages, reported once


def test_unreachable_target_returns_none():
    cfg = ScanConfig(url="http://127.0.0.1:9/", mode="fast", i_have_permission=True)
    assert execute_scan(cfg) is None


def test_read_only_mode_never_posts(make_server):
    posts = []

    def form_page(h):
        if h.command == "POST":
            posts.append(h.path)
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b'<form method="post" action="/c"><input name="msg"></form>'
                      b'<form action="/s"><input name="q"></form>')

    base = make_server({"/": form_page, "/c": form_page, "/s": form_page})
    cfg = ScanConfig(url=base + "/", mode="normal", checks={"xss"}, i_have_permission=True, read_only=True)
    execute_scan(cfg)
    assert posts == []


def test_ctrl_c_returns_partial_result(make_server, monkeypatch):
    from webv import scanner

    base = make_server({"/": lambda h: (h.send_response(200), h.send_header("Content-Type", "text/html"),
                                        h.end_headers(), h.wfile.write(b"<html>x</html>"))})

    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(scanner, "crawl", boom)
    cfg = ScanConfig(url=base + "/", mode="normal", checks={"headers", "ssl", "xss"}, i_have_permission=True)
    result = scanner.execute_scan(cfg)
    assert result.interrupted
    assert any(f.type == "No HTTPS" for f in result.findings)  # site checks ran before the interrupt
    assert result.finished_at is not None


def test_js_crawl_falls_back_to_html_crawler(make_server, monkeypatch):
    from webv import scanner
    from webv.js_crawler import JSCrawlUnavailable

    def page(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b'<a href="/a">a</a>')

    def unavailable(*a, **k):
        raise JSCrawlUnavailable("no playwright")

    monkeypatch.setattr(scanner, "js_crawl", unavailable)
    base = make_server({"/": page, "/a": page})
    cfg = ScanConfig(url=base + "/", mode="normal", checks={"headers"}, i_have_permission=True,
                     use_playwright=True, use_sitemap=False)
    assert scanner.execute_scan(cfg).endpoints == [base + "/a"]
