from webv.crawler import crawl, normalize_url
from webv.http_client import WebvClient


def _html(body: str):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(body.encode())
    return handler


def test_normalize_url_drops_fragment_and_sorts_query():
    assert normalize_url("http://X.test/a?b=2&a=1#frag") == "http://x.test/a?a=1&b=2"
    assert normalize_url("javascript:alert(1)") is None
    assert normalize_url("mailto:a@b.c") is None


def test_crawler_skips_logout_binaries_and_fragments(make_server):
    hits = []

    def track(name, body="<html>ok</html>"):
        inner = _html(body)

        def handler(h):
            hits.append(name)
            inner(h)
        return handler

    root = ('<html><a href="/about#team">a</a><a href="/about">a2</a><a href="/logout">out</a>'
            '<a href="/file.pdf">pdf</a><a href="javascript:void(0)">js</a><a href="tel:123">t</a></html>')
    base = make_server({"/": track("root", root), "/about": track("about"), "/logout": track("logout"),
                        "/file.pdf": track("pdf")})
    pages = crawl(WebvClient(), base + "/", max_depth=2)
    assert hits.count("about") == 1
    assert "logout" not in hits and "pdf" not in hits
    assert {p.url for p in pages} == {base + "/", base + "/about"}


def test_crawler_records_final_url_and_drops_off_origin_redirect(make_server):
    def redirect_to(loc):
        def handler(h):
            h.send_response(302)
            h.send_header("Location", loc)
            h.end_headers()
        return handler

    root = '<html><a href="/old">o</a><a href="/away">x</a></html>'
    base = make_server({"/": _html(root), "/old": redirect_to("/new"), "/new": _html("<html>new</html>"),
                        "/away": redirect_to("http://example.invalid/")})
    pages = crawl(WebvClient(), base + "/", max_depth=2)
    urls = {p.url for p in pages}
    assert base + "/new" in urls and base + "/old" not in urls
    assert not any("example.invalid" in u for u in urls)


def test_crawler_caps_query_variants_per_path(make_server):
    links = "".join(f'<a href="/list?page={i}">{i}</a>' for i in range(30))
    base = make_server({"/": _html(f"<html>{links}</html>"), "/list": _html("<html>list</html>")})
    pages = crawl(WebvClient(), base + "/", max_depth=2, max_pages=100)
    assert sum(1 for p in pages if "/list" in p.url) == 5


def test_crawler_drops_off_origin_forms(make_server):
    body = ('<html><form action="https://other.example/collect"><input name="email"></form>'
            '<form action="/search"><input name="q"></form></html>')
    base = make_server({"/": _html(body)})
    (page,) = crawl(WebvClient(), base + "/", max_depth=0)
    assert [f.action for f in page.forms] == [base + "/search"]


def test_redirecting_and_non_html_links_keep_their_params(make_server):
    """?next= on a redirecting link and ?file= on a text download must still become injection points."""
    from webv.crawler import crawl
    from webv.http_client import WebvClient
    from webv.params import discover_injection_points

    def home(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b'<a href="/go?next=/">go</a> <a href="/download?file=a.txt">dl</a>')

    def go(h):
        h.send_response(302)
        h.send_header("Location", "/")
        h.end_headers()

    def download(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/plain")
        h.end_headers()
        h.wfile.write(b"file contents")

    base = make_server({"/": home, "/go": go, "/download": download})
    pages = crawl(WebvClient(), base + "/", max_depth=2)
    params = {(p.url.split("?")[0], p.param) for p in discover_injection_points(pages)}
    assert (base + "/go", "next") in params
    assert (base + "/download", "file") in params
