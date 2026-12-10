from urllib.parse import parse_qs

from webv.config import ScanConfig
from webv.scanner import execute_scan


def _guestbook_app(make_server, escape: bool):
    import html
    entries = []

    def book(h):
        if h.command == "POST":
            entries.append(parse_qs(h.body.decode()).get("msg", [""])[0])
            h.send_response(200)  # no redirect, no echo: the comment only appears on /comments
            h.send_header("Content-Type", "text/html")
            h.end_headers()
            h.wfile.write(b"<html>Thanks!</html>")
            return
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b'<html><form method="post" action="/post"><input name="msg"></form>'
                      b'<a href="/comments">comments</a></html>')

    def comments(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        body = "".join(f"<p>{html.escape(e) if escape else e}</p>" for e in entries)
        h.wfile.write(f"<html>{body}</html>".encode())

    return make_server({"/": book, "/post": book, "/comments": comments})


def _scan(base, **kw):
    cfg = ScanConfig(url=base + "/", checks={"stored_xss"}, i_have_permission=True, use_sitemap=False, **kw)
    return [f for f in execute_scan(cfg).findings if f.type == "Stored XSS"]


def test_stored_xss_found_on_another_page(make_server):
    base = _guestbook_app(make_server, escape=False)
    (f,) = _scan(base)
    assert f.param == "msg" and base + "/comments" in f.detail


def test_escaped_output_is_clean(make_server):
    assert _scan(_guestbook_app(make_server, escape=True)) == []


def test_read_only_never_submits(make_server):
    assert _scan(_guestbook_app(make_server, escape=False), read_only=True) == []


def test_not_in_fast_mode(make_server):
    assert _scan(_guestbook_app(make_server, escape=False), mode="fast") == []
