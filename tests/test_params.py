from webv.crawler import Form, Page
from webv.params import InjectionPoint, discover_injection_points


def test_discovers_query_params():
    pages = [Page(url="http://x/?a=1&b=2", status_code=200, html="", forms=[])]
    points = discover_injection_points(pages)
    params = {p.param for p in points}
    assert params == {"a", "b"}
    assert all(p.location == "query" for p in points)


def test_discovers_form_fields_and_keeps_other_fields():
    form = Form(action="http://x/login", method="post", fields=["username", "password"])
    pages = [Page(url="http://x/", status_code=200, html="", forms=[form])]
    points = discover_injection_points(pages)
    by_param = {p.param: p for p in points}
    assert set(by_param) == {"username", "password"}
    assert by_param["username"].other_field_names == ("password",)
    assert by_param["password"].other_field_names == ("username",)


def test_deduplicates_identical_point_seen_twice():
    pages = [
        Page(url="http://x/?a=1", status_code=200, html="", forms=[]),
        Page(url="http://x/?a=1", status_code=200, html="", forms=[]),
    ]
    points = discover_injection_points(pages)
    assert len(points) == 1


def test_query_fuzzing_keeps_other_query_params(make_server):
    from urllib.parse import parse_qs, urlparse

    from webv.http_client import WebvClient
    from webv.params import send_point

    seen = {}

    def handler(h):
        seen.update(parse_qs(urlparse(h.path).query))
        h.send_response(200)
        h.end_headers()

    base = make_server({"/p": handler})
    point = InjectionPoint(url=base + "/p?page=2&id=7", method="get", param="id", location="query")
    send_point(WebvClient(), point, "PAYLOAD")
    assert seen == {"page": ["2"], "id": ["PAYLOAD"]}


def test_parse_forms_keeps_hidden_csrf_token_and_defaults():
    from bs4 import BeautifulSoup

    from webv.crawler import _parse_forms

    html = """<form method="post" action="/c">
      <input type="hidden" name="csrf" value="tok123">
      <input name="name" value="pre">
      <select name="color"><option value="r">R</option><option value="g" selected>G</option></select>
      <textarea name="body">hello</textarea>
      <input type="checkbox" name="agree" value="yes" checked>
      <input type="submit" name="go" value="Send">
    </form>"""
    (form,) = _parse_forms(BeautifulSoup(html, "html.parser"), "http://x/")
    assert form.fields == {"csrf": "tok123", "name": "pre", "color": "g", "body": "hello",
                           "agree": "yes", "go": "Send"}
    assert "go" not in form.fuzzable and "csrf" in form.fuzzable


def test_post_fuzzing_submits_real_csrf_token(make_server):
    from urllib.parse import parse_qs

    from webv.http_client import WebvClient
    from webv.params import send_point

    received = {}

    def handler(h):
        received.update(parse_qs(h.body.decode()))
        h.send_response(200)
        h.end_headers()

    base = make_server({"/c": handler})
    form = Form(action=base + "/c", method="post", fields={"csrf": "tok123", "name": ""})
    pages = [Page(url=base + "/", status_code=200, html="", forms=[form])]
    point = next(p for p in discover_injection_points(pages) if p.param == "name")
    send_point(WebvClient(), point, "PAYLOAD")
    assert received == {"csrf": ["tok123"], "name": ["PAYLOAD"]}
