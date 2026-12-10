from urllib.parse import parse_qs, urlparse

from webv.checks.idor import check_idor_point
from webv.http_client import WebvClient
from webv.params import InjectionPoint


def test_idor_flags_different_record_for_adjacent_id(make_server):
    def handler(h):
        uid = parse_qs(urlparse(h.path).query).get("id", ["0"])[0]
        h.send_response(200)
        h.end_headers()
        h.wfile.write(f"profile of user {uid}".encode())

    base = make_server({"/profile": handler})
    point = InjectionPoint(url=base + "/profile?id=5", method="get", param="id", location="query",
                           original_value="5")
    findings = check_idor_point(WebvClient(), point)
    assert len(findings) == 1 and findings[0].confidence == "Low"


def test_idor_never_resubmits_post_forms(make_server):
    hits = []

    def handler(h):
        hits.append(h.command)
        h.send_response(200)
        h.end_headers()

    base = make_server({"/orders/cancel": handler})
    point = InjectionPoint(url=base + "/orders/cancel", method="post", param="order_id", location="form",
                           original_value="41")
    assert check_idor_point(WebvClient(), point) == [] and hits == []


def test_idor_skips_non_numeric_values():
    point = InjectionPoint(url="http://x/p?id=abc", method="get", param="id", location="query")
    assert check_idor_point(WebvClient(), point) == []
