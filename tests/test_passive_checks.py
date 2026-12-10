"""Passive (per-response) checks added in v3, using in-memory httpx responses."""

import httpx

from webv.checks.csp import check_csp


def make_response(headers=None, body="<html></html>", url="https://app.test/", ctype="text/html"):
    hdrs = {"content-type": ctype, **(headers or {})}
    return httpx.Response(200, headers=hdrs, text=body, request=httpx.Request("GET", url))


def _keys(findings):
    return {f.key for f in findings}


def test_csp_strong_policy_passes():
    res = make_response({"Content-Security-Policy":
                         "default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; base-uri 'self'"})
    assert check_csp(res) == []


def test_csp_weak_policy_flags_each_problem():
    res = make_response({"Content-Security-Policy": "script-src * 'unsafe-inline' 'unsafe-eval'"})
    assert _keys(check_csp(res)) == {"unsafe-inline", "wildcard-source", "unsafe-eval", "no-object-src", "no-base-uri"}


def test_csp_nonce_neutralises_unsafe_inline():
    res = make_response({"Content-Security-Policy":
                         "default-src 'none'; script-src 'nonce-x' 'unsafe-inline'; base-uri 'none'"})
    assert check_csp(res) == []


def test_csp_missing_header_left_to_headers_check_and_report_only_is_info():
    assert check_csp(make_response()) == []
    (f,) = check_csp(make_response({"Content-Security-Policy-Report-Only": "default-src 'self'"}))
    assert f.severity == "Info"


def test_hsts_good_policy_passes():
    from webv.checks.hsts import check_hsts
    assert check_hsts(make_response({"Strict-Transport-Security": "max-age=31536000; includeSubDomains"})) == []


def test_hsts_weak_policies():
    from webv.checks.hsts import check_hsts
    assert _keys(check_hsts(make_response({"Strict-Transport-Security": "max-age=600"}))) == {
        "short-max-age", "no-include-subdomains"}
    assert "max-age-zero" in _keys(check_hsts(make_response({"Strict-Transport-Security": "max-age=0"})))
    assert check_hsts(make_response({"Strict-Transport-Security": "max-age=0"}, url="http://app.test/")) == []
