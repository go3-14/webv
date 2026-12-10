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


def test_info_disclosure_version_headers_and_stack_trace():
    from webv.checks.info_disclosure import check_info_disclosure
    res = make_response({"Server": "Apache/2.4.29 (Ubuntu)", "X-Powered-By": "PHP/7.2.1"},
                        body="<pre>Traceback (most recent call last):\n  File \"app.py\", line 3</pre>")
    keys = _keys(check_info_disclosure(res))
    assert keys == {"header:Server", "header:X-Powered-By", "debug:Python"}


def test_info_disclosure_quiet_on_clean_page():
    from webv.checks.info_disclosure import check_info_disclosure
    res = make_response({"Server": "nginx"}, body="<html>Version 10.2 released! Call 192.1680.1.1</html>")
    assert check_info_disclosure(res) == []


def test_info_disclosure_private_ip():
    from webv.checks.info_disclosure import check_info_disclosure
    (f,) = check_info_disclosure(make_response(body="<!-- backend: 10.0.3.17:8080 -->"))
    assert f.key == "private-ip" and "10.0.3.17" in f.detail


def test_info_disclosure_framework_signatures():

    from webv.checks.info_disclosure import check_info_disclosure
    samples = {
        "debug:Laravel / Whoops": "<h1>Exception</h1> in Illuminate\\Database\\Connection",
        "debug:Java": "java.lang.NullPointerException\n\tat org.springframework.web.Foo.bar(Foo.java:42)",
        "debug:PHP": "<b>Fatal error</b>:  Uncaught Error in /var/www/a.php on line <b>12</b>",
        "debug:Node.js": "TypeError: x\n    at Object.<anonymous> (/srv/app/index.js:10:5)",
    }
    for key, body in samples.items():
        assert key in _keys(check_info_disclosure(make_response(body=body))), key


def test_mixed_content_active_and_passive():
    from webv.checks.mixed_content import check_mixed_content
    body = ('<html><script src="http://cdn.test/a.js"></script><link rel="stylesheet" href="http://cdn.test/s.css">'
            '<link rel="canonical" href="http://app.test/"><img src="http://img.test/x.png">'
            '<script src="/local.js"></script></html>')
    findings = {f.key: f for f in check_mixed_content(make_response(body=body))}
    assert set(findings) == {"active", "passive"}
    assert "a.js" in findings["active"].detail and "canonical" not in findings["active"].detail


def test_mixed_content_ignored_on_http_pages():
    from webv.checks.mixed_content import check_mixed_content
    body = '<script src="http://cdn.test/a.js"></script>'
    assert check_mixed_content(make_response(body=body, url="http://app.test/")) == []


def test_sri_flags_only_third_party_without_integrity():
    from webv.checks.sri import check_sri
    body = ('<script src="https://cdn.other.test/lib.js"></script>'
            '<script src="https://cdn.other.test/ok.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
            '<script src="https://static.app.test/own.js"></script><script src="/rel.js"></script>'
            '<link rel="stylesheet" href="https://fonts.other.test/f.css">')
    (f,) = check_sri(make_response(body=body, url="https://www.app.test/"))
    assert "lib.js" in f.detail and "f.css" in f.detail and "ok.js" not in f.detail and "own.js" not in f.detail


def test_csrf_flags_post_form_without_token():
    from webv.checks.csrf import check_csrf_forms
    body = ('<form method="post" action="/profile"><input name="email"></form>'
            '<form method="post" action="/ok"><input type="hidden" name="csrfmiddlewaretoken" value="x">'
            '<input name="a"></form>'
            '<form method="get" action="/search"><input name="q"></form>'
            '<form method="post" action="https://payments.other.test/"><input name="n"></form>')
    (f,) = check_csrf_forms(make_response(body=body))
    assert f.key == "/profile" and f.confidence == "Medium"


def test_csrf_meta_token_counts():
    from webv.checks.csrf import check_csrf_forms
    body = '<meta name="csrf-token" content="abc"><form method="post"><input name="email"></form>'
    assert check_csrf_forms(make_response(body=body)) == []


def test_password_form_over_http_and_get():
    from webv.checks.password_forms import check_password_forms
    body = '<form action="/login"><input name="u"><input type="password" name="p"></form>'
    keys = _keys(check_password_forms(make_response(body=body, url="http://app.test/")))
    assert keys == {"cleartext", "get-method"}
    good = '<form method="post" action="/login"><input type="password" name="p"></form>'
    assert check_password_forms(make_response(body=good)) == []


def _ctx(client=None):
    from webv.checks import ScanContext
    return ScanContext(client=client, config=None)


def test_js_library_version_from_url_and_ranges():
    from webv.checks.js_libraries import identify_from_url, vulnerabilities_for
    assert identify_from_url("https://code.jquery.com/jquery-3.4.1.min.js") == ("jquery", "3.4.1")
    assert identify_from_url("https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js") == \
        ("lodash", "4.17.15")
    assert identify_from_url("https://cdn.jsdelivr.net/npm/bootstrap@4.1.0/dist/js/bootstrap.min.js") == \
        ("bootstrap", "4.1.0")
    assert vulnerabilities_for("jquery", "3.5.1") == []
    assert {v["ids"][0] for v in vulnerabilities_for("jquery", "3.4.1")} == {"CVE-2020-11022"}
    assert vulnerabilities_for("bootstrap", "3.4.1") == []
    assert len(vulnerabilities_for("bootstrap", "4.1.0")) == 1


def test_js_library_check_reports_once_per_script():
    from webv.checks.js_libraries import check_js_libraries
    ctx = _ctx()
    body = '<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script><script src="/app.js"></script>'
    (f,) = check_js_libraries(ctx, make_response(body=body))
    assert f.key == "jquery@1.12.4" and f.severity == "Medium" and "CVE-2019-11358" in f.detail
    assert check_js_libraries(ctx, make_response(body=body, url="https://app.test/other")) == []


def test_js_library_banner_detection(make_server):
    from webv.checks.js_libraries import check_js_libraries
    from webv.http_client import WebvClient

    def js(h):
        h.send_response(200)
        h.send_header("Content-Type", "application/javascript")
        h.end_headers()
        h.wfile.write(b"/*! lodash.com/license | Underscore.js */ ;(function(){var VERSION = '4.17.15';")

    base = make_server({"/static/vendor.js": js})
    body = f'<script src="{base}/static/vendor.js"></script>'
    (f,) = check_js_libraries(_ctx(WebvClient()), make_response(body=body, url=base + "/"))
    assert f.key == "lodash@4.17.15" and f.severity == "High"


def test_csp_object_src_severity_depends_on_default_src():
    (with_default,) = [f for f in check_csp(make_response({"Content-Security-Policy": "default-src 'self'; base-uri 'self'"}))
                       if f.key == "no-object-src"]
    assert with_default.severity == "Info" and "fall back to default-src ('self')" in with_default.detail
    (without,) = [f for f in check_csp(make_response({"Content-Security-Policy": "script-src 'self'; base-uri 'self'"}))
                  if f.key == "no-object-src"]
    assert without.severity == "Low"
