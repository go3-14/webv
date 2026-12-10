"""Site-level checks added in v3."""

import httpx

from webv.checks.https_redirect import check_https_redirect, http_counterpart


class FakeClient:
    """Answers requests from a dict of (method, url) -> httpx.Response."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.calls = []

    def request(self, method, url, capture=False, follow_redirects=True, **kwargs):
        self.calls.append((method, url, kwargs))
        res = self.responses.get((method, url))
        if callable(res):
            res = res(kwargs)
        if res is None:
            return None, None
        res.request = httpx.Request(method, url, headers=kwargs.get("headers"))
        return res, None

    def get(self, url, **kw):
        return self.request("GET", url, **kw)


def test_http_counterpart():
    assert http_counterpart("https://a.test/x?y=1") == "http://a.test/x?y=1"
    assert http_counterpart("https://a.test:8443/") is None
    assert http_counterpart("http://a.test/") is None


def test_https_redirect_ok_when_redirecting():
    client = FakeClient({("GET", "http://a.test/"): httpx.Response(301, headers={"Location": "https://a.test/"})})
    assert check_https_redirect(client, "https://a.test/") == []


def test_https_redirect_flags_plain_http_content():
    client = FakeClient({("GET", "http://a.test/"): httpx.Response(200, text="hello")})
    (f,) = check_https_redirect(client, "https://a.test/")
    assert f.severity == "Medium"


def test_https_redirect_nothing_listening_is_fine():
    assert check_https_redirect(FakeClient({}), "https://a.test/") == []
