import json

from webv.checks import ScanContext
from webv.checks.graphql import check_graphql
from webv.config import ScanConfig
from webv.http_client import WebvClient


def _ctx(base):
    return ScanContext(client=WebvClient(), config=ScanConfig(url=base + "/"), payloads={})


def _json(h, obj, status=200):
    h.send_response(status)
    h.send_header("Content-Type", "application/json")
    h.end_headers()
    h.wfile.write(json.dumps(obj).encode())


def test_introspection_enabled_is_reported(make_server):
    def gql(h):
        if h.command == "POST" and "__schema" in json.loads(h.body)["query"]:
            return _json(h, {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": None,
                                                   "types": [{"name": "Query"}, {"name": "User"}, {"name": "__Type"}]}}})
        _json(h, {"errors": [{"message": "Must provide query string."}]}, 400)

    base = make_server({"/api/graphql": gql})
    (f,) = check_graphql(_ctx(base))
    assert f.url == base + "/api/graphql" and "2 types" in f.detail and "__Type" not in f.detail


def test_introspection_disabled_is_clean(make_server):
    def gql(h):
        _json(h, {"errors": [{"message": "GraphQL introspection is not allowed"}]}, 400)

    assert check_graphql(_ctx(make_server({"/graphql": gql}))) == []


def test_spa_catch_all_is_clean(make_server):
    def shell(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html><div id=root></div></html>")

    assert check_graphql(_ctx(make_server({"*": shell}))) == []
