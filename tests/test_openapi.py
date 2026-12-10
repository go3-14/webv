import json

import pytest

from webv.openapi import OpenAPIError, load_spec, points_from_spec

SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 7}}],
            "get": {"parameters": [{"name": "fields", "in": "query", "schema": {"type": "string", "enum": ["name"]}}]},
            "delete": {},
        },
        "/search": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "$ref": "#/components/schemas/Search"}}}}}},
    },
    "components": {"schemas": {"Search": {"type": "object", "properties": {
        "term": {"type": "string"}, "limit": {"type": "integer", "default": 10}, "filters": {"type": "object"}}}}},
}


def test_points_from_openapi3():
    points = {(p.location, p.param): p for p in points_from_spec(SPEC, "https://app.test/")}
    assert set(points) == {("path", "id"), ("query", "fields"), ("json", "term"), ("json", "limit")}
    path_point = points[("path", "id")]
    assert path_point.url == "https://app.test/api/v1/users/{id}?fields=name" and path_point.original_value == "7"
    assert points[("query", "fields")].url == "https://app.test/api/v1/users/7?fields=name"
    assert dict(points[("json", "term")].other_fields) == {"limit": 10}
    assert all(p.method in ("get", "post") for p in points.values())  # DELETE skipped


def test_query_params_of_post_operations_are_sent_with_post(make_server):
    from webv.http_client import WebvClient
    from webv.params import send_point

    spec = {"openapi": "3.0.0", "paths": {"/search": {"post": {"parameters": [
        {"name": "term", "in": "query", "schema": {"type": "string", "example": "a"}}]}}}}
    (p,) = points_from_spec(spec, "https://app.test/")
    assert p.location == "query" and p.method == "post"

    seen = []

    def handler(h):
        seen.append((h.command, h.path))
        h.send_response(200)
        h.end_headers()

    base = make_server({"/search": handler})
    (p,) = points_from_spec(spec, base + "/")
    send_point(WebvClient(), p, "x1")
    assert seen == [("POST", "/search?term=x1")]


def test_points_from_swagger2():
    spec = {"swagger": "2.0", "basePath": "/v2", "paths": {"/pet": {"post": {"parameters": [
        {"in": "body", "name": "body", "schema": {"properties": {"name": {"type": "string", "example": "rex"}}}}]}}}}
    (p,) = points_from_spec(spec, "http://pets.test/")
    assert p.url == "http://pets.test/v2/pet" and p.location == "json" and p.original_value == "rex"


def test_load_spec_rejects_non_specs(tmp_path):
    f = tmp_path / "x.json"
    f.write_text(json.dumps({"hello": 1}))
    with pytest.raises(OpenAPIError):
        load_spec(str(f))
    with pytest.raises(OpenAPIError):
        load_spec(str(tmp_path / "missing.json"))


def test_json_and_path_points_are_fuzzed(make_server, tmp_path):
    """End to end: SQLi in a JSON body field and XSS in a path param, found only via the spec."""
    from webv.config import ScanConfig
    from webv.scanner import execute_scan

    def search(h):
        body = json.loads(h.body or b"{}")
        h.send_response(500 if "'" in str(body.get("term", "")) else 200)
        h.send_header("Content-Type", "application/json")
        h.end_headers()
        msg = "sqlite3.OperationalError: unrecognized token" if "'" in str(body.get("term", "")) else "[]"
        h.wfile.write(msg.encode())

    def user(h):
        uid = h.path.split("/")[-1].split("?")[0]
        from urllib.parse import unquote
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(f"<html>user {unquote(uid)}</html>".encode())

    def root(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"<html>spa</html>")

    routes = {"/": root, "/api/v1/search": search}
    base = make_server(routes)
    for i in ["7", "1"]:
        routes[f"/api/v1/users/{i}"] = user
    routes["*"] = user  # /api/v1/users/<payload>
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    cfg = ScanConfig(url=base + "/", mode="normal", checks={"xss", "sqli"}, i_have_permission=True,
                     openapi=str(spec), use_sitemap=False)
    found = {(f.type, f.param) for f in execute_scan(cfg).findings}
    assert ("SQL Injection", "term") in found
    assert ("XSS", "id") in found
