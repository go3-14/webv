"""Turn an OpenAPI 3 / Swagger 2 description into injection points.

APIs behind single-page apps are often invisible to an HTML crawler, but
most of them publish a spec. `webv scan <url> --openapi spec.json` tests
every documented query, path and JSON-body parameter.

Only GET and POST operations are used: PUT/PATCH/DELETE are skipped so a
scan can't overwrite or delete data. Example values come from the spec
(example / default / enum), falling back to a type-appropriate placeholder.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

from .params import InjectionPoint

SAFE_METHODS = ("get", "post")


class OpenAPIError(ValueError):
    pass


def load_spec(source: str, client=None) -> dict:
    """Read a spec from a file path or an http(s) URL (JSON, or YAML if PyYAML is installed)."""
    if source.startswith(("http://", "https://")):
        if client is None:
            raise OpenAPIError("Fetching a remote spec needs an HTTP client")
        res, _ = client.get(source)
        if res is None or res.status_code != 200:
            raise OpenAPIError(f"Could not fetch OpenAPI spec from {source}")
        text = res.text
    else:
        try:
            text = Path(source).expanduser().read_text(encoding="utf-8")
        except OSError as e:
            raise OpenAPIError(f"Could not read OpenAPI spec {source}: {e}") from e
    try:
        spec = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml  # optional dependency
        except ImportError as e:
            raise OpenAPIError("Spec is not JSON; install PyYAML to load YAML specs") from e
        try:
            spec = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise OpenAPIError(f"Could not parse OpenAPI spec: {e}") from e
    if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
        raise OpenAPIError("Not an OpenAPI/Swagger document (no 'openapi' or 'swagger' key)")
    return spec


def _resolve(spec: dict, node):
    """Follow a local $ref (#/components/schemas/X), one level at a time."""
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 10:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        target = spec
        for part in ref[2:].split("/"):
            target = target.get(part, {}) if isinstance(target, dict) else {}
        node = target
        seen += 1
    return node if isinstance(node, dict) else {}


def _example(spec: dict, schema: dict, name: str = ""):
    schema = _resolve(spec, schema or {})
    for key in ("example", "default"):
        if key in schema and not isinstance(schema[key], (dict, list)):
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    t = schema.get("type")
    fmt = schema.get("format", "")
    if t == "object" or "properties" in schema:
        return {}  # nested objects aren't injected into (callers skip dict/list values)
    if t == "array":
        return []
    if t == "integer":
        return 1
    if t == "number":
        return 1.0
    if t == "boolean":
        return True
    if fmt == "email" or "email" in name.lower():
        return "test@example.com"
    if fmt in ("uri", "url"):
        return "https://example.com/"
    return "test"


def _param_example(spec: dict, param: dict):
    if "example" in param and not isinstance(param["example"], (dict, list)):
        return param["example"]
    schema = param.get("schema") or {k: param[k] for k in ("type", "format", "enum", "default") if k in param}
    return _example(spec, schema, param.get("name", ""))


def _base_url(spec: dict, target: str) -> str:
    if "openapi" in spec:
        servers = spec.get("servers") or [{"url": "/"}]
        server = servers[0].get("url", "/")
        for var, meta in (servers[0].get("variables") or {}).items():
            server = server.replace("{" + var + "}", str(meta.get("default", "")))
        return urljoin(target, server)
    scheme = urlsplit(target).scheme
    host = spec.get("host") or urlsplit(target).netloc
    return f"{scheme}://{host}{spec.get('basePath', '')}"


def _build_url(base: str, raw_path: str, path_values: dict, query_values: dict,
               keep_placeholder: str | None = None) -> str:
    """Concrete URL for an operation; `keep_placeholder` stays as {name} for path fuzzing."""
    path = raw_path
    for pname, pval in path_values.items():
        if pname != keep_placeholder:
            path = path.replace("{" + pname + "}", str(pval))
    query = urlencode({k: str(v) for k, v in query_values.items()})
    return base + path + (f"?{query}" if query else "")


def points_from_spec(spec: dict, target: str) -> list[InjectionPoint]:
    base = _base_url(spec, target).rstrip("/")
    points: list[InjectionPoint] = []
    skipped = 0
    for raw_path, item in (spec.get("paths") or {}).items():
        item = _resolve(spec, item)
        shared = item.get("parameters", [])
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            if method.lower() not in SAFE_METHODS:
                skipped += 1
                continue
            method = method.lower()
            op = _resolve(spec, op)
            params = [_resolve(spec, p) for p in shared + op.get("parameters", [])]

            path_values = {p["name"]: _param_example(spec, p) for p in params if p.get("in") == "path" and p.get("name")}
            query_values = {p["name"]: _param_example(spec, p) for p in params if p.get("in") == "query" and p.get("name")}

            body_fields: dict = {}
            body = _resolve(spec, op.get("requestBody", {}))
            json_schema = _resolve(spec, ((body.get("content") or {}).get("application/json") or {}).get("schema", {}))
            for p in params:  # Swagger 2: in: body
                if p.get("in") == "body":
                    json_schema = _resolve(spec, p.get("schema", {}))
            for fname, fschema in (json_schema.get("properties") or {}).items():
                ex = _example(spec, fschema, fname)
                if not isinstance(ex, (dict, list)):
                    body_fields[fname] = ex

            def url_for(keep_placeholder: str | None = None, _p=raw_path, _pv=path_values, _qv=query_values) -> str:
                return _build_url(base, _p, _pv, _qv, keep_placeholder)

            for pname in path_values:
                points.append(InjectionPoint(url=url_for(keep_placeholder=pname), method=method, param=pname,
                                             location="path", original_value=str(path_values[pname]),
                                             other_fields=tuple(body_fields.items()) if method == "post" else ()))
            for qname, qval in query_values.items():
                points.append(InjectionPoint(url=url_for(), method=method, param=qname, location="query",
                                             original_value=str(qval),
                                             other_fields=tuple(body_fields.items()) if method == "post" else ()))
            if method == "post":
                for fname, fval in body_fields.items():
                    others = tuple((k, v) for k, v in body_fields.items() if k != fname)
                    points.append(InjectionPoint(url=url_for(), method="post", param=fname, location="json",
                                                 original_value=str(fval), other_fields=others))
    if skipped:
        logging.info("OpenAPI: skipped %d PUT/PATCH/DELETE operation(s) (webv never sends write methods).", skipped)
    return points
