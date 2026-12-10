"""GraphQL introspection and exposed IDEs.

Introspection lets anyone download the complete API schema — every type,
field, mutation and argument, including the "internal" ones the front-end
never calls. Useful in development, a gift to attackers in production.
webv probes the usual endpoint paths with a tiny, read-only introspection
query and also looks for an exposed GraphiQL / Playground IDE.
"""

from __future__ import annotations

from urllib.parse import urljoin

from ..findings import Finding

PATHS = ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/api/v1/graphql", "/gql", "/query",
         "/graphql/console", "/graphiql"]
PROBE = {"query": "query webvIntrospectionProbe { __schema { queryType { name } mutationType { name } "
                  "types { name kind } } }"}
IDE_MARKERS = ("graphiql", "graphql playground", "graphql-playground", "apollo sandbox", "altair graphql")
INTERNAL_PREFIXES = ("__",)


def _schema(res) -> dict | None:
    try:
        data = res.json()
    except ValueError:
        return None
    schema = (data.get("data") or {}).get("__schema") if isinstance(data, dict) else None
    return schema if isinstance(schema, dict) else None


def check_graphql(ctx) -> list:
    client, base = ctx.client, ctx.config.url
    findings, ide_reported = [], False
    for path in PATHS:
        if ctx.cancelled.is_set():
            break
        url = urljoin(base, path)
        res, transcript = client.post(url, json=PROBE, capture=True, headers={"Accept": "application/json"})
        schema = _schema(res) if res is not None and res.status_code < 500 else None
        if schema is not None:
            types = [t.get("name", "") for t in schema.get("types") or [] if isinstance(t, dict)]
            own = [t for t in types if t and not t.startswith(INTERNAL_PREFIXES)]
            mutations = (schema.get("mutationType") or {}).get("name")
            findings.append(Finding(
                type="GraphQL Introspection Enabled", url=url, key=url, cwe=200, severity="Low", confidence="High",
                detail=f"Introspection is enabled: anyone can download the full API schema ({len(own)} types"
                       + (", including mutations" if mutations else "") + f"), e.g. {', '.join(own[:8])}.",
                evidence=", ".join(own[:30]),
                transcript=transcript.as_dict() if transcript else None,
            ))
        if not ide_reported:
            page, _ = client.get(url, headers={"Accept": "text/html"})
            if page is not None and page.status_code == 200 and "html" in page.headers.get("content-type", "") \
                    and any(m in page.text.lower() for m in IDE_MARKERS):
                ide_reported = True
                findings.append(Finding(
                    type="GraphQL Introspection Enabled", url=url, key="ide", cwe=200, severity="Low",
                    confidence="Medium",
                    detail=f"An interactive GraphQL IDE (GraphiQL / Playground) is served at {url} — "
                           "it makes exploring and querying the API trivial.",
                ))
        if schema is not None:
            break  # one endpoint is enough; the others are usually aliases
    return findings
