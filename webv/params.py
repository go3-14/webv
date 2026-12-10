"""Turn crawled pages into a flat list of concrete injection points to fuzz.

v1 only ever tested ?q= and ?id= on the start URL. This collects every query
string param already on a URL, every <form> field discovered by the crawler,
and de-duplicates so the same (url, param) pair isn't tested twice.
"""

from dataclasses import dataclass
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlparse, urlsplit, urlunsplit

from .crawler import Page


@dataclass(frozen=True)
class InjectionPoint:
    url: str          # for query params: the page URL; for forms: the action URL
    method: str        # "get" or "post"
    param: str
    location: str       # "query" | "form" | "path" | "json"
    # Other fields of the same form as (name, default_value) pairs, submitted
    # unchanged while `param` is fuzzed (keeps CSRF tokens etc. valid).
    other_fields: tuple = ()
    # The value `param` had when discovered (query value / form default).
    original_value: str = ""

    @property
    def other_field_names(self) -> tuple:
        return tuple(name for name, _ in self.other_fields)


def discover_injection_points(pages: list[Page]) -> list[InjectionPoint]:
    points = []
    seen = set()

    def add(point: InjectionPoint):
        key = (point.url, point.method, point.param, point.location)
        if key not in seen:
            seen.add(key)
            points.append(point)

    for page in pages:
        query = parse_qs(urlparse(page.url).query, keep_blank_values=True)
        for param, values in query.items():
            add(InjectionPoint(url=page.url, method="get", param=param, location="query",
                               original_value=values[0] if values else ""))

        for form in page.forms:
            for name in form.fuzzable:
                others = tuple((k, v) for k, v in form.fields.items() if k != name)
                add(InjectionPoint(
                    url=form.action, method=form.method, param=name,
                    location="form", other_fields=others,
                    original_value=form.fields.get(name, ""),
                ))

    return points


def _other_field_values(point: InjectionPoint) -> dict:
    """Other form fields with their real defaults; empty visible fields get a
    harmless filler so 'required' validation doesn't short-circuit the request."""
    return {name: (value if value != "" else "test") for name, value in point.other_fields}


def point_url_with_value(point: InjectionPoint, value: str) -> str:
    """The point's URL with `param` set to `value`, keeping every other query
    parameter that was already on the URL (httpx's `params=` would replace the
    whole query string and silently drop them)."""
    parts = urlsplit(point.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    out = []
    for k, v in pairs:
        if k == point.param:
            if not replaced:
                out.append((k, value))
                replaced = True
            continue
        out.append((k, v))
    if not replaced:
        out.append((point.param, value))
    if point.location == "form":  # GET form: the rest of the form rides along in the query
        present = {k for k, _ in out}
        out.extend((k, v) for k, v in _other_field_values(point).items() if k not in present)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(out), ""))


def send_point(client, point: InjectionPoint, value: str, capture: bool = False, **kwargs):
    """Send one request with `value` injected into `point`. The single place
    every active check goes through, so GET/POST handling stays consistent.

    Locations: "query" and "form" (crawled), plus "path" (a {param} placeholder
    in the URL) and "json" (a top-level field of a JSON body) from OpenAPI.
    """
    if point.location == "path":
        url = point.url.replace("{" + point.param + "}", quote(str(value), safe=""))
        if point.method == "get":
            return client.get(url, capture=capture, **kwargs)
        return client.request(point.method.upper(), url, capture=capture,
                              json=dict(point.other_fields) or None, **kwargs)
    if point.location == "json":
        body = dict(point.other_fields)
        body[point.param] = value
        return client.request(point.method.upper(), point.url, capture=capture, json=body, **kwargs)
    if point.method == "get":
        return client.get(point_url_with_value(point, value), capture=capture, **kwargs)
    if point.location == "query":  # e.g. POST /search?term= from an OpenAPI spec
        return client.request(point.method.upper(), point_url_with_value(point, value), capture=capture,
                              json=dict(point.other_fields) or None, **kwargs)
    data = _other_field_values(point)
    data[point.param] = value
    return client.post(point.url, data=data, capture=capture, **kwargs)
