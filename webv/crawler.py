"""Same-origin BFS crawler: discovers pages, <a> links, and <form> fields.

Kept deliberately simple (no JS execution) by default. When Playwright is
installed and --deep is used, a rendered pass can be layered on top later —
see config.ScanConfig.use_playwright — but the pure-HTML crawl below is
always the baseline so the tool has zero hard dependency on a browser.
"""

import logging
import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .http_client import WebvClient
from .scope import Scope


@dataclass
class Page:
    url: str
    status_code: int
    html: str
    forms: list = field(default_factory=list)  # list of Form
    # The raw httpx response, for passive per-page checks (headers, cookies...).
    response: object = field(default=None, repr=False, compare=False)


@dataclass
class Form:
    action: str
    method: str
    # Every named field -> the value a browser would submit by default
    # (hidden CSRF tokens, pre-filled inputs, selected options, ...).
    fields: dict
    # The subset worth injecting into (not submit buttons / file inputs).
    fuzzable: list = field(default_factory=list)
    enctype: str = "application/x-www-form-urlencoded"

    def __post_init__(self):
        if isinstance(self.fields, (list, tuple)):  # convenience: names only
            self.fields = {name: "" for name in self.fields}
        if not self.fuzzable:
            self.fuzzable = list(self.fields)


# Best-effort: pick up obvious fetch('/api/...')-style calls in inline <script>
# blocks so simple JSON APIs get discovered without running a real JS engine.
_JS_FETCH_RE = re.compile(r"""(?:fetch|axios\.(?:get|post))\(\s*['"]([^'"]+)['"]""")


_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".pdf", ".zip", ".gz", ".tgz", ".rar", ".7z", ".tar", ".dmg", ".exe", ".iso",
    ".mp3", ".mp4", ".webm", ".avi", ".mov", ".wav", ".ogg",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".css", ".js", ".mjs", ".map",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}

# Cap on distinct query strings followed for one path, so ?page=1..10000
# or calendar links can't eat the whole crawl budget.
MAX_VARIANTS_PER_PATH = 5


def normalize_url(url: str) -> str | None:
    """Canonical form used for de-duplication; None if not crawlable."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return None  # javascript:, mailto:, tel:, data:, ...
    path = parts.path or "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, query, ""))


def _is_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    dot = path.rfind(".")
    return dot != -1 and path[dot:] in _SKIP_EXTENSIONS


_NON_FUZZABLE_TYPES = {"submit", "button", "image", "reset", "file"}


def _field_default(tag) -> str | None:
    """The value a browser would send for this field, or None if it sends nothing."""
    name = tag.name
    if name == "textarea":
        return tag.get_text() or ""
    if name == "select":
        options = tag.find_all("option")
        chosen = next((o for o in options if o.has_attr("selected")), options[0] if options else None)
        if chosen is None:
            return ""
        return chosen.get("value", chosen.get_text(strip=True))
    itype = (tag.get("type") or "text").lower()
    if itype in ("checkbox", "radio"):
        return tag.get("value", "on") if tag.has_attr("checked") else None
    if itype in ("submit", "button", "image", "reset", "file"):
        return tag.get("value", "")
    return tag.get("value", "")


def _parse_forms(soup: BeautifulSoup, page_url: str) -> list:
    forms = []
    for tag in soup.find_all("form"):
        action = urljoin(page_url, tag.get("action") or page_url)
        method = (tag.get("method") or "get").lower()
        if method not in ("get", "post"):
            method = "get"  # e.g. method="dialog": browsers fall back to GET semantics
        fields: dict = {}
        fuzzable: list = []
        for inp in tag.find_all(["input", "textarea", "select"]):
            fname = inp.get("name")
            if not fname:
                continue
            itype = (inp.get("type") or "text").lower() if inp.name == "input" else inp.name
            default = _field_default(inp)
            if default is None:
                # Unchecked checkbox/radio: still a valid place to inject, but
                # a browser wouldn't send it by default.
                if itype == "radio" and fname in fields:
                    continue
                default = inp.get("value", "on")
                if fname not in fields:
                    fields[fname] = default
            elif fname not in fields or (itype in ("radio", "checkbox")):
                fields[fname] = default
            if itype not in _NON_FUZZABLE_TYPES and fname not in fuzzable:
                fuzzable.append(fname)
        if fields:
            enctype = (tag.get("enctype") or "application/x-www-form-urlencoded").lower()
            forms.append(Form(action=action, method=method, fields=fields, fuzzable=fuzzable, enctype=enctype))
    return forms


def crawl(client: WebvClient, start_url: str, max_depth: int = 2, max_pages: int = 25,
          scope: Scope | None = None, seeds: list[str] | None = None, on_page=None,
          stats: dict | None = None) -> list[Page]:
    """Breadth-first crawl within `scope` (default: same origin, minus logout/
    delete-style links). Returns every HTML page fetched (including the start
    page), each with its in-scope forms attached. `seeds` (e.g. from
    sitemap.xml) are queued at depth 1."""
    start = normalize_url(start_url) or start_url
    scope = scope or Scope.build(start)
    seen = {start}
    variants: dict[str, int] = {}
    queue = deque([(start, 0)])
    pages: list[Page] = []
    fetched_final: set[str] = set()
    # URLs whose query parameters are worth testing even though they aren't
    # HTML pages we keep: links that redirect (?next=...) and non-HTML
    # endpoints (downloads, JSON APIs: ?file=..., ?id=...).
    param_only: dict[str, Page] = {}

    def keep_params(u: str, status: int) -> None:
        if urlsplit(u).query and u not in param_only:
            param_only[u] = Page(url=u, status_code=status, html="")

    def enqueue(raw: str, base: str, depth: int) -> None:
        full = normalize_url(urljoin(base, raw.strip()))
        if not full or full in seen or _is_asset(full):
            return
        if not scope.allows(full):
            if stats is not None:
                stats["out_of_scope"] = stats.get("out_of_scope", 0) + 1
            seen.add(full)
            return
        path_key = urlsplit(full)._replace(query="").geturl()
        if urlsplit(full).query:
            if variants.get(path_key, 0) >= MAX_VARIANTS_PER_PATH:
                return
            variants[path_key] = variants.get(path_key, 0) + 1
        seen.add(full)
        queue.append((full, depth))

    for seed in seeds or []:
        enqueue(seed, start, 1)

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        res, _ = client.get(url)
        if res is None:
            continue
        if res.is_redirect and (pages or url != start):
            # The client didn't follow it: it leads out of scope or to an excluded URL.
            keep_params(url, res.status_code)
            continue

        final_url = normalize_url(str(res.url)) or str(res.url)
        if res.history and url != final_url:
            keep_params(url, res.history[0].status_code)
        if final_url != start and not scope.allows(final_url):
            logging.debug("Skipping %s: redirected out of scope to %s", url, final_url)
            continue
        if final_url in fetched_final:
            continue  # two links redirecting to the same page
        fetched_final.add(final_url)

        ctype = res.headers.get("content-type", "").lower()
        is_html = "html" in ctype
        html = res.text if is_html else ""
        soup = BeautifulSoup(html, "html.parser") if html else None
        forms = [f for f in _parse_forms(soup, final_url) if scope.allows(f.action)] if soup else []
        if is_html or not pages:
            pages.append(Page(url=final_url, status_code=res.status_code, html=html, forms=forms, response=res))
            if on_page:
                on_page(len(pages), len(queue), final_url)
        else:
            keep_params(final_url, res.status_code)

        if depth >= max_depth or soup is None:
            continue

        for tag in soup.find_all(["a", "area"]):
            href = tag.get("href")
            if href and not href.startswith("#"):
                enqueue(href, final_url, depth + 1)
        for tag in soup.find_all(["iframe", "frame"]):
            if tag.get("src"):
                enqueue(tag["src"], final_url, depth + 1)
        for script in soup.find_all("script"):
            for match in _JS_FETCH_RE.findall(script.get_text() or ""):
                enqueue(match, final_url, depth + 1)

    known = {p.url for p in pages}
    extra = [p for u, p in param_only.items() if u not in known]
    logging.info("Crawl discovered %d page(s)%s.", len(pages),
                 f" and {len(extra)} other parameterised URL(s)" if extra else "")
    return pages + extra
