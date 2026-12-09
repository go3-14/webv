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
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .http_client import WebvClient


@dataclass
class Page:
    url: str
    status_code: int
    html: str
    forms: list = field(default_factory=list)  # list of dicts: method, action, fields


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


def _same_origin(base: str, candidate: str) -> bool:
    return urlparse(base).netloc == urlparse(candidate).netloc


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


def crawl(client: WebvClient, start_url: str, max_depth: int = 2, max_pages: int = 25) -> list[Page]:
    """Breadth-first, same-origin crawl. Returns every page fetched (including
    the start page), each with its discovered forms attached."""
    seen = {start_url}
    queue = deque([(start_url, 0)])
    pages: list[Page] = []

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        res, _ = client.get(url)
        if res is None:
            continue

        html = res.text if "html" in res.headers.get("content-type", "") else ""
        soup = BeautifulSoup(html, "html.parser") if html else None
        forms = _parse_forms(soup, url) if soup else []
        pages.append(Page(url=url, status_code=res.status_code, html=html, forms=forms))

        if depth >= max_depth:
            continue

        if soup:
            for tag in soup.find_all("a"):
                href = tag.get("href")
                if not href or href.startswith("#") or href.startswith("mailto:"):
                    continue
                full = urljoin(url, href)
                if _same_origin(start_url, full) and full not in seen:
                    seen.add(full)
                    queue.append((full, depth + 1))

            for script in soup.find_all("script"):
                for match in _JS_FETCH_RE.findall(script.get_text() or ""):
                    full = urljoin(url, match)
                    if _same_origin(start_url, full) and full not in seen:
                        seen.add(full)
                        queue.append((full, depth + 1))

    logging.info("Crawl discovered %d page(s).", len(pages))
    return pages
