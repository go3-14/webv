"""Shared helpers for passive checks that inspect page markup."""

import threading
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup


def is_html(response) -> bool:
    return "html" in response.headers.get("content-type", "").lower()


def soup_for(response) -> BeautifulSoup | None:
    """Parse once per response, however many checks look at it."""
    if not is_html(response):
        return None
    cached = getattr(response, "_webv_soup", None)
    if cached is None:
        cached = BeautifulSoup(response.text, "html.parser")
        try:
            response._webv_soup = cached
        except AttributeError:  # pragma: no cover - exotic response objects
            pass
    return cached


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


MAX_SCRIPTS_PER_SCAN = 25
MAX_SCRIPT_BYTES = 3_000_000
_SCRIPT_LOCK = threading.Lock()


class _ScriptCache:
    def __init__(self):
        self.lock = threading.Lock()
        self.bodies: dict[str, tuple[str, dict] | None] = {}
        self.events: dict[str, threading.Event] = {}


def same_origin_scripts(response) -> list[str]:
    """Absolute URLs of the scripts a page loads from its own host."""
    soup = soup_for(response)
    if soup is None:
        return []
    page = str(response.url)
    out = []
    for tag in soup.find_all("script", src=True):
        src = urljoin(page, tag["src"].strip())
        if src.lower().startswith(("http://", "https://")) and host_of(src) == host_of(page) and src not in out:
            out.append(src)
    return out


def fetch_script(ctx, url: str) -> tuple[str, dict] | None:
    """(body, lower-cased headers) of a script, fetched at most once per scan
    and shared by every check; None if unavailable or over the per-scan cap."""
    if ctx is None or ctx.client is None:
        return None
    with _SCRIPT_LOCK:
        cache = ctx.cache.setdefault("scripts", _ScriptCache())
    with cache.lock:
        if url in cache.bodies:
            return cache.bodies[url]
        event = cache.events.get(url)
        owner = event is None
        if owner:
            if len(cache.events) >= MAX_SCRIPTS_PER_SCAN:
                return None
            event = cache.events[url] = threading.Event()
    if not owner:
        event.wait(timeout=60)
        return cache.bodies.get(url)
    res, _ = ctx.client.get(url)
    value = None
    if res is not None and res.status_code == 200:
        value = (res.text[:MAX_SCRIPT_BYTES], {k.lower(): v for k, v in res.headers.items()})
    with cache.lock:
        cache.bodies[url] = value
    event.set()
    return value
