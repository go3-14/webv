"""Shared helpers for passive checks that inspect page markup."""

from urllib.parse import urlsplit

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
