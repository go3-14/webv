"""Seed the crawler from robots.txt and sitemap.xml.

- sitemap.xml (and every `Sitemap:` line in robots.txt) lists pages the site
  wants found, including ones no link points to.
- robots.txt `Disallow:` paths are often exactly the interesting ones (admin
  panels, internal tools), so they're crawled too — unless --respect-robots
  is set, in which case they're excluded instead.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree

from .http_client import WebvClient

MAX_SITEMAP_URLS = 500
MAX_SITEMAP_FILES = 5


@dataclass
class RobotsInfo:
    disallowed: list[str] = field(default_factory=list)   # path prefixes for User-agent: *
    sitemaps: list[str] = field(default_factory=list)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))


def parse_robots(text: str, origin: str) -> RobotsInfo:
    info = RobotsInfo()
    applies = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (x.strip() for x in line.split(":", 1))
        key = key.lower()
        if key == "user-agent":
            applies = value == "*"
        elif key == "disallow" and applies and value:
            info.disallowed.append(value)
        elif key == "sitemap" and value:
            info.sitemaps.append(urljoin(origin + "/", value))
    return info


def fetch_robots(client: WebvClient, start_url: str) -> RobotsInfo:
    origin = _origin(start_url)
    res, _ = client.get(origin + "/robots.txt")
    if res is None or res.status_code != 200 or "html" in res.headers.get("content-type", "").lower():
        return RobotsInfo()
    return parse_robots(res.text, origin)


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_sitemap(xml_text: str) -> tuple[list[str], list[str]]:
    """Returns (page_urls, nested_sitemap_urls)."""
    if re.search(r"<!(DOCTYPE|ENTITY)", xml_text[:4096], re.IGNORECASE):
        return [], []  # sitemaps never need a DTD; refuse entity-expansion tricks
    try:
        root = ElementTree.fromstring(xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text)
    except ElementTree.ParseError:
        return [], []
    pages, nested = [], []
    for el in root.iter():
        if _strip_ns(el.tag) == "loc" and el.text:
            (nested if _strip_ns(root.tag) == "sitemapindex" else pages).append(el.text.strip())
    return pages, nested


def sitemap_urls(client: WebvClient, start_url: str, extra_sitemaps: list[str] | None = None) -> list[str]:
    queue = list(dict.fromkeys((extra_sitemaps or []) + [_origin(start_url) + "/sitemap.xml"]))
    seen, urls = set(), []
    while queue and len(seen) < MAX_SITEMAP_FILES and len(urls) < MAX_SITEMAP_URLS:
        sm = queue.pop(0)
        if sm in seen:
            continue
        seen.add(sm)
        res, _ = client.get(sm)
        if res is None or res.status_code != 200 or "<" not in res.text[:200]:
            continue
        pages, nested = parse_sitemap(res.text)
        urls.extend(pages[: MAX_SITEMAP_URLS - len(urls)])
        queue.extend(nested)
    return urls


def robots_disallow_regexes(info: RobotsInfo) -> list[str]:
    """robots.txt path patterns ('*' wildcard, '$' anchor) as URL-path regexes."""
    out = []
    for path in info.disallowed:
        rx = re.escape(path).replace(r"\*", ".*")
        if rx.endswith(r"\$"):
            rx = rx[:-2] + "$"
        out.append(r"^[a-z]+://[^/]+" + rx)
    return out


def discover_seeds(client: WebvClient, start_url: str, respect_robots: bool) -> tuple[list[str], list[str]]:
    """Returns (seed URLs for the crawler, extra exclude regexes)."""
    robots = fetch_robots(client, start_url)
    seeds = sitemap_urls(client, start_url, robots.sitemaps)
    excludes: list[str] = []
    if respect_robots:
        excludes = robots_disallow_regexes(robots)
    else:
        origin = _origin(start_url)
        seeds += [origin + p for p in robots.disallowed if "*" not in p and "$" not in p and p.startswith("/")]
    if seeds or robots.disallowed:
        logging.info("robots.txt/sitemap: %d seed URL(s), %d disallow rule(s)%s.", len(seeds),
                     len(robots.disallowed), " (respected)" if respect_robots else "")
    return seeds, excludes
