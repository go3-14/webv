"""Known-vulnerable / end-of-life JavaScript libraries.

Versions are read from script URLs (jquery-3.4.1.min.js, /ajax/libs/jquery/
3.4.1/, jquery@3.4.1) and, for a limited number of scripts per scan, from the
license banner at the top of the file. Ranges come from the bundled
webv/data/js_libraries.json (retire.js-style, deliberately small and curated).
"""

from __future__ import annotations

import json
import re
import threading
from functools import lru_cache
from importlib import resources
from urllib.parse import urljoin

from ..findings import Finding
from .html_utils import soup_for

MAX_SCRIPTS_FETCHED = 15
BANNER_BYTES = 4096


@lru_cache(maxsize=1)
def library_db() -> dict:
    data = json.loads(resources.files("webv").joinpath("data/js_libraries.json").read_text(encoding="utf-8"))
    for lib in data.values():
        lib["_url"] = [re.compile(p, re.IGNORECASE) for p in lib["url"]]
        lib["_banner"] = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in lib["banner"]]
    return data


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def vulnerabilities_for(lib_id: str, version: str) -> list[dict]:
    lib = library_db()[lib_id]
    v = _ver(version)
    return [vuln for vuln in lib["vulns"]
            if v < _ver(vuln["below"]) and ("atOrAbove" not in vuln or v >= _ver(vuln["atOrAbove"]))]


def identify_from_url(url: str) -> tuple[str, str] | None:
    for lib_id, lib in library_db().items():
        for rx in lib["_url"]:
            m = rx.search(url)
            if m:
                return lib_id, m.group(1)
    return None


def identify_from_content(text: str) -> tuple[str, str] | None:
    head = text[:BANNER_BYTES]
    for lib_id, lib in library_db().items():
        for rx in lib["_banner"]:
            m = rx.search(head)
            if m:
                return lib_id, m.group(1)
    return None


class _ScanState:
    """Per-scan memo so each script is fetched/identified at most once."""

    def __init__(self):
        self.lock = threading.Lock()
        self.seen: dict[str, tuple[str, str] | None] = {}
        self.fetched = 0


_STATE_LOCK = threading.Lock()


def _state(ctx) -> _ScanState:
    with _STATE_LOCK:
        return ctx.cache.setdefault("js_libraries", _ScanState())


def check_js_libraries(ctx, response) -> list:
    soup = soup_for(response)
    if soup is None:
        return []
    page = str(response.url)
    state = _state(ctx)
    findings = []
    for tag in soup.find_all("script", src=True):
        src = urljoin(page, tag["src"].strip())
        if not src.lower().startswith(("http://", "https://")):
            continue
        with state.lock:
            if src in state.seen:
                continue  # already reported (or not identifiable) on an earlier page
            state.seen[src] = None
            may_fetch = state.fetched < MAX_SCRIPTS_FETCHED
            if may_fetch:
                state.fetched += 1
        ident = identify_from_url(src)
        if ident is None and may_fetch and ctx.client is not None:
            res, _ = ctx.client.get(src, headers={"Range": f"bytes=0-{BANNER_BYTES - 1}"})
            if res is not None and res.status_code in (200, 206):
                ident = identify_from_content(res.text)
        with state.lock:
            state.seen[src] = ident
        if not ident:
            continue
        lib_id, version = ident
        vulns = vulnerabilities_for(lib_id, version)
        if not vulns:
            continue
        name = library_db()[lib_id]["name"]
        worst = max(vulns, key=lambda v: ["Info", "Low", "Medium", "High", "Critical"].index(v["severity"]))
        ids = sorted({i for v in vulns for i in v["ids"]})
        findings.append(Finding(
            type="Vulnerable JavaScript Library", url=src, key=f"{lib_id}@{version}", site_wide=True, cwe=1104,
            detail=f"{name} {version} (loaded by {page}) has known issues: "
                   + "; ".join(f"{v['summary']} [{', '.join(v['ids'])}]" for v in vulns),
            evidence=", ".join(ids), severity=worst["severity"], confidence="High" if "EOL" not in ids else "Medium",
        ))
    return findings
