"""Exposed JavaScript source maps.

Production bundles are minified, but a published .map file lets anyone
rebuild the original source tree, often with comments, internal API routes
and sometimes credentials. webv looks for the map a script points to
(`//# sourceMappingURL=` or a SourceMap header), falling back to
`<script>.map`, and only reports it if the URL really serves a source map
(JSON with "version", "sources" and "mappings").
"""

from __future__ import annotations

import json
import re
import threading
from urllib.parse import urljoin

from ..findings import Finding
from .html_utils import fetch_script, same_origin_scripts

_MAP_COMMENT_RE = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*(?:\*/)?\s*$", re.MULTILINE)
MAX_MAP_PROBES = 15
_LOCK = threading.Lock()


def map_url_for(script_url: str, body: str, headers: dict) -> tuple[str, bool]:
    """(map URL, declared?) — declared when the script itself names its map."""
    ref = headers.get("sourcemap") or headers.get("x-sourcemap")
    if not ref:
        refs = _MAP_COMMENT_RE.findall(body[-4096:])
        ref = refs[-1] if refs else None  # the last comment wins, as in browsers
    if ref and not ref.startswith("data:"):
        return urljoin(script_url, ref), True
    return script_url.split("?", 1)[0] + ".map", False


def parse_source_map(text: str) -> dict | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if isinstance(data, dict) and "mappings" in data and isinstance(data.get("sources"), list) and "version" in data:
        return data
    return None


def _claim(ctx, url: str) -> bool:
    """Probe each map URL once per scan, up to MAX_MAP_PROBES."""
    with _LOCK:
        probed = ctx.cache.setdefault("source_maps", set())
        if url in probed or len(probed) >= MAX_MAP_PROBES:
            return False
        probed.add(url)
        return True


def check_source_maps(ctx, response) -> list:
    if ctx is None or ctx.client is None:
        return []
    findings = []
    for script in same_origin_scripts(response):
        fetched = fetch_script(ctx, script)
        if fetched is None:
            continue
        map_url, declared = map_url_for(script, *fetched)
        if not _claim(ctx, map_url):
            continue
        res, transcript = ctx.client.get(map_url, capture=True)
        if res is None or res.status_code != 200:
            continue
        data = parse_source_map(res.text)
        if data is None:
            continue
        sources = [s for s in data["sources"] if isinstance(s, str)]
        with_content = bool(data.get("sourcesContent"))
        sample = ", ".join(sources[:5]) + (f" (+{len(sources) - 5} more)" if len(sources) > 5 else "")
        findings.append(Finding(
            type="Exposed Source Map", url=map_url, key=map_url, cwe=540,
            severity="Medium" if with_content else "Low", confidence="High",
            detail=(f"Source map for {script} is public{' (referenced by the script)' if declared else ''}: "
                    f"{len(sources)} original file(s){' with their full source code' if with_content else ''} — "
                    f"{sample}"),
            evidence=sample,
            transcript=transcript.as_dict() if transcript else None,
        ))
    return findings
