"""Nuclei integration (optional, like Nikto).

If `nuclei` (https://github.com/projectdiscovery/nuclei) is installed, webv
runs its community templates against the target - thousands of checks for
known CVEs, exposed panels and misconfigurations - and folds the results
into the report. Only medium/high/critical templates are run, intrusive
template tags (dos, fuzz, intrusive) are excluded, and the scan inherits
webv's proxy, headers and rate limit.
"""

from __future__ import annotations

import json
import logging
import math
import os
import subprocess
import tempfile

from ..findings import Finding
from .dependencies import check_tool

MAX_TIME_SECONDS = 300
SEVERITIES = "medium,high,critical"
EXCLUDED_TAGS = "dos,fuzz,intrusive,bruteforce"
_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def build_command(url: str, header_file: str | None = None, proxy: str | None = None,
                  rate: int | None = None, rate_period: int | None = None) -> list[str]:
    """`rate` requests per `rate_period` seconds (default: per second).
    Headers come from `header_file` (one per line), never the command line,
    where other users on the machine could read session tokens via `ps`."""
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-no-color", "-disable-update-check",
           "-severity", SEVERITIES, "-exclude-tags", EXCLUDED_TAGS, "-timeout", "10"]
    if header_file:
        cmd += ["-H", header_file]
    if proxy:
        cmd += ["-proxy", proxy]
    if rate:
        cmd += ["-rate-limit", str(rate)]
        if rate_period and rate_period > 1:
            cmd += ["-rate-limit-duration", f"{rate_period}s"]
    return cmd


def write_header_file(headers: dict) -> str | None:
    """Write headers to a private (0600) temp file for nuclei's `-H <file>`.
    The caller deletes it. Returns None when there are no headers."""
    if not headers:
        return None
    fd, path = tempfile.mkstemp(prefix="webv-nuclei-", suffix=".txt")
    with os.fdopen(fd, "w") as f:
        for name, value in headers.items():
            f.write(f"{name}: {value}\n")
    return path


def rate_for_delay(delay: float) -> tuple[int | None, int | None]:
    """webv's delay between requests -> nuclei's (rate, period in seconds).
    A delay over 1s must still throttle: 1 request per ceil(delay) seconds."""
    if not delay or delay <= 0:
        return None, None
    if delay <= 1:
        return max(1, int(1 / delay)), None
    return 1, math.ceil(delay)


def parse_nuclei(jsonl: str) -> list[Finding]:
    findings = []
    for line in jsonl.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        template = item.get("template-id") or item.get("templateID") or "unknown"
        where = item.get("matched-at") or item.get("host") or ""
        cwe = None
        for c in ((info.get("classification") or {}).get("cwe-id") or []):
            digits = "".join(ch for ch in str(c) if ch.isdigit())
            if digits:
                cwe = int(digits)
                break
        refs = info.get("reference") or []
        refs = [refs] if isinstance(refs, str) else refs
        detail = f"{info.get('name', template)} [{template}]"
        if info.get("description"):
            detail += f": {' '.join(str(info['description']).split())[:300]}"
        if refs:
            detail += f" (see {refs[0]})"
        findings.append(Finding(
            type="Nuclei Finding", url=where, key=f"{template}@{where}", cwe=cwe,
            severity=_SEVERITY.get(str(info.get("severity", "")).lower(), "Medium"),
            confidence="Medium", detail=detail,
            evidence=", ".join(str(x) for x in (item.get("extracted-results") or [])[:5]) or None,
        ))
    return findings


def nuclei_check(ctx) -> list:
    if not check_tool("nuclei"):
        logging.info("Nuclei not installed — skipping (install it to add its community templates).")
        return []
    cfg = ctx.config
    headers = {k: v for k, v in ctx.client.client.headers.items()
               if k.lower() not in ("user-agent", "accept", "accept-encoding", "connection")}
    cookie = "; ".join(f"{c.name}={c.value}" for c in ctx.client.client.cookies.jar)
    if cookie:
        headers["Cookie"] = cookie
    rate, period = rate_for_delay(cfg.delay)
    logging.info("Running Nuclei (up to %ds)...", MAX_TIME_SECONDS)
    header_file = write_header_file(headers)
    try:
        res = subprocess.run(build_command(cfg.url, header_file, cfg.proxy, rate, period), capture_output=True,
                             text=True, timeout=MAX_TIME_SECONDS)
    except subprocess.TimeoutExpired as e:
        logging.warning("Nuclei hit the %ds limit; keeping the results it produced.", MAX_TIME_SECONDS)
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return parse_nuclei(out)
    except OSError as e:
        logging.warning("Could not run nuclei: %s", e)
        return []
    finally:
        if header_file:
            os.unlink(header_file)
    return parse_nuclei(res.stdout)
