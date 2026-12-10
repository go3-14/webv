"""Nikto integration.

Runs Nikto with JSON output (to a temp file) and maps each reported item to a
Finding. Falls back to parsing the text output, skipping Nikto's banner and
summary lines ("Target IP:", "Start Time:", ...) that used to be reported as
Medium-severity findings.
"""

import json
import logging
import os
import re
import subprocess
import tempfile
from urllib.parse import urljoin

from ..findings import Finding
from .dependencies import check_tool

MAX_TIME_SECONDS = 120

_INFO_PREFIXES = (
    "target ip", "target hostname", "target port", "start time", "end time", "server:",
    "host(s) tested", "no cgi directories", "root page", "ssl info", "subject", "issuer",
    "ciphers", "platform", "retrieved", "multiple ip addresses", "scan terminated",
)
_SUMMARY_RE = re.compile(r"^\d+ (requests|host\(s\))", re.IGNORECASE)
_ITEM_RE = re.compile(r"^\+\s+(?:\[(?P<id>\d+)\]\s+)?(?:(?P<path>/\S*):\s+)?(?P<msg>.+)$")


def run_nikto(url: str) -> tuple[str, str]:
    """Returns (json_text, stdout). Either may be empty."""
    fd, out_path = tempfile.mkstemp(suffix=".json", prefix="webv-nikto-")
    os.close(fd)
    try:
        res = subprocess.run(
            ["nikto", "-h", url, "-maxtime", f"{MAX_TIME_SECONDS}s", "-nointeractive",
             "-Format", "json", "-o", out_path],
            capture_output=True, text=True, timeout=MAX_TIME_SECONDS + 30,
        )
        try:
            with open(out_path, encoding="utf-8", errors="replace") as f:
                json_text = f.read()
        except OSError:
            json_text = ""
        return json_text, res.stdout
    except FileNotFoundError:
        logging.error("Nikto is not installed or not on PATH.")
    except subprocess.TimeoutExpired:
        logging.warning("Nikto scan timed out after %d seconds.", MAX_TIME_SECONDS + 30)
    except subprocess.SubprocessError as e:
        logging.error("Nikto failed: %s", e)
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass
    return "", ""


def _finding(base_url: str, msg: str, path: str | None, nikto_id: str | None) -> Finding:
    url = urljoin(base_url, path) if path and base_url else (base_url or "")
    ref = f" [nikto {nikto_id}]" if nikto_id else ""
    return Finding(
        type="Nikto Finding",
        url=url,
        key=nikto_id or msg,
        detail=f"{msg}{ref}",
        severity="Low",
        confidence="Low",
    )


def parse_nikto_json(text: str, base_url: str = "") -> list:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    hosts = data if isinstance(data, list) else [data]
    findings = []
    for host in hosts:
        if not isinstance(host, dict):
            continue
        for item in host.get("vulnerabilities", []) or []:
            msg = str(item.get("msg", "")).strip()
            if msg:
                findings.append(_finding(base_url, msg, item.get("url"), str(item.get("id") or "") or None))
    return findings


def parse_nikto(output: str, base_url: str = "") -> list:
    """Text-output fallback."""
    findings = []
    for line in output.splitlines():
        m = _ITEM_RE.match(line.strip())
        if not m:
            continue
        msg = m.group("msg").strip()
        if msg.lower().startswith(_INFO_PREFIXES) or _SUMMARY_RE.match(msg):
            continue
        findings.append(_finding(base_url, msg, m.group("path"), m.group("id")))
    return findings


def nikto_check(url: str) -> list:
    """Registry entry point: run Nikto only if it's installed."""
    if not check_tool("nikto"):
        logging.info("Nikto not installed — skipping (install it to enable this check).")
        return []
    logging.info("Running Nikto (up to %ds)...", MAX_TIME_SECONDS)
    json_text, stdout = run_nikto(url)
    findings = parse_nikto_json(json_text, url) if json_text.strip() else []
    return findings or parse_nikto(stdout, url)
