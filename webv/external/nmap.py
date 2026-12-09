"""Nmap integration — ported from v1 unchanged."""

from ..findings import Finding
import logging
import subprocess
from urllib.parse import urlparse

from .dependencies import check_tool


def run_nmap(host: str) -> str:
    try:
        res = subprocess.run(
            ["nmap", "-F", host],
            capture_output=True, text=True, timeout=60,
        )
        return res.stdout
    except FileNotFoundError:
        logging.error("Nmap is not installed or not on PATH.")
        return ""
    except subprocess.TimeoutExpired:
        logging.warning("Nmap scan timed out after 60 seconds.")
        return ""
    except subprocess.SubprocessError as e:
        logging.error("Nmap failed: %s", e)
        return ""


def parse_nmap(output: str) -> list:
    findings = []
    for line in output.split("\n"):
        if "open" in line and "/tcp" in line:
            findings.append(Finding(
                type="Open Port",
                detail=line.strip(),
                severity="Medium",
                confidence="High",
            ))
    return findings


def nmap_check(url: str) -> list:
    """Registry entry point: run Nmap against the target's host, if installed."""
    if not check_tool("nmap"):
        logging.info("Nmap not installed — skipping (install it to enable this check).")
        return []
    host = urlparse(url).hostname or url
    logging.info("Running Nmap...")
    return parse_nmap(run_nmap(host))
