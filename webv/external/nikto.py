"""Nikto integration — ported from v1 unchanged."""

import logging
import subprocess

from ..findings import Finding
from .dependencies import check_tool


def run_nikto(url: str) -> str:
    try:
        res = subprocess.run(
            ["nikto", "-h", url, "-maxtime", "20"],
            capture_output=True, text=True, timeout=60,
        )
        return res.stdout
    except FileNotFoundError:
        logging.error("Nikto is not installed or not on PATH.")
        return ""
    except subprocess.TimeoutExpired:
        logging.warning("Nikto scan timed out after 60 seconds.")
        return ""
    except subprocess.SubprocessError as e:
        logging.error("Nikto failed: %s", e)
        return ""


def parse_nikto(output: str) -> list:
    findings = []
    for line in output.split("\n"):
        if line.startswith("+ ") and len(line) > 3:
            findings.append(Finding(
                type="Nikto Finding",
                detail=line.strip(),
                severity="Medium",
                confidence="Low",
            ))
    return findings


def nikto_check(url: str) -> list:
    """Registry entry point: run Nikto only if it's installed."""
    if not check_tool("nikto"):
        logging.info("Nikto not installed — skipping (install it to enable this check).")
        return []
    logging.info("Running Nikto...")
    return parse_nikto(run_nikto(url))
