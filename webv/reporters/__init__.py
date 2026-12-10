"""Report writers. Each format is a function ScanResult -> str."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from ..results import ScanResult
from .html import render_html
from .json_report import render_json
from .markdown import render_markdown
from .sarif import render_sarif

# format name -> (file extension, renderer)
REPORTERS: dict[str, tuple[str, Callable[[ScanResult], str]]] = {
    "html": ("html", render_html),
    "json": ("json", render_json),
    "sarif": ("sarif", render_sarif),
    "md": ("md", render_markdown),
}


def available_formats() -> list[str]:
    return list(REPORTERS)


def parse_formats(value: str | None) -> list[str]:
    if not value:
        return ["html"]
    formats = [f.strip().lower() for f in value.split(",") if f.strip()]
    unknown = [f for f in formats if f not in REPORTERS]
    if unknown:
        raise ValueError(f"Unknown report format(s): {', '.join(unknown)}. "
                         f"Available: {', '.join(available_formats())}")
    return list(dict.fromkeys(formats))


def output_paths(output: str | None, formats: list[str], stamp: str | None = None) -> dict[str, Path]:
    """Where each format goes.

    output=None        -> ./report_<stamp>.<ext>
    output=<dir>/      -> <dir>/report_<stamp>.<ext>
    output=<file.ext>  -> that file (one format), or <file>.<ext> per format
    output=<file>      -> <file>.<ext> for each format
    """
    stamp = stamp or datetime.now().strftime("%Y%m%d_%H%M%S")
    if not output:
        return {f: Path(f"report_{stamp}.{REPORTERS[f][0]}") for f in formats}
    path = Path(output).expanduser()
    if path.is_dir() or output.endswith(("/", "\\")):
        return {f: path / f"report_{stamp}.{REPORTERS[f][0]}" for f in formats}
    if len(formats) == 1:  # "-o out/webv -f sarif" -> out/webv.sarif, like with several formats
        return {formats[0]: path if path.suffix else path.with_suffix(f".{REPORTERS[formats[0]][0]}")}
    stem = path.with_suffix("") if path.suffix.lstrip(".") in {REPORTERS[f][0] for f in REPORTERS} else path
    return {f: stem.with_suffix(f".{REPORTERS[f][0]}") for f in formats}


def write_reports(result: ScanResult, formats: list[str], output: str | None = None) -> list[Path]:
    if output == "-":  # stream the single requested format to stdout
        sys.stdout.write(REPORTERS[formats[0]][1](result))
        sys.stdout.flush()
        return []
    written = []
    for fmt, path in output_paths(output, formats).items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(REPORTERS[fmt][1](result), encoding="utf-8")
        logging.info("%s report saved: %s", fmt.upper(), path)
        written.append(path)
    return written
