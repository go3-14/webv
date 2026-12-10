# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`webv` is an educational CLI web vulnerability scanner (Python 3.10+, `httpx` + `beautifulsoup4` + `jinja2`). Its main purpose is teaching: every finding in the HTML report explains what the bug is, how webv detected it, its OWASP Top 10 (2021) category, and a legal place to practice it. Keep that teaching angle when you add or change checks.

## Commands

```bash
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]"                     # installs the `webv` command + pytest/ruff

ruff check .                               # lint (config in pyproject.toml)
pytest                                     # full suite
pytest tests/test_xss.py                   # one file
pytest tests/test_sqli.py::test_name -v    # one test

python main.py scan <url> --fast --i-have-permission   # quick run, skips the auth prompt
python main.py scan <url> --deep --verbose
python main.py learn xss | quickstart | list | add --type xss --payload '...'
python main.py login-test --auth auth.json <url>
```

Scans write `report_<timestamp>.html` to the current directory (gitignored). `auth.json` is gitignored; `auth.json.example` is the template.

## Architecture

The flow is `main.py` → `webv/cli.py` (argparse, authorization prompt, builds a `ScanConfig`) → `webv/scanner.run_scan()` → `webv/reporters.write_reports()`.

- **`ScanConfig` / `AuthConfig`** (`config.py`) hold every setting. `mode` is `fast | normal | deep`. `check_enabled(name)` controls individual checks. `checks`, `explain` and `use_playwright` exist on the config, but `cli.py` doesn't set `checks` or `use_playwright`, and `scanner.py` doesn't read `explain`.
- **`WebvClient`** (`http_client.py`) is the single shared `httpx` session that all checks use. It applies auth once (a static cookie/header, or a form-login POST checked with `success_indicator`), throttles requests by `delay` with a thread-safe lock, and returns `(response, transcript)`. On a network error it returns `(None, None)` instead of raising, so callers must handle `None`. Pass `capture=True` to get a `Transcript` for the report.
- **Mode behavior in `scanner.py`:**
  - Passive or baseline checks (headers, cookies, clickjacking, ssl, cors, redirect, exposed_files) always run against the start URL.
  - `fast`: tests XSS on `?q=` and SQLi on `?id=` of the target URL only. No crawl, no external tools.
  - `normal`/`deep`: runs `crawler.crawl()` (depth 1 for normal, `max_depth` for deep), then `params.discover_injection_points()` (query params plus `<form>` fields, de-duplicated as `InjectionPoint`). These points are fuzzed in a `ThreadPoolExecutor` with XSS, SQLi and SSRF. If no points are found, it falls back to `?q=`/`?id=`. Nikto runs if installed; Nmap runs only in deep mode. Time-based SQLi runs only in deep mode.
  - IDOR runs only with `--enable-idor` **and** `client.authenticated`.
- **Check modules** (`webv/checks/`) are plain functions:
  - Passive checks take a response (`check_headers(res)`).
  - Active checks take `(client, url)`, or `(client, InjectionPoint, payloads)` for the per-point fuzzers named `check_*_point`.
  - They return a list of finding dicts: `{"type", "detail", "severity": High|Medium|Low, "confidence", optional "transcript"}`.
- **Finding `type` is a key into `knowledge_base.VULN_INFO`.** The report enriches each finding with `get_info(type)` (description/risk/fix/how_detected/owasp_category/practice_target), and `learn.py` reads the same dict through `_TOPIC_ALIASES`. To add a new check, write the module, wire it into `scanner.py`, add a matching `VULN_INFO` entry, and optionally add a `learn` alias.
- **Payloads**: built-ins ship as package data in `webv/data/payloads.json`; `webv add` writes to a per-user override (`~/.config/webv/payloads.json` or `$WEBV_PAYLOADS`) that `payloads.load_payloads()` merges on top. The XSS check probes the reflection context with a random marker first (body, attribute or script), then shapes the payload for that context.
- **External tools** (`webv/external/`): `dependencies.check_external_tools()` detects nikto/nmap and the scan skips them cleanly if they're missing. Playwright is optional.
- **Reports** (`webv/reporters/`): one `ScanResult -> str` renderer per format, registered in `REPORTERS`. The HTML one is an inline Jinja2 template with autoescape on. Keep it autoescaped, because findings contain attacker payloads.

## Conventions and constraints

- The tests must never touch the real network. Use the `make_server` fixture in `tests/conftest.py`: pass it a `{path: handler_fn}` dict to get a throwaway local HTTP/1.0 server URL.
- The SSRF check is passive on purpose: it looks only at parameter names and value shapes and never tries to reach internal or metadata endpoints. IDOR findings are reported at Low confidence. Keep both conservative.
- Don't remove the authorization confirmation prompt. `--i-have-permission` is the only way to skip it.
