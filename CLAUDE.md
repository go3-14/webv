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

The flow is `main.py`/`webv` console script → `webv/cli.py` (argparse, `webv.toml` defaults via `settings.py`, authorization prompt, builds a `ScanConfig`) → `scanner.run_scan()` (applies the baseline, writes reports) → `scanner.execute_scan()` returns a `ScanResult` → `reporters.write_reports()` + `summary.print_summary()`. Exit codes: 0 clean, 1 findings ≥ `--fail-on`, 2 error, 130 interrupted.

- **`ScanConfig` / `AuthConfig`** (`config.py`) hold every setting. `AuthConfig.from_dict` rejects unknown keys (keys starting with `_` are comments).
- **`WebvClient`** (`http_client.py`) is the single shared `httpx` session. It applies auth (cookie/bearer/headers, or a form/JSON login that carries hidden CSRF fields and can extract a token via `token_path`), re-logs in when the session looks expired, throttles by `delay`, retries 429/503 with backoff, and counts `stats`. It returns `(response, transcript)`, or `(None, None)` on network error, so callers must handle `None`.
- **Findings** (`findings.py`): checks return `Finding` objects (`Severity`/`Confidence` enums, `fingerprint` used for dedupe, baselines and SARIF). `dedupe()` collapses site-wide findings into one with `also_seen_on`.
- **Check registry** (`checks/__init__.py`): each `CheckSpec` has `name`, `kind` (`response` = passive on every crawled page, `site` = once per target, `point` = per `InjectionPoint`), `modes` and `default_on`. `select_checks()` applies mode, `--checks`/`--skip-checks` and opt-ins (idor). Checks get a `ScanContext` (client, config, payloads, cache, cancel flag).
- **Scan phases** (`scanner._run_phases`): site checks → fast mode (passive on the start page, `?q=`/`?id=` points) or crawl (`crawler.crawl`, or `js_crawler.js_crawl` with `--js`; seeded from sitemap/robots via `discovery.py`, filtered by `scope.Scope`) → passive checks on every page → `params.discover_injection_points()` + `--openapi` points (`openapi.py`) → fuzz points in a `ThreadPoolExecutor`. `--read-only` drops POST points. Ctrl+C sets `ctx.cancelled` and still returns a partial result.
- **Injection points** (`params.py`): locations `query`, `form`, `path` (`{param}` placeholder in the URL) and `json` (top-level body field). Every active check sends through `send_point()`, which keeps other params and real form defaults (CSRF tokens).
- **Finding `type` is a key into `knowledge_base.VULN_INFO`** (description/risk/fix/how_detected/owasp_category/practice_target). Reports and `learn.py` (`_TOPIC_ALIASES`) read it. To add a check: write the module, register a `CheckSpec`, add a `VULN_INFO` entry, optionally a learn alias, and tests.
- **Payloads**: built-ins in `webv/data/payloads.json` (package data); `webv add` writes a per-user override (`~/.config/webv/payloads.json` or `$WEBV_PAYLOADS`) merged on top. Vulnerable JS library ranges live in `webv/data/js_libraries.json`.
- **Time-based probes** (SQLi, command injection) share `checks/timing.py`: baseline latency, threshold, then confirmation with a zero-delay payload and a repeat.
- **External tools** (`webv/external/`): nikto/nmap are detected and skipped cleanly if missing. Playwright (`--js`) is an optional extra, imported lazily, with fallback to the HTML crawler.
- **Reports** (`webv/reporters/`): `html`, `json` (`schema_version`), `sarif` (2.1.0), `md`, registered in `REPORTERS`. The HTML one is an inline Jinja2 template with autoescape on. Keep it autoescaped, because findings contain attacker payloads.
- **Baselines** (`baseline.py`): fingerprints in `.webv-baseline.json`; matching findings are marked `suppressed` and excluded from `active_findings`.

## Conventions and constraints

- The tests must never touch the real network. Use the `make_server` fixture in `tests/conftest.py`: pass it a `{path: handler_fn}` dict to get a throwaway local HTTP/1.0 server URL.
- The SSRF check is passive on purpose: it looks only at parameter names and value shapes and never tries to reach internal or metadata endpoints. IDOR findings are reported at Low confidence. Keep both conservative.
- Don't remove the authorization confirmation prompt. `--i-have-permission` is the only way to skip it (deliberately not settable in `webv.toml`).
- Never send PUT/PATCH/DELETE (OpenAPI import skips them), and keep the default crawl excludes for logout/delete-style links.
