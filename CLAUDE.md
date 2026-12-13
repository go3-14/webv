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

webv scan <url> --fast --i-have-permission   # quick run, skips the auth prompt (main.py is a shim for `webv`)
webv scan <url> --deep --verbose
webv learn xss [--try] | quickstart | list | add --type xss --payload '...'
webv login-test --auth auth.json <url>
webv doctor [url]                            # setup / reachability / login check
webv lab                                     # vulnerable practice app on 127.0.0.1:8088
webv diff old.json new.json                  # new / fixed findings between two JSON reports

python website/scripts/export_data.py        # refresh website/src/data/*.json after changing checks, flags or lab challenges
cd website && npm ci && npm run dev          # the project website (Vite + React + shadcn/ui), deployed to GitHub Pages

python benchmark/run.py                      # accuracy: lab + clean control site (no Docker)
python benchmark/run.py --all                # + Juice Shop and DVWA (docker compose -f benchmark/docker-compose.yml up -d)
```

Scans write `report_<timestamp>.html` to the current directory (gitignored). `auth.json` is gitignored; `auth.json.example` is the template.

## Architecture

The flow is `main.py`/`webv` console script → `webv/cli.py` (argparse, `webv.toml` defaults via `settings.py`, authorization prompt, builds a `ScanConfig`) → `scanner.run_scan()` (applies the baseline, writes reports) → `scanner.execute_scan()` returns a `ScanResult` → `reporters.write_reports()` + `summary.print_summary()`. Exit codes: 0 clean, 1 findings ≥ `--fail-on`, 2 error, 130 interrupted.

- **`ScanConfig` / `AuthConfig`** (`config.py`) hold every setting. `AuthConfig.from_dict` rejects unknown keys (keys starting with `_` are comments).
- **`WebvClient`** (`http_client.py`) is the single shared `httpx` session. It applies auth (cookie/bearer/headers, or a form/JSON login that carries hidden CSRF fields and can extract a token via `token_path`), re-logs in when the session looks expired, throttles by `delay`, retries 429/503 with backoff, and counts `stats`. It returns `(response, transcript)`, or `(None, None)` on network error, so callers must handle `None`.
- **Findings** (`findings.py`): checks return `Finding` objects (`Severity`/`Confidence` enums, `fingerprint` used for dedupe, baselines and SARIF). `dedupe()` collapses site-wide findings into one with `also_seen_on`.
- **Check registry** (`checks/__init__.py`): each `CheckSpec` has `name`, `kind` (`response` = passive on every crawled page, `site` = once per target, `point` = per `InjectionPoint`, `after` = once after fuzzing, with `ctx.pages`/`ctx.points` filled), `modes` and `default_on`. `select_checks()` applies mode, `--checks`/`--skip-checks` and opt-ins (idor, login_rate_limit). Checks get a `ScanContext` (client, config, payloads, cache, cancel flag, coverage, pages, points). Scripts are fetched once per scan through `html_utils.fetch_script()`; use it rather than fetching JS again.
- **Scan phases** (`scanner._run_phases`): site checks → fast mode (passive on the start page, `?q=`/`?id=` points) or crawl (`crawler.crawl`, or `js_crawler.js_crawl` with `--js`; seeded from sitemap/robots via `discovery.py`, filtered by `scope.Scope`) → passive checks on every page → `params.discover_injection_points()` + `--openapi` points (`openapi.py`) → fuzz points in a `ThreadPoolExecutor` → `after` checks (stored XSS, DOM XSS, login rate limit). `--read-only` drops POST points. Ctrl+C sets `ctx.cancelled` and still returns a partial result. The crawler also keeps parameter-only pages (redirecting links, non-HTML endpoints) so their query params get fuzzed; passive checks skip pages without a `response`.
- **Coverage** (`coverage.py`): the scanner records pages/forms/points/auth/request errors/skipped and crashed checks on `result.coverage`; `Coverage.evaluate()` turns gaps into `result.warnings` (shown everywhere; `--strict` exits 2). When you add a check that can't run in some setups, call `ctx.coverage.skip(name, reason)` instead of returning silently.
- **Injection points** (`params.py`): locations `query`, `form`, `path` (`{param}` placeholder in the URL) and `json` (top-level body field). Every active check sends through `send_point()`, which keeps other params and real form defaults (CSRF tokens).
- **Finding `type` is a key into `knowledge_base.VULN_INFO`** (description/risk/fix/how_detected/owasp_category/practice_target). Reports and `learn.py` (`_TOPIC_ALIASES`) read it. To add a check: write the module, register a `CheckSpec`, add a `VULN_INFO` entry, optionally a learn alias, and tests.
- **Payloads**: built-ins in `webv/data/payloads.json` (package data); `webv add` writes a per-user override (`~/.config/webv/payloads.json` or `$WEBV_PAYLOADS`) merged on top. Vulnerable JS library ranges live in `webv/data/js_libraries.json`.
- **Time-based probes** (SQLi, command injection) share `checks/timing.py`: baseline latency, threshold, then confirmation with a zero-delay payload and a repeat.
- **External tools** (`webv/external/`): nikto/nmap/nuclei are detected and skipped cleanly if missing. Playwright (`--js`) is an optional extra, imported lazily, with fallback to the HTML crawler.
- **Reports** (`webv/reporters/`): `html`, `json` (`schema_version`), `sarif` (2.1.0), `md`, registered in `REPORTERS`. The HTML one is an inline Jinja2 template with autoescape on. Keep it autoescaped, because findings contain attacker payloads. Transcripts carry a `curl` reproduce command (`reproduce.py`) that replaces credential-looking headers with placeholders; never put real secrets in a finding (the secrets check masks values and attaches no transcript). `--compare`/`webv diff` (`diff.py`) match findings by `Finding.fingerprint`, like baselines.
- **Practice lab** (`webv/lab/app.py`): `CHALLENGES` lists every simulated bug (expected finding type and param, optional `/safe/` twin, `deep_only`/`needs_js`). `tests/test_lab.py` deep-scans it and requires every challenge to be found and nothing on `/safe/` routes; `benchmark/run.py` scores it too. Add a challenge when you add a check. Keep it simulated (no shell, no real file reads, no outbound requests) and bound to 127.0.0.1. Build fake secrets at runtime from pieces so the repo never contains key-like strings.
- **Website** (`website/`): Vite + React + Tailwind + shadcn/ui, bundled fonts, no external requests. Checks, lab challenges, CLI flags and the version are exported from the code by `website/scripts/export_data.py` into `website/src/data/` (committed). `tests/test_site.py` fails when those files are stale or an internal link points at a missing route, so re-run the export when you add a check, flag or challenge. `pages.yml` builds and deploys it.
- **Baselines** (`baseline.py`): fingerprints in `.webv-baseline.json`; matching findings are marked `suppressed` and excluded from `active_findings`.

## Conventions and constraints

- The tests must never touch the real network. Use the `make_server` fixture in `tests/conftest.py`: pass it a `{path: handler_fn}` dict to get a throwaway local HTTP/1.0 server URL.
- The SSRF check is passive on purpose: it looks only at parameter names and value shapes and never tries to reach internal or metadata endpoints. IDOR findings are reported at Low confidence. Keep both conservative.
- Don't remove the authorization confirmation prompt. `--i-have-permission` is the only way to skip it (deliberately not settable in `webv.toml`).
- Never send PUT/PATCH/DELETE (OpenAPI import skips them), and keep the default crawl excludes for logout/delete-style links.
