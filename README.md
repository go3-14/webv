# webv — Web Vulnerability Scanner

**Website and docs: [go3-14.github.io/webv](https://go3-14.github.io/webv/)**: getting started, every check, the architecture, CI and the practice lab.

A command-line scanner for testing **your own** web applications: locally,
against a preview deploy, or in CI. It crawls your site, finds every form
field, query/path parameter and JSON API field, and tests them for the
common bug classes. It writes reports for humans (HTML, Markdown) and for
machines (JSON, SARIF for GitHub code scanning).

webv also teaches: every finding explains what the bug is, why it matters,
how webv detected it, how to fix it, its OWASP Top 10 category and CWE, and
a legal place to practice exploiting it.

> Only scan systems you own or have written permission to test. webv asks
> for confirmation before every scan.

## Contents

- [Quick start](#quick-start)
- [Can I trust a clean report?](#can-i-trust-a-clean-report)
- [What it checks](#what-it-checks)
- [Installation](#installation)
- [Scanning](#scanning)
- [Authenticated scanning](#authenticated-scanning)
- [APIs and single-page apps](#apis-and-single-page-apps)
- [Reports, exit codes and CI](#reports-exit-codes-and-ci)
- [Configuration file](#configuration-file)
- [Learning mode and the practice lab](#learning-mode-and-the-practice-lab)
- [Development](#development)

## Quick start

```bash
pipx install webv                   # or: pip install webv (Python 3.10+)
webv doctor http://localhost:3000   # check tools, config, auth and that the target answers
webv scan http://localhost:3000     # crawl + test, writes report_<timestamp>.html
```

New to web security? Start a local, deliberately vulnerable practice app and
let the walkthrough guide you:

```bash
webv lab            # in one terminal: a vulnerable shop on http://127.0.0.1:8088
webv quickstart     # in another: what to run and what to look at
```

## Can I trust a clean report?

Only if webv really looked, so every scan tells you what it covered:

- **Coverage**: the report lists pages crawled, forms, injection points by
  type, whether login worked, failed or rate-limited requests, and skipped or
  crashed checks.
- **Blind-spot warnings**: webv warns loudly when the login failed, only one
  page was reached, the site looks like a JavaScript app scanned without
  `--js`, only guessed parameters were tested, or many requests failed.
  `--strict` turns those warnings into exit code 2, so CI can't pass a scan
  that didn't look.
- **Reproduce it yourself**: every active finding has a `curl` command that
  replays the request. Credentials are replaced by placeholders, so reports
  are safe to share.
- **Measured accuracy**: [`benchmark/`](benchmark/) scans the practice lab, a
  clean control site, OWASP Juice Shop and DVWA, and fails on any missed bug
  or false positive. Locally the lab scores 22/22 with no false positives,
  and the clean site has no false positives. A weekly CI job runs the Docker
  targets.

## What it checks

Run `webv checks` for the full list. Every check can be picked with
`--checks` or turned off with `--skip-checks`.

| Kind | Checks |
|------|--------|
| **Passive** (every crawled page) | missing security headers, cookie flags, clickjacking, CSP and HSTS strength, info disclosure (versions, stack traces, debug pages), mixed content, missing SRI, CSRF-less POST forms, insecure password forms, vulnerable JS libraries, **secrets in pages and JS bundles** (API keys, tokens, private keys; masked in the report), **exposed source maps**, **JWT weaknesses** (weak HMAC secret, `alg=none`, no expiry, secrets in the payload) |
| **Site** (once per target) | HTTPS/certificate, TLS 1.0/1.1, HTTP→HTTPS redirect, CORS misconfiguration, open redirect, exposed files (`.git`, `.env`, backups, actuator, phpinfo, …, with soft-404 detection), risky HTTP methods, Host header injection, `security.txt`, **GraphQL introspection / GraphiQL**, **unsigned (`alg=none`) session JWT accepted** (with `--auth`), Nikto, Nuclei and Nmap if installed |
| **Active** (every injection point) | context-aware reflected XSS, SQL injection (error, boolean and time-based), SSTI, path traversal, open redirect params, OS command injection (deep mode), passive SSRF flagging, IDOR (opt-in, authenticated only) |
| **Whole-site** (after fuzzing) | **stored XSS** (inert markers submitted through POST forms, then searched for on every page), **DOM XSS** (with `--js`: payloads in the query and `#fragment` must actually execute in Chromium), **login rate limiting** (opt-in `--enable-bruteforce-check`; sends about 12 wrong passwords for the `--auth` account, which may lock it) |

Findings are de-duplicated: a missing header shows up once, with a list of
the pages it was seen on, not once per page.

## Installation

webv needs Python 3.10 or newer. Pick one:

```bash
# From PyPI (pipx keeps it in its own environment)
pipx install webv                 # or: pip install webv
pipx install 'webv[js]' && playwright install chromium   # optional: --js crawling

# Straight from GitHub, e.g. for the latest unreleased changes
pip install 'git+https://github.com/go3-14/webv.git'

# Docker: Nikto and Nmap included, nothing else to install
docker run --rm -v "$PWD:/work" ghcr.io/go3-14/webv scan https://staging.example.com --i-have-permission
# to scan an app on your own machine, add --network host and use http://localhost:<port>

# From a clone, for development
git clone https://github.com/go3-14/webv.git && cd webv
python3 -m venv venv && source venv/bin/activate
pip install -e '.[dev]'
```

Check it worked with `webv --version` and `webv doctor`.

Nikto, Nmap and [Nuclei](https://github.com/projectdiscovery/nuclei) are
optional. webv uses them if they are installed and skips them otherwise
(`webv doctor` shows which ones it found):

```bash
sudo apt install nikto nmap
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest   # or: brew install nuclei
```

The Docker image already includes Nikto and Nmap. To build it yourself:
`docker build -t webv .`

## Scanning

```bash
webv scan <url> --fast          # seconds: no crawl, passive checks + ?q=/?id= probes
webv scan <url>                 # normal: crawl depth 1, test every discovered param
webv scan <url> --deep          # deeper crawl, time-based SQLi / command injection, Nmap
```

Ctrl+C stops the scan and still writes a partial report.

**Scope and safety**

| Flag | Effect |
|------|--------|
| `--include REGEX` / `--exclude REGEX` | limit which URLs are crawled and tested (repeatable) |
| `--scope-subdomains` | also crawl subdomains of the target |
| `--read-only` | never submit POST forms; only GET parameters are fuzzed (for production) |
| `--no-default-excludes` | also follow logout/delete-style links (skipped by default so the scan doesn't log itself out or delete data) |
| `--no-sitemap` / `--respect-robots` | don't seed the crawl from `sitemap.xml` / treat `robots.txt` Disallow rules as out of scope |
| `--max-depth N` / `--max-pages N` | crawl limits |

webv never sends PUT, PATCH or DELETE requests.

**HTTP options**

| Flag | Effect |
|------|--------|
| `-H 'Name: value'` / `--cookie 'a=1; b=2'` | extra headers and cookies on every request |
| `--proxy http://127.0.0.1:8080` | route traffic through Burp or ZAP |
| `-k` / `--insecure` | accept self-signed certificates (local dev) |
| `--rate N` or `--delay S` | throttle to N requests per second |
| `--concurrency N`, `--timeout S`, `--retries N`, `--user-agent UA` | tuning |

429/503 responses are retried with backoff, and `Retry-After` is honoured.

## Authenticated scanning

Put credentials in `auth.json` (it is git-ignored; see
[`auth.json.example`](auth.json.example)) and check them first:

```bash
webv login-test --auth auth.json http://localhost:3000
webv scan http://localhost:3000 --auth auth.json --deep --enable-idor
```

Static credentials:

```json
{"cookie": "session=abc123"}
{"bearer": "eyJhbGciOi..."}
{"headers": {"X-Api-Key": "..."}}
```

HTML form login. webv loads the login page first and also submits its hidden
fields, so CSRF-protected logins work:

```json
{
  "login_url": "http://localhost:8000/accounts/login/",
  "username_field": "username", "password_field": "password",
  "username": "tester", "password": "s3cret",
  "success_indicator": "Log out"
}
```

JSON API login that returns a token (e.g. OWASP Juice Shop):

```json
{
  "login_url": "http://localhost:3000/rest/user/login",
  "login_format": "json",
  "username_field": "email", "password_field": "password",
  "username": "test@example.com", "password": "test1234",
  "token_path": "authentication.token"
}
```

If the session expires during a scan (an HTTP 401, a redirect to the login
page, or the text in `logged_out_indicator`), webv logs in again
automatically. Unknown keys in `auth.json` are rejected so typos don't go
unnoticed.

## APIs and single-page apps

- `--openapi spec.json` (a file or a URL; YAML needs PyYAML) tests every query
  parameter, path parameter and JSON-body field documented in an OpenAPI 3 or
  Swagger 2 spec. Only GET and POST operations are used.
- `--js` renders pages in headless Chromium. It finds links and forms built
  by JavaScript, and turns the app's XHR/fetch calls into test targets: GET
  URLs are crawled and JSON POST bodies are fuzzed field by field. Without
  Playwright, webv falls back to the normal crawler.

## Reports, exit codes and CI

```bash
webv scan <url> -f html,json,sarif,md -o reports/   # several formats at once
webv scan <url> -f json -o - | jq .                 # report to stdout
```

- **HTML**: severity filter, search, request/response transcripts and a
  lesson per finding.
- **JSON**: a stable schema (`schema_version`).
- **SARIF 2.1.0**: upload it to GitHub code scanning.
- **Markdown**: for PR comments.

A severity summary, with coverage and any blind-spot warnings, is always
printed at the end.

**Exit codes**

| Code | Meaning |
|------|---------|
| `0` | no findings at or above `--fail-on` |
| `1` | findings at or above `--fail-on` |
| `2` | error: bad usage, target unreachable, permission not confirmed, or blind spots with `--strict` |
| `130` | interrupted (a partial report was written) |

**Baselines.** Accept known issues so CI only fails on new ones:

```bash
webv scan <url> --write-baseline .webv-baseline.json --i-have-permission
webv scan <url> --baseline .webv-baseline.json --fail-on medium --i-have-permission
webv baseline create --from report.json   # or build one from an existing JSON report
```

**Compare scans.** See what changed since last time:

```bash
webv scan <url> -f json --compare last-week.json --i-have-permission   # marks NEW findings, lists fixed ones
webv diff old.json new.json --fail-on high   # exit 1 only if a *new* High+ finding appeared
```

**GitHub Actions.** Use the bundled composite action; see
[`examples/github-workflow.yml`](examples/github-workflow.yml):

```yaml
- uses: go3-14/webv@v3.0.1     # pin a release tag
  with:
    target: http://localhost:3000
    i-have-permission: "true"
    fail-on: high
```

**GitLab CI.** See [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml).

## Configuration file

`webv init` writes a starter `webv.toml`. webv reads `./webv.toml`
automatically, or another file given with `-c`. Every scan option can be set
in its `[scan]` table, and command-line flags override it:

```toml
[scan]
target = "http://localhost:3000"
mode = "normal"
format = ["html", "sarif"]
fail_on = "high"
exclude = ["/admin/reset"]
baseline = ".webv-baseline.json"
```

The authorization confirmation can't be skipped from the config file. Pass
`--i-have-permission` explicitly.

## Learning mode and the practice lab

`webv lab` starts a deliberately vulnerable shop on `127.0.0.1` only. Every
bug in it is simulated: it never runs shell commands, reads real files or
makes outbound requests. It has a challenge for most checks (22 so far; HTTPS-only ones like TLS and HSTS aren't covered), and many have a
fixed `/safe/` twin to compare against.

```bash
webv lab                      # start it (http://127.0.0.1:8088), or: webv lab --list
webv scan http://127.0.0.1:8088/ --deep --js --i-have-permission
webv learn sqli --try         # lesson + how to exploit it by hand in the lab
webv learn list               # every topic
webv scan <url> --explain     # narrate each check as it runs
webv add --type xss --payload '<svg onload=alert(1)>'   # custom payloads
webv list
```

Custom payloads go to `~/.config/webv/payloads.json` (or `$WEBV_PAYLOADS`)
and are merged with the built-in ones.

## Development

```bash
pip install -e '.[dev]'
ruff check .
pytest                       # never touches the network: tests use local throwaway servers
python benchmark/run.py      # accuracy: lab + clean control (add --all for Juice Shop/DVWA via Docker)
```

To add a check, write a module in `webv/checks/`, register it in
`webv/checks/__init__.py`, add a `knowledge_base.VULN_INFO` entry, and add a
challenge to the lab (`webv/lab/app.py`). The lab test then requires the
check to find the bug and stay quiet on the `/safe/` twin. See `CLAUDE.md`
for the architecture.

## Disclaimer

webv is for testing applications you own or are authorized to test, and for
learning. Scanning systems without permission is illegal in most places.

## Author

Gopi K

## License

MIT. See [LICENSE](LICENSE).
