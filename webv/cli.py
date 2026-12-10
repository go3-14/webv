"""webv CLI entry point."""

import argparse
import logging
import sys
from pathlib import Path

from . import __version__
from .auth import load_auth, login_test
from .baseline import (
    DEFAULT_BASELINE,
    BaselineError,
    load_baseline,
    write_baseline_from_findings,
    write_baseline_from_report,
)
from .checks import all_checks, select_checks
from .config import ScanConfig
from .diff import DiffError, diff_reports, load_report, new_at_or_above, print_diff
from .doctor import run_doctor
from .findings import Severity
from .http_client import parse_header
from .learn import print_quickstart, print_topic
from .openapi import load_spec
from .payloads import add_payload, list_payloads
from .reporters import available_formats, parse_formats
from .scanner import run_scan
from .scope import Scope
from .settings import DEFAULT_CONFIG_NAME, ConfigError, find_config, load_scan_defaults, write_template
from .summary import print_summary

# Exit codes (stable, for scripts and CI).
EXIT_OK = 0
EXIT_FINDINGS = 1   # findings at/above the --fail-on threshold
EXIT_ERROR = 2      # bad usage, unreachable target, auth not confirmed, ...
EXIT_INTERRUPTED = 130  # Ctrl+C (a partial report was still written)


def exit_code_for(result, fail_on: str) -> int:
    if fail_on == "none":
        return EXIT_OK
    threshold = Severity.parse(fail_on)
    failing = [f for f in result.active_findings if f.severity >= threshold]
    if failing:
        logging.error("%d finding(s) at or above %s severity (--fail-on %s).", len(failing), threshold, fail_on)
        return EXIT_FINDINGS
    return EXIT_OK


def setup_logging(verbose: bool = False, quiet: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.WARNING if quiet else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S",
                        force=True)
    # httpx/httpcore log every request at INFO, which buries webv's own output.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbose else logging.WARNING)


def print_banner() -> None:
    banner = r"""
██╗    ██╗███████╗██████╗ ██╗   ██╗
██║    ██║██╔════╝██╔══██╗██║   ██║
██║ █╗ ██║█████╗  ██████╔╝██║   ██║
██║███╗██║██╔══╝  ██╔══██╗██║   ██║
╚███╔███╔╝███████╗██████╔╝╚██████╔╝
 ╚══╝╚══╝ ╚══════╝╚═════╝  ╚═════╝

   Web Vulnerability Scanner (webv) v{version}
"""
    print(banner.format(version=__version__), file=sys.stderr)


def _confirm_authorization(skip_prompt: bool) -> bool:
    if skip_prompt:
        return True
    print(
        "webv is for scanning systems you own or are explicitly authorized to test.\n"
        "Scanning a system without authorization may be illegal in your jurisdiction."
    )
    if not sys.stdin or not sys.stdin.isatty():
        logging.error("No terminal to confirm authorization on. Pass --i-have-permission to scan "
                      "non-interactively (e.g. in CI) — only for targets you're authorized to test.")
        return False
    try:
        answer = input("Do you have authorization to scan this target? [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def _as_list(value) -> list:
    """argparse append-lists, or a comma/list value coming from webv.toml."""
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def _csv_set(value: str | None) -> set | None:
    if not value:
        return None
    return {v.strip() for v in value.split(",") if v.strip()}


def print_checks() -> None:
    rows = all_checks()
    width = max(len(c.name) for c in rows)
    for c in rows:
        modes = ",".join(m for m in ("fast", "normal", "deep") if m in c.modes)
        flag = "" if c.default_on else "  (opt-in)"
        print(f"  {c.name:<{width}}  {c.kind:<8}  {'[' + modes + ']':<20}  {c.description}{flag}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="webv — Web Vulnerability Scanner",
        epilog="Example: webv scan https://example.com --deep --verbose",
        prog="webv",
    )
    parser.add_argument("--version", action="version", version=f"webv {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan a target URL")
    scan_p.add_argument("target", nargs="?", help="URL to scan (or `target` in webv.toml)")
    scan_p.add_argument("-c", "--config", help=f"Path to a webv.toml (default: ./{DEFAULT_CONFIG_NAME} if present)")
    scan_p.add_argument("--mode", choices=["fast", "normal", "deep"], default="normal", help="Scan mode")
    mode_g = scan_p.add_mutually_exclusive_group()
    mode_g.add_argument("--fast", action="store_true", help="Fast mode: baseline checks only, no crawl/external tools")
    mode_g.add_argument("--deep", action="store_true", help="Deep mode: crawl + fuzz every discovered param + Nikto + Nmap")
    scan_p.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    scan_p.add_argument("-q", "--quiet", action="store_true", help="Only warnings, errors and the final summary")
    scan_p.add_argument("--explain", action="store_true", help="Print a short explanation before each check runs")
    scan_p.add_argument("--auth", help="Path to an auth.json for authenticated scanning")
    scan_p.add_argument("--enable-idor", action="store_true", help="Also run the (conservative, auth-required) IDOR heuristic")
    scan_p.add_argument("--enable-bruteforce-check", dest="enable_bruteforce", action="store_true",
                        help="Also test the login for brute-force protection by sending ~12 wrong passwords for "
                             "the --auth account (may lock that account; runs last)")
    scan_p.add_argument("--concurrency", type=int, default=5)
    rate_g = scan_p.add_mutually_exclusive_group()
    rate_g.add_argument("--rate", type=float, metavar="N", help="Max requests per second (politeness)")
    rate_g.add_argument("--delay", type=float, default=None, help="Seconds to wait between requests (same as 1/--rate)")
    scan_p.add_argument("--max-depth", type=int, default=2)
    scan_p.add_argument("--max-pages", type=int, default=25)
    scope_g = scan_p.add_argument_group("scope")
    scope_g.add_argument("--include", action="append", default=[], metavar="REGEX",
                         help="Only crawl/test URLs matching this regex (repeatable)")
    scope_g.add_argument("--exclude", action="append", default=[], metavar="REGEX",
                         help="Never crawl/test URLs matching this regex (repeatable)")
    scope_g.add_argument("--scope-subdomains", action="store_true",
                         help="Also crawl subdomains of the target host")
    scope_g.add_argument("--no-default-excludes", dest="default_excludes", action="store_false",
                         help="Also follow logout/delete/remove-style links (skipped by default)")
    scope_g.add_argument("--no-sitemap", dest="use_sitemap", action="store_false",
                         help="Don't seed the crawl from robots.txt / sitemap.xml")
    scope_g.add_argument("--respect-robots", action="store_true",
                         help="Treat robots.txt Disallow rules as out of scope (default: crawl them too)")
    scope_g.add_argument("--js", dest="use_playwright", action="store_true",
                         help="Render pages in headless Chromium to find JS-built links/forms and XHR/fetch "
                              "API calls (needs: pip install 'webv[js]' && playwright install chromium)")
    scope_g.add_argument("--read-only", action="store_true",
                         help="Never submit POST forms (only GET requests are fuzzed) — for production targets")
    http_g = scan_p.add_argument_group("HTTP")
    http_g.add_argument("-H", "--header", action="append", default=[], metavar="'NAME: VALUE'",
                        help="Extra request header (repeatable), e.g. -H 'Authorization: Bearer ...'")
    http_g.add_argument("--cookie", metavar="'A=1; B=2'", help="Cookies to send with every request")
    http_g.add_argument("--user-agent", help="User-Agent (default identifies webv)")
    http_g.add_argument("--proxy", metavar="URL", help="Send traffic through a proxy, e.g. http://127.0.0.1:8080")
    http_g.add_argument("-k", "--insecure", dest="verify_tls", action="store_false",
                        help="Don't verify TLS certificates (self-signed dev/staging servers)")
    http_g.add_argument("--retries", type=int, default=2,
                        help="Retries for network errors and HTTP 429/503 (honours Retry-After; default 2)")
    http_g.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default 10)")
    scan_p.add_argument("--openapi", metavar="FILE_OR_URL",
                        help="Also test every GET/POST parameter documented in an OpenAPI/Swagger spec")
    scan_p.add_argument("-o", "--output", help="Report file path, or a directory to write it into (default: cwd)")
    scan_p.add_argument("-f", "--format", default="html",
                        help=f"Comma-separated report formats: {', '.join(available_formats())} (default: html)")
    scan_p.add_argument("--fail-on", default="none", type=str.lower,
                        choices=["none", "info", "low", "medium", "high", "critical"],
                        help="Exit with code 1 if any (non-baselined) finding is at or above this severity")
    scan_p.add_argument("--baseline", help="Baseline file of accepted findings to suppress "
                        f"(e.g. {DEFAULT_BASELINE})")
    scan_p.add_argument("--write-baseline", metavar="FILE",
                        help="Write every finding of this scan to FILE as the new baseline")
    scan_p.add_argument("--checks", help="Comma-separated allow-list of checks to run (see `webv checks`)")
    scan_p.add_argument("--skip-checks", help="Comma-separated checks to skip")
    scan_p.add_argument("--compare", metavar="REPORT.json",
                        help="Mark findings as new/unchanged against a previous JSON report and list what was fixed")
    scan_p.add_argument("--strict", action="store_true",
                        help="Exit with code 2 if the scan had blind spots (failed login, nothing crawled, "
                             "many failed requests) — so CI can't pass a scan that didn't really look")
    scan_p.add_argument("--i-have-permission", action="store_true", help="Skip the interactive authorization prompt")

    add_p = sub.add_parser("add", help="Add a custom payload")
    add_p.add_argument("--type", required=True, help="xss or sqli")
    add_p.add_argument("--payload", required=True)

    sub.add_parser("list", help="List stored payloads")

    learn_p = sub.add_parser("learn", help="Print a short lesson about a vuln class")
    learn_p.add_argument("topic")
    learn_p.add_argument("--try", dest="try_it", action="store_true",
                         help="Also show hands-on steps against the local practice lab (webv lab)")

    sub.add_parser("checks", help="List every available check")

    base_p = sub.add_parser("baseline", help="Manage the baseline of accepted findings")
    base_sub = base_p.add_subparsers(dest="baseline_command", required=True)
    create_p = base_sub.add_parser("create", help="Create a baseline from a JSON report")
    create_p.add_argument("--from", dest="from_report", required=True, help="A report written with --format json")
    create_p.add_argument("-o", "--output", default=DEFAULT_BASELINE, help=f"Default: {DEFAULT_BASELINE}")
    create_p.add_argument("--reason", default="accepted", help="Why these findings are accepted")

    init_p = sub.add_parser("init", help=f"Write a starter {DEFAULT_CONFIG_NAME} in the current directory")
    init_p.add_argument("--force", action="store_true", help="Overwrite an existing file")

    sub.add_parser("quickstart", help="Print a guided first-scan walkthrough")

    parser.scan_parser = scan_p  # main() layers webv.toml defaults onto it

    diff_p = sub.add_parser("diff", help="Compare two JSON reports: new, fixed and unchanged findings")
    diff_p.add_argument("old", help="The earlier report (--format json)")
    diff_p.add_argument("new", help="The later report")
    diff_p.add_argument("--fail-on", default="none", choices=["none", "info", "low", "medium", "high", "critical"],
                        help="Exit 1 if a *new* finding is at or above this severity")

    lab_p = sub.add_parser("lab", help="Run a deliberately vulnerable practice app on 127.0.0.1")
    lab_p.add_argument("--port", type=int, default=8088, help="Port to listen on (default: 8088)")
    lab_p.add_argument("--list", action="store_true", help="Only list the challenges")

    doc_p = sub.add_parser("doctor", help="Check your setup (tools, config, auth) and optionally a target")
    doc_p.add_argument("target", nargs="?", help="Also check this URL is reachable (and the login works)")
    doc_p.add_argument("--auth", help="auth.json to validate (default: ./auth.json if present)")
    doc_p.add_argument("-c", "--config", help="webv.toml to validate (default: ./webv.toml if present)")
    doc_p.add_argument("-k", "--insecure", action="store_true", help="Accept self-signed certificates")

    login_p = sub.add_parser("login-test", help="Verify an auth.json works before scanning")
    login_p.add_argument("target")
    login_p.add_argument("--auth", required=True)

    return parser


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        # Re-parse with webv.toml values as defaults, so explicit flags still win.
        try:
            cfg_path = find_config(args.config)
            if cfg_path:
                explicit_delay = args.delay is not None and args.rate is None
                parser.scan_parser.set_defaults(**load_scan_defaults(cfg_path))
                args = parser.parse_args(argv)
                args.config_path = cfg_path
                if explicit_delay:
                    args.rate = None  # --delay on the command line beats `rate` in webv.toml
        except ConfigError as e:
            setup_logging()
            logging.error("%s", e)
            return EXIT_ERROR
    quiet = getattr(args, "quiet", False)
    if not quiet and args.command in ("scan", "quickstart", None) and sys.stderr.isatty():
        print_banner()

    if args.command == "scan":
        setup_logging(verbose=args.verbose, quiet=args.quiet)
        if getattr(args, "config_path", None):
            logging.info("Using config %s", args.config_path)
        if not args.target:
            logging.error("No target given: pass a URL or set `target` in %s.", DEFAULT_CONFIG_NAME)
            return EXIT_ERROR
        if not _confirm_authorization(args.i_have_permission):
            logging.error("Authorization not confirmed. Aborting.")
            return EXIT_ERROR

        try:
            auth = load_auth(args.auth) if args.auth else None
        except (OSError, ValueError) as e:
            logging.error("Could not load auth file %s: %s", args.auth, e)
            return EXIT_ERROR
        try:
            for h in _as_list(args.header):
                parse_header(h)
        except ValueError as e:
            logging.error("%s", e)
            return EXIT_ERROR
        mode = "fast" if args.fast else "deep" if args.deep else args.mode
        if mode not in ("fast", "normal", "deep"):
            logging.error("Unknown mode %r (fast, normal or deep).", mode)
            return EXIT_ERROR
        config = ScanConfig(
            url=args.target, mode=mode, verbose=args.verbose, explain=args.explain,
            concurrency=args.concurrency, delay=(1.0 / args.rate) if args.rate else (args.delay or 0.0), max_depth=args.max_depth,
            max_pages=args.max_pages, enable_idor=args.enable_idor, auth=auth,
            enable_bruteforce=args.enable_bruteforce,
            i_have_permission=args.i_have_permission,
            checks=_csv_set(args.checks), skip_checks=_csv_set(args.skip_checks),
            output=args.output,
            include=_as_list(args.include), exclude=_as_list(args.exclude),
            scope_subdomains=args.scope_subdomains, default_excludes=args.default_excludes,
            use_sitemap=args.use_sitemap, respect_robots=args.respect_robots, read_only=args.read_only,
            headers=dict(parse_header(h) for h in _as_list(args.header)), cookie=args.cookie,
            user_agent=args.user_agent, proxy=args.proxy, verify_tls=args.verify_tls, timeout=args.timeout,
            retries=max(0, args.retries),
            openapi=args.openapi, use_playwright=args.use_playwright, compare=args.compare,
            progress=not args.quiet and not args.verbose and sys.stderr.isatty(),
        )
        try:
            Scope.build(config.url, config.include, config.exclude)  # validate regexes early
            select_checks(mode, only=config.checks, skip=config.skip_checks)
            config.formats = parse_formats(args.format)
            if args.output == "-" and len(config.formats) != 1:
                raise ValueError("-o - (stdout) needs exactly one --format")
            if config.compare:
                load_report(config.compare)  # fail fast on a missing/invalid previous report
            if config.openapi and not config.openapi.startswith(("http://", "https://")):
                load_spec(config.openapi)  # fail fast on a missing/invalid local spec
        except ValueError as e:
            logging.error("%s", e)
            return EXIT_ERROR
        baseline = None
        if args.baseline:
            try:
                baseline = load_baseline(args.baseline)
            except BaselineError as e:
                logging.error("%s", e)
                return EXIT_ERROR
        config.baseline = baseline

        result = run_scan(config)
        if result is None:
            return EXIT_ERROR
        if args.write_baseline:
            n = write_baseline_from_findings(args.write_baseline, result.target, result.findings)
            logging.info("Baseline written: %s (%d finding(s))", args.write_baseline, n)
        # When the report itself goes to stdout, keep stdout clean for piping.
        print_summary(result, stream=sys.stderr if args.output == "-" else sys.stdout)
        if result.interrupted:
            return EXIT_INTERRUPTED
        if args.strict and result.warnings:
            logging.error("--strict: the scan had %d blind spot(s) (see above) — failing.", len(result.warnings))
            return EXIT_ERROR
        return exit_code_for(result, args.fail_on)

    elif args.command == "add":
        setup_logging()
        return EXIT_OK if add_payload(args.type, args.payload) else EXIT_ERROR

    elif args.command == "list":
        list_payloads()
        return 0

    elif args.command == "learn":
        print_topic(args.topic, try_it=args.try_it)
        return 0

    elif args.command == "baseline":
        setup_logging()
        try:
            write_baseline_from_report(args.output, args.from_report, args.reason)
        except BaselineError as e:
            logging.error("%s", e)
            return EXIT_ERROR
        return EXIT_OK

    elif args.command == "init":
        setup_logging()
        path = Path.cwd() / DEFAULT_CONFIG_NAME
        try:
            write_template(path, force=args.force)
        except ConfigError as e:
            logging.error("%s", e)
            return EXIT_ERROR
        print(f"Wrote {path}. Edit `target`, then run: webv scan")
        return EXIT_OK

    elif args.command == "checks":
        print_checks()
        return 0

    elif args.command == "quickstart":
        print_quickstart()
        return 0

    elif args.command == "diff":
        try:
            d = diff_reports(load_report(args.old), load_report(args.new), previous=args.old)
        except DiffError as e:
            print(f"error: {e}", file=sys.stderr)
            return EXIT_ERROR
        print_diff(d)
        return EXIT_FINDINGS if new_at_or_above(d, args.fail_on) else EXIT_OK

    elif args.command == "lab":
        from .lab import CHALLENGES, serve_lab
        if args.list:
            for c in CHALLENGES:
                flags = "".join(f"  [{f}]" for f, on in (("--deep", c.deep_only), ("--js", c.needs_js)) if on)
                print(f"{c.id:<16} {c.title:<45} learn: {c.topic}{flags}")
            return EXIT_OK
        try:
            serve_lab(args.port)
        except OSError as e:
            logging.error("Could not start the lab on port %d: %s (try --port)", args.port, e)
            return EXIT_ERROR
        return EXIT_OK

    elif args.command == "doctor":
        logging.basicConfig(level=logging.CRITICAL)  # doctor prints its own results
        return run_doctor(args.target, auth=args.auth, config=args.config, insecure=args.insecure)

    elif args.command == "login-test":
        setup_logging()
        return EXIT_OK if login_test(args.auth, args.target) else EXIT_ERROR

    else:
        parser.print_help()
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
