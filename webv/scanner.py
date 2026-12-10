"""Orchestrates a scan: crawl, discover injection points, run every selected
check from the registry (webv/checks/__init__.py), then hand the results to
the report writer.
"""

import logging
import shutil
import textwrap
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from .baseline import apply_baseline
from .checks import CheckSpec, ScanContext, select_checks
from .config import ScanConfig
from .coverage import Coverage, looks_like_spa
from .crawler import crawl
from .diff import DiffError, apply_compare
from .discovery import discover_seeds
from .findings import Finding, dedupe
from .http_client import WebvClient
from .js_crawler import JSCrawlUnavailable, js_crawl
from .knowledge_base import get_info
from .openapi import OpenAPIError, load_spec, points_from_spec
from .params import InjectionPoint, discover_injection_points
from .payloads import load_payloads
from .progress import Progress
from .reporters import write_reports
from .results import ScanResult
from .scope import Scope


def _base_point(url: str, param: str) -> InjectionPoint:
    return InjectionPoint(url=url, method="get", param=param, location="query")


def explain(check: CheckSpec) -> None:
    """--explain: say what a check is about to do and how it decides, before it runs."""
    info = get_info(check.topic) if check.topic else None
    print(f"\n» {check.name}: {check.description}")
    if info and info.get("how_detected", "N/A") != "N/A":
        print(textwrap.fill(f"  How: {info['how_detected']}", width=100, subsequent_indent="       "))


def _safe_run(check: CheckSpec, *args) -> list[Finding]:
    """One misbehaving check must never kill the whole scan."""
    try:
        return check.run(*args) or []
    except Exception as e:  # noqa: BLE001 - deliberately broad
        logging.warning("Check '%s' failed: %s", check.name, e)
        coverage = getattr(args[0], "coverage", None) if args else None
        if coverage is not None:
            coverage.failed(check.name, f"{type(e).__name__}: {e}")
        logging.debug("Check '%s' traceback", check.name, exc_info=True)
        return []


def run_scan(config: ScanConfig) -> ScanResult | None:
    """Scan and write the configured reports. Returns the ScanResult (with the
    written report paths in `result.report_paths`), or None if the target
    couldn't be scanned."""
    result = execute_scan(config)
    if result is None:
        return None
    if config.baseline is not None:
        suppressed, stale = apply_baseline(result, config.baseline)
        logging.info("Baseline: %d finding(s) suppressed, %d baseline entr%s no longer seen.",
                     suppressed, stale, "y" if stale == 1 else "ies")
    if config.compare:
        try:
            d = apply_compare(result, config.compare)
            logging.info("Compared with %s: %s.", config.compare, d.summary())
        except DiffError as e:
            logging.error("--compare skipped: %s", e)
    logging.info("Scan complete. %d finding(s) found.", len(result.active_findings))
    result.report_paths = write_reports(result, config.formats, config.output)
    return result


def execute_scan(config: ScanConfig) -> ScanResult | None:
    """Run the scan. Ctrl+C stops it early but still returns a ScanResult
    (marked interrupted) with everything found up to that point."""
    logging.info("Starting scan: %s (mode=%s)", config.url, config.mode)

    extra = ({"idor"} if config.enable_idor else set()) | \
        ({"login_rate_limit"} if config.enable_bruteforce else set())
    checks = select_checks(config.mode, only=config.checks, skip=config.skip_checks, extra=extra)
    logging.debug("Selected checks: %s", ", ".join(c.name for c in checks))

    client = WebvClient(auth=config.auth, delay=config.delay, timeout=config.timeout, headers=config.headers,
                        cookie=config.cookie, user_agent=config.user_agent, proxy=config.proxy,
                        verify_tls=config.verify_tls, retries=config.retries)
    limit_client_to_scope(client, Scope.build(config.url, config.include, config.exclude,
                                              config.scope_subdomains, config.default_excludes))
    try:
        res, _ = client.get(config.url)
        if res is None:
            logging.error("Could not reach target URL. Aborting.")
            return None
        if config.auth and not client.authenticated:
            logging.warning("Auth was configured but did not succeed — scanning unauthenticated.")

        result = ScanResult(target=config.url, mode=config.mode, checks_run=[c.name for c in checks])
        ctx = ScanContext(client=client, config=config, payloads=load_payloads())
        coverage = Coverage(js_rendering=config.use_playwright)
        coverage.looks_like_spa = looks_like_spa(res.text if "html" in res.headers.get("content-type", "") else "")
        ctx.coverage = result.coverage = coverage
        vulns: list[Finding] = []
        progress = Progress(enabled=config.progress)
        ctx.progress = progress
        try:
            with progress:
                _run_phases(ctx, checks, res, result, vulns)
        except KeyboardInterrupt:
            ctx.cancelled.set()
            result.interrupted = True
            logging.warning("Interrupted — finishing with a partial report of what was found so far.")

        result.findings = dedupe(vulns)
        result.finished_at = datetime.now(timezone.utc)
        result.request_stats = dict(client.stats)
        if config.auth and (config.auth.is_static or config.auth.is_form_login):
            coverage.auth = "ok" if client.authenticated else "failed"
        coverage.requests = client.stats.get("requests", 0)
        coverage.errors = client.stats.get("errors", 0)
        coverage.throttled = client.stats.get("throttled", 0)
        if not result.interrupted:
            for warning in coverage.evaluate(config.mode):
                logging.warning("Coverage: %s", warning)
        return result
    finally:
        client.close()


def limit_client_to_scope(client: WebvClient, scope: Scope) -> None:
    """Session credentials go only to in-scope hosts (and never over plain
    http when the target is https). Redirects are followed only to in-scope,
    non-excluded URLs, so a redirect can't reach a third party or /logout."""
    client.trusted_host = scope.host_in_scope
    client.follow_allowed = lambda url: scope.host_in_scope(url) and not scope.excluded(url)
    client.secure_only = scope.start_url.lower().startswith("https://")


def _run_phases(ctx: ScanContext, checks: list[CheckSpec], start_response, result: ScanResult,
                vulns: list[Finding]) -> None:
    config, client = ctx.config, ctx.client
    by_kind = {k: [c for c in checks if c.kind == k] for k in ("response", "site", "point", "after")}
    scope = Scope.build(config.url, config.include, config.exclude, config.scope_subdomains,
                        config.default_excludes)

    if ctx.progress is None:
        ctx.progress = Progress(enabled=False)

    def passive(response) -> None:
        for check in by_kind["response"]:
            vulns.extend(_safe_run(check, ctx, response))

    if config.explain:
        for check in by_kind["response"]:
            explain(check)
    cov = ctx.coverage if ctx.coverage is not None else Coverage()
    for check in by_kind["site"]:
        if check.name in ("nikto", "nmap", "nuclei") and not shutil.which(check.name):
            cov.skip(check.name, f"{check.name} is not installed")
        if config.explain:
            explain(check)
        logging.info("Running %s check...", check.name)
        vulns.extend(_safe_run(check, ctx))

    if config.is_fast:
        logging.info("Fast mode — baseline fuzzing on the target URL only, no crawl.")
        passive(start_response)
        points = [_base_point(config.url, "q"), _base_point(config.url, "id")]
        cov.pages = 1
    else:
        max_depth = config.max_depth if config.is_deep else 1
        seeds: list[str] = []
        if config.use_sitemap or config.respect_robots:
            seeds, robots_excludes = discover_seeds(client, config.url, config.respect_robots)
            if not config.use_sitemap:
                seeds = []
            if robots_excludes:
                scope = Scope.build(config.url, config.include, list(config.exclude) + robots_excludes,
                                    config.scope_subdomains, config.default_excludes)
        logging.info("Crawling to discover pages and forms...")
        def on_page(done: int, queued: int, url: str) -> None:
            ctx.progress.update(f"Crawling: {done}/{config.max_pages} pages · {queued} queued · {url}")

        js_points: list[InjectionPoint] = []
        crawl_stats: dict = {}
        if config.use_playwright:
            try:
                pages, js_points = js_crawl(client, config.url, scope, max_depth=max_depth,
                                            max_pages=config.max_pages, verify_tls=config.verify_tls,
                                            on_page=on_page)
            except JSCrawlUnavailable as e:
                logging.warning("%s — falling back to the HTML crawler.", e)
                cov.js_rendering = False
                pages = crawl(client, config.url, max_depth=max_depth, max_pages=config.max_pages, scope=scope,
                              seeds=seeds, on_page=on_page, stats=crawl_stats)
            else:
                # Seeds from robots/sitemap still go through the plain crawler.
                if seeds:
                    known = {p.url for p in pages}
                    extra = crawl(client, config.url, max_depth=1, max_pages=config.max_pages, scope=scope,
                                  seeds=seeds)
                    pages += [p for p in extra if p.url not in known]
        else:
            pages = crawl(client, config.url, max_depth=max_depth, max_pages=config.max_pages, scope=scope,
                          seeds=seeds, on_page=on_page, stats=crawl_stats)
        ctx.progress.clear()
        cov.pages = len(pages)
        ctx.pages = pages
        cov.forms = sum(len(p.forms) for p in pages)
        cov.out_of_scope_links = crawl_stats.get("out_of_scope", 0)
        result.endpoints = [p.url for p in pages if p.url != config.url]
        # Passive checks on every crawled page; site-wide findings (a missing
        # header, a cookie flag) collapse into one finding during dedupe.
        for page in pages:
            if page.response is not None:
                passive(page.response)
        if not pages:
            passive(start_response)
        points = [p for p in discover_injection_points(pages) + js_points if scope.allows(p.url)]
        if config.read_only:
            skipped = sum(1 for p in points if p.method != "get")
            points = [p for p in points if p.method == "get"]
            if skipped:
                logging.info("Read-only mode: not submitting %d POST form field(s).", skipped)
        if not points:
            # Nothing discovered dynamically — fall back to the classic baseline.
            points = [_base_point(config.url, "q"), _base_point(config.url, "id")]
            cov.fallback_points = True
        logging.info("Found %d injection point(s) across %d page(s).", len(points), len(pages))

    api_points: list[InjectionPoint] = []
    if config.openapi:
        try:
            api_points = points_from_spec(load_spec(config.openapi, client), config.url)
        except OpenAPIError as e:
            logging.error("OpenAPI import skipped: %s", e)
    if api_points:
        api_points = [p for p in api_points if scope.allows(p.url.replace("{", "").replace("}", ""))]
        if config.read_only:
            api_points = [p for p in api_points if p.method == "get"]
        logging.info("OpenAPI: %d injection point(s) from %s.", len(api_points), config.openapi)
        if config.is_fast or points == [_base_point(config.url, "q"), _base_point(config.url, "id")]:
            points = []
            cov.fallback_points = False
        known = {(p.url, p.method, p.param, p.location) for p in points}
        points += [p for p in api_points if (p.url, p.method, p.param, p.location) not in known]

    point_checks = by_kind["point"]
    if "idor" in {c.name for c in point_checks} and not client.authenticated:
        logging.info("IDOR check needs an authenticated session — skipping it.")
        cov.skip("idor", "needs an authenticated session (--auth)")
        point_checks = [c for c in point_checks if c.name != "idor"]
    cov.points = Counter(p.location for p in points)
    if config.read_only and not config.is_fast:
        cov.skip("POST forms", "--read-only")
    if point_checks:
        if config.explain:
            for check in point_checks:
                explain(check)
        logging.info("Fuzzing %d injection point(s)...", len(points))
        _fuzz_points(ctx, points, point_checks, vulns)

    # Checks that need the whole picture (e.g. stored XSS: submit, then re-read every page).
    ctx.points = points
    for check in by_kind["after"]:
        if ctx.cancelled.is_set():
            break
        if check.name == "dom_xss" and not config.use_playwright:
            cov.skip("dom_xss", "needs --js (a real browser)")
            continue
        if config.explain:
            explain(check)
        logging.info("Running %s check...", check.name)
        vulns.extend(_safe_run(check, ctx))


def _fuzz_points(ctx: ScanContext, points: list[InjectionPoint], checks: list[CheckSpec],
                 findings: list[Finding]) -> None:
    """Fuzz points concurrently, appending to `findings` as results arrive so
    an interrupted scan keeps whatever was already confirmed."""

    def work(point: InjectionPoint) -> list[Finding]:
        results: list[Finding] = []
        for check in checks:
            if ctx.cancelled.is_set():
                break
            results.extend(_safe_run(check, ctx, point))
        return results

    pool = ThreadPoolExecutor(max_workers=max(1, ctx.config.concurrency))
    try:
        futures = [pool.submit(work, p) for p in points]
        for done, future in enumerate(as_completed(futures), start=1):
            findings.extend(future.result())
            if ctx.progress:
                ctx.progress.update(f"Fuzzing: {done}/{len(points)} injection points · "
                                    f"{len(findings)} finding(s) so far")
    except KeyboardInterrupt:
        ctx.cancelled.set()
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
    if ctx.progress:
        ctx.progress.clear()
