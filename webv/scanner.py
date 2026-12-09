"""Orchestrates a scan: crawl, discover injection points, run every selected
check from the registry (webv/checks/__init__.py), then hand the results to
the report writer.
"""

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from .checks import CheckSpec, ScanContext, select_checks
from .config import ScanConfig
from .crawler import crawl
from .findings import Finding, dedupe
from .http_client import WebvClient
from .params import InjectionPoint, discover_injection_points
from .payloads import load_payloads
from .report import generate_report


def _base_point(url: str, param: str) -> InjectionPoint:
    return InjectionPoint(url=url, method="get", param=param, location="query")


def _safe_run(check: CheckSpec, *args) -> list[Finding]:
    """One misbehaving check must never kill the whole scan."""
    try:
        return check.run(*args) or []
    except Exception as e:  # noqa: BLE001 - deliberately broad
        logging.warning("Check '%s' failed: %s", check.name, e)
        logging.debug("Check '%s' traceback", check.name, exc_info=True)
        return []


def run_scan(config: ScanConfig) -> str | None:
    logging.info("Starting scan: %s (mode=%s)", config.url, config.mode)

    extra = {"idor"} if config.enable_idor else set()
    checks = select_checks(config.mode, only=config.checks, skip=config.skip_checks, extra=extra)
    by_kind = {k: [c for c in checks if c.kind == k] for k in ("response", "site", "point")}
    logging.debug("Selected checks: %s", ", ".join(c.name for c in checks))

    client = WebvClient(auth=config.auth, delay=config.delay)
    try:
        res, _ = client.get(config.url)
        if res is None:
            logging.error("Could not reach target URL. Aborting.")
            return None

        if config.auth and not client.authenticated:
            logging.warning("Auth was configured but did not succeed — scanning unauthenticated.")

        ctx = ScanContext(client=client, config=config, payloads=load_payloads())
        vulns: list[Finding] = []

        for check in by_kind["response"]:
            vulns.extend(_safe_run(check, ctx, res))

        for check in by_kind["site"]:
            logging.info("Running %s check...", check.name)
            vulns.extend(_safe_run(check, ctx))

        discovered_endpoints = []
        if config.is_fast:
            logging.info("Fast mode — baseline fuzzing on the target URL only, no crawl.")
            points = [_base_point(config.url, "q"), _base_point(config.url, "id")]
        else:
            max_depth = config.max_depth if config.is_deep else 1
            logging.info("Crawling to discover pages and forms...")
            pages = crawl(client, config.url, max_depth=max_depth, max_pages=config.max_pages)
            discovered_endpoints = [p.url for p in pages if p.url != config.url]
            points = discover_injection_points(pages)
            if not points:
                # Nothing discovered dynamically — fall back to the classic baseline.
                points = [_base_point(config.url, "q"), _base_point(config.url, "id")]
            logging.info("Found %d injection point(s) across %d page(s).", len(points), len(pages))

        point_checks = by_kind["point"]
        if "idor" in {c.name for c in point_checks} and not client.authenticated:
            logging.info("IDOR check needs an authenticated session — skipping it.")
            point_checks = [c for c in point_checks if c.name != "idor"]
        if point_checks:
            logging.info("Fuzzing %d injection point(s)...", len(points))
            vulns.extend(_fuzz_points(ctx, points, point_checks))

        vulns = dedupe(vulns)
        report_path = generate_report(vulns, config.url, config.mode.upper(), discovered_endpoints)
        logging.info("Scan complete. %d finding(s) found.", len(vulns))
        logging.info("Report saved: %s", report_path)
        return report_path
    finally:
        client.close()


def _fuzz_points(ctx: ScanContext, points: list[InjectionPoint], checks: list[CheckSpec]) -> list[Finding]:
    findings: list[Finding] = []

    def work(point: InjectionPoint) -> list[Finding]:
        results: list[Finding] = []
        for check in checks:
            results.extend(_safe_run(check, ctx, point))
        return results

    with ThreadPoolExecutor(max_workers=max(1, ctx.config.concurrency)) as pool:
        futures = [pool.submit(work, p) for p in points]
        for future in as_completed(futures):
            findings.extend(future.result())
    return findings
