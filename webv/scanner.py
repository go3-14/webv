"""Orchestrates a scan: crawl, discover injection points, run every selected
check from the registry (webv/checks/__init__.py), then hand the results to
the report writer.
"""

import logging
import textwrap
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .checks import CheckSpec, ScanContext, select_checks
from .config import ScanConfig
from .crawler import crawl
from .findings import Finding, dedupe
from .http_client import WebvClient
from .knowledge_base import get_info
from .params import InjectionPoint, discover_injection_points
from .payloads import load_payloads
from .report import generate_report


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
        logging.debug("Check '%s' traceback", check.name, exc_info=True)
        return []


@dataclass
class ScanResult:
    target: str
    mode: str
    findings: list[Finding] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)


def run_scan(config: ScanConfig) -> str | None:
    """Scan and write the HTML report. Returns the report path, or None if
    the target couldn't be scanned."""
    result = execute_scan(config)
    if result is None:
        return None
    report_path = generate_report(result.findings, result.target, result.mode.upper(), result.endpoints,
                                  output=config.output)
    logging.info("Scan complete. %d finding(s) found.", len(result.findings))
    logging.info("Report saved: %s", report_path)
    return report_path


def execute_scan(config: ScanConfig) -> ScanResult | None:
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

        def passive(response) -> None:
            for check in by_kind["response"]:
                vulns.extend(_safe_run(check, ctx, response))

        if config.explain:
            for check in by_kind["response"]:
                explain(check)
        for check in by_kind["site"]:
            if config.explain:
                explain(check)
            logging.info("Running %s check...", check.name)
            vulns.extend(_safe_run(check, ctx))

        discovered_endpoints = []
        if config.is_fast:
            logging.info("Fast mode — baseline fuzzing on the target URL only, no crawl.")
            passive(res)
            points = [_base_point(config.url, "q"), _base_point(config.url, "id")]
        else:
            max_depth = config.max_depth if config.is_deep else 1
            logging.info("Crawling to discover pages and forms...")
            pages = crawl(client, config.url, max_depth=max_depth, max_pages=config.max_pages)
            discovered_endpoints = [p.url for p in pages if p.url != config.url]
            # Passive checks on every crawled page; site-wide findings (a missing
            # header, a cookie flag) collapse into one finding during dedupe.
            for page in pages:
                if page.response is not None:
                    passive(page.response)
            if not pages:
                passive(res)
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
            if config.explain:
                for check in point_checks:
                    explain(check)
            logging.info("Fuzzing %d injection point(s)...", len(points))
            vulns.extend(_fuzz_points(ctx, points, point_checks))

        return ScanResult(target=config.url, mode=config.mode,
                          findings=dedupe(vulns), endpoints=discovered_endpoints)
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
