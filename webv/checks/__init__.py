"""Check registry.

Every check is described once here with *when* it runs, so scanner.py is a
loop instead of a hand-maintained if-chain and the CLI can list / select /
skip checks by name.

Three kinds:
  - "response": passive, inspects one HTTP response (runs on every crawled page)
  - "site":     runs once per scan against the target (may send its own requests)
  - "point":    runs once per discovered InjectionPoint (active fuzzing)

Check modules keep their own simple function signatures (handy for unit
tests); the small adapters below bind them to a ScanContext.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from ..findings import Finding

ALL_MODES = frozenset({"fast", "normal", "deep"})


@dataclass
class ScanContext:
    client: object            # WebvClient
    config: object            # ScanConfig
    payloads: dict = field(default_factory=dict)
    # Scratch space shared by every check during one scan (memoisation).
    cache: dict = field(default_factory=dict)
    # Set on Ctrl+C so worker threads stop picking up new work.
    cancelled: threading.Event = field(default_factory=threading.Event)
    progress: object = None   # webv.progress.Progress, or None
    coverage: object = None   # webv.coverage.Coverage, or None
    # Filled by the scanner after crawling, for "after" checks.
    pages: list = field(default_factory=list)    # crawler.Page
    points: list = field(default_factory=list)   # params.InjectionPoint (after scope/read-only filters)


@dataclass(frozen=True)
class CheckSpec:
    name: str
    kind: str                       # "response" | "site" | "point" | "after" (once, after fuzzing)
    run: Callable[..., list[Finding]]
    description: str
    modes: frozenset = ALL_MODES
    default_on: bool = True
    # Knowledge-base entry used for --explain / `webv learn`.
    topic: str | None = None


def _registry() -> list[CheckSpec]:
    # Imported lazily so importing webv.checks.<module> directly stays cheap
    # and free of import cycles.
    from ..external.nikto import nikto_check
    from ..external.nmap import nmap_check
    from ..external.nuclei import nuclei_check
    from .clickjacking import check_clickjacking
    from .command_injection import check_command_injection_point
    from .cookies import check_cookies
    from .cors import check_cors
    from .csp import check_csp
    from .csrf import check_csrf_forms
    from .dom_xss import check_dom_xss
    from .exposed_files import check_exposed_files
    from .graphql import check_graphql
    from .headers import check_headers
    from .host_header import check_host_header
    from .hsts import check_hsts
    from .http_methods import check_http_methods
    from .https_redirect import check_https_redirect
    from .idor import check_idor_point
    from .info_disclosure import check_info_disclosure
    from .js_libraries import check_js_libraries
    from .jwt import check_jwt, check_jwt_none_accepted
    from .mixed_content import check_mixed_content
    from .password_forms import check_password_forms
    from .path_traversal import check_path_traversal_point
    from .rate_limit import check_login_rate_limit
    from .redirect import check_open_redirect, check_open_redirect_point
    from .secrets import check_secrets
    from .security_txt import check_security_txt
    from .source_maps import check_source_maps
    from .sqli import check_sql_point
    from .sri import check_sri
    from .ssl_tls import check_ssl, check_tls_protocols
    from .ssrf import check_ssrf_point
    from .ssti import check_ssti_point
    from .stored_xss import check_stored_xss
    from .xss import check_xss_point

    return [
        # --- passive, per response ---
        CheckSpec("headers", "response", lambda ctx, res: check_headers(res),
                  "Missing security headers", topic="Missing Header"),
        CheckSpec("cookies", "response", lambda ctx, res: check_cookies(res),
                  "Cookie Secure/HttpOnly/SameSite flags", topic="Insecure Cookie"),
        CheckSpec("clickjacking", "response", lambda ctx, res: check_clickjacking(res),
                  "Framing protection (X-Frame-Options / CSP frame-ancestors)", topic="Clickjacking"),
        CheckSpec("csp", "response", lambda ctx, res: check_csp(res),
                  "Content-Security-Policy strength (unsafe-inline, wildcards, ...)", topic="Weak CSP"),
        CheckSpec("hsts", "response", lambda ctx, res: check_hsts(res),
                  "Strict-Transport-Security strength (max-age, includeSubDomains)", topic="Weak HSTS"),
        CheckSpec("info_disclosure", "response", lambda ctx, res: check_info_disclosure(res),
                  "Version headers, stack traces / debug pages, internal IPs", topic="Information Disclosure"),
        CheckSpec("mixed_content", "response", lambda ctx, res: check_mixed_content(res),
                  "HTTPS pages loading resources over plain HTTP", topic="Mixed Content"),
        CheckSpec("sri", "response", lambda ctx, res: check_sri(res),
                  "Third-party scripts/styles without Subresource Integrity", topic="Missing Subresource Integrity"),
        CheckSpec("csrf", "response", lambda ctx, res: check_csrf_forms(res),
                  "POST forms without an anti-CSRF token", topic="Missing CSRF Token"),
        CheckSpec("password_forms", "response", lambda ctx, res: check_password_forms(res),
                  "Password forms over HTTP or submitted via GET", topic="Insecure Password Form"),
        CheckSpec("js_libraries", "response", check_js_libraries,
                  "Known-vulnerable / end-of-life JavaScript libraries", topic="Vulnerable JavaScript Library"),
        CheckSpec("secrets", "response", check_secrets,
                  "API keys, tokens and private keys in pages and same-origin JS", topic="Exposed Secret"),
        CheckSpec("source_maps", "response", check_source_maps,
                  "Publicly downloadable JavaScript source maps (.map)", topic="Exposed Source Map"),
        CheckSpec("jwt", "response", check_jwt,
                  "JWT weaknesses: alg=none, weak HMAC secret, no expiry, secrets in payload", topic="Weak JWT"),
        # --- once per site ---
        CheckSpec("ssl", "site", lambda ctx: check_ssl(ctx.config.url),
                  "HTTPS usage and certificate validity", topic="No HTTPS"),
        CheckSpec("tls_versions", "site", lambda ctx: check_tls_protocols(ctx.config.url),
                  "Deprecated TLS 1.0 / 1.1 accepted", topic="Weak TLS Protocol"),
        CheckSpec("cors", "site", lambda ctx: check_cors(ctx.client, ctx.config.url),
                  "CORS origin reflection / wildcard", topic="CORS Misconfiguration"),
        CheckSpec("redirect", "site", lambda ctx: check_open_redirect(ctx.client, ctx.config.url),
                  "Open redirect via common redirect parameters", topic="Open Redirect"),
        CheckSpec("exposed_files", "site", lambda ctx: check_exposed_files(ctx.client, ctx.config.url),
                  "Exposed .git/.env/backups and directory listing", topic="Exposed Sensitive File"),
        CheckSpec("nikto", "site", lambda ctx: nikto_check(ctx.config.url),
                  "Nikto web server scan (if installed)", modes=frozenset({"normal", "deep"})),
        CheckSpec("nuclei", "site", nuclei_check,
                  "Nuclei community templates, medium+ severity (if installed)", modes=frozenset({"normal", "deep"}),
                  topic="Nuclei Finding"),
        CheckSpec("nmap", "site", lambda ctx: nmap_check(ctx.config.url),
                  "Nmap fast port scan (if installed)", modes=frozenset({"deep"})),
        CheckSpec("https_redirect", "site", lambda ctx: check_https_redirect(ctx.client, ctx.config.url),
                  "Plain-HTTP version redirects to HTTPS", topic="No HTTP to HTTPS Redirect"),
        CheckSpec("http_methods", "site", lambda ctx: check_http_methods(ctx.client, ctx.config.url),
                  "TRACE enabled / risky methods advertised (OPTIONS)", topic="Risky HTTP Methods"),
        CheckSpec("security_txt", "site", lambda ctx: check_security_txt(ctx.client, ctx.config.url),
                  "Published security.txt contact (RFC 9116)", topic="Missing security.txt"),
        CheckSpec("host_header", "site", lambda ctx: check_host_header(ctx.client, ctx.config.url),
                  "Host / X-Forwarded-Host header injection", topic="Host Header Injection"),
        CheckSpec("jwt_none", "site", check_jwt_none_accepted,
                  "Server accepts an unsigned (alg=none) copy of the session JWT (needs --auth)", topic="Weak JWT"),
        CheckSpec("graphql", "site", check_graphql,
                  "GraphQL introspection / GraphiQL exposed on common paths", topic="GraphQL Introspection Enabled"),
        # --- per injection point ---
        CheckSpec("xss", "point", lambda ctx, p: check_xss_point(ctx.client, p, ctx.payloads.get("xss", [])),
                  "Context-aware reflected XSS", topic="XSS"),
        CheckSpec("sqli", "point",
                  lambda ctx, p: check_sql_point(ctx.client, p, ctx.payloads.get("sqli", []),
                                                 deep=ctx.config.is_deep),
                  "SQL injection (error / boolean / time-based)", topic="SQL Injection"),
        CheckSpec("redirect_params", "point", lambda ctx, p: check_open_redirect_point(ctx.client, p),
                  "Open redirect on discovered destination-like parameters", topic="Open Redirect"),
        CheckSpec("path_traversal", "point", lambda ctx, p: check_path_traversal_point(ctx.client, p),
                  "Path traversal / local file read on file-like parameters", topic="Path Traversal"),
        CheckSpec("ssti", "point", lambda ctx, p: check_ssti_point(ctx.client, p),
                  "Server-side template injection (evaluated arithmetic)", topic="Server-Side Template Injection"),
        CheckSpec("cmdi", "point", lambda ctx, p: check_command_injection_point(ctx.client, p),
                  "OS command injection (time-based)", modes=frozenset({"deep"}), topic="OS Command Injection"),
        CheckSpec("ssrf", "point", lambda ctx, p: check_ssrf_point(p),
                  "Passive SSRF-prone parameter flagging", topic="Potential SSRF"),
        CheckSpec("idor", "point", lambda ctx, p: check_idor_point(ctx.client, p),
                  "Adjacent-ID IDOR heuristic (needs --enable-idor and auth)",
                  default_on=False, topic="Potential IDOR"),
        # --- once, after fuzzing ---
        CheckSpec("stored_xss", "after", check_stored_xss,
                  "Stored XSS: submit a marker via POST forms, then re-read every page",
                  modes=frozenset({"normal", "deep"}), topic="Stored XSS"),
        CheckSpec("dom_xss", "after", check_dom_xss,
                  "DOM XSS: payloads in query/#fragment executed in headless Chromium (needs --js)",
                  modes=frozenset({"normal", "deep"}), topic="DOM XSS"),
        # Last on purpose: it sends wrong passwords and may lock the test account.
        CheckSpec("login_rate_limit", "after", check_login_rate_limit,
                  "Login brute-force protection (needs --auth login + --enable-bruteforce-check)",
                  default_on=False, topic="No Login Rate Limiting"),
    ]


_CACHE: list[CheckSpec] | None = None


def all_checks() -> list[CheckSpec]:
    global _CACHE
    if _CACHE is None:
        _CACHE = _registry()
    return _CACHE


def check_names() -> list[str]:
    return [c.name for c in all_checks()]


def select_checks(mode: str, only: set | None = None, skip: set | None = None,
                  extra: set | None = None) -> list[CheckSpec]:
    """Checks to run for a mode.

    only:  explicit allow-list (--checks); overrides default_on.
    skip:  names to drop (--skip-checks).
    extra: opt-in names to add to the defaults (e.g. idor via --enable-idor).
    """
    known = set(check_names())
    for name in (only or set()) | (skip or set()) | (extra or set()):
        if name not in known:
            raise ValueError(f"Unknown check '{name}'. Known checks: {', '.join(sorted(known))}")

    selected = []
    for c in all_checks():
        if mode not in c.modes:
            continue
        if only is not None:
            wanted = c.name in only
        else:
            wanted = c.default_on or c.name in (extra or set())
        if wanted and c.name not in (skip or set()):
            selected.append(c)
    return selected
