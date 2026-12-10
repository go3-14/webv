"""Scan configuration — one place that holds every knob the CLI exposes."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AuthConfig:
    """How to authenticate before scanning (loaded from auth.json).

    Static credentials (applied to every request):
      - cookie:        "session=abc; other=1"
      - bearer:        a token, sent as "Authorization: Bearer <token>"
      - headers:       {"X-Api-Key": "..."}
      - header_name / header_value: a single header (older form of `headers`)

    Login flow (webv logs in once and reuses the session):
      - login_url, username_field, password_field, username, password
      - login_format:  "form" (default) or "json" for API logins
      - extra_fields:  more fields to send with the login
      - success_indicator: text that must appear in the login response
      - token_path:    dotted path to a token in a JSON login response
                       (e.g. "authentication.token"); it is then sent as
                       token_header: token_prefix + token
      - login_page_url: page with the login form, fetched first so hidden
                       fields (CSRF tokens) are submitted too
      - logged_out_indicator: text meaning "session expired" -> re-login
    """
    cookie: str | None = None
    bearer: str | None = None
    headers: dict = field(default_factory=dict)
    header_name: str | None = None
    header_value: str | None = None
    login_url: str | None = None
    login_format: str = "form"
    username_field: str | None = None
    password_field: str | None = None
    username: str | None = None
    password: str | None = None
    extra_fields: dict = field(default_factory=dict)
    # Text that must appear in the response after login to call it successful.
    success_indicator: str | None = None
    token_path: str | None = None
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    # Page holding the login form (default: login_url). For form logins webv
    # GETs it first and submits its hidden fields too (CSRF tokens).
    login_page_url: str | None = None
    # Text in a response that means the session has expired (in addition to
    # HTTP 401 and redirects to the login page); triggers a re-login.
    logged_out_indicator: str | None = None

    @property
    def is_form_login(self) -> bool:
        return bool(self.login_url and self.username_field and self.password_field)

    @property
    def is_static(self) -> bool:
        return bool(self.cookie or self.bearer or self.headers or (self.header_name and self.header_value))

    @classmethod
    def from_dict(cls, data: dict) -> AuthConfig:
        if not isinstance(data, dict):
            raise ValueError("auth file must contain a JSON object")
        # Keys starting with "_" (e.g. "_comment") are ignored; anything else unknown is a typo.
        unknown = sorted(k for k in data if k not in cls.__dataclass_fields__ and not k.startswith("_"))
        if unknown:
            raise ValueError(f"unknown auth option(s): {', '.join(unknown)}. "
                             f"Known: {', '.join(sorted(cls.__dataclass_fields__))}")
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        auth = cls(**known)
        if auth.login_format not in ("form", "json"):
            raise ValueError("login_format must be 'form' or 'json'")
        return auth


@dataclass
class ScanConfig:
    url: str
    mode: str = "normal"  # "fast" | "normal" | "deep"
    verbose: bool = False
    explain: bool = False
    concurrency: int = 5
    delay: float = 0.0
    max_depth: int = 2
    max_pages: int = 25
    checks: set | None = None  # None == run every default check for the mode
    skip_checks: set | None = None
    enable_idor: bool = False
    compare: str | None = None                    # previous JSON report to diff against
    enable_bruteforce: bool = False               # opt-in login rate-limit test (sends failed logins)
    use_playwright: bool = False
    auth: AuthConfig | None = None
    i_have_permission: bool = False
    output: str | None = None  # report file or directory
    formats: list = field(default_factory=lambda: ["html"])
    baseline: dict | None = None  # fingerprint -> accepted entry
    include: list = field(default_factory=list)   # regexes a URL must match (any)
    exclude: list = field(default_factory=list)   # regexes that take a URL out of scope
    scope_subdomains: bool = False
    default_excludes: bool = True                 # skip logout/delete-style links
    use_sitemap: bool = True                      # seed the crawl from robots.txt / sitemap.xml
    respect_robots: bool = False                  # treat robots.txt Disallow as out of scope
    read_only: bool = False                       # never submit POST forms (safer on production)
    # HTTP client
    headers: dict = field(default_factory=dict)   # extra request headers
    cookie: str | None = None                     # raw "a=1; b=2"
    user_agent: str | None = None
    proxy: str | None = None                      # e.g. http://127.0.0.1:8080 (Burp/ZAP)
    verify_tls: bool = True
    timeout: float = 10.0
    retries: int = 2
    progress: bool = False                        # live status line (interactive terminals)
    openapi: str | None = None                    # OpenAPI/Swagger spec (path or URL) to import points from

    @property
    def is_fast(self) -> bool:
        return self.mode == "fast"

    @property
    def is_deep(self) -> bool:
        return self.mode == "deep"

    def check_enabled(self, name: str) -> bool:
        return self.checks is None or name in self.checks
