"""Scan configuration — one place that holds every knob the CLI exposes."""

from dataclasses import dataclass, field


@dataclass
class AuthConfig:
    """How to authenticate before scanning.

    Exactly one mode is normally set:
      - cookie / header: a static credential applied to every request.
      - login_url + a form-login block: webv POSTs once and reuses the
        resulting session cookie for the rest of the scan.
    """
    cookie: str | None = None
    header_name: str | None = None
    header_value: str | None = None
    login_url: str | None = None
    username_field: str | None = None
    password_field: str | None = None
    username: str | None = None
    password: str | None = None
    extra_fields: dict = field(default_factory=dict)
    # Text that must appear in the response after login to call it successful.
    success_indicator: str | None = None

    @property
    def is_form_login(self) -> bool:
        return bool(self.login_url and self.username_field and self.password_field)

    @property
    def is_static(self) -> bool:
        return bool(self.cookie or (self.header_name and self.header_value))

    @classmethod
    def from_dict(cls, data: dict) -> "AuthConfig":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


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

    @property
    def is_fast(self) -> bool:
        return self.mode == "fast"

    @property
    def is_deep(self) -> bool:
        return self.mode == "deep"

    def check_enabled(self, name: str) -> bool:
        return self.checks is None or name in self.checks
