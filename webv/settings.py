"""webv.toml project config.

Every `webv scan` option can live in a [scan] table so a project can commit
its scan settings next to its code. Precedence: command-line flag > webv.toml
> built-in default. The file is picked up from the current directory
automatically, or passed with --config.

Deliberately NOT settable from the file: --i-have-permission. Confirming you
are authorised to scan a target is a per-invocation decision.
"""

from __future__ import annotations

import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on 3.10 in CI
    import tomli as tomllib

DEFAULT_CONFIG_NAME = "webv.toml"

# toml key -> argparse dest, with the value types we accept.
SCAN_KEYS: dict[str, tuple[str, tuple[type, ...]]] = {
    "target": ("target", (str,)),
    "mode": ("mode", (str,)),
    "format": ("format", (str, list)),
    "output": ("output", (str,)),
    "fail_on": ("fail_on", (str,)),
    "checks": ("checks", (str, list)),
    "skip_checks": ("skip_checks", (str, list)),
    "auth": ("auth", (str,)),
    "enable_idor": ("enable_idor", (bool,)),
    "enable_bruteforce_check": ("enable_bruteforce", (bool,)),
    "concurrency": ("concurrency", (int,)),
    "delay": ("delay", (int, float)),
    "max_depth": ("max_depth", (int,)),
    "max_pages": ("max_pages", (int,)),
    "baseline": ("baseline", (str,)),
    "include": ("include", (str, list)),
    "exclude": ("exclude", (str, list)),
    "scope_subdomains": ("scope_subdomains", (bool,)),
    "default_excludes": ("default_excludes", (bool,)),
    "sitemap": ("use_sitemap", (bool,)),
    "respect_robots": ("respect_robots", (bool,)),
    "read_only": ("read_only", (bool,)),
    "headers": ("header", (list, dict)),
    "cookie": ("cookie", (str,)),
    "user_agent": ("user_agent", (str,)),
    "proxy": ("proxy", (str,)),
    "insecure": ("verify_tls", (bool,)),
    "timeout": ("timeout", (int, float)),
    "retries": ("retries", (int,)),
    "rate": ("rate", (int, float)),
    "openapi": ("openapi", (str,)),
    "js": ("use_playwright", (bool,)),
    "strict": ("strict", (bool,)),
    "compare": ("compare", (str,)),
    "explain": ("explain", (bool,)),
    "verbose": ("verbose", (bool,)),
    "quiet": ("quiet", (bool,)),
}

TEMPLATE = """\
# webv project configuration — https://github.com/go3-14/webv
# Command-line flags override anything set here.

[scan]
# The site to scan (your own, or one you're authorised to test).
target = "http://localhost:3000"

# fast | normal | deep
mode = "normal"

# Reports: any of html, json, sarif, md
format = ["html", "json"]
output = "webv-reports/"

# Exit with code 1 if a finding at/above this severity is found (CI gating).
# none | info | low | medium | high | critical
fail_on = "high"

# Accepted findings live here (create it with `webv baseline create`).
baseline = ".webv-baseline.json"

# Limit or skip checks by name (see `webv checks`).
# checks = ["xss", "sqli", "headers"]
# skip_checks = ["nikto"]

# Authenticated scanning (see auth.json.example). Keep that file out of git.
# auth = "auth.json"

concurrency = 5
delay = 0.0
max_depth = 2
max_pages = 25
"""


class ConfigError(ValueError):
    pass


def find_config(explicit: str | None) -> Path | None:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigError(f"Config file not found: {path}")
        return path
    candidate = Path.cwd() / DEFAULT_CONFIG_NAME
    return candidate if candidate.is_file() else None


def load_scan_defaults(path: Path) -> dict:
    """Read [scan] from a webv.toml and return argparse-dest -> value."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"Could not read {path}: {e}") from e
    scan = data.get("scan", {})
    if not isinstance(scan, dict):
        raise ConfigError(f"{path}: [scan] must be a table")

    defaults = {}
    for key, value in scan.items():
        norm = key.replace("-", "_")
        if norm not in SCAN_KEYS:
            hint = " (pass --i-have-permission on the command line instead)" if norm == "i_have_permission" else ""
            raise ConfigError(f"{path}: unknown [scan] option '{key}'{hint}")
        dest, types = SCAN_KEYS[norm]
        if not isinstance(value, types) or (isinstance(value, bool) and bool not in types):
            raise ConfigError(f"{path}: [scan] {key} has the wrong type ({type(value).__name__})")
        if norm == "headers":
            value = [f"{k}: {v}" for k, v in value.items()] if isinstance(value, dict) else [str(v) for v in value]
        elif norm == "insecure":
            value = not value  # insecure = true  ->  verify_tls = False
        elif isinstance(value, list):
            # Regex lists stay lists (a regex may contain commas); others become "a,b".
            value = [str(v) for v in value] if norm in ("include", "exclude") else ",".join(str(v) for v in value)
        if norm in ("fail_on", "mode") and isinstance(value, str):
            value = value.lower()
        if norm in ("output", "auth", "baseline", "compare") or (norm == "openapi" and not value.startswith(("http://", "https://"))):
            # Relative paths are relative to the config file, not the cwd.
            p = Path(value).expanduser()
            if not p.is_absolute() and value != "-":
                trailing = "/" if value.endswith(("/", "\\")) else ""
                value = str(path.parent / p) + trailing
        defaults[dest] = value
    _validate_values(path, defaults)
    return defaults


CHOICES = {"mode": ("fast", "normal", "deep"), "fail_on": ("none", "info", "low", "medium", "high", "critical")}


def _validate_values(path: Path, defaults: dict) -> None:
    """Checks argparse would make for flags but skips for set_defaults():
    allowed values, check names and report formats."""
    from .checks import check_names
    from .reporters import parse_formats

    for key, allowed in CHOICES.items():
        if defaults.get(key) is not None and defaults[key] not in allowed:
            raise ConfigError(f"{path}: [scan] {key} must be one of {', '.join(allowed)} (got {defaults[key]!r})")
    if defaults.get("format"):
        try:
            parse_formats(defaults["format"])
        except ValueError as e:
            raise ConfigError(f"{path}: [scan] format: {e}") from e
    for key in ("checks", "skip_checks"):
        names = {n.strip() for n in str(defaults.get(key) or "").split(",") if n.strip()}
        unknown = sorted(names - set(check_names()))
        if unknown:
            raise ConfigError(f"{path}: [scan] {key}: unknown check(s) {', '.join(unknown)} (see `webv checks`)")


def write_template(path: Path, force: bool = False) -> None:
    if path.exists() and not force:
        raise ConfigError(f"{path} already exists (use --force to overwrite)")
    path.write_text(TEMPLATE, encoding="utf-8")
