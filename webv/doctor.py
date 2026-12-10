"""`webv doctor`: check the setup before trusting a scan.

Prints one line per item (ok / warn / fail) with the fix for anything that
isn't ok. Missing optional tools are warnings; things that would make a scan
fail or silently degrade (bad config, bad auth file, unreachable target,
login that doesn't work) are failures and make the command exit non-zero.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

OK, WARN, FAIL = "ok", "warn", "fail"
NUCLEI_INSTALL = "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest  (or brew install nuclei)"
_MARK = {OK: "\033[32m✓\033[0m", WARN: "\033[33m!\033[0m", FAIL: "\033[31m✗\033[0m"}
_PLAIN = {OK: "ok  ", WARN: "warn", FAIL: "FAIL"}


@dataclass
class Item:
    status: str
    name: str
    detail: str
    fix: str = ""


def _python() -> Item:
    v = sys.version_info
    if v < (3, 10):
        return Item(FAIL, "Python", platform.python_version(), "webv needs Python 3.10 or newer")
    return Item(OK, "Python", platform.python_version())


def _packages() -> list[Item]:
    from importlib.metadata import PackageNotFoundError, version

    items = []
    for pkg in ("httpx", "beautifulsoup4", "jinja2"):
        try:
            items.append(Item(OK, pkg, version(pkg)))
        except PackageNotFoundError:
            items.append(Item(FAIL, pkg, "not installed", "pip install -e . (or pip install webv)"))
    if sys.version_info < (3, 11):
        try:
            items.append(Item(OK, "tomli", version("tomli")))
        except PackageNotFoundError:
            items.append(Item(WARN, "tomli", "not installed", "pip install tomli (needed to read webv.toml)"))
    return items


def _tools() -> list[Item]:
    items = []
    for tool, used_for in (("nikto", "the nikto check (normal/deep)"), ("nmap", "the port scan (deep)"),
                           ("nuclei", "Nuclei's community templates (normal/deep)")):
        path = shutil.which(tool)
        items.append(Item(OK, tool, path) if path else
                      Item(WARN, tool, f"not installed — {used_for} will be skipped",
                           NUCLEI_INSTALL if tool == "nuclei" else f"sudo apt install {tool}  (or brew install {tool})"))
    return items


def _playwright(launch: bool = True) -> Item:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return Item(WARN, "playwright (--js)", "not installed — JavaScript-rendered apps can't be crawled",
                    "pip install 'webv[js]' && playwright install chromium")
    if not launch:
        return Item(OK, "playwright (--js)", "installed")
    try:
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
    except Exception as e:  # noqa: BLE001 - any launch failure means --js won't work
        return Item(WARN, "playwright (--js)", f"installed, but Chromium won't start ({str(e).splitlines()[0]})",
                    "playwright install chromium  (add --with-deps on a fresh Linux box)")
    return Item(OK, "playwright (--js)", "Chromium starts")


def _config(path: str | None) -> Item | None:
    from .settings import ConfigError, find_config, load_scan_defaults

    cfg = find_config(path)
    if cfg is None:
        if path:
            return Item(FAIL, "webv.toml", f"{path} not found", "check the -c path")
        return Item(OK, "webv.toml", "none (optional — create one with `webv init`)")
    try:
        keys = load_scan_defaults(cfg)
    except ConfigError as e:
        return Item(FAIL, "webv.toml", f"{cfg}: {e}", "fix the file (see `webv init` for a template)")
    return Item(OK, "webv.toml", f"{cfg} ({len(keys)} setting(s))")


def _payloads() -> Item:
    from .payloads import user_payload_path

    path = Path(os.environ.get("WEBV_PAYLOADS") or user_payload_path())
    if not path.exists():
        return Item(OK, "custom payloads", "none")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
    except (OSError, ValueError, AssertionError):
        return Item(FAIL, "custom payloads", f"{path} is not a valid JSON object — it will be ignored",
                    f"fix or delete {path}")
    return Item(OK, "custom payloads", f"{path} ({sum(len(v) for v in data.values() if isinstance(v, list))})")


def _auth(path: str | None) -> Item | None:
    from .auth import load_auth

    if not path:
        if Path("auth.json").exists():
            path = "auth.json"
        else:
            return None
    try:
        auth = load_auth(path)
    except (OSError, ValueError) as e:
        return Item(FAIL, "auth file", f"{path}: {e}", "compare with auth.json.example")
    kind = "login flow" if auth.is_form_login else "static credential" if auth.is_static else "nothing to apply"
    status = OK if (auth.is_form_login or auth.is_static) else FAIL
    return Item(status, "auth file", f"{path} ({kind})",
                "" if status == OK else "set cookie/bearer/headers, or login_url + username/password fields")


def _target(url: str, auth_path: str | None, insecure: bool) -> list[Item]:
    from .auth import load_auth
    from .http_client import WebvClient

    items = []
    client = WebvClient(verify_tls=not insecure, retries=0)
    try:
        res, _ = client.get(url)
    finally:
        client.close()
    if res is None:
        fix = "check the URL / that the app is running"
        if url.startswith("https://") and not insecure:
            fix += "; for a self-signed dev certificate add -k"
        return [Item(FAIL, "target", f"{url} is not reachable", fix)]
    items.append(Item(OK if res.status_code < 400 else WARN, "target", f"{url} → HTTP {res.status_code}",
                      "" if res.status_code < 400 else "the start page returns an error; scan a working page"))
    if auth_path:
        try:
            auth = load_auth(auth_path)
        except (OSError, ValueError):
            return items  # already reported by _auth
        client = WebvClient(auth=auth, verify_tls=not insecure, retries=0)
        try:
            ok = client.authenticated and client.get(url)[0] is not None
        finally:
            client.close()
        items.append(Item(OK, "login", "authenticated session works") if ok else
                      Item(FAIL, "login", "authentication did not succeed",
                           "run `webv login-test --auth FILE URL -v` to see why"))
    return items


def run_doctor(target: str | None = None, auth: str | None = None, config: str | None = None,
               insecure: bool = False, launch_browser: bool = True, stream=None) -> int:
    stream = stream or sys.stdout
    color = hasattr(stream, "isatty") and stream.isatty()
    items: list[Item] = [_python(), *_packages(), *_tools(), _playwright(launch_browser), _payloads()]
    for extra in (_config(config), _auth(auth)):
        if extra:
            items.append(extra)
    if target:
        auth_path = auth or ("auth.json" if Path("auth.json").exists() else None)
        items += _target(target, auth_path, insecure)

    width = max(len(i.name) for i in items)
    for i in items:
        mark = _MARK[i.status] if color else _PLAIN[i.status]
        print(f"{mark} {i.name:<{width}}  {i.detail}", file=stream)
        if i.fix:
            print(f"  {'':<{width}}  → {i.fix}", file=stream)
    fails = sum(i.status == FAIL for i in items)
    warns = sum(i.status == WARN for i in items)
    print(f"\n{fails} problem(s), {warns} warning(s)." +
          ("" if fails else " Ready to scan." if not target else " Ready to scan this target."), file=stream)
    return 1 if fails else 0
