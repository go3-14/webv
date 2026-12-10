import json

from webv.cli import EXIT_ERROR, EXIT_OK, main
from webv.config import AuthConfig, ScanConfig
from webv.coverage import Coverage, looks_like_spa
from webv.scanner import execute_scan


def _html(body: bytes):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(body)
    return handler


SPA_SHELL = b'<!doctype html><html><body><div id="root"></div><script src="/app.js"></script></body></html>'
SITE = b'<html><body><p>' + b"Welcome to the shop. " * 20 + b'</p><a href="/a?x=1">a</a></body></html>'


def test_looks_like_spa():
    assert looks_like_spa(SPA_SHELL.decode())
    assert not looks_like_spa(SITE.decode())
    assert not looks_like_spa("")


def test_spa_shell_warns_to_use_js(make_server):
    base = make_server({"/": _html(SPA_SHELL)})
    result = execute_scan(ScanConfig(url=base + "/", checks={"headers", "xss"}, i_have_permission=True,
                                     use_sitemap=False))
    cov = result.coverage
    assert cov.pages == 1 and cov.looks_like_spa and cov.fallback_points
    assert any("--js" in w for w in result.warnings)
    assert any("guessed parameters" in w for w in result.warnings)


def test_good_crawl_has_no_warnings(make_server):
    base = make_server({"/": _html(SITE), "/a": _html(SITE)})
    result = execute_scan(ScanConfig(url=base + "/", checks={"headers", "xss"}, i_have_permission=True,
                                     use_sitemap=False))
    assert result.coverage.pages == 2 and result.coverage.points["query"] == 1
    assert result.warnings == []


def test_failed_auth_is_a_blind_spot(make_server):
    def login(h):
        h.send_response(401)
        h.end_headers()

    base = make_server({"/": _html(SITE), "/a": _html(SITE), "/login": login})
    auth = AuthConfig.from_dict({"login_url": base + "/login", "username_field": "u", "password_field": "p",
                                 "username": "x", "password": "y"})
    result = execute_scan(ScanConfig(url=base + "/", checks={"headers"}, auth=auth, i_have_permission=True,
                                     use_sitemap=False))
    assert result.coverage.auth == "failed"
    assert any("Authentication" in w for w in result.warnings)


def test_high_error_rate_warns():
    cov = Coverage(pages=5, requests=100, errors=15, throttled=10)
    cov.points["query"] = 3
    assert any("rate-limited" in w for w in cov.evaluate("normal"))


def test_crashed_check_is_reported(make_server, monkeypatch):
    from webv import checks

    specs = list(checks.all_checks())
    i = next(i for i, c in enumerate(specs) if c.name == "headers")
    specs[i] = checks.CheckSpec("headers", "response", lambda ctx, res: 1 / 0, "boom")
    monkeypatch.setattr(checks, "_CACHE", specs)
    base = make_server({"/": _html(SITE), "/a": _html(SITE)})
    result = execute_scan(ScanConfig(url=base + "/", checks={"headers"}, i_have_permission=True, use_sitemap=False))
    assert "headers" in result.coverage.checks_failed
    assert any("crashed" in w for w in result.warnings)


def test_strict_turns_blind_spots_into_exit_2(make_server, tmp_path):
    base = make_server({"/": _html(SPA_SHELL)})
    args = ["scan", base + "/", "--i-have-permission", "--checks", "headers", "--no-sitemap", "-q",
            "-f", "json", "-o", str(tmp_path / "r.json")]
    assert main(args) == EXIT_OK
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["coverage"]["pages"] == 1 and data["warnings"]
    assert main(args + ["--strict"]) == EXIT_ERROR


def test_reports_render_coverage(make_server, tmp_path):
    base = make_server({"/": _html(SPA_SHELL)})
    out = tmp_path / "out"
    assert main(["scan", base + "/", "--i-have-permission", "--checks", "headers", "--no-sitemap", "-q",
                 "-f", "html,md", "-o", str(out) + "/"]) == EXIT_OK
    html = next(out.glob("*.html")).read_text()
    md = next(out.glob("*.md")).read_text()
    assert "Blind spot" in html and "Pages crawled" in html
    assert "Blind spot" in md and "Coverage:" in md
