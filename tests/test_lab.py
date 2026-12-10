"""The practice lab doubles as webv's accuracy test: every challenge must be
found, and the fixed ("safe") twins must produce nothing."""

import threading

import httpx
import pytest

from webv.cli import main
from webv.config import ScanConfig
from webv.lab import CHALLENGES, make_lab_server
from webv.scanner import execute_scan


@pytest.fixture(scope="module")
def lab_url():
    server = make_lab_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def deep_result(lab_url):
    return execute_scan(ScanConfig(url=lab_url + "/", mode="deep", i_have_permission=True))


def test_lab_listens_on_loopback_only():
    server = make_lab_server(0)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


HTTP_CHALLENGES = [c for c in CHALLENGES if not c.needs_js]


@pytest.mark.parametrize("challenge", HTTP_CHALLENGES, ids=[c.id for c in HTTP_CHALLENGES])
def test_every_lab_challenge_is_detected(deep_result, challenge):
    found = {(f.type, f.param) for f in deep_result.findings}
    assert any(t == challenge.finding and (challenge.param is None or p == challenge.param) for t, p in found), \
        f"{challenge.id}: expected {challenge.finding} on {challenge.param}"


def test_fixed_routes_produce_no_findings(deep_result):
    assert [f for f in deep_result.findings if "/safe/" in (f.url or "")] == []


def test_lab_scan_has_full_coverage(deep_result):
    assert deep_result.warnings == []
    assert deep_result.coverage.points["query"] >= 7 and deep_result.coverage.points["form"] >= 2


def test_lab_traversal_is_simulated(lab_url):
    body = httpx.get(lab_url + "/download", params={"file": "../../../../etc/passwd"}).text
    assert body.startswith("root:x:0:0:root") and "lab:x:1000" in body  # the lab's fake file, not the host's


def test_lab_list_command(capsys):
    assert main(["lab", "--list"]) == 0
    out = capsys.readouterr().out
    assert all(c.id in out for c in CHALLENGES)


def _chromium_ok() -> bool:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch().close()
        return True
    except Exception:
        return False


def test_browser_only_challenges_found_with_js(lab_url):
    if not _chromium_ok():
        pytest.skip("playwright/chromium not installed")
    result = execute_scan(ScanConfig(url=lab_url + "/", mode="normal", use_playwright=True, i_have_permission=True,
                                     checks={"dom_xss", "xss"}))
    found = {(f.type, f.param, f.url) for f in result.findings}
    for c in (c for c in CHALLENGES if c.needs_js):
        assert any(t == c.finding and p == c.param for t, p, _ in found), c.id
    assert not any("/safe/" in u for *_, u in found)
    assert not any(t == "XSS" and "/welcome" in u for t, _, u in found)  # never reflected by the server
