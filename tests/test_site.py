"""The project website (website/) must stay in step with the code."""

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEBSITE = ROOT / "website"
SRC = WEBSITE / "src"


def _load_export():
    spec = importlib.util.spec_from_file_location("export_data", WEBSITE / "scripts" / "export_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_exported_data_matches_the_code():
    """A new check, flag, challenge or version must be re-exported before it ships."""
    export = _load_export()
    stale = []
    for name, data in export.build().items():
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        path = export.OUT / name
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(name)
    assert not stale, f"stale website data {stale}: run python website/scripts/export_data.py"


def test_every_check_is_exported_with_its_lesson():
    from webv.checks import all_checks

    exported = {c["name"]: c for c in json.loads((SRC / "data" / "checks.json").read_text(encoding="utf-8"))}
    assert set(exported) == {c.name for c in all_checks()}
    for spec in all_checks():
        if spec.topic:
            assert exported[spec.name]["fix"], f"{spec.name} has no fix text on the site"


def _routes() -> set[str]:
    router = (SRC / "router.tsx").read_text(encoding="utf-8")
    return set(re.findall(r"path: '(/[^']*)'", router))


def test_internal_links_point_at_real_routes():
    routes = _routes()
    assert "/" in routes and len(routes) >= 8
    bad = []
    for file in SRC.rglob("*.ts*"):
        text = file.read_text(encoding="utf-8")
        for target in re.findall(r"""(?:\bto=["']|\bto: ')(/[^"'#]*)""", text):
            if target not in routes:
                bad.append(f"{file.relative_to(ROOT)} -> {target}")
    assert not bad, bad


def test_every_route_has_a_page_component():
    router = (SRC / "router.tsx").read_text(encoding="utf-8")
    for module in re.findall(r"from '@/pages/(\w+)'", router):
        assert (SRC / "pages" / f"{module}.tsx").exists(), module


def test_the_page_loads_nothing_from_other_hosts():
    html = (WEBSITE / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"""<(?:script|link)[^>]+(?:src|href)=["']https?://""", html)
    css = (SRC / "index.css").read_text(encoding="utf-8")
    assert "fonts.googleapis" not in css and "@import url(" not in css
