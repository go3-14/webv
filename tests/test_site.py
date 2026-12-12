"""The project website (site/) must stay in step with the code."""

import re
from html.parser import HTMLParser
from pathlib import Path

from webv.checks import all_checks

SITE = Path(__file__).resolve().parent.parent / "site"
PAGES = sorted(SITE.glob("*.html"))


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        for key in ("href", "src"):
            if a.get(key):
                self.refs.append(a[key])


def _parse(page: Path) -> _Refs:
    p = _Refs()
    p.feed(page.read_text(encoding="utf-8"))
    return p


def test_site_has_the_expected_pages():
    names = {p.name for p in PAGES}
    assert {"index.html", "getting-started.html", "checks.html", "architecture.html",
            "reports-ci.html", "learn.html", "contributing.html"} <= names


def test_every_internal_link_and_anchor_resolves():
    parsed = {p.name: _parse(p) for p in PAGES}
    broken = []
    for name, p in parsed.items():
        for ref in p.refs:
            if re.match(r"^(https?:|mailto:)", ref):
                continue
            path, _, anchor = ref.partition("#")
            target = path or name
            if not (SITE / target).exists():
                broken.append(f"{name}: {ref}")
            elif anchor and target.endswith(".html") and anchor not in parsed[target].ids:
                broken.append(f"{name}: {ref} (no such anchor)")
    assert not broken, broken


def test_every_registered_check_is_on_the_checks_page():
    ids = _parse(SITE / "checks.html").ids
    missing = [c.name for c in all_checks() if f"check-{c.name}" not in ids]
    assert not missing, f"add these checks to site/checks.html: {missing}"


def test_pages_load_nothing_from_other_sites():
    for page in PAGES:
        html = page.read_text(encoding="utf-8")
        assert not re.search(r'<(script|link)[^>]+(src|href)="https?://', html), page.name
