"""Mixed content: an HTTPS page loading resources over plain HTTP."""

from urllib.parse import urljoin

from ..findings import Finding
from .html_utils import soup_for

# (tag, attribute, "active" = can run code / change the page)
_RESOURCE_ATTRS = [
    ("script", "src", True), ("iframe", "src", True), ("link", "href", True), ("object", "data", True),
    ("embed", "src", True), ("form", "action", True),
    ("img", "src", False), ("audio", "src", False), ("video", "src", False), ("source", "src", False),
]


def check_mixed_content(response) -> list:
    url = str(response.url)
    if not url.lower().startswith("https://"):
        return []
    soup = soup_for(response)
    if soup is None:
        return []
    active, passive = [], []
    for tag, attr, is_active in _RESOURCE_ATTRS:
        for el in soup.find_all(tag):
            if tag == "link" and "stylesheet" not in [r.lower() for r in el.get("rel", [])]:
                continue
            value = el.get(attr)
            if value and urljoin(url, value.strip()).lower().startswith("http://"):
                (active if is_active else passive).append(f"<{tag}> {value.strip()}")
    findings = []
    if active:
        findings.append(Finding(
            type="Mixed Content", url=url, key="active", cwe=319,
            detail=f"HTTPS page loads scripts/styles/frames/forms over plain HTTP: {'; '.join(active[:5])}",
            severity="Medium", confidence="High"))
    if passive:
        findings.append(Finding(
            type="Mixed Content", url=url, key="passive", cwe=319,
            detail=f"HTTPS page loads media over plain HTTP: {'; '.join(passive[:5])}",
            severity="Low", confidence="High"))
    return findings
