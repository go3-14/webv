"""Subresource Integrity: third-party scripts/stylesheets loaded without an
`integrity` hash run whatever the CDN (or whoever compromises it) serves."""

from urllib.parse import urljoin

from ..findings import Finding
from .html_utils import host_of, soup_for


def _same_site(a: str, b: str) -> bool:
    """Same registrable-ish domain: app.example.com and static.example.com count as first-party."""
    pa, pb = a.split("."), b.split(".")
    return pa[-2:] == pb[-2:] if len(pa) >= 2 and len(pb) >= 2 else a == b


def check_sri(response) -> list:
    soup = soup_for(response)
    if soup is None:
        return []
    url = str(response.url)
    page_host = host_of(url)
    missing = []
    for el in soup.find_all(["script", "link"]):
        if el.name == "link" and "stylesheet" not in [r.lower() for r in el.get("rel", [])]:
            continue
        src = el.get("src") if el.name == "script" else el.get("href")
        if not src:
            continue
        full = urljoin(url, src.strip())
        if not full.lower().startswith(("http://", "https://")):
            continue
        host = host_of(full)
        if host and not _same_site(host, page_host) and not el.get("integrity"):
            missing.append(full)
    if not missing:
        return []
    return [Finding(
        type="Missing Subresource Integrity", url=url, cwe=353,
        detail=f"{len(missing)} third-party script/stylesheet(s) without an integrity hash: "
               + ", ".join(missing[:5]) + (" …" if len(missing) > 5 else ""),
        evidence=missing[0], severity="Low", confidence="High",
    )]
