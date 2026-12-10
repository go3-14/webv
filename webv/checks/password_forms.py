"""Forms that collect passwords insecurely: served or submitted over plain
HTTP, or submitted with GET (password ends up in URLs, logs and history)."""

from urllib.parse import urljoin

from ..findings import Finding
from .html_utils import soup_for


def check_password_forms(response) -> list:
    soup = soup_for(response)
    if soup is None:
        return []
    url = str(response.url)
    findings = []
    for form in soup.find_all("form"):
        if not form.find("input", attrs={"type": lambda t: t and t.lower() == "password"}):
            continue
        action = urljoin(url, form.get("action") or url)
        method = (form.get("method") or "get").lower()
        if url.lower().startswith("http://") or action.lower().startswith("http://"):
            findings.append(Finding(
                type="Insecure Password Form", url=action, key="cleartext", cwe=319,
                detail=f"Password form on {url} is served or submitted over plain HTTP (action: {action}) — "
                       "credentials can be read by anyone on the network.",
                severity="High", confidence="High"))
        if method != "post":
            findings.append(Finding(
                type="Insecure Password Form", url=action, key="get-method", cwe=598,
                detail=f"Password form on {url} submits with GET — the password ends up in the URL, "
                       "browser history, proxy and server logs.",
                severity="Medium", confidence="High"))
    return findings
