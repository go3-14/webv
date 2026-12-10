"""POST forms without an anti-CSRF token.

Heuristic: a state-changing (POST) form with no hidden field that looks like
a CSRF token. SameSite cookies or custom-header checks can still protect such
a form, so this is reported at Medium confidence for manual confirmation.
"""

import re
from urllib.parse import urljoin, urlsplit

from ..findings import Finding
from .html_utils import soup_for

_TOKEN_NAME_RE = re.compile(r"csrf|xsrf|token|authenticity|nonce|verification|__requestverificationtoken|"
                            r"_wpnonce|form_key|formkey|state", re.IGNORECASE)


def _has_token(form) -> bool:
    for inp in form.find_all("input"):
        name = inp.get("name") or ""
        if (inp.get("type") or "").lower() == "hidden" and _TOKEN_NAME_RE.search(name) and inp.get("value"):
            return True
    # Some frameworks put the token in a <meta> and send it via JS; that's
    # handled at page level in check_csrf_forms.
    return False


def check_csrf_forms(response) -> list:
    soup = soup_for(response)
    if soup is None:
        return []
    url = str(response.url)
    meta_token = any(_TOKEN_NAME_RE.search(m.get("name") or "") for m in soup.find_all("meta"))
    page_netloc = urlsplit(url).netloc
    findings = []
    for form in soup.find_all("form"):
        if (form.get("method") or "get").lower() != "post":
            continue
        action = urljoin(url, form.get("action") or url)
        if urlsplit(action).netloc != page_netloc:
            continue
        fields = [i.get("name") for i in form.find_all(["input", "textarea", "select"]) if i.get("name")]
        if not fields or _has_token(form) or meta_token:
            continue
        findings.append(Finding(
            type="Missing CSRF Token", url=action, key=urlsplit(action).path or "/", cwe=352,
            detail=f"POST form on {url} (action {action}, fields: {', '.join(fields[:6])}) has no "
                   "anti-CSRF token field. Confirm whether SameSite cookies or a custom header protect it.",
            severity="Medium", confidence="Medium",
        ))
    return findings
