"""Context-aware reflected XSS check.

  1. Send a random marker and find *every* place it lands in the response:
     HTML text, a quoted or unquoted tag attribute, a <script> block, an
     HTML comment, or a raw-text element (<textarea>, <title>) — the same
     "context probing" professional scanners do.
  2. For each context, build a payload shaped to break out of it (from the
     configured payload list as the building block).
  3. Report only if that exact payload comes back verbatim in an HTML
     response. (It doesn't matter if an *escaped* copy is also present
     elsewhere on the page — one unescaped copy is enough to execute.)
"""

import random
import re
import string

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint, send_point

_RAW_TEXT_TAGS = ("textarea", "title", "style", "noscript", "xmp")


def _random_marker() -> str:
    return "wv" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def _inside(before_lower: str, open_tag: str, close_tag: str) -> bool:
    last_open = before_lower.rfind(open_tag)
    return last_open != -1 and last_open > before_lower.rfind(close_tag)


def _context_at(text: str, idx: int) -> str:
    before = text[max(0, idx - 2000):idx]
    lower = before.lower()

    if _inside(lower, "<!--", "-->"):
        return "comment"
    if _inside(lower, "<script", "</script"):
        return "script"
    for tag in _RAW_TEXT_TAGS:
        if _inside(lower, f"<{tag}", f"</{tag}"):
            return f"rawtext:{tag}"

    # Inside a tag (after an unclosed '<')?
    if _inside(lower, "<", ">"):
        tail = before.rstrip()
        if re.search(r"=\s*\"[^\"]*$", before):
            return "attr-double"
        if re.search(r"=\s*'[^']*$", before):
            return "attr-single"
        if re.search(r"=\s*\S*$", tail) or tail.endswith("="):
            return "attr-unquoted"
        return "tag"
    return "body"


def classify_contexts(text: str, marker: str) -> list[str]:
    """Every distinct context the marker appears in, in page order."""
    contexts = []
    for m in re.finditer(re.escape(marker), text):
        ctx = _context_at(text, m.start())
        if ctx not in contexts:
            contexts.append(ctx)
    return contexts


def payload_for_context(context: str, base_payload: str) -> str:
    if context == "attr-double":
        return f'" autofocus onfocus=alert(1) x="{base_payload}'
    if context == "attr-single":
        return f"' autofocus onfocus=alert(1) x='{base_payload}"
    if context == "attr-unquoted":
        return f"x autofocus onfocus=alert(1) {base_payload}"
    if context == "tag":
        return f" autofocus onfocus=alert(1) {base_payload}"
    if context == "script":
        # Closing the script element works regardless of the JS string quoting.
        return f"</script>{base_payload}"
    if context == "comment":
        return f"-->{base_payload}"
    if context.startswith("rawtext:"):
        return f"</{context.split(':', 1)[1]}>{base_payload}"
    return base_payload


def _is_html(res) -> bool:
    ctype = res.headers.get("content-type", "").lower()
    return not ctype or "html" in ctype


def check_xss_point(client: WebvClient, point: InjectionPoint, base_payloads: list) -> list:
    if not base_payloads:
        return []
    marker = _random_marker()
    probe_res, _ = send_point(client, point, marker)
    if probe_res is None or not _is_html(probe_res):
        return []  # JSON/text responses don't render as HTML in the browser

    contexts = classify_contexts(probe_res.text, marker)
    for context in contexts:
        for base_payload in base_payloads:
            payload = payload_for_context(context, base_payload)
            res, transcript = send_point(client, point, payload, capture=True)
            if res is None or not _is_html(res):
                continue
            if payload in res.text:
                return [Finding(
                    type="XSS",
                    url=point.url,
                    param=point.param,
                    cwe=79,
                    detail=(
                        f"Unescaped payload reflected via {point.method.upper()} "
                        f"{point.param}= (context: {context}): {payload}"
                    ),
                    evidence=payload,
                    severity="High",
                    confidence="High",
                    transcript=transcript.as_dict() if transcript else None,
                )]
    return []


def check_xss(client: WebvClient, url: str, base_payloads: list, param: str = "q") -> list:
    """Back-compat single-param entry point."""
    point = InjectionPoint(url=url, method="get", param=param, location="query")
    return check_xss_point(client, point, base_payloads)
