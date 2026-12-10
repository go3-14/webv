"""Path traversal / local file inclusion.

Only probes parameters that plausibly name a file (by name, or because the
current value looks like a file path), and only reports when the response
contains the *content* of a well-known system file that wasn't there before.
"""

import re

from ..findings import Finding
from ..http_client import WebvClient
from ..params import InjectionPoint, send_point

_FILE_PARAM_RE = re.compile(r"file|path|page|doc|document|folder|dir|template|tpl|include|inc|load|read|"
                            r"view|download|attachment|img|image|filename|lang|layout|style|theme", re.IGNORECASE)
_FILE_VALUE_RE = re.compile(r"(\.[a-z0-9]{2,5}$)|/", re.IGNORECASE)

# (payload, signature regex, what it proves)
PAYLOADS = [
    ("../../../../../../../../etc/passwd", r"root:[^:\n]*:0:0:", "/etc/passwd"),
    ("....//....//....//....//....//....//etc/passwd", r"root:[^:\n]*:0:0:", "/etc/passwd (filter bypass)"),
    ("/etc/passwd", r"root:[^:\n]*:0:0:", "/etc/passwd (absolute path)"),
    ("..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", r"root:[^:\n]*:0:0:", "/etc/passwd (URL-encoded)"),
    ("..\\..\\..\\..\\..\\..\\windows\\win.ini", r"\[(fonts|extensions)\]", "C:\\Windows\\win.ini"),
    ("../../../../../../../../windows/win.ini", r"\[(fonts|extensions)\]", "C:\\Windows\\win.ini"),
]
_COMPILED = [(p, re.compile(sig, re.IGNORECASE), what) for p, sig, what in PAYLOADS]


def is_file_like(point: InjectionPoint) -> bool:
    return bool(_FILE_PARAM_RE.search(point.param) or
                (point.original_value and _FILE_VALUE_RE.search(point.original_value)))


def check_path_traversal_point(client: WebvClient, point: InjectionPoint) -> list:
    if not is_file_like(point):
        return []
    base, _ = send_point(client, point, point.original_value or "index")
    base_text = base.text if base is not None else ""
    for payload, rx, what in _COMPILED:
        if rx.search(base_text):
            continue  # signature already on the normal page — can't tell anything
        res, transcript = send_point(client, point, payload, capture=True)
        if res is None:
            continue
        m = rx.search(res.text)
        if m:
            return [Finding(
                type="Path Traversal", url=point.url, param=point.param, cwe=22,
                detail=f"{point.param}={payload!r} returned the contents of {what} — the parameter is used to "
                       "read files from the server's disk without restricting the path.",
                evidence=m.group(0), severity="High", confidence="High",
                transcript=transcript.as_dict() if transcript else None,
            )]
    return []
