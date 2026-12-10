"""Payload lists.

Built-in payloads ship inside the package (webv/data/payloads.json), so the
scanner works the same no matter which directory it's run from. Custom
payloads added with `webv add` go to a per-user file, merged on top:

    $WEBV_PAYLOADS  or  $XDG_CONFIG_HOME/webv/payloads.json  (~/.config/webv/payloads.json)
"""

import json
import logging
import os
from importlib import resources
from pathlib import Path

KNOWN_TYPES = ("xss", "sqli")


def builtin_payloads() -> dict:
    text = resources.files("webv").joinpath("data/payloads.json").read_text(encoding="utf-8")
    return json.loads(text)


def user_payload_path() -> Path:
    env = os.environ.get("WEBV_PAYLOADS")
    if env:
        return Path(env).expanduser()
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "webv" / "payloads.json"


def _read_user(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as e:
        logging.error("Ignoring unreadable payload file %s: %s", path, e)
        return {}
    if not isinstance(data, dict):
        logging.error("Ignoring payload file %s: expected a JSON object.", path)
        return {}
    return data


def load_payloads(user_path: Path | None = None) -> dict:
    """Built-in payloads plus the user's custom ones (de-duplicated, order kept)."""
    merged = {k: list(v) for k, v in builtin_payloads().items()}
    user = _read_user(user_path or user_payload_path())
    for key, values in user.items():
        if not isinstance(values, list):
            continue
        bucket = merged.setdefault(key, [])
        for v in values:
            if isinstance(v, str) and v not in bucket:
                bucket.append(v)
    return merged


def add_payload(vtype: str, payload: str, user_path: Path | None = None) -> bool:
    if not vtype or not payload:
        logging.error("Both --type and --payload are required for the add command.")
        return False
    if vtype not in KNOWN_TYPES:
        logging.error("Unknown type '%s'. Use one of: %s.", vtype, ", ".join(KNOWN_TYPES))
        return False
    path = user_path or user_payload_path()
    if path.exists():
        try:
            ok = isinstance(json.loads(path.read_text(encoding="utf-8")), dict)
        except (OSError, ValueError):
            ok = False
        if not ok:
            # Writing now would replace every custom payload the file holds.
            logging.error("Not changing %s: it isn't a readable JSON object. Fix or remove it first.", path)
            return False
    data = _read_user(path)
    bucket = data.setdefault(vtype, [])
    if not isinstance(bucket, list):
        logging.error("Not changing %s: '%s' should be a list of payloads.", path, vtype)
        return False
    if payload in bucket or payload in builtin_payloads().get(vtype, []):
        logging.info("Payload already present for '%s'.", vtype)
        return True
    bucket.append(payload)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=4), encoding="utf-8")
    except OSError as e:
        logging.error("Could not save payloads to %s: %s", path, e)
        return False
    logging.info("Payload added to '%s' (%s): %s", vtype, path, payload)
    return True


def list_payloads(user_path: Path | None = None) -> None:
    path = user_path or user_payload_path()
    for k, v in load_payloads(path).items():
        print(f"\n{k.upper()}:")
        for p in v:
            print(f"- {p}")
    print(f"\nCustom payloads file: {path}")
