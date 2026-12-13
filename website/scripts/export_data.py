"""Write the data the website shows, straight from the code, so it can't drift.

    python website/scripts/export_data.py            # rewrite website/src/data/*.json
    python website/scripts/export_data.py --check    # exit 1 if the files are stale

CI runs this before building the site, and a test runs it with --check.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import webv
from webv.checks import all_checks
from webv.cli import build_parser
from webv.knowledge_base import VULN_INFO
from webv.lab.app import CHALLENGES

OUT = Path(__file__).resolve().parent.parent / "src" / "data"


def checks() -> list[dict]:
    rows = []
    for spec in all_checks():
        info = VULN_INFO.get(spec.topic or "", {})
        rows.append(
            {
                "name": spec.name,
                "kind": spec.kind,
                "title": spec.description,
                "modes": sorted(spec.modes),
                "defaultOn": spec.default_on,
                "topic": spec.topic,
                "about": info.get("description"),
                "risk": info.get("risk"),
                "fix": info.get("fix"),
                "howDetected": info.get("how_detected"),
                "owasp": info.get("owasp_category"),
                "practice": info.get("practice_target"),
            }
        )
    return rows


def challenges() -> list[dict]:
    return [
        {
            "id": c.id,
            "title": c.title,
            "topic": c.topic,
            "path": c.path,
            "finding": c.finding,
            "param": c.param,
            "tryIt": c.try_it,
            "fixed": c.fixed,
            "deepOnly": c.deep_only,
            "needsJs": c.needs_js,
        }
        for c in CHALLENGES
    ]


def _action_row(action: argparse.Action) -> dict | None:
    if isinstance(action, argparse._HelpAction) or action.help == argparse.SUPPRESS:
        return None
    flags = list(action.option_strings)
    if not flags:
        return {"flags": [action.dest], "metavar": None, "help": action.help or "", "default": None, "positional": True}
    default = action.default
    if default in (None, argparse.SUPPRESS, False, [], ()):
        default = None
    return {
        "flags": flags,
        "metavar": None if action.nargs == 0 else (action.metavar or action.dest.upper()),
        "help": action.help or "",
        "default": default if isinstance(default, (str, int, float)) else None,
        "positional": False,
    }


def commands() -> list[dict]:
    parser = build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    help_by_name = {a.dest: a.help for a in sub._choices_actions}
    rows = []
    for name, p in sub.choices.items():
        args = [r for r in (_action_row(a) for a in p._actions) if r]
        rows.append({"name": name, "help": help_by_name.get(name) or p.description or "", "args": args})
    return rows


def build() -> dict[str, object]:
    return {
        "version.json": {"version": webv.__version__},
        "checks.json": checks(),
        "challenges.json": challenges(),
        "commands.json": commands(),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if the committed files differ")
    args = ap.parse_args()
    stale = []
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        path = OUT / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(name)
        else:
            path.write_text(text, encoding="utf-8")
    if stale:
        print("stale website data: " + ", ".join(stale) + " (run python website/scripts/export_data.py)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
