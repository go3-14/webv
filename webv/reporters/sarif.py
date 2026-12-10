"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF consumers.

One rule per finding type; each result points at the scanned URL and carries
webv's stable fingerprint so consumers can track it across runs. Findings
suppressed by a baseline are emitted with an external suppression.
"""

import json
import re

from ..findings import Severity, sort_findings
from ..knowledge_base import get_info
from ..results import ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/go3-14/webv"

_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
# GitHub maps this 0-10 score to critical/high/medium/low in the UI.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0", Severity.INFO: "0.0",
}


def rule_id(finding_type: str) -> str:
    return "webv/" + re.sub(r"[^a-z0-9]+", "-", finding_type.lower()).strip("-")


def _rule(finding) -> dict:
    info = get_info(finding.type)
    tags = ["security"]
    if finding.cwe:
        tags.append(f"external/cwe/cwe-{finding.cwe}")
    if info.get("owasp_category", "N/A") != "N/A":
        tags.append(f"owasp/{info['owasp_category'].split(' ')[0]}")
    help_text = (f"{info.get('description', '')}\n\nRisk: {info.get('risk', '')}\n\nFix: {info.get('fix', '')}"
                 f"\n\nHow webv detects it: {info.get('how_detected', '')}")
    return {
        "id": rule_id(finding.type),
        "name": re.sub(r"[^A-Za-z0-9]", "", finding.type.title()),
        "shortDescription": {"text": finding.type},
        "fullDescription": {"text": info.get("description", finding.type)},
        "help": {"text": help_text},
        "defaultConfiguration": {"level": _LEVEL[finding.severity]},
        "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[finding.severity]},
    }


def to_sarif_dict(result: ScanResult) -> dict:
    findings = sort_findings(result.findings)
    rules: dict[str, dict] = {}
    for f in findings:
        rid = rule_id(f.type)
        # Rule severity = the worst instance seen.
        if rid not in rules or float(_rule(f)["properties"]["security-severity"]) > float(
                rules[rid]["properties"]["security-severity"]):
            rules[rid] = _rule(f)
    rule_index = {rid: i for i, rid in enumerate(rules)}

    results = []
    for f in findings:
        rid = rule_id(f.type)
        res = {
            "ruleId": rid,
            "ruleIndex": rule_index[rid],
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.type}: {f.detail}" + (f" (parameter: {f.param})" if f.param else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url or result.target}}}],
            "partialFingerprints": {"webvFingerprint/v1": f.fingerprint},
            "properties": {
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "security-severity": _SECURITY_SEVERITY[f.severity],
            },
        }
        if f.param:
            res["properties"]["parameter"] = f.param
        if f.also_seen_on:
            res["relatedLocations"] = [
                {"id": i, "physicalLocation": {"artifactLocation": {"uri": u}}}
                for i, u in enumerate(f.also_seen_on[:50], start=1)
            ]
        if f.suppressed:
            res["suppressions"] = [{"kind": "external", "justification": "Accepted in webv baseline"}]
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "webv",
                "version": result.tool_version,
                "informationUri": INFORMATION_URI,
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": f"webv/{result.mode}/"},
            "invocations": [{
                "executionSuccessful": not result.interrupted,
                "startTimeUtc": result.started_at.isoformat(),
                **({"endTimeUtc": result.finished_at.isoformat()} if result.finished_at else {}),
            }],
            "properties": {"target": result.target, "mode": result.mode},
            "results": results,
        }],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(to_sarif_dict(result), indent=2, ensure_ascii=False)
