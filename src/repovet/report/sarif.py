"""SARIF 2.1.0 report for code-scanning tools (GitHub code scanning, VS Code SARIF viewer).

Mapping: rules from the rule catalog, ``level`` from the severity,
``properties.security-severity`` for GitHub, coverage gaps as tool execution
notifications, attack chains as ``codeFlows`` (entry point first, sink last). Paths are
relative to ``SRCROOT``. ``primaryLocationLineHash`` combines the finding's fingerprint
with its file, so GitHub keeps one alert per file.
"""

import hashlib
import json
import re
from collections.abc import Sequence
from datetime import timedelta
from pathlib import PurePosixPath, PureWindowsPath

from repovet.catalog import RuleDef
from repovet.identity import fingerprint
from repovet.models import (
    Chain,
    Confidence,
    CoverageItem,
    CoverageStatus,
    Finding,
    Location,
    ScanResult,
    Severity,
)
from repovet.report.common import disclaimer, no_findings, verdict_data, visible_findings
from repovet.report.sanitize import sanitize, sanitize_data, sanitize_path, sanitize_uri

SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
ROOT_ID = "SRCROOT"
LOCATION_HASH_VERSION = "repovet:location:v1"

LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub code scanning: >= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, < 4.0 low.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}
PRECISION = {Confidence.HIGH: "high", Confidence.MEDIUM: "medium", Confidence.LOW: "low"}
_GAPS = {CoverageStatus.FAILED, CoverageStatus.PARTIAL}
_WINDOWS_PATH = re.compile(r"[A-Za-z]:[\\/]|\\\\")


def _rule(rule: RuleDef) -> dict[str, object]:
    entry: dict[str, object] = {
        "id": rule.id,
        "shortDescription": {"text": sanitize(rule.title, None)},
        "fullDescription": {"text": sanitize(rule.rationale, None)},
        "help": {"text": sanitize(rule.recommendation, None)},
        "defaultConfiguration": {"level": LEVELS[rule.severity]},
        "properties": {
            "tags": list(
                dict.fromkeys(["security", rule.area, *(sanitize(t, None) for t in rule.tags)])
            ),
            "precision": PRECISION[rule.confidence],
            "security-severity": SECURITY_SEVERITY[rule.severity],
            "severity": rule.severity.label,
            "confidence": rule.confidence.label,
            "category": rule.category,
        },
    }
    if rule.references:
        entry["helpUri"] = sanitize(rule.references[0], None)
    return entry


def location_hash(identity: str, uri: str | None) -> str:
    """``primaryLocationLineHash`` of a finding: its fingerprint, which deliberately ignores
    the path (``repovet diff`` matches renamed files with it), plus the encoded URI of its
    file. Lines are left out, so the value stays the same when code above it moves."""
    payload = json.dumps({"fingerprint": identity, "uri": uri}, sort_keys=True)
    digest = hashlib.sha256(payload.encode("ascii")).hexdigest()
    return f"{LOCATION_HASH_VERSION}:{digest}"


def _result(finding: Finding, index: dict[str, int]) -> dict[str, object]:
    properties: dict[str, object] = {
        "severity": finding.severity.label,
        "confidence": finding.confidence.label,
        "category": finding.category,
        "area": finding.area,
    }
    if finding.context is not None:
        properties["context"] = finding.context
    loc = finding.location
    uri = sanitize_uri(loc.path) if loc is not None else None
    identity = finding.fingerprint or fingerprint(finding)
    result: dict[str, object] = {
        "ruleId": finding.rule_id,
        "partialFingerprints": {"primaryLocationLineHash": location_hash(identity, uri)},
        "level": LEVELS[finding.severity],
        "message": {"text": sanitize(finding.message, None)},
        "properties": properties,
    }
    if finding.rule_id in index:
        result["ruleIndex"] = index[finding.rule_id]
    if loc is not None:
        # GitHub code scanning needs a start line; file-level findings point to line 1.
        region: dict[str, object] = {"startLine": loc.line or 1}
        if loc.line and loc.column:
            region["startColumn"] = loc.column
        if loc.line and finding.evidence:
            region["snippet"] = {"text": sanitize(finding.evidence)}
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": ROOT_ID},
                    "region": region,
                }
            }
        ]
        if not loc.line:
            properties["fileLevel"] = True
    if finding.chain is not None:
        properties["chain"] = finding.chain.id
        result["relatedLocations"] = [
            _related(index, step) for index, step in enumerate(finding.chain.steps, start=1)
        ]
        result["codeFlows"] = [_code_flow(finding.chain)]
    if finding.in_chain is not None:
        properties["inChain"] = finding.in_chain
    return result


def _related(index: int, step: Location) -> dict[str, object]:
    return {
        "id": index,
        "message": {"text": f"Step {index}"},
        "physicalLocation": {
            "artifactLocation": {"uri": sanitize_uri(step.path), "uriBaseId": ROOT_ID},
            "region": {"startLine": step.line or 1},
        },
    }


def _step_role(position: int, total: int) -> str:
    if position == 1:
        return "entry point"
    return "dangerous code" if position == total else "helper"


def _code_flow(chain: Chain) -> dict[str, object]:
    """SARIF 2.1.0 ``codeFlow`` with one ``threadFlow``: how the auto-run entry point
    reaches the dangerous code, one location per file on the path."""
    total = len(chain.steps)
    locations = [
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": sanitize_uri(step.path), "uriBaseId": ROOT_ID},
                    "region": {"startLine": step.line or 1},
                },
                "message": {"text": f"Step {position}: {_step_role(position, total)}"},
            },
            "nestingLevel": 0,
            "executionOrder": position,
            "importance": "essential" if position in (1, total) else "important",
        }
        for position, step in enumerate(chain.steps, start=1)
    ]
    return {
        "message": {"text": f"{chain.id}: auto-run entry point to dangerous code"},
        "threadFlows": [{"id": chain.id, "locations": locations}],
    }


def _notification(item: CoverageItem) -> dict[str, object]:
    count = f" ({item.count})" if item.count > 1 else ""
    return {
        "level": "warning" if item.status in _GAPS else "note",
        "message": {"text": f"{sanitize(item.reason, None)}{count}"},
        "descriptor": {"id": sanitize(item.scope, None)},
        "properties": {
            "status": item.status.value,
            "count": item.count,
            "sample": [sanitize_path(p) for p in item.sample],
        },
    }


def root_uri(target: str) -> str | None:
    """``file:`` URI of an absolute local folder, ending with '/'; ``None`` otherwise."""
    if _WINDOWS_PATH.match(target):
        path: PurePosixPath | PureWindowsPath = PureWindowsPath(target)
    elif target.startswith("/"):
        path = PurePosixPath(target)
    else:
        return None
    uri = path.as_uri()
    return uri if uri.endswith("/") else uri + "/"


def build(
    result: ScanResult, rules: Sequence[RuleDef], min_severity: Severity = Severity.INFO
) -> dict[str, object]:
    visible = visible_findings(result, min_severity)
    ordered = sorted(rules, key=lambda r: r.id)
    index = {rule.id: i for i, rule in enumerate(ordered)}
    started = result.started
    ended = started + timedelta(seconds=result.duration_s)
    text = (
        " ".join(disclaimer(result.rules_loaded)) if visible else no_findings(result.rules_loaded)
    )
    run: dict[str, object] = {
        "tool": {
            "driver": {
                "name": "repovet",
                "version": result.tool_version,
                "semanticVersion": result.tool_version,
                "rules": [_rule(r) for r in ordered],
            }
        },
        "invocations": [
            {
                "executionSuccessful": True,
                "startTimeUtc": started.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "endTimeUtc": ended.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "toolExecutionNotifications": [_notification(c) for c in result.coverage],
            }
        ],
        "columnKind": "unicodeCodePoints",
        "results": [_result(f, index) for f in visible],
        "properties": {
            "target": sanitize_path(result.target),
            "mode": result.mode,
            "online": result.online,
            "filesScanned": result.files_scanned,
            "rulesLoaded": result.rules_loaded,
            "rulesetDigest": result.ruleset_digest or None,
            "minSeverity": min_severity.label,
            "hiddenBelowMinSeverity": len(result.findings) - len(visible),
            "facts": sanitize_data(result.facts),
            "verdict": None if result.verdict is None else verdict_data(result.verdict),
            "disclaimer": text,
        },
    }
    uri = result.root_uri or root_uri(result.target)
    if uri is not None:
        run["originalUriBaseIds"] = {ROOT_ID: {"uri": uri}}
    return {"$schema": SCHEMA_URI, "version": "2.1.0", "runs": [run]}


def render(
    result: ScanResult, rules: Sequence[RuleDef], *, min_severity: Severity = Severity.INFO
) -> str:
    """SARIF text; ASCII only (``ensure_ascii``)."""
    return json.dumps(build(result, rules, min_severity), ensure_ascii=True, indent=2) + "\n"
