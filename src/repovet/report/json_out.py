"""JSON report. Structure: docs/report.schema.json (bump SCHEMA_VERSION on changes).

v2 adds ``verdict``, ``inventory`` and ``triage`` next to the schema 1.5 keys, which
stay unchanged so saved reports remain readable by ``json_in`` and the scripts.
"""

import json

from repovet.identity import fingerprint
from repovet.models import CATEGORIES, Chain, CoverageItem, Finding, ScanResult, Severity, counted
from repovet.report.common import (
    disclaimer,
    inventory_data,
    no_findings,
    triage_data,
    verdict_data,
    visible_findings,
)
from repovet.report.sanitize import sanitize, sanitize_data, sanitize_path, sanitize_uri

SCHEMA_VERSION = "1.5"


def _finding(finding: Finding) -> dict[str, object]:
    loc = finding.location
    return {
        "rule_id": finding.rule_id,
        "fingerprint": finding.fingerprint or fingerprint(finding),
        "title": sanitize(finding.title, None),
        "category": finding.category,
        "area": finding.area,
        "severity": finding.severity.label,
        "confidence": finding.confidence.label,
        "location": None
        if loc is None
        else {
            "path": sanitize_path(loc.path),
            "uri": sanitize_uri(loc.path),
            "line": loc.line,
            "column": loc.column,
        },
        "message": sanitize(finding.message, None),
        "evidence": sanitize(finding.evidence) if finding.evidence else None,
        "rationale": sanitize(finding.rationale, None),
        "recommendation": sanitize(finding.recommendation, None),
        "references": [sanitize(r, None) for r in finding.references],
        "context": finding.context,
        "chain": None if finding.chain is None else _chain(finding.chain),
        "in_chain": finding.in_chain,
    }


def _chain(chain: Chain) -> dict[str, object]:
    return {
        "id": chain.id,
        "steps": [
            {"path": sanitize_path(step.path), "uri": sanitize_uri(step.path), "line": step.line}
            for step in chain.steps
        ],
    }


def _coverage(item: CoverageItem) -> dict[str, object]:
    return {
        "scope": sanitize(item.scope, None),
        "status": item.status.value,
        "reason": sanitize(item.reason, None),
        "count": item.count,
        "sample": [sanitize_path(p) for p in item.sample],
        "paths": [sanitize_path(p) for p in item.paths],
        "uris": [sanitize_uri(p) for p in item.paths],
    }


def build(result: ScanResult, min_severity: Severity = Severity.INFO) -> dict[str, object]:
    visible = visible_findings(result, min_severity)
    # Parts of a chain are listed but counted once, through their chain finding.
    tally = counted(visible)
    by_severity = {s.label: sum(1 for f in tally if f.severity == s) for s in reversed(Severity)}
    by_category = {c: sum(1 for f in tally if f.category == c) for c in CATEGORIES}
    text = (
        " ".join(disclaimer(result.rules_loaded)) if visible else no_findings(result.rules_loaded)
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "repovet", "version": result.tool_version},
        "ruleset_digest": result.ruleset_digest or None,
        "target": sanitize_path(result.target),
        "scan": {
            "mode": result.mode,
            "snapshot": None
            if result.snapshot is None
            else {sanitize_uri(path): oid for path, oid in result.snapshot.items()},
            "online": result.online,
            "started": result.started.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "duration_s": round(result.duration_s, 3),
            "files_scanned": result.files_scanned,
            "rules_loaded": result.rules_loaded,
            "min_severity": min_severity.label,
        },
        "summary": {
            "findings": len(tally),
            "part_of_chains": len(visible) - len(tally),
            "hidden_below_min_severity": len(result.findings) - len(visible),
            "by_severity": by_severity,
            "by_category": by_category,
        },
        "findings": [_finding(f) for f in visible],
        "coverage": [_coverage(c) for c in result.coverage],
        "facts": sanitize_data(result.facts),
        "disclaimer": text,
        "verdict": None if result.verdict is None else verdict_data(result.verdict),
        "inventory": inventory_data(result.inventory),
        "triage": triage_data(result.triage),
    }


def render(result: ScanResult, *, min_severity: Severity = Severity.INFO) -> str:
    """JSON text; ASCII only (``ensure_ascii``), so no raw character survives."""
    return json.dumps(build(result, min_severity), ensure_ascii=True, indent=2) + "\n"
