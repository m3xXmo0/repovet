"""Scenario verdict matrix for repovet v2.

Computes per-scenario verdicts across ``SCENARIOS`` (install, build, editor, ci,
agent, git) and an overall verdict headline. Advisory only: never alters CLI exit
codes, which stay strictly driven by ``--fail-on``.
"""

from __future__ import annotations

from collections.abc import Sequence

from repovet.catalog import RuleCatalog
from repovet.models import (
    SCENARIOS,
    CoverageItem,
    CoverageStatus,
    Finding,
    ScenarioStatus,
    ScenarioVerdict,
    Severity,
    SurfaceItem,
    Verdict,
    counted,
)

_SCENARIO_SET: frozenset[str] = frozenset(SCENARIOS)
_DEFAULT_SCENARIO = "build"
_NON_PROD_CONTEXTS: frozenset[str] = frozenset({"test", "docs", "example"})
_ACTIVE_SURFACE_AREAS: frozenset[str] = frozenset({"autorun", "agents"})
_INCOMPLETE_STATUSES: frozenset[CoverageStatus] = frozenset(
    {
        CoverageStatus.SKIPPED,
        CoverageStatus.FAILED,
        CoverageStatus.PARTIAL,
        CoverageStatus.UNSUPPORTED,
    }
)
_STATUS_RANK: dict[ScenarioStatus, int] = {
    ScenarioStatus.NO_FINDINGS: 0,
    ScenarioStatus.REVIEW: 1,
    ScenarioStatus.BLOCK: 2,
}


def _scenario_for(finding: Finding, catalog: RuleCatalog) -> str:
    rule = catalog.get(finding.rule_id)
    if rule is not None and rule.scenario in _SCENARIO_SET:
        return rule.scenario
    return _DEFAULT_SCENARIO


def _finding_status(finding: Finding, surface_paths: frozenset[str]) -> ScenarioStatus:
    """Classify a single finding into BLOCK, REVIEW, or NO_FINDINGS."""
    if finding.severity == Severity.CRITICAL:
        return ScenarioStatus.BLOCK

    in_non_prod = finding.context in _NON_PROD_CONTEXTS
    if finding.severity >= Severity.HIGH:
        return ScenarioStatus.REVIEW if in_non_prod else ScenarioStatus.BLOCK

    if finding.severity == Severity.MEDIUM:
        return ScenarioStatus.REVIEW

    if finding.severity == Severity.LOW and not in_non_prod:
        on_surface = finding.area in _ACTIVE_SURFACE_AREAS or (
            finding.location is not None and finding.location.path in surface_paths
        )
        if on_surface:
            return ScenarioStatus.REVIEW

    return ScenarioStatus.NO_FINDINGS


def _scenario_reason(
    status: ScenarioStatus,
    findings: Sequence[Finding],
    blocking: Sequence[Finding],
    reviewing: Sequence[Finding],
    surfaces: int,
) -> str:
    if status == ScenarioStatus.BLOCK:
        sample = ", ".join(dict.fromkeys(f.rule_id for f in blocking[:3]))
        count = len(blocking)
        noun = "finding" if count == 1 else "findings"
        return f"{count} high-risk {noun} ({sample})"

    if status == ScenarioStatus.REVIEW:
        sample = ", ".join(dict.fromkeys(f.rule_id for f in reviewing[:3]))
        count = len(reviewing)
        noun = "signal" if count == 1 else "signals"
        demoted = any(
            f.severity == Severity.HIGH and f.context in _NON_PROD_CONTEXTS for f in reviewing
        )
        suffix = "; test/docs high findings demoted" if demoted else ""
        return f"{count} review {noun} ({sample}{suffix})"

    if surfaces > 0:
        noun = "surface" if surfaces == 1 else "surfaces"
        return f"{surfaces} {noun} inventoried; no actionable findings"
    if findings:
        return "informational findings only"
    return "no findings"


def _build_headline(
    overall: ScenarioStatus,
    scenarios: Sequence[ScenarioVerdict],
    coverage_incomplete: bool,
) -> str:
    if overall == ScenarioStatus.BLOCK:
        flagged = [s.scenario for s in scenarios if s.status == ScenarioStatus.BLOCK]
        return f"DO NOT RUN — high-risk findings in: {', '.join(flagged)}"
    if overall == ScenarioStatus.REVIEW:
        flagged = [s.scenario for s in scenarios if s.status == ScenarioStatus.REVIEW]
        return f"REVIEW BEFORE RUN — suspicious signals in: {', '.join(flagged)}"
    if coverage_incomplete:
        return "NO AUTO-RUN RISK FOUND (read Not checked before running)"
    return "NO FINDINGS"


def compute_verdict(
    findings: Sequence[Finding],
    inventory: Sequence[SurfaceItem],
    coverage: Sequence[CoverageItem],
    catalog: RuleCatalog,
) -> Verdict:
    """Compute per-scenario verdicts and an overall headline for a completed scan."""
    by_scenario: dict[str, list[Finding]] = {name: [] for name in SCENARIOS}
    for finding in counted(findings):
        by_scenario[_scenario_for(finding, catalog)].append(finding)

    surfaces_by_scenario: dict[str, list[SurfaceItem]] = {name: [] for name in SCENARIOS}
    for item in inventory:
        target = item.scenario if item.scenario in _SCENARIO_SET else _DEFAULT_SCENARIO
        surfaces_by_scenario[target].append(item)

    scenario_verdicts: list[ScenarioVerdict] = []
    overall = ScenarioStatus.NO_FINDINGS

    for scenario in SCENARIOS:
        sc_findings = by_scenario[scenario]
        sc_surfaces = surfaces_by_scenario[scenario]
        surface_paths = frozenset(item.path for item in sc_surfaces)

        blocking: list[Finding] = []
        reviewing: list[Finding] = []
        status = ScenarioStatus.NO_FINDINGS

        for finding in sc_findings:
            f_status = _finding_status(finding, surface_paths)
            if f_status == ScenarioStatus.BLOCK:
                blocking.append(finding)
            elif f_status == ScenarioStatus.REVIEW:
                reviewing.append(finding)
            if _STATUS_RANK[f_status] > _STATUS_RANK[status]:
                status = f_status

        if _STATUS_RANK[status] > _STATUS_RANK[overall]:
            overall = status

        reason = _scenario_reason(status, sc_findings, blocking, reviewing, len(sc_surfaces))
        scenario_verdicts.append(
            ScenarioVerdict(
                scenario=scenario,
                status=status,
                findings=len(sc_findings),
                surfaces=len(sc_surfaces),
                reason=reason,
            )
        )

    coverage_incomplete = any(item.status in _INCOMPLETE_STATUSES for item in coverage)
    headline = _build_headline(overall, scenario_verdicts, coverage_incomplete)
    return Verdict(
        overall=overall,
        headline=headline,
        scenarios=tuple(scenario_verdicts),
        coverage_incomplete=coverage_incomplete,
    )
