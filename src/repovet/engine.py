"""The v2 scan engine: one pass over the repository index, all surface analyzers,
custom rules, cross-file attack chains, optional online trust and the verdict.

Network access happens only when ``online_repo`` is given (``--online``); everything
else is a pure, offline analysis of the file tree.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING

from repovet.analysis.ir import AnalyzerContext, RepoIndex, SurfaceAnalyzer
from repovet.catalog import RuleCatalog
from repovet.limits import DEFAULT_LIMITS, Limits
from repovet.models import CoverageCollector, CoverageStatus, Finding, SurfaceItem, Verdict
from repovet.rules_custom import CustomRule, run_custom_rules
from repovet.surfaces.agents import AgentAnalyzer
from repovet.surfaces.autorun import AutorunAnalyzer
from repovet.surfaces.behavior import BehaviorAnalyzer
from repovet.surfaces.chains import link_attack_chains
from repovet.surfaces.dependencies import DependencyAnalyzer
from repovet.surfaces.workflows import WorkflowAnalyzer
from repovet.verdict import compute_verdict

if TYPE_CHECKING:
    from repovet.sources.remote import GitHubRepo
    from repovet.sources.tree import FileTree

__all__ = ["analyzers", "run_v2_scan"]

type ScanOutput = tuple[
    list[Finding], list[SurfaceItem], Verdict, dict[str, object], CoverageCollector
]


def analyzers() -> tuple[SurfaceAnalyzer, ...]:
    """The surface analyzers in the order they run."""
    return (
        AutorunAnalyzer(),
        WorkflowAnalyzer(),
        BehaviorAnalyzer(),
        AgentAnalyzer(),
        DependencyAnalyzer(),
    )


def run_v2_scan(
    tree: FileTree,
    catalog: RuleCatalog,
    *,
    custom_rules: Sequence[CustomRule] = (),
    ignored_ids: Iterable[str] = (),
    limits: Limits = DEFAULT_LIMITS,
    coverage: CoverageCollector | None = None,
    online_repo: GitHubRepo | None = None,
    online_local_head: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> ScanOutput:
    """Scan ``tree`` once and return findings, inventory, verdict, facts and coverage.

    ``online_repo`` enables the GitHub metadata queries of the trust area; it must only
    be set when the user passed ``--online``.
    """
    cov = coverage if coverage is not None else CoverageCollector()
    index = RepoIndex(tree, limits, cov)
    ctx = AnalyzerContext(index, catalog, frozenset(ignored_ids), limits, cov)

    for step in analyzers():
        if index.out_of_time():
            cov.add("scan", CoverageStatus.PARTIAL, "Scan time limit reached")
            break
        step.analyze(ctx)

    for rec in index.files:
        if index.out_of_time():
            break
        if rec.size <= limits.max_file_size:
            rec.text()

    if custom_rules:
        run_custom_rules(custom_rules, ctx)

    link_attack_chains(ctx)

    if online_repo is not None:
        from repovet.online import enrich_online_trust  # noqa: PLC0415 - only with --online

        enrich_online_trust(online_repo, ctx, local_head=online_local_head, environ=environ)

    verdict = compute_verdict(ctx.findings, ctx.inventory, cov.items(), catalog)
    return ctx.findings, ctx.inventory, verdict, ctx.facts, cov
