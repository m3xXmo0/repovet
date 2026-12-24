"""Scan orchestration for the command line.

Options in, ``ScanResult`` out; rendering, questions and exit codes stay with the
callers. A URL scan is a context manager so that ``repovet clone`` can write the
working tree from the very objects that were checked.

The analysis is offline by default. GitHub metadata (``online=True``) and the AI second
opinion (``ai_triage``) are strictly opt-in, and ``offline=True`` forbids both.
"""

import os
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from repovet import __version__
from repovet.catalog import RuleCatalog, default_catalog
from repovet.engine import run_v2_scan
from repovet.identity import enrich_findings
from repovet.limits import DEFAULT_LIMITS, Limits
from repovet.models import (
    CoverageCollector,
    CoverageStatus,
    ScanResult,
    Severity,
    TriageOpinion,
    counted,
)
from repovet.rules_custom import CustomRule, load_custom_rules
from repovet.sources import gitmeta, remote
from repovet.sources.gittree import GitTree
from repovet.sources.local import LocalTree
from repovet.sources.tree import FileTree

type Note = Callable[[str], None]


class UsageError(Exception):
    """Invalid input from the user (exit code 2)."""


@dataclass
class ScanOptions:
    target: str
    online: bool = False
    offline: bool = False
    ref: str | None = None
    keep_clone: bool = False
    max_clone_size: int = remote.DEFAULT_MAX_CLONE_SIZE
    clone_timeout: float = remote.DEFAULT_CLONE_TIMEOUT
    rules: Sequence[str] = ()
    ignore_rules: Sequence[str] = ()
    max_file_size: int = DEFAULT_LIMITS.max_file_size
    include_env_dirs: bool = False
    environ: dict[str, str] = field(default_factory=lambda: dict(os.environ))
    ai_triage: str | None = None
    ai_triage_model: str = "llama3.2"
    ai_triage_allow_remote: bool = False
    ai_triage_api_key: str | None = None

    @property
    def wants_online(self) -> bool:
        return self.online and not self.offline

    @property
    def wants_triage(self) -> bool:
        return bool(self.ai_triage) and not self.offline


@dataclass
class Scanned:
    result: ScanResult
    rules: RuleCatalog
    # The checked folder of a local scan (reports must not be written into it).
    root: Path | None = None


@dataclass(frozen=True)
class Prepared:
    """Everything a scan needs that does not depend on the target."""

    catalog: RuleCatalog
    custom: tuple[CustomRule, ...]
    ignored: frozenset[str]
    limits: Limits

    @property
    def active(self) -> RuleCatalog:
        """The rules that actually run (without --ignore-rule)."""
        return self.catalog.without(self.ignored)


def is_url(target: str) -> bool:
    return remote.looks_like_url(target)


def load_rule_dirs(rule_dirs: Sequence[str]) -> tuple[RuleCatalog, list[CustomRule]]:
    """The built-in catalog extended with the custom rules in ``rule_dirs``.
    Raises ``UsageError`` for a missing folder and ``CustomRuleError`` for bad rules."""
    dirs = [Path(d) for d in rule_dirs]
    for directory in dirs:
        if not directory.is_dir():
            raise UsageError(f"rules folder not found: {directory}")
    custom = load_custom_rules(dirs) if dirs else []
    catalog = default_catalog().with_extra([rule.rule_def for rule in custom])
    return catalog, custom


def prepare(options: ScanOptions) -> Prepared:
    catalog, custom = load_rule_dirs(options.rules)
    unknown = [rule_id for rule_id in options.ignore_rules if not catalog.known(rule_id)]
    if unknown:
        raise UsageError(f"unknown rule id(s) for --ignore-rule: {', '.join(unknown)}")
    if options.wants_triage:
        # Endpoint errors before anything is cloned or read. Imported here so that
        # repovet.ai is never loaded without --ai-triage.
        from repovet.ai.transport import (  # noqa: PLC0415 - opt-in only
            TriageConfigError,
            validate_endpoint,
        )

        try:
            validate_endpoint(options.ai_triage or "", allow_remote=options.ai_triage_allow_remote)
        except TriageConfigError as exc:
            raise UsageError(f"--ai-triage: {exc}") from None
    limits = Limits(max_file_size=options.max_file_size, skip_env_dirs=not options.include_env_dirs)
    return Prepared(catalog, tuple(custom), frozenset(options.ignore_rules), limits)


def local_root(target: str) -> Path:
    """The folder named by ``target``; usage errors for anything else."""
    root = Path(target)
    if not root.exists():
        raise UsageError(f"target not found: {target}")
    if not root.is_dir():
        raise UsageError(f"target is not a folder: {target}")
    return root


def github_repo(options: ScanOptions) -> tuple[remote.GitHubRepo, str | None]:
    try:
        repo = remote.parse_github_url(options.target)
        ref = remote.validate_ref(options.ref) if options.ref is not None else None
    except remote.UrlError as exc:
        raise UsageError(str(exc)) from None
    return repo, ref


def scan_local(options: ScanOptions) -> Scanned:
    if options.ref is not None or options.keep_clone:
        raise UsageError("--ref and --keep-clone only apply to URL targets")
    root = local_root(options.target).resolve()
    prep = prepare(options)
    started, t0 = datetime.now(UTC), time.monotonic()
    coverage = CoverageCollector()
    tree = LocalTree(root, prep.limits, coverage)
    online_repo = _local_repo(options, root, coverage)
    local_head = _local_head(root) if online_repo is not None else None
    scanned = analyze(
        tree,
        "local folder",
        prep,
        coverage,
        started,
        t0,
        options=options,
        online_repo=online_repo,
        local_head=local_head,
    )
    scanned.root = root
    return scanned


@contextmanager
def scan_remote(options: ScanOptions, note: Note) -> Iterator[tuple[Scanned, remote.Clone]]:
    """Fetch and scan a GitHub repository; the clone stays open inside the block."""
    repo, ref = github_repo(options)
    prep = prepare(options)
    started, t0 = datetime.now(UTC), time.monotonic()

    def cleanup(path: Path, error: str | None) -> None:
        if options.keep_clone:
            note(f"clone kept in {path}")
        elif error is not None:
            note(f"could not delete the temporary clone folder {path}: {error}")

    with remote.clone(
        repo,
        ref=ref,
        max_bytes=options.max_clone_size,
        timeout=options.clone_timeout,
        keep=options.keep_clone,
        on_cleanup=cleanup,
    ) as cloned:
        coverage = CoverageCollector()
        tree = GitTree(cloned.objects, cloned.commit, prep.limits, coverage, cloned.label)
        commit = cloned.commit.decode("ascii")
        source: dict[str, object] = {
            "type": "github",
            "url": repo.url,
            "ref": cloned.ref,
            "commit": commit,
        }
        scanned = analyze(
            tree,
            "GitHub repository",
            prep,
            coverage,
            started,
            t0,
            facts={"source": source},
            root_uri=f"{repo.url}/blob/{commit}/",
            options=options,
            online_repo=repo if options.wants_online else None,
            local_head=commit,
        )
        yield scanned, cloned


def scan(options: ScanOptions, note: Note) -> Scanned:
    """Scan a folder or a GitHub URL."""
    if is_url(options.target):
        with scan_remote(options, note) as (scanned, _clone):
            return scanned
    return scan_local(options)


def _local_repo(
    options: ScanOptions, root: Path, coverage: CoverageCollector
) -> remote.GitHubRepo | None:
    """With --online: the GitHub repository a local folder names through a remote in
    .git/config. That is a claim; the trust area checks whether HEAD exists there."""
    if not options.wants_online:
        return None
    urls = gitmeta.remote_urls(root)
    name = "origin" if "origin" in urls else (next(iter(urls)) if len(urls) == 1 else None)
    if name is None:
        missing = "no remote 'origin'" if urls else "no Git remote"
        reason = f"No GitHub repository is known for this folder ({missing} in .git/config)"
        coverage.add("trust", CoverageStatus.SKIPPED, reason)
        return None
    repo = remote.github_repo_from_remote(urls[name])
    if repo is None:
        reason = f"The remote '{name}' in .git/config is not a GitHub repository"
        coverage.add("trust", CoverageStatus.SKIPPED, reason)
    return repo


def _local_head(root: Path) -> str | None:
    git = gitmeta.open_local(root)
    if not isinstance(git, gitmeta.GitSource):
        return None
    try:
        return git.head.decode("ascii")
    finally:
        git.objects.close()


def _triage(options: ScanOptions | None, result: ScanResult) -> list[TriageOpinion]:
    if options is None or not options.wants_triage or not counted(result.findings):
        return []
    from repovet.ai.triage import triage_findings  # noqa: PLC0415 - only with --ai-triage

    return triage_findings(
        result.findings,
        options.ai_triage or "",
        model=options.ai_triage_model,
        allow_remote=options.ai_triage_allow_remote,
        api_key=options.ai_triage_api_key,
    )


def analyze(
    tree: FileTree,
    mode: str,
    prep: Prepared,
    coverage: CoverageCollector,
    started: datetime,
    t0: float,
    *,
    facts: dict[str, object] | None = None,
    root_uri: str | None = None,
    options: ScanOptions | None = None,
    online_repo: remote.GitHubRepo | None = None,
    local_head: str | None = None,
) -> Scanned:
    online = online_repo is not None and options is not None and options.wants_online
    findings, inventory, verdict, scan_facts, coverage = run_v2_scan(
        tree,
        prep.catalog,
        custom_rules=prep.custom,
        ignored_ids=prep.ignored,
        limits=prep.limits,
        coverage=coverage,
        online_repo=online_repo if online else None,
        online_local_head=local_head,
        environ=options.environ if options is not None else {},
    )
    all_facts: dict[str, object] = dict(facts or {})
    all_facts.update(scan_facts)
    result = ScanResult(
        target=tree.label,
        mode=mode,
        online=online,
        tool_version=__version__,
        rules_loaded=len(prep.active.active()),
        files_scanned=len(tree.files()),
        started=started,
        duration_s=0.0,
        findings=enrich_findings(findings, tree, prep.limits),
        coverage=coverage.items(),
        facts=all_facts,
        root_uri=root_uri,
        ruleset_digest=prep.active.digest,
        snapshot=dict(tree.snapshot) if isinstance(tree, GitTree) else None,
        inventory=inventory,
        verdict=verdict,
    )
    result.triage = _triage(options, result)
    result.duration_s = time.monotonic() - t0
    return Scanned(result, prep.active)


def fails(result: ScanResult, fail_on: Severity) -> bool:
    """True if a finding is at or above ``fail_on`` (exit code 1). Parts of a chain count
    through their chain finding, which is at least as severe."""
    return any(f.severity >= fail_on for f in counted(result.findings))


def output_path(value: str, root: Path | None) -> Path:
    """Resolve a report file name. The checked folder is never written to, so the file
    must be outside it."""
    path = Path(value).expanduser().resolve()
    if root is not None and _inside(path, root.resolve()):
        raise UsageError(f"output file must be outside the checked folder: {value}")
    if path.is_dir():
        raise UsageError(f"output path is a folder: {value}")
    if not path.parent.is_dir():
        raise UsageError(f"output folder not found: {path.parent}")
    return path


def _inside(path: Path, root: Path) -> bool:
    """True if ``path`` lies in ``root``. Besides comparing the names, every existing
    parent is compared by file identity: on case-insensitive file systems (macOS) the
    same folder can be named in another case, and POSIX paths compare case-sensitively."""
    if path.is_relative_to(root):
        return True
    for parent in path.parents:
        try:
            if parent.samefile(root):
                return True
        except OSError:
            continue
    return False


def write_report(path: Path, report: str) -> None:
    """The only place where repovet writes a report file: the one the user asked for."""
    try:
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(report)
    except OSError as exc:
        raise UsageError(f"cannot write report to {path}: {exc.strerror or exc}") from None
