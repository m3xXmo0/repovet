"""Data model shared by sources, engine, analyzers, verdict and report."""

import enum
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Self


class _Level(enum.IntEnum):
    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Self:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            choices = ", ".join(level.label for level in cls)
            raise ValueError(f"unknown {cls.__name__.lower()} {value!r} ({choices})") from None


class Severity(_Level):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Confidence(_Level):
    LOW = 0
    MEDIUM = 1
    HIGH = 2


class CoverageStatus(enum.StrEnum):
    NOT_IMPLEMENTED = "not_implemented"
    SKIPPED = "skipped"
    FAILED = "failed"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"


class ScenarioStatus(enum.StrEnum):
    NO_FINDINGS = "no_findings"
    REVIEW = "review"
    BLOCK = "block"


SCENARIOS = ("install", "build", "editor", "ci", "agent", "git")
CATEGORIES = ("danger", "trust", "provenance")


@dataclass(frozen=True)
class AreaInfo:
    name: str
    prefix: str
    category: str
    milestone: int
    label: str


AREAS: dict[str, AreaInfo] = {
    info.name: info
    for info in (
        AreaInfo("autorun", "AUTO", "danger", 1, "auto-run code"),
        AreaInfo("agents", "AGENT", "danger", 1, "AI agent instructions and configuration"),
        AreaInfo("obfuscation", "OBF", "danger", 2, "obfuscated code"),
        AreaInfo("download_exec", "DLX", "danger", 2, "download-and-execute"),
        AreaInfo("binaries", "BIN", "danger", 2, "binaries, archives, file-system tricks"),
        AreaInfo("dependencies", "DEP", "danger", 2, "suspicious dependencies"),
        AreaInfo("provenance", "PROV", "provenance", 3, "languages, structure, history"),
        AreaInfo("trust", "TRUST", "trust", 4, "trust signals from the GitHub API"),
    )
}


@dataclass(frozen=True)
class Location:
    path: str
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True)
class Chain:
    """The files an auto-run entry point passes through to reach dangerous code: the
    entry point first, the file with the dangerous code last."""

    id: str
    steps: tuple[Location, ...]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    area: str
    severity: Severity
    confidence: Confidence
    location: Location | None
    message: str
    evidence: str | None
    rationale: str
    recommendation: str
    references: tuple[str, ...] = ()
    context: str | None = None
    chain: Chain | None = None
    in_chain: str | None = None
    tags: tuple[str, ...] = ()
    fingerprint: str = ""
    identity_material: str | None = None


@dataclass(frozen=True)
class SurfaceItem:
    """An active execution/config surface recorded in the inventory (not an alarm itself)."""

    surface: str
    scenario: str
    path: str
    summary: str
    rule_id: str | None = None


@dataclass(frozen=True)
class ScenarioVerdict:
    scenario: str
    status: ScenarioStatus
    findings: int
    surfaces: int
    reason: str


@dataclass(frozen=True)
class Verdict:
    overall: ScenarioStatus
    headline: str
    scenarios: tuple[ScenarioVerdict, ...]
    coverage_incomplete: bool = False


@dataclass(frozen=True)
class TriageOpinion:
    """Advisory AI second opinion attached only when --ai-triage is explicitly enabled."""

    finding_fingerprint: str
    rule_id: str
    opinion: str  # "likely_malicious" | "likely_benign" | "unsure"
    reason: str


def counted(findings: Sequence[Finding]) -> list[Finding]:
    """The findings that count in summaries and --fail-on: all except the parts of a
    chain, which the chain finding stands for."""
    return [f for f in findings if f.in_chain is None]


@dataclass(frozen=True)
class CoverageItem:
    scope: str
    status: CoverageStatus
    reason: str
    count: int
    sample: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()


@dataclass
class AreaResult:
    area: str
    findings: list[Finding] = field(default_factory=list)
    coverage: list[CoverageItem] = field(default_factory=list)
    facts: dict[str, object] = field(default_factory=dict)
    summary: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    mode: str
    online: bool
    tool_version: str
    rules_loaded: int
    files_scanned: int
    started: datetime
    duration_s: float
    findings: list[Finding]
    coverage: list[CoverageItem]
    facts: dict[str, object] = field(default_factory=dict)
    root_uri: str | None = None
    summaries: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    ruleset_digest: str = ""
    snapshot: dict[str, str] | None = None
    inventory: list[SurfaceItem] = field(default_factory=list)
    verdict: Verdict | None = None
    triage: list[TriageOpinion] = field(default_factory=list)


_STATUS_ORDER = {status: index for index, status in enumerate(CoverageStatus)}
_SAMPLE_SIZE = 5


class CoverageCollector:
    """Collects what could not be checked. Entries with the same scope, status and
    reason are merged; paths are counted once even if several areas report them."""

    def __init__(self) -> None:
        self._paths: dict[tuple[str, CoverageStatus, str], set[str]] = {}
        self._counts: dict[tuple[str, CoverageStatus, str], int] = {}

    def add(
        self,
        scope: str,
        status: CoverageStatus,
        reason: str,
        path: str | None = None,
        count: int = 1,
    ) -> None:
        key = (scope, status, reason)
        if path is None:
            self._counts[key] = self._counts.get(key, 0) + count
        else:
            self._paths.setdefault(key, set()).add(path)

    def items(self) -> list[CoverageItem]:
        keys = set(self._paths) | set(self._counts)
        result = []
        for key in sorted(keys, key=lambda k: (_STATUS_ORDER[k[1]], k[0], k[2])):
            paths = sorted(self._paths.get(key, ()))
            count = len(paths) + self._counts.get(key, 0)
            result.append(
                CoverageItem(
                    key[0], key[1], key[2], count, tuple(paths[:_SAMPLE_SIZE]), tuple(paths)
                )
            )
        return result
