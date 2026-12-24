"""Frozen intermediate representation (IR), RepoIndex and AnalyzerContext contracts.

This module is the Commit-0 contract shared across all parallel v2 worktrees.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import posixpath
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

from repovet.catalog import RuleCatalog, RuleDef
from repovet.limits import DEFAULT_LIMITS, Limits, format_size
from repovet.models import (
    Confidence,
    CoverageCollector,
    CoverageStatus,
    Finding,
    Location,
    Severity,
    SurfaceItem,
)
from repovet.sources.tree import FileTree, RepoFile, decode_text

_EVIDENCE_KEEP = 1000
_MINIFIED_LINE_LEN = 2000

REASON_BINARY = "Binary files, content not checked (only file signatures are checked)"


def reason_too_large(limit: int) -> str:
    """Coverage reason for files whose content exceeds ``--max-file-size``."""
    return f"Files larger than {format_size(limit)}, content not checked"


def reason_overlong_line(limit: int) -> str:
    """Coverage reason for files containing lines longer than ``max_line_length``."""
    return f"Files with lines longer than {limit:,} characters"


@dataclass(frozen=True)
class Val:
    """Bounded abstract string value produced by 1-pass intraprocedural constant folding."""

    kind: Literal["lit", "concat", "unknown"]
    text: str = ""
    parts: tuple[str, ...] = ()
    tainted: bool = False
    sources: tuple[str, ...] = ()

    @classmethod
    def lit(cls, text: str, *, tainted: bool = False, sources: tuple[str, ...] = ()) -> Val:
        return cls("lit", text=text, parts=(text,), tainted=tainted, sources=sources)

    @classmethod
    def unknown(
        cls, hint: str = "", *, tainted: bool = False, sources: tuple[str, ...] = ()
    ) -> Val:
        return cls("unknown", text=hint, parts=(), tainted=tainted, sources=sources)

    @classmethod
    def concat(cls, items: Sequence[Val]) -> Val:
        tainted = any(v.tainted for v in items)
        srcs: list[str] = []
        for v in items:
            for s in v.sources:
                if s not in srcs:
                    srcs.append(s)
        if all(v.kind == "lit" for v in items):
            joined = "".join(v.text for v in items)
            return cls("lit", text=joined, parts=(joined,), tainted=tainted, sources=tuple(srcs))
        parts = tuple(v.text for v in items if v.text)
        return cls("concat", text="".join(parts), parts=parts, tainted=tainted, sources=tuple(srcs))

    def resolved(self) -> str:
        return self.text

    def is_literal(self) -> bool:
        return self.kind == "lit"


@dataclass(frozen=True)
class AssignFact:
    name: str
    value: Val
    line: int
    lang: str


@dataclass(frozen=True)
class CallFact:
    callee: str
    args: tuple[Val, ...]
    kwargs: dict[str, Val]
    line: int
    col: int
    raw: str
    lang: str


@dataclass(frozen=True)
class ShellCmd:
    argv: tuple[str, ...]
    raw: str
    line: int
    env: dict[str, str] = field(default_factory=dict)
    piped_to: str | None = None
    redirects_to: str | None = None
    uses_tainted_var: bool = False
    taint_sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class ShellFlow:
    commands: tuple[ShellCmd, ...]
    # resolved file path -> (line, url_or_source)
    downloads: dict[str, tuple[int, str]]
    # resolved file path -> line
    chmod_exec: dict[str, int]
    # (line, resolved_path, raw_cmd)
    executed_paths: tuple[tuple[int, str, str], ...]
    # variable name -> (line, source_desc) for S=$(curl ...)
    var_downloads: dict[str, tuple[int, str]]
    # (line, raw_cmd) for direct pipe / eval / substitution of download
    direct_dlx: tuple[tuple[int, str], ...]
    # (line, raw_cmd) for Windows downloaders (certutil, bitsadmin, curl.exe, powershell iwr)
    windows_dlx: tuple[tuple[int, str], ...]
    # (line, raw_cmd) for temp-dir download+exec (including via variable)
    temp_dlx: tuple[tuple[int, str], ...]
    # (line, raw_cmd) for download stored in variable then executed
    var_dlx: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class GitConfigEntry:
    section: str
    subsection: str
    key: str
    value: str
    path: str
    line: int
    included_from: str | None = None


_EXT_LANG: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ksh": "shell",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".rs": "rust",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".jsonc": "json",
    ".toml": "toml",
    ".xml": "xml",
    ".csproj": "xml",
    ".vcxproj": "xml",
    ".fsproj": "xml",
    ".vbproj": "xml",
    ".props": "xml",
    ".targets": "xml",
    ".md": "markdown",
    ".markdown": "markdown",
    ".mdc": "markdown",
    ".cmake": "cmake",
    ".gradle": "gradle",
    ".kts": "gradle",
}


def classify_path_context(path: str) -> str | None:
    lower = path.lower()
    parts = lower.split("/")
    name = parts[-1]
    if any(p in {"vendor", "vendored", "third_party", "node_modules"} for p in parts[:-1]):
        return "vendored"
    if (
        any(p in {"test", "tests", "__tests__", "spec", "testdata", "fixtures"} for p in parts[:-1])
        or name.startswith("test_")
        or name.endswith(("_test.py", "_test.go", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
    ):
        return "test"
    if any(p in {"example", "examples", "sample", "samples", "demo", "demos"} for p in parts[:-1]):
        return "example"
    if any(p in {"doc", "docs", "documentation"} for p in parts[:-1]):
        return "docs"
    return None


def detect_language(path: str) -> str:
    base = path.rsplit("/", 1)[-1].lower()
    if base in {"cmakelists.txt"}:
        return "cmake"
    if base in {"makefile", "gnumakefile", "justfile"}:
        return "makefile"
    if base in {"rakefile", "gemfile"} or base.endswith(".gemspec"):
        return "ruby"
    if base == "dockerfile" or base.startswith("dockerfile."):
        return "dockerfile"
    dot = base.rfind(".")
    if dot != -1:
        return _EXT_LANG.get(base[dot:], "")
    return ""


class FileRecord:
    """Lazy cached view over one repository file inside RepoIndex."""

    def __init__(self, entry: RepoFile, limits: Limits, coverage: CoverageCollector) -> None:
        self.entry = entry
        self.path: str = entry.path
        self.size: int = entry.size
        self.name: str = entry.path.rsplit("/", 1)[-1]
        self.lower_path: str = entry.path.lower()
        self.lang: str = detect_language(entry.path)
        self.context: str | None = classify_path_context(entry.path)
        self._limits = limits
        self._coverage = coverage
        self._bytes: bytes | None = None
        self._bytes_loaded: bool = False
        self._text: str | None = None
        self._text_loaded: bool = False
        self._lines: tuple[str, ...] | None = None

    def raw_bytes(self) -> bytes | None:
        if not self._bytes_loaded:
            self._bytes_loaded = True
            if self.size > self._limits.max_file_size:
                self._coverage.add(
                    "file",
                    CoverageStatus.SKIPPED,
                    reason_too_large(self._limits.max_file_size),
                    self.path,
                )
                self._bytes = None
            else:
                try:
                    self._bytes = self.entry.read_bytes(self._limits.max_file_size)
                except OSError:
                    self._coverage.add("file", CoverageStatus.FAILED, "Unreadable files", self.path)
                    self._bytes = None
        return self._bytes

    def text(self) -> str | None:
        if not self._text_loaded:
            self._text_loaded = True
            data = self.raw_bytes()
            if data is None:
                self._text = None
            else:
                decoded = decode_text(data)
                if decoded is None:
                    self._coverage.add("file", CoverageStatus.SKIPPED, REASON_BINARY, self.path)
                    self._text = None
                else:
                    self._text = decoded.text
                    max_line = self._limits.max_line_length
                    if len(decoded.text) > max_line and any(
                        len(ln) > max_line for ln in decoded.text.splitlines()
                    ):
                        self._coverage.add(
                            "file",
                            CoverageStatus.SKIPPED,
                            reason_overlong_line(max_line),
                            self.path,
                        )
        return self._text

    def lines(self) -> tuple[str, ...]:
        if self._lines is None:
            txt = self.text()
            self._lines = tuple(txt.splitlines()) if txt is not None else ()
        return self._lines

    def line_text(self, line: int | None) -> str:
        if line is None:
            return ""
        all_lines = self.lines()
        if 1 <= line <= len(all_lines):
            return all_lines[line - 1]
        return ""

    def is_minified(self) -> bool:
        if self.lower_path.endswith((".min.js", ".min.css", ".bundle.js")):
            return True
        all_lines = self.lines()
        return any(len(ln) > _MINIFIED_LINE_LEN for ln in all_lines[:10])

    def note(self, status: CoverageStatus, reason: str, scope: str = "file") -> None:
        self._coverage.add(scope, status, reason, self.path)


class RepoIndex:
    """Single-pass repository file index built once per scan."""

    def __init__(
        self,
        tree: FileTree,
        limits: Limits = DEFAULT_LIMITS,
        coverage: CoverageCollector | None = None,
    ) -> None:
        self.tree = tree
        self.limits = limits
        self.coverage = coverage or CoverageCollector()
        self._deadline = time.monotonic() + limits.max_scan_seconds
        records: list[FileRecord] = []
        oversize_reason = reason_too_large(limits.max_file_size)
        for entry in tree.files():
            rec = FileRecord(entry, limits, self.coverage)
            if entry.size > limits.max_file_size:
                self.coverage.add("file", CoverageStatus.SKIPPED, oversize_reason, entry.path)
            records.append(rec)
        self.files: tuple[FileRecord, ...] = tuple(records)
        self.by_path: dict[str, FileRecord] = {f.path: f for f in self.files}
        self.by_lower_path: dict[str, FileRecord] = {f.lower_path: f for f in self.files}
        self.by_lang: dict[str, list[FileRecord]] = {}
        for f in self.files:
            if f.lang:
                self.by_lang.setdefault(f.lang, []).append(f)

    def get(self, path: str) -> FileRecord | None:
        norm = path.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        return self.by_path.get(norm)

    def resolve_relative(self, base_file: str, rel: str) -> FileRecord | None:
        """Resolve a relative path inside the repository without escaping root."""
        cleaned = rel.replace("\\", "/").strip()
        if not cleaned or cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
            return None
        base_dir = posixpath.dirname(base_file)
        joined = posixpath.normpath(posixpath.join(base_dir, cleaned))
        if joined == ".." or joined.startswith("../"):
            return None
        return self.by_path.get(joined)

    def find_glob(self, pattern: str) -> list[FileRecord]:
        pat = pattern.lower()
        return [
            f
            for f in self.files
            if fnmatch.fnmatch(f.lower_path, pat) or fnmatch.fnmatch(f.name.lower(), pat)
        ]

    def out_of_time(self) -> bool:
        return time.monotonic() > self._deadline


class AnalyzerContext:
    """Mutable scan context passed to every v2 SurfaceAnalyzer."""

    def __init__(
        self,
        index: RepoIndex,
        catalog: RuleCatalog,
        ignored_ids: frozenset[str] = frozenset(),
        limits: Limits = DEFAULT_LIMITS,
        coverage: CoverageCollector | None = None,
    ) -> None:
        self.index = index
        self.catalog = catalog
        self.ignored_ids = ignored_ids
        self.limits = limits
        self.coverage = coverage or index.coverage
        self.findings: list[Finding] = []
        self.inventory: list[SurfaceItem] = []
        self.facts: dict[str, object] = {}
        # Deduplicate (rule_id, path, line) and cap matches per (rule_id, path)
        self._seen: set[tuple[str, str | None, int | None]] = set()
        self._per_file_counts: dict[tuple[str, str], int] = {}
        self._seen_surfaces: set[tuple[str, str, str]] = set()

    def is_ignored(self, rule_id: str) -> bool:
        return rule_id in self.ignored_ids

    def add_surface(
        self,
        surface: str,
        scenario: str,
        path: str,
        summary: str,
        *,
        rule_id: str | None = None,
    ) -> None:
        key = (surface, path, summary)
        if key not in self._seen_surfaces:
            self._seen_surfaces.add(key)
            self.inventory.append(SurfaceItem(surface, scenario, path, summary, rule_id))

    def emit(
        self,
        rule_id: str,
        path: str | None,
        line: int | None,
        message: str,
        *,
        evidence: str | None = None,
        col: int | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        rule_override: RuleDef | None = None,
    ) -> Finding | None:
        if self.is_ignored(rule_id):
            return None
        rule = rule_override or self.catalog.get(rule_id)
        if rule is None:
            return None
        dedup_key = (rule_id, path, line)
        if dedup_key in self._seen:
            return None
        self._seen.add(dedup_key)
        if path is not None:
            per_file_key = (rule_id, path)
            count = self._per_file_counts.get(per_file_key, 0)
            if count >= self.limits.max_matches_per_file:
                self.coverage.add(
                    "file",
                    CoverageStatus.PARTIAL,
                    f"More than {self.limits.max_matches_per_file} matches for a rule in one file; "
                    "remaining matches not reported",
                    path,
                )
                return None
            self._per_file_counts[per_file_key] = count + 1

        ev = evidence.strip()[:_EVIDENCE_KEEP] if evidence else None
        ev_norm = ev.replace("\r\n", "\n").replace("\r", "\n") if ev is not None else None
        msg_norm = message.replace("\r\n", "\n").replace("\r", "\n")
        payload = json.dumps(
            {"rule": rule_id, "evidence": ev_norm, "message": msg_norm},
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        )
        identity_mat = hashlib.sha256(payload.encode("ascii")).hexdigest()
        rec = self.index.get(path) if path else None

        finding = Finding(
            rule_id=rule.id,
            title=rule.title,
            category=rule.category,
            area=rule.area,
            severity=rule.severity if severity is None else severity,
            confidence=rule.confidence if confidence is None else confidence,
            location=None if path is None else Location(path, line, col),
            message=message,
            evidence=ev or None,
            rationale=rule.rationale,
            recommendation=rule.recommendation,
            references=rule.references,
            context=None if rec is None else rec.context,
            tags=rule.tags,
            identity_material=identity_mat,
        )
        self.findings.append(finding)
        return finding


class SurfaceAnalyzer(Protocol):
    name: str

    def analyze(self, ctx: AnalyzerContext) -> None: ...
