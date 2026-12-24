"""Safe Mini-YAML custom rule loader and runner for ``--rules DIR``."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from repovet.analysis.ir import AnalyzerContext
from repovet.catalog import RuleDef
from repovet.models import AREAS, SCENARIOS, Confidence, CoverageStatus, Severity
from repovet.sources.tree import GlobSet

_MAX_RULE_FILE_BYTES = 512 * 1024
_MAX_PATTERN_LEN = 500
_MAX_LITERAL_LEN = 300

_LEGACY_KEYS: frozenset[str] = frozenset(
    {"check", "combinations", "signals", "params", "filesets", "when"}
)
_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "severity",
        "files",
        "message",
        "pattern",
        "literal",
        "title",
        "area",
        "confidence",
        "rationale",
        "recommendation",
        "scenario",
    }
)
_MIGRATION_HINT = (
    "v2 Mini-YAML custom rules use: id, severity, files (glob list), message, "
    "and exactly one of pattern (regex <=500 chars) or literal (substring <=300 chars). "
    "Optional keys: title, area, confidence, rationale, recommendation, scenario."
)


class CustomRuleError(ValueError):
    """Raised when a custom Mini-YAML rule file is invalid or uses legacy v1 DSL."""


@dataclass(frozen=True)
class CustomRule:
    rule_def: RuleDef
    globs: GlobSet
    pattern: re.Pattern[str] | None
    literal: str | None
    message: str = ""


def _require_nonempty_str(entry: dict[object, object], key: str, source: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CustomRuleError(f"{source}: '{key}' must be a non-empty string")
    return value.strip()


def _parse_rule_entry(raw: object, source: str) -> CustomRule:
    if not isinstance(raw, dict):
        raise CustomRuleError(f"{source}: each rule must be a mapping")

    keys = {str(k) for k in raw}
    legacy = sorted(keys & _LEGACY_KEYS)
    if legacy:
        joined = ", ".join(legacy)
        raise CustomRuleError(
            f"{source}: legacy v1 DSL key(s) ({joined}) are no longer supported. {_MIGRATION_HINT}"
        )

    unknown = sorted(keys - _ALLOWED_KEYS)
    if unknown:
        joined = ", ".join(unknown)
        raise CustomRuleError(f"{source}: unknown rule key(s): {joined}. {_MIGRATION_HINT}")

    rule_id = _require_nonempty_str(raw, "id", source)
    message = _require_nonempty_str(raw, "message", source)

    sev_raw = _require_nonempty_str(raw, "severity", source)
    try:
        severity = Severity.parse(sev_raw)
    except ValueError as exc:
        raise CustomRuleError(f"{source} ({rule_id}): {exc}") from None

    files_raw = raw.get("files")
    if (
        not isinstance(files_raw, list)
        or not files_raw
        or not all(isinstance(item, str) and item.strip() for item in files_raw)
    ):
        raise CustomRuleError(f"{source} ({rule_id}): 'files' must be a non-empty list of globs")
    try:
        globs = GlobSet([item.strip() for item in files_raw])
    except ValueError as exc:
        raise CustomRuleError(f"{source} ({rule_id}): invalid glob in 'files': {exc}") from None

    has_pattern = "pattern" in raw and raw["pattern"] is not None
    has_literal = "literal" in raw and raw["literal"] is not None
    if has_pattern == has_literal:
        raise CustomRuleError(
            f"{source} ({rule_id}): specify exactly one of 'pattern' or 'literal'"
        )

    compiled: re.Pattern[str] | None = None
    literal: str | None = None
    if has_pattern:
        pat_raw = raw["pattern"]
        if not isinstance(pat_raw, str) or not pat_raw:
            raise CustomRuleError(f"{source} ({rule_id}): 'pattern' must be a non-empty string")
        if len(pat_raw) > _MAX_PATTERN_LEN:
            raise CustomRuleError(
                f"{source} ({rule_id}): 'pattern' exceeds {_MAX_PATTERN_LEN} characters"
            )
        try:
            compiled = re.compile(pat_raw)
        except re.error as exc:
            raise CustomRuleError(f"{source} ({rule_id}): invalid regex: {exc}") from None
    else:
        lit_raw = raw["literal"]
        if not isinstance(lit_raw, str) or not lit_raw:
            raise CustomRuleError(f"{source} ({rule_id}): 'literal' must be a non-empty string")
        if len(lit_raw) > _MAX_LITERAL_LEN:
            raise CustomRuleError(
                f"{source} ({rule_id}): 'literal' exceeds {_MAX_LITERAL_LEN} characters"
            )
        literal = lit_raw

    area_raw = raw.get("area", "autorun")
    if not isinstance(area_raw, str) or area_raw not in AREAS:
        choices = ", ".join(sorted(AREAS))
        raise CustomRuleError(f"{source} ({rule_id}): invalid 'area' {area_raw!r} ({choices})")

    conf_raw = raw.get("confidence", "medium")
    if not isinstance(conf_raw, str):
        raise CustomRuleError(f"{source} ({rule_id}): 'confidence' must be a string")
    try:
        confidence = Confidence.parse(conf_raw)
    except ValueError as exc:
        raise CustomRuleError(f"{source} ({rule_id}): {exc}") from None

    scenario_raw = raw.get("scenario", "build")
    if not isinstance(scenario_raw, str) or scenario_raw not in SCENARIOS:
        choices = ", ".join(SCENARIOS)
        raise CustomRuleError(
            f"{source} ({rule_id}): invalid 'scenario' {scenario_raw!r} ({choices})"
        )

    title_raw = raw.get("title")
    title = title_raw.strip() if isinstance(title_raw, str) and title_raw.strip() else message
    rationale_raw = raw.get("rationale")
    rationale = (
        rationale_raw.strip()
        if isinstance(rationale_raw, str) and rationale_raw.strip()
        else f"Matched custom rule {rule_id}."
    )
    rec_raw = raw.get("recommendation")
    recommendation = (
        rec_raw.strip()
        if isinstance(rec_raw, str) and rec_raw.strip()
        else "Inspect the matched file before running this repository."
    )

    rule_def = RuleDef(
        id=rule_id,
        title=title,
        area=area_raw,
        severity=severity,
        confidence=confidence,
        scenario=scenario_raw,
        rationale=rationale,
        recommendation=recommendation,
        tags=("custom",),
    )
    return CustomRule(
        rule_def=rule_def,
        globs=globs,
        pattern=compiled,
        literal=literal,
        message=message,
    )


def _load_file(path: Path) -> list[CustomRule]:
    source = path.name
    try:
        size = path.stat().st_size
        if size > _MAX_RULE_FILE_BYTES:
            raise CustomRuleError(
                f"{source}: custom rule file exceeds {_MAX_RULE_FILE_BYTES // 1024} KiB"
            )
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CustomRuleError(f"{source}: unable to read file: {exc}") from None

    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CustomRuleError(f"{source}: YAML parse error: {exc}") from None

    if doc is None:
        return []

    if isinstance(doc, dict):
        legacy = sorted({str(k) for k in doc} & _LEGACY_KEYS)
        if legacy:
            joined = ", ".join(legacy)
            raise CustomRuleError(
                f"{source}: legacy v1 DSL top-level key(s) ({joined}) are not supported. "
                f"{_MIGRATION_HINT}"
            )
        if "rules" not in doc or not isinstance(doc["rules"], list):
            raise CustomRuleError(
                f"{source}: mapping document must contain a 'rules' list. {_MIGRATION_HINT}"
            )
        entries: list[object] = doc["rules"]
    elif isinstance(doc, list):
        entries = doc
    else:
        raise CustomRuleError(
            f"{source}: expected a list of rules or a mapping with 'rules'. {_MIGRATION_HINT}"
        )

    return [_parse_rule_entry(entry, f"{source}[{idx}]") for idx, entry in enumerate(entries)]


def load_custom_rules(directories: Sequence[Path]) -> list[CustomRule]:
    """Load and validate Mini-YAML custom rules from one or more directories."""
    loaded: list[CustomRule] = []
    seen_ids: set[str] = set()

    for directory in directories:
        if not directory.exists() or not directory.is_dir():
            raise CustomRuleError(f"custom rules directory not found: {directory}")
        yaml_files = sorted(
            p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
        )
        for file_path in yaml_files:
            for rule in _load_file(file_path):
                if rule.rule_def.id in seen_ids:
                    raise CustomRuleError(
                        f"{file_path.name}: duplicate custom rule id {rule.rule_def.id!r}"
                    )
                seen_ids.add(rule.rule_def.id)
                loaded.append(rule)

    return loaded


def run_custom_rules(rules: Sequence[CustomRule], ctx: AnalyzerContext) -> None:
    """Execute loaded Mini-YAML custom rules against ``ctx.index`` within scan limits."""
    max_line = ctx.limits.max_line_length
    max_matches = ctx.limits.max_matches_per_file
    ev_len = ctx.limits.evidence_length

    for rule in rules:
        if ctx.is_ignored(rule.rule_def.id) or ctx.index.out_of_time():
            continue
        literal_lower = rule.literal.lower() if rule.literal is not None else None

        for rec in ctx.index.files:
            if ctx.index.out_of_time():
                return
            if not rule.globs.matches(rec.path):
                continue

            lines = rec.lines()
            if not lines:
                continue

            matches = 0
            for lineno, line in enumerate(lines, start=1):
                if len(line) > max_line:
                    rec.note(
                        CoverageStatus.SKIPPED,
                        "Lines longer than max_line_length",
                        scope="custom_rules",
                    )
                    continue

                col: int | None = None
                if rule.pattern is not None:
                    found = rule.pattern.search(line)
                    if found is None:
                        continue
                    col = found.start() + 1
                elif literal_lower is not None:
                    idx = line.lower().find(literal_lower)
                    if idx < 0:
                        continue
                    col = idx + 1

                ctx.emit(
                    rule.rule_def.id,
                    rec.path,
                    lineno,
                    rule.message or rule.rule_def.title,
                    evidence=line.strip()[:ev_len],
                    col=col,
                    rule_override=rule.rule_def,
                )
                matches += 1
                if matches >= max_matches:
                    break
