"""Human-readable terminal report.

Compact by default: a verdict banner (BLOCK / REVIEW / NO FINDINGS) with one line per
scenario (install, build, editor, ci, agent, git), a summary box with what not to do
yet, the counts per severity and the findings to look at first; findings of the same
rule grouped (one explanation, at most five places and "+N more"); info findings as one
line per rule; Why/Do only for critical and high findings. ``details=True`` explains
every finding and lists every place. A chain finding shows its path as a tree
(entry -> helper -> sink); the findings on the path are marked as part of the chain and
not counted again. The surface inventory lists what would run, and an AI second opinion
(``--ai-triage``) is shown in its own section, labeled as advisory.
"""

import codecs
import sys
import textwrap
from collections.abc import Mapping, Sequence

from repovet.models import (
    CATEGORIES,
    CoverageItem,
    Finding,
    Location,
    ScanResult,
    ScenarioStatus,
    Severity,
    SurfaceItem,
    Verdict,
)
from repovet.report.common import (
    SCENARIO_LABELS,
    STATUS_LABELS,
    TRIAGE_LABELS,
    TRIAGE_NOTE,
    Group,
    action_line,
    disclaimer,
    group_findings,
    inventory_key,
    no_findings,
    severity_counts,
    step_role,
    top_groups,
    triage_target,
    visible_findings,
)
from repovet.report.sanitize import ELLIPSIS, sanitize, sanitize_path

__all__ = [
    "color_wanted",
    "disclaimer",
    "enable_color",
    "no_findings",
    "render",
    "render_finding",
    "render_summary",
    "supports_unicode",
]

WIDTH = 79
INDENT = " " * 12
PROFILE_LABEL = 11
PROFILE_NOTE = "facts, not findings"
# Places listed per group before "+N more" (all of them with details).
PLACES = 5
_RESET = "\x1b[0m"
_STYLES = {
    Severity.CRITICAL: "\x1b[1;91m",
    Severity.HIGH: "\x1b[91m",
    Severity.MEDIUM: "\x1b[93m",
    Severity.LOW: "\x1b[96m",
    Severity.INFO: "\x1b[2m",
}
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_VERDICT_STYLES = {
    ScenarioStatus.BLOCK: "\x1b[1;91m",
    ScenarioStatus.REVIEW: "\x1b[1;93m",
    ScenarioStatus.NO_FINDINGS: "\x1b[1;92m",
}
# Surfaces listed before "+N more" (all of them with details or verbose).
SURFACES = 12

UNTRUSTED_NOTE = "Lines starting with '>' are untrusted content quoted from the repository."
DETAILS_NOTE = "Why/Do for medium, low and info findings, all places and info details: --details"
SEPARATOR = " · "
ASCII_SEPARATOR = " | "
ASCII_ELLIPSIS = "..."
# Box drawing: top-left, top-right, bottom-left, bottom-right, horizontal, vertical.
_BOX = "┌┐└┘─│"
_ASCII_BOX = "++++-|"


class _Style:
    def __init__(self, color: bool) -> None:
        self.color = color

    def __call__(self, code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if self.color else text


def _location(finding: Finding) -> str:
    loc = finding.location
    if loc is None:
        return "(repository)"
    path = sanitize_path(loc.path)
    place = f"{path}:{loc.line}" if loc.line else path
    place = f"{place} [{finding.context}]" if finding.context else place
    return f"{place} (part of {finding.in_chain})" if finding.in_chain else place


def _step(step: Location) -> str:
    path = sanitize_path(step.path)
    return f"{path}:{step.line}" if step.line else path


def _chain_tree(chain_id: str, steps: Sequence[Location]) -> list[str]:
    """The chain as a tree: entry point, helpers, then the dangerous code (sink)."""
    lines = [f"{INDENT}Path {sanitize(chain_id, None)}"]
    for position, step in enumerate(steps, 1):
        arrow = "   " if position == 1 else "-> "
        role = step_role(position, len(steps))
        lines.append(f"{INDENT}     {arrow}{role:<7}{_step(step)}")
    return lines


def _wrap(label: str, text: str) -> list[str]:
    return textwrap.wrap(
        sanitize(text, None),
        WIDTH,
        initial_indent=f"{INDENT}{label:<5}",
        subsequent_indent=f"{INDENT}     ",
        break_on_hyphens=False,
    )


def _head(finding: Finding, where: str, style: _Style) -> str:
    severity = finding.severity.label.upper()
    head = f"  {style(_STYLES[finding.severity], f'{severity:<9}')} {finding.rule_id:<13} "
    confidence = f"confidence {finding.confidence.label}"
    plain_len = 2 + 10 + 14 + len(where)
    gap = max(2, WIDTH - plain_len - len(confidence))
    return f"{head}{where}{' ' * gap}{style(_DIM, confidence)}"


def _group(group: Group, style: _Style, details: bool) -> list[str]:
    first = group.first
    single = len(group.findings) == 1
    where = _location(first) if single else f"{len(group.findings)} places"
    lines = [_head(first, where, style)]
    lines += textwrap.wrap(
        sanitize(group.headline, None),
        WIDTH,
        initial_indent=INDENT,
        subsequent_indent=INDENT,
        break_on_hyphens=False,
    )
    if first.chain is not None:
        lines += _chain_tree(first.chain.id, first.chain.steps)
    if single:
        if first.evidence:
            lines.append(style(_DIM, f"{INDENT}> {sanitize(first.evidence)}"))
    else:
        shown = group.findings if details else group.findings[:PLACES]
        for finding in shown:
            lines.append(f"{INDENT}- {_location(finding)}")
            if finding.evidence:
                lines.append(style(_DIM, f"{INDENT}  > {sanitize(finding.evidence)}"))
        if len(group.findings) > len(shown):
            lines.append(f"{INDENT}+{len(group.findings) - len(shown)} more (--details)")
    if details or group.explained:
        lines += _wrap("Why", first.rationale)
        lines += _wrap("Do", first.recommendation)
    return lines


def _info_line(group: Group, style: _Style) -> str:
    """An info group in one line: rule, number of places (or the place) and title."""
    first = group.first
    where = _location(first) if len(group.findings) == 1 else f"{len(group.findings)} places"
    head = f"  {style(_STYLES[first.severity], f'{first.severity.label.upper():<9}')} "
    text = _clip(f"{first.rule_id:<13} {where}: {sanitize(first.title, None)}", WIDTH - 12)
    return head + text


def render_finding(finding: Finding, *, color: bool = False) -> str:
    """One finding with everything: place, message, quoted evidence, Why, Do and
    references."""
    style = _Style(color)
    lines = _group(Group([finding]), style, details=True)
    lines += [f"{INDENT}See  {sanitize(ref, None)}" for ref in finding.references]
    return "\n".join(lines) + "\n"


def _profile(category: str, lines: list[tuple[str, str]], style: _Style) -> list[str]:
    out = [style(_BOLD, f"{category.upper() + ' PROFILE':<40} ") + style(_DIM, PROFILE_NOTE)]
    for label, text in lines:
        out += textwrap.wrap(
            sanitize(text, None),
            WIDTH,
            initial_indent=f"  {label:<{PROFILE_LABEL}}",
            subsequent_indent=" " * (PROFILE_LABEL + 2),
            break_on_hyphens=False,
            break_long_words=False,
        )
    out.append("")
    return out


def _coverage(item: CoverageItem, verbose: bool) -> list[str]:
    text = sanitize(item.reason, None)
    if not item.sample:
        text = f"{text} ({item.count})" if item.count > 1 else text
    else:
        shown = item.sample if verbose else item.sample[:3]
        sample = ", ".join(sanitize_path(p) for p in shown)
        more = f", {ELLIPSIS}" if item.count > len(shown) else ""
        text = f"{text} ({item.count}): {sample}{more}"
    return textwrap.wrap(
        text,
        WIDTH,
        initial_indent="  - ",
        subsequent_indent="    ",
        break_on_hyphens=False,
        break_long_words=False,
    )


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + ELLIPSIS


def _box(rows: Sequence[tuple[str, str]], title: str, unicode: bool) -> list[str]:
    """A box around ``rows`` of (plain, styled) text; the plain text sets the padding."""
    chars = _BOX if unicode else _ASCII_BOX
    tl, tr, bl, br, h, v = (chars[i] for i in range(6))
    inner = WIDTH - 4
    top = f"{tl}{h} {title} "
    lines = [top + h * (WIDTH - len(top) - 1) + tr]
    for plain, styled in rows:
        lines.append(f"{v} {styled}{' ' * (inner - len(plain))} {v}")
    lines.append(bl + h * (WIDTH - 2) + br)
    return lines


def _summary_rows(
    visible: Sequence[Finding], groups: Sequence[Group], style: _Style, sep: str
) -> list[tuple[str, str]]:
    counts = severity_counts(visible)
    plain = sep.join(f"{n} {s.label}" for s, n in counts)
    styled = sep.join(
        style(_STYLES[s], f"{n} {s.label}") if n else f"{n} {s.label}" for s, n in counts
    )
    rows: list[tuple[str, str]] = []
    action = action_line(visible)
    if action is not None:
        for line in textwrap.wrap(sanitize(action, None), WIDTH - 4, break_on_hyphens=False):
            rows.append((line, style(_BOLD, line)))
        rows.append(("", ""))
    rows.append((plain, styled))
    first = top_groups(groups)
    if not visible:
        return rows
    rows.append(("", ""))
    if not first:
        only_info = "Only info findings: facts worth knowing, no warnings."
        rows.append((only_info, only_info))
        return rows
    rows.append(("Look at these first", style(_BOLD, "Look at these first")))
    inner = WIDTH - 4
    for number, group in enumerate(first, 1):
        finding = group.first
        level = f"{finding.severity.label.upper():<9}"
        where = _location(finding) if len(group.findings) == 1 else f"{len(group.findings)} places"
        lead = f"{number}. {level} {finding.rule_id:<13} "
        where = _clip(where, inner - len(lead))
        styled = f"{number}. {style(_STYLES[finding.severity], level)} {finding.rule_id:<13} "
        rows.append((f"{lead}{where}", f"{styled}{where}"))
        title = _clip(f"   {sanitize(finding.title, None)}", inner)
        rows.append((title, title))
    return rows


def render_summary(
    result: ScanResult,
    *,
    color: bool = False,
    min_severity: Severity = Severity.INFO,
    unicode: bool = True,
) -> str:
    """Header line and summary box only (used by ``repovet clone`` before it asks)."""
    style = _Style(color)
    sep = SEPARATOR if unicode else ASCII_SEPARATOR
    visible = visible_findings(result, min_severity)
    lines = [_header(result, sep)]
    if result.verdict is not None:
        lines += _verdict(result.verdict, style, unicode)
    lines += _box(_summary_rows(visible, group_findings(visible), style, sep), "SUMMARY", unicode)
    text = "\n".join(lines) + "\n"
    return text if unicode else text.replace(ELLIPSIS, ASCII_ELLIPSIS)


def _verdict(verdict: Verdict, style: _Style, unicode: bool) -> list[str]:
    """The verdict banner: overall status and headline, then one row per scenario."""
    label = STATUS_LABELS[verdict.overall]
    rows: list[tuple[str, str]] = []
    for line in textwrap.wrap(
        f"{label}: {sanitize(verdict.headline, None)}", WIDTH - 4, break_on_hyphens=False
    ):
        rows.append((line, style(_VERDICT_STYLES[verdict.overall], line)))
    rows.append(("", ""))
    for item in verdict.scenarios:
        status = STATUS_LABELS[item.status]
        counts = f"{item.findings} finding(s), {item.surfaces} surface(s)"
        lead = f"{SCENARIO_LABELS.get(item.scenario, item.scenario.upper()):<8} "
        plain = f"{lead}{status:<12} {counts}"
        styled = f"{lead}{style(_VERDICT_STYLES[item.status], f'{status:<12}')} {counts}"
        if item.status != ScenarioStatus.NO_FINDINGS and item.reason:
            reason = _clip(f"  {sanitize(item.reason, None)}", WIDTH - 4 - len(plain))
            if len(reason) > 4:
                plain, styled = plain + reason, styled + style(_DIM, reason)
        rows.append((plain, styled))
    if verdict.coverage_incomplete:
        rows.append(("", ""))
        note = "Coverage incomplete: read NOT CHECKED below."
        rows.append((note, style(_BOLD, note)))
    return _box(rows, "VERDICT", unicode)


def _surface(item: SurfaceItem) -> str:
    scenario = SCENARIO_LABELS.get(item.scenario, item.scenario.upper())
    rule = f" ({item.rule_id})" if item.rule_id else ""
    text = (
        f"{sanitize(item.surface, None)}: {sanitize_path(item.path)} - "
        f"{sanitize(item.summary, None)}{rule}"
    )
    return f"  {scenario:<8} {_clip(text, WIDTH - 11)}"


def _inventory(items: Sequence[SurfaceItem], style: _Style, everything: bool) -> list[str]:
    if not items:
        return []
    ordered = sorted(items, key=inventory_key)
    shown = ordered if everything else ordered[:SURFACES]
    lines = [style(_BOLD, f"{'SURFACE INVENTORY':<40} ") + style(_DIM, PROFILE_NOTE)]
    lines += [_surface(item) for item in shown]
    if len(ordered) > len(shown):
        lines.append(f"  +{len(ordered) - len(shown)} more (--details)")
    lines.append("")
    return lines


def _triage(result: ScanResult, style: _Style) -> list[str]:
    if not result.triage:
        return []
    lines = [style(_BOLD, "AI SECOND OPINION (ADVISORY)")]
    lines += textwrap.wrap(TRIAGE_NOTE, WIDTH, initial_indent="  ", subsequent_indent="  ")
    for opinion in result.triage:
        target = triage_target(result, opinion)
        where = _location(target) if target is not None else "(finding not shown)"
        label = TRIAGE_LABELS.get(opinion.opinion, opinion.opinion)
        lines.append(f"  {opinion.rule_id:<13} {_clip(where, WIDTH - 16)}")
        lines += _wrap("AI", f"{label}: {opinion.reason}")
    lines.append("")
    return lines


def _header(result: ScanResult, sep: str) -> str:
    online = "online" if result.online else "offline"
    return sep.join(
        [
            f"repovet {result.tool_version}",
            f"{result.mode} {sanitize_path(result.target)}",
            online,
            f"{result.files_scanned:,} files",
            f"{result.rules_loaded} rules",
        ]
    )


def render(
    result: ScanResult,
    *,
    color: bool = False,
    min_severity: Severity = Severity.INFO,
    verbose: bool = False,
    details: bool = False,
    unicode: bool = True,
) -> str:
    """Render the report. ``unicode=False`` uses ASCII for repovet's own decorations
    (box, separator, ellipsis), for consoles that do not use a UTF encoding."""
    style = _Style(color)
    sep = SEPARATOR if unicode else ASCII_SEPARATOR
    visible = visible_findings(result, min_severity)
    hidden = len(result.findings) - len(visible)
    groups = group_findings(visible)
    lines = [_header(result, sep)]
    if any(f.evidence for f in visible):
        lines.append(style(_DIM, UNTRUSTED_NOTE))
    lines.append("")
    if result.verdict is not None:
        lines += _verdict(result.verdict, style, unicode)
        lines.append("")
    lines += _box(_summary_rows(visible, groups, style, sep), "SUMMARY", unicode)
    lines.append("")

    if visible:
        for category in CATEGORIES:
            in_category = [g for g in groups if g.first.category == category]
            if not in_category:
                continue
            found = [f for g in in_category for f in g.findings]
            counts = sep.join(f"{n} {s.label}" for s, n in severity_counts(found) if n)
            lines.append(style(_BOLD, f"{category.upper():<40} {counts}"))
            infos = []
            for group in in_category:
                if not details and group.first.severity == Severity.INFO:
                    infos.append(_info_line(group, style))
                    continue
                lines += _group(group, style, details)
                lines.append("")
            if infos:
                lines += [*infos, ""]
        if not details and any(not g.explained for g in groups):
            lines.append(style(_DIM, DETAILS_NOTE))
            lines.append("")
    else:
        lines.append(no_findings(result.rules_loaded))
        lines.append("")
    if hidden:
        lines.append(
            f"{hidden} finding(s) below '{min_severity.label}' not shown (--min-severity)."
        )
        lines.append("")

    lines += _triage(result, style)
    lines += _inventory(result.inventory, style, details or verbose)
    for category in CATEGORIES:
        if result.summaries.get(category):
            lines += _profile(category, result.summaries[category], style)

    lines.append(style(_BOLD, "NOT CHECKED"))
    if result.coverage:
        for item in result.coverage:
            lines += _coverage(item, verbose)
    else:
        lines.append("  - nothing recorded")
    lines.append("")
    if visible:
        lines += disclaimer(result.rules_loaded)
    text = "\n".join(lines).rstrip("\n") + "\n"
    return text if unicode else text.replace(ELLIPSIS, ASCII_ELLIPSIS)


def supports_unicode(stream: object = None) -> bool:
    """True if ``stream`` (default: stdout) encodes text as UTF-8/16/32.

    Other encodings (for example cp1252 or cp850 when output is redirected on Windows)
    may turn decorations like '·' into replacement characters on the reading side.
    """
    out = sys.stdout if stream is None else stream
    encoding = getattr(out, "encoding", None)
    if not isinstance(encoding, str) or not encoding:
        return False
    try:
        return codecs.lookup(encoding).name.startswith("utf")
    except LookupError:
        return False


def color_wanted(environ: Mapping[str, str], stream: object = None) -> bool:
    """Color decision for a report on ``stream`` (default: stdout).

    A non-empty NO_COLOR turns colors off (no-color.org). Otherwise a non-empty
    FORCE_COLOR turns them on even when the output is not a terminal, for example when
    it is piped into a pager (force-color.org). Otherwise colors are used on terminals
    that support them.
    """
    if environ.get("NO_COLOR"):
        return False
    if environ.get("FORCE_COLOR"):
        enable_color(stream)  # switches on VT processing if stream is a Windows console
        return True
    return enable_color(stream)


def enable_color(stream: object = None) -> bool:
    """True if ANSI colors can be used on ``stream`` (default: stdout)."""
    out = sys.stdout if stream is None else stream
    isatty = getattr(out, "isatty", None)
    if not callable(isatty) or not isatty():
        return False
    if sys.platform == "win32":
        return _enable_windows_vt()
    else:  # explicit branch: mypy checks reachability per platform
        return True


def _enable_windows_vt() -> bool:
    # if/else instead of an early return: mypy checks reachability per platform.
    if sys.platform == "win32":
        import ctypes  # noqa: PLC0415 - Windows only
        from ctypes import wintypes  # noqa: PLC0415

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    else:  # pragma: no cover - ctypes.windll exists only on Windows
        return False
