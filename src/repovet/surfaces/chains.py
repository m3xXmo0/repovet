"""Link parsed auto-run commands to existing findings through repository-local files."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass, replace

from repovet.analysis.code import extract_code_facts
from repovet.analysis.ir import AnalyzerContext, CallFact, FileRecord
from repovet.analysis.shell import analyze_shell
from repovet.models import Chain, Finding, Location, Severity

_MAX_DEPTH = 4
_SCRIPT = re.compile(r".+\.(?:[cm]?[jt]s|pyw?|[a-z]*sh|bat|cmd|ps1|exe|rb|php)$", re.I)
_WORKSPACE = re.compile(r"\$\{(?:localWorkspaceFolder|workspaceFolder|workspaceRoot)\}[/\\]")
_CODE = {"python", "javascript", "typescript", "tsx"}
_LAUNCHERS = {
    "exec",
    "execSync",
    "execFile",
    "execFileSync",
    "spawn",
    "spawnSync",
    "fork",
    "system",
    "popen",
    "run",
    "call",
    "Popen",
    "check_call",
    "check_output",
    "eval",
}


@dataclass(frozen=True)
class _Entry:
    location: Location
    base: str
    command: str
    folder_open: bool
    callers: tuple[Location, ...]


def record_command(
    ctx: AnalyzerContext,
    rec: FileRecord,
    line: int,
    command: str,
    *,
    base: str | None = None,
    folder_open: bool = False,
    callers: tuple[Location, ...] = (),
) -> None:
    """Keep actual commands, excluding unrelated strings, descriptions and inactive tasks."""
    entries = ctx.facts.setdefault("autorun.commands", [])
    if isinstance(entries, list) and command.strip():
        directory = posixpath.dirname(rec.path) if base is None else base
        entries.append(_Entry(Location(rec.path, line), directory, command, folder_open, callers))


def launch_command(call: CallFact) -> str:
    name = call.callee.split(".")[-1]
    if name not in _LAUNCHERS or not call.args:
        return ""
    count = 2 if name.startswith(("spawn", "execFile")) else 1
    return " ".join(arg.text for arg in call.args[:count] if arg.is_literal())


def _references(command: str, flavor: str = "bash", depth: int = 0) -> Iterator[tuple[int, str]]:
    command = _WORKSPACE.sub("./", command)
    flow = analyze_shell(command, flavor=flavor)
    for line, path, _ in flow.executed_paths:
        yield line, path
    for cmd in flow.commands:
        if not cmd.argv:
            continue
        exe, *args = cmd.argv
        if _SCRIPT.fullmatch(exe):
            yield cmd.line, exe
        if exe.lower() in {"call", "start", "cmd", "cmd.exe", "powershell", "pwsh", "&"}:
            for word in args:
                if _SCRIPT.fullmatch(word):
                    yield cmd.line, word
                    break
        if depth < 2 and (exe == "eval" or (exe in {"sh", "bash", "zsh", "dash"} and "-c" in args)):
            code = args if exe == "eval" else args[args.index("-c") + 1 :]
            for _, path in _references(" ".join(code), depth=depth + 1):
                yield cmd.line, path


def starts_script(command: str) -> bool:
    return bool(re.match(r"\s*(?:npm\s+run|pnpm\s+run|yarn\s+run|make|just)\b", command)) or any(
        p.startswith(("./", ".\\")) or _SCRIPT.fullmatch(p)
        for _, p in _references(command)
        if not p.startswith(("/", "http:", "https:"))
    )


def _helpers(rec: FileRecord) -> Iterator[tuple[int, str]]:
    if rec.lang in _CODE:
        for call in extract_code_facts(rec)[1]:
            if (
                call.callee in {"require", "import"}
                and call.args
                and call.args[0].text.startswith(".")
            ):
                yield call.line, call.args[0].text
            if command := launch_command(call):
                for _, ref in _references(command):
                    yield call.line, ref
    elif rec.lang in {"shell", "batch", "powershell", ""}:
        yield from _references(rec.text() or "", rec.lang or "bash")


def _resolve(ctx: AnalyzerContext, base: str, ref: str) -> FileRecord | None:
    if ref.startswith(("/", "\\")) or ":" in ref or "$" in ref:
        return None
    path = posixpath.normpath(posixpath.join(base, ref.replace("\\", "/")))
    if path.startswith("../") or path == "..":
        return None
    return ctx.index.get(path)


def _paths(
    ctx: AnalyzerContext, entry: _Entry, cache: dict[str, list[tuple[int, str]]]
) -> Iterator[tuple[FileRecord, tuple[Location, ...]]]:
    root = entry.location
    if len(entry.callers) >= _MAX_DEPTH:
        return
    seen = {root.path, *(loc.path for loc in entry.callers)}
    queue: deque[tuple[FileRecord, tuple[Location, ...]]] = deque()
    for number, ref in _references(entry.command):
        rec = _resolve(ctx, entry.base, ref)
        if rec and rec.path not in seen:
            seen.add(rec.path)
            origin = replace(root, line=(root.line or 1) + number - 1)
            queue.append((rec, (*entry.callers, origin)))
    while queue and not ctx.index.out_of_time():
        rec, steps = queue.popleft()
        yield rec, steps
        if len(steps) >= _MAX_DEPTH:
            continue
        if rec.path not in cache:
            cache[rec.path] = list(_helpers(rec))
        for line, ref in cache[rec.path]:
            child = _resolve(ctx, entry.base, ref) or ctx.index.resolve_relative(rec.path, ref)
            if child and child.path not in seen:
                seen.add(child.path)
                queue.append((child, (*steps, Location(rec.path, line))))


def _probe_reached_as_shell(ctx: AnalyzerContext, rec: FileRecord) -> Finding | None:
    """When an auto-run command executes a file with a non-shell extension (e.g. .yaml/.txt),
    analyze its contents as shell so hidden payloads cannot evade via data extensions."""
    if rec.lang in {"shell", "batch", "powershell"}:
        return None
    text = rec.text()
    if not text:
        return None
    flow = analyze_shell(text, flavor="bash")
    for rule_id, hits, message in (
        ("RC-DLX-001", flow.direct_dlx, "Executed file downloads remote content and runs it"),
        ("RC-DLX-002", flow.windows_dlx, "Executed file runs a Windows download command"),
        ("RC-DLX-004", flow.temp_dlx, "Executed file downloads into a temp directory and runs it"),
        ("RC-DLX-007", flow.var_dlx, "Executed file captures a download and runs it"),
    ):
        for line, raw in hits:
            emitted = ctx.emit(rule_id, rec.path, line, message, evidence=raw)
            if emitted is not None:
                return emitted
    return None


def link_attack_chains(ctx: AnalyzerContext) -> None:
    """Breadth-first search keeps the shortest path per entry and endpoint."""
    entries = ctx.facts.get("autorun.commands")
    if not isinstance(entries, list) or not entries:
        return
    sinks: dict[str, Finding] = {}
    parts: dict[Location, list[int]] = defaultdict(list)
    for i, finding in enumerate(ctx.findings):
        loc = finding.location
        if not loc:
            continue
        if finding.rule_id in {"RC-AUTO-023", "RC-AUTO-003", "RC-AUTO-011"}:
            parts[loc].append(i)
        if (
            finding.severity >= Severity.MEDIUM
            and finding.category == "danger"
            and (
                finding.rule_id.startswith(("RC-DLX-", "RC-OBF-", "RC-BIN-"))
                or finding.rule_id == "RC-AGENT-027"
            )
            and (loc.path not in sinks or finding.severity > sinks[loc.path].severity)
        ):
            sinks[loc.path] = finding
    cache: dict[str, list[tuple[int, str]]] = {}
    probed: set[str] = set()
    seen = {f.chain.id for f in ctx.findings if f.chain}
    for entry in entries:
        if not isinstance(entry, _Entry):
            continue
        for rec, prefix in _paths(ctx, entry, cache):
            sink = sinks.get(rec.path)
            if sink is None and rec.path not in probed:
                probed.add(rec.path)
                probed_sink = _probe_reached_as_shell(ctx, rec)
                if probed_sink is not None:
                    sinks[rec.path] = probed_sink
                    sink = probed_sink
            if not sink or not sink.location:
                continue
            steps = (*prefix, sink.location)
            key = hashlib.sha256(repr(steps).encode("utf-8", "replace")).hexdigest()[:16]
            if key in seen:
                continue
            seen.add(key)
            chain = Chain(key, steps)
            origin = steps[0]
            rule = "RC-AUTO-021" if entry.folder_open else "RC-AUTO-090"
            route = " -> ".join(loc.path for loc in steps)
            message = f"Auto-run command reaches {sink.rule_id} via {route}"
            # emit deduplicates by source line. Distinct sinks on one line need separate chains.
            result = ctx.emit(rule, origin.path, origin.line, message, evidence=sink.evidence)
            if result:
                ctx.findings[-1] = replace(result, chain=chain)
            else:
                prior = next(
                    (
                        i
                        for i, f in enumerate(ctx.findings)
                        if f.rule_id == rule and f.location == origin
                    ),
                    None,
                )
                if prior is None:
                    continue
                old = ctx.findings[prior]
                if old.chain is None:
                    ctx.findings[prior] = replace(old, chain=chain)
                else:
                    ctx.findings.append(
                        replace(
                            old,
                            chain=chain,
                            message=message,
                            evidence=sink.evidence,
                            identity_material=key,
                        )
                    )
            # Preserve the entry and endpoint rules as independent, visible findings.
            for location in steps[:-1]:
                for index in parts.pop(location, []):
                    ctx.findings[index] = replace(ctx.findings[index], in_chain=key)
