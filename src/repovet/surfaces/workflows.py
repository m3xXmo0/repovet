"""Static GitHub Actions analysis. Track values in execution order, scoped to each job."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from typing import Any

from repovet.analysis.ir import AnalyzerContext, FileRecord
from repovet.analysis.shell import analyze_shell
from repovet.analysis.structured import parse_yaml_with_lines
from repovet.models import CoverageStatus, Location, Severity
from repovet.surfaces.chains import record_command

_EXPR = re.compile(r"\$\{\{((?:(?!\$\{\{|\}\}).)*)\}\}", re.S)
_TOKEN = re.compile(r"""'(?:[^']|'')*'|"[^"]*"|&&|\|\||==|!=|[\w*-]+(?:\.[\w*-]+)*|[^\s]""")
_UNTRUSTED = re.compile(
    r"github\.(?:head_ref|event\.(?:(?:issue|discussion|pull_request)\.(?:title|body)"
    r"|pull_request\.head\.(?:ref|label)|(?:comment|review)\.body|workflow_run\.head_branch"
    r"|(?:commits\.(?:\*|\d+)|head_commit)\.message))"
)
_HEAD = re.compile(
    r"github\.(?:head_ref|event\.(?:pull_request\.head\..+|workflow_run\.head_(?:sha|branch)"
    r"|workflow_run\.pull_requests\..+\.head\..+))"
)
_CATCHER = re.compile(
    r"\b(?:webhook\.site|pipedream|requestbin|ngrok(?:-free)?|interact\.sh|pastebin"
    r"|hookbin|beeceptor|burpcollaborator|oastify|discord(?:app)?\.com/api/webhooks)\b",
    re.I,
)
_NETWORK = re.compile(
    r"\b(?:curl|wget|fetch|http(?:s|x)?|python3?|requests|invoke-webrequest|iwr|irm)\b(?!:)", re.I
)
_ALL_SECRETS = re.compile(r"tojson\s*\(\s*secrets\s*\)", re.I)
_ENV_READ = re.compile(r"""(?:process\.env\.|(?:environ|getenv)\s*[\[(]\s*['"])(\w+)""", re.I)
_DECODE = re.compile(r"\bbase64\s+(?:-\w*d|--decode)|frombase64string|b64decode", re.I)
_PIPE_SHELL = re.compile(r"\|\s*(?:(?:env|sudo)\s+)?(?:/bin/)?(?:ba|z|da)?sh\b", re.I)
_VAR = re.compile(r"\$\{?(?:env:)?([a-z_]\w*)\}?", re.I)
_UNSAFE = re.compile(
    r"""(?:^|[;&|\x60(])\s*(?:(?:eval|iex|invoke-expression|exec)\s+|"""
    r"""(?:[\w/.-]*sh|python3?|node|powershell)\s+-(?:\w*c|e|command)\s+)?["]?"""
    r"\$\{?(?:env:)?([a-z_]\w*)",
    re.I,
)
_REDIRECT = re.compile(r"""(?:>>?|\btee\s+(?:-a\s+)?)\s*["']?([^\s"';&|]+)""")
_WIN_TOOL_HINT = re.compile(
    r"(?i)\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32|powershell|pwsh|iwr|irm|iex|"
    r"invoke-webrequest|invoke-restmethod|invoke-expression|downloadstring|downloadfile)\b"
)
_INLINE_RESP_EXEC = re.compile(
    r"(?i)\b(?:eval|exec|new\s+Function)\s*\([^)\n]*\b(?:requests\.get|urllib\.request\.urlopen|"
    r"urlopen|fetch|axios\.get|https?\.get)\b"
)


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _tokens(text: str) -> list[str]:
    tokens = _TOKEN.findall(text.lower())
    result: list[str] = []
    i = 0
    while i < len(tokens):
        if tokens[i] == "[" and i + 2 < len(tokens) and tokens[i + 2] == "]" and result:
            result[-1] += "." + tokens[i + 1].strip("'\"")
            i += 3
        elif tokens[i] == "." and result and i + 1 < len(tokens):
            result[-1] += "." + tokens[i + 1]
            i += 2
        else:
            result.append(tokens[i])
            i += 1
    return result


def _refs(text: str) -> set[str]:
    return {
        token
        for match in _EXPR.finditer(text)
        for token in _tokens(match[1])
        if token.startswith(("github.", "env.", "steps.", "needs.", "inputs."))
    }


def _equality(left: str, right: str) -> set[str]:
    pair = {left, right}
    if pair == {"github.event.workflow_run.head_repository.full_name", "github.repository"}:
        return {"same_repository"}
    if pair == {"github.event.workflow_run.head_branch", "github.event.repository.default_branch"}:
        return {"default_branch"}
    if "github.event.workflow_run.event" in pair and any(
        item.startswith(("'", '"')) and item[1:-1] in {"push", "schedule", "workflow_dispatch"}
        for item in pair
    ):
        return {"trusted_event"}
    return set()


class _Guard:
    """Recursive descent: a fact must hold on every successful disjunct."""

    def __init__(self, text: str):
        self.tokens = _tokens(text)
        self.i = 0

    def take(self, token: str) -> bool:
        if self.i < len(self.tokens) and self.tokens[self.i] == token:
            self.i += 1
            return True
        return False

    def disjunction(self) -> set[str]:
        facts = self.conjunction()
        while self.take("||"):
            facts &= self.conjunction()
        return facts

    def conjunction(self) -> set[str]:
        facts = self.atom()
        while self.take("&&"):
            facts |= self.atom()
        return facts

    def atom(self) -> set[str]:
        if self.take("("):
            facts = self.disjunction()
            if not self.take(")"):
                raise ValueError
            return facts
        start = self.i
        level = 0
        while self.i < len(self.tokens):
            symbol = self.tokens[self.i]
            if not level and symbol in {"&&", "||", ")"}:
                break
            level += (symbol == "(") - (symbol == ")")
            self.i += 1
        if level or start == self.i:
            raise ValueError
        if self.i - start == 3 and self.tokens[start + 1] == "==":
            return _equality(self.tokens[start], self.tokens[start + 2])
        return set()


def guard_facts(condition: object) -> set[str]:
    if not isinstance(condition, str) or len(condition) > 20000:
        return set()
    text = condition.strip()
    expr = _EXPR.fullmatch(text)
    parser = _Guard(expr[1] if expr else text)
    try:
        facts = parser.disjunction()
        return facts if parser.i == len(parser.tokens) else set()
    except (ValueError, RecursionError):
        return set()


@dataclass
class _Document:
    rec: FileRecord
    data: dict[Any, Any]
    lines: dict[str, int]

    def line(self, key: str, offset: int = 0) -> int:
        line = self.lines.get(key, 1)
        if re.search(r":\s*[>|][-+\d]*\s*(?:#.*)?$", self.rec.line_text(line)):
            return line + 1 + offset
        return line


def _read(ctx: AnalyzerContext, rec: FileRecord) -> _Document:
    try:
        data, lines = parse_yaml_with_lines(
            rec.text() or "",
            max_nodes=ctx.limits.yaml_max_nodes,
            max_aliases=ctx.limits.yaml_max_aliases,
        )
        return _Document(rec, _mapping(data), lines)
    except (ValueError, OverflowError, RecursionError):
        rec.note(CoverageStatus.FAILED, "Invalid GitHub Actions YAML")
        return _Document(rec, {}, {})


def _tainted(refs: set[str], known: set[str]) -> bool:
    return bool(refs & known) or any(_UNTRUSTED.fullmatch(r) for r in refs)


def _env(value: object) -> dict[str, str]:
    return {str(k).lower(): v for k, v in _mapping(value).items() if isinstance(v, str)}


def _scope(known: set[str], values: dict[str, str], prefix: str = "env.") -> set[str]:
    result = known - {prefix + key for key in values}
    for key, value in values.items():
        if _tainted(_refs(value), known):
            result.add(prefix + key)
    return result


def _sends_secrets(command: str, env: dict[str, str]) -> bool:
    """Require the network operation and the secrets read to share a command or pipe."""
    if not _NETWORK.search(command):
        return False
    if re.match(r"\s*(?:#|(?:echo|printf)\s)", command) and "|" not in command:
        return False
    values = {m[1].lower() for m in _VAR.finditer(command)}
    values.update(r[4:] for r in _refs(command) if r.startswith("env."))
    values.update(m[1].lower() for m in _ENV_READ.finditer(command))
    sources = [command, *(env.get(v, "") for v in values)]
    return any(_ALL_SECRETS.search(s) for s in sources) and any(
        re.search(r"https?://", s, re.I) for s in sources
    )


def _encoded(command: str) -> bool:
    if re.search(r"\b(?:powershell|pwsh)\b", command, re.I) and re.search(
        r"\s-(?:e|ec|enc|encodedcommand)\b", command, re.I
    ):
        return True
    return bool(
        _DECODE.search(command)
        and (
            _PIPE_SHELL.search(command)
            or re.search(r"\b(?:eval|exec|iex|invoke-expression)\b", command, re.I)
        )
    )


@dataclass
class _Job:
    ctx: AnalyzerContext
    target: bool
    workflow_run: bool
    write: bool
    files: set[str] = field(default_factory=set)
    artifacts: set[str] = field(default_factory=set)
    exported: set[str] = field(default_factory=set)
    remaining: int = 10000

    def action_ref(self, uses: str, path: str, line: int) -> str:
        action, _, ref = uses.partition("@")
        action = action.lower()
        if (
            "/" in action
            and not action.startswith(("./", "docker://"))
            and action.split("/")[0] not in {"github", "actions"}
            and not re.fullmatch("[a-fA-F0-9]{40}", ref)
        ):
            self.ctx.emit(
                "RC-AUTO-066",
                path,
                line,
                f"Mutable action reference {uses}",
                severity=Severity.MEDIUM if self.target and self.write else Severity.LOW,
            )
        return action

    def steps(
        self,
        doc: _Document,
        base: str,
        steps: object,
        env: dict[str, str],
        known: set[str],
        guarded: bool,
        stack: tuple[Location, ...] = (),
    ) -> None:
        if not isinstance(steps, list):
            return
        for i, step in enumerate(steps):
            if self.remaining <= 0 or self.ctx.index.out_of_time():
                doc.rec.note(CoverageStatus.PARTIAL, "Workflow expansion limit")
                return
            self.remaining -= 1
            if not isinstance(step, dict):
                continue
            key = f"{base}.steps[{i}]"
            safe = guarded or "same_repository" in guard_facts(step.get("if"))
            values = _env(step.get("env"))
            local = _scope(known | self.exported, values)
            active = env | values
            inputs = _env(step.get("with"))
            uses = str(step.get("uses", ""))
            run = step.get("run", "")
            run = run if isinstance(run, str) else ""
            path = doc.rec.path
            line = doc.line(key + ".uses") if uses else doc.line(key + ".run")
            emit = self.ctx.emit
            action = self.action_ref(uses, path, line)
            if action == "actions/checkout" and (self.target or (self.workflow_run and not safe)):
                checkout = inputs.get("ref", "")
                refs = _refs(checkout)
                for name in tuple(refs):
                    if name.startswith("env."):
                        refs.update(_refs(active.get(name[4:], "")))
                if any(_HEAD.fullmatch(r) for r in refs) or "refs/pull/" in checkout:
                    emit(
                        "RC-AUTO-060",
                        path,
                        doc.line(key + ".with.ref"),
                        "Privileged checkout uses an untrusted head",
                        evidence=checkout,
                    )
            if action == "actions/download-artifact" and self.workflow_run and not safe:
                self.artifacts.add(posixpath.normpath(inputs.get("path") or "."))
            script = inputs.get("script", "") if action == "actions/github-script" else ""
            for offset, statement in enumerate(script.splitlines()):
                if _tainted(_refs(statement), local):
                    emit(
                        "RC-AUTO-068",
                        path,
                        doc.line(key + ".with.script", offset),
                        "Event text interpolated into JavaScript",
                    )
            source = key + (".with.script" if script else ".run")
            text = run or script
            if active or text:
                scope = "\n".join([text, *active.values()])
                if _CATCHER.search(scope) and any(
                    re.search(r"\bsecrets\b", m[1], re.I) for m in _EXPR.finditer(scope)
                ):
                    emit("RC-DLX-006", path, line, "Secrets and a request catcher share a step")
                if _ALL_SECRETS.search(scope):
                    logical = re.sub(r"\\\r?\n", " ", text)
                    for part in re.finditer(r"(?:[^;&\n|]|&(?!&)|\|(?!\|))+", logical):
                        if _sends_secrets(part[0], active):
                            offset = logical.count("\n", 0, part.start())
                            emit(
                                "RC-DLX-009",
                                path,
                                doc.line(source, offset),
                                "Network command consumes all workflow secrets",
                            )
                            break
            outputs: set[str] = set()
            if run:
                record_command(
                    self.ctx,
                    doc.rec,
                    line,
                    run,
                    base=str(step.get("working-directory", "")),
                    callers=stack,
                )
                outputs = self.shell(doc, key, run, local, safe, str(step.get("shell", "")))
            if uses.startswith("./"):
                outputs = self.composite(
                    uses, inputs, active, local, safe, (*stack, Location(path, line))
                )
            if step.get("id"):
                known.update(f"steps.{step['id']}.outputs.{n}".lower() for n in outputs)

    def composite(
        self,
        uses: str,
        inputs: dict[str, str],
        active: dict[str, str],
        local: set[str],
        safe: bool,
        stack: tuple[Location, ...],
    ) -> set[str]:
        for filename in ("action.yml", "action.yaml"):
            rec = self.ctx.index.get(posixpath.normpath(posixpath.join(uses, filename)))
            if rec is None:
                continue
            if any(loc.path == rec.path for loc in stack) or len(stack) > 10:
                rec.note(CoverageStatus.PARTIAL, "Composite action cycle or depth limit")
                break
            doc = _read(self.ctx, rec)
            runs = _mapping(doc.data.get("runs"))
            if runs.get("using") == "composite":
                inner = _scope(local, inputs, "inputs.")
                self.steps(doc, "runs", runs.get("steps"), active, inner, safe, stack)
                return {
                    str(name)
                    for name, out in _mapping(doc.data.get("outputs")).items()
                    if _tainted(_refs(str(_mapping(out).get("value", ""))), inner)
                }
            break
        return set()

    def shell(
        self, doc: _Document, key: str, run: str, known: set[str], safe: bool, shell: str
    ) -> set[str]:
        path = doc.rec.path
        key += ".run"
        outputs: set[str] = set()
        flavor = "powershell" if shell.startswith(("pwsh", "powershell")) else "bash"
        # Mask expressions for the shell grammar. Their contents are analyzed separately.
        flow = analyze_shell(_EXPR.sub("EXPRESSION", run), flavor=flavor)
        executed: dict[int, list[str]] = {}
        for number, filename, _ in flow.executed_paths:
            executed.setdefault(number, []).append(posixpath.normpath(filename))
        for rule, matches in (
            ("RC-DLX-001", flow.direct_dlx),
            ("RC-DLX-007" if flow.var_downloads else "RC-DLX-001", flow.var_dlx),
            ("RC-DLX-004", flow.temp_dlx),
            ("RC-DLX-002", flow.windows_dlx),
        ):
            for number, raw in matches:
                self.ctx.emit(
                    rule,
                    path,
                    doc.line(key, number - 1),
                    "Workflow executes a download",
                    evidence=raw,
                )
        if flavor == "bash" and _WIN_TOOL_HINT.search(run):
            masked = _EXPR.sub("EXPRESSION", run)
            for wflavor in ("batch", "powershell"):
                wflow = analyze_shell(masked, flavor=wflavor)
                for number, raw in wflow.windows_dlx:
                    self.ctx.emit(
                        "RC-DLX-002",
                        path,
                        doc.line(key, number - 1),
                        "Workflow executes a Windows download command",
                        evidence=raw,
                    )
        for offset, raw in enumerate(run.splitlines()):
            if raw.lstrip().startswith("#"):
                continue
            line = doc.line(key, offset)

            if _INLINE_RESP_EXEC.search(raw):
                self.ctx.emit(
                    "RC-DLX-003",
                    path,
                    line,
                    "Workflow executes the response of a remote HTTP request",
                    evidence=raw,
                )

            def report(rule: str, message: str, line: int = line, raw: str = raw) -> None:
                self.ctx.emit("RC-AUTO-" + rule, path, line, message, evidence=raw)

            if _encoded(raw):
                report("061", "Encoded command in workflow")
            refs = _refs(raw)
            direct = any(_UNTRUSTED.fullmatch(r) for r in refs)
            if direct:
                report("062", "Event text interpolated into shell source")
            variables = any("env." + m[1].lower() in known for m in _VAR.finditer(raw))
            if refs & known or (
                variables
                and (
                    _PIPE_SHELL.search(raw)
                    or any("env." + m[1].lower() in known for m in _UNSAFE.finditer(raw))
                )
            ):
                report("063", "Untrusted value used as command source")
            event_file = "GITHUB_EVENT_PATH" in raw and "jq " in raw
            dirty = direct or bool(refs & known or variables) or event_file
            assignment = re.search(r"\b([\w-]+)(?:=|<<)", raw)
            for write in _REDIRECT.finditer(raw):
                dest = write[1].strip("${}").lower().removeprefix("env:")
                if dest in {"github_env", "github_path", "github_output"}:
                    if dirty:
                        report("065", f"Untrusted data written to {dest.upper()}")
                    if assignment and assignment.end() <= write.start():
                        name = assignment[1].lower()
                        if dest == "github_env":
                            if dirty:
                                self.exported.add("env." + name)
                            else:
                                self.exported.discard("env." + name)
                        elif dest == "github_output" and dirty:
                            outputs.add(name)
                else:
                    file = posixpath.normpath(write[1])
                    if dirty:
                        self.files.add(file)
                    elif ">>" not in raw:
                        self.files.discard(file)
            for filename in executed.get(offset + 1, []):
                if filename in self.files:
                    report("064", "Workflow executes a file containing event data")
                if not safe and any(
                    filename.startswith(folder + "/")
                    or (folder == "." and not filename.startswith(("/", "../", "$")))
                    for folder in self.artifacts
                ):
                    report("067", "Privileged job executes a downloaded artifact")
        return outputs


class WorkflowAnalyzer:
    name = "workflows"

    def analyze(self, ctx: AnalyzerContext) -> None:
        for rec in ctx.index.by_lang.get("yaml", []):
            if ctx.index.out_of_time():
                break
            if not re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", rec.lower_path):
                continue
            ctx.add_surface("github-actions", "ci", rec.path, "GitHub Actions workflow")
            doc = _read(ctx, rec)
            data = doc.data
            trigger = data.get("on", data.get(True))
            events = trigger if isinstance(trigger, (dict, list)) else [trigger]
            jobs = _mapping(data.get("jobs"))
            graph: TopologicalSorter[str] = TopologicalSorter()
            for name, job in jobs.items():
                needs = _mapping(job).get("needs", [])
                deps = needs if isinstance(needs, list) else [needs]
                graph.add(name, *(dep for dep in deps if isinstance(dep, str)))
            try:
                order = list(graph.static_order())
            except CycleError:
                rec.note(CoverageStatus.PARTIAL, "Cyclic job dependencies")
                order = list(jobs)
            outputs: set[str] = set()
            global_env = _env(data.get("env"))
            for name in order:
                job = _mapping(jobs.get(name))
                perms = job.get("permissions", data.get("permissions"))
                write = perms == "write-all" or "write" in _mapping(perms).values()
                state = _Job(ctx, "pull_request_target" in events, "workflow_run" in events, write)
                env = _env(job.get("env"))
                known = _scope(_scope(outputs, global_env), env)
                base = f"jobs.{name}"
                if "uses" in job:
                    # A reusable workflow can also be referenced at job level.
                    state.action_ref(str(job["uses"]), rec.path, doc.line(base + ".uses"))
                state.steps(
                    doc,
                    base,
                    job.get("steps"),
                    global_env | env,
                    known,
                    "same_repository" in guard_facts(job.get("if")),
                )
                for out, value in _env(job.get("outputs")).items():
                    if _tainted(_refs(value), known):
                        outputs.add(f"needs.{name}.outputs.{out}".lower())
