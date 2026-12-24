"""Repository install, editor, Git and build surfaces. All inspection is static."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from typing import Any

from repovet.analysis.code import extract_code_facts
from repovet.analysis.ir import AnalyzerContext, FileRecord
from repovet.analysis.shell import analyze_shell
from repovet.analysis.structured import (
    parse_git_config_resolved,
    parse_jsonc,
    parse_toml,
    parse_xml_safe,
    parse_yaml_with_lines,
)
from repovet.models import CoverageStatus
from repovet.surfaces.chains import launch_command, record_command, starts_script

_DOWNLOAD = re.compile(
    r"\b(?:curl|wget|fetch|certutil|bitsadmin|iwr|irm|invoke-webrequest|invoke-restmethod"
    r"|download(?:file|string|data)|urlopen|webclient|start-bitstransfer|https?\.get)\b",
    re.I,
)
_DECODE = re.compile(
    r"\b(?:base64|b64decode|frombase64string|atob)\b|-(?:enc|encodedcommand)\b", re.I
)
_EXEC = re.compile(
    r"\b(?:eval|exec|execsync|iex|invoke-expression|child_process|shell_exec)\b"
    r"|\b(?:python3?|node|php|ruby|bash|sh)\s+-(?:c|e|r)\b",
    re.I,
)
_INSTALL = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall"}
_BUILD = {"prepare", "prepack", "prepublishOnly"}
_COMPOSER = {
    "pre-install-cmd",
    "post-install-cmd",
    "pre-update-cmd",
    "post-update-cmd",
    "pre-autoload-dump",
    "post-autoload-dump",
    "post-create-project-cmd",
    "post-root-package-install",
    "pre-package-install",
    "post-package-install",
}
_BACKENDS = {
    "setuptools.build_meta",
    "setuptools.build_meta:__legacy__",
    "hatchling.build",
    "flit_core.buildapi",
    "flit.buildapi",
    "poetry.core.masonry.api",
    "poetry.masonry.api",
    "pdm.backend",
    "pdm.pep517.api",
    "maturin",
    "scikit_build_core.build",
    "mesonpy",
    "setuptools_scm.build_meta",
    "setuptools_scm",
    "sipbuild.api",
    "pbr.build",
    "whey",
    "enscons.api",
    "uv_build",
}
_TOOL = re.compile(
    r"interpreter|shell|terminal\.integrated\.profiles|(?:path|executable|binary|sdk)$"
    r"|(?:formatter|tool|runtime)\.",
    re.I,
)
_LOCAL = re.compile(r"\$\{workspace(?:Folder|Root)\}|^\.[/\\]", re.I)
_MSBUILD = (".csproj", ".vcxproj", ".vbproj", ".fsproj", ".props", ".targets")
_WINDOWS = (".url", ".scf", ".library-ms", ".searchconnector-ms")
_IDEA = re.compile(
    r"(?:^|/)\.idea/(?:.*/)?(?:(?:runconfigurations|externaltools)/[^/]+"
    r"|watchertasks|workspace)\.xml$"
)
_TOOLS = re.compile(
    r"\b(?:sh|bash|cmd|powershell|pwsh|curl|wget|python3?|node)\b"
    r"|externaltool|beforeruntask|runonstartup",
    re.I,
)


def _mapping(obj: object) -> dict[str, Any]:
    return obj if isinstance(obj, dict) else {}


def _commands(value: object) -> Iterator[str]:
    if isinstance(value, str) and value.strip():
        yield value
    elif isinstance(value, list):
        args = [word for word in value if isinstance(word, str)]
        if args:
            yield " ".join(args)
    elif isinstance(value, dict):
        for item in value.values():
            if isinstance(item, (str, list)):
                yield from _commands(item)


def _danger(command: str) -> bool:
    if not (_DOWNLOAD.search(command) or _DECODE.search(command) or _EXEC.search(command)):
        return False
    if not re.match(r"\s*(?:echo|printf)\b", command):
        return True
    return any(
        cmd.argv
        and cmd.argv[0] not in {"echo", "printf"}
        and (_DOWNLOAD.search(cmd.raw) or _DECODE.search(cmd.raw) or _EXEC.search(cmd.raw))
        for cmd in analyze_shell(command).commands
    )


def _risky_task(command: str) -> bool:
    for cmd in analyze_shell(command).commands:
        if not cmd.argv or cmd.argv[0] in {"echo", "printf"}:
            continue
        text = " ".join(cmd.argv)
        if (
            _DOWNLOAD.search(text)
            or _DECODE.search(text)
            or re.search(
                r"https?://|\b(?:powershell|pwsh|nc|netcat|ssh|scp|iex|invoke-expression)\b"
                r"|\bpython(?:3(?:\.\d+)?)?\s+-c\b",
                text,
                re.I,
            )
        ):
            return True
    return False


def _dlx(command: str) -> bool:
    flow = analyze_shell(command)
    return bool(
        flow.direct_dlx
        or flow.var_dlx
        or flow.temp_dlx
        or flow.windows_dlx
        or any(path.removeprefix("./") in flow.downloads for _, path, _ in flow.executed_paths)
    )


class _Scan:
    def __init__(self, ctx: AnalyzerContext, rec: FileRecord):
        self.ctx = ctx
        self.rec = rec
        self.path = rec.path
        self.name = rec.name.lower()
        self.lower = "/" + rec.lower_path

    def line(self, key: str) -> int:
        return next((n for n, s in enumerate(self.rec.lines(), 1) if key in s), 1)

    def report(self, code: str, line: int, detail: str) -> None:
        rule = "RC-AUTO-" + code
        self.ctx.emit(rule, self.path, line, detail, evidence=self.rec.line_text(line))

    def inventory(self, surface: str, scenario: str, detail: str) -> None:
        self.ctx.add_surface(surface, scenario, self.path, detail)

    def package(self, data: dict[str, Any]) -> None:
        composer = self.name == "composer.json"
        for key, value in _mapping(data.get("scripts")).items():
            if key not in (_COMPOSER if composer else _INSTALL | _BUILD) or not value:
                continue
            line = self.line(f'"{key}"')
            code = "080" if composer else "002" if key in _BUILD else "001"
            self.inventory(
                "composer" if composer else "npm", "build" if code == "002" else "install", key
            )
            preview = (
                value
                if isinstance(value, str)
                else ", ".join(str(v) for v in value if isinstance(v, str))
            )[:120]
            detail = f"Lifecycle hook {key}: {preview}" if preview else f"Lifecycle hook {key}"
            self.report(code, line, detail)
            for command in value if isinstance(value, list) else [value]:
                if isinstance(command, str):
                    record_command(self.ctx, self.rec, line, command)
                    if _danger(command):
                        self.report(
                            "081" if composer else "003", line, f"{key} runs a risky command"
                        )

    def setup(self) -> None:
        self.inventory("python-setup", "install", "setup.py")
        for call in extract_code_facts(self.rec)[1]:
            name = call.callee.removeprefix("builtins.")
            if name.split(".")[-1] == "setup" and "cmdclass" in call.kwargs:
                self.report("012", call.line, "setup overrides cmdclass")
            if name.startswith(
                ("subprocess.", "urllib.", "requests.", "http.client.", "socket.")
            ) or name in {
                "os.system",
                "os.popen",
                "eval",
                "exec",
                "base64.b64decode",
                "__import__",
            }:
                self.report("011", call.line, f"Installation calls {name}")
                record_command(self.ctx, self.rec, call.line, launch_command(call))

    def toml(self) -> None:
        data = parse_toml(self.rec.text() or "")
        if data is None:
            self.rec.note(CoverageStatus.FAILED, "Invalid TOML")
            return
        if self.name != "pyproject.toml":
            env = _mapping(data.get("env"))
            if data.get("hooks") or _mapping(env.get("_")).get("source"):
                self.report("042", self.line("hooks"), "mise hooks or sourced environment")
            return
        build = _mapping(data.get("build-system"))
        if "backend-path" in build:
            self.report("014", self.line("backend-path"), "Build backend loaded from repository")
        backend = build.get("build-backend")
        if isinstance(backend, str) and backend not in _BACKENDS:
            self.report("013", self.line("build-backend"), f"Custom build backend {backend}")
        tool = _mapping(data.get("tool"))
        hatch = _mapping(_mapping(tool.get("hatch")).get("build"))
        pdm = _mapping(tool.get("pdm"))
        setup = _mapping(tool.get("setuptools"))
        metadata = _mapping(tool.get("hatch")).get("metadata")
        targets = [hatch, metadata, *_mapping(hatch.get("targets")).values()]
        if (
            any("custom" in _mapping(_mapping(t).get("hooks")) for t in targets)
            or "custom-hook" in _mapping(pdm.get("build"))
            or "hooks" in pdm
            or any(k.startswith(("pre_", "post_")) for k in _mapping(pdm.get("scripts")))
            or "cmdclass" in setup
            or "hooks" in setup
            or "build" in _mapping(tool.get("poetry"))
        ):
            self.report("015", self.line("tool."), "Packaging configuration defines a build hook")

    def editor(self, data: dict[str, Any]) -> None:
        workspace = self.name.endswith(".code-workspace")
        config = _mapping(data.get("tasks")) if workspace else data
        tasks = config.get("tasks")
        base = posixpath.dirname(self.path)
        if not workspace:
            base = posixpath.dirname(base)
        if isinstance(tasks, list):
            lines = iter(i for i, s in enumerate(self.rec.lines(), 1) if '"runOn"' in s)
            for task in tasks:
                if not isinstance(task, dict) or "runOn" not in _mapping(task.get("runOptions")):
                    continue
                line = next(lines, 1)
                if task["runOptions"]["runOn"] != "folderOpen":
                    continue
                self.inventory("vscode-task", "editor", str(task.get("label", "folderOpen")))
                self.report("020", line, "Task runs on folder open")
                for platform in ("", "windows", "linux", "osx"):
                    if platform and platform not in task:
                        continue
                    config_task = task | _mapping(task.get(platform))
                    words = [config_task.get("command", ""), *_commands(config_task.get("args"))]
                    command = " ".join(str(w) for w in words).strip()
                    record_command(self.ctx, self.rec, line, command, base=base, folder_open=True)
                    if _risky_task(command):
                        self.report("021", line, "Folder-open task uses network or evaluates code")
                    if starts_script(command):
                        self.report("023", line, "Folder-open task launches a repository script")
        if workspace or self.name == "settings.json":
            settings = _mapping(data.get("settings")) if workspace else data
            for key, value in settings.items():
                if _TOOL.search(key) and any(_LOCAL.search(v) for v in _strings(value)):
                    self.report("022", self.line(key), f"{key} points inside workspace")

    def container(self, data: dict[str, Any]) -> None:
        for key in (
            "initializeCommand",
            "onCreateCommand",
            "postCreateCommand",
            "postStartCommand",
            "updateContentCommand",
            "postAttachCommand",
        ):
            for command in _commands(data.get(key)):
                line = self.line(key)
                self.inventory("devcontainer", "editor", key)
                self.report("025" if key == "initializeCommand" else "026", line, key)
                base = posixpath.dirname(self.path)
                if self.name == "devcontainer.json":
                    base = posixpath.dirname(base)
                record_command(self.ctx, self.rec, line, command, base=base)

    def git(self) -> None:
        entries, warnings = parse_git_config_resolved(self.ctx.index, self.path)
        includes: dict[str, int] = {}
        for e in entries:
            if e.section in {"include", "includeif"} and e.key == "path":
                included = self.ctx.index.resolve_relative(e.path, e.value)
                if included:
                    includes[included.path] = includes.get(e.path, e.line)
            key = e.section + "." + e.key
            detail = f"Git configuration sets {key}"
            if e.included_from:
                detail += f" in {e.path}:{e.line} (included from {e.included_from})"
            line = includes.get(e.path, e.line)
            if key == "core.fsmonitor" and e.value.lower() not in {"", "false", "off", "no", "0"}:
                self.report("032", line, detail)
            elif e.value and (
                key
                in {
                    "core.sshcommand",
                    "core.hookspath",
                    "core.pager",
                    "core.editor",
                    "core.askpass",
                    "diff.textconv",
                    "credential.helper",
                    "filter.clean",
                    "filter.smudge",
                }
                or (e.section == "alias" and e.value.startswith("!"))
            ):
                self.report("031", line, detail)
        for warning in warnings:
            match = re.search(r":(\d+):", warning)
            self.report("031", int(match[1]) if match else 1, warning)

    def xml(self) -> None:
        root = parse_xml_safe(self.rec.text() or "")
        if root is None:
            self.rec.note(CoverageStatus.FAILED, "Invalid or unsupported XML")
            return
        for node in root.iter():
            tag = node.tag.split("}")[-1]
            if self.name == "pom.xml":
                if tag == "plugin":
                    for child in node:
                        plugin = (child.text or "").strip()
                        if child.tag.split("}")[-1] == "artifactId" and plugin in {
                            "exec-maven-plugin",
                            "maven-antrun-plugin",
                            "gmavenplus-plugin",
                        }:
                            self.report("092", self.line(plugin), f"Maven runs {plugin}")
                if tag in {"repositories", "pluginRepositories"}:
                    for url in node.iter():
                        value = (url.text or "").strip()
                        if url.tag.split("}")[-1] == "url" and value.lower().startswith("http://"):
                            self.report("092", self.line(value), "Insecure Maven repository")
            elif self.name.endswith(_MSBUILD):
                if tag in {"PreBuildEvent", "PostBuildEvent", "Exec"}:
                    command = node.get("Command", "") + " ".join(node.itertext())
                    if command.strip():
                        line = self.line(tag)
                        self.report("070", line, f"MSBuild {tag}")
                        if _DOWNLOAD.search(command) or _DECODE.search(command):
                            self.report("071", line, "Build command downloads or decodes code")
                if tag == "UsingTask" and any(n.tag.split("}")[-1] == "Code" for n in node.iter()):
                    self.report("072", self.line(tag), "Inline MSBuild task")
            else:
                content = " ".join(
                    (tag, node.text or "", *node.attrib.keys(), *node.attrib.values())
                )
                if match := _TOOLS.search(content):
                    self.report("094", self.line(match[0]), "JetBrains external command or task")
                    break

    def native(self) -> None:
        if self.name == "build.rs":
            self.ctx.add_surface(
                "rust-build", "build", self.path, "build.rs", rule_id="RC-AUTO-082"
            )
            for call in extract_code_facts(self.rec)[1]:
                if re.search(
                    r"(?:^|::)(?:Command::new|TcpStream::connect)$", call.callee
                ) or call.callee.startswith(("reqwest::", "ureq::", "curl::")):
                    self.report("083", call.line, f"Rust build calls {call.callee}")
        elif self.name.endswith(".go"):
            for n, line in enumerate(self.rec.lines(), 1):
                if not line.startswith(("//go:generate ", "//go:generate\t")):
                    continue
                command = line.removeprefix("//go:generate").strip()
                self.inventory("go-generate", "build", command[:100])
                if (
                    _dlx(command)
                    or _danger(command)
                    or re.search(r"\|\s*(?:\w*sh|python3?|node)\b", command)
                ):
                    self.report("093", n, "go:generate invokes a risky command")
        else:
            text = self.rec.text() or ""
            text = re.sub(
                r"#\[(=*)\[.*?\]\1\]", lambda m: "\n" * m[0].count("\n"), text, flags=re.S
            )
            text = re.sub(r'("(?:[^"\\]|\\.)*")|#[^\n]*', lambda m: m[1] or "", text)
            for match in re.finditer(
                r"(?im)^[ \t]*(file|execute_process|fetchcontent_declare)\s*\(([^)]*)\)", text
            ):
                name, args = match[1].lower(), match[2].strip()
                if (
                    (name == "file" and re.match(r"download\b", args, re.I))
                    or (name == "execute_process" and args)
                    or (
                        name == "fetchcontent_declare"
                        and re.search(r"\s(?:url|git_repository)\s", args, re.I)
                    )
                ):
                    self.report("091", text.count("\n", 0, match.start()) + 1, f"CMake {name}")

    def scripts(self) -> None:
        text = self.rec.text() or ""
        if self.name in {"makefile", "gnumakefile", "justfile"}:
            script = re.sub(r"(?m)^[ \t]*[@+-]+", "", text)
            record_command(self.ctx, self.rec, 1, script)
            if _dlx(script):
                self.report("040", self.line("curl"), "Build recipe runs downloaded code")
        elif self.name.startswith("build.gradle"):
            script = "\n".join(s for s in text.splitlines() if not s.strip().startswith("//"))
            execute = re.search(
                r"\b(?:exec|javaexec|commandLine|execute|Exec|ProcessBuilder)\b", script
            )
            if execute:
                self.report("084", self.line(execute[0]), "Gradle starts a process")
                if _DOWNLOAD.search(script) or re.search(r"https?://|\bURL\(", script):
                    self.report("085", self.line(execute[0]), "Gradle downloads and runs code")
        elif self.name == "gradle-wrapper.properties":
            for n, line in enumerate(self.rec.lines(), 1):
                if re.match(r"\s*distributionUrl\s*=", line):
                    url = line.partition("=")[2].strip().replace("\\:", ":")
                    if not re.match(r"https://(?:services|downloads)\.gradle\.org/", url):
                        self.report("086", n, "Unofficial Gradle distribution")
        else:
            if self.name.endswith(".gemspec") and re.search(r"\.extensions\s*(?:<<|=)", text):
                self.report("087", self.line(".extensions"), "Gem builds native extensions")
            if _dlx(text) or (
                (_DOWNLOAD.search(text) or "URI.open" in text)
                and re.search(r"\b(?:system|exec|eval|spawn|sh)\b|\x60", text)
            ):
                self.report("088", self.line("curl"), "Ruby script downloads and runs code")

    def scan(self) -> None:
        name, rec = self.name, self.rec
        if name in {"package.json", "composer.json", ".devcontainer.json"} or (
            self.lower.endswith(
                (
                    "/.vscode/tasks.json",
                    "/.vscode/settings.json",
                    "/.devcontainer/devcontainer.json",
                    ".code-workspace",
                )
            )
        ):
            try:
                data = _mapping(parse_jsonc(rec.text() or ""))
            except ValueError:
                rec.note(CoverageStatus.FAILED, "Invalid JSON configuration")
                return
            if name in {"package.json", "composer.json"}:
                self.package(data)
            elif name.endswith("devcontainer.json"):
                self.container(data)
            else:
                self.editor(data)
        elif name == ".yarnrc.yml":
            try:
                yarn, lines = parse_yaml_with_lines(rec.text() or "")
            except (ValueError, RecursionError, OverflowError):
                rec.note(CoverageStatus.FAILED, "Invalid Yarn configuration")
                return
            for key in ("yarnPath", "plugins"):
                if _mapping(yarn).get(key):
                    self.report("004", lines.get(key, 1), f"Yarn loads {key}")
        elif name == ".pnpmfile.cjs":
            self.report("006", 1, "pnpm hook file")
        elif name == "setup.py":
            self.setup()
        elif name in {"pyproject.toml", "mise.toml", ".mise.toml"}:
            self.toml()
        elif name in {"sitecustomize.py", "usercustomize.py"}:
            self.report("017", 1, "Python startup hook")
        elif name == "config" and (
            self.lower.endswith("/.git/config")
            or self.ctx.index.resolve_relative(self.path, "HEAD")
        ):
            self.git()
        elif re.search(r"/\.git/hooks/[^/]+$", self.lower) and not name.endswith(".sample"):
            self.report("030", 1, "Active Git hook")
            record_command(self.ctx, rec, 1, rec.text() or "", base=self.path.split(".git/")[0])
        elif name == ".envrc":
            self.report("041", 1, "direnv startup file")
        elif name.endswith(_MSBUILD) or name == "pom.xml" or _IDEA.search(self.lower):
            self.xml()
        elif name in {"cmakelists.txt", "build.rs"} or name.endswith((".go", ".cmake")):
            self.native()
        elif (
            name
            in {
                "makefile",
                "gnumakefile",
                "justfile",
                "rakefile",
                "gemfile",
                "gradle-wrapper.properties",
            }
            or name.startswith("build.gradle")
            or name.endswith(".gemspec")
        ):
            self.scripts()
        elif name.endswith(".lnk"):
            self.report("051", 1, "Windows shortcut")
            raw = (rec.raw_bytes() or b"").replace(b"\0", b"")
            if re.search(rb"\\\\|https?://", raw, re.I):
                self.report("050", 1, "Shortcut references a remote target")
        elif name.endswith(".command"):
            self.report("053", 1, "macOS terminal script")
        elif self.lower.endswith(".app/contents/info.plist"):
            self.report("056", 1, "macOS application bundle")
        elif name in {".npmrc", ".gitattributes", "desktop.ini"} or name.endswith(
            (*_WINDOWS, ".pth", ".desktop", ".terminal", ".inetloc", ".webloc", ".fileloc")
        ):
            self.lines()

    def lines(self) -> None:
        for n, raw in enumerate(self.rec.lines(), 1):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if self.name == ".npmrc":
                if re.match(r"(?:script-shell|onload-script|node-options)\s*=\s*\S", line, re.I):
                    self.report("005", n, "npm config changes execution")
            elif self.name == ".gitattributes":
                if re.search(r"\s(?:filter|diff|merge)=\S+", line):
                    self.report("033", n, "Custom Git attribute driver")
            elif self.name.endswith(".pth"):
                if re.match(r"(?:import\s+|exec\s*\()", line):
                    self.report("016", n, "Executable Python path entry")
            elif self.name.endswith(_WINDOWS) or self.name == "desktop.ini":
                if re.search(r"\\\\|file:|smb:|(?:<url>|iconfile\s*=)\s*https?://", line, re.I):
                    self.report("050", n, "Remote Windows shell target")
            elif self.name.endswith(".desktop"):
                if re.match(r"(?:Try)?Exec\s*=", line) and _danger(line.partition("=")[2]):
                    self.report("052", n, "Desktop launcher downloads or decodes code")
            elif self.name.endswith(".terminal"):
                if re.search(r"<key>(?:CommandString|Command)</key>", line):
                    self.report("054", n, "Terminal profile starts a command")
            elif re.search(r"<string>\s*(?!(?:https?|mailto):)[a-z][\w+.-]*:", line, re.I):
                self.report("055", n, "Non-web location file")


def _strings(value: object) -> Iterator[str]:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.values())


class AutorunAnalyzer:
    name = "autorun"

    def analyze(self, ctx: AnalyzerContext) -> None:
        for rec in ctx.index.files:
            if ctx.index.out_of_time():
                break
            _Scan(ctx, rec).scan()
