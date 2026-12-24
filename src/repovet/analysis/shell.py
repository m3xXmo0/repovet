"""Multi-line shell data flow for Bash/sh, Windows batch and PowerShell scripts.

Tracks variable bindings (``DROP=/tmp/x``, ``set DROP=%TEMP%\\x.exe``, ``$p = "..."``)
and substitutes them into later commands, then records downloads to files, ``chmod +x``,
executions and the download-and-execute shapes on ``ShellFlow``:

* ``direct_dlx``  download piped into an interpreter, ``bash <(curl ..)``, ``sh <<< "$(curl ..)"``
* ``var_dlx``     download captured as a string (variable or ``$(..)``/backticks) and run
                  through ``-c``/``eval``/a pipe
* ``temp_dlx``    file downloaded into a temp dir and made executable or started
* ``windows_dlx`` certutil/bitsadmin/mshta/regsvr32 downloads and PowerShell/batch
                  download-and-execute

Bash is parsed with tree-sitter-bash (comments and heredoc bodies are not commands);
batch and PowerShell use small quote-aware tokenizers. Nothing is ever executed.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field, replace
from typing import Any

from repovet.analysis.ir import ShellCmd, ShellFlow
from repovet.analysis.treesitter import node_line, node_text, parse_tree

_RAW_KEEP = 300
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "busybox", "mksh"})
_INTERPRETERS = _SHELLS | {
    "python", "python2", "python3", "perl", "ruby", "node", "php", "pwsh", "powershell",
    "lua", "deno", "bun", "osascript", "tclsh",
}  # fmt: skip
_WRAPPERS = frozenset(
    {"sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "setsid", "builtin",
     "stdbuf", "timeout", "xargs", "su"}
)  # fmt: skip
_DOWNLOADERS = frozenset({"curl", "wget", "fetch", "aria2c"})
_CODE_FLAGS = frozenset({"-c", "-e", "-E", "--eval", "-command", "-Command", "-r"})
_CURL_VALUE_SHORT = set("HdAXuebcFmxwTKrEyYzCPQt")
_WGET_VALUE_SHORT = set("oaPeUTtwQlARDIXi")
# Path prefixes only (matched against script text); nothing here creates files.
_TEMP_PREFIXES = (
    "/tmp/", "/var/tmp/", "/dev/shm/", "$tmpdir", "${tmpdir}", "$tmp/", "${tmp}", "$temp",  # noqa: S108
    "${temp}", "%temp%", "%tmp%", "$env:temp", "$env:tmp", "${env:temp}", "c:\\windows\\temp",
    "c:/windows/temp", "%localappdata%\\temp", "/private/tmp/",
)  # fmt: skip
_URL = re.compile(r"(?:https?|ftp)://[^\s'\"`)<>|;]+", re.IGNORECASE)
_MKTEMP = "/tmp/mktemp.XXXXXX"  # noqa: S108 - placeholder for $(mktemp), never created


def _base(cmd: str) -> str:
    name = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.removesuffix(".exe")


def _norm_path(path: str) -> str:
    p = path.strip().strip("\"'")
    while p.startswith(("./", ".\\")):
        p = p[2:]
    return p.lower() if ("\\" in p or "%" in p or "$env:" in p.lower()) else p


def is_temp_path(path: str) -> bool:
    low = path.strip().strip("\"'").lower()
    return low.startswith(_TEMP_PREFIXES) or "\\appdata\\local\\temp\\" in low


def _clean_raw(text: str) -> str:
    raw = re.sub(r"[\\^`][ \t]*\r?\n[ \t]*", " ", text.strip())
    return raw if len(raw) <= _RAW_KEEP else raw[:_RAW_KEEP] + "..."


def parse_download(argv: list[str]) -> tuple[str, str | None] | None:
    """For curl/wget/fetch/aria2c argv: ``(url, output_file)``; output ``None`` = stdout."""
    if not argv or _base(argv[0]) not in _DOWNLOADERS:
        return None
    tool = _base(argv[0])
    url: str | None = None
    out: str | None = None
    remote_name = tool in {"wget", "aria2c"}
    value_short = _CURL_VALUE_SHORT if tool == "curl" else _WGET_VALUE_SHORT
    i = 1
    while i < len(argv):
        arg = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if arg.startswith("--"):
            key, eq, val = arg.partition("=")
            if key in {"--output", "--output-document", "--out"}:
                out = val if eq else nxt
                i += 0 if eq else 1
            elif key == "--remote-name":
                remote_name = True
            elif not eq and key in {"--header", "--data", "--user-agent", "--request",
                                    "--user", "--referer", "--max-time", "--retry"}:  # fmt: skip
                i += 1
        elif arg.startswith("-") and len(arg) > 1:
            for j, ch in enumerate(arg[1:], start=2):
                rest = arg[j:]
                if (tool == "curl" and ch == "o") or (tool != "curl" and ch == "O"):
                    out = rest if rest else nxt
                    i += 0 if rest else 1
                    break
                if tool == "curl" and ch == "O":
                    remote_name = True
                elif ch in value_short:
                    i += 0 if rest else 1
                    break
        elif url is None:
            url = arg
        i += 1
    if url is None:
        return None
    if out == "-":
        return url, None
    if out is None and remote_name:
        out = url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1] or None
    return url, out


def _unwrap(argv: list[str]) -> list[str]:
    """Drop sudo/env/nohup/... wrappers (and their flags/assignments)."""
    i = 0
    while i < len(argv) and _base(argv[i]) in _WRAPPERS:
        i += 1
        while i < len(argv) and (
            argv[i].startswith("-") or re.fullmatch(r"\w+=.*|\d+[smhd]?", argv[i])
        ):
            i += 1
    return argv[i:]


def _reads_stdin(argv: list[str]) -> bool:
    """Interpreter reading its program from stdin (``sh``, ``bash -s -- x``, ``python3 -``)."""
    for arg in argv[1:]:
        if arg == "--":
            return True
        if arg == "-":
            return True
        if arg in _CODE_FLAGS:
            return False
        if not arg.startswith("-"):
            return False
    return True


def _exec_mode(mode: str) -> bool:
    if re.fullmatch(r"[ugoa]*\+[rwxXst]*x[rwxXst]*", mode):
        return True
    return bool(re.fullmatch(r"0?[0-7]{3,4}", mode)) and any(int(c) % 2 for c in mode[-3:])


@dataclass
class _Builder:
    flavor: str
    commands: list[ShellCmd] = field(default_factory=list)
    downloads: dict[str, tuple[int, str]] = field(default_factory=dict)
    chmod_exec: dict[str, int] = field(default_factory=dict)
    executed: list[tuple[int, str, str]] = field(default_factory=list)
    var_downloads: dict[str, tuple[int, str]] = field(default_factory=dict)
    direct: list[tuple[int, str]] = field(default_factory=list)
    windows: list[tuple[int, str]] = field(default_factory=list)
    var: list[tuple[int, str]] = field(default_factory=list)

    def download(self, url: str, out: str | None, line: int) -> None:
        if out:
            self.downloads[_norm_path(out)] = (line, url)

    def freeze(self) -> ShellFlow:
        temp: list[tuple[int, str]] = []
        done: set[str] = set()
        win_lines = {ln for ln, _ in self.windows}
        for line, path, raw in self.executed:
            key = _norm_path(path)
            got = self.downloads.get(key)
            if got is None:
                continue
            if is_temp_path(path):
                temp.append((line, raw))
                done.add(key)
            if self.flavor != "bash" and got[0] not in win_lines:
                self.windows.append((line, raw))
        for key, line in self.chmod_exec.items():
            if key in self.downloads and key not in done and is_temp_path(key):
                temp.append((line, f"chmod +x {key}"))
        return ShellFlow(
            commands=tuple(self.commands),
            downloads=dict(self.downloads),
            chmod_exec=dict(self.chmod_exec),
            executed_paths=tuple(self.executed),
            var_downloads=dict(self.var_downloads),
            direct_dlx=tuple(dict.fromkeys(self.direct)),
            windows_dlx=tuple(dict.fromkeys(self.windows)),
            temp_dlx=tuple(dict.fromkeys(sorted(temp))),
            var_dlx=tuple(dict.fromkeys(self.var)),
        )


# --- Bash (tree-sitter) --------------------------------------------------------------


@dataclass
class _Word:
    text: str
    dl: str | None = None  # URL of a download whose output this word captures
    taint: tuple[str, ...] = ()  # download URLs reaching this word through variables
    procsub: bool = False


@dataclass
class _Cmd:
    argv: list[str]
    words: list[_Word]
    raw: str
    line: int
    download: tuple[str, str | None] | None
    index: int  # position of the recorded ShellCmd in _Builder.commands


class _Bash:
    def __init__(self, b: _Builder, src: bytes) -> None:
        self.b = b
        self.src = src
        self.env: dict[str, str] = {}
        self.tainted: dict[str, str] = {}

    def text(self, node: Any) -> str:
        return node_text(node, self.src)

    def visit(self, node: Any, depth: int = 0) -> list[_Cmd]:
        """Process statements under ``node`` in order; returns the commands seen."""
        kind = node.type
        if kind in {"comment", "heredoc_body", "heredoc_start", "heredoc_end"} or depth > 200:
            return []
        if kind == "variable_assignment":
            return self.assign(node)
        if kind == "declaration_command":
            out: list[_Cmd] = []
            for child in node.named_children:
                if child.type == "variable_assignment":
                    out.extend(self.assign(child))
            return out
        if kind in {"command", "redirected_statement"}:
            return self.command(node)
        if kind == "pipeline":
            return self.pipeline(node)
        cmds: list[_Cmd] = []
        for child in node.named_children:
            cmds.extend(self.visit(child, depth + 1))
        return cmds

    def assign(self, node: Any) -> list[_Cmd]:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None:
            return []
        var = self.text(name)
        cmds: list[_Cmd] = []
        word = self.word(value, cmds) if value is not None else _Word("")
        self.env[var] = word.text
        if word.dl is not None:
            self.b.var_downloads[var] = (node_line(node), word.dl)
            self.tainted[var] = word.dl
        elif word.taint:
            self.tainted[var] = word.taint[0]
        else:
            self.tainted.pop(var, None)
        return cmds

    def word(self, node: Any, sink: list[_Cmd] | None = None) -> _Word:
        """Render a word with variables substituted; commands inside ``$(..)`` are
        processed once and appended to ``sink``."""
        kind = node.type
        if kind in {"word", "number", "command_name"}:
            if kind == "command_name" and node.named_children:
                return self.word(node.named_children[0], sink)
            return _Word(re.sub(r"\\(.)", r"\1", self.text(node)))
        if kind == "raw_string":
            return _Word(self.text(node)[1:-1])
        if kind == "ansi_c_string":
            return _Word(self.text(node)[2:-1])
        if kind in {"simple_expansion", "expansion"}:
            var_node = next(
                (c for c in node.named_children
                 if c.type in {"variable_name", "special_variable_name"}), None
            )  # fmt: skip
            if var_node is None:
                return _Word(self.text(node))
            var = self.text(var_node)
            taint: tuple[str, ...] = (self.tainted[var],) if var in self.tainted else ()
            return _Word(self.env.get(var, self.text(node)), taint=taint)
        if kind in {"command_substitution", "process_substitution"}:
            inner: list[_Cmd] = []
            for child in node.named_children:
                inner.extend(self.visit(child))
            if sink is not None:
                sink.extend(inner)
            dl = next((c.download[0] for c in inner if c.download and c.download[1] is None), None)
            mktemp = any(c.words and _base(c.words[0].text) == "mktemp" for c in inner)
            text = _MKTEMP if mktemp and dl is None else self.text(node)
            return _Word(text, dl=dl, procsub=kind == "process_substitution")
        if kind in {"string", "concatenation", "translated_string"}:
            parts = [self.word(c, sink) for c in node.named_children]
            if kind == "string" and not parts:
                return _Word("")
            text = "".join(p.text for p in parts) if parts else self.text(node)
            dl = next((p.dl for p in parts if p.dl), None)
            taint = tuple(t for p in parts for t in p.taint)
            return _Word(text, dl=dl, taint=taint)
        if kind == "string_content":
            return _Word(self.text(node))
        return _Word(self.text(node))

    def command(self, node: Any) -> list[_Cmd]:
        nested: list[_Cmd] = []
        redirects: list[Any] = []
        body = node
        if node.type == "redirected_statement":
            redirects = node.children_by_field_name("redirect")
            inner = node.child_by_field_name("body")
            if inner is None or inner.type != "command":
                if inner is not None:
                    nested.extend(self.visit(inner))
                for r in redirects:
                    nested.extend(self.visit(r))
                return nested
            body = inner
        words: list[_Word] = []
        prefix_env: dict[str, str] = {}
        for i, child in enumerate(body.children):
            fname = body.field_name_for_child(i)
            if fname in {"name", "argument"}:
                words.append(self.word(child, nested))
            elif fname == "redirect":
                redirects.append(child)
            elif child.type == "variable_assignment":
                name, value = child.child_by_field_name("name"), child.child_by_field_name("value")
                if name is not None:
                    val = self.word(value, nested).text if value is not None else ""
                    prefix_env[self.text(name)] = val
        line = node_line(node)
        raw = _clean_raw(self.text(node))
        argv = [w.text for w in words]
        stdout_to: str | None = None
        herestring: _Word | None = None
        for r in redirects:
            if r.type == "herestring_redirect" and r.named_children:
                herestring = self.word(r.named_children[-1], nested)
            elif r.type == "file_redirect":
                desc = r.child_by_field_name("descriptor")
                dest = r.child_by_field_name("destination")
                op = next((self.text(c) for c in r.children if not c.is_named), "")
                if (
                    dest is not None
                    and op in {">", ">>", "&>", ">|"}
                    and (desc is None or self.text(desc) == "1")
                ):
                    stdout_to = self.word(dest, nested).text
        u_words = words[len(words) - len(_unwrap(argv)) :] if words else []
        u = [w.text for w in u_words]
        download = parse_download(u)
        if download is not None and download[1] is None and stdout_to:
            download = (download[0], stdout_to)
        taint = tuple(dict.fromkeys(t for w in words for t in w.taint))
        self.b.commands.append(
            ShellCmd(tuple(argv), raw, line, prefix_env, None, stdout_to, bool(taint), taint)
        )
        cmd = _Cmd(argv, u_words, raw, line, download, len(self.b.commands) - 1)
        self.semantics(cmd, herestring)
        return [*nested, cmd]

    def semantics(self, cmd: _Cmd, herestring: _Word | None) -> None:
        b, words, line, raw = self.b, cmd.words, cmd.line, cmd.raw
        if cmd.download is not None:
            b.download(cmd.download[0], cmd.download[1], line)
        if not words:
            return
        exe = _base(words[0].text)
        args = words[1:]
        if words[0].dl:  # $(curl ...) used as the command itself
            b.direct.append((line, raw))
        if exe == "chmod" and args and _exec_mode(args[0].text):
            for a in args[1:]:
                if not a.text.startswith("-"):
                    b.chmod_exec[_norm_path(a.text)] = line
            return
        if exe == "eval":
            if any(a.dl for a in args) or any(a.taint for a in args):
                b.var.append((line, raw))
            return
        if exe in {"source", "."} and args:
            if args[0].procsub and args[0].dl:
                b.direct.append((line, raw))
            elif args[0].taint:
                b.var.append((line, raw))
            else:
                b.executed.append((line, args[0].text, raw))
            return
        first = words[0].text
        if "/" in first or first.startswith((".", "$", "~")):
            b.executed.append((line, first, raw))
        if exe not in _INTERPRETERS:
            return
        if herestring is not None:
            if herestring.dl:
                b.direct.append((line, raw))
            elif herestring.taint:
                b.var.append((line, raw))
        for i, a in enumerate(args):
            if a.procsub and a.dl:
                b.direct.append((line, raw))
            elif a.text in _CODE_FLAGS and i + 1 < len(args):
                code = args[i + 1]
                if code.dl or code.taint:
                    b.var.append((line, raw))
                break
            elif not a.text.startswith("-"):
                b.executed.append((line, a.text, raw))
                break

    def pipeline(self, node: Any) -> list[_Cmd]:
        stages: list[_Cmd | None] = []
        seen: list[_Cmd] = []
        for child in node.named_children:
            cmds = self.visit(child)
            seen.extend(cmds)
            # The stage's own command is the last one processed for that child.
            stages.append(cmds[-1] if cmds and child.type != "comment" else None)
        feeding: str | None = None  # "dl" or "var"
        for i, cmd in enumerate(stages):
            if cmd is None or not cmd.words:
                continue
            prev = stages[i - 1] if i else None
            if prev is not None:
                rec = self.b.commands[prev.index]
                self.b.commands[prev.index] = replace(rec, piped_to=cmd.words[0].text)
            exe = _base(cmd.words[0].text)
            if feeding and exe in _INTERPRETERS and _reads_stdin([w.text for w in cmd.words]):
                (self.b.direct if feeding == "dl" else self.b.var).append(
                    (node_line(node), _clean_raw(self.text(node)))
                )
                return seen
            if cmd.download is not None and cmd.download[1] is None:
                feeding = "dl"
            elif exe in {"echo", "printf", "cat"} and any(w.taint or w.dl for w in cmd.words):
                feeding = "var" if not any(w.dl for w in cmd.words) else "dl"
        return seen


# --- Batch ---------------------------------------------------------------------------


def _split_outside_quotes(text: str, seps: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    buf: list[str] = []
    quote = ""
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            buf.append(ch)
            i += 1
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        sep = next((s for s in seps if text.startswith(s, i)), None) if depth == 0 else None
        if sep is not None:
            out.append("".join(buf))
            buf = []
            i += len(sep)
            continue
        buf.append(ch)
        i += 1
    out.append("".join(buf))
    return [s.strip() for s in out if s.strip()]


def _tokens(text: str) -> list[tuple[str, bool]]:
    """Whitespace tokens with quotes removed; flag says whether the token was quoted."""
    return [
        (m.group(1) if m.group(1) is not None else m.group(2), m.group(1) is not None)
        for m in re.finditer(r'"([^"]*)"?|(\S+)', text)
    ]


def _logical_lines(text: str, cont: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    pending: list[str] = []
    start = 1
    for number, line in enumerate(text.splitlines(), start=1):
        if not pending:
            start = number
        stripped = line.rstrip()
        if stripped.endswith(cont) and not stripped.endswith(cont * 2):
            pending.append(stripped[:-1])
            continue
        pending.append(line)
        out.append((start, " ".join(p.strip() for p in pending)))
        pending = []
    if pending:
        out.append((start, " ".join(p.strip() for p in pending)))
    return out


class _Batch:
    def __init__(self, b: _Builder) -> None:
        self.b = b
        self.env: dict[str, str] = {}

    def subst(self, text: str) -> str:
        def repl(m: re.Match[str]) -> str:
            return self.env.get(m.group(1).lower(), m.group(0))

        return re.sub(r"[%!]([A-Za-z_][\w]*)[%!]", repl, text)

    def run(self, text: str) -> None:
        for line, logical in _logical_lines(text, "^"):
            self.line(logical.strip().lstrip("@"), line)

    def line(self, stmt: str, line: int) -> None:
        low = stmt.lower()
        if not stmt or low == "rem" or low.startswith(("rem ", "rem\t", "::", ":")):
            return
        stages = _split_outside_quotes(stmt, ("&&", "||", "&"))
        for stage in stages:
            pipe = _split_outside_quotes(stage, ("|",))
            for part in pipe:
                self.command(part, line)

    def command(self, part: str, line: int) -> None:
        part = part.strip().lstrip("@").strip("()").strip()
        set_m = re.match(r'(?i)set\s+"?([A-Za-z_][\w]*)=([^"]*)"?\s*$', part)
        if set_m:
            self.env[set_m.group(1).lower()] = self.subst(set_m.group(2)).strip()
            return
        resolved = self.subst(part)
        toks = _tokens(resolved)
        if not toks:
            return
        argv = [t for t, _ in toks]
        raw = _clean_raw(resolved)
        b = self.b
        b.commands.append(ShellCmd(tuple(argv), raw, line))
        exe = _base(argv[0])
        low_args = [a.lower() for a in argv[1:]]
        urls = [a for a in argv if _URL.match(a)]
        if exe == "certutil" and urls and any(a.lstrip("-/") == "urlcache" for a in low_args):
            b.windows.append((line, raw))
            after = argv[argv.index(urls[0]) + 1 :]
            b.download(urls[0], after[-1] if after else None, line)
        elif exe == "bitsadmin" and urls and any(a in {"/transfer", "/addfile"} for a in low_args):
            b.windows.append((line, raw))
            after = argv[argv.index(urls[-1]) + 1 :]
            b.download(urls[-1], after[0] if after else None, line)
        elif (exe in {"mshta", "rundll32"} and (urls or "javascript:" in resolved.lower())) or (
            exe == "regsvr32" and re.search(r"(?i)/i:\s*(?:https?|ftp)://", resolved)
        ):
            b.windows.append((line, raw))
        elif exe in _DOWNLOADERS:
            got = parse_download(argv)
            if got is not None:
                b.download(got[0], got[1], line)
        elif exe in {"powershell", "pwsh"}:
            _PowerShell(b).nested(argv[1:], line)
        elif exe == "cmd":
            idx = next((i for i, a in enumerate(low_args) if a in {"/c", "/k"}), None)
            if idx is not None:
                self.line(" ".join(argv[idx + 2 :]), line)
        elif exe == "start":
            rest = toks[1:]
            if rest and rest[0][1]:  # quoted window title
                rest = rest[1:]
            rest = [t for t in rest if not t[0].startswith("/")]
            if rest:
                b.executed.append((line, rest[0][0], raw))
        elif exe == "call" and len(argv) > 1:
            b.executed.append((line, argv[1], raw))
        elif re.search(r"(?i)\.(exe|bat|cmd|com|scr|ps1|vbs|js)$", argv[0]) or "\\" in argv[0]:
            b.executed.append((line, argv[0], raw))


# --- PowerShell ----------------------------------------------------------------------

_PS_DOWNLOAD = re.compile(
    r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|wget|curl)\b"
    r"|\.download(?:string|file|data)\s*\(|net\.webclient"
)
_PS_DOWNLOAD_FILE = re.compile(r"(?i)\.downloadfile\s*\(\s*\S+?\s*,\s*(\"[^\"]+\"|'[^']+'|[^)\s]+)")
_PS_IEX = re.compile(r"(?i)(?:^|[\s(;|&])(?:iex|invoke-expression)\b")
_PS_START = re.compile(
    r"(?i)^(?:start-process|saps|start|invoke-item|ii|&|\.)\s+(?:-filepath\s+)?(\S+)"
)


class _PowerShell:
    def __init__(self, b: _Builder) -> None:
        self.b = b
        self.env: dict[str, str] = {}
        self.tainted: dict[str, str] = {}

    def subst(self, text: str) -> str:
        def repl(m: re.Match[str]) -> str:
            return self.env.get(m.group(1).lower(), m.group(0))

        return re.sub(r"\$\{?((?:env:)?[A-Za-z_]\w*)\}?", repl, text)

    def run(self, text: str) -> None:
        text = re.sub(r"<#.*?#>", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
        for line, logical in _logical_lines(text, "`"):
            body = logical.strip()
            if not body or body.startswith("#"):
                continue
            for stmt in _split_outside_quotes(body, (";",)):
                self.statement(stmt, line)

    def nested(self, args: list[str], line: int) -> None:
        """``powershell -c "..."`` / ``-EncodedCommand <base64 UTF-16LE>`` from another shell."""
        for i, arg in enumerate(args):
            low = arg.lower()
            if low in {"-c", "-command", "/c"} and i + 1 < len(args):
                self.statement(" ".join(args[i + 1 :]), line)
                return
            if low in {"-e", "-ec", "-enc", "-encodedcommand"} and i + 1 < len(args):
                try:
                    code = base64.b64decode(args[i + 1], validate=True).decode("utf-16-le")
                except (binascii.Error, ValueError):
                    return
                for stmt in _split_outside_quotes(code, (";", "\n")):
                    self.statement(stmt, line)
                return

    def statement(self, stmt: str, line: int) -> None:
        b = self.b
        assign = re.match(r"(?i)^\$((?:env:)?[A-Za-z_]\w*)\s*=\s*(.+)$", stmt)
        if assign:
            var, value = assign.group(1).lower(), assign.group(2).strip()
            if _PS_DOWNLOAD.search(value):
                url = _URL.search(self.subst(value))
                b.var_downloads[var] = (line, url.group(0) if url else value[:120])
                self.tainted[var] = url.group(0) if url else value[:120]
                self.download_to_file(self.subst(value), line)
                return
            self.tainted.pop(var, None)
            self.env[var] = self.subst(value).strip("\"'")
            return
        resolved = self.subst(stmt)
        raw = _clean_raw(resolved)
        b.commands.append(ShellCmd(tuple(t for t, _ in _tokens(resolved)), raw, line))
        stages = _split_outside_quotes(stmt, ("|",))
        has_dl = bool(_PS_DOWNLOAD.search(stmt))
        uses_taint = any(re.search(rf"(?i)\$\{{?{re.escape(v)}\b", stmt) for v in self.tainted)
        if _PS_IEX.search(stmt) and (has_dl or uses_taint):
            b.windows.append((line, raw))
            if uses_taint and not has_dl:
                b.var.append((line, raw))
        elif len(stages) > 1 and has_dl:
            if any(re.match(r"(?i)(?:iex|invoke-expression|powershell|pwsh)\b", s)
                   for s in stages[1:]):  # fmt: skip
                b.windows.append((line, raw))
        self.download_to_file(resolved, line)
        start = _PS_START.match(resolved.strip())
        if start:
            b.executed.append((line, start.group(1).strip("\"'"), raw))
        elif re.match(r"(?i)^[\"']?(?:\.\\|[a-z]:\\|%|\$env:)\S*\.(?:exe|bat|cmd|ps1)", resolved):
            b.executed.append((line, _tokens(resolved)[0][0], raw))

    def download_to_file(self, text: str, line: int) -> None:
        url = _URL.search(text)
        if url is None:
            return
        out = re.search(r"(?i)-(?:outfile|destination|o)\s+(\"[^\"]+\"|'[^']+'|\S+)", text)
        if out is None:
            out = _PS_DOWNLOAD_FILE.search(text)
        if out is not None:
            self.b.download(url.group(0), out.group(1).strip("\"'"), line)


def analyze_shell(text: str, *, flavor: str = "bash") -> ShellFlow:
    """Data flow of one script; ``flavor`` is ``bash`` (also sh/zsh), ``batch`` or
    ``powershell``."""
    builder = _Builder(flavor)
    text = text.replace("\r\n", "\n")
    if flavor == "batch":
        _Batch(builder).run(text)
    elif flavor == "powershell":
        _PowerShell(builder).run(text)
    else:
        tree = parse_tree("bash", text.encode("utf-8", "replace"))
        if tree is not None:
            src = text.encode("utf-8", "replace")
            _Bash(builder, src).visit(tree.root_node)
    return builder.freeze()
