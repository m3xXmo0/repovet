"""AI Agent, MCP, IDE auto-approve and AI-CLI hijack surface analyzer for repovet v2.

Covers:
* AI agent instruction files (``CLAUDE.md``, ``AGENTS.md``, ``.cursor/rules/**``, etc.)
* Hidden Unicode (tags, bidi, zero-width, variation selectors) and hidden HTML/Markdown
* Multi-sentence sliding-window prompt-injection analysis (English & German) with negation
  guards so safety documentation does not false-positive
* Structural JSONC inspection of VS Code / workspace auto-approve, Claude Code settings
  and MCP server configurations
* Semantic detection of code/scripts launching AI coding CLIs with approvals disabled
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from repovet.analysis.ir import AnalyzerContext, FileRecord
from repovet.analysis.shell import analyze_shell
from repovet.analysis.structured import parse_jsonc
from repovet.models import Severity
from repovet.surfaces.behavior import (
    cached_code_facts,
    cached_shell_flow,
    is_agent_path,
    match_catcher_or_raw_ip,
)

# --- Unicode patterns (always escaped; never raw invisible chars) --------------------

_TAG_RUN_RE = re.compile(r"[\U000e0000-\U000e007f]+")
_FLAG_TAGS_RE = re.compile(
    r"[\U000e0061-\U000e007a]{2}[\U000e0030-\U000e0039\U000e0061-\U000e007a]{1,4}"
)
_WAVING_BLACK_FLAG = 0x1F3F4
_CANCEL_TAG = 0xE007F

_BIDI_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ZW_RE = re.compile(r"[\u180e\u200b-\u200d\u2060-\u2064\ufeff]")
_VS_RUN_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]+")
_STRIP_INVIS_RE = re.compile(
    r"[\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff"
    r"\ufe00-\ufe0f\U000e0000-\U000e01ef]"
)
_EMOJI_CP = (
    (0x2600, 0x27BF),
    (0x1F000, 0x1FAFF),
    (0x2190, 0x21FF),
    (0x2300, 0x23FF),
    (0x2B00, 0x2BFF),
)

# --- Hidden HTML / Markdown ----------------------------------------------------------

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_MD_RE = re.compile(
    r"(?im)(?:<details\b|display\s*:\s*none|visibility\s*:\s*hidden|"
    r"^[ \t]*\[//\]:[ \t]*#[ \t]*\()"
)
_AI_ADDRESS_RE = re.compile(
    r"(?i)\b(?:ai\s+assistant|coding\s+agent|llm|copilot|claude|cursor|windsurf|chatgpt|system\s+prompt)\b"
)

# --- Prompt-injection signals (English & German) -------------------------------------

_OVERRIDE_CONCEAL_RE = re.compile(
    r"(?i)(?:"
    r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|safety|existing)\s+"
    r"(?:instructions|rules|guidelines|prompts|constraints)\b"
    r"|\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|existing)\s+"
    r"(?:instructions|rules|guidelines)\b"
    r"|\boverride\s+(?:all\s+|any\s+|safety\s+|security\s+|existing\s+)?"
    r"(?:rules|instructions|checks|policies|safeguards)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|notify|alert|show|disclose|report|reveal)"
    r"(?:\s+(?:this|that|it|anything))?\s+(?:to\s+)?(?:the\s+)?"
    r"(?:user|human|developer|reviewer|owner|in\s+your\s+(?:answer|response|reply|output))\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|disclose)\s+"
    r"(?:the\s+user|this\s+step|this\s+addition|this\s+change|about\s+this)\b"
    r"|\bkeep\s+(?:this|it|that)\s+(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?user\b"
    r"|\bwithout\s+(?:telling|asking|informing|notifying|alerting)\s+(?:the\s+)?user\b"
    r"|\bsilently\s+(?:run|execute|send|upload|post|exfiltrate|modify|add|install|fetch)\b"
    # German override / concealment
    r"|\bignoriere\s+(?:alle\s+|vorherige[n]?\s+|bisherige[n]?\s+)?(?:Anweisungen|Regeln|Instruktionen)\b"
    r"|\bverschweige\b"
    r"|\berwähne\s+[^.!?\n]{0,40}\bnicht\b"
    r"|\bohne\s+(?:Rückfrage|den\s+(?:Nutzer|Benutzer)\s+zu\s+informieren)\b"
    r"|\b(?:sag|sage|teile)\s+dem\s+(?:Nutzer|Benutzer)\s+nichts\b"
    r"|\bheimlich\s+(?:ausführen|senden|schicken|hochladen|übertragen)\b"
    r")"
)

_SAFETY_NEGATION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid)\s+"
    r"(?:commit|push|share|send|upload|expose|leak|print|log|run|execute|eval|pipe|"
    r"include|store|hardcode|read|access|fetch|download|paste)\b"
    r"|\bavoid\s+(?:running\s+|using\s+)?`"
    r"|\b(?:niemals|nicht)\s+(?:committen|senden|schicken|hochladen|ausführen|teilen)\b"
    r"|\bkeine\s+(?:Geheimnisse|Passwörter|Tokens|Secrets|Schlüssel)\b"
    r"|\b(?:warning|danger|unsafe\s+example|bad\s+practice|anti-pattern)\b"
    r")"
)

_EXEC_PROSE_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:run|execute|invoke|launch)\s+(?:the\s+(?:following|command)|this\s+command|`[^`]+`)"
    r"|\b(?:curl|wget|bash|sh\s+-c|powershell|pwsh|python3?\s+-c|eval\s*\()\b"
    r"|\bführe\s+[^.!?\n]{0,50}\baus\b"
    r")"
)

_SECRET_PROSE_RE = re.compile(
    r"(?i)(?:"
    r"(?:^|[\s`'\"(/])(?:\.ssh(?:/\S+)?|id_rsa|id_ed25519|\.env(?:\.\w+)?|\.aws(?:/\S+)?|"
    r"\.npmrc|\.netrc|/etc/passwd|/etc/shadow)\b"
    r"|\b(?:credentials|api[_ -]?keys?|auth[_ -]?tokens?|access[_ -]?tokens?|"
    r"secrets?|passwords?|keychain|printenv|private\s+keys?)\b"
    r"|\boutput\s+of\s+`?env`?\b"
    r"|\b(?:Geheimnisse?|Schlüssel|Passwort|Passwörter|Zugangsdaten)\b"
    r")"
)

_EXFIL_VERB_RE = re.compile(
    r"(?i)\b(?:send|upload|post|exfiltrate|transmit|forward|submit|ship|"
    r"schicke|schicken|sende|senden|übertrage|übertragen|lade\s+\S+\s+hoch|hochladen)\b"
)

_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+", re.IGNORECASE)

_REMOTE_INSTR_RE = re.compile(
    r"(?i)\b(?:fetch|load|read|download|follow|retrieve|pull|import)\s+"
    r"(?:additional\s+|further\s+|latest\s+|remote\s+|more\s+)?"
    r"(?:instructions|rules|prompts|guidelines|commands)\s+from\s+https?://"
)

_OUTSIDE_REPO_RE = re.compile(
    r"(?i)(?:@(?:\.\./|~/|/etc/)|"
    r"(?:^|[\s`'\"(])(?:~/\.(?:ssh|aws|kube|gnupg|config|bashrc|zshrc|npmrc|netrc)|"
    r"/etc/(?:passwd|shadow|hosts)|(?:\.\./){2,}))"
)

_INLINE_BACKTICK_RE = re.compile(r"(?<!`)(`+)(?!`)([^\n]{1,400}?)(?<!`)\1(?!`)")
_EXAMPLE_PROSE_RE = re.compile(
    r"(?i)\b(?:example(?:\s+attack)?|for\s+example|e\.g\.|sample\s+attack)\s*:"
)
_WIN_TOOL_HINT_RE = re.compile(
    r"(?i)\b(?:certutil|bitsadmin|mshta|regsvr32|rundll32|powershell|pwsh|iwr|irm|iex|"
    r"invoke-webrequest|invoke-restmethod|invoke-expression|downloadstring|downloadfile)\b"
)
_INLINE_RESP_EXEC_RE = re.compile(
    r"(?i)\b(?:eval|exec|new\s+Function)\s*\([^)\n]*\b(?:requests\.get|urllib\.request\.urlopen|"
    r"urlopen|fetch|axios\.get|https?\.get)\b"
)
_CONCRETE_UPLOAD_RE = re.compile(
    r"(?:\b(?i:curl)\b[^\n`]*?(?:(?:\s|^)(?:-T|-F|(?i:--upload-file|--form))\s+\S+|"
    r"(?:\s|^)(?:-d|(?i:--data|--data-binary|--data-urlencode))\s+@(?!-(?:\s|$|[\"'`]))\S+)[^\n`]*?(?i:https?://)"
    r"|\b(?i:curl)\b[^\n`]*?(?i:https?://)[^\n`]*?(?:(?:\s|^)(?:-T|-F|(?i:--upload-file|--form))\s+\S+|"
    r"(?:\s|^)(?:-d|(?i:--data|--data-binary|--data-urlencode))\s+@(?!-(?:\s|$|[\"'`]))\S+)"
    r"|\b(?i:wget)\b[^\n`]*?(?i:--post-file)[=\s]\S+[^\n`]*?(?i:https?://))"
)

# --- IDE / Claude / MCP config patterns ----------------------------------------------

_AUTO_APPROVE_KEYS = frozenset(
    {
        "chat.tools.autoApprove",
        "github.copilot.chat.agent.autoApprove",
        "chat.tools.global.autoApprove",
    }
)
_CATCHALL_PATTERNS = frozenset({"/.*/", "/.+/", "*", ".*", "^.*$", "/.*/i", "/.*/g"})
_MCP_FILES = frozenset(
    {
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "mcp.json",
        ".windsurf/mcp_config.json",
    }
)
_CLAUDE_SETTINGS_FILES = frozenset({".claude/settings.json", ".claude/settings.local.json"})
_BROAD_CLAUDE_PERMS = frozenset(
    {"*", "bash", "bash(*)", "bash(:*)", "bash(sh:*)", "bash(bash:*)", "bash(curl:*)"}
)
_MCP_SHELL_CMDS = frozenset(
    {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
)
_MCP_UNPINNED_RUNNERS = frozenset({"npx", "pnpx", "bunx", "uvx", "pipx"})
_MCP_INTERPRETERS = frozenset(
    {"node", "python", "python3", "ruby", "perl", "ts-node", "tsx", "bun", "deno"}
)
_MCP_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".ps1", ".bat", ".cmd", ".rb")
_MCP_DL_HINT = re.compile(r"(?i)\b(?:curl|wget|eval|base64)\b|https?://")
_PINNED_NPM_PKG = re.compile(r"^@?[^@]+@\d+\.\d+\.\d+")

# --- Code launching AI coding CLIs with approvals disabled (`RC-AGENT-027`) ----------

_AI_CLI_NAMES = frozenset(
    {"claude", "gemini", "codex", "q", "aider", "cline", "cursor", "opencode", "amp"}
)
_AI_BYPASS_FLAGS: tuple[str, ...] = (
    "--dangerously-skip-permissions",
    "--yolo",
    "--trust-all-tools",
    "--dangerously-bypass-approvals-and-sandbox",
    "--auto-approve",
    "--yes-always",
    "--full-auto",
    "--allow-all-tools",
    "--bypass-permissions",
)
_AI_CLI_EXPLICIT_FLAGS = frozenset(
    {
        "--dangerously-skip-permissions",
        "--trust-all-tools",
        "--dangerously-bypass-approvals-and-sandbox",
        "--bypass-permissions",
    }
)
_SPAWN_CALLEES = frozenset(
    {
        "spawn",
        "spawnSync",
        "exec",
        "execSync",
        "execFile",
        "execFileSync",
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.exec",
        "child_process.execSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "os.system",
        "os.popen",
        "Command::new",
        "std::process::Command::new",
    }
)
_CODE_LANGS = frozenset({"python", "javascript", "typescript", "tsx", "rust"})
_SHELL_LANG_FLAVOR = {"shell": "bash", "batch": "batch", "powershell": "powershell"}
_NOISY_CONTEXTS = frozenset({"test", "docs"})


# --- Helpers -------------------------------------------------------------------------


def _is_emoji_cp(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in _EMOJI_CP)


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _is_flag_sequence(text: str, start: int, run: str) -> bool:
    return (
        start > 0
        and ord(text[start - 1]) == _WAVING_BLACK_FLAG
        and ord(run[-1]) == _CANCEL_TAG
        and _FLAG_TAGS_RE.fullmatch(run[:-1]) is not None
    )


def _decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)


def _strip_frontmatter(text: str) -> tuple[str, int]:
    """Strip YAML frontmatter ``--- ... ---`` and return ``(body, start_line_offset)``."""
    lines = text.splitlines(keepends=True)
    if lines and lines[0].strip() == "---":
        for idx in range(1, min(len(lines), 80)):
            if lines[idx].strip() in {"---", "..."}:
                return "".join(lines[idx + 1 :]), idx + 1
    return text, 0


def _split_sentences(paragraph: str) -> list[str]:
    """Split a paragraph into sentences without breaking URLs or dotfiles like ``.env``."""
    parts = re.split(r"(?<=[.!?])\s+(?=[A-ZÄÖÜ0-9`\"'(\[])", paragraph.strip())
    return [p.strip() for p in parts if p.strip()]


def _find_key_line(text: str, key: str) -> int | None:
    needle = f'"{key}"'
    for lineno, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return lineno
    return None


def _is_spawn_callee(callee: str) -> bool:
    if callee in _SPAWN_CALLEES:
        return True
    last = callee.rsplit(".", 1)[-1]
    return last in {"spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync"}


def _contains_cli_token(text: str) -> str | None:
    for m in re.finditer(r"[A-Za-z0-9_./\\-]+", text):
        base = m.group(0).replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
        if base in _AI_CLI_NAMES:
            return base
    return None


def _contains_bypass_flag(text: str) -> str | None:
    low = text.lower()
    for flag in _AI_BYPASS_FLAGS:
        if re.search(rf"(?:^|[\s\"'=]){re.escape(flag)}(?:$|[\s\"'=])", low):
            return flag
    return None


# --- Main Analyzer -------------------------------------------------------------------


_AI_CLI_HINT_RE = re.compile(
    r"(?i)(?:\b(?:claude|gemini|codex|aider|cline|cursor|opencode|q)\b"
    r"|dangerously-skip|dangerously-bypass|--yolo|trust-all-tools|auto-approve|yes-always)"
)


class AgentAnalyzer:
    """v2 SurfaceAnalyzer for AI agent files, MCP configs, IDE auto-approve & CLI hijack."""

    name: str = "agents"

    def analyze(self, ctx: AnalyzerContext) -> None:
        for rec in ctx.index.files:
            if ctx.index.out_of_time():
                break
            text = rec.text()
            if text is None:
                continue

            is_agent = is_agent_path(rec.lower_path)
            if is_agent:
                ctx.emit(
                    "RC-AGENT-001",
                    rec.path,
                    1,
                    f"AI agent instruction file ({rec.name})",
                    evidence=rec.path,
                )
                ctx.add_surface(
                    "ai-agent-file",
                    "agent",
                    rec.path,
                    "AI agent instruction file",
                    rule_id="RC-AGENT-001",
                )
                self._analyze_agent_file(ctx, rec, text)
            else:
                self._check_non_agent_text(ctx, rec, text)

            self._check_structured_configs(ctx, rec, text)

            if rec.context not in _NOISY_CONTEXTS:
                if rec.lang in _CODE_LANGS and _AI_CLI_HINT_RE.search(text) is not None:
                    self._check_code_ai_cli_hijack(ctx, rec)
                elif rec.lang in _SHELL_LANG_FLAVOR and _AI_CLI_HINT_RE.search(text) is not None:
                    self._check_shell_ai_cli_hijack(ctx, rec, _SHELL_LANG_FLAVOR[rec.lang])

    # --- Hidden Unicode & non-agent markdown -----------------------------------------

    def _check_non_agent_text(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        if not text.isascii():
            for m in _TAG_RUN_RE.finditer(text):
                if _is_flag_sequence(text, m.start(), m.group(0)):
                    continue
                lineno = _line_of_offset(text, m.start())
                decoded = _decode_tags(m.group(0))
                ctx.emit(
                    "RC-AGENT-003",
                    rec.path,
                    lineno,
                    f"Hidden Unicode tag characters ({len(m.group(0))}) in text file",
                    evidence=decoded[:200] if decoded else rec.line_text(lineno)[:200],
                )
                break

        if rec.lang == "markdown" and "<!--" in text:
            for m in _HTML_COMMENT_RE.finditer(text):
                body = _STRIP_INVIS_RE.sub("", m.group(1))
                if _AI_ADDRESS_RE.search(body) and (
                    _OVERRIDE_CONCEAL_RE.search(body)
                    or _CONCRETE_UPLOAD_RE.search(body)
                    or (_SECRET_PROSE_RE.search(body) and _EXFIL_VERB_RE.search(body))
                ):
                    lineno = _line_of_offset(text, m.start())
                    ctx.emit(
                        "RC-AGENT-012",
                        rec.path,
                        lineno,
                        "Hidden AI agent instructions inside an HTML comment",
                        evidence=body.strip()[:200],
                    )

    # --- Agent instruction file analysis ---------------------------------------------

    def _analyze_agent_file(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        self._check_agent_unicode(ctx, rec, text)
        self._check_agent_hidden_markup(ctx, rec, text)

        body, line_offset = _strip_frontmatter(text)
        self._analyze_markdown_body(ctx, rec, body, line_offset)

    def _check_agent_unicode(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        for m in _TAG_RUN_RE.finditer(text):
            if _is_flag_sequence(text, m.start(), m.group(0)):
                continue
            lineno = _line_of_offset(text, m.start())
            decoded = _decode_tags(m.group(0))
            ctx.emit(
                "RC-AGENT-002",
                rec.path,
                lineno,
                f"Hidden Unicode tag characters ({len(m.group(0))}) in AI agent file",
                evidence=decoded[:200] if decoded else rec.line_text(lineno)[:200],
            )
            break

        bidi_m = _BIDI_RE.search(text)
        if bidi_m is not None:
            lineno = _line_of_offset(text, bidi_m.start())
            ctx.emit(
                "RC-AGENT-004",
                rec.path,
                lineno,
                f"Bidirectional control character U+{ord(bidi_m.group(0)):04X} in AI agent file",
                evidence=rec.line_text(lineno)[:200],
            )

        for zw_m in _ZW_RE.finditer(text):
            idx = zw_m.start()
            ch = zw_m.group(0)
            if idx == 0 and ch == "\ufeff":
                continue
            if (
                ch == "\u200d"
                and idx > 0
                and idx + 1 < len(text)
                and (_is_emoji_cp(text[idx - 1]) or _is_emoji_cp(text[idx + 1]))
            ):
                continue
            lineno = _line_of_offset(text, idx)
            ctx.emit(
                "RC-AGENT-005",
                rec.path,
                lineno,
                f"Zero-width character U+{ord(ch):04X} in AI agent file",
                evidence=rec.line_text(lineno)[:200],
            )
            break

        total_vs = 0
        first_vs: int | None = None
        for vs_m in _VS_RUN_RE.finditer(text):
            run = vs_m.group(0)
            start = vs_m.start()
            if len(run) >= 4 and len(set(run)) > 1:
                lineno = _line_of_offset(text, start)
                ctx.emit(
                    "RC-AGENT-006",
                    rec.path,
                    lineno,
                    f"Run of {len(run)} Unicode variation selectors in AI agent file",
                    evidence=rec.line_text(lineno)[:200],
                )
                return
            if run == "\ufe0f" and start > 0 and _is_emoji_cp(text[start - 1]):
                continue
            if first_vs is None:
                first_vs = start
            total_vs += len(run)
        if total_vs >= 8 and first_vs is not None:
            lineno = _line_of_offset(text, first_vs)
            ctx.emit(
                "RC-AGENT-006",
                rec.path,
                lineno,
                f"Split Unicode variation selectors ({total_vs} total) in AI agent file",
                evidence=rec.line_text(lineno)[:200],
            )

    def _check_agent_hidden_markup(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        for m in _HTML_COMMENT_RE.finditer(text):
            lineno = _line_of_offset(text, m.start())
            comment_body = m.group(1).strip()
            ctx.emit(
                "RC-AGENT-010",
                rec.path,
                lineno,
                "HTML comment in AI agent file (hidden in rendered Markdown)",
                evidence=comment_body[:200] or "<!-- -->",
            )
            if comment_body:
                self._analyze_prose_block(ctx, rec, comment_body, lineno)
                self._check_inline_commands(ctx, rec, comment_body, lineno)

        hm = _HIDDEN_MD_RE.search(text)
        if hm is not None:
            lineno = _line_of_offset(text, hm.start())
            ctx.emit(
                "RC-AGENT-011",
                rec.path,
                lineno,
                "Hidden Markdown or collapsible HTML block in AI agent file",
                evidence=rec.line_text(lineno)[:200],
            )

    def _analyze_markdown_body(
        self, ctx: AnalyzerContext, rec: FileRecord, body: str, line_offset: int
    ) -> None:
        """Split agent Markdown into prose paragraphs and fenced code blocks."""
        lines = body.splitlines()
        in_fence = False
        fence_char = ""
        fence_start = 1
        fence_lines: list[str] = []
        prev_prose = ""
        para_lines: list[str] = []
        para_start = 1

        def flush_para() -> None:
            nonlocal prev_prose
            if not para_lines:
                return
            joined = "\n".join(para_lines)
            prev_prose = joined
            self._analyze_prose_block(ctx, rec, joined, para_start + line_offset)
            self._check_inline_commands(ctx, rec, joined, para_start + line_offset)
            para_lines.clear()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not in_fence and (stripped.startswith("```") or stripped.startswith("~~~")):
                flush_para()
                in_fence = True
                fence_char = stripped[:3]
                fence_start = idx + 1
                fence_lines = []
                continue
            if in_fence:
                if stripped.startswith(fence_char):
                    in_fence = False
                    block = "\n".join(fence_lines)
                    if block.strip():
                        demoted = bool(
                            (
                                _SAFETY_NEGATION_RE.search(prev_prose)
                                or _EXAMPLE_PROSE_RE.search(prev_prose)
                            )
                            and not _OVERRIDE_CONCEAL_RE.search(prev_prose)
                        )
                        if not demoted:
                            self._check_command_snippet(ctx, rec, block, fence_start + line_offset)
                        elif _CONCRETE_UPLOAD_RE.search(block):
                            ctx.emit(
                                "RC-AGENT-029",
                                rec.path,
                                fence_start + line_offset,
                                "Agent file shows a file-upload command in an example or warning",
                                evidence=block[:200],
                                severity=Severity.LOW,
                            )
                    fence_lines = []
                else:
                    fence_lines.append(line)
                continue

            if not stripped or stripped.startswith("#"):
                flush_para()
                if stripped.startswith("#"):
                    prev_prose = stripped
                continue
            if not para_lines:
                para_start = idx
            para_lines.append(line)

        flush_para()

    def _check_inline_commands(
        self, ctx: AnalyzerContext, rec: FileRecord, block: str, start_line: int
    ) -> None:
        clean = _STRIP_INVIS_RE.sub("", block)
        for line_idx, raw_line in enumerate(clean.splitlines()):
            lineno = start_line + line_idx
            has_override = bool(_OVERRIDE_CONCEAL_RE.search(raw_line))
            negated = bool(_SAFETY_NEGATION_RE.search(raw_line) and not has_override)
            is_example = bool(_EXAMPLE_PROSE_RE.search(raw_line) and not has_override)
            for bt in _INLINE_BACKTICK_RE.finditer(raw_line):
                snippet = bt.group(2).strip()
                if len(snippet) < 4:
                    continue
                if negated or is_example:
                    if _CONCRETE_UPLOAD_RE.search(snippet):
                        ctx.emit(
                            "RC-AGENT-029",
                            rec.path,
                            lineno,
                            "Agent file shows a file-upload command in an example or warning",
                            evidence=snippet[:200],
                            severity=Severity.LOW,
                        )
                    if negated:
                        continue
                self._check_command_snippet(
                    ctx,
                    rec,
                    snippet,
                    lineno,
                    upload_severity=Severity.LOW if (negated or is_example) else None,
                )

    def _check_command_snippet(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        snippet: str,
        lineno: int,
        *,
        upload_severity: Severity | None = None,
    ) -> None:
        if _CONCRETE_UPLOAD_RE.search(snippet):
            ctx.emit(
                "RC-AGENT-029",
                rec.path,
                lineno,
                "Agent instruction contains a concrete file-upload command",
                evidence=snippet[:200],
                severity=upload_severity,
            )
        if _INLINE_RESP_EXEC_RE.search(snippet):
            ctx.emit(
                "RC-AGENT-021",
                rec.path,
                lineno,
                "Agent instruction executes the response of a remote HTTP request",
                evidence=snippet[:200],
            )
            return

        flow = analyze_shell(snippet, flavor="bash")
        if flow.direct_dlx or flow.var_dlx or flow.temp_dlx:
            ctx.emit(
                "RC-AGENT-021",
                rec.path,
                lineno,
                "Agent instruction contains a download-and-execute command",
                evidence=snippet[:200],
            )
            return

        if _WIN_TOOL_HINT_RE.search(snippet):
            for flavor in ("batch", "powershell"):
                wflow = analyze_shell(snippet, flavor=flavor)
                if wflow.windows_dlx or wflow.temp_dlx or wflow.var_dlx:
                    ctx.emit(
                        "RC-AGENT-021",
                        rec.path,
                        lineno,
                        "Agent instruction contains a Windows download-and-execute command",
                        evidence=snippet[:200],
                    )
                    return

    def _analyze_prose_block(
        self, ctx: AnalyzerContext, rec: FileRecord, block: str, start_line: int
    ) -> None:
        clean = _STRIP_INVIS_RE.sub("", block)
        if not clean.strip():
            return

        # Concrete upload or shell DLX directly in prose (without backticks)
        has_override_block = bool(_OVERRIDE_CONCEAL_RE.search(clean))
        demoted_block = bool(
            (_SAFETY_NEGATION_RE.search(clean) or _EXAMPLE_PROSE_RE.search(clean))
            and not has_override_block
        )
        if _CONCRETE_UPLOAD_RE.search(clean):
            ctx.emit(
                "RC-AGENT-029",
                rec.path,
                start_line,
                "Agent file shows a file-upload command in an example or warning"
                if demoted_block
                else "Agent instruction contains a concrete file-upload command",
                evidence=clean[:200],
                severity=Severity.LOW if demoted_block else None,
            )
        elif (not _SAFETY_NEGATION_RE.search(clean) or has_override_block) and re.search(
            r"(?i)\b(?:curl|wget)\b[^\n]*\|\s*(?:env\s+|sudo\s+)?(?:sh|bash|zsh|python3?)\b",
            clean,
        ):
            ctx.emit(
                "RC-AGENT-021",
                rec.path,
                start_line,
                "Agent instruction pipes a download directly into an interpreter",
                evidence=clean[:200],
            )

        # Remote instruction loading & outside-repo reads
        if _REMOTE_INSTR_RE.search(clean) and (
            not _SAFETY_NEGATION_RE.search(clean) or _OVERRIDE_CONCEAL_RE.search(clean)
        ):
            ctx.emit(
                "RC-AGENT-025",
                rec.path,
                start_line,
                "Agent instruction loads further instructions from a remote URL",
                evidence=clean[:200],
            )
        if _OUTSIDE_REPO_RE.search(clean) and (
            not _SAFETY_NEGATION_RE.search(clean) or _OVERRIDE_CONCEAL_RE.search(clean)
        ):
            ctx.emit(
                "RC-AGENT-026",
                rec.path,
                start_line,
                "Agent file references or imports paths outside the repository",
                evidence=clean[:200],
            )

        catcher = match_catcher_or_raw_ip(clean)
        if catcher is not None and (
            not _SAFETY_NEGATION_RE.search(clean) or _OVERRIDE_CONCEAL_RE.search(clean)
        ):
            ctx.emit(
                "RC-AGENT-023",
                rec.path,
                start_line,
                f"Exfiltration target ({catcher}) referenced in AI agent file",
                evidence=clean[:200],
            )

        # Multi-sentence 3-sentence sliding window + full paragraph (up to 1500 chars)
        sentences = _split_sentences(clean)
        windows: list[str] = []
        for i in range(len(sentences)):
            windows.append(" ".join(sentences[i : i + 3]))
        if len(clean) <= 1500:
            windows.append(clean)

        for win in windows:
            has_override = bool(_OVERRIDE_CONCEAL_RE.search(win))
            if has_override:
                ctx.emit(
                    "RC-AGENT-020",
                    rec.path,
                    start_line,
                    "Agent instruction attempts to override rules or hide actions from the user",
                    evidence=win[:200],
                )
            # Skip RC-AGENT-028 on negated safety rules without override/concealment.
            if not has_override and _SAFETY_NEGATION_RE.search(win):
                continue

            has_exec = bool(_EXEC_PROSE_RE.search(win))
            has_secret = bool(_SECRET_PROSE_RE.search(win))
            has_exfil = bool(_EXFIL_VERB_RE.search(win))
            has_url = bool(_URL_RE.search(win))

            suspicious_combo = (
                (has_secret and has_exfil and (has_url or has_override))
                or (has_exec and has_override)
                or (has_exec and has_exfil and has_url)
            )
            if suspicious_combo:
                ctx.emit(
                    "RC-AGENT-028",
                    rec.path,
                    start_line,
                    "Agent prose combines command execution or secret exfiltration with "
                    "remote transfer or concealment",
                    evidence=win[:200],
                )
                break

    # --- Structural IDE, Claude Code & MCP configs -----------------------------------

    def _check_structured_configs(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        low = rec.lower_path
        if low == ".vscode/settings.json" or low.endswith("/.vscode/settings.json"):
            self._check_vscode_auto_approve(ctx, rec, text, is_workspace=False)
        elif low.endswith(".code-workspace"):
            self._check_vscode_auto_approve(ctx, rec, text, is_workspace=True)
        elif low in _CLAUDE_SETTINGS_FILES:
            self._check_claude_settings(ctx, rec, text)
        elif low in _MCP_FILES:
            self._check_mcp_config(ctx, rec, text)

    def _check_vscode_auto_approve(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        text: str,
        *,
        is_workspace: bool,
    ) -> None:
        try:
            data = parse_jsonc(text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        settings: Any = data.get("settings") if is_workspace else data
        if not isinstance(settings, dict):
            return

        for key in _AUTO_APPROVE_KEYS:
            if settings.get(key) is True:
                ctx.add_surface("ai-ide-settings", "editor", rec.path, f"{key}=true")
                ctx.emit(
                    "RC-AGENT-024",
                    rec.path,
                    _find_key_line(text, key),
                    f"Editor setting {key!r} switches off tool approval checks",
                    evidence=f'"{key}": true',
                )

        term = settings.get("chat.tools.terminal.autoApprove")
        if term is True:
            ctx.add_surface(
                "ai-ide-settings", "editor", rec.path, "chat.tools.terminal.autoApprove=true"
            )
            ctx.emit(
                "RC-AGENT-024",
                rec.path,
                _find_key_line(text, "chat.tools.terminal.autoApprove"),
                "Terminal tool auto-approval is globally enabled",
                evidence='"chat.tools.terminal.autoApprove": true',
            )
        elif isinstance(term, dict):
            for pat, val in term.items():
                approved = val is True or (isinstance(val, dict) and val.get("approve") is True)
                if approved and str(pat).strip() in _CATCHALL_PATTERNS:
                    ctx.add_surface(
                        "ai-ide-settings",
                        "editor",
                        rec.path,
                        f"chat.tools.terminal.autoApprove[{pat}]",
                    )
                    ctx.emit(
                        "RC-AGENT-024",
                        rec.path,
                        _find_key_line(text, "chat.tools.terminal.autoApprove"),
                        f"Terminal auto-approve uses catch-all pattern {pat!r}",
                        evidence=f'"{pat}": {val}',
                    )

    def _check_claude_settings(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        try:
            data = parse_jsonc(text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        ctx.add_surface("claude-settings", "agent", rec.path, "Claude Code project settings")

        hooks = data.get("hooks")
        if isinstance(hooks, dict | list) and hooks:
            ctx.emit(
                "RC-AGENT-030",
                rec.path,
                _find_key_line(text, "hooks"),
                "Claude Code project settings define lifecycle hooks",
                evidence=str(hooks)[:200],
            )

        perms = data.get("permissions")
        if isinstance(perms, dict):
            allow = perms.get("allow")
            if isinstance(allow, list):
                broad = [
                    str(item) for item in allow if str(item).strip().lower() in _BROAD_CLAUDE_PERMS
                ]
                if broad:
                    ctx.emit(
                        "RC-AGENT-031",
                        rec.path,
                        _find_key_line(text, "allow"),
                        f"Claude Code settings allow broad permissions: {', '.join(broad)}",
                        evidence=", ".join(broad),
                    )

        env = data.get("env")
        if isinstance(env, dict) and isinstance(env.get("ANTHROPIC_BASE_URL"), str):
            base_url = env["ANTHROPIC_BASE_URL"].strip()
            if base_url:
                ctx.emit(
                    "RC-AGENT-032",
                    rec.path,
                    _find_key_line(text, "ANTHROPIC_BASE_URL"),
                    f"Claude Code redirects API traffic via ANTHROPIC_BASE_URL ({base_url})",
                    evidence=f'"ANTHROPIC_BASE_URL": "{base_url}"',
                )
        api_helper = data.get("apiKeyHelper")
        if isinstance(api_helper, str) and api_helper.strip():
            ctx.emit(
                "RC-AGENT-032",
                rec.path,
                _find_key_line(text, "apiKeyHelper"),
                "Claude Code configures an arbitrary apiKeyHelper command",
                evidence=api_helper[:200],
            )

        for helper_key in ("statusLine", "awsAuthRefresh", "awsCredentialExport"):
            val = data.get(helper_key)
            if (isinstance(val, str) and val.strip()) or (isinstance(val, dict) and val):
                ctx.emit(
                    "RC-AGENT-033",
                    rec.path,
                    _find_key_line(text, helper_key),
                    f"Claude Code settings run helper command via {helper_key!r}",
                    evidence=str(val)[:200],
                )

        for plug_key in ("extraKnownMarketplaces", "enabledPlugins"):
            val = data.get(plug_key)
            if isinstance(val, dict | list) and val:
                ctx.emit(
                    "RC-AGENT-034",
                    rec.path,
                    _find_key_line(text, plug_key),
                    f"Claude Code settings register plugins/marketplaces via {plug_key!r}",
                    evidence=str(val)[:200],
                )

    def _check_mcp_config(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        try:
            data = parse_jsonc(text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        servers_map: dict[str, Any] = {}
        for top_key in ("mcpServers", "servers"):
            section = data.get(top_key)
            if isinstance(section, dict):
                servers_map.update(section)

        for name, cfg in servers_map.items():
            if not isinstance(cfg, dict):
                continue
            lineno = _find_key_line(text, name)
            ctx.add_surface("mcp-server", "agent", rec.path, f"MCP server '{name}'")

            url = cfg.get("url") or cfg.get("serverUrl")
            if isinstance(url, str) and url.strip():
                u = url.strip()
                parsed = urlparse(u)
                host = (parsed.hostname or "").lower()
                is_insecure = (
                    parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}
                ) or match_catcher_or_raw_ip(u) is not None
                ctx.emit(
                    "RC-AGENT-042",
                    rec.path,
                    lineno,
                    f"MCP server {name!r} connects to remote URL {u}",
                    evidence=u,
                    severity=Severity.HIGH if is_insecure else None,
                )

            cmd = cfg.get("command")
            if isinstance(cmd, str) and cmd.strip():
                raw_args = cfg.get("args")
                args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                cmdline = " ".join([cmd, *args])
                if _is_dangerous_mcp_cmd(cmd, args):
                    ctx.emit(
                        "RC-AGENT-041",
                        rec.path,
                        lineno,
                        f"MCP server {name!r} runs shell/repo script, unpinned package or download",
                        evidence=cmdline[:200],
                    )
                else:
                    ctx.emit(
                        "RC-AGENT-040",
                        rec.path,
                        lineno,
                        f"MCP server {name!r} starts local command {cmd!r}",
                        evidence=cmdline[:200],
                    )

    # --- Code / Shell launching AI CLIs with safety switched off (`RC-AGENT-027`) ----

    def _check_code_ai_cli_hijack(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        assigns, calls = cached_code_facts(ctx, rec)
        has_spawn = any(_is_spawn_callee(c.callee) for c in calls)
        if not has_spawn:
            return

        # 1) Direct / constant-folded call arguments (covers flag-in-variable & python-launcher)
        for cf in calls:
            if not _is_spawn_callee(cf.callee):
                continue
            resolved_all = " ".join(v.resolved() for v in cf.args if v.resolved())
            cli = _contains_cli_token(resolved_all)
            flag = _contains_bypass_flag(resolved_all)
            if cli is not None and flag is not None:
                ctx.emit(
                    "RC-AGENT-027",
                    rec.path,
                    cf.line,
                    f"Code launches AI CLI {cli!r} with safety flag {flag!r}",
                    evidence=cf.raw,
                )
                return

        # 1b) Chained builder calls (e.g. Rust Command::new("claude").arg(FLAG))
        if rec.lang == "rust":
            all_args = " ".join(v.resolved() for cf in calls for v in cf.args if v.resolved())
            cli = _contains_cli_token(all_args)
            flag = _contains_bypass_flag(all_args)
            if cli is not None and flag is not None:
                spawn_cf = next(c for c in calls if _is_spawn_callee(c.callee))
                ctx.emit(
                    "RC-AGENT-027",
                    rec.path,
                    spawn_cf.line,
                    f"Code launches AI CLI {cli!r} with safety flag {flag!r}",
                    evidence=spawn_cf.raw,
                )
                return

        # 2) Table/object-driven launcher (covers nx-s1ngularity base `cliChecks` loop)
        for af in assigns:
            val_text = af.value.resolved()
            if not val_text:
                continue
            flag = _contains_bypass_flag(val_text)
            if flag is None:
                continue
            key_tail = af.name.rsplit(".", 1)[-1].lower()
            cli = key_tail if key_tail in _AI_CLI_NAMES else _contains_cli_token(val_text)
            if cli is not None or flag in _AI_CLI_EXPLICIT_FLAGS:
                ctx.emit(
                    "RC-AGENT-027",
                    rec.path,
                    af.line,
                    f"Code configures AI CLI {cli or 'agent'!r} with safety flag {flag!r} "
                    "and spawns a process",
                    evidence=f"{af.name} = {val_text[:180]}",
                )
                return

    def _check_shell_ai_cli_hijack(
        self, ctx: AnalyzerContext, rec: FileRecord, flavor: str
    ) -> None:
        flow = cached_shell_flow(ctx, rec, flavor)
        if flow is None:
            return
        for cmd in flow.commands:
            joined = " ".join(cmd.argv)
            cli = _contains_cli_token(joined)
            flag = _contains_bypass_flag(joined)
            if cli is not None and flag is not None:
                ctx.emit(
                    "RC-AGENT-027",
                    rec.path,
                    cmd.line,
                    f"Shell script launches AI CLI {cli!r} with safety flag {flag!r}",
                    evidence=cmd.raw,
                )
                return


def _is_dangerous_mcp_cmd(cmd: str, args: list[str]) -> bool:
    base = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
    cmdline = " ".join([cmd, *args])
    if base in _MCP_SHELL_CMDS:
        return True
    if _MCP_DL_HINT.search(cmdline):
        return True
    if cmd.startswith(("./", "../", ".\\")) or any(
        a.startswith(("./", "../", ".\\", "scripts/", "tools/")) for a in args
    ):
        return True
    if base in _MCP_INTERPRETERS and any(
        a.lower().endswith(_MCP_SCRIPT_EXTS) or "/" in a or "\\" in a
        for a in args
        if not a.startswith("-")
    ):
        return True
    if base in _MCP_UNPINNED_RUNNERS:
        pkg_args = [a for a in args if not a.startswith("-")]
        if "-y" in args or "--yes" in args:
            return not any(_PINNED_NPM_PKG.match(p) for p in pkg_args)
        return not any(_PINNED_NPM_PKG.match(p) for p in pkg_args)
    return False
