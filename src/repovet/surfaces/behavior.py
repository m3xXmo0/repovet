"""Behavior surface analyzer: download-and-execute, obfuscation, binaries & FS tricks.

Uses the v2 semantic analysis layer (:mod:`repovet.analysis.shell`,
:mod:`repovet.analysis.code`, :mod:`repovet.analysis.values`,
:mod:`repovet.analysis.structured`) for AST/tree-sitter/data-flow detection with low
false-positive rates. Never executes, compiles or imports repository code.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import posixpath
import re
import unicodedata
import zlib
from collections import Counter
from typing import cast

from repovet.analysis.code import Facts, extract_code_facts
from repovet.analysis.ir import AnalyzerContext, AssignFact, CallFact, FileRecord, ShellFlow
from repovet.analysis.shell import analyze_shell
from repovet.analysis.structured import parse_git_config
from repovet.analysis.values import decode_encoded

# --- Shared constants & patterns -----------------------------------------------------

_NOISY_CONTEXTS = frozenset({"test", "docs"})
_CODE_LANGS = frozenset({"python", "javascript", "typescript", "tsx", "rust"})
_SOURCE_LANGS = _CODE_LANGS | {
    "go",
    "ruby",
    "php",
    "shell",
    "powershell",
    "batch",
    "cmake",
    "gradle",
    "makefile",
}
_AGENT_BASENAMES = frozenset(
    {
        "claude.md",
        "agents.md",
        "gemini.md",
        "copilot.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "skill.md",
    }
)
_AGENT_DIRS = (
    ".cursor/rules/",
    ".github/instructions/",
    ".claude/commands/",
    ".claude/skills/",
    ".windsurf/rules/",
    ".clinerules/",
    ".roo/rules/",
)

# Request catchers, tunnels, paste services & exfil webhooks.
CATCHER_HOSTS: tuple[str, ...] = (
    "webhook.site",
    "pipedream.net",
    "requestbin.com",
    "requestbin.net",
    "requestbin.org",
    "hookbin.com",
    "beeceptor.com",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "interact.sh",
    "oastify.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "burpcollaborator.net",
    "canarytokens.com",
    "transfer.sh",
    "0x0.st",
    "localtunnel.me",
    "trycloudflare.com",
)
_CATCHER_PATHS: tuple[str, ...] = (
    "pastebin.com/raw",
    "paste.ee/r/",
    "hastebin.com/raw",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
)
_CATCHER_HOST_RE = re.compile(
    r"(?i)(?:https?://|[a-z0-9-]+\.)?(?:"
    + "|".join(re.escape(h) for h in CATCHER_HOSTS)
    + r")(?=$|[:/?#\"'\s])"
)
_CATCHER_PATH_RE = re.compile(
    r"(?i)(?:https?://)?(?:" + "|".join(re.escape(p) for p in _CATCHER_PATHS) + r")"
)
_RAW_IPV4_URL = re.compile(r"(?i)\bhttps?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/[^\s\"'`)]*)?")
_DOC_IP_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

_SECRET_QUERY_RE = re.compile(
    r"(?i)https?://[^\s\"'`]+?[?&](?:token|secret|api_?key|access_?key|password|passwd|auth)="
    r"(?:\$\{?[A-Za-z_]\w*\}?|\{[A-Za-z_]\w*\}|%s|\s*[\"']\s*\+)"
)
_SECRET_QUERY_VAL_RE = re.compile(
    r"(?i)https?://[^\s\"'`]+?[?&](?:token|secret|api_?key|access_?key|password|passwd|auth)="
    r"[^\s&\"'`]+"
)

_EXEC_CALLEES = frozenset(
    {
        "eval",
        "Function",
        "Function()",
        "exec",
        "compile",
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "child_process.exec",
        "child_process.execSync",
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "vm.runInThisContext",
        "vm.runInNewContext",
        "vm.runInContext",
        "vm.Script",
    }
)
_WEB_FETCH_RE = re.compile(
    r"(?i)\b(?:fetch|axios(?:\.\w+)?|https?\.get|https?\.request|"
    r"urllib\.request\.urlopen|urlopen|requests\.(?:get|post|request)|"
    r"httpx\.(?:get|post)|got(?:\.get)?)\s*\("
)
_DECODE_CALL_RE = re.compile(
    r"\b(?:atob|Buffer\.from|decodeURIComponent|unescape|fromCharCode|"
    r"b64decode|urlsafe_b64decode|decodebytes|a2b_base64|bytes\.fromhex|"
    r"unhexlify|a2b_hex|b16decode|codecs\.decode|zlib\.decompress|gzip\.decompress)\s*\("
)
_DECRYPT_CALL_RE = re.compile(
    r"\b(?:createDecipheriv|createDecipher|subtle\.decrypt|Fernet|AES\.new)\b"
)
_COMPILE_EXEC_RE = re.compile(
    r"(?:\._compile\s*\(|\bvm\.runIn(?:This|New)?Context\s*\(|\bnew\s+Function\s*\("
    r"|\beval\s*\(|\bexec\s*\()"
)

# Shell / autotools decode-and-execute patterns (covers xz-utils, tj-actions, etc.)
_SHELL_DECODE_EXEC = re.compile(
    r"(?i)(?:"
    r"(?:base64|openssl\s+(?:enc\s+)?-base64)\s+[^|\n;]*?(?:-[dD]|--decode)[^|\n;]*?\|\s*"
    r"(?:env\s+|sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|python3?|perl|ruby|node)\b"
    r"|(?:gzip|gunzip|zcat|xz|xzcat|lzma|bzip2|bzcat)\s+[^|\n;]*?\|\s*"
    r"(?:env\s+|sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|python3?|perl|ruby|node)\b"
    r"|\beval\s+[\"']?\$\(\s*(?:base64\s+[^)]*(?:-[dD]|--decode)|"
    r"(?:gzip|xz|gunzip|bzip2)\s+[^)]*-[a-zA-Z]*[dc]|zcat|xzcat|bzcat)\b"
    r")"
)

# Obfuscation patterns
_B64_OR_HEX_RUN = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
_HEX_ONLY = re.compile(r"[0-9A-Fa-f]+")
_HEX_ESC_RUN = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){16,}")
_DATA_URI_PREFIX = re.compile(r"(?i)(?:base64,[ \t]*|data:[\w/+.-]*,)\Z")
_DECODED_CODE_SIGNAL = re.compile(
    r"(?i)(?:\bcurl\b|\bwget\b|/bin/(?:ba)?sh\b|\bbash\b|\bsh\s+-[cs]\b|"
    r"\beval\s*\(|\bexec\s*\(|https?://|\bimport\s+[A-Za-z_]|\brequire\s*\(|"
    r"\bfunction\s*[\w(]|\bpowershell\b|\bpython3?\b|\bchild_process\b|"
    r"\bsubprocess\b|\bchmod\s+\+x\b|\bconsole\.log\s*\()"
)
_MEDIA_MAGIC = (
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"GIF8",
    b"BM",
    b"\x00\x00\x01\x00",
    b"%PDF",
    b"wOFF",
    b"wOF2",
    b"\x00\x01\x00\x00",
    b"OTTO",
    b"ID3",
    b"OggS",
    b"fLaC",
    b"\x1aE\xdf\xa3",
    b"<svg",
    b"<?xml",
)
_PACKER_RE = re.compile(
    r"\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)"
)
_OBF_HEX_ID = re.compile(r"\b_0x[0-9a-f]{4,}\b")
_FROM_CHAR_CODE_LONG = re.compile(
    r"String\.fromCharCode\s*\(\s*(?:0[xX][0-9a-fA-F]+|\d+)"
    r"(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+)){7,}\s*\)"
)
_CHR_CALL = re.compile(r"\bchr\s*\(\s*(?:0[xX][0-9a-fA-F]+|\d+)\s*\)")
_OFFSCREEN_SPACES = re.compile(r"\S[ ]{120,}\S")

# Unicode ranges (always escaped; never raw invisible chars!)
_BIDI_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ZW_RE = re.compile(r"[\u180e\u200b-\u200d\u2060-\u2064\ufeff]")
_VS_RUN_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]+")
_INVIS_PATH_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u180e\u200b-\u200d\u2060-\u2064\ufeff"
    r"\ufe00-\ufe0f\U000e0000-\U000e01ef]"
)
_EMOJI_CP = (
    (0x2600, 0x27BF),
    (0x1F000, 0x1FAFF),
    (0x2190, 0x21FF),
    (0x2300, 0x23FF),
    (0x2B00, 0x2BFF),
)
_LOOKALIKES = frozenset(
    map(
        chr,
        (
            0x0430, 0x0435, 0x043E, 0x0440, 0x0441, 0x0443, 0x0445, 0x0455, 0x0456, 0x0458,
            0x04BB, 0x04CF, 0x0501, 0x051B, 0x051D, 0x0405, 0x0406, 0x0408, 0x0410, 0x0412,
            0x0415, 0x041A, 0x041C, 0x041D, 0x041E, 0x0420, 0x0421, 0x0422, 0x0425, 0x04AE,
            0x04BA, 0x0391, 0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C, 0x039D,
            0x039F, 0x03A1, 0x03A4, 0x03A5, 0x03A7, 0x03BF, 0x03F2, 0x03F3, 0x0570, 0x057D,
            0x0585,
        ),
    )
)  # fmt: skip
_IDENT_NON_ASCII = re.compile(
    r"[A-Za-z_][A-Za-z0-9_\u0370-\u05ff]*|[\u0370-\u05ff][A-Za-z0-9_\u0370-\u05ff]*"
)

# Binaries & FS tricks
_DISGUISED_EXTS = frozenset(
    {
        ".txt", ".md", ".markdown", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
        ".ico", ".pdf", ".json", ".svg", ".xml", ".csv", ".yml", ".yaml", ".toml",
        ".html", ".css", ".rtf", ".doc", ".docx",
    }
)  # fmt: skip
_ARCHIVE_EXTS = frozenset({".zip", ".tar", ".tgz", ".gz", ".xz", ".7z", ".rar", ".bz2", ".zst"})
_ZIP_NON_ARCHIVE_EXTS = frozenset(
    {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".jar", ".whl", ".vsix", ".apk"}
)
_MACRO_EXTS = frozenset({".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam"})
_DOUBLE_EXT_RE = re.compile(
    r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|txt|md|rtf|csv|jpe?g|png|gif|svg|bmp|mp[34]|wav|zip)"
    r"\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|jse?|ws[fh]|msi|hta|cpl|pif|lnk|sh|bash|command|app|dmg|pkg)$"
)
_WIN_RESERVED = frozenset(
    {
        "con", "prn", "aux", "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)  # fmt: skip
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_VBA_OLE = "_VBA_PROJECT".encode("utf-16-le")
_AUTOTOOLS_NAMES = frozenset({"configure.ac", "configure.in", "makefile.am"})
_SHELL_SHEBANG = re.compile(r"^#!\s*/\S*(?:sh|bash|zsh|dash|ksh)\b")


# --- Shared helpers ------------------------------------------------------------------


def is_agent_path(lower_path: str) -> bool:
    name = lower_path.rsplit("/", 1)[-1]
    if name in _AGENT_BASENAMES or lower_path == ".github/copilot-instructions.md":
        return True
    return any(lower_path.startswith(d) for d in _AGENT_DIRS)


def cached_code_facts(ctx: AnalyzerContext, rec: FileRecord) -> Facts:
    """Cache ``extract_code_facts`` per file path across surface analyzers."""
    bucket = ctx.facts.get("_code_facts")
    if not isinstance(bucket, dict):
        bucket = {}
        ctx.facts["_code_facts"] = bucket
    cache = cast(dict[str, Facts], bucket)
    if rec.path not in cache:
        cache[rec.path] = extract_code_facts(rec)
    return cache[rec.path]


def cached_shell_flow(ctx: AnalyzerContext, rec: FileRecord, flavor: str) -> ShellFlow | None:
    """Cache ``analyze_shell`` per (file path, flavor) across surface analyzers."""
    text = rec.text()
    if text is None:
        return None
    bucket = ctx.facts.get("_shell_flows")
    if not isinstance(bucket, dict):
        bucket = {}
        ctx.facts["_shell_flows"] = bucket
    cache = cast(dict[tuple[str, str], ShellFlow], bucket)
    key = (rec.path, flavor)
    if key not in cache:
        cache[key] = analyze_shell(text, flavor=flavor)
    return cache[key]


def match_catcher_or_raw_ip(text: str) -> str | None:
    """Return the matched request catcher, tunnel, paste service or public raw IPv4 URL."""
    m = _CATCHER_PATH_RE.search(text)
    if m is not None:
        return m.group(0)
    m = _CATCHER_HOST_RE.search(text)
    if m is not None:
        return m.group(0)
    for ip_m in _RAW_IPV4_URL.finditer(text):
        try:
            addr = ipaddress.ip_address(ip_m.group(1))
        except ValueError:
            continue
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
            or any(addr in net for net in _DOC_IP_NETS)
        ):
            continue
        return ip_m.group(0)
    return None


def _is_emoji_cp(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in _EMOJI_CP)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def _is_media_bytes(data: bytes) -> bool:
    if data.startswith(_MEDIA_MAGIC):
        return True
    return (data[:4] == b"RIFF" and len(data) >= 12) or data[4:8] == b"ftyp"


def _inflate_bounded(data: bytes, limit: int = 65_536) -> bytes | None:
    if data.startswith(b"\x1f\x8b"):
        wbits = 16 + zlib.MAX_WBITS
    elif len(data) > 2 and data[0] == 0x78 and (data[0] << 8 | data[1]) % 31 == 0:
        wbits = zlib.MAX_WBITS
    else:
        return None
    try:
        return zlib.decompressobj(wbits).decompress(data, limit)
    except zlib.error:
        return None


def _is_comment_line(line: str, lang: str) -> bool:
    s = line.lstrip()
    if not s:
        return True
    if lang in {"python", "shell", "powershell", "ruby", "cmake", "makefile"}:
        return s.startswith("#")
    if lang == "batch":
        low = s.lower()
        return low.startswith(("rem ", "rem\t", "::")) or low == "rem"
    return s.startswith(("//", "/*", "*", "#"))


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _detect_executable(data: bytes) -> str | None:
    if data[:4] == b"\x7fELF":
        return "ELF executable"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        off = int.from_bytes(data[0x3C:0x40], "little")
        if data[off : off + 4] == b"PE\x00\x00":
            return "Windows PE executable"
    if data[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    } or (
        data[:4] in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
        and len(data) >= 8
        and 0 < int.from_bytes(data[4:8], "big") < 30
    ):
        return "macOS Mach-O executable"
    if data[:4] == b"\x00asm":
        return "WebAssembly binary"
    return None


def _detect_archive(data: bytes, ext: str) -> tuple[str | None, bool]:
    """Return ``(archive_label, is_encrypted_zip)``."""
    if data[:4] in _ZIP_MAGICS:
        encrypted = data[:4] == b"PK\x03\x04" and len(data) >= 8 and (data[6] & 0x01) == 1
        if ext in _ZIP_NON_ARCHIVE_EXTS or ext in _MACRO_EXTS:
            return None, encrypted
        return "ZIP archive", encrypted
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz archive", False
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip archive", False
    if data[:3] == b"BZh" and data[3:4] in b"123456789":
        return "bzip2 archive", False
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-Zip archive", False
    if data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00":
        return "RAR archive", False
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return "Zstandard archive", False
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "tar archive", False
    if ext in _ARCHIVE_EXTS:
        return f"{ext.lstrip('.')} archive", False
    return None, False


def _file_ext(lower_path: str) -> str:
    base = lower_path.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    return base[dot:] if dot > 0 else ""


# --- Main Analyzer -------------------------------------------------------------------


_CODE_BEHAVIOR_HINT = re.compile(
    r"(?:\bnew\s+Function\b|\beval\s*\(|\bexec(?:Sync|File|FileSync)?\s*\("
    r"|\bspawn(?:Sync)?\b|\bsubprocess\b|\bchild_process\b|\bos\.(?:system|popen)\b"
    r"|\bCommand::new\b|\bcurl\b|\bwget\b|\bfetch\s*\(|\baxios\b|\burllib\b|\brequests\b"
    r"|https?://|\bbase64\b|\batob\s*\(|\bBuffer\.from\b|\bfromCharCode\b"
    r"|\bb64decode\b|\bfromhex\b|decipher|decrypt|\bvm\.|_compile\b"
    r"|(?<!\bpath)\.join\s*\(|\.reverse\s*\("
    r"|webhook|pipedream|requestbin|hookbin|ngrok|interact|oastify|burpcollaborator"
    r"|pastebin|transfer\.sh|discord|\btoken\b|\bsecret\b|\bpassword\b|\bapikey\b|\bapi_key\b"
    r"|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)",
    re.IGNORECASE,
)


class BehaviorAnalyzer:
    """v2 SurfaceAnalyzer for download-and-execute, obfuscation, and binary/FS tricks."""

    name: str = "behavior"

    def analyze(self, ctx: AnalyzerContext) -> None:
        self._check_case_collisions(ctx)
        self._check_links(ctx)
        self._check_gitmodules(ctx)

        for rec in ctx.index.files:
            if ctx.index.out_of_time():
                break
            self._check_filename_tricks(ctx, rec)
            self._check_binaries_and_archives(ctx, rec)
            self._check_orphan_pyc(ctx, rec)

            text = rec.text()
            if text is None:
                continue

            self._check_shell_dlx_and_decode(ctx, rec, text)
            if rec.lang in _CODE_LANGS and _CODE_BEHAVIOR_HINT.search(text) is not None:
                self._check_code_behavior(ctx, rec, text)
            if rec.lang in _SOURCE_LANGS or rec.lower_path.endswith(".m4"):
                self._check_obfuscation(ctx, rec, text)

    # --- Shell DLX & decode-exec -----------------------------------------------------

    def _shell_flavor(self, rec: FileRecord, text: str) -> str | None:
        if rec.lang == "shell":
            return "bash"
        if rec.lang == "batch":
            return "batch"
        if rec.lang == "powershell":
            return "powershell"
        base = rec.name.lower()
        if base in _AUTOTOOLS_NAMES or base.endswith(".m4"):
            return "bash"
        if not rec.lang and _SHELL_SHEBANG.match(text[:128]):
            return "bash"
        return None

    def _check_shell_dlx_and_decode(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        flavor = self._shell_flavor(rec, text)
        if flavor is None:
            return
        flow = cached_shell_flow(ctx, rec, flavor)
        if flow is not None:
            for line, raw in flow.direct_dlx:
                ctx.emit(
                    "RC-DLX-001",
                    rec.path,
                    line,
                    "Shell script downloads remote content and executes it directly",
                    evidence=raw,
                )
            for line, raw in flow.windows_dlx:
                ctx.emit(
                    "RC-DLX-002",
                    rec.path,
                    line,
                    "Windows system tool used to download or execute remote code",
                    evidence=raw,
                )
            for line, raw in flow.temp_dlx:
                ctx.emit(
                    "RC-DLX-004",
                    rec.path,
                    line,
                    "Script downloads a file into a temporary directory and runs it",
                    evidence=raw,
                )
            for line, raw in flow.var_dlx:
                ctx.emit(
                    "RC-DLX-007",
                    rec.path,
                    line,
                    "Script captures a download into a variable and executes it",
                    evidence=raw,
                )

        # Decode-and-execute in shell / m4 / autotools (covers xz-utils variants)
        if rec.context != "docs":
            for lineno, line_str in enumerate(rec.lines(), start=1):
                if _is_comment_line(line_str, "shell"):
                    continue
                if _SHELL_DECODE_EXEC.search(line_str):
                    ctx.emit(
                        "RC-OBF-003",
                        rec.path,
                        lineno,
                        "Shell pipeline decodes or decompresses data directly into an interpreter",
                        evidence=line_str,
                    )

    # --- Code-level semantic analysis (Python, JS/TS/TSX, Rust) ----------------------

    def _check_code_behavior(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        assigns, calls = cached_code_facts(ctx, rec)
        skip_dlx = rec.context in _NOISY_CONTEXTS

        if not skip_dlx:
            self._check_catchers_and_query_secrets(ctx, rec, assigns, calls)
            self._check_web_response_exec(ctx, rec, assigns, calls)

        self._check_code_decode_exec(ctx, rec, assigns, calls)
        self._check_decrypt_exec(ctx, rec, calls, text)

    def _check_catchers_and_query_secrets(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        assigns: list[AssignFact],
        calls: list[CallFact],
    ) -> None:
        for af in assigns:
            resolved = af.value.resolved()
            if not resolved:
                continue
            hit = match_catcher_or_raw_ip(resolved)
            if hit is not None:
                ctx.emit(
                    "RC-DLX-005",
                    rec.path,
                    af.line,
                    f"Code resolves request-catcher, tunnel, paste or raw-IP address ({hit})",
                    evidence=f"{af.name} = {resolved[:200]}",
                )
            if _SECRET_QUERY_VAL_RE.search(resolved) and (
                af.value.kind != "lit" or af.value.tainted or "${" in resolved
            ):
                ctx.emit(
                    "RC-DLX-008",
                    rec.path,
                    af.line,
                    "Secret parameter interpolated into a URL query string",
                    evidence=resolved[:200],
                )

        for cf in calls:
            for val in (*cf.args, *cf.kwargs.values()):
                resolved = val.resolved()
                if not resolved:
                    continue
                hit = match_catcher_or_raw_ip(resolved)
                if hit is not None:
                    ctx.emit(
                        "RC-DLX-005",
                        rec.path,
                        cf.line,
                        f"Call passes request-catcher, tunnel, paste or raw-IP address ({hit})",
                        evidence=cf.raw,
                    )
                if _SECRET_QUERY_VAL_RE.search(resolved) and (
                    val.kind != "lit" or val.tainted or "${" in resolved
                ):
                    ctx.emit(
                        "RC-DLX-008",
                        rec.path,
                        cf.line,
                        "Secret parameter interpolated into a URL query string",
                        evidence=cf.raw,
                    )

        # Fallback scan of non-comment lines for literal addresses not in assigns/calls.
        for lineno, line in enumerate(rec.lines(), start=1):
            if _is_comment_line(line, rec.lang):
                continue
            hit = match_catcher_or_raw_ip(line)
            if hit is not None:
                ctx.emit(
                    "RC-DLX-005",
                    rec.path,
                    lineno,
                    f"Code references request-catcher, tunnel, paste or raw-IP address ({hit})",
                    evidence=line,
                )
            if _SECRET_QUERY_RE.search(line):
                ctx.emit(
                    "RC-DLX-008",
                    rec.path,
                    lineno,
                    "Secret parameter interpolated into a URL query string",
                    evidence=line,
                )

    def _check_web_response_exec(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        assigns: list[AssignFact],
        calls: list[CallFact],
    ) -> None:
        web_vars: set[str] = set()
        for af in assigns:
            raw_hint = af.value.resolved()
            line_txt = rec.line_text(af.line)
            if (
                _WEB_FETCH_RE.search(raw_hint)
                or _WEB_FETCH_RE.search(line_txt)
                or (
                    any(re.search(rf"\b{re.escape(v)}\b", line_txt) for v in web_vars)
                    and re.search(r"\.(?:text|data|body|read|json)\b", line_txt)
                )
            ):
                web_vars.add(af.name)

        for cf in calls:
            if not _is_exec_callee(cf.callee):
                continue
            if _WEB_FETCH_RE.search(cf.raw):
                ctx.emit(
                    "RC-DLX-003",
                    rec.path,
                    cf.line,
                    f"Web response passed directly to {cf.callee}",
                    evidence=cf.raw,
                )
                continue
            if web_vars and any(re.search(rf"\b{re.escape(v)}\b", cf.raw) for v in web_vars):
                ctx.emit(
                    "RC-DLX-003",
                    rec.path,
                    cf.line,
                    f"Data fetched from a web request is passed to {cf.callee}",
                    evidence=cf.raw,
                )
            # Inspect resolved shell command arguments passed to process-execution calls
            for arg in cf.args:
                cmd_str = arg.resolved()
                if len(cmd_str) < 8:
                    continue
                flow = analyze_shell(cmd_str, flavor="bash")
                if flow.direct_dlx:
                    ctx.emit(
                        "RC-DLX-001",
                        rec.path,
                        cf.line,
                        f"{cf.callee} runs a shell command that downloads and executes code",
                        evidence=cmd_str[:200],
                    )
                elif flow.windows_dlx:
                    ctx.emit(
                        "RC-DLX-002",
                        rec.path,
                        cf.line,
                        f"{cf.callee} runs a Windows download-and-execute command",
                        evidence=cmd_str[:200],
                    )
                elif flow.temp_dlx:
                    ctx.emit(
                        "RC-DLX-004",
                        rec.path,
                        cf.line,
                        f"{cf.callee} downloads into a temporary path and executes it",
                        evidence=cmd_str[:200],
                    )
                elif flow.var_dlx:
                    ctx.emit(
                        "RC-DLX-007",
                        rec.path,
                        cf.line,
                        f"{cf.callee} stores a download in a variable and executes it",
                        evidence=cmd_str[:200],
                    )

    def _check_code_decode_exec(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        assigns: list[AssignFact],
        calls: list[CallFact],
    ) -> None:
        # Track constants that look like encoded fragments and folded decoded values.
        encoded_pieces: set[str] = set()
        decoded_vars: dict[str, tuple[int, str]] = {}
        joined_encoded_vars: dict[str, tuple[int, str]] = {}

        for af in assigns:
            line_txt = rec.line_text(af.line)
            val_text = af.value.resolved()
            # Detect short/medium base64 or hex literal constants that could be split pieces.
            if (
                af.value.is_literal()
                and 6 <= len(val_text) <= 2048
                and re.fullmatch(r"[A-Za-z0-9+/=_-]+", val_text)
                and "+" not in line_txt.split("=", 1)[-1]
                and ".join(" not in line_txt
            ):
                encoded_pieces.add(af.name)

            # Joined from multiple constants?
            rhs = line_txt.split("=", 1)[1] if "=" in line_txt else ""
            uses_pieces = [p for p in encoded_pieces if re.search(rf"\b{re.escape(p)}\b", rhs)]
            if len(uses_pieces) >= 2 and val_text:
                dec = decode_encoded(val_text)
                if dec and _DECODED_CODE_SIGNAL.search(dec):
                    joined_encoded_vars[af.name] = (af.line, dec)
                    ctx.emit(
                        "RC-OBF-002",
                        rec.path,
                        af.line,
                        "Split encoded constants join into code or commands",
                        evidence=dec[:200],
                    )

            # Variable assigned from decoding call (Buffer.from(..., 'base64'), atob, b64decode)
            if _DECODE_CALL_RE.search(line_txt):
                decoded_vars[af.name] = (af.line, val_text or rhs.strip())

        for cf in calls:
            if not _is_exec_callee(cf.callee):
                continue
            # 1) Direct decode-and-execute in one call: eval(atob(...)), execSync(Buffer.from(...))
            if _DECODE_CALL_RE.search(cf.raw):
                ctx.emit(
                    "RC-OBF-003",
                    rec.path,
                    cf.line,
                    f"Encoded data is decoded and passed directly to {cf.callee}",
                    evidence=cf.raw,
                )
                # Check if the decoded payload came from split constants
                uses_split = sum(
                    1 for p in encoded_pieces if re.search(rf"\b{re.escape(p)}\b", cf.raw)
                ) >= 2 or any(
                    re.search(rf"\b{re.escape(j)}\b", cf.raw) for j in joined_encoded_vars
                )
                if uses_split:
                    arg_preview = cf.args[0].resolved()[:200] if cf.args else cf.raw
                    ctx.emit(
                        "RC-OBF-012",
                        rec.path,
                        cf.line,
                        f"Split encoded constants are joined, decoded and run via {cf.callee}",
                        evidence=arg_preview,
                    )
                continue

            # 2) Separate-step decode+exec (src = decode(...); eval(src))
            if decoded_vars and any(
                re.search(rf"\b{re.escape(v)}\b", cf.raw) for v in decoded_vars
            ):
                arg_preview = cf.args[0].resolved()[:200] if cf.args else cf.raw
                is_split = bool(joined_encoded_vars) or len(encoded_pieces) >= 2
                ctx.emit(
                    "RC-OBF-012" if is_split else "RC-OBF-003",
                    rec.path,
                    cf.line,
                    (
                        f"Split encoded constants are joined, decoded and run via {cf.callee}"
                        if is_split
                        else f"Decoded payload is executed via {cf.callee}"
                    ),
                    evidence=arg_preview,
                )

    def _check_decrypt_exec(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        calls: list[CallFact],
        text: str,
    ) -> None:
        has_decrypt = any(
            _DECRYPT_CALL_RE.search(c.callee) or _DECRYPT_CALL_RE.search(c.raw) for c in calls
        )
        if not has_decrypt and not _DECRYPT_CALL_RE.search(text):
            return
        for cf in calls:
            if (
                _is_exec_callee(cf.callee)
                or cf.callee.endswith("._compile")
                or "._compile" in cf.raw
            ):
                ctx.emit(
                    "RC-OBF-011",
                    rec.path,
                    cf.line,
                    f"Decrypted content is compiled or executed via {cf.callee}",
                    evidence=cf.raw,
                )
                return
        m = _COMPILE_EXEC_RE.search(text)
        if m is not None:
            lineno = _line_of_offset(text, m.start())
            ctx.emit(
                "RC-OBF-011",
                rec.path,
                lineno,
                "Decrypted content is compiled or executed dynamically",
                evidence=rec.line_text(lineno),
            )

    # --- Obfuscation checks (blobs, packers, unicode, offscreen) ---------------------

    def _check_obfuscation(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        is_agent = is_agent_path(rec.lower_path)
        self._check_encoded_blobs(ctx, rec, text)
        self._check_packers_and_charcodes(ctx, rec, text)

        # Unicode-only checks: skip in O(1) for pure ASCII files
        if not text.isascii():
            # Trojan Source Bidi controls (source code only; agent files handled by AgentAnalyzer)
            if not is_agent:
                bidi_m = _BIDI_RE.search(text)
                if bidi_m is not None:
                    lineno = _line_of_offset(text, bidi_m.start())
                    ctx.emit(
                        "RC-OBF-008",
                        rec.path,
                        lineno,
                        f"Bidirectional control character U+{ord(bidi_m.group(0)):04X} "
                        "in source code",
                        evidence=rec.line_text(lineno),
                    )

            # GlassWorm variation selectors (consecutive >= 4 non-repeated OR total >= 8)
            self._check_variation_selectors(ctx, rec, text)

            # Zero-width characters in source code (skip BOM and emoji ZWJ)
            if not is_agent:
                self._check_zero_width(ctx, rec, text)
                self._check_mixed_script(ctx, rec, text)

        # Code pushed off-screen by 120+ spaces (skip minified files and fast-check spaces)
        if " " * 40 in text and not rec.is_minified() and rec.context not in _NOISY_CONTEXTS:
            for lineno, line in enumerate(rec.lines(), start=1):
                if _OFFSCREEN_SPACES.search(line) and not _is_comment_line(line, rec.lang):
                    ctx.emit(
                        "RC-OBF-007",
                        rec.path,
                        lineno,
                        "Code pushed off-screen by a long run of spaces",
                        evidence=line.strip()[:200],
                    )
                    break

    def _check_encoded_blobs(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        for m in _B64_OR_HEX_RUN.finditer(text):
            run = m.group(0)
            start = m.start()
            if _DATA_URI_PREFIX.search(text, max(0, start - 80), start):
                continue
            decoded = decode_encoded(run)
            if decoded is not None and _DECODED_CODE_SIGNAL.search(decoded):
                lineno = _line_of_offset(text, start)
                ctx.emit(
                    "RC-OBF-002",
                    rec.path,
                    lineno,
                    "Encoded blob in source code decodes to code, commands or URLs",
                    evidence=decoded[:200],
                )
                continue
            # Also try base64 + gzip/zlib compressed payload
            if len(run) >= 64 and not _HEX_ONLY.fullmatch(run):
                raw_bytes = _decode_b64_raw(run)
                if raw_bytes is not None:
                    if _is_media_bytes(raw_bytes):
                        continue
                    inflated = _inflate_bounded(raw_bytes)
                    if inflated is not None:
                        inf_text = inflated.decode("utf-8", errors="replace")
                        if _DECODED_CODE_SIGNAL.search(inf_text):
                            lineno = _line_of_offset(text, start)
                            ctx.emit(
                                "RC-OBF-002",
                                rec.path,
                                lineno,
                                "Compressed encoded blob decodes to code, commands or URLs",
                                evidence=inf_text[:200],
                            )
                            continue
                    if (
                        len(run) >= 256
                        and not rec.is_minified()
                        and rec.context not in _NOISY_CONTEXTS
                        and _shannon_entropy(run) >= 4.5
                    ):
                        lineno = _line_of_offset(text, start)
                        ctx.emit(
                            "RC-OBF-001",
                            rec.path,
                            lineno,
                            f"Long high-entropy encoded blob ({len(run)} chars) in source code",
                            evidence=run[:120],
                        )

        if "\\x" in text:
            for m in _HEX_ESC_RUN.finditer(text):
                decoded = decode_encoded(m.group(0))
                if decoded is not None and _DECODED_CODE_SIGNAL.search(decoded):
                    lineno = _line_of_offset(text, m.start())
                    ctx.emit(
                        "RC-OBF-002",
                        rec.path,
                        lineno,
                        "Hex-escaped string decodes to code, commands or URLs",
                        evidence=decoded[:200],
                    )

    def _check_packers_and_charcodes(
        self, ctx: AnalyzerContext, rec: FileRecord, text: str
    ) -> None:
        if rec.lang in {"javascript", "typescript", "tsx"}:
            pm = _PACKER_RE.search(text)
            if pm is not None:
                lineno = _line_of_offset(text, pm.start())
                ctx.emit(
                    "RC-OBF-004",
                    rec.path,
                    lineno,
                    "JavaScript packer signature (eval(function(p,a,c,k,e,d)))",
                    evidence=rec.line_text(lineno)[:200],
                )
            else:
                hex_ids = set(_OBF_HEX_ID.findall(text))
                if len(hex_ids) >= 5:
                    first = _OBF_HEX_ID.search(text)
                    lineno = _line_of_offset(text, first.start()) if first else 1
                    ctx.emit(
                        "RC-OBF-004",
                        rec.path,
                        lineno,
                        f"JavaScript obfuscator pattern ({len(hex_ids)} _0x* identifiers)",
                        evidence=rec.line_text(lineno)[:200],
                    )

        fm = _FROM_CHAR_CODE_LONG.search(text)
        if fm is not None:
            lineno = _line_of_offset(text, fm.start())
            ctx.emit(
                "RC-OBF-005",
                rec.path,
                lineno,
                "Long String.fromCharCode(...) character-code chain",
                evidence=fm.group(0)[:200],
            )
        elif rec.lang == "python":
            for lineno, line in enumerate(rec.lines(), start=1):
                if len(_CHR_CALL.findall(line)) >= 8:
                    ctx.emit(
                        "RC-OBF-005",
                        rec.path,
                        lineno,
                        "Long Python chr(...) character-code chain",
                        evidence=line.strip()[:200],
                    )
                    break

    def _check_variation_selectors(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        total_non_emoji = 0
        first_offset: int | None = None
        for m in _VS_RUN_RE.finditer(text):
            run = m.group(0)
            start = m.start()
            if len(run) >= 4 and len(set(run)) > 1:
                lineno = _line_of_offset(text, start)
                ctx.emit(
                    "RC-AGENT-006",
                    rec.path,
                    lineno,
                    f"Run of {len(run)} Unicode variation selectors (hidden payload bytes)",
                    evidence=rec.line_text(lineno)[:200],
                )
                return
            # Count non-emoji variation selectors across the file (catches split runs!)
            if run == "\ufe0f" and start > 0 and _is_emoji_cp(text[start - 1]):
                continue
            if first_offset is None:
                first_offset = start
            total_non_emoji += len(run)
        if total_non_emoji >= 8 and first_offset is not None:
            lineno = _line_of_offset(text, first_offset)
            ctx.emit(
                "RC-AGENT-006",
                rec.path,
                lineno,
                f"Split Unicode variation selectors ({total_non_emoji} total in file)",
                evidence=rec.line_text(lineno)[:200],
            )

    def _check_zero_width(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        for m in _ZW_RE.finditer(text):
            idx = m.start()
            ch = m.group(0)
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
                "RC-OBF-009",
                rec.path,
                lineno,
                f"Zero-width character U+{ord(ch):04X} in source code",
                evidence=rec.line_text(lineno)[:200],
            )
            return

    def _check_mixed_script(self, ctx: AnalyzerContext, rec: FileRecord, text: str) -> None:
        if text.isascii():
            return
        for lineno, line in enumerate(rec.lines(), start=1):
            if line.isascii() or _is_comment_line(line, rec.lang):
                continue
            for m in _IDENT_NON_ASCII.finditer(line):
                word = m.group(0)
                if not any(c.isascii() and c.isalpha() for c in word):
                    continue
                confusables = sorted({c for c in word if c in _LOOKALIKES})
                if not confusables:
                    continue
                desc = ", ".join(
                    f"U+{ord(c):04X} {unicodedata.name(c, 'UNKNOWN')}" for c in confusables
                )
                ctx.emit(
                    "RC-OBF-010",
                    rec.path,
                    lineno,
                    f"Identifier {word!r} mixes Latin letters with lookalike(s): {desc}",
                    evidence=line.strip()[:200],
                )
                return

    # --- Binaries & FS Tricks --------------------------------------------------------

    def _check_binaries_and_archives(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        data = rec.raw_bytes()
        ext = _file_ext(rec.lower_path)
        if data:
            exe_kind = _detect_executable(data)
            if exe_kind is not None:
                if ext in _DISGUISED_EXTS:
                    ctx.emit(
                        "RC-BIN-002",
                        rec.path,
                        None,
                        f"{exe_kind} disguised with {ext} extension",
                        evidence=rec.path,
                    )
                else:
                    ctx.emit(
                        "RC-BIN-001",
                        rec.path,
                        None,
                        f"{exe_kind} stored in repository",
                        evidence=rec.path,
                    )
                return

            # Office macro detection (extension or binary stream)
            is_ole_macro = data[:8] == _OLE_MAGIC and _VBA_OLE in data
            is_ooxml_macro = data[:4] in _ZIP_MAGICS and b"vbaProject.bin" in data
            if ext in _MACRO_EXTS or is_ole_macro or is_ooxml_macro:
                ctx.emit(
                    "RC-BIN-008",
                    rec.path,
                    None,
                    "Office document with macros in repository",
                    evidence=rec.path,
                )
                return

            arch_label, encrypted_zip = _detect_archive(data, ext)
            if encrypted_zip:
                ctx.emit(
                    "RC-BIN-007",
                    rec.path,
                    None,
                    "Password-protected ZIP archive in repository",
                    evidence=rec.path,
                )
            elif arch_label is not None:
                ctx.emit(
                    "RC-BIN-006",
                    rec.path,
                    None,
                    f"{arch_label} stored in repository",
                    evidence=rec.path,
                )
        elif ext in _MACRO_EXTS:
            ctx.emit(
                "RC-BIN-008",
                rec.path,
                None,
                "Office document with macros in repository",
                evidence=rec.path,
            )
        elif ext in _ARCHIVE_EXTS:
            ctx.emit(
                "RC-BIN-006",
                rec.path,
                None,
                f"{ext.lstrip('.')} archive stored in repository",
                evidence=rec.path,
            )

    def _check_filename_tricks(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        if _DOUBLE_EXT_RE.search(rec.name):
            ctx.emit(
                "RC-BIN-003",
                rec.path,
                None,
                f"Filename {rec.name!r} uses a disguised double extension",
                evidence=rec.path,
            )

        bidi = _BIDI_RE.search(rec.path)
        if bidi is not None:
            ctx.emit(
                "RC-BIN-014",
                rec.path,
                None,
                f"Bidirectional control character U+{ord(bidi.group(0)):04X} in path",
                evidence=repr(rec.path),
            )
        else:
            invis = _INVIS_PATH_RE.search(rec.path)
            if invis is not None:
                ctx.emit(
                    "RC-BIN-004",
                    rec.path,
                    None,
                    f"Invisible or control character U+{ord(invis.group(0)):04X} in path",
                    evidence=repr(rec.path),
                )

        for seg in rec.path.split("/"):
            stem = seg.split(".", 1)[0].lower()
            if stem in _WIN_RESERVED or seg.endswith((" ", ".")):
                ctx.emit(
                    "RC-BIN-009",
                    rec.path,
                    None,
                    f"Path segment {seg!r} is reserved or invalid on Windows",
                    evidence=rec.path,
                )
                break

    def _check_case_collisions(self, ctx: AnalyzerContext) -> None:
        groups: dict[str, list[str]] = {}
        for rec in ctx.index.files:
            groups.setdefault(rec.lower_path, []).append(rec.path)
        for paths in groups.values():
            if len(paths) >= 2:
                ordered = sorted(paths)
                ctx.emit(
                    "RC-BIN-010",
                    ordered[0],
                    None,
                    f"Case-colliding repository paths: {', '.join(ordered)}",
                    evidence=", ".join(ordered),
                )

    def _check_links(self, ctx: AnalyzerContext) -> None:
        for link in ctx.index.tree.links():
            if link.target is None:
                continue
            target = link.target.replace("\\", "/").strip()
            escapes = target.startswith(("/", "~")) or (len(target) >= 2 and target[1] == ":")
            if not escapes:
                joined = posixpath.normpath(posixpath.join(posixpath.dirname(link.path), target))
                escapes = joined == ".." or joined.startswith("../")
            if escapes:
                ctx.emit(
                    "RC-BIN-011",
                    link.path,
                    None,
                    f"{link.kind} points outside repository ({link.target})",
                    evidence=f"{link.path} -> {link.target}",
                )

    def _check_gitmodules(self, ctx: AnalyzerContext) -> None:
        rec = ctx.index.get(".gitmodules")
        if rec is None:
            return
        text = rec.text()
        if text is None:
            return
        for entry in parse_git_config(text, rec.path):
            if entry.section != "submodule":
                continue
            val = entry.value.strip()
            if entry.key == "url":
                low = val.lower()
                if low.startswith(("ext::", "-", "file://", "/")) or ".." in val.replace(
                    "\\", "/"
                ).split("/"):
                    ctx.emit(
                        "RC-BIN-012",
                        rec.path,
                        entry.line,
                        f"Git submodule {entry.subsection!r} uses dangerous URL {val!r}",
                        evidence=f"url = {val}",
                    )
            elif entry.key == "path":
                segs = val.replace("\\", "/").split("/")
                if val.startswith(("-", "/", "~")) or ".." in segs:
                    ctx.emit(
                        "RC-BIN-012",
                        rec.path,
                        entry.line,
                        f"Git submodule {entry.subsection!r} uses dangerous path {val!r}",
                        evidence=f"path = {val}",
                    )

    def _check_orphan_pyc(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        if not rec.lower_path.endswith(".pyc"):
            return
        parts = rec.lower_path.split("/")
        if len(parts) >= 2 and parts[-2] == "__pycache__":
            stem = parts[-1].split(".", 1)[0]
            py_lower = "/".join([*parts[:-2], f"{stem}.py"])
        else:
            py_lower = rec.lower_path[:-1]
        if py_lower not in ctx.index.by_lower_path:
            ctx.emit(
                "RC-BIN-013",
                rec.path,
                None,
                f"Orphan Python bytecode file without matching source ({py_lower})",
                evidence=rec.path,
            )


def _is_exec_callee(callee: str) -> bool:
    if callee in _EXEC_CALLEES:
        return True
    last = callee.rsplit(".", 1)[-1]
    return last in {
        "eval",
        "Function",
        "execSync",
        "spawnSync",
        "runInThisContext",
        "runInNewContext",
        "runInContext",
    }


def _decode_b64_raw(run: str) -> bytes | None:
    core = run.rstrip("=")
    if len(core) % 4 == 1:
        return None
    try:
        return base64.b64decode(core + "=" * (-len(core) % 4))
    except (binascii.Error, ValueError):
        return None
