"""Safe structured-file parsing: YAML (with line numbers), JSON/JSONC, TOML, XML and
Git config with in-repository ``[include]``/``[includeIf]`` resolution.

* YAML uses ``yaml.SafeLoader`` with node and alias limits (billion-laughs safe) and
  reports a dotted-path -> line map built from PyYAML ``start_mark``s.
* XML refuses DTDs/entity declarations outright and relies on Expat >= 2.4.1;
  ``xml.etree`` never resolves external entities.
* Git config includes are read only from files inside the ``RepoIndex``; anything
  outside (absolute, ``~``, escaping ``..``, missing) is reported as a warning, never
  read from disk.
"""

from __future__ import annotations

import json
import pyexpat
import re
import tomllib
import xml.etree.ElementTree as ET
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from repovet.analysis.ir import GitConfigEntry, RepoIndex

_MIN_EXPAT = (2, 4, 1)


# --- YAML ----------------------------------------------------------------------------


class _LimitedSafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses documents with too many nodes or aliases."""

    def __init__(self, stream: str, max_nodes: int, max_aliases: int) -> None:
        super().__init__(stream)
        self._max_nodes = max_nodes
        self._max_aliases = max_aliases
        self._nodes = 0
        self._aliases = 0

    def compose_node(self, parent: Node | None, index: int) -> Node | None:
        if self.check_event(yaml.AliasEvent):
            self._aliases += 1
            if self._aliases > self._max_aliases:
                raise ValueError(f"YAML has more than {self._max_aliases} aliases")
        self._nodes += 1
        if self._nodes > self._max_nodes:
            raise ValueError(f"YAML has more than {self._max_nodes} nodes")
        return super().compose_node(parent, index)


def _children(node: Node) -> list[Node]:
    if isinstance(node, SequenceNode):
        return list(node.value)
    if isinstance(node, MappingNode):
        return [part for pair in node.value for part in pair]
    return []


def _check_expanded_size(root: Node, limit: int) -> None:
    """Node count with aliases expanded must stay within ``limit``; no recursive aliases."""
    sizes: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[tuple[Node, bool]] = [(root, False)]
    while stack:
        node, done = stack.pop()
        key = id(node)
        if done:
            on_stack.discard(key)
            size = 1 + sum(sizes[id(c)] for c in _children(node))
            if size > limit:
                raise ValueError(f"YAML is too large with aliases expanded (> {limit} nodes)")
            sizes[key] = size
            continue
        if key in sizes:
            continue
        if key in on_stack:
            raise ValueError("YAML contains recursive aliases")
        on_stack.add(key)
        stack.append((node, True))
        stack.extend((c, False) for c in _children(node) if id(c) not in sizes)


def _key_name(node: Node) -> str:
    # Raw scalar text: an unquoted YAML 1.1 ``on:`` key (constructed as True) maps to "on".
    return str(node.value) if isinstance(node, ScalarNode) else "?"


def yaml_line_map(root: Node, max_entries: int = 200_000) -> dict[str, int]:
    """Dotted paths (``jobs.build.steps[0].run``) -> 1-based line of the key/item."""
    out: dict[str, int] = {}
    seen: set[int] = set()
    stack: list[tuple[Node, str]] = [(root, "")]
    while stack and len(out) < max_entries:
        node, path = stack.pop()
        if not isinstance(node, MappingNode | SequenceNode) or id(node) in seen:
            continue
        seen.add(id(node))
        pending: list[tuple[Node, str]] = []
        if isinstance(node, MappingNode):
            for key, value in node.value:
                sub = f"{path}.{_key_name(key)}" if path else _key_name(key)
                out.setdefault(sub, key.start_mark.line + 1)
                pending.append((value, sub))
        else:
            for i, item in enumerate(node.value):
                sub = f"{path}[{i}]"
                out.setdefault(sub, item.start_mark.line + 1)
                pending.append((item, sub))
        stack.extend(reversed(pending))
    return out


def parse_yaml_with_lines(
    text: str, *, max_nodes: int = 200_000, max_aliases: int = 1_000
) -> tuple[Any, dict[str, int]]:
    """Safe-load one YAML document and map its dotted paths to line numbers.

    Raises ``ValueError`` for invalid YAML, multiple documents or exceeded limits.
    An empty document is ``(None, {})``.
    """
    loader = _LimitedSafeLoader(text, max_nodes, max_aliases)
    try:
        root = loader.get_single_node()
        if root is None:
            return None, {}
        _check_expanded_size(root, max_nodes)
        data: Any = loader.construct_document(root)
        return data, yaml_line_map(root, max_nodes)
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError(f"invalid YAML: {type(exc).__name__}") from None
    finally:
        loader.dispose()


# --- JSON / JSONC / TOML -------------------------------------------------------------

_JSONC_TOKENS = re.compile(r'"(?:[^"\\\n]|\\.)*"?|//[^\n]*|/\*.*?(?:\*/|\Z)', re.DOTALL)
_TRAILING_COMMA = re.compile(r'("(?:[^"\\\n]|\\.)*"?)|,(?=\s*[\]}])')


def _drop_comment(m: re.Match[str]) -> str:
    tok = m.group(0)
    if tok.startswith('"'):
        return tok
    return "\n" * tok.count("\n")  # keep line numbers stable


def strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments and trailing commas outside of strings."""
    no_comments = _JSONC_TOKENS.sub(_drop_comment, text.removeprefix("\ufeff"))
    return _TRAILING_COMMA.sub(lambda m: m.group(1) or "", no_comments)


def parse_jsonc(text: str) -> Any:
    """JSON with comments and trailing commas (VS Code, dev containers, tsconfig).
    Raises ``ValueError`` on invalid input."""
    try:
        return json.loads(strip_jsonc(text))
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def parse_toml(text: str) -> dict[str, Any] | None:
    """``tomllib.loads`` or ``None`` for invalid TOML."""
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        return None


# --- XML -----------------------------------------------------------------------------

_DTD = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)


def parse_xml_safe(text: str, *, max_bytes: int = 2_097_152) -> ET.Element | None:
    """Parse XML without DTDs: documents declaring ``<!DOCTYPE``/``<!ENTITY`` or larger
    than ``max_bytes`` are refused (``None``), as are malformed ones."""
    if pyexpat.version_info < _MIN_EXPAT:
        raise RuntimeError("Expat >= 2.4.1 is required for safe XML parsing")
    if len(text.encode("utf-8", "replace")) > max_bytes or _DTD.search(text):
        return None
    try:
        # DTDs are rejected above and xml.etree never fetches external entities.
        return ET.fromstring(text)  # noqa: S314
    except (ET.ParseError, ValueError):
        return None


# --- Git config ----------------------------------------------------------------------

_HEADER = re.compile(r'\[[ \t]*([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\\n]|\\.)*)")?[ \t]*\]')
_KEY = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:=(.*))?$")
_ESCAPES = {"n": "\n", "t": "\t", "b": "\b", '"': '"', "\\": "\\"}


def _parse_value(first: str, lines: list[str], index: int) -> tuple[str, int]:
    """Value after ``=``: quotes removed, escapes resolved, comments dropped, backslash
    continuations joined. Returns the value and the index of the next line."""
    out: list[str] = []
    quoted = False
    text = first
    while True:
        pos = 0
        continued = False
        while pos < len(text):
            ch = text[pos]
            if ch == "\\":
                if pos + 1 == len(text):
                    continued = True
                    break
                out.append(_ESCAPES.get(text[pos + 1], text[pos + 1]))
                pos += 2
                continue
            if ch == '"':
                quoted = not quoted
            elif not quoted and ch in "#;":
                break
            else:
                out.append(ch)
            pos += 1
        if continued and index < len(lines):
            text = lines[index]
            index += 1
            continue
        return "".join(out).strip(), index


def parse_git_config(text: str, path: str) -> list[GitConfigEntry]:
    """Entries of one Git config file in order (no include processing). Section and key
    names are lower-cased; subsection names keep their case (Git semantics)."""
    entries: list[GitConfigEntry] = []
    section, subsection = "", ""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        number = index + 1
        line = lines[index].strip()
        index += 1
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            header = _HEADER.match(line)
            if header is None:
                section, subsection = "", ""
                continue
            section = header.group(1).lower()
            if header.group(2) is not None:
                subsection = re.sub(r"\\(.)", r"\1", header.group(2))
            elif "." in section:
                section, subsection = section.split(".", 1)
            else:
                subsection = ""
            line = line[header.end() :].strip()
            if not line or line[0] in "#;":
                continue
        if not section:
            continue
        entry = _KEY.match(line) or _KEY.match(re.split(r"[#;]", line, maxsplit=1)[0].strip())
        if entry is None:
            continue
        if entry.group(2) is None:
            value = "true"
        else:
            value, index = _parse_value(entry.group(2), lines, index)
        entries.append(
            GitConfigEntry(section, subsection, entry.group(1).lower(), value, path, number)
        )
    return entries


def _is_external(target: str) -> bool:
    t = target.strip().replace("\\", "/")
    return not t or t.startswith(("/", "~", "%(")) or (len(t) >= 2 and t[1] == ":")


def parse_git_config_resolved(
    index: RepoIndex, config_path: str, *, max_depth: int = 5
) -> tuple[list[GitConfigEntry], list[str]]:
    """Entries of ``config_path`` with ``[include]``/``[includeIf]`` files spliced in at
    the include point (Git order). Included paths resolve relative to the including
    file and only inside ``index``; external/missing targets, cycles and nesting deeper
    than ``max_depth`` (capped at 5) are reported in the returned warnings."""
    depth_cap = min(max_depth, 5)
    warnings: list[str] = []
    out: list[GitConfigEntry] = []

    def visit(path: str, included_from: str | None, depth: int, chain: tuple[str, ...]) -> None:
        rec = index.get(path)
        text = rec.text() if rec is not None else None
        if rec is None or text is None:
            warnings.append(f"{path}: config file not readable in repository")
            return
        for entry in parse_git_config(text, rec.path):
            out.append(
                entry if included_from is None
                else GitConfigEntry(entry.section, entry.subsection, entry.key, entry.value,
                                    entry.path, entry.line, included_from)
            )  # fmt: skip
            if entry.section not in {"include", "includeif"} or entry.key != "path":
                continue
            where = f"{rec.path}:{entry.line}"
            target = entry.value
            if _is_external(target):
                warnings.append(f"{where}: include {target!r} is outside the repository (not read)")
                continue
            resolved = index.resolve_relative(rec.path, target)
            if resolved is None:
                warnings.append(
                    f"{where}: include {target!r} escapes the repository or is missing (not read)"
                )
                continue
            if resolved.path in chain:
                warnings.append(f"{where}: include cycle via {resolved.path!r} (not followed)")
                continue
            if depth + 1 > depth_cap:
                warnings.append(f"{where}: include depth exceeds {depth_cap} (not followed)")
                continue
            visit(resolved.path, rec.path, depth + 1, (*chain, resolved.path))

    start = index.get(config_path)
    visit(config_path, None, 0, (start.path if start is not None else config_path,))
    return out, warnings
