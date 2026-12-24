"""Unified call/assignment fact extraction for Python, JS/TS/TSX and Rust.

Python uses the stdlib ``ast`` (parse only); JS/TS/TSX and Rust use tree-sitter. Call
arguments are folded through :mod:`repovet.analysis.values`, so a flag kept in a
constant (``spawnSync("claude", [SKIP, "-p", PROMPT])``) or a host assembled from parts
shows up resolved in the facts. Array arguments become argv-like values (elements joined
with a space). Object-literal arguments of JS calls are also exposed as ``kwargs``.

Callee names are canonicalised through imports: ``import subprocess as sp`` makes
``sp.run`` read ``subprocess.run``; ``const { exec } = require("child_process")`` makes
``exec`` read ``child_process.exec``. A JS ``new X(...)`` is reported with callee ``X``
(the ``raw`` text keeps the ``new``).
"""

from __future__ import annotations

import ast
from typing import Any

from repovet.analysis.ir import AssignFact, CallFact, FileRecord, Val
from repovet.analysis.treesitter import node_col, node_line, node_text, parse_tree, walk
from repovet.analysis.values import (
    JSFolder,
    PyFolder,
    Value,
    js_folder,
    parse_python,
    py_folder,
    to_val,
    ts_string_literal,
)

MAX_SOURCE_BYTES = 512_000
_RAW_KEEP = 300
_CODE_LANGS = frozenset({"python", "javascript", "typescript", "tsx", "rust"})
_RUST_NOISY_MACROS = frozenset(
    {
        "println", "print", "eprintln", "eprint", "format", "write", "writeln", "vec",
        "assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "matches",
        "debug_assert_ne", "todo", "unreachable", "unimplemented", "dbg", "panic",
    }
)  # fmt: skip

Facts = tuple[list[AssignFact], list[CallFact]]


def extract_code_facts(rec: FileRecord) -> Facts:
    """Assignments and calls of one source file; ``([], [])`` for unsupported languages,
    unreadable files and sources larger than 512 KB."""
    if rec.lang not in _CODE_LANGS or rec.size > MAX_SOURCE_BYTES:
        return [], []
    if rec.lang == "python":
        text = rec.text()
        if text is None or len(text) > MAX_SOURCE_BYTES:
            return [], []
        return python_facts(text)
    data = rec.raw_bytes()
    if data is None or len(data) > MAX_SOURCE_BYTES:
        return [], []
    if rec.lang == "rust":
        return rust_facts(data)
    return js_facts(data, rec.lang)


def _raw(text: str) -> str:
    return text if len(text) <= _RAW_KEEP else text[:_RAW_KEEP] + "..."


# --- Python ---------------------------------------------------------------------------


def _py_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _py_callee(func: ast.expr, aliases: dict[str, str], folder: PyFolder, depth: int = 0) -> str:
    if depth > 20:
        return "?"
    if isinstance(func, ast.Name):
        return aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        return f"{_py_callee(func.value, aliases, folder, depth + 1)}.{func.attr}"
    if isinstance(func, ast.Call):
        inner = _py_callee(func.func, aliases, folder, depth + 1)
        first = to_val(folder.eval(func.args[0])) if func.args else None
        # __import__("os").system / importlib.import_module("os") / getattr(os, "system")
        if inner in {"__import__", "importlib.import_module"} and first and first.is_literal():
            return first.text
        if inner == "getattr" and len(func.args) == 2:
            attr = to_val(folder.eval(func.args[1]))
            if attr.is_literal():
                return f"{_py_callee(func.args[0], aliases, folder, depth + 1)}.{attr.text}"
        return f"{inner}()"
    if isinstance(func, ast.Subscript):
        return f"{_py_callee(func.value, aliases, folder, depth + 1)}[]"
    return type(func).__name__


def python_facts(text: str) -> Facts:
    tree = parse_python(text)
    if tree is None:
        return [], []
    folder = py_folder(tree)
    aliases = _py_aliases(tree)
    assigns = [AssignFact(n, to_val(v), line, "python") for n, v, line in folder.facts]
    lines = text.splitlines()
    calls: list[CallFact] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        try:
            args: list[Val] = []
            for arg in node.args:
                value = folder.eval(arg.value if isinstance(arg, ast.Starred) else arg)
                args.append(to_val(value))
            kwargs = {k.arg: to_val(folder.eval(k.value)) for k in node.keywords if k.arg}
            callee = _py_callee(node.func, aliases, folder)
        except RecursionError:
            continue
        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
        if 1 <= node.lineno <= len(lines):
            if end_line == node.lineno:
                end_col = getattr(node, "end_col_offset", None)
                raw = lines[node.lineno - 1][node.col_offset : end_col]
            else:
                raw = "\n".join(lines[node.lineno - 1 : min(end_line, node.lineno + 3)])
        else:
            raw = callee
        raw = raw or callee
        calls.append(
            CallFact(callee, tuple(args), kwargs, node.lineno, node.col_offset + 1, _raw(raw),
                     "python")
        )  # fmt: skip
    calls.sort(key=lambda c: (c.line, c.col))
    return assigns, calls


# --- JavaScript / TypeScript ---------------------------------------------------------


def _module_name(folder: JSFolder, node: Any) -> str | None:
    """``require("m")`` / ``import("m")`` / ``await import("m")`` -> ``m``."""
    if node.type == "await_expression" and node.named_children:
        node = node.named_children[0]
    if node.type != "call_expression":
        return None
    func, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
    if func is None or args is None or folder.text(func) not in {"require", "import"}:
        return None
    first = args.named_children[0] if args.named_children else None
    if first is None:
        return None
    value = to_val(folder.eval(first))
    return value.text.removeprefix("node:") if value.is_literal() else None


def _js_aliases(folder: JSFolder, root: Any) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in walk(root):
        if node.type == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is None or value is None:
                continue
            suffix = ""
            if value.type == "member_expression":
                prop = value.child_by_field_name("property")
                obj = value.child_by_field_name("object")
                if prop is None or obj is None:
                    continue
                suffix, value = f".{folder.text(prop)}", obj
            module = _module_name(folder, value)
            if module is None:
                continue
            module += suffix
            if name.type == "identifier":
                aliases[folder.text(name)] = module
            elif name.type == "object_pattern":
                for part in name.named_children:
                    if part.type == "shorthand_property_identifier_pattern":
                        aliases[folder.text(part)] = f"{module}.{folder.text(part)}"
                    elif part.type == "pair_pattern":
                        key = part.child_by_field_name("key")
                        val = part.child_by_field_name("value")
                        if key is not None and val is not None and val.type == "identifier":
                            aliases[folder.text(val)] = f"{module}.{folder.text(key)}"
        elif node.type == "import_statement":
            source = node.child_by_field_name("source")
            if source is None:
                continue
            module = ts_string_literal(source, folder.src).removeprefix("node:")
            for clause in node.named_children:
                if clause.type != "import_clause":
                    continue
                for part in clause.named_children:
                    if part.type == "identifier":
                        aliases[folder.text(part)] = module
                    elif part.type == "namespace_import" and part.named_children:
                        aliases[folder.text(part.named_children[-1])] = module
                    elif part.type == "named_imports":
                        for spec in part.named_children:
                            imported = spec.child_by_field_name("name")
                            local = spec.child_by_field_name("alias") or imported
                            if imported is not None and local is not None:
                                aliases[folder.text(local)] = f"{module}.{folder.text(imported)}"
    return aliases


def _js_callee(folder: JSFolder, node: Any, aliases: dict[str, str], depth: int = 0) -> str:
    if depth > 20:
        return "?"
    kind = node.type
    if kind == "identifier":
        name = folder.text(node)
        return aliases.get(name, name)
    if kind == "member_expression":
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if obj is None or prop is None:
            return folder.text(node)[:80]
        module = _module_name(folder, obj)
        base = module if module is not None else _js_callee(folder, obj, aliases, depth + 1)
        return f"{base}.{folder.text(prop)}"
    if kind == "subscript_expression":
        obj, idx = node.child_by_field_name("object"), node.child_by_field_name("index")
        if obj is not None and idx is not None:
            key = to_val(folder.eval(idx))
            base = _js_callee(folder, obj, aliases, depth + 1)
            return f"{base}.{key.text}" if key.is_literal() else f"{base}[]"
    if kind in {"parenthesized_expression", "sequence_expression"} and node.named_children:
        # (0, eval)(...) is an indirect eval: the last expression is the callee.
        return _js_callee(folder, node.named_children[-1], aliases, depth + 1)
    if kind == "call_expression":
        module = _module_name(folder, node)
        if module is not None:
            return module
        func = node.child_by_field_name("function")
        return f"{_js_callee(folder, func, aliases, depth + 1)}()" if func is not None else "?"
    if kind == "new_expression":
        # Only reached as the callee of a call: ``new Function("...")()``.
        ctor = node.child_by_field_name("constructor")
        return f"{_js_callee(folder, ctor, aliases, depth + 1)}()" if ctor is not None else "?"
    return folder.text(node)[:80]


def js_facts(data: bytes, lang: str = "javascript") -> Facts:
    parsed = js_folder(data, lang)
    if parsed is None:
        return [], []
    folder, root = parsed
    aliases = _js_aliases(folder, root)
    assigns = [AssignFact(n, to_val(v), line, lang) for n, v, line in folder.facts]
    calls: list[CallFact] = []
    for node in walk(root):
        if node.type not in {"call_expression", "new_expression"}:
            continue
        target = node.child_by_field_name("function" if node.type == "call_expression" else
                                          "constructor")  # fmt: skip
        if target is None:
            continue
        args: list[Val] = []
        kwargs: dict[str, Val] = {}
        for value in _js_args(folder, node):
            if isinstance(value, dict):
                kwargs.update({k: to_val(v) for k, v in value.items()})
            args.append(to_val(value))
        callee = _js_callee(folder, target, aliases)
        calls.append(
            CallFact(callee, tuple(args), kwargs, node_line(node), node_col(node),
                     _raw(folder.text(node)), lang)
        )  # fmt: skip
    return assigns, calls


def _js_args(folder: JSFolder, node: Any) -> list[Value]:
    args = node.child_by_field_name("arguments")
    if args is None or args.type == "template_string":  # tagged template
        return []
    out: list[Value] = []
    for child in args.named_children:
        if child.type == "comment":
            continue
        if child.type == "spread_element" and child.named_children:
            inner = folder.eval(child.named_children[0])
            out.extend(inner if isinstance(inner, list) else [inner])
        else:
            out.append(folder.eval(child))
    return out


# --- Rust ----------------------------------------------------------------------------


class _RustCtx:
    def __init__(self, src: bytes) -> None:
        self.src = src
        self.uses: dict[str, str] = {}
        self.env: dict[str, Val] = {}

    def text(self, node: Any) -> str:
        return node_text(node, self.src)

    def collect_uses(self, node: Any, prefix: str = "") -> None:
        kind = node.type
        if kind == "use_declaration":
            arg = node.child_by_field_name("argument")
            if arg is not None:
                self.collect_uses(arg)
        elif kind in {"scoped_identifier", "identifier"}:
            full = f"{prefix}{self.text(node)}"
            self.uses[full.rsplit("::", 1)[-1]] = full
        elif kind == "use_as_clause":
            path, alias = node.child_by_field_name("path"), node.child_by_field_name("alias")
            if path is not None and alias is not None:
                self.uses[self.text(alias)] = f"{prefix}{self.text(path)}"
        elif kind == "scoped_use_list":
            path, items = node.child_by_field_name("path"), node.child_by_field_name("list")
            new_prefix = f"{prefix}{self.text(path)}::" if path is not None else prefix
            if items is not None:
                for child in items.named_children:
                    self.collect_uses(child, new_prefix)
        elif kind == "use_list":
            for child in node.named_children:
                self.collect_uses(child, prefix)

    def callee(self, node: Any, depth: int = 0) -> str:
        if depth > 20:
            return "?"
        kind = node.type
        if kind in {"identifier", "scoped_identifier"}:
            text = self.text(node)
            head, sep, rest = text.partition("::")
            resolved = self.uses.get(head)
            return f"{resolved}{sep}{rest}" if resolved else text
        if kind == "field_expression":
            value, field = node.child_by_field_name("value"), node.child_by_field_name("field")
            if value is not None and field is not None:
                return f"{self.callee(value, depth + 1)}.{self.text(field)}"
        if kind == "call_expression":
            func = node.child_by_field_name("function")
            return f"{self.callee(func, depth + 1)}()" if func is not None else "?"
        if kind == "generic_function":
            func = node.child_by_field_name("function")
            return self.callee(func, depth + 1) if func is not None else "?"
        return self.text(node)[:80]

    def eval(self, node: Any, depth: int = 0) -> Val:
        kind = node.type
        if depth > 20:
            return Val.unknown("<depth>")
        if kind == "string_literal":
            return Val.lit(ts_string_literal(node, self.src))
        if kind == "raw_string_literal":
            raw = self.text(node)
            body = raw[1:].strip("#")
            return Val.lit(body[1:-1] if len(body) >= 2 else body)
        if kind == "identifier":
            name = self.text(node)
            return self.env.get(name, Val.unknown(f"${{{name}}}"))
        if kind in {"reference_expression", "parenthesized_expression"} and node.named_children:
            return self.eval(node.named_children[-1], depth + 1)
        if kind == "macro_invocation":
            name = node.child_by_field_name("macro")
            literals = self.macro_args(node)
            if name is not None and self.text(name) == "concat" and literals:
                return Val.concat(literals)
        return Val.unknown(self.text(node)[:80])

    def macro_args(self, node: Any) -> list[Val]:
        out: list[Val] = []
        for child in node.named_children:
            if child.type == "token_tree":
                out.extend(
                    self.eval(tok)
                    for tok in child.named_children
                    if tok.type in {"string_literal", "raw_string_literal", "identifier"}
                )
        return out


def rust_facts(data: bytes) -> Facts:
    tree = parse_tree("rust", data)
    if tree is None:
        return [], []
    ctx = _RustCtx(data)
    assigns: list[AssignFact] = []
    calls: list[CallFact] = []
    nodes = list(walk(tree.root_node))
    for node in nodes:
        if node.type == "use_declaration":
            ctx.collect_uses(node)
    for node in nodes:
        kind = node.type
        if kind in {"let_declaration", "const_item", "static_item"}:
            name = node.child_by_field_name("pattern" if kind == "let_declaration" else "name")
            value = node.child_by_field_name("value")
            if name is not None and value is not None and name.type == "identifier":
                val = ctx.eval(value)
                if val.kind != "unknown":
                    ctx.env[ctx.text(name)] = val
                    assigns.append(AssignFact(ctx.text(name), val, node_line(node), "rust"))
        elif kind == "call_expression":
            func, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            if func is None:
                continue
            vals = tuple(ctx.eval(a) for a in args.named_children) if args is not None else ()
            calls.append(
                CallFact(ctx.callee(func), vals, {}, node_line(node), node_col(node),
                         _raw(ctx.text(node)), "rust")
            )  # fmt: skip
        elif kind == "macro_invocation":
            name = node.child_by_field_name("macro")
            if name is None:
                continue
            macro = ctx.callee(name)
            if macro.rsplit("::", 1)[-1] in _RUST_NOISY_MACROS:
                continue
            calls.append(
                CallFact(f"{macro}!", tuple(ctx.macro_args(node)), {}, node_line(node),
                         node_col(node), _raw(ctx.text(node)), "rust")
            )  # fmt: skip
    return assigns, calls
