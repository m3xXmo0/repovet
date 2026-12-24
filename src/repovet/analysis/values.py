"""Bounded 1-pass intraprocedural constant folding and deobfuscation.

Values are folded in source order with a flat environment: every binding sees the
bindings above it. Folding is purely syntactic; nothing is compiled or run. Strings are
capped at ``MAX_STR`` characters, lists at ``MAX_ITEMS`` and recursion at ``MAX_DEPTH``,
so hostile inputs degrade to ``Val.unknown`` instead of running away.

Arrays become argv-like values (elements joined with a space) when converted to ``Val``;
an explicit ``.join(sep)`` uses ``sep``.
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import contextlib
import re
import string
import urllib.parse
from typing import Any

from repovet.analysis.ir import Val
from repovet.analysis.treesitter import node_line, node_text, parse_tree, walk

MAX_STR = 65_536
MAX_DEPTH = 20
MAX_ITEMS = 4_096

type Value = Val | list[Value] | dict[str, Value]

_PRINTABLE = frozenset(string.printable)
_ENV_TAINT = ("process.env", "process.argv", "os.environ", "os.getenv", "sys.argv")


# --- shared helpers ------------------------------------------------------------------


def _cap(text: str) -> str:
    return text[:MAX_STR]


def _unknown(hint: str) -> Val:
    tainted = any(hint.startswith(t) for t in _ENV_TAINT)
    return Val.unknown(hint[:200], tainted=tainted, sources=(hint[:200],) if tainted else ())


def to_val(value: Value, sep: str = " ") -> Val:
    """Collapse a folded value to a ``Val``; lists are joined with ``sep``."""
    if isinstance(value, Val):
        return value
    if isinstance(value, dict):
        return Val.unknown("{...}")
    items: list[Val] = []
    for i, item in enumerate(value[:MAX_ITEMS]):
        if i and sep:
            items.append(Val.lit(sep))
        items.append(to_val(item, ","))
    out = Val.concat(items) if items else Val.lit("")
    if len(out.text) > MAX_STR:
        return Val(out.kind, _cap(out.text), (_cap(out.text),), out.tainted, out.sources)
    return out


def _concat(left: Value, right: Value) -> Val:
    return to_val([to_val(left, ","), to_val(right, ",")], "")


def _lit_text(value: Value) -> str | None:
    return value.text if isinstance(value, Val) and value.is_literal() else None


def plausible_text(text: str) -> bool:
    """Decoded output looks like readable text or a command, not random bytes."""
    if len(text) < 3:
        return False
    good = sum(1 for ch in text if ch in _PRINTABLE)
    return good / len(text) >= 0.95


def _bytes_text(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _b64(text: str) -> str | None:
    s = re.sub(r"\s+", "", text)
    if not s or len(s) > MAX_STR * 2 or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s):
        return None
    s = s.rstrip("=")
    s += "=" * (-len(s) % 4)
    try:
        if "-" in s or "_" in s:
            data = base64.urlsafe_b64decode(s)
        else:
            data = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _bytes_text(data)


def _hex(text: str) -> str | None:
    s = re.sub(r"\s+", "", text)
    s = s.removeprefix("0x").removeprefix("0X")
    if len(s) < 8 or len(s) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", s):
        return None
    try:
        return _bytes_text(bytes.fromhex(s))
    except ValueError:
        return None


def _char_codes(nums: list[str]) -> str | None:
    out: list[str] = []
    for raw in nums[:MAX_STR]:
        try:
            code = int(raw.strip(), 0)
        except ValueError:
            return None
        if not 0 <= code <= 0x10FFFF:
            return None
        out.append(chr(code))
    return "".join(out)


_FROM_CHAR_CODE = re.compile(r"String\.fromCharCode\s*\(([^()]*)\)")
_CHR_CALL = re.compile(r"\bchr\s*\(\s*(0[xX][0-9a-fA-F]+|\d+)\s*\)")
_ESC_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})+")


def _unescape_run(match: re.Match[str]) -> str:
    raw = match.group(0)
    parts = re.findall(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})", raw)
    return "".join(chr(int(a or b, 16)) for a, b in parts)


def decode_encoded(text: str, *, max_len: int = 65_536) -> str | None:
    """Decode base64 (standard/urlsafe, padded or not), hex (``\\x41`` escapes or long
    even hex), ``String.fromCharCode(...)`` or ``chr(...)`` sequences. Returns the
    decoded text only when it is plausible readable text, else ``None``."""
    s = text.strip()
    if not s or len(s) > max_len:
        return None
    candidates: list[str | None] = []
    calls = _FROM_CHAR_CODE.findall(s)
    if calls:
        candidates.append("".join(_char_codes(c.split(",")) or "" for c in calls))
    chrs = _CHR_CALL.findall(s)
    if len(chrs) >= 2:
        candidates.append(_char_codes(chrs))
    if _ESC_RUN.search(s):
        candidates.append(_ESC_RUN.sub(_unescape_run, s))
    candidates.extend((_hex(s), _b64(s)))
    for cand in candidates:
        if cand and cand != s and plausible_text(cand):
            return cand
    return None


# --- JavaScript / TypeScript ---------------------------------------------------------

_JS_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _js_escape(raw: str) -> str:
    body = raw[1:]
    if not body:
        return ""
    if body[0] == "x" and len(body) == 3:
        return chr(int(body[1:], 16))
    if body[0] == "u":
        digits = body[1:].strip("{}")
        try:
            return chr(int(digits, 16))
        except ValueError:
            return body
    if body[0] in "\r\n":
        return ""
    return _JS_ESCAPES.get(body[0], body[0])


def ts_string_literal(node: Any, src: bytes) -> str:
    out: list[str] = []
    for child in node.named_children:
        if child.type == "escape_sequence":
            out.append(_js_escape(node_text(child, src)))
        else:
            out.append(node_text(child, src))
    return _cap("".join(out))


class JSFolder:
    """Folds JS/TS expressions against an environment built in source order."""

    def __init__(self, src: bytes) -> None:
        self.src = src
        self.env: dict[str, Value] = {}
        self.facts: list[tuple[str, Value, int]] = []

    def text(self, node: Any) -> str:
        return node_text(node, self.src)

    def bind_all(self, root: Any) -> None:
        for node in walk(root):
            kind = node.type
            if kind == "variable_declarator":
                name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
                if name is not None and value is not None and name.type == "identifier":
                    self._bind(self.text(name), self.eval(value), node_line(node))
            elif kind in {"assignment_expression", "augmented_assignment_expression"}:
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                value = self.eval(right)
                key = self.text(left)
                if kind == "augmented_assignment_expression":
                    op = node.child_by_field_name("operator")
                    if op is None or self.text(op) != "+=":
                        continue
                    value = _concat(self.env.get(key, _unknown(key)), value)
                if left.type == "identifier":
                    self._bind(key, value, node_line(node))
                elif left.type in {"member_expression", "subscript_expression"}:
                    self._bind_member(left, value, node_line(node))

    def _bind(self, name: str, value: Value, line: int) -> None:
        self.env[name] = value
        self.facts.append((name, value, line))
        if isinstance(value, dict):
            for key, item in list(value.items())[:MAX_ITEMS]:
                self.facts.append((f"{name}.{key}", item, line))

    def _bind_member(self, left: Any, value: Value, line: int) -> None:
        obj = left.child_by_field_name("object")
        prop = left.child_by_field_name("property") or left.child_by_field_name("index")
        if obj is None or prop is None or obj.type != "identifier":
            return
        target = self.env.get(self.text(obj))
        key = _lit_text(self.eval(prop)) if prop.type != "property_identifier" else self.text(prop)
        if isinstance(target, dict) and key is not None:
            target[key] = value
            self.facts.append((f"{self.text(obj)}.{key}", value, line))

    def eval(self, node: Any, depth: int = 0) -> Value:
        if depth > MAX_DEPTH:
            return Val.unknown("<depth>")
        kind = node.type
        d = depth + 1
        if kind == "string":
            return Val.lit(ts_string_literal(node, self.src))
        if kind == "template_string":
            parts: list[Value] = []
            for child in node.named_children:
                if child.type == "template_substitution" and child.named_children:
                    parts.append(to_val(self.eval(child.named_children[0], d), ","))
                elif child.type == "escape_sequence":
                    parts.append(Val.lit(_js_escape(self.text(child))))
                elif child.type == "string_fragment":
                    parts.append(Val.lit(self.text(child)))
            return to_val(parts, "")
        if kind == "number":
            return Val.lit(self.text(node))
        if kind == "identifier":
            name = self.text(node)
            return self.env.get(name, _unknown(f"${{{name}}}"))
        if kind in {"parenthesized_expression", "as_expression", "non_null_expression"}:
            return self.eval(node.named_children[0], d) if node.named_children else Val.unknown()
        if kind == "binary_expression":
            op = node.child_by_field_name("operator")
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op is not None and self.text(op) == "+" and left is not None and right is not None:
                return _concat(self.eval(left, d), self.eval(right, d))
            return Val.unknown(self.text(node)[:80])
        if kind == "array":
            items: list[Value] = []
            for child in node.named_children[:MAX_ITEMS]:
                if child.type == "spread_element" and child.named_children:
                    inner = self.eval(child.named_children[0], d)
                    items.extend(inner if isinstance(inner, list) else [inner])
                else:
                    items.append(self.eval(child, d))
            return items
        if kind == "object":
            obj: dict[str, Value] = {}
            for pair in node.named_children[:MAX_ITEMS]:
                if pair.type == "pair":
                    k, v = pair.child_by_field_name("key"), pair.child_by_field_name("value")
                    if k is None or v is None:
                        continue
                    key = ts_string_literal(k, self.src) if k.type == "string" else self.text(k)
                    obj[key] = self.eval(v, d)
                elif pair.type == "shorthand_property_identifier":
                    name = self.text(pair)
                    obj[name] = self.env.get(name, _unknown(f"${{{name}}}"))
            return obj
        if kind == "member_expression":
            base_node = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            dotted = self.text(node)
            if base_node is not None and prop is not None:
                base = self.eval(base_node, d)
                if isinstance(base, dict):
                    return base.get(self.text(prop), _unknown(dotted))
            return _unknown(dotted)
        if kind == "subscript_expression":
            base_node, idx = node.child_by_field_name("object"), node.child_by_field_name("index")
            if base_node is not None and idx is not None:
                return _index(self.eval(base_node, d), self.eval(idx, d), self.text(node))
            return Val.unknown(self.text(node)[:80])
        if kind == "call_expression":
            return self._call(node, d)
        return Val.unknown(self.text(node)[:80])

    def _args(self, node: Any, depth: int) -> list[Value]:
        args = node.child_by_field_name("arguments")
        out: list[Value] = []
        if args is None:
            return out
        for child in args.named_children[:MAX_ITEMS]:
            if child.type == "spread_element" and child.named_children:
                inner = self.eval(child.named_children[0], depth)
                out.extend(inner if isinstance(inner, list) else [inner])
            elif child.type != "comment":
                out.append(self.eval(child, depth))
        return out

    def _call(self, node: Any, depth: int) -> Value:
        func = node.child_by_field_name("function")
        hint = self.text(node)[:80]
        if func is None:
            return Val.unknown(hint)
        args = self._args(node, depth)
        lits = [_lit_text(a) for a in args]
        fname = self.text(func)
        if fname == "String.fromCharCode":
            flat = [a for arg in args for a in (arg if isinstance(arg, list) else [arg])]
            codes = _char_codes([_lit_text(a) or "x" for a in flat])
            return Val.lit(codes) if codes is not None else Val.unknown(hint)
        if fname in {"atob", "window.atob"} and lits and lits[0] is not None:
            decoded = _b64(lits[0])
            return Val.lit(decoded) if decoded is not None else Val.unknown(hint)
        if fname in {"decodeURIComponent", "decodeURI", "unescape"} and lits and lits[0]:
            return Val.lit(urllib.parse.unquote(lits[0]))
        if func.type != "member_expression":
            return Val.unknown(hint)
        recv_node, prop = func.child_by_field_name("object"), func.child_by_field_name("property")
        if recv_node is None or prop is None:
            return Val.unknown(hint)
        method = self.text(prop)
        if method == "toString" and recv_node.type == "call_expression":
            buf = self._buffer_from(recv_node, depth)
            if buf is not None:
                return buf
        recv = self.eval(recv_node, depth)
        return _method(recv, method, args, hint)

    def _buffer_from(self, node: Any, depth: int) -> Val | None:
        func = node.child_by_field_name("function")
        if func is None or self.text(func) != "Buffer.from":
            return None
        args = [_lit_text(a) for a in self._args(node, depth)]
        if not args or args[0] is None:
            return None
        enc = (args[1] if len(args) > 1 else None) or "utf8"
        if enc == "base64":
            decoded = _b64(args[0])
        elif enc == "hex":
            decoded = _hex(args[0]) if len(args[0]) >= 2 else None
        else:
            decoded = args[0]
        return Val.lit(decoded) if decoded is not None else Val.unknown("<binary>")


def _index(base: Value, idx: Value, hint: str) -> Value:
    key = _lit_text(idx)
    if key is None:
        return Val.unknown(hint[:80])
    if isinstance(base, dict):
        return base.get(key, Val.unknown(hint[:80]))
    if isinstance(base, list) and key.lstrip("-").isdigit() and -len(base) <= int(key) < len(base):
        return base[int(key)]
    return Val.unknown(hint[:80])


def _method(recv: Value, method: str, args: list[Value], hint: str) -> Value:
    """String/array methods shared by JS and Python folding."""
    lits = [_lit_text(a) for a in args]
    text = _lit_text(recv)
    if method == "join" and isinstance(recv, list):
        sep = lits[0] if args else ","
        return to_val(recv, sep) if sep is not None else Val.unknown(hint)
    if method == "reverse" and isinstance(recv, list):
        return list(reversed(recv))
    if method == "concat":
        if isinstance(recv, list):
            out = list(recv)
            for a in args:
                out.extend(a if isinstance(a, list) else [a])
            return out[:MAX_ITEMS]
        return to_val([recv, *args], "")
    if text is None:
        return Val.unknown(hint)
    if method == "split" and lits and lits[0] is not None:
        pieces = list(text) if lits[0] == "" else text.split(lits[0])
        return [Val.lit(p) for p in pieces[:MAX_ITEMS]]
    if method in {"replace", "replaceAll"} and len(lits) == 2 and None not in lits:
        old, new = str(lits[0]), str(lits[1])
        if not old:
            return Val.lit(_cap(new + text if method == "replace" else new.join(("", *text, ""))))
        pieces = text.split(old, 1) if method == "replace" else text.split(old)
        return Val.lit(_cap(new.join(pieces)))
    simple = {
        "toString": text,
        "trim": text.strip(),
        "strip": text.strip(),
        "toLowerCase": text.lower(),
        "lower": text.lower(),
        "toUpperCase": text.upper(),
        "upper": text.upper(),
        "decode": text,
        "encode": text,
    }
    if method in simple:
        return Val.lit(simple[method], tainted=recv.tainted if isinstance(recv, Val) else False)
    return Val.unknown(hint)


def js_folder(source: bytes, lang: str = "javascript") -> tuple[JSFolder, Any] | None:
    """Parse and fold ``source``; returns the folder (env + facts) and tree root."""
    tree = parse_tree(lang, source)
    if tree is None:
        return None
    folder = JSFolder(source)
    folder.bind_all(tree.root_node)
    return folder, tree.root_node


def fold_js_values(source: bytes, lang: str = "javascript") -> dict[str, Val]:
    """Final folded value of every ``const``/``let``/``var``/assignment binding (and
    ``obj.key`` for object literal properties) in a JS/TS/TSX source."""
    parsed = js_folder(source, lang)
    if parsed is None:
        return {}
    return {name: to_val(value) for name, value, _ in parsed[0].facts}


# --- Python --------------------------------------------------------------------------


def _dotted(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return None if base is None else f"{base}.{node.attr}"
    return None


class PyFolder:
    """Folds Python expressions from ``ast`` (never compiled or executed)."""

    def __init__(self) -> None:
        self.env: dict[str, Value] = {}
        self.facts: list[tuple[str, Value, int]] = []

    def bind_all(self, tree: ast.AST) -> None:
        stmts = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Assign | ast.AnnAssign | ast.AugAssign | ast.NamedExpr)
        ]
        stmts.sort(key=lambda n: (n.lineno, n.col_offset))
        for stmt in stmts:
            if stmt.value is None:
                continue
            value = self.eval(stmt.value)
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    self._bind(target, value, stmt.lineno)
            elif isinstance(stmt, ast.AugAssign):
                name = _dotted(stmt.target)
                if isinstance(stmt.op, ast.Add) and name is not None:
                    prev = self.env.get(name, _unknown(name))
                    if isinstance(prev, list) and isinstance(value, list):
                        self._bind(stmt.target, (prev + value)[:MAX_ITEMS], stmt.lineno)
                    else:
                        self._bind(stmt.target, _concat(prev, value), stmt.lineno)
            else:
                self._bind(stmt.target, value, stmt.lineno)

    def _bind(self, target: ast.expr, value: Value, line: int) -> None:
        if isinstance(target, ast.Tuple | ast.List):
            if isinstance(value, list) and len(value) == len(target.elts):
                for elt, item in zip(target.elts, value, strict=True):
                    self._bind(elt, item, line)
            return
        if isinstance(target, ast.Subscript):
            base = _dotted(target.value)
            obj = self.env.get(base) if base else None
            key = _lit_text(self.eval(target.slice))
            if isinstance(obj, dict) and key is not None:
                obj[key] = value
                self.facts.append((f"{base}.{key}", value, line))
            return
        name = _dotted(target)
        if name is None:
            return
        self.env[name] = value
        self.facts.append((name, value, line))
        if isinstance(value, dict):
            for key, item in list(value.items())[:MAX_ITEMS]:
                self.facts.append((f"{name}.{key}", item, line))

    def eval(self, node: ast.expr, depth: int = 0) -> Value:
        if depth > MAX_DEPTH:
            return Val.unknown("<depth>")
        d = depth + 1
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bytes):
                text = _bytes_text(node.value)
                return Val.lit(_cap(text)) if text is not None else Val.unknown("<bytes>")
            return Val.lit(_cap(str(node.value)))
        if isinstance(node, ast.Name):
            return self.env.get(node.id, _unknown(f"${{{node.id}}}"))
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, int)
        ):
            return Val.lit(str(-node.operand.value))
        if isinstance(node, ast.JoinedStr):
            parts: list[Value] = []
            for part in node.values:
                expr = part.value if isinstance(part, ast.FormattedValue) else part
                parts.append(to_val(self.eval(expr, d), ","))
            return to_val(parts, "")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.eval(node.left, d), self.eval(node.right, d)
            if isinstance(left, list) and isinstance(right, list):
                return (left + right)[:MAX_ITEMS]
            return _concat(left, right)
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            items: list[Value] = []
            for elt in node.elts[:MAX_ITEMS]:
                if isinstance(elt, ast.Starred):
                    inner = self.eval(elt.value, d)
                    items.extend(inner if isinstance(inner, list) else [inner])
                else:
                    items.append(self.eval(elt, d))
            return items
        if isinstance(node, ast.Dict):
            out: dict[str, Value] = {}
            for k, v in zip(node.keys[:MAX_ITEMS], node.values[:MAX_ITEMS], strict=False):
                key = _lit_text(self.eval(k, d)) if k is not None else None
                if key is not None:
                    out[key] = self.eval(v, d)
            return out
        if isinstance(node, ast.Subscript):
            return self._subscript(node, d)
        if isinstance(node, ast.Call):
            return self._call(node, d)
        if isinstance(node, ast.GeneratorExp | ast.ListComp):
            return self._comprehension(node, d)
        dotted = _dotted(node)
        if dotted is not None:
            return self.env.get(dotted, _unknown(dotted))
        return Val.unknown(type(node).__name__)

    def _subscript(self, node: ast.Subscript, depth: int) -> Value:
        base = self.eval(node.value, depth)
        hint = _dotted(node.value) or "subscript"
        if isinstance(node.slice, ast.Slice):
            text = _lit_text(base)
            bounds: list[int | None] = []
            for part in (node.slice.lower, node.slice.upper, node.slice.step):
                raw = _lit_text(self.eval(part, depth)) if part is not None else None
                if part is not None and (raw is None or not raw.lstrip("-").isdigit()):
                    return Val.unknown(hint)
                bounds.append(int(raw) if raw is not None else None)
            if bounds[2] == 0:
                return Val.unknown(hint)
            sl = slice(bounds[0], bounds[1], bounds[2])
            if text is not None:
                return Val.lit(text[sl])
            if isinstance(base, list):
                return base[sl]
            return Val.unknown(hint)
        if hint.startswith(("os.environ", "sys.argv")):
            key = _lit_text(self.eval(node.slice, depth)) or ""
            return _unknown(f"{hint}[{key}]")
        return _index(base, self.eval(node.slice, depth), hint)

    def _comprehension(self, node: ast.GeneratorExp | ast.ListComp, depth: int) -> Value:
        if len(node.generators) != 1 or node.generators[0].ifs:
            return Val.unknown("comprehension")
        gen = node.generators[0]
        source = self.eval(gen.iter, depth)
        if isinstance(source, Val) and source.is_literal():
            source = [Val.lit(ch) for ch in source.text[:MAX_ITEMS]]
        if not isinstance(source, list) or not isinstance(gen.target, ast.Name):
            return Val.unknown("comprehension")
        name, saved = gen.target.id, self.env.get(gen.target.id)
        out: list[Value] = []
        for item in source[:MAX_ITEMS]:
            self.env[name] = item
            out.append(self.eval(node.elt, depth))
        if saved is None:
            self.env.pop(name, None)
        else:
            self.env[name] = saved
        return out

    def _call(self, node: ast.Call, depth: int) -> Value:
        fname = _dotted(node.func) or ""
        hint = f"{fname}()"
        args = [self.eval(a, depth) for a in node.args[:MAX_ITEMS]]
        lits = [_lit_text(a) for a in args]
        if fname in {"os.getenv", "os.environ.get", "input"}:
            key = lits[0] if lits and lits[0] is not None else ""
            return Val.unknown(f"{fname}({key})", tainted=True, sources=(f"{fname}({key})",))
        last = fname.rsplit(".", 1)[-1]
        first = lits[0] if lits else None
        if last == "chr" and first is not None:
            codes = _char_codes([first])
            return Val.lit(codes) if codes is not None else Val.unknown(hint)
        if last in {"b64decode", "urlsafe_b64decode", "decodebytes", "a2b_base64"}:
            decoded = _b64(first) if first is not None else None
            return Val.lit(decoded) if decoded is not None else Val.unknown(hint)
        if last in {"fromhex", "unhexlify", "a2b_hex", "b16decode"}:
            decoded = _hex(first) if first is not None and len(first) >= 2 else None
            return Val.lit(decoded) if decoded is not None else Val.unknown(hint)
        if fname == "codecs.decode" and first is not None and len(lits) > 1:
            if lits[1] in {"rot13", "rot_13"}:
                return Val.lit(codecs.decode(first, "rot13"))
            if lits[1] in {"hex", "base64"}:
                decoded = _hex(first) if lits[1] == "hex" else _b64(first)
                return Val.lit(decoded) if decoded is not None else Val.unknown(hint)
        if fname == "str" and args:
            return to_val(args[0])
        if fname == "reversed" and args:
            seq = args[0]
            if isinstance(seq, list):
                return list(reversed(seq))
            return [Val.lit(c) for c in reversed(first)] if first is not None else seq
        if not isinstance(node.func, ast.Attribute):
            return Val.unknown(hint)
        recv = self.eval(node.func.value, depth)
        method = node.func.attr
        if method == "join":
            sep = _lit_text(recv)
            joined = args[0] if args else None
            if sep is None or joined is None:
                return Val.unknown(hint)
            if isinstance(joined, Val) and joined.is_literal():
                joined = [Val.lit(c) for c in joined.text[:MAX_STR]]
            return to_val(joined, sep) if isinstance(joined, list) else Val.unknown(hint)
        if method == "format" and _lit_text(recv) is not None:
            return _py_format(str(_lit_text(recv)), args)
        return _method(recv, method, args, hint)


def _py_format(template: str, args: list[Value]) -> Val:
    pieces = re.split(r"(\{\d*\})", template)
    out: list[Value] = []
    auto = 0
    for piece in pieces:
        m = re.fullmatch(r"\{(\d*)\}", piece)
        if m is None:
            out.append(Val.lit(piece.replace("{{", "{").replace("}}", "}")))
            continue
        idx = int(m.group(1)) if m.group(1) else auto
        auto += 1
        out.append(to_val(args[idx]) if idx < len(args) else Val.unknown(piece))
    return to_val(out, "")


def parse_python(source: str) -> ast.Module | None:
    """``ast.parse`` only (never compiles to bytecode or executes)."""
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def py_folder(tree: ast.AST) -> PyFolder:
    folder = PyFolder()
    with contextlib.suppress(RecursionError):
        folder.bind_all(tree)
    return folder


def fold_python_values(source: str) -> dict[str, Val]:
    """Final folded value of every module/function ``Assign``/``AnnAssign`` binding."""
    tree = parse_python(source)
    if tree is None:
        return {}
    return {name: to_val(value) for name, value, _ in py_folder(tree).facts}
