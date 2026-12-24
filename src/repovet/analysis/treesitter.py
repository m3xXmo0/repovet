"""Lazy tree-sitter parsers for the four bundled MIT grammars (JS, TS/TSX, Bash, Rust).

Grammar wheels are imported only the first time a file of that language is parsed, so
a repository without Rust files never loads ``tree_sitter_rust``. Parsing builds a
syntax tree only; nothing in the parsed source is ever run.
"""

from __future__ import annotations

import functools
from collections.abc import Iterator
from typing import Any

SUPPORTED_LANGS = frozenset({"javascript", "typescript", "tsx", "bash", "rust"})
DEFAULT_MAX_BYTES = 512_000
DEFAULT_MAX_NODES = 400_000


def _language_capsule(lang: str) -> Any:
    # Plain static imports of the audited grammar packages (never dynamic imports).
    if lang == "javascript":
        import tree_sitter_javascript  # noqa: PLC0415 - lazy per-language load

        return tree_sitter_javascript.language()
    if lang in {"typescript", "tsx"}:
        import tree_sitter_typescript  # noqa: PLC0415 - lazy per-language load

        if lang == "tsx":
            return tree_sitter_typescript.language_tsx()
        return tree_sitter_typescript.language_typescript()
    if lang == "bash":
        import tree_sitter_bash  # noqa: PLC0415 - lazy per-language load

        return tree_sitter_bash.language()
    import tree_sitter_rust  # noqa: PLC0415 - lazy per-language load

    return tree_sitter_rust.language()


@functools.lru_cache(maxsize=len(SUPPORTED_LANGS))
def get_parser(lang: str) -> Any | None:
    """Cached ``tree_sitter.Parser`` for ``lang``, or ``None`` if unsupported/unavailable."""
    if lang not in SUPPORTED_LANGS:
        return None
    try:
        import tree_sitter  # noqa: PLC0415 - loaded only when a parser is needed

        return tree_sitter.Parser(tree_sitter.Language(_language_capsule(lang)))
    except (ImportError, ValueError, TypeError, OSError):
        return None


def loaded_languages() -> int:
    """How many grammars have been loaded so far (for tests and diagnostics)."""
    return get_parser.cache_info().currsize


def parse_tree(lang: str, source: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> Any | None:
    """Return a ``tree_sitter.Tree`` for ``lang`` in {'javascript', 'typescript', 'tsx',
    'bash', 'rust'}, or ``None`` if the language is unsupported or ``source`` is too large."""
    if lang not in SUPPORTED_LANGS or len(source) > max_bytes:
        return None
    parser = get_parser(lang)
    if parser is None:
        return None
    try:
        return parser.parse(source)
    except (ValueError, TypeError):
        return None


def node_text(node: Any, source: bytes) -> str:
    """Source text covered by ``node`` (UTF-8, undecodable bytes replaced)."""
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def node_line(node: Any) -> int:
    """1-based line on which ``node`` starts."""
    return int(node.start_point[0]) + 1


def node_col(node: Any) -> int:
    """1-based column (in bytes) at which ``node`` starts."""
    return int(node.start_point[1]) + 1


def walk(root: Any, *, max_nodes: int = DEFAULT_MAX_NODES) -> Iterator[Any]:
    """Pre-order (source order) traversal of named and unnamed nodes, bounded by
    ``max_nodes`` so pathological inputs cannot run away."""
    stack = [root]
    seen = 0
    while stack and seen < max_nodes:
        node = stack.pop()
        seen += 1
        yield node
        stack.extend(reversed(node.children))
