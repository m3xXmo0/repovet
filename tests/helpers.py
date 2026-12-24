"""Shared test helpers: fixtures are materialized only under tmp_path."""

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

_REPEAT_KEYS = {"prefix", "repeat", "count", "suffix"}
_ROOT = Path(__file__).resolve().parent.parent


def needs_measurement_data(path: Path) -> pytest.MarkDecorator:
    """Skip a test when ``path`` is recorded measurement data that the sdist leaves out
    (it is too large to ship). In a Git checkout a missing file still fails the test."""
    in_sdist = (_ROOT / "PKG-INFO").is_file()
    return pytest.mark.skipif(
        in_sdist and not path.is_file(), reason=f"{path.name} is not part of the sdist"
    )


def can_create(tmp_path: Path, requirement: str) -> bool:
    """Whether this machine can create what a fixture needs: ``symlinks``,
    ``case_sensitive_fs`` (two names differing only in case) or ``reserved_names``
    (Windows device names such as ``aux``)."""
    probe = tmp_path / f"probe-{requirement}"
    probe.mkdir(parents=True, exist_ok=True)
    try:
        if requirement == "symlinks":
            (probe / "link").symlink_to("target")
            return True
        if requirement == "case_sensitive_fs":
            (probe / "a").write_bytes(b"1")
            (probe / "A").write_bytes(b"2")
            return (probe / "a").read_bytes() == b"1"
        if requirement == "reserved_names":
            (probe / "aux").mkdir()
            (probe / "con.c").write_bytes(b"x")
            return (probe / "aux").is_dir() and (probe / "con.c").read_bytes() == b"x"
    except OSError:
        return False
    raise ValueError(f"unknown fixture requirement {requirement!r}")


def materialize(root: Path, files: Mapping[str, object]) -> Path:
    """Write fixture files. Text is written as UTF-8 bytes (no newline translation);
    ``{base64: ...}`` gives raw bytes; ``{prefix, repeat, count, suffix}`` gives
    ``prefix + repeat * count + suffix`` (long lines without huge fixtures);
    ``{symlink: target}`` creates a symbolic link (never followed by repovet)."""
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        parts = rel.split("/")
        if rel.startswith("/") or "\\" in rel or ":" in rel or ".." in parts:
            raise ValueError(f"fixture path must stay inside the repo: {rel!r}")
        target = root.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, str):
            target.write_bytes(content.encode("utf-8"))
        elif isinstance(content, dict) and set(content) == {"base64"}:
            target.write_bytes(base64.b64decode(str(content["base64"])))
        elif isinstance(content, dict) and {"repeat", "count"} <= set(content) <= _REPEAT_KEYS:
            text = (
                str(content.get("prefix", ""))
                + str(content["repeat"]) * int(content["count"])
                + str(content.get("suffix", ""))
            )
            target.write_bytes(text.encode("utf-8"))
        elif isinstance(content, dict) and set(content) == {"symlink"}:
            target.symlink_to(str(content["symlink"]))
        else:
            raise TypeError(f"unsupported fixture content for {rel!r}")
    return root


@dataclass
class MemFile:
    path: str
    data: bytes

    @property
    def size(self) -> int:
        return len(self.data)

    def read_bytes(self, limit: int) -> bytes:
        return self.data[:limit]
