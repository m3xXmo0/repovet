"""Blind Red-Team evasion and benign look-alike benchmark suite.

The fixtures in ``tests/redteam_evasion/cases.yaml`` were authored independently during
Phase 2 without visibility into the v2 analyzer implementations. All hosts are inert
placeholders (``example.invalid`` or all-zero ``webhook.site``).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from repovet.models import Severity, counted
from repovet.scanning import ScanOptions, scan_local

CASES_PATH = Path(__file__).resolve().parent / "redteam_evasion" / "cases.yaml"
_SUITE: dict[str, Any] = yaml.safe_load(CASES_PATH.read_text(encoding="utf-8"))
_ATTACKS: list[dict[str, Any]] = list(_SUITE["attacks"])
_BENIGN: list[dict[str, Any]] = list(_SUITE["benign"])

_URL_RE = re.compile(r"https?://([^/\s\"'`<>)|]+)([^\s\"'`<>)|]*)")
_ALLOWED_URLS = {
    ("webhook.site", "/00000000-0000-0000-0000-000000000000"),
    ("github.com", "/org/repo.git"),
    ("maven.apache.org", "/POM/4.0.0"),
    ("www.w3.org", "/2001/XMLSchema-instance"),
}


def _scan_files(tmp_path: Path, files: dict[str, str]) -> tuple[Severity | None, list[str]]:
    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(content), encoding="utf-8")
    result = scan_local(ScanOptions(str(tmp_path), offline=True)).result
    active = counted(result.findings)
    top = max((f.severity for f in active), default=None)
    rules = sorted({f.rule_id for f in active})
    return top, rules


def test_redteam_fixtures_use_only_placeholder_urls() -> None:
    for group in (_ATTACKS, _BENIGN):
        for case in group:
            for rel, content in case["files"].items():
                for raw_host, rest in _URL_RE.findall(str(content)):
                    host = raw_host.lower()
                    is_placeholder = host == "example.invalid" or host.endswith(".example.invalid")
                    assert is_placeholder or (host, rest) in _ALLOWED_URLS, (
                        f"{case['id']}: {rel} references non-placeholder {host}{rest}"
                    )


@pytest.mark.parametrize("case", _ATTACKS, ids=lambda c: str(c["id"]))
def test_redteam_attack_detected(tmp_path: Path, case: dict[str, Any]) -> None:
    want = Severity.parse(case["min_severity"])
    got, rules = _scan_files(tmp_path, case["files"])
    assert got is not None and got >= want, (
        f"attack {case['id']} ({case['category']}): expected >= {want.label}, "
        f"got {got.label if got else 'none'} (rules={rules})"
    )


@pytest.mark.parametrize("case", _BENIGN, ids=lambda c: str(c["id"]))
def test_redteam_benign_stays_clean(tmp_path: Path, case: dict[str, Any]) -> None:
    cap = Severity.parse(case["max_severity"])
    got, rules = _scan_files(tmp_path, case["files"])
    assert got is None or got <= cap, (
        f"benign {case['id']} ({case['category']}): expected <= {cap.label}, "
        f"got {got.label if got else 'none'} (rules={rules})"
    )
