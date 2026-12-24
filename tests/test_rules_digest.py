"""Effective rule digests are independent of installation paths and YAML layout."""

import re
from pathlib import Path

from repovet.catalog import default_catalog
from repovet.scanning import load_rule_dirs


def _write_custom_rule(directory: Path, *, rule_id: str = "RC-AUTO-901") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "custom.yaml").write_text(
        f"rules:\n"
        f"  - id: {rule_id}\n"
        f"    severity: high\n"
        f'    files: ["marker.txt"]\n'
        f'    literal: "marker"\n'
        f'    message: "Custom marker"\n',
        encoding="utf-8",
    )
    return directory


def test_digest_is_stable_and_tracks_ignored_rules() -> None:
    rules = default_catalog()
    assert re.fullmatch(r"[a-f0-9]{64}", rules.digest)
    assert rules.digest == default_catalog().digest
    assert rules.without(["RC-AUTO-020"]).digest != rules.digest


def test_digest_ignores_rule_installation_path_and_comments(tmp_path: Path) -> None:
    left = _write_custom_rule(tmp_path / "left", rule_id="RC-AUTO-901")
    right = _write_custom_rule(tmp_path / "right", rule_id="RC-AUTO-901")
    for path in right.glob("*.yaml"):
        path.write_text(
            "# An incidental comment.\n" + path.read_text(encoding="utf-8"), encoding="utf-8"
        )
    assert load_rule_dirs([str(left)])[0].digest == load_rule_dirs([str(right)])[0].digest
