"""Named dependency ecosystems have explicit coverage boundaries, without findings."""

from pathlib import Path

import pytest

from helpers import materialize
from repovet.models import CoverageStatus
from repovet.scanning import ScanOptions, scan_local


@pytest.mark.parametrize(
    ("path", "scope"),
    [
        ("Cargo.lock", "dependencies:rust"),
        ("build.gradle.kts", "dependencies:jvm"),
        ("demo.csproj", "dependencies:dotnet"),
        ("packages.lock.json", "dependencies:dotnet"),
    ],
)
def test_named_unsupported_dependency_ecosystem(tmp_path: Path, path: str, scope: str) -> None:
    root = materialize(tmp_path / "repo", {path: "{}\n"})
    result = scan_local(ScanOptions(str(root), offline=True)).result
    assert any(
        item.scope == scope and item.status is CoverageStatus.UNSUPPORTED
        for item in result.coverage
    )
    assert not any(finding.rule_id == "RC-DEP-014" for finding in result.findings)


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("package.json", '{"dependencies": {}}\n'),
        ("requirements.txt", "requests==2.32.3\n"),
        ("Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n'),
        ("go.mod", "module example.invalid/demo\n\ngo 1.22\n"),
        ("Gemfile", 'source "https://rubygems.org"\n'),
        ("composer.json", '{"name": "demo/pkg"}\n'),
        ("pom.xml", "<project><modelVersion>4.0.0</modelVersion></project>\n"),
    ],
)
def test_supported_manifest_does_not_claim_unknown_ecosystems(
    tmp_path: Path, path: str, content: str
) -> None:
    root = materialize(tmp_path / "repo", {path: content})
    result = scan_local(ScanOptions(str(root), offline=True)).result
    assert not any(
        item.scope
        in {
            "dependencies:rust",
            "dependencies:go",
            "dependencies:ruby",
            "dependencies:php",
            "dependencies:jvm",
            "dependencies:dotnet",
        }
        for item in result.coverage
    )
    assert any(item.scope == "dependencies:contents" for item in result.coverage)
    assert not any(finding.rule_id == "RC-DEP-014" for finding in result.findings)
