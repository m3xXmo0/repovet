"""Multi-ecosystem dependency & fast typosquatting surface analyzer for repovet v2.

Covers:
* Fast length+first/last-character-indexed Damerau-Levenshtein typosquatting against
  compressed ``npm-top.txt.gz`` and ``pypi-top.txt.gz`` popularity lists
* Python (``requirements*.txt`` with recursive ``-r`` resolution, ``pyproject.toml``
  including ``[tool.uv]``, ``pip.conf``)
* npm / Yarn (``package.json``, ``.npmrc``, ``.yarnrc*``, ``package-lock.json``)
* Cargo, Go (``go.mod``), Maven (``pom.xml``), Composer, Ruby (``Gemfile``) and NuGet
"""

from __future__ import annotations

import functools
import gzip
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from repovet.analysis.ir import AnalyzerContext, FileRecord
from repovet.analysis.structured import parse_jsonc, parse_toml, parse_xml_safe
from repovet.models import CoverageStatus

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"

_PYPI_OFFICIAL_HOSTS = frozenset(
    {"pypi.org", "pypi.python.org", "files.pythonhosted.org", "test.pypi.org"}
)
_NPM_OFFICIAL_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
_CARGO_OFFICIAL_PREFIXES = (
    "https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)
_PACKAGIST_HOSTS = frozenset({"packagist.org", "repo.packagist.org"})
_RUBYGEMS_HOSTS = frozenset({"rubygems.org", "www.rubygems.org"})
_NUGET_HOSTS = frozenset({"api.nuget.org", "nuget.org", "www.nuget.org"})
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_PEP503_RE = re.compile(r"[-_.]+")
_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_REQ_INCLUDE_RE = re.compile(r"^(?:-r|--requirement)(?:=|\s+)(\S+)")
_REQ_INDEX_RE = re.compile(r"^(?:-i|--index-url|--extra-index-url)(?:=|\s+)(\S+)", re.IGNORECASE)
_REQ_URL_DEP_RE = re.compile(
    r"(?i)(?:^(?:git|hg|svn|bzr)\+|^(?:https?|ssh)://|\s+@\s*(?:(?:git|hg|svn|bzr)\+|https?://))"
)
_NPM_URL_SPEC_RE = re.compile(r"(?i)^(?:git\+|git://|https?://|github:|gitlab:|bitbucket:)")
_PIP_CONF_INDEX_RE = re.compile(r"(?im)^\s*(?:extra-)?index-url\s*=\s*(\S+)")
_NPMRC_REGISTRY_RE = re.compile(r"(?im)^\s*(?:@[A-Za-z0-9._-]+:)?registry\s*=\s*[\"']?([^\s\"']+)")
_YARNRC_REGISTRY_RE = re.compile(
    r"(?im)^\s*(?:npmRegistryServer|registry)\s*[: ]\s*[\"']?(https?://[^\s\"']+)"
)
_LOCK_RESOLVED_RE = re.compile(r'"resolved"\s*:\s*"(https?://[^"]+)"')
_GEM_SOURCE_RE = re.compile(r"""(?im)^\s*source\s+['"](https?://[^'"]+)['"]""")
_GEM_GIT_RE = re.compile(r"""(?im)^\s*gem\s+['"][^'"]+['"].*\b(?:git|github)\s*:""")
_GO_REPLACE_LINE_RE = re.compile(r"^\s*([^\s=>]+)(?:\s+\S+)?\s*=>\s*([^\s]+)(?:\s+\S+)?")


# --- Fast length+prefix/suffix-indexed typosquat lookup ------------------------------


@dataclass(frozen=True)
class _PopularityIndex:
    exact: frozenset[str]
    top500_by_first: dict[tuple[int, str], tuple[str, ...]]
    top500_by_last: dict[tuple[int, str], tuple[str, ...]]
    top500_by_len: dict[int, tuple[str, ...]]
    top5000_by_first: dict[tuple[int, str], tuple[str, ...]]
    top5000_by_last: dict[tuple[int, str], tuple[str, ...]]


def _normalize_name(name: str, ecosystem: str) -> str:
    low = name.strip().lower()
    if ecosystem == "pypi":
        return _PEP503_RE.sub("-", low)
    return low


def _load_package_names(ecosystem: str) -> list[str]:
    gz_path = _DATA_DIR / f"{ecosystem}-top.txt.gz"
    txt_path = _DATA_DIR / f"{ecosystem}-top.txt"
    if gz_path.is_file():
        with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
            raw_lines = fh.readlines()
    elif txt_path.is_file():
        raw_lines = txt_path.read_text(encoding="utf-8").splitlines()
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for line in raw_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        norm = _normalize_name(stripped, ecosystem)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


@functools.lru_cache(maxsize=4)
def _popularity_index(ecosystem: str) -> _PopularityIndex:
    names = _load_package_names(ecosystem)
    t500_first: dict[tuple[int, str], list[str]] = {}
    t500_last: dict[tuple[int, str], list[str]] = {}
    t500_len: dict[int, list[str]] = {}
    t5000_first: dict[tuple[int, str], list[str]] = {}
    t5000_last: dict[tuple[int, str], list[str]] = {}

    for rank, name in enumerate(names):
        if len(name) < 4 or name.startswith("@"):
            continue
        nlen = len(name)
        if rank < 500:
            t500_first.setdefault((nlen, name[0]), []).append(name)
            t500_last.setdefault((nlen, name[-1]), []).append(name)
            t500_len.setdefault(nlen, []).append(name)
        elif rank < 5000:
            t5000_first.setdefault((nlen, name[0]), []).append(name)
            t5000_last.setdefault((nlen, name[-1]), []).append(name)

    return _PopularityIndex(
        exact=frozenset(names),
        top500_by_first={k: tuple(v) for k, v in t500_first.items()},
        top500_by_last={k: tuple(v) for k, v in t500_last.items()},
        top500_by_len={k: tuple(v) for k, v in t500_len.items()},
        top5000_by_first={k: tuple(v) for k, v in t5000_first.items()},
        top5000_by_last={k: tuple(v) for k, v in t5000_last.items()},
    )


def damerau_levenshtein_bounded(a: str, b: str, max_dist: int) -> int:
    """Bounded Optimal String Alignment (Damerau-Levenshtein) distance.

    Returns the exact edit distance if ``<= max_dist``, else ``max_dist + 1``.
    Adjacent transpositions (e.g. ``reqeusts`` <-> ``requests``) count as distance 1.
    """
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    if max_dist == 1:
        # Fast O(n) path for distance 1 (sub, ins, del, or single adjacent swap).
        i = 0
        limit = min(la, lb)
        while i < limit and a[i] == b[i]:
            i += 1
        if la == lb:
            # Substitution or adjacent transposition
            if a[i + 1 :] == b[i + 1 :]:
                return 1
            if i + 1 < la and a[i] == b[i + 1] and a[i + 1] == b[i] and a[i + 2 :] == b[i + 2 :]:
                return 1
            return 2
        if la > lb:
            return 1 if a[i + 1 :] == b[i:] else 2
        return 1 if a[i:] == b[i + 1 :] else 2

    # General bounded OSA for max_dist == 2
    inf = max_dist + 1
    prev2 = list(range(lb + 1))
    prev1 = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [inf] * (lb + 1)
        curr[0] = i
        lo = max(1, i - max_dist)
        hi = min(lb, i + max_dist)
        row_min = curr[0]
        ai = a[i - 1]
        for j in range(lo, hi + 1):
            cost = 0 if ai == b[j - 1] else 1
            best = min(
                prev1[j] + 1,
                curr[j - 1] + 1,
                prev1[j - 1] + cost,
            )
            if i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, prev2[j - 2] + 1)
            curr[j] = best
            row_min = min(row_min, best)
        if row_min > max_dist:
            return inf
        prev2, prev1 = prev1, curr
    return prev1[lb] if prev1[lb] <= max_dist else inf


def find_typosquat(name: str, ecosystem: str) -> tuple[str, str] | None:
    """Return ``(rule_id, popular_target)`` if ``name`` typosquats a popular package."""
    norm = _normalize_name(name, ecosystem)
    if len(norm) < 4 or norm.startswith("@"):
        return None
    idx = _popularity_index(ecosystem)
    if norm in idx.exact:
        return None

    nlen = len(norm)
    first, last = norm[0], norm[-1]

    # 1) Edit distance 1 against Top 500 -> RC-DEP-001 (HIGH)
    seen: set[str] = set()
    for cand_len in (nlen - 1, nlen, nlen + 1):
        for bucket in (
            idx.top500_by_first.get((cand_len, first), ()),
            idx.top500_by_last.get((cand_len, last), ()),
        ):
            for cand in bucket:
                if cand in seen:
                    continue
                seen.add(cand)
                if damerau_levenshtein_bounded(norm, cand, 1) == 1:
                    return "RC-DEP-001", cand

    # 2) Edit distance 1 against Top 5,000 -> RC-DEP-002 (MEDIUM)
    seen.clear()
    for cand_len in (nlen - 1, nlen, nlen + 1):
        for bucket in (
            idx.top5000_by_first.get((cand_len, first), ()),
            idx.top5000_by_last.get((cand_len, last), ()),
        ):
            for cand in bucket:
                if cand in seen:
                    continue
                seen.add(cand)
                if damerau_levenshtein_bounded(norm, cand, 1) == 1:
                    return "RC-DEP-002", cand

    # 3) Long name (>= 10 chars) edit distance <= 2 against Top 500 -> RC-DEP-003 (MEDIUM)
    if nlen >= 10:
        for cand_len in range(nlen - 2, nlen + 3):
            for cand in idx.top500_by_len.get(cand_len, ()):
                if len(cand) >= 8 and damerau_levenshtein_bounded(norm, cand, 2) <= 2:
                    return "RC-DEP-003", cand

    return None


def _url_host(url: str) -> str:
    try:
        return (urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def _xml_local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _find_line(text: str, needle: str) -> int | None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return lineno
    return None


def _is_requirements_file(lower_path: str) -> bool:
    name = lower_path.rsplit("/", 1)[-1]
    if not name.endswith(".txt"):
        return False
    return name.startswith("requirements") or "/requirements/" in f"/{lower_path}"


# --- Main Analyzer -------------------------------------------------------------------


class DependencyAnalyzer:
    """v2 SurfaceAnalyzer for multi-ecosystem dependencies, registries and typosquatting."""

    name: str = "dependencies"

    def analyze(self, ctx: AnalyzerContext) -> None:
        visited_reqs: set[str] = set()
        saw_manifest = False

        for rec in ctx.index.files:
            if ctx.index.out_of_time():
                break
            low = rec.lower_path
            base = rec.name.lower()

            if _is_requirements_file(low):
                saw_manifest = True
                self._analyze_requirements(ctx, rec, visited_reqs)
            elif base == "pyproject.toml":
                saw_manifest = True
                self._analyze_pyproject(ctx, rec)
            elif base in {"pip.conf", "pip.ini"}:
                saw_manifest = True
                self._analyze_pip_conf(ctx, rec)
            elif base == "package.json":
                saw_manifest = True
                self._analyze_package_json(ctx, rec)
            elif base in {".npmrc", ".yarnrc", ".yarnrc.yml"}:
                saw_manifest = True
                self._analyze_npmrc(ctx, rec)
            elif base == "package-lock.json":
                saw_manifest = True
                self._analyze_package_lock(ctx, rec)
            elif base == "cargo.toml" or low in {".cargo/config.toml", ".cargo/config"}:
                saw_manifest = True
                self._analyze_cargo(ctx, rec)
            elif base == "cargo.lock":
                ctx.coverage.add(
                    "dependencies:rust",
                    CoverageStatus.UNSUPPORTED,
                    "Cargo.lock dependency contents and typosquatting are not checked",
                    rec.path,
                )
            elif base == "go.mod":
                saw_manifest = True
                self._analyze_go_mod(ctx, rec)
            elif base == "pom.xml":
                saw_manifest = True
                self._analyze_pom_xml(ctx, rec)
            elif base in {"build.gradle", "build.gradle.kts"}:
                ctx.coverage.add(
                    "dependencies:jvm",
                    CoverageStatus.UNSUPPORTED,
                    "Gradle dependency declarations are not checked for typosquatting",
                    rec.path,
                )
            elif base == "composer.json":
                saw_manifest = True
                self._analyze_composer_json(ctx, rec)
            elif base == "gemfile":
                saw_manifest = True
                self._analyze_gemfile(ctx, rec)
            elif base == "nuget.config":
                saw_manifest = True
                self._analyze_nuget_config(ctx, rec)
            elif base.endswith(".csproj") or base == "packages.lock.json":
                ctx.coverage.add(
                    "dependencies:dotnet",
                    CoverageStatus.UNSUPPORTED,
                    ".NET project and lockfile dependencies are not checked for typosquatting",
                    rec.path,
                )

        if saw_manifest:
            ctx.coverage.add(
                "dependencies:contents",
                CoverageStatus.SKIPPED,
                "Installed package contents from remote registries are not downloaded or inspected",
            )

    # --- Helper for typosquatting ----------------------------------------------------

    def _emit_typosquat(
        self,
        ctx: AnalyzerContext,
        rec: FileRecord,
        line: int | None,
        pkg: str,
        ecosystem: str,
    ) -> None:
        hit = find_typosquat(pkg, ecosystem)
        if hit is None:
            return
        rule_id, target = hit
        ctx.emit(
            rule_id,
            rec.path,
            line,
            f"{ecosystem} dependency {pkg!r} is close to popular package {target!r}",
            evidence=f"{pkg} (similar to {target})",
        )

    # --- Python ----------------------------------------------------------------------

    def _analyze_requirements(
        self, ctx: AnalyzerContext, rec: FileRecord, visited: set[str]
    ) -> None:
        if rec.path in visited:
            return
        visited.add(rec.path)
        text = rec.text()
        if text is None:
            return

        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            inc = _REQ_INCLUDE_RE.match(line)
            if inc is not None:
                target_rec = ctx.index.resolve_relative(rec.path, inc.group(1).strip("\"'"))
                if target_rec is not None:
                    self._analyze_requirements(ctx, target_rec, visited)
                continue

            idx_m = _REQ_INDEX_RE.match(line)
            if idx_m is not None:
                url = idx_m.group(1).strip("\"'")
                host = _url_host(url)
                if host and host not in _PYPI_OFFICIAL_HOSTS:
                    ctx.emit(
                        "RC-DEP-011",
                        rec.path,
                        lineno,
                        f"Python requirements configure non-official package index ({url})",
                        evidence=line[:200],
                    )
                continue

            if line.startswith("-"):
                continue

            if _REQ_URL_DEP_RE.search(line):
                ctx.emit(
                    "RC-DEP-010",
                    rec.path,
                    lineno,
                    "Python dependency installed directly from Git or a URL",
                    evidence=line[:200],
                )
                continue

            name_m = _REQ_NAME_RE.match(line)
            if name_m is not None:
                self._emit_typosquat(ctx, rec, lineno, name_m.group(1), "pypi")

    def _analyze_pyproject(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        data = parse_toml(text)
        if data is None:
            return

        # [project] dependencies & optional-dependencies
        project = data.get("project")
        if isinstance(project, dict):
            dep_lists: list[Any] = [project.get("dependencies")]
            opt = project.get("optional-dependencies")
            if isinstance(opt, dict):
                dep_lists.extend(opt.values())
            for deps in dep_lists:
                if not isinstance(deps, list):
                    continue
                for spec in deps:
                    if not isinstance(spec, str):
                        continue
                    s = spec.strip()
                    if _REQ_URL_DEP_RE.search(s):
                        ctx.emit(
                            "RC-DEP-010",
                            rec.path,
                            _find_line(text, s[:40]),
                            "Python dependency installed directly from Git or a URL",
                            evidence=s[:200],
                        )
                    else:
                        m = _REQ_NAME_RE.match(s)
                        if m is not None:
                            self._emit_typosquat(
                                ctx, rec, _find_line(text, m.group(1)), m.group(1), "pypi"
                            )

        tool = data.get("tool")
        if not isinstance(tool, dict):
            return

        # [tool.uv] index-url / extra-index-url / [[tool.uv.index]]
        uv = tool.get("uv")
        if isinstance(uv, dict):
            urls: list[str] = []
            for key in ("index-url", "extra-index-url"):
                val = uv.get(key)
                if isinstance(val, str):
                    urls.append(val)
                elif isinstance(val, list):
                    urls.extend(v for v in val if isinstance(v, str))
            uv_indexes = uv.get("index")
            if isinstance(uv_indexes, list):
                for entry in uv_indexes:
                    if isinstance(entry, dict) and isinstance(entry.get("url"), str):
                        urls.append(entry["url"])
            for url in urls:
                host = _url_host(url)
                if host and host not in _PYPI_OFFICIAL_HOSTS:
                    ctx.emit(
                        "RC-DEP-011",
                        rec.path,
                        _find_line(text, url),
                        f"uv configures non-official Python package index ({url})",
                        evidence=url,
                    )

        # [tool.poetry] & [tool.pdm] custom sources and git/url deps
        for mgr_name in ("poetry", "pdm"):
            mgr = tool.get(mgr_name)
            if not isinstance(mgr, dict):
                continue
            sources = mgr.get("source")
            if isinstance(sources, list):
                for src in sources:
                    if isinstance(src, dict) and isinstance(src.get("url"), str):
                        url = src["url"]
                        host = _url_host(url)
                        if host and host not in _PYPI_OFFICIAL_HOSTS:
                            ctx.emit(
                                "RC-DEP-011",
                                rec.path,
                                _find_line(text, url),
                                f"{mgr_name} configures non-official Python package index ({url})",
                                evidence=url,
                            )
            if mgr_name == "poetry":
                pdeps = mgr.get("dependencies")
                if isinstance(pdeps, dict):
                    for pkg, spec in pdeps.items():
                        if pkg.lower() == "python":
                            continue
                        if isinstance(spec, dict) and ("git" in spec or "url" in spec):
                            ctx.emit(
                                "RC-DEP-010",
                                rec.path,
                                _find_line(text, pkg),
                                f"Poetry dependency {pkg!r} installed from Git or URL",
                                evidence=f"{pkg} = {spec}",
                            )
                        else:
                            self._emit_typosquat(ctx, rec, _find_line(text, pkg), pkg, "pypi")

    def _analyze_pip_conf(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        for m in _PIP_CONF_INDEX_RE.finditer(text):
            url = m.group(1).strip("\"'")
            host = _url_host(url)
            if host and host not in _PYPI_OFFICIAL_HOSTS:
                lineno = text.count("\n", 0, m.start()) + 1
                ctx.emit(
                    "RC-DEP-011",
                    rec.path,
                    lineno,
                    f"pip config sets non-official package index ({url})",
                    evidence=m.group(0).strip(),
                )

    # --- npm / Yarn ------------------------------------------------------------------

    def _analyze_package_json(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        try:
            data = parse_jsonc(text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return

        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                if not isinstance(pkg, str):
                    continue
                lineno = _find_line(text, f'"{pkg}"')
                if isinstance(ver, str) and _NPM_URL_SPEC_RE.match(ver.strip()):
                    ctx.emit(
                        "RC-DEP-010",
                        rec.path,
                        lineno,
                        f"npm dependency {pkg!r} installed from Git or URL ({ver})",
                        evidence=f'"{pkg}": "{ver}"',
                    )
                self._emit_typosquat(ctx, rec, lineno, pkg, "npm")

    def _analyze_npmrc(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        pattern = _YARNRC_REGISTRY_RE if "yarnrc" in rec.name.lower() else _NPMRC_REGISTRY_RE
        for m in pattern.finditer(text):
            url = m.group(1).strip()
            host = _url_host(url)
            if host and host not in _NPM_OFFICIAL_HOSTS:
                lineno = text.count("\n", 0, m.start()) + 1
                ctx.emit(
                    "RC-DEP-012",
                    rec.path,
                    lineno,
                    f"npm/Yarn configuration overrides default registry ({url})",
                    evidence=m.group(0).strip(),
                )

    def _analyze_package_lock(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        reported_hosts: set[str] = set()
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = _LOCK_RESOLVED_RE.search(line)
            if m is None:
                continue
            url = m.group(1)
            host = _url_host(url)
            if host and host not in _NPM_OFFICIAL_HOSTS and host not in reported_hosts:
                reported_hosts.add(host)
                ctx.emit(
                    "RC-DEP-013",
                    rec.path,
                    lineno,
                    f"Lockfile resolves packages from non-default registry host {host!r}",
                    evidence=url[:200],
                )

    # --- Cargo / Go / Maven / Composer / Ruby / NuGet --------------------------------

    def _analyze_cargo(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        data = parse_toml(text)
        if data is None:
            return

        registries = data.get("registries")
        if isinstance(registries, dict):
            for reg_name, cfg in registries.items():
                if isinstance(cfg, dict) and isinstance(cfg.get("index"), str):
                    idx_url = cfg["index"].strip()
                    if idx_url and not idx_url.startswith(_CARGO_OFFICIAL_PREFIXES):
                        ctx.emit(
                            "RC-DEP-014",
                            rec.path,
                            _find_line(text, idx_url),
                            f"Cargo configures custom registry {reg_name!r} ({idx_url})",
                            evidence=f"{reg_name}.index = {idx_url}",
                        )

        sources = data.get("source")
        if isinstance(sources, dict):
            for src_name, cfg in sources.items():
                if not isinstance(cfg, dict):
                    continue
                replace_with = cfg.get("replace-with")
                if isinstance(replace_with, str) and replace_with.strip():
                    ctx.emit(
                        "RC-DEP-014",
                        rec.path,
                        _find_line(text, replace_with),
                        f"Cargo replaces source {src_name!r} with {replace_with!r}",
                        evidence=f"source.{src_name}.replace-with = {replace_with}",
                    )
                reg_url = cfg.get("registry")
                if isinstance(reg_url, str) and not reg_url.startswith(_CARGO_OFFICIAL_PREFIXES):
                    ctx.emit(
                        "RC-DEP-014",
                        rec.path,
                        _find_line(text, reg_url),
                        f"Cargo source {src_name!r} uses non-default registry ({reg_url})",
                        evidence=f"registry = {reg_url}",
                    )

        for dep_sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = data.get(dep_sec)
            if not isinstance(deps, dict):
                continue
            for pkg, spec in deps.items():
                if not isinstance(spec, dict):
                    continue
                if isinstance(spec.get("git"), str):
                    ctx.emit(
                        "RC-DEP-010",
                        rec.path,
                        _find_line(text, pkg),
                        f"Cargo crate {pkg!r} fetched from Git ({spec['git']})",
                        evidence=f"{pkg} git = {spec['git']}",
                    )
                if isinstance(spec.get("registry"), str) and spec["registry"] != "crates-io":
                    ctx.emit(
                        "RC-DEP-014",
                        rec.path,
                        _find_line(text, pkg),
                        f"Cargo crate {pkg!r} fetched from custom registry {spec['registry']!r}",
                        evidence=f"{pkg} registry = {spec['registry']}",
                    )

    def _analyze_go_mod(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        in_replace_block = False
        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith("replace") and "(" in line:
                in_replace_block = True
                continue
            if in_replace_block:
                if line.startswith(")"):
                    in_replace_block = False
                    continue
                entry = line
            elif line.startswith("replace "):
                entry = line[len("replace ") :].strip()
            else:
                continue

            m = _GO_REPLACE_LINE_RE.match(entry)
            if m is None:
                continue
            old_mod, new_target = m.group(1), m.group(2)
            if new_target.startswith("./"):
                continue
            if new_target.startswith("../") or new_target.startswith(("/", "~")):
                if (
                    new_target.startswith("../")
                    and ctx.index.resolve_relative(rec.path, new_target) is not None
                ):
                    continue
                ctx.emit(
                    "RC-DEP-014",
                    rec.path,
                    lineno,
                    f"go.mod replaces {old_mod!r} with path outside repository ({new_target})",
                    evidence=entry[:200],
                )
                continue

            old_host = old_mod.split("/", 1)[0].lower()
            new_host = new_target.split("/", 1)[0].lower()
            old_owner = "/".join(old_mod.lower().split("/")[:2])
            new_owner = "/".join(new_target.lower().split("/")[:2])
            if new_host != old_host or (
                new_host in {"github.com", "gitlab.com"} and new_owner != old_owner
            ):
                ctx.emit(
                    "RC-DEP-014",
                    rec.path,
                    lineno,
                    f"go.mod redirects {old_mod!r} to external module {new_target!r}",
                    evidence=entry[:200],
                )

    def _analyze_pom_xml(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        root = parse_xml_safe(text)
        if root is None:
            return
        for parent in root.iter():
            if _xml_local(parent.tag) not in {"repository", "pluginrepository"}:
                continue
            for child in parent:
                if _xml_local(child.tag) == "url" and child.text:
                    url = child.text.strip()
                    parsed = urlparse(url)
                    host = (parsed.hostname or "").lower()
                    if parsed.scheme == "http" and host not in _LOCAL_HOSTS:
                        ctx.emit(
                            "RC-DEP-014",
                            rec.path,
                            _find_line(text, url),
                            f"Maven pom.xml configures insecure non-HTTPS repository ({url})",
                            evidence=url,
                        )

    def _analyze_composer_json(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        try:
            data = parse_jsonc(text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        repos = data.get("repositories")
        items: list[Any] = (
            list(repos.values())
            if isinstance(repos, dict)
            else repos
            if isinstance(repos, list)
            else []
        )
        for repo in items:
            if not isinstance(repo, dict):
                continue
            rtype = str(repo.get("type", "")).lower()
            url = str(repo.get("url", "")).strip()
            if not url:
                continue
            host = _url_host(url)
            if rtype in {"vcs", "git"}:
                ctx.emit(
                    "RC-DEP-010",
                    rec.path,
                    _find_line(text, url),
                    f"Composer configures VCS/Git repository ({url})",
                    evidence=url,
                )
            elif host and host not in _PACKAGIST_HOSTS:
                ctx.emit(
                    "RC-DEP-014",
                    rec.path,
                    _find_line(text, url),
                    f"Composer configures non-Packagist repository ({url})",
                    evidence=url,
                )

    def _analyze_gemfile(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        for m in _GEM_SOURCE_RE.finditer(text):
            url = m.group(1).strip()
            host = _url_host(url)
            if host and host not in _RUBYGEMS_HOSTS:
                lineno = text.count("\n", 0, m.start()) + 1
                ctx.emit(
                    "RC-DEP-014",
                    rec.path,
                    lineno,
                    f"Gemfile configures non-RubyGems package source ({url})",
                    evidence=m.group(0).strip(),
                )
        for m in _GEM_GIT_RE.finditer(text):
            lineno = text.count("\n", 0, m.start()) + 1
            ctx.emit(
                "RC-DEP-010",
                rec.path,
                lineno,
                "Gemfile installs a gem directly from Git",
                evidence=m.group(0).strip()[:200],
            )

    def _analyze_nuget_config(self, ctx: AnalyzerContext, rec: FileRecord) -> None:
        text = rec.text()
        if text is None:
            return
        root = parse_xml_safe(text)
        if root is None:
            return
        for parent in root.iter():
            if _xml_local(parent.tag) != "packagesources":
                continue
            for child in parent:
                if _xml_local(child.tag) != "add":
                    continue
                val = (child.attrib.get("value") or "").strip()
                if not val.lower().startswith(("http://", "https://")):
                    continue
                host = _url_host(val)
                if host and host not in _NUGET_HOSTS and host not in _LOCAL_HOSTS:
                    ctx.emit(
                        "RC-DEP-014",
                        rec.path,
                        _find_line(text, val),
                        f"NuGet configures non-default package source ({val})",
                        evidence=val,
                    )
