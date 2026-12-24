<div align="center">

# repovet v2

**Statically vet any Git repository before you open, install, build, or hand it to an AI agent.**

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

</div>

**repovet v2** reads a local folder or GitHub repository strictly as untrusted data — it **never executes repository code**, **never runs Git hooks or filters**, and is **100% offline by default**.

Version 2.0 replaces the legacy 18-check YAML regex DSL with a fast, typed **semantic analysis engine** powered by Python `ast`, lazy MIT `tree-sitter` parsers (`JavaScript`, `TypeScript`, `Bash`, `Rust`), bounded intraprocedural constant folding & deobfuscation, multi-line shell variable/temp-file tracking, recursive in-repo `.git/config` include resolution, and a deep GitHub Actions taint graph.

---

## What repovet v2 Detects

- **Editor & Git Auto-Run:** VS Code `folderOpen` tasks (including helper-script chains), workspace interpreter hijacks, dev containers (`initializeCommand`), JetBrains `.idea/` run configs & watchers, Git hooks, buried bare repos, and `core.fsmonitor` (including recursive `[include]` / `[includeIf]`).
- **Install & Build Supply-Chain Attacks:** npm/Yarn/pnpm lifecycle scripts, Python `setup.py` / `pyproject.toml` / `.pth`, **CMake** (`file(DOWNLOAD)`, `execute_process`), **Maven `pom.xml`** (`exec-maven-plugin`, insecure repos), **Rust `build.rs`** (Tree-sitter), **Go `//go:generate`**, MSBuild, Gradle, Composer, and Ruby.
- **GitHub Actions CI Taint Graph:** `pull_request_target` / unguarded `workflow_run` checkouts, expression injection (direct, via `env:`, `steps.*.outputs`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`), `actions/github-script` injection, untrusted artifact download+exec, local composite actions, unpinned third-party actions, and `toJSON(secrets)` exfiltration — with strict `if:` guard evaluation.
- **Obfuscation & Variable-Split Evasion:** Resolves concatenated/joined/reversed hosts (`["webhook","site"].join(".")`), flags stored in variables (`spawnSync("claude", [SKIP, ...])`), temp-file variables (`DROP=/tmp/.x; curl -o "$DROP"; chmod +x "$DROP"; "$DROP"`), split Base64/Hex/CharCode payloads, `crypto` decrypt-and-exec, Trojan Source Bidi controls, GlassWorm variation selectors, and disguised binaries.
- **AI Agent & MCP Hijacks:** Structural checks for `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings*.json` (hooks, `Bash(*)`, `ANTHROPIC_BASE_URL`), Copilot `autoApprove`, plus multi-sentence EN/DE prompt-injection and hidden HTML comment detection in `CLAUDE.md` / `AGENTS.md` / `.cursorrules`.
- **Multi-Ecosystem Dependencies:** PyPI (`requirements*.txt` with `-r`, `pyproject.toml` incl. `[tool.uv]`), npm, Cargo, Go (`go.mod` `replace`), Maven, Composer, Ruby, and NuGet — plus length/prefix-indexed typosquatting against compressed top-package lists.

---

## Quick Start

```bash
# Install with uv / pipx / pip (Python 3.12+)
uv pip install -e .

# Scan a local folder (100% offline by default, zero sockets opened)
repovet scan /path/to/repo

# Scan a GitHub repository without running hooks, filters, LFS or submodules
repovet scan https://github.com/owner/repo

# Inspect first, then safely clone from the exact verified Git objects
repovet clone https://github.com/owner/repo

# Compare two local Git revisions in CI (fails only on new or worsened findings)
repovet diff . --base main --head HEAD --format sarif -o diff.sarif

# Opt-in GitHub repository trust metadata (never runs by default)
repovet scan https://github.com/owner/repo --online

# Opt-in AI second opinion (localhost Ollama by default; advisory only, never alters exit code)
repovet scan . --ai-triage http://127.0.0.1:11434/v1/chat/completions --ai-triage-model llama3.2

# Load custom organization signatures (Mini-YAML)
repovet scan . --rules ./my-rules
```

---

## Actionable Output & Formats

- **Terminal (`--format text`):** Clear top-level **Risk Verdict** (`BLOCK` / `REVIEW` / `NO FINDINGS`), a 6-scenario matrix (`INSTALL / BUILD / EDITOR / CI / AGENT / GIT`), visual **Attack-Chain Trees** (`entry -> helper -> sink`), separated **Surface Inventory**, and explicit **"Not checked"** coverage reporting.
- **Machine Formats:** `--format json` (schema 1.5 with `verdict`, `inventory`, `triage`), `--format sarif` (SARIF 2.1.0 with native `codeFlows` for chains), and `--format html` (single self-contained file, zero JavaScript or external resources).

---

## Verification & Benchmarks (`2.0.0`)

- **16/16 documented supply-chain reconstructions & 64/64 evasion variants detected (100%, 0 known gaps)** in ~2.6–5.7 s (vs. 60/64 in 34.0 s on v0.5.2).
- **Blind Red-Team Evasion Suite (`tests/redteam_evasion/`):** **26/26 attacks detected** across 9 categories (25/26 on first unseen blind run) and **16/16 benign look-alikes clean (0 medium+ false positives)**.
- **Test Suite:** **977/977 tests passing** (`pytest`), `ruff check .` clean (full zero-execution `banned-api` enforced), `mypy --strict src` clean (50 modules).

See **[MANUAL.md](MANUAL.md)** for full CLI flags, custom Mini-YAML rule syntax, `--online` and `--ai-triage` security guardrails, and **[RULES.md](RULES.md)** for the complete detection catalog.

## License

MIT — see [LICENSE](LICENSE).
