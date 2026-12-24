# repovet v2 — User & Operator Manual

Complete operational guide for **repovet 2.0.0**: CLI commands, exit codes, scenario verdicts, custom Mini-YAML rules, opt-in `--online` metadata, and opt-in `--ai-triage`.

---

## 1. Security Model & Guarantees

1. **Zero Execution:** Static analysis never executes repository code, shell scripts, build hooks, Git filters, or Python `import`s. Enforced statically by Ruff `TID251` (`banned-api`) and `tests/test_self_check.py`.
2. **Offline by Default:** Local scans open **zero network sockets** (verified by `tests/test_network_lock.py`). External calls only happen when you explicitly pass:
   - a GitHub URL target (fetches pack objects via `dulwich`, no checkout),
   - `--online` (queries `https://api.github.com` metadata), or
   - `--ai-triage URL` (sends redacted finding snippets to your configured endpoint).
   - Passing `--offline` strictly disables both `--online` and `--ai-triage`.
3. **Never Writes Inside the Checked Folder:** `-o FILE` refuses any path inside the scanned directory.

---

## 2. Commands & Stable Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Clean — no counted finding at or above `--fail-on` (default `high`) |
| `1` | Findings — at least one counted finding reached `--fail-on` |
| `2` | Usage / configuration error (invalid flags, bad `--rules` YAML, blocked `--ai-triage` URL, unknown `--ignore-rule`) |
| `3` | Analysis aborted (download/Git error, or `repovet diff` hit a blocking coverage gap) |

### `repovet scan PATH|URL`
```bash
repovet scan .
repovet scan . --format html -o ../report.html
repovet scan . --format sarif -o ../report.sarif --fail-on medium
repovet scan . --min-severity medium --details
repovet scan . --ignore-rule RC-BIN-006
repovet scan . --rules ./org-rules
repovet scan https://github.com/owner/repo --ref main --online
```

Key flags:
- `--format {text,json,sarif,html}`: Output format (`html` is 100% self-contained without `<script>`).
- `--fail-on {info,low,medium,high,critical}`: Exit code `1` threshold (default `high`).
- `--min-severity {info,low,medium,high,critical}`: Filter displayed findings (does not affect `--fail-on`).
- `--online`: Opt-in GitHub repository metadata enrichment (`RC-TRUST-*`, uses optional `GITHUB_TOKEN`/`GH_TOKEN`).
- `--offline`: Strictly disables all optional network adapters (`--online`, `--ai-triage`).
- `--rules DIR`: Load custom Mini-YAML signature rules (repeatable).
- `--ignore-rule ID`: Suppress a rule ID (repeatable; retired v1 IDs are still accepted cleanly).
- `--max-file-size SIZE`: Maximum file content size (default `2MB`).
- `--include-env-dirs`: Include `.venv`, `node_modules`, etc. (skipped by default).

### `repovet diff PATH --base REV | --base-report FILE`
Compares two local Git revisions **without checkout** directly from `.git/objects`:
```bash
repovet diff . --base main --head HEAD
repovet diff . --base-report ../baseline.json --head HEAD --format sarif -o ../diff.sarif
```
Fails (`exit 1`) only on new or worsened findings at/above `--fail-on`, or `exit 3` if changed non-image files could not be checked due to size/encoding limits.

### `repovet clone URL [DIR]`
Scans a GitHub repository in memory first, prints the summary, asks for confirmation (or uses `-y` only when clean), and writes a clean working tree directly from the verified Git objects — **no hooks, no filters, no LFS, no submodules, no symlinks**.

### `repovet rules list [--area AREA] [--markdown]`
Lists all active built-in rules (plus any `--rules DIR` custom rules).

---

## 3. Reading the v2 Report

1. **Verdict Banner:** `BLOCK`, `REVIEW`, or `NO FINDINGS` derived from counted findings across six scenarios (`INSTALL`, `BUILD`, `EDITOR`, `CI`, `AGENT`, `GIT`). Non-critical findings inside `test`/`docs`/`example` paths are dampened to `REVIEW` rather than `BLOCK`.
2. **Attack Chains:** Multi-file chains (`package.json:3 -> scripts/init.js -> scripts/drop.sh:4`) appear as one counted chain finding with tree steps in Terminal/HTML and native `codeFlows` in SARIF.
3. **Surface Inventory:** Benign execution surfaces (such as a clean `setup.py` or `build.rs` with no risky calls) are listed in the Surface Inventory rather than generating false alarms.
4. **Not Checked:** Always read this section — skipped oversized files, binary files, symlinks, submodules, and unresolved external `.git/config` includes are surfaced here.

---

## 4. Custom Rules (`--rules DIR`, Mini-YAML v2)

Place `.yaml` / `.yml` files in a folder passed via `--rules DIR`. Each file contains a list of rules (or `{rules: [...]}`):

```yaml
- id: CUSTOM-001
  title: Internal staging host referenced in repo
  severity: high
  files:
    - "**/*.js"
    - "**/*.py"
  literal: "internal-staging.corp.example"
  message: "Repository references internal staging host"
  recommendation: "Verify this reference before running."

- id: CUSTOM-002
  title: Custom credential wrapper call
  severity: medium
  files:
    - "scripts/**"
  pattern: "corp_vault_dump\\s*\\("
  message: "Script calls corp_vault_dump()"
```

Rules require `id`, `severity`, `files` (relative POSIX globs), `message`, and **exactly one of** `pattern` (regex <= 500 chars) or `literal` (substring <= 300 chars). Legacy v1 DSL keys (`check`, `combinations`, `signals`) are rejected with a clear migration error.

---

## 5. Opt-In AI Second Opinion (`--ai-triage`)

`--ai-triage` is **never imported or called** unless explicitly requested:

```bash
# Local Ollama (allowed by default on 127.0.0.1 / localhost / ::1)
repovet scan . \
  --ai-triage http://127.0.0.1:11434/v1/chat/completions \
  --ai-triage-model llama3.2

# Remote OpenAI-compatible endpoint (requires explicit --ai-triage-allow-remote AND https://)
export REPOVET_AI_API_KEY="sk-..."
repovet scan . \
  --ai-triage https://api.example.com/v1/chat/completions \
  --ai-triage-model gpt-4o-mini \
  --ai-triage-allow-remote
```

**Built-in Guardrails:**
- Rejects non-localhost URLs unless `--ai-triage-allow-remote` is passed AND scheme is `https://`.
- Disables HTTP 3xx redirects to prevent SSRF redirection.
- Sends only redacted, <=200-char finding snippets (never full repository files, zero tool/function calling).
- Validates strict JSON output (`likely_malicious` | `likely_benign` | `unsure`, reason <= 200 chars).
- **Advisory only:** AI triage **never** changes finding severities or CLI exit codes.
