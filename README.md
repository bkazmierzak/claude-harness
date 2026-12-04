# claude-harness

A modular, non-destructive verification and plan-integrity harness for [Claude Code](https://docs.anthropic.com/en/docs/claude-code).

`claude-harness` layers deterministic verification gates, a disk-backed multi-phase plan engine, and OS/tool-level guardrails on top of your existing `~/.claude` configuration without overwriting your personal settings, themes, plugins, MCP servers, or unrelated skills.

---

## Key Capabilities

- **Deterministic Verification Gates (`verification` + `verification-kit`)**: PreToolUse guards for Bash and file edits, session-pinned `just check-fast` stop verification running inside contained sandboxes, read-only clean-room diff review (`blind-reviewer` subagent and headless `--bare` script), and per-repo Tier-1 bootstrapping (`claude-harness init-repo`).
- **Anti-Drift Plan Engine (`plan-engine`)**: Disk-backed phase ledger and append-only ADR/prompt logs stored in `~/.claude/plan-state/`, fast-path Bash exits when no plan is active, compaction snapshot/re-anchor tokens, strict `TaskCompleted` verification barriers, and a read-only `@agent-phase-verifier` subagent.
- **Opt-In Python Hygiene (`python-hooks`)**: Blocks accidental `pip install` into base Python/conda environments and auto-formats/lints edited Python files only in projects that opt in with a Ruff config.
- **Non-Destructive Overlay Installer (`core/merge.py` + `claude-harness` CLI)**: Preserves all existing user keys (`model`, `theme`, `tui`, `permissions.allow`, custom hooks, MCPs, and user plugins), tracks ownership in `~/.claude/.claude-harness-manifest.json`, performs semantic JSON drift checks, supports private `--base` overlays, and cleanly uninstalls only harness-owned files and settings.

---

## Modules & Ablation Matrix (`C0`–`C4`)

| Module | Default | Purpose | Settings Hooks | Agent Hooks |
|---|---|---|---|---|
| `verification` | Enabled | Global `PreToolUse`, `Stop`, `SessionStart`, `UserPromptSubmit` hooks, `sandbox.filesystem.denyWrite`, `blind-reviewer` agent, `/run-verify-gate` & `/verify-bootstrap` skills | 5 | 1 (`blind-reviewer`) |
| `verification-kit` | Enabled | Project Tier-1 templates (`justfile`, `lefthook.yml`, `sgconfig.yml`, `anti-hack.yml`, `ruff.toml`, `pyrightconfig.json`, `pytest.ini`, `blind-diff-review.sh`) installed via `init-repo` | 0 | 0 |
| `plan-engine` | Enabled | Multi-phase ledger CLI, 9 hooks across 8 events, `@agent-phase-implementer`, `@agent-phase-verifier`, `/plan-init`, `/plan-triage`, `CLAUDE.md` marker block | 9 | 1 (`phase-verifier`) |
| `python-hooks` | Opt-in (`--with-python-hooks`) | `pip_guard.py` (`PreToolUse(Bash)`) and `ruff_on_edit.py` (`PostToolUse(Edit\|Write\|MultiEdit)`) | 2 | 0 |

The benchmark suite evaluates five ablation configurations (`C0`–`C4`):

- **`C0` (`--only none`)**: Baseline (`0` harness hooks).
- **`C1` (`--only none --with-python-hooks`)**: `python-hooks` only (`2` settings hooks).
- **`C2` (`--only verification --with-python-hooks`)**: `python-hooks` + `verification` + `verification-kit` (`7` settings hooks + `1` agent hook).
- **`C3` (`--only plan-engine --with-python-hooks`)**: `python-hooks` + `plan-engine` (`11` settings hooks + `1` agent hook).
- **`C4` (`--with-python-hooks`)**: Full stack (`16` settings hooks + `2` agent hooks).

See [`benchmarks/METHODOLOGY.md`](benchmarks/METHODOLOGY.md) and [`benchmarks/REPORT.md`](benchmarks/REPORT.md) for the evaluation methodology and sanitized benchmark results.

---

## Quickstart

### Prerequisites

- **Python `>= 3.9`** (`python3` on `PATH`, standard library only; no third-party Python dependencies).
- **Bash `>= 3.2`** (macOS `/bin/bash`, Linux Bash, or Windows Git Bash; see [Troubleshooting](docs/troubleshooting.md) for Windows Store `WindowsApps` `python3` shim notes).
- **Claude Code `>= 2.1.295`** recommended (`onFailure: "block"` requires `>= 2.1.295`; `omitClaudeMd` requires `>= 2.1.271`; see `--force` below if testing without `claude` or on older versions).
- For `claude-harness init-repo` (per-repo Tier-1 kit): `git`, `uv`, `just`, `ast-grep`, and `jq` (plus `pyproject.toml` and `uv.lock` in the target repo).

### Install via Pinned Release Tarball

```bash
curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.1.0/install.sh | bash
```

With opt-in Python hooks enabled:

```bash
curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.1.0/install.sh | bash -s -- --with-python-hooks
```

### Install from a Local Checkout

```bash
git clone https://github.com/bkazmierzak/claude-harness.git
cd claude-harness

# Default modules (verification, verification-kit, plan-engine)
./install.sh

# Include opt-in python-hooks
./install.sh --with-python-hooks

# Select specific modules (--only verification auto-includes verification-kit)
./install.sh --only verification
./install.sh --only plan-engine --with-python-hooks

# Layer a private settings.base.json beneath harness modules
./install.sh --with-python-hooks --base /path/to/settings.base.json

# Read-only drift check (does not write ~/.local/share, ~/.local/bin, or ~/.claude)
./install.sh --check
```

Make sure `~/.local/bin` is on your `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

---

## `claude-harness` CLI Reference

`install.sh` installs the CLI to `~/.local/bin/claude-harness` and the payload to `~/.local/share/claude-harness`.

### Subcommands

| Command | Description |
|---|---|
| `claude-harness install [options]` | Non-destructively install or update harness files, `CLAUDE.md` blocks, and `settings.json` overlays in `$CLAUDE_DIR`. |
| `claude-harness check [options]` | Read-only semantic drift check against `$CLAUDE_DIR` (exits `0` if clean, `1` if drifted or missing). |
| `claude-harness update [--ref <tag>] [options]` | Download release tarball (`--ref` defaults to `main` for `update`), atomically update CLI + share dir, and re-apply saved modules/`--base`. |
| `claude-harness uninstall [--dry-run] [--purge]` | Remove only harness-owned files, `settings.json` keys/hooks, and `CLAUDE.md` marker blocks, leaving user config intact. |
| `claude-harness init-repo [dir] [options]` | Install the Tier-1 `verification-kit` into a Python/`uv` git repository (never overwrites existing files). |
| `claude-harness status [--json]` | Show installed version, ref, active modules, `--base` path, owned file count, and drift summary. |
| `claude-harness --version` (`-V`) | Print `claude-harness <version> (share: ..., ref: ...)`. |
| `claude-harness --help` (`-h`) | Print CLI help. |

### Flags

| Flag | Applies To | Description |
|---|---|---|
| `--only <modules>` | `install`, `check`, `update`, `status`, `install.sh` | Comma-separated module list (`verification`, `verification-kit`, `plan-engine`, `python-hooks`) or `none`. Passing `--only verification` automatically includes `verification-kit`. |
| `--with-python-hooks` | `install`, `check`, `update`, `status`, `install.sh` | Enable the opt-in `python-hooks` module alongside `--only` or default modules. |
| `--base <file>` | `install`, `check`, `update`, `status`, `install.sh` | Merge a base JSON file beneath harness modules (`harness modules > --base > existing user keys`). |
| `--ref <tag>` | `update`, `install.sh` | Git tag, branch, or SHA to fetch. **Note:** `install.sh` defaults `--ref` to `v0.1.0`, while `claude-harness update` defaults `--ref` to `main`. |
| `--dry-run` | `install`, `update`, `uninstall`, `init-repo`, `install.sh` | Preview planned actions without modifying disk (`install.sh --dry-run` does not touch `~/.local/share` or `~/.local/bin`). |
| `--purge` | `uninstall` | Also delete runtime state directories (`~/.claude/verify-state/` and `~/.claude/plan-state/`). |
| `--force` | `install`, `update`, `uninstall`, `init-repo`, `install.sh` | Override Claude Code version gate, drop-refusal checks, locally modified `owned_files`/`CLAUDE.md` block protection (`init-repo` treats `--force` as a no-op and never overwrites). |
| `--no-fetch` | `install`, `check`, `update`, `install.sh` | Disallow network downloads (`update --no-fetch` refuses with exit `1`). |
| `--no-selftest` | `install`, `check`, `update`, `install.sh` | Compatibility no-op flag. |
| `--json` | `install`, `check`, `update`, `uninstall`, `status`, `install.sh` | Emit machine-readable JSON output. |

### Exit Codes

- **`0`**: Success, clean check, or `--help`/`--version`.
- **`1`**: Policy refusal or runtime/precondition failure (drift detected, Claude Code version below `2.1.295` without `--force`, `CLAUDE_CONFIG_DIR` relocated outside `$HOME/.claude`, `$CLAUDE_DIR/.git` present on install, drop-refusal on locally modified owned keys/files, `settings.json` TOCTOU mismatch, `--no-fetch` on `update`, download/extraction failure, or `init-repo` precondition failures such as not inside a git repository or missing `pyproject.toml`/`uv.lock`/required tools like `uv`, `just`, `ast-grep`, or `jq`).
- **`2`**: CLI usage or option error (unknown flags/modules, missing/invalid `--base` JSON, missing `python3 >= 3.9`, or missing `curl`/`tar` in remote mode).
- **`129` / `130` / `143`**: Interrupted by `SIGHUP` / `SIGINT` / `SIGTERM` after atomic rollback.

### Environment Variables & Default Paths

| Variable | Default | Purpose |
|---|---|---|
| `CLAUDE_DIR` | `${CLAUDE_CONFIG_DIR:-$HOME/.claude}` | Target Claude Code configuration directory (`CLAUDE_CONFIG_DIR` outside `$HOME/.claude` is refused by `claude-harness`). |
| `CLAUDE_HARNESS_SHARE_DIR` | `$HOME/.local/share/claude-harness` | Installed harness payload directory. |
| `CLAUDE_HARNESS_BIN_DIR` | `$HOME/.local/bin` | Directory where `claude-harness` is installed. |
| `CLAUDE_HARNESS_TMP` | `${TMPDIR:-/tmp}` | Parent directory for temporary staging/extraction directories. |
| `CLAUDE_HARNESS_MAX_BACKUPS` | `3` | Maximum rotated backups (`*.bak.<timestamp>-<NN>-harness`) kept per modified file. |
| `CLAUDE_HARNESS_REPO` | `bkazmierzak/claude-harness` | GitHub `owner/repo` used for remote tarball installs and `update`. |
| `CLAUDE_HARNESS_REF` | `v0.1.0` (`install.sh`) / `main` (`update`) | Default release tag or branch when `--ref` is omitted. |
| `CLAUDE_HARNESS_TARBALL_URL` | GitHub API tarball URL | Override tarball URL (`file://` or `http(s)://`) for offline mirrors/tests. |
| `GH_TOKEN` / `GITHUB_TOKEN` | unset | Optional Bearer token for private GitHub tarball downloads (never printed). |
| `CLAUDE_CODE_VERSION` | output of `claude --version` | Override Claude Code version detection (e.g., for testing). |
| `CLAUDE_PLAN_STATE_HOME` | `$HOME/.claude/plan-state` | Override runtime ledger/log directory for `plan-engine`. |
| `CLAUDE_PLAN_HOOKS` | enabled | Set to `off` to temporarily bypass `plan-engine` hooks via `fastpath.sh`. |
| `CLAUDE_AUTO_VERIFY` | enabled | Set to `0` to opt out of auto-detected fallback checks in `verify_on_stop.py`. |
| `CLAUDE_VERIFY_TIMEOUT` | `110` | Total time budget (seconds) for Stop-hook verification checks. |
| `BLOCK_GIT_HISTORY` | unset | Set to `1` to block git history inspection commands in `guard_bash.py`. |
| `PROTECTED_TEST_GLOBS` | unset | Colon-separated globs of test files protected by `guard_files.py`. |

---

## Documentation

- [Architecture & Merge Engine](docs/architecture.md) — Monorepo layout, schema-2 `core/protected-paths.json`, declarative `module.json`, `core/merge.py` precedence & drop-refusal, manifest schema, atomic staging, TOCTOU, and rollback.
- [Verification & Verification Kit](docs/verification.md) — Global verification hooks, macOS `sandbox-exec` containment, `check-fast` baseline pinning, `blind-reviewer`, `blind-diff-review.sh --bare`, and `init-repo` project templates.
- [Plan Engine](docs/plan-engine.md) — `~/.claude/plan-state` layout, pure-Bash fastpath, 9 hooks across 8 events, `/plan-init` & `/plan-triage` workflows, compaction re-anchoring, and `TaskCompleted`/`Stop` gates.
- [Customization & Private Overlays](docs/customization.md) — Module selection, `--base <settings.base.json>` thin private overlay pattern, `only_if_unchanged` vs `--force`, project-level `init-repo` tuning, and `python-hooks`.
- [Troubleshooting](docs/troubleshooting.md) — Windows Git Bash `WindowsApps` `python3` stub, Claude Code version gates, `CLAUDE_CONFIG_DIR` & `.git` guards, TOCTOU recovery, Linux Stop containment, and `init-repo` prerequisites.
- [Security Model & Known Limits](SECURITY.md) — Threat model, OS sandbox boundaries vs drift guardrails, vulnerability reporting, and explicitly documented architectural limits (`F-009`, `F-004`, `F-001`, `F-048`, `F-091`, `F-092`).
- [Benchmark Methodology](benchmarks/METHODOLOGY.md) & [Benchmark Report](benchmarks/REPORT.md) — `C0`–`C4` ablation, `D0`–`D7` & `L0`–`L8` test suites, hypothesis/finding scoring, and sanitized public export.
- [Changelog](CHANGELOG.md) — Release history.

---

## License

Released under the [MIT License](LICENSE) (`Copyright (c) 2026 Blake Kazmierzak`).
