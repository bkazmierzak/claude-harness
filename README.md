# claude-harness

A hybrid Claude Code plugin marketplace and thin host-hardening CLI for deterministic verification gates and hook-enforced multi-phase plan integrity in [Claude Code](https://docs.anthropic.com/en/docs/claude-code).

In `v0.3.0`, all runtime hooks, subagents, skills, `SessionStart` protocol injection (`additionalContext`), session environment exports (`CLAUDE_ENV_FILE`), and Tier-1 `verification-kit` templates ship as **3 native Claude Code plugins** under `.claude-plugin/marketplace.json`, while the slim `claude-harness` CLI (`core/harden.py`) manages **only** what Claude Code plugins cannot configure: host `sandbox.*`, `permissions.deny`/`ask`, host `env` (`CLAUDE_CODE_ENABLE_TODO_TOOLS=1`), `~/.claude/verify-state/hmac.key`, legacy `v0.1.0`/`v0.2.0` migration, and `init-repo` project bootstrapping.

---

## Key Capabilities

- **Native 3-Plugin Marketplace (`.claude-plugin/marketplace.json`)**: Install and update `verification@claude-harness`, `plan-engine@claude-harness`, and `python-hooks@claude-harness` natively via `claude plugin`. Zero `~/.claude/CLAUDE.md` marker injection and zero file-copying into `~/.claude/{hooks,agents,skills}/`.
- **Deterministic Verification Gates (`verification`)**: Unconditional 3-layer fail-closed `PreToolUse` guards (`guard_bash.py`, `guard_files.py`, and promoted `guard_blind_reviewer.py`), contained `just check-fast` stop verification (`verify_on_stop.py` with `stop-<repo_hash>.json`, using macOS `sandbox-exec`, Linux `bwrap`, or Win32 Job Object opt-in fallback), clean-room `verification:blind-reviewer` (`omitClaudeMd: true` + `CLAUDE*.md` read-deny) and headless `blind-diff-review.sh --bare`, plus per-repo Tier-1 bootstrapping (`claude-harness init-repo`).
- **Anti-Drift Plan Engine (`plan-engine`)**: Disk-backed phase ledger and append-only ADR/prompt logs in `~/.claude/plan-state/`, pure-Bash fastpath exits when no plan is active, RM-2 Tier 0 `SessionStart` `additionalContext` + `CLAUDE_ENV_FILE` (`PLAN_ENGINE_PY`, `PLAN_ENGINE_CLI`, `PLAN_ENGINE_ACK`), compaction snapshot/re-anchor tokens, strict `TaskCompleted` verification barriers, and independent read-only `plan-engine:phase-verifier`.
- **Python Hygiene (`python-hooks`)**: Blocks accidental `pip install` into base Python/conda environments (`pip_guard.py`, including `py -3 -m pip`), exports `PIP_REQUIRE_VIRTUALENV=1` via `CLAUDE_ENV_FILE`, and auto-formats/lints edited Python files only in projects configured with Ruff (`ruff_on_edit.py`).
- **Thin Host Hardening & Migration CLI (`core/harden.py` + `claude-harness`)**: Non-destructively merges `core/hardening-profile.json` (derived from Schema 3 `core/protected-paths.json`, with `win32_overlay` on native Windows) into `~/.claude/settings.json`, protects `~/.claude/plugins/cache/**` and registries while keeping `~/.claude/plugins/data/**` writable, enforces safe `unhardened` / `hardened_no_sandbox` / `degraded_drift` / `--rotate-key` / `--reseal-plans` lifecycles, and cleanly migrates `v0.1.0`/`v0.2.0` hosts via `claude-harness migrate`.

---

## Marketplace Plugins & Ablation Matrix (`C0`–`C4`)

| Plugin | Purpose | Plugin Hooks | Agents & Skills |
|---|---|---|---|
| `verification` | Fail-closed `PreToolUse` bash/file/blind-reviewer guards, OS-contained `Stop` gate (`verify_on_stop.py`), `SessionStart` hardening/legacy checks, `UserPromptSubmit` retry reset, bundled Tier-1 `kit/` | 6 | `verification:blind-reviewer`, `/run-verify-gate`, `/verify-bootstrap` |
| `plan-engine` | Multi-phase ledger CLI (`ledger-cli.py`), 11 hooks across 9 events, pure-Bash `fastpath.sh`, `SessionStart` `protocol.md` + `CLAUDE_ENV_FILE` exports, compaction re-anchoring, `TaskCompleted`/`Stop` barriers | 11 | `plan-engine:phase-implementer`, `plan-engine:phase-verifier`, `/plan-init`, `/plan-triage` |
| `python-hooks` | `pip_guard.py` (`PreToolUse: Bash`), `ruff_on_edit.py` (`PostToolUse: Edit\|Write\|MultiEdit`), `session-env.sh` (`SessionStart` `PIP_REQUIRE_VIRTUALENV=1`) | 3 | — |

The benchmark suite evaluates five ablation configurations (`C0`–`C4`):

- **`C0`**: Baseline (`0` harness hooks, unhardened).
- **`C1`**: `python-hooks` only (`3` plugin hooks, unhardened).
- **`C2`**: `python-hooks` + `verification` + `claude-harness harden` (`9` plugin hooks).
- **`C3`**: `python-hooks` + `plan-engine` + `claude-harness harden` (`14` plugin hooks).
- **`C4`**: Full stack (`python-hooks` + `verification` + `plan-engine` + `claude-harness harden`, `20` plugin hooks).

See [`benchmarks/METHODOLOGY.md`](benchmarks/METHODOLOGY.md) and [`benchmarks/REPORT.md`](benchmarks/REPORT.md) for the evaluation methodology and sanitized benchmark results.

---

## Quickstart (`v0.3.3`)

### Prerequisites

- **Python `>= 3.9`** (`python3`, `python`, or Windows `py -3` on `PATH`, standard library only; no third-party Python dependencies; Microsoft Store `WindowsApps` stubs are skipped automatically).
- **Bash `>= 3.2`** (macOS `/bin/bash`, Linux Bash, or native Windows 10/11 **Git Bash / MSYS2**). Note: `claude-harness` CLI is Git Bash-only in Phase 1 (no `.cmd` wrapper); for adversarial OS containment on Windows (`bwrap`), use **WSL2**.
- **Claude Code `>= 2.1.295`** recommended (`onFailure: "block"` requires `>= 2.1.295`; `omitClaudeMd: true` on subagents requires `>= 2.1.271`; see `--force` if testing without `claude` or on older versions).
- For `claude-harness init-repo` (per-repo Tier-1 kit): `git`, `uv`, `just`, `ast-grep`, and `jq` (plus `pyproject.toml` and `uv.lock` in the target repo; `justfile` configures `windows-shell` for Git Bash).

### 5-Step Installation

```bash
# 1. Add the claude-harness plugin marketplace in Claude Code
claude plugin marketplace add bkazmierzak/claude-harness

# 2. Install the 3 plugins
claude plugin install verification@claude-harness
claude plugin install plan-engine@claude-harness
claude plugin install python-hooks@claude-harness   # optional

# 3. Install the slim host-hardening CLI (~/.local/bin/claude-harness)
#    Pipe-safe and non-mutating: never touches ~/.claude/ unless --migrate is passed.
curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.3.3/install.sh | bash

# 4. Seal host sandbox, permissions.deny, TODO tools env, and verify-state/hmac.key
#    (On native Windows Git Bash, pass --allow-uncontained-windows to opt into hardened_no_sandbox)
claude-harness harden
claude-harness status

# 5. (Per Python/uv repo) Bootstrap Tier-1 verification checks
cd /path/to/your-repo
claude-harness init-repo
```

### Installing the CLI from a Local Checkout

```bash
git clone https://github.com/bkazmierzak/claude-harness.git
cd claude-harness

# Installs CLI -> ~/.local/bin/claude-harness and share payload -> ~/.local/share/claude-harness
./install.sh

# Optional: immediately run legacy v0.2.0 cleanup after installing CLI
./install.sh --migrate

# Preview without writing disk
./install.sh --dry-run
```

Make sure `~/.local/bin` is on your `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

---

## Upgrading from `v0.1.0` / `v0.2.0` to `v0.3.3`

Running legacy `v0.2.0` `$HOME/.claude/hooks/*` alongside `v0.3.0` plugins causes hooks to double-fire. `claude-harness` detects legacy installations via **both** `.claude-harness-manifest.json` and residual `settings.json` hooks (`19` legacy script names or `env.PLAN_ENGINE_CLI`) / legacy agent frontmatter hooks:

1. **Install the `v0.3.3` CLI and run migration** (safe, idempotent, preserves user `CLAUDE.md`, user `settings.json`, custom agents/skills, and active `~/.claude/plan-state/`):
   ```bash
   curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.3.3/install.sh | bash -s -- --migrate
   # Or, if CLI is already installed:
   claude-harness migrate
   ```
2. **Add the marketplace and install the `v0.3.3` plugins**:
   ```bash
   claude plugin marketplace add bkazmierzak/claude-harness
   claude plugin install verification@claude-harness
   claude plugin install plan-engine@claude-harness
   claude plugin install python-hooks@claude-harness
   ```
3. **Apply host hardening and verify**:
   ```bash
   claude-harness harden
   claude-harness check
   claude-harness status
   ```

> **Note**: Both `SessionStart` hooks (`verify_session.py` and `session-reinject.sh`) emit a `CRITICAL` warning if legacy `v0.2.0` artifacts are still present, and `claude-harness harden` / `check` refuse with exit `1` until `claude-harness migrate` completes.

---

## `claude-harness` CLI Reference

`install.sh` installs the CLI to `~/.local/bin/claude-harness` (Git Bash-only; no `.cmd` wrapper in Phase 1) and the hardening/kit share payload to `~/.local/share/claude-harness`.

### Subcommands (8)

| Command | Description |
|---|---|
| `claude-harness harden [options]` | Merge `core/hardening-profile.json` (`sandbox.*`, `permissions.deny`/`ask`, `CLAUDE_CODE_ENABLE_TODO_TOOLS="1"`, plus `win32_overlay` on Windows) into `$CLAUDE_DIR/settings.json` and mint `verify-state/hmac.key` on POSIX (or enter `hardened_no_sandbox` with `--allow-uncontained-windows` on native Windows). The default profile keeps `sandbox.allowUnsandboxedCommands: false` and limits `sandbox.excludedCommands` to `gh pr view *`, `gh pr checks *`, `gh run view *`, `gh run list *` and `gh pr create *`; `--allow-sandbox-escape` opts into the sandbox escape. Refuses legacy `v0.2.0` hosts and refuses `degraded_drift` unless `--rotate-key` is passed. |
| `claude-harness unharden [options]` | Remove only harness-owned hardening entries tracked in `.claude-harness-hardening.json` from `$CLAUDE_DIR/settings.json`, leaving user settings intact. |
| `claude-harness migrate [options]` | Idempotently remove legacy `v0.1.0`/`v0.2.0` files (manifest-present or manifest-deleted), legacy `settings.json` hooks/`env.PLAN_ENGINE_CLI`, signature-matched legacy agents/skills, and `CLAUDE.md` marker blocks while preserving user config and `plan-state/`. |
| `claude-harness init-repo [dir] [options]` | Install the Tier-1 `verification-kit` into a Python/`uv` git repository (never overwrites existing files; locates `kit/` from installed plugin cache, local checkout, or share dir). |
| `claude-harness status [--json]` | Report `"hardening_state"` (`hardened` / `hardened_no_sandbox` / `unhardened` / `degraded_drift`), `os_sandbox`, `hmac_key` status & mode (`0600` on POSIX, `ntfs-default` if present on Windows), installed `claude-harness` plugins, `legacy_findings`, and `unresealed_plans`. |
| `claude-harness reseal-plan [target] [options]` | Inspect one `plan-ledger.json` (by project root or subdirectory, `plan-state` directory, or ledger path; default `.`), show its summary, and after confirmation (`-y` to skip) re-sign it with the active `hmac.key` on POSIX or refresh `.ledger-digest` on Windows. Use it from your terminal for a single unsigned or hand-edited ledger. |
| `claude-harness check [options]` | Read-only semantic drift check against `$CLAUDE_DIR` (refuses legacy `v0.2.0` hosts; exits `0` if clean, `1` if drifted/unhardened). |
| `claude-harness uninstall [options]` | Run `unharden`, remove `~/.local/bin/claude-harness` and `~/.local/share/claude-harness`, and print `claude plugin uninstall` commands for active plugins. |

Also supports `claude-harness --version` (`-V`) and `claude-harness --help` (`-h`).

### Flags

| Flag | Applies To | Description |
|---|---|---|
| `--base <file>` | `harden`, `check` | Layer a user `settings.base.json` beneath `core/hardening-profile.json` (`hardening profile > --base > existing user keys`). |
| `--rotate-key` | `harden` | Required to recover from `degraded_drift`: re-applies hardening, deletes `checks-*.json`, clears `stop-*.json` `"verified"` caches, locks active `plan-*.json` with `needs_reseal: true`, rotates `hmac.key` (`0600`) on POSIX (or unlinks any stray `hmac.key` on Windows), and lists `unresealed_plans`. |
| `--reseal-plans` | `harden` | Re-signs inspected active `plan-ledger.json` files with the active `hmac.key` (or refreshes `.ledger-digest` and clears `needs_reseal` on Windows) (`RM-6`). |
| `--allow-uncontained-windows` | `harden` | Required on native Windows to record `"allow_uncontained_windows": true` in `.claude-harness-hardening.json` and opt into `hardened_no_sandbox` (unkeyed `.ledger-digest` mode + Win32 Job Object containment fallback). |
| `--allow-sandbox-escape` | `harden` | Opt into the sandbox escape: sets `sandbox.allowUnsandboxedCommands: true`, adds the ask rule `Bash(dangerouslyDisableSandbox:true)` to `permissions.ask` so every escape prompts (also in auto mode), and records `"sandbox_escape": true` in `.claude-harness-hardening.json`. Not sticky: a later `harden` without the flag turns the escape off and prints a warning. Refused on native Windows (exit `2`). macOS, Linux and WSL2 only. |
| `--purge-state` (`--purge`) | `unharden`, `uninstall` | Also delete `$CLAUDE_DIR/verify-state/` and `$CLAUDE_DIR/plan-state/`. |
| `--migrate` | `install.sh` | Immediately run `claude-harness migrate` after installing the slim CLI. |
| `--ref <tag>` | `install.sh` | Git tag, branch, or SHA to fetch in remote tarball mode (default `v0.3.3`). |
| `--no-fetch` | `install.sh` | Disallow network downloads (uses local checkout or installed share dir). |
| `--dry-run` | `harden`, `unharden`, `migrate`, `init-repo`, `uninstall`, `install.sh` | Preview planned actions without mutating disk. |
| `--force` | `harden`, `unharden`, `migrate`, `uninstall`, `install.sh` | Override Claude Code version gate, drop-refusal checks, invalid JSON, or unrecognized legacy agent/skill files (`init-repo` treats `--force` as a no-op). |
| `--json` | `harden`, `unharden`, `migrate`, `check`, `status`, `uninstall`, `install.sh` | Emit machine-readable JSON output. |

### Exit Codes

- **`0`**: Success, clean check, or `--help`/`--version`.
- **`1`**: Policy refusal or runtime/precondition failure (drift detected, legacy `v0.2.0` artifacts present, `degraded_drift` without `--rotate-key`, native Windows `harden` without `--allow-uncontained-windows`, Claude Code version below `2.1.295` without `--force`, `CLAUDE_CONFIG_DIR` relocated outside `$HOME/.claude`, `$CLAUDE_DIR/.git` present on `harden`, drop-refusal on conflicting settings, `settings.json` TOCTOU mismatch, download/extraction failure, or `init-repo` precondition failures).
- **`2`**: CLI usage or option error (unknown subcommands/flags, `--allow-sandbox-escape` on native Windows, missing/invalid `--base` JSON, missing Python `>= 3.9`, or missing `curl`/`tar` in remote mode).

### Environment Variables & Default Paths

| Variable | Default | Purpose |
|---|---|---|
| `CLAUDE_DIR` | `${CLAUDE_CONFIG_DIR:-$HOME/.claude}` | Target Claude Code configuration directory (`CLAUDE_CONFIG_DIR` outside `$HOME/.claude` is refused by `claude-harness`). |
| `CLAUDE_HARNESS_SHARE_DIR` | `$HOME/.local/share/claude-harness` | Installed slim CLI & `kit/` share directory. |
| `CLAUDE_HARNESS_BIN_DIR` | `$HOME/.local/bin` | Directory where `claude-harness` is installed. |
| `CLAUDE_HARNESS_TMP` | `${TMPDIR:-/tmp}` | Parent directory for temporary staging/extraction directories. |
| `CLAUDE_HARNESS_MAX_BACKUPS` | `3` | Maximum rotated backups (`*.bak.<timestamp>-<NN>-harness`) kept per modified file. |
| `CLAUDE_HARNESS_REPO` | `bkazmierzak/claude-harness` | GitHub `owner/repo` used for remote tarball installs. |
| `CLAUDE_HARNESS_REF` | `v0.3.3` | Default release tag or branch when `--ref` is omitted in `install.sh`. |
| `CLAUDE_HARNESS_TARBALL_URL` | GitHub API tarball URL | Override tarball URL (`file://` or `http(s)://`) for offline mirrors/tests. |
| `GH_TOKEN` / `GITHUB_TOKEN` | unset | Optional Bearer token for private GitHub tarball downloads (never printed). |
| `CLAUDE_CODE_VERSION` | output of `claude --version` | Override Claude Code version detection (e.g., for testing). |
| `CLAUDE_PLAN_STATE_HOME` | `$HOME/.claude/plan-state` | Override runtime ledger/log directory for `plan-engine`. |
| `CLAUDE_PLAN_HOOKS` | enabled | Set to `off` to temporarily bypass `plan-engine` hooks via `fastpath.sh`. |
| `CLAUDE_HARNESS_ALLOW_UNCONTAINED_WINDOWS` | unset | Set to `1` to allow `run_contained()` on native Windows without OS sandbox containment (equivalent to `--allow-uncontained-windows` opt-in). |
| `CLAUDE_AUTO_VERIFY` | enabled | Set to `0` to opt out of auto-detected fallback checks in `verify_on_stop.py`. |
| `CLAUDE_VERIFY_TIMEOUT` | `110` | Total time budget (seconds) for Stop-hook verification checks. |
| `BLOCK_GIT_HISTORY` | unset | Set to `1` to block git history inspection commands in `guard_bash.py`. |
| `PROTECTED_TEST_GLOBS` | unset | Colon-separated globs of test files protected by `guard_files.py`. |

---

## Documentation

- [Architecture & Hardening Engine](docs/architecture.md) — Marketplace layout, `plugins/`, `core/runtime/` (`_harness_platform.py`) + `scripts/sync-shared.py`, Schema 3 `core/protected-paths.json` (`win32_overlay`), `core/harden.py` precedence & `hardened_no_sandbox`, `.claude-harness-hardening.json`, semantic `check`, TOCTOU, and `migrate`.
- [Verification & Verification Kit](docs/verification.md) — `plugins/verification/` hooks, `stop-<repo_hash>.json`, macOS `sandbox-exec` / Linux `bwrap` / Windows Job Object opt-in containment, `check-fast` pinning, `verification:blind-reviewer` (`omitClaudeMd: true` + `CLAUDE*.md` block + RM-3 fastpath), `blind-diff-review.sh --bare`, and `init-repo`.
- [Plan Engine](docs/plan-engine.md) — `plugins/plan-engine/` layout, `~/.claude/plan-state` layout, pure-Bash fastpath, 11 hooks across 9 events, RM-2 Tier 0 `SessionStart` `additionalContext` + `CLAUDE_ENV_FILE`, `/plan-init` & `/plan-triage`, compaction re-anchoring, and `TaskCompleted`/`Stop` gates.
- [Customization & Private Overlays](docs/customization.md) — Plugin selection, `--base <settings.base.json>` thin private overlay via `harden`, `only_if_unchanged` vs `--force`, project-level `init-repo` tuning, and `python-hooks`.
- [Troubleshooting](docs/troubleshooting.md) — Automatic `WindowsApps` stub avoidance, Git Bash `PATH` hygiene (`System32\bash.exe`/`timeout.exe`), `--allow-uncontained-windows` & WSL2 + `bwrap`, Claude Code version gates, `CLAUDE_CONFIG_DIR` (`D7`) & `.git` guards, `degraded_drift` (including stray `hmac.key` on Windows) / `--rotate-key` / `--reseal-plans`, `legacy_v2` migration, TOCTOU recovery, and `init-repo` prerequisites.
- [Security Policy & Threat Model](SECURITY.md) — Hybrid trust boundary, `RM-1`–`RM-7` mitigations, `hardened_no_sandbox` vs. WSL2 + `bwrap`, Schema 3 plugin protection + `plugins/data/**` coexistence, and documented invariants (`F-009`, `F-004`, `F-001`, `F-048`, `F-091`, `F-092`, `F-043`, `F-014`).
- [Benchmark Methodology](benchmarks/METHODOLOGY.md) & [Benchmark Report](benchmarks/REPORT.md) — `C0`–`C4` ablation, `D0`–`D7` & `L0`–`L8` test suites, hypothesis/finding scoring, and sanitized public export.
- [Changelog](CHANGELOG.md) — Release history.

---

## License

Released under the [MIT License](LICENSE) (`Copyright (c) 2026 Blake Kazmierzak`).
