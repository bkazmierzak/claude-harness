# Changelog

All notable changes to `claude-harness` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.3] - 2026-12-08

### Added

- **Opt-in, prompt-gated sandbox escape (`claude-harness harden --escape=prompt`)**: Sets `sandbox.allowUnsandboxedCommands: true` and adds `Bash(dangerouslyDisableSandbox:true)` to `permissions.ask`; `sandbox.excludedCommands` is unchanged. The ask rule overrides auto mode, so Claude Code asks you before every unsandboxed command instead of letting the auto-mode classifier approve it (checked on Claude Code 2.1.339). The choice is recorded as `"sandbox_escape"` in `.claude-harness-hardening.json`, and `harden` without `--escape` keeps it. `--escape=off` removes exactly what prompt mode added and keeps your own entries. A command you approve runs outside the sandbox and can read `~/.claude/verify-state/hmac.key`; see `SECURITY.md`. Refused on native Windows, which has no OS sandbox.
- **`sandbox_escape` in `status`, `check` and `harden` output** (`off` or `prompt`, text and `--json`).

### Changed

- **Narrower `gh` sandbox exclusion (strict profile)**: `sandbox.excludedCommands` no longer has the blanket `gh *`. Only read-only and PR-creation subcommands now run outside the sandbox: `gh pr view|list|diff|checks|create|comment *`, `gh run view|list|watch *`, `gh issue view|list *` and `gh auth status`. `git push *` is unchanged. Merges, closes, deletes and edits through `gh` now stay sandboxed, as do `gh api`, `release`, `repo`, `secret`, `workflow` and `extension`. **Upgraders must re-run `claude-harness harden`**: it replaces the harness-owned `gh *` with the new list and keeps a `gh *` you added yourself. Until then, `claude-harness check` reports the old entry as drift.
- **Hardened-state check**: `sandbox.allowUnsandboxedCommands: true` now counts as hardened only when the hardening record says `prompt` and the ask rule is in `permissions.ask`; anything else is still drift. Prompt mode stays `hardened`, so `plan-engine` keeps keyed HMAC mode. `check` compares `settings.json` with the profile for the recorded mode, so it also flags a strict `settings.json` under a `prompt` record. Records written before 0.3.3 read as `off`.

## [0.3.2] - 2026-12-08

### Fixed

- **Stalled Write, Edit and Bash calls on macOS while a plan is active elsewhere (`plan-engine`)**: On macOS, when any project had an active plan, every Write, Edit or Bash call in another project went through a pre-filter that rewrote each backslash in the hook payload. JSON-encoded file content has one per line, and the cost grew much faster than the payload: a 20 KB Write took about 10 s and a 100 KB Write ran past the hook's 20 s timeout (macOS hooks run under `/bin/bash` 3.2; bash 5, used on Linux, WSL and Git Bash, does not have the slowdown). The pre-filter now looks for the plan root's folder name, case-insensitively, without rewriting the payload: a 100 KB Write takes about 0.06 s. It also catches uppercased, double-escaped and relative mentions of a plan root that the old check missed, and hands those to the exact Python check.

## [0.3.1] - 2026-12-08

### Added

Plan-engine recovery and ergonomics, per `docs/specs/v0.3.1-plan-engine-recovery-and-ergonomics.md` (#4):

- **`claude-harness reseal-plan [target]`**: Reseals one plan after showing its diff against the host's sealed copy (`--yes`, `--dry-run`, `--json`). It keeps verdicts and gate passes and never touches other plans, `settings.json` or `hmac.key`. `claude-harness status` now reports plans whose seal is mismatched, corrupt or missing.
- **Raw-byte sealed snapshots**: Each signed ledger is kept byte-for-byte in host-only `verify-state/sealed-<key>.json`, mirrored to `.ledger.last-sealed.json`. `restore-ledger` restores those exact bytes, and a ticketed restore repairs a missing or forged mirror from the host copy.
- **`transition-phase <Pn> --status in_progress --allow-in-scope-dirty`**: Starts a phase over uncommitted work when every dirty path is inside the phase's scope, and records it as `adopted_dirty`.
- **`unharden --purge-plan-state`**: Deletes plan state only after listing the plans and confirming (`--yes` or `--force` when not interactive).

### Changed

- **`--purge-state` (and `--purge`)** now deletes only the disposable `verify-state/`; plan state is kept.
- **Unticketed `ledger-cli.py` writes are refused on sealed plans**, by a host check and an in-sandbox guard, even with `CLAUDE_PLAN_HOOKS=off`.
- **No more `restore-ledger` loop**: when no trusted copy can be restored, every message points to `claude-harness reseal-plan`, and `restore-ledger` is blocked before it runs.
- **Scoped tamper lockout**: while a ledger is tampered with or corrupt, scratchpad writes, `status` and read-only or temp-directory Bash commands still work. `deactivate --abandon` then needs `--reason` and an answered question to the user.

### Fixed

- **`SessionStart` on forked sessions**: All three plugins now match the `fork` source (`--fork-session`, `/fork`, `/branch`, or a conversation moved to the background). Before, a forked session got no `CLAUDE_ENV_FILE` exports, plan-engine protocol or checkpoint, verification baseline, or `PIP_REQUIRE_VIRTUALENV`. Plugin and marketplace versions move to `0.3.1` so installed copies pick up the new `hooks/hooks.json`.
- **Re-anchor token stability (`plan-engine`)**: The `REANCHOR-TOKEN` no longer depends on the checkpoint's `generated` timestamp. Another session re-rendering unchanged plan state, such as a fork starting beside its parent, no longer invalidates the token the parent was given.
- **Reminder state on fork (`plan-engine`)**: A forked session's `SessionStart` keeps the project's `.last-reminder-state.json`, so the parent's next prompt reminder stays a delta.
- **Rename-aware scope checks (`plan-engine`)**: A rename's source path now counts toward phase scope, so `git mv` from outside the scope can no longer slip past `allowed_paths` at phase start or checkpoint.
- **Tampered ledgers (`plan-engine`)**: Hooks never trust `project_root`, `strict` or phase data from a tampered ledger, and `status` checks the host HMAC when unsandboxed without overwriting a tamper checkpoint.
- **`git stash` guard (`plan-engine`)**: The `-S` flag is parsed correctly, and the refusal message says what to do.
- **`plan-init` skill**: Starts the phase that `init` returns as `first_active_phase`, instead of always `P1`.
- **Hardening follow-ups (`plan-engine`)**: bwrap Layer B checks, handling of malformed hooks in a tampered state, an audit after restore, ticket revocation after a failed command, and a digest audit.
- **Windows CI**: Three unit tests and one selftest check assumed POSIX behaviour (#6, #7). Windows CI now runs every step, including both selftests.

## [0.3.0] - 2026-12-05

### Added

- **Native 3-Plugin Claude Code Marketplace (`.claude-plugin/marketplace.json`)**:
  - Converted `claude-harness` into a native Claude Code marketplace publishing 3 strict plugins at `0.3.0`: `verification`, `plan-engine`, and `python-hooks` (with `plugins/*/hooks/hooks.json` using top-level `{"hooks": ...}`).
  - Consolidated canonical shared runtime modules (`_harness_contain.py`, `_harness_state.py`, `_verify_state.py`) under `core/runtime/` and added `scripts/sync-shared.py` (`--check` enforced in CI) to maintain byte-identical regular-file copies under `plugins/*/hooks/_shared/` with zero symlinks.
- **Slim Host-Hardening CLI & Migrator (`core/harden.py`, `core/hardening-profile.json`, `bin/claude-harness`, `install.sh`)**:
  - Replaced `core/merge.py` and `modules/` with `core/harden.py` (`schema: 3` in `.claude-harness-hardening.json`) and a 7-subcommand CLI (`harden [--rotate-key] [--reseal-plans]`, `unharden [--purge-state]`, `migrate`, `init-repo`, `status`, `check`, `uninstall`).
  - Added `core/protected-paths.json` Schema 3 protecting `~/.claude/plugins/cache/**`, `installed_plugins.json`, `known_marketplaces.json`, and `.claude-harness-hardening.json`, plus dynamic `--plugin-dir` self-protection (`plugin_root_paths(__file__)`), while keeping `~/.claude/plan-state` and `~/.claude/plugins/data/**` writable.
  - Added `"env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"}` to `core/hardening-profile.json` so native `TaskCreate`/`TaskUpdate`/`TaskGet`/`TaskList` tools stay enabled on `claude >= 2.1.295`.
  - Added pure-bash `plugins/python-hooks/hooks/session-env.sh` (`SessionStart` exporting `PIP_REQUIRE_VIRTUALENV=1` to `$CLAUDE_ENV_FILE`).
- **Risk Mitigations (`RM-1`–`RM-7`)**:
  - **`RM-1` unconditional 3-layer fail-closed `PreToolUse` guards**: POSIX `/bin/sh` exit-code traps (no `exec`) + Python `BaseException -> 2` wrappers + `"onFailure": "block"` across all 5 fail-closed `PreToolUse` hooks (`guard_bash.py`, `guard_files.py`, `guard_blind_reviewer.py`, `pre-tool-scope-and-integrity.sh`, `verifier-readonly-bash.sh`), while preserving `[ ! -f ... ] && exit 0;` fail-open behavior on the 4 fail-open Python hooks.
  - **`RM-2` Tier 0 `SessionStart` rule & env delivery**: Eliminated `~/.claude/CLAUDE.md` marker injection. `session-reinject.sh` exports `PLAN_ENGINE_CLI` and `PLAN_ENGINE_ACK` to `$CLAUDE_ENV_FILE` and emits `protocol.md` + host warnings + active checkpoints via `hookSpecificOutput.additionalContext`, paired with self-teaching denials. Validated with real `claude 2.1.337` on `C4` across `L2`, `L3`, and `L4` with zero `UserPromptSubmit` micro-reminders.
  - **`RM-3` promoted subagent fastpaths & `matches_agent_type()`**: Promoted `guard_blind_reviewer.py` (`Read|Grep|Glob`) and `verifier-readonly-bash.sh` (`Bash`) from ignored agent frontmatter into plugin `hooks/hooks.json` using single POSIX `/bin/sh` `case` fastpaths + immediate `matches_agent_type()` short-circuits across all 12 `agent_type` sites.
  - **`RM-4` `verification:blind-reviewer` isolation**: Kept `harden` out of `~/.claude/agents/`, retained `omitClaudeMd: true` on `blind-reviewer.md`, and blocked case-insensitive `CLAUDE.md` / `CLAUDE.local.md` and targeted `CLAUDE*.md` wildcards (while preserving `Glob("**/*.md")`) in `guard_blind_reviewer.py`.
  - **`RM-5` & `RM-6` `unhardened` / `degraded_drift` / `--rotate-key` / `--reseal-plans`**: Removed all runtime `ensure_hmac_key()` calls; added `host_hardening_status()` (`hardened | unhardened | degraded_drift`) checked before `resolve_git_root()` on `SessionStart`; distrusted exposed keys, `checks-*.json`, `gate_passes`, and unsigned `stop-*.json` `"verified"` caches on `degraded_drift`; failed closed on sealed plans; refused plain `harden` in `degraded_drift`; and enforced `needs_reseal` across `verify_ledger_hmac()` and `consume_cli_ticket_and_sign()` until explicit `--reseal-plans`.
  - **`RM-7` dual-signal legacy `v0.2.0` detector & non-mutating `install.sh`**: Added `detect_legacy_v2()` (manifest + all 19 legacy hook scripts + `env.PLAN_ENGINE_CLI` + legacy agent frontmatter hooks), `SessionStart CRITICAL` warnings, `harden`/`check` refusals, idempotent `migrate` (both manifest-present and manifest-deleted), and pipe-safe non-mutating `install.sh` (+ `--migrate`).

### Changed & Removed

- **Stop state naming (`_verify_state.py`)**: Renamed per-repo stop baseline/retry state files from `<repo_hash>.json` to `stop-<repo_hash>.json` and updated `plan-engine` `F-094` Stop deferral (`_cv_stop_blocked`) to check `stop-<repo_hash>.json` alongside `installed_plugins.json`.
- **Baseline pytest probing (`plan_engine/cli.py`)**: Updated `detect-baseline` to probe `python3 -m pytest --version` before emitting `python3 -m pytest -q`, falling back to `python3 -m unittest discover -s tests -q` when `pytest` is absent.
- **Subagent & skill identifiers**: Updated agent references to `plan-engine:phase-implementer`, `plan-engine:phase-verifier`, and `verification:blind-reviewer`, and bundled `verification-kit` templates into `plugins/verification/kit/`.
- **Removed legacy `v0.2.0` scaffolding**: Deleted `modules/`, `core/merge.py`, `core/runtime/hooks/`, and `tests/test_merge.py` (replaced by `plugins/`, `core/harden.py`, `core/runtime/`, and `tests/test_{harden,migrate,installer,runtime_v03,sync_shared,verification_plugin}.py`).

## [0.2.0] - 2026-12-04

### Added

- **Shared Runtime Containment & Host Authority (`core/runtime/hooks/`)**:
  - Added `_harness_contain.py` (macOS `/usr/bin/sandbox-exec` with post-allow `DENY_WRITE` exclusions for `.git/config`, `.git/hooks`, `.claude/settings*.json`, and `verification.lock`, plus Linux `bwrap` backend, secret env stripping, `SAFE_GIT_ARGS`, and `os.killpg` process-group cleanup on timeout).
  - Added `_harness_state.py` storing a host-only `0600` HMAC key (`~/.claude/verify-state/`), sealed ledger HMAC verification, `PreToolUse` → `PostToolUse` CLI tickets, attested `verifier_verdict` signatures, and host-verified `(cmd, tree_fp, check_fast_hash)` check-pass cache.
  - Added `VERSION` file (`0.2.0`) and bumped `pyproject.toml`, `core/merge.py`, `install.sh`, `bin/claude-harness`, and all `modules/*/module.json` to `0.2.0`.

### Fixed & Changed

- **Seatbelt Compatibility & Protected Paths (`CRITICAL-1`, `HIGH-6`)**: Removed `~/.claude/plan-state/**` from `core/protected-paths.json` `edit_write_deny` (enforced by `guard_files.py` `HOME_PROTECTED` even when no plan is active) and dropped invalid `Write(...)` rules in `core/merge.py` so Claude Code's Seatbelt compiler keeps `plan-state` writable for `ledger-cli.py`. Added `~/.claude/verify-state` to `sandbox_deny_read` + `Read(...)` deny, and added harness manifest/share/bin paths to protected paths.
- **Host RCE & `F-048` Pinning Hardening (`CRITICAL-2/3/4`, `HIGH-5`)**: Routed `gate.run_cmd()` and repo-resolved `ruff_on_edit.py` (`.venv` / `uv run`) through `_harness_contain.run_contained()`; passed `SAFE_GIT_ARGS` across all host git calls; stopped trusting agent-writable `progress-log.jsonl` in `gate.py`; hashed top-level `set`/`export`/`VAR :=` directives and absent `justfile` (`__ABSENT__`) in `compute_check_fast_hash()`, restricting `verify_session.py` baseline resets to `startup`/`clear`; closed `zip`/`7z`/`cpio`/`curl -o`/`wget -O` and `git push --receive-pack`/`--exec` bypasses.
- **Single-Session `plan-engine`, Tiered ADRs & Compaction Re-Anchor (`HIGH-7`, `HIGH-8`)**: Enabled single-session phase execution without requiring `CLAUDE_CODE_TASK_LIST_ID`; allowed verified post-`init` `user_prompt` records to authorize safe Tier-1 ADR ops (`expand_allowed_paths`, `amend_criterion`, `allow_test_changes`); enforced `.needs-reanchor` and ledger tamper gating across `Bash` (including brace-grouped `{ ...; }` CLI calls via `_strip_keywords`); added `rejected_hypothesis` rendering to `checkpoint()`.
- **Clean-Room Verifiers & Hook Failure Parity (`HIGH-9`, `MEDIUM-11`)**: Reordered `phase-verifier.md` to reconstruct diffs before reading criteria/ADRs; added `"onFailure": "block"` and `timeout: 15` to `blind-reviewer.md` and `phase-verifier.md`; hardened `blind-diff-review.sh` (`codex exec --sandbox read-only -C "$work_cwd"`, `--bare`-first with isolated `HOME` retry on OAuth error); invoked guard hooks via `python3 -I` and ensured missing fail-open hook scripts exit `0`.
- **Installer Lifecycle Safety (`MEDIUM-10`)**: Preserved `manifest["modules"]` on bare `apply`/`install` and additive `--with-python-hooks`; replaced in-place `cp -p` in `bin/claude-harness` with symlink-refusing atomic temp-file + `mv -f`; pinned `cmd_update` default `--ref` to `v0.2.0`; enforced `only_if_unchanged` on `owned_settings` in `apply`/`uninstall` and `claude_md_markers` SHA-256 verification on `uninstall`; verified clean `v0.1.0 -> v0.2.0` upgrades.
- **Latency & Trajectory Diet (`E7`, `E8`, `MEDIUM-12`, `MEDIUM-13`)**: Added single-`git` `status --porcelain=v2 --branch --show-stash -z` parser (`git_status_and_meta`) in `_verify_state.py`, `verify_on_stop.py`, and `_cv_stop_blocked`; deduplicated identical commands in `cmd_run_checks` and `gate.run_gate` with `--no-cache` support and shared host check cache in `verify_on_stop.py`; added inline bash pre-filters for `pip_guard.py` and `ruff_on_edit.py`, `$TMPDIR` `uv.lock` metadata cache and 2-pass `ruff_on_edit.py`, compact prompt `delta_reminder()`, and a concise trivial-task termination note in `CLAUDE.md.block`.
- **`PostToolUseFailure(Bash)` Hook Parity**: Registered `post-bash-scope-audit.sh` under `PostToolUseFailure` (`matcher: "Bash"`, `timeout: 15`) in `modules/plan-engine/module.json` (`10` settings hooks across `9` lifecycle events) and updated `_tool_response_failed()` in `plan_engine/hooks.py` to detect `PostToolUseFailure`, `is_interrupt`, and `error` payloads without `tool_response`, so partially failing chained `ledger-cli.py` commands re-seal cleanly while failed `init`/`deactivate`/`restore-ledger`/`record-verdict`/`transition-phase --status completed` and unticketed failing Bash commands still reject tampering and out-of-scope edits.

## [0.1.0] - 2026-12-01

### Added

- **Monorepo & Core Schema (`core/`)**:
  - `core/protected-paths.json` (schema 2) splitting `edit_write_deny` (12 patterns including `~/.claude/plan-state/**` and repo `.claude`/`.git` targets) from `sandbox_deny_write` (7 `~/.claude/*` paths enforced by OS sandbox while intentionally keeping `~/.claude/plan-state` writable by `ledger-cli.py`).
  - `core/merge.py` (Python 3.9+ stdlib-only) implementing `apply`, `check`, `uninstall`, and `status`, module layering (`modules > --base > existing user keys`), drop-refusal protection, `only_if_unchanged` user-edit preservation, semantic JSON drift checks, marker-delimited `CLAUDE.md` management (`<!-- plan-engine:begin ... -->`), and `.claude-harness-manifest.json` ownership tracking.
- **CLI & Dual-Mode Installer (`bin/claude-harness`, `install.sh`)**:
  - Bash 3.2+ portable CLI (`install`, `check`, `update`, `uninstall`, `init-repo`, `status`, `--help`, `--version`) supporting `--only`, `--with-python-hooks`, `--base`, `--dry-run`, `--purge`, `--force`, `--no-fetch`, `--ref`, and `--json`.
  - Dual-mode `install.sh` supporting pinned remote tarball installation (`v0.1.0` default) and local checkout installation, with read-only `--check` / `--dry-run` before mutating `~/.local/{bin,share}`.
  - Safety invariants: `CLAUDE_CONFIG_DIR` relocation guard, `$CLAUDE_DIR/.git` guard, Claude Code version gate (`>= 2.1.295` for `onFailure: "block"`, `>= 2.1.271` for `omitClaudeMd`), Windows Git Bash `WindowsApps` `python3` shim warning, atomic staging, collision-free rotated backups (max 3), `settings.json` TOCTOU SHA-256 verification, and `SIGTERM`/`SIGINT`/`SIGHUP` rollback.
- **Modules (`modules/`)**:
  - `verification`: `guard_bash.py`, `guard_files.py`, `verify_session.py`, `verify_on_stop.py` (macOS `sandbox-exec` / outer-sandbox containment, secret env stripping, `check-fast` recipe hash pinning, `MAX_STOP_RETRIES = 3`), `guard_blind_reviewer.py`, `blind-reviewer.md` (`omitClaudeMd: true`), `/run-verify-gate` and `/verify-bootstrap` skills, `settings.fragment.json` (`sandbox.filesystem.denyWrite` aligned with `core/protected-paths.json`), and `selftest.sh`.
  - `verification-kit`: Tier-1 project installer (`install.sh`), `justfile.template`, `lefthook.yml.template`, `sgconfig.yml.template`, `rules.template/anti-hack.yml` (5 ast-grep rules), `ruff.toml.template`, `pyrightconfig.json.template`, `pytest.ini.template`, `settings.json`, `verify-selftest.sh`, and headless `scripts/blind-diff-review.sh` (`--bare` from empty temp cwd).
  - `plan-engine`: `ledger-cli.py` and `plan_engine` package (`core`, `cli`, `guards`, `gate`, `gitops`, `hooks`, `ledger`, `render`), pure-Bash `fastpath.sh`, 9 settings hooks across 8 lifecycle events plus `verifier-readonly-bash.sh`, `@agent-phase-implementer`, `@agent-phase-verifier`, `/plan-init` and `/plan-triage` skills, `plan-ledger.schema.json`, `CLAUDE.md.block`, unit tests, and `selftest.sh`.
  - `python-hooks` (opt-in via `--with-python-hooks`): `pip_guard.py` (`PreToolUse(Bash)`) blocking base-environment `pip` installs without bypass comments, and `ruff_on_edit.py` (`PostToolUse(Edit|Write|MultiEdit)`) auto-fixing/formatting in Ruff-configured projects.
- **Testing, Documentation, Security & CI**:
  - Hermetic unit/integration test suites (`tests/test_merge.py`, `tests/test_installer.py`, `tests/test_python_hooks.py`, `modules/plan-engine/payload/hooks/plan_engine/tests/test_units.py`) and both module `selftest.sh` suites.
  - Documentation (`README.md`, `docs/{architecture,verification,plan-engine,customization,troubleshooting}.md`), `SECURITY.md`, `benchmarks/METHODOLOGY.md`, and MIT `LICENSE`.
  - GitHub Actions workflows: `.github/workflows/ci.yml` (`macos-latest` & `ubuntu-latest`) and `.github/workflows/pages.yml` (GitHub Pages deployment for `benchmarks/site/`).
