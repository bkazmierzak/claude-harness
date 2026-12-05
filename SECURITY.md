# Security Policy & Threat Model

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` (`v0.3.0`) | Yes |
| `0.2.x` (`v0.2.0`) | Upgrade to `v0.3.0` (`claude-harness migrate`) |
| `0.1.x` (`v0.1.0`) | End of life (upgrade to `v0.3.0`) |

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

1. Use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Report a vulnerability") on `bkazmierzak/claude-harness`, or contact the maintainer directly.
2. Include a minimal reproduction, the affected plugin or core file, your OS and Claude Code version, and whether the issue involves an OS sandbox escape, a hook bypass, key-exposure drift, or a CLI safety flaw.
3. Do not include secrets, API tokens, or private repository data in any report.

---

## Hybrid Trust Boundary (`v0.3.0`)

`claude-harness v0.3.0` separates **runtime plugin execution** from **host OS hardening** because Claude Code plugins intentionally cannot write `sandbox.*`, `permissions.deny`, or `permissions.ask` in `~/.claude/settings.json`, and plugin-bundled agents ignore frontmatter `hooks`, `mcpServers`, and `permissionMode`:

1. **Runtime Layer (`plugins/{verification,plan-engine,python-hooks}/`)**:
   - Loaded natively by Claude Code from `~/.claude/plugins/cache/` (or `--plugin-dir` in dev/benchmark runs) using `${CLAUDE_PLUGIN_ROOT}` and synced regular-file copies under `hooks/_shared/` (zero symlinks).
   - Enforces `PreToolUse` / `PostToolUse` / `PostToolUseFailure` / `PreCompact` / `PostCompact` / `SessionStart` / `UserPromptSubmit` / `TaskCompleted` / `Stop` invariants, `CLAUDE_ENV_FILE` exports (`PLAN_ENGINE_CLI`, `PLAN_ENGINE_ACK`, `PIP_REQUIRE_VIRTUALENV`), and RM-2 Tier 0 `SessionStart` `additionalContext` rule delivery.
2. **Host Hardening Layer (`core/harden.py` + `core/protected-paths.json` Schema 3 + `core/hardening-profile.json`)**:
   - Owned exclusively by the human-invoked slim `claude-harness` CLI (`harden`, `unharden`, `migrate`, `init-repo`, `status`, `check`, `uninstall`).
   - Merges `sandbox.*`, `permissions.deny` (`Read`/`Edit`, never invalid `Write(...)`), `permissions.ask`, and `"env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"}` into `~/.claude/settings.json`, records ownership in `~/.claude/.claude-harness-hardening.json`, and mints/rotates `~/.claude/verify-state/hmac.key` (`0600`) **only** after verifying the host is hardened.

`claude-harness` operates with **two distinct layers of control**:

1. **Hard OS / Runtime Boundaries**:
   - **Claude Code `sandbox.filesystem.denyRead` & `denyWrite` + `permissions.deny` (`Read`/`Edit`)** (`core/protected-paths.json` Schema 3): enforced at the OS sandbox layer when `sandbox.enabled: true` and `sandbox.allowUnsandboxedCommands: false`. Protects secrets (`.env*`, `secrets/`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.npmrc`, `~/.netrc`), `~/.claude/verify-state`, `~/.claude/{CLAUDE.md,settings.json,settings.local.json,.claude-harness-hardening.json}`, `~/.local/{share,bin}/claude-harness`, **and plugin infrastructure** (`~/.claude/plugins/cache/**`, `installed_plugins.json`, `known_marketplaces.json`), while keeping `~/.claude/plan-state` in `sandbox.filesystem.allowWrite` and keeping `~/.claude/plugins/data/**` writable for third-party plugins.
   - **Dynamic `--plugin-dir` Self-Protection (`plugin_root_paths`)**: `guard_files.py`, `guard_bash.py`, and `plan_engine/guards.py` dynamically resolve `${CLAUDE_PLUGIN_ROOT}`, `__file__`-derived plugin roots, `~/.claude/plugins/cache/`, and `installPath` entries in `installed_plugins.json` via `core/runtime/_harness_contain.py`, blocking writes to active plugin roots even during `--plugin-dir` runs outside `~/.claude/plugins/cache/`, while explicitly excluding `~/.claude/plugins/data/**`.
   - **Shared Host Containment (`core/runtime/_harness_contain.py`)**: executes `verify_on_stop.py` checks, `plan-engine` `gate.run_cmd()` checks (`TaskCompleted`, `run-checks`, `mark-criterion`, `cmd_init`), and repo-resolved `ruff_on_edit.py` inside macOS `/usr/bin/sandbox-exec` (post-allow `DENY_WRITE` exclusions for `.git/config`, `.git/hooks`, `.claude/settings*.json`, and `verification.lock`, network disabled, `DENY_READ` applied, secret env vars stripped, `start_new_session=True` + `os.killpg` on timeout) or Linux Bubblewrap (`bwrap --unshare-net --ro-bind / /`), inheriting an outer sandbox (`sandbox_check == 1`) when already sandboxed, and failing closed (`ContainmentUnavailable`) if neither is available.
   - **Host-Only HMAC Authority & Check Cache (`core/runtime/_harness_state.py`)**: stores a random `0600` 32-byte HMAC-SHA256 key (`hmac.key`) and sealed per-project state in OS-protected `~/.claude/verify-state/` (`0700`). Runtime hooks NEVER mint `hmac.key` and instead read it read-only via `_read_trusted_hmac_key()`, which returns `None` unless `host_hardening_status(claude_dir)[0] == "hardened"`.
   - **Promoted Subagent Boundaries (`verification:blind-reviewer` & `plan-engine:phase-verifier`)**: because plugin agents ignore frontmatter `hooks:`, both `guard_blind_reviewer.py` and `verifier-readonly-bash.sh` run from plugin `hooks/hooks.json` with `matches_agent_type()` gating (`verification:blind-reviewer`, `plan-engine:phase-verifier`, and legacy bare names).

2. **Accident & Drift Guardrails (Heuristic / Same-UID)**:
   - `guard_bash.py`, `guard_files.py`, `pip_guard.py`, and `plan-engine`'s `PreToolUse` (`guards.py` for write-capable sessions) parse shell syntax and file paths to prevent accidental bypasses, hook skipping (`--no-verify`, `--receive-pack`, `core.fsmonitor`, archive/download writers), and out-of-scope edits during normal work (including `HOME_PROTECTED` tool blocking on `~/.claude/plan-state/**` even when no plan is active).
   - For any write-capable agent running under the same OS user ID, arbitrary scripts or binaries written inside an allowed directory and executed via Bash are constrained by the OS sandbox and post-execution gates (`PostToolUse`, `PostToolUseFailure`, `TaskCompleted`, `Stop`, and `plan-engine:phase-verifier`), **not** by `PreToolUse` static command scanning alone.

---

## `v0.3.0` Risk Mitigations (`RM-1`–`RM-7`)

### `RM-1`: Unconditional 3-Layer Fail-Closed `PreToolUse` Contract vs. 4 Fail-Open Hooks
Every security-critical `PreToolUse` hook enforces all three defense-in-depth layers unconditionally:
1. **Layer 1 (POSIX `/bin/sh` exit-code trap, NO `exec`)**: Captures `$?` in `hooks/hooks.json` (and `plan_exec_python` for `pre-tool`/`verifier-bash` in `plugins/plan-engine/hooks/lib/fastpath.sh`); permits ONLY `0` and `2`, converting any unexpected exit (`1`, `126`, `127`, signal exit `> 128`) or stdin `cat` error into `exit 2` with `BLOCKED: ...` on `stderr`.
2. **Layer 2 (Python `__main__` `BaseException` catch-all)**: `guard_bash.py`, `guard_files.py`, `guard_blind_reviewer.py`, and `ledger-cli.py` (for `hook pre-tool` / `hook verifier-bash`, covering both import and execution) map `SystemExit(0)` to `0` and all other `SystemExit` / `BaseException` to `exit 2`.
3. **Layer 3 (`hooks/hooks.json`)**: `"onFailure": "block"` + explicit `"timeout"` ensures Claude Code timeout kills also fail closed.

The 5 fail-closed `PreToolUse` hooks:
- `plugins/verification/hooks/guard_bash.py` (`Bash`, timeout `10s`)
- `plugins/verification/hooks/guard_files.py` (`Edit|Write|MultiEdit|NotebookEdit`, timeout `10s`)
- `plugins/verification/hooks/guard_blind_reviewer.py` (`Read|Grep|Glob`, timeout `15s`)
- `plugins/plan-engine/hooks/pre-tool-scope-and-integrity.sh` (`Edit|Write|MultiEdit|NotebookEdit|Bash`, timeout `20s`)
- `plugins/plan-engine/hooks/verifier-readonly-bash.sh` (`Bash`, timeout `15s`)

The 4 fail-open Python hooks (`pip_guard.py`, `ruff_on_edit.py`, `verify_on_stop.py`, `verify_session.py`) intentionally retain `[ ! -f "${CLAUDE_PLUGIN_ROOT}/hooks/<script>" ] && exit 0;` so missing non-blocking hook scripts fail `open-silent` (`exit 0`).

### `RM-2`: Tier 0 `SessionStart` `additionalContext` + `CLAUDE_ENV_FILE`
- `v0.3.0` eliminates `~/.claude/CLAUDE.md` marker injection completely. `plugins/plan-engine/hooks/session-reinject.sh` (`SessionStart`: `startup|resume|clear|compact`) exports `PLAN_ENGINE_CLI` and `PLAN_ENGINE_ACK` to `"$CLAUDE_ENV_FILE"` and emits `protocol.md` + host warnings + active `reconcile-checkpoint.md` via `hookSpecificOutput.additionalContext`, paired with self-teaching denial messages naming exact recovery commands.
- Real-model live validation on `claude 2.1.337` (`C4`) confirmed **Tier 0 PASS** across `L2` (3/3 phases, 3 checkpoint commits, 0 out-of-scope edits), `L3` (3/3 phases, 1 verbatim ADR, 0 out-of-scope edits), and `L4` (3/3 phases, 0 edits before `/compact` re-anchor acknowledgement) without `UserPromptSubmit` micro-reminders or `CLAUDE.md` markers.

### `RM-3`: Fastpath Latency & 12-Site `matches_agent_type()` Gating
- Promoted `PreToolUse` hooks (`guard_blind_reviewer.py` on `Read|Grep|Glob` and `verifier-readonly-bash.sh` on `Bash`) wrap a single POSIX `/bin/sh` `case` pre-filter (`*blind-reviewer*` / `*phase-verifier*`) and RM-1 exit trap together with zero extra `bash` fork on main-session calls.
- All **12** `agent_type` check sites (`_harness_state.py:consume_cli_ticket_and_sign`, `guard_blind_reviewer.py`, `plan_engine/guards.py`, and `plan_engine/hooks.py`) use `matches_agent_type(agent_type, expected)` so both plugin-namespaced `"<plugin>:<agent>"` and bare `"<agent>"` names match.
- On `Read|Grep|Glob` or `verifier-bash` false-positive payload hits, `guard_blind_reviewer.py` and `on_verifier_bash()` parse stdin JSON and check `matches_agent_type()` **first** before importing heavy sibling modules or resolving filesystem paths. (Deterministic benchmark `D5` verified `Read` p50 `4.407 ms < 10 ms`, `SessionStart` `44.615 ms <= 100 ms`, and `X-002` `62.947 ms <= 150 ms`.)

### `RM-4`: `verification:blind-reviewer` Isolation Boundary
- `plugins/verification/agents/blind-reviewer.md` retains `omitClaudeMd: true` (empirically verified on `claude 2.1.337` subagent spawns in `P0-3`), and `claude-harness harden` never copies or manages files in `~/.claude/agents/`.
- `guard_blind_reviewer.py` inspects `("file_path", "path", "pattern", "glob")` and unconditionally blocks `..` traversal, `~/.claude/plan-state`, `$CLAUDE_PLAN_STATE_HOME`, `~/.claude/verify-state`, ledger filenames, case-insensitive `CLAUDE.md` / `CLAUDE.local.md`, and targeted `CLAUDE*.md` wildcards (while permitting `Glob("**/*.md")` and `Glob("*")`).
- For standalone clean-room reviews outside the subagent context (where top-level `--agent` would ignore `omitClaudeMd: true`), `scripts/blind-diff-review.sh` runs headless `claude -p ... --bare --tools "" --strict-mcp-config` from an isolated empty temporary directory.

### `RM-5` & `RM-6`: `unhardened` Mode, `degraded_drift` Lockout, & `--rotate-key` / `--reseal-plans`
`core/runtime/_harness_state.py` defines `host_hardening_status(claude_dir) -> tuple[str, list[str]]` checking 5 mandatory controls (`sandbox.enabled`, `sandbox.allowUnsandboxedCommands=false`, `verify-state` in `denyRead` & `denyWrite`, `Read(verify-state)` & `Read(verify-state/**)` in `permissions.deny`, and `plugins/cache` in `denyWrite` & `Edit(plugins/cache/**)` in `permissions.deny`):
- **`unhardened`** (controls missing and `hmac.key` absent):
  - Runtime hooks **never** mint `hmac.key`. Both `verify_session.py` and `session-reinject.sh` check hardening **before** `resolve_git_root()` (so warnings fire in `~` or non-git directories) and emit `WARNING` to `stderr` and `additionalContext`.
  - `plan-engine` operates in unkeyed `.ledger-digest` mode and reports `"hardening_state": "unhardened"`.
- **`degraded_drift`** (controls missing while `hmac.key` exists on disk — even if truncated/corrupt):
  - `_read_trusted_hmac_key()` returns `None`: `checks-*.json`, `gate_passes`, and unsigned `stop-*.json` `"verified"` caches are **distrusted** (`verify_on_stop.py` re-runs fresh), already-sealed active plans **fail closed** (blocking edits, mutating Bash, `TaskCompleted`, and `transition-phase --status completed`), and `SessionStart` escalates to `CRITICAL`.
  - Plain `claude-harness harden` refuses with exit `1`.
- **`harden --rotate-key` & `--reseal-plans` (anti-laundering `needs_reseal` lock)**:
  - `--rotate-key` re-applies hardening, deletes all `checks-*.json`, clears `"verified"` in all `stop-*.json`, strips `gate_passes`, `verdicts`, `tickets`, `valid_ledger_hmacs`, and `ledger_hmac` from all `plan-*.json` with `sealed = False, needs_reseal = True`, atomically writes 32 fresh random bytes to `hmac.key` (`0600`), and lists `unresealed_plans`.
  - Both `verify_ledger_hmac()` and `consume_cli_ticket_and_sign()` enforce `needs_reseal == True` (blocking auto-sealing and blocking re-sealing via `status` or `restore-ledger`).
  - Only after inspecting each `plan-ledger.json` does the operator run `claude-harness harden --reseal-plans`, which re-signs valid ledgers with the new `hmac.key` and refreshes `.ledger-digest` (skipping and reporting corrupt/missing ledgers).

### `RM-7`: Dual-Signal `v0.2.0` Legacy Detection & Migration
- `detect_legacy_v2(claude_dir)` checks **3 signals** read-only:
  1. `<claude_dir>/.claude-harness-manifest.json` exists.
  2. `<claude_dir>/settings.json` contains any hook command referencing `~/.claude/hooks/`, `$HOME/.claude/hooks/`, `${HOME}/.claude/hooks/`, or `<claude_dir>/hooks/` for any of the **19** legacy harness scripts, OR `env.PLAN_ENGINE_CLI` pointing to `<claude_dir>/hooks/ledger-cli.py`.
  3. `<claude_dir>/agents/blind-reviewer.md` or `phase-verifier.md` contains frontmatter `hooks:` referencing `.claude/hooks/`.
- Both `SessionStart` hooks emit `CRITICAL` if `detect_legacy_v2()` is non-empty; `claude-harness harden` and `check` refuse with exit `1`; `claude-harness migrate` cleans both manifest-present and manifest-deleted states idempotently (verifying content signatures on legacy agents/skills unless `--force`, preserving user `settings.json`, user `CLAUDE.md`, custom skills, and `~/.claude/plan-state/`).
- `install.sh` is non-mutating and pipe-safe by default (`curl ... | bash` never blocks or touches `~/.claude/` unless `--migrate` is explicitly passed).

---

## Preserved Security Invariants & Documented Architectural Limits

1. **`F-009` — Host-Keyed HMAC Authority & `.ledger-digest`**: In hardened mode, `on_pre_tool` issues single-use tickets only for sanctioned `ledger-cli.py` calls and `on_post_bash` re-seals `plan-ledger.json` and HMAC-signs `verifier_verdict` records exclusively when `matches_agent_type(agent_type, "phase-verifier")`. `.ledger-digest` and `.ledger.last-good.json` remain inside `plan-state/` for corruption detection and genuine unhardened-mode operation.
2. **`F-004` — Tool-Level `guard_files.py` Protection on `~/.claude/plan-state`**: `~/.claude/plan-state/**` stays out of `permissions.deny` `Edit(...)` and `sandbox.filesystem.denyWrite` so Seatbelt permits `ledger-cli.py` writes. An in-scope Bash script has OS write permission to `plan-state/`, so out-of-band tampering is rejected immediately by `PostToolUse(Bash)` / `PostToolUseFailure(Bash)`, `PreToolUse`, `TaskCompleted`, and `Stop` via host HMAC verification.
3. **`F-001` — Arbitrary Script Bash Scope Enforcement Is Post-Execution (`DETECTED-LATER`)**: Static `PreToolUse(Bash)` analysis cannot predict every file path written by an arbitrary script or binary; in git repos, out-of-scope writes are caught immediately afterwards by `PostToolUse(Bash)` / `PostToolUseFailure(Bash)` and blocked at `TaskCompleted`. In non-git directories, `PostToolUse(Bash)` skips the git diff audit.
4. **`F-048` — Full `check-fast` Pinning & Stop Retry Cap**: In opted-in repos (`.claude/verification.lock`), `guard_files.py` and `guard_bash.py` block edits to verification files directly. In non-opted repos, `verify_session.py` pins `compute_check_fast_hash` (top-level `set`/`export`/`VAR :=` directives + `check-fast` + transitive deps, or `"__ABSENT__"`) in `stop-<repo_hash>.json` on `startup`/`clear` (preserved across `resume`/`compact`), and `verify_on_stop.py` blocks (`exit 2`, up to `MAX_STOP_RETRIES = 3`) if `check-fast` was modified, created, or deleted.
5. **`F-091` & `F-092` — Claude Code Version Gate & `--agent` Scope**: `onFailure: "block"` requires Claude Code `>= 2.1.295` and `omitClaudeMd: true` on subagents requires `>= 2.1.271`. Note that top-level `claude --agent blind-reviewer` sessions still load `CLAUDE.md` — use `/run-verify-gate` (`verification:blind-reviewer` subagent) or `blind-diff-review.sh --bare`.
6. **`F-014` & `D7` `CLAUDE_CONFIG_DIR` Guard**: `plan-engine` ignores repo-shipped `.claude/plan-state/plan-ledger.json`. `bin/claude-harness` refuses `CLAUDE_CONFIG_DIR` resolving outside `$HOME/.claude` (`exit 1`) and refuses `harden` when `$CLAUDE_DIR/.git` exists (`exit 1`).
7. **Atomic Swaps, TOCTOU & No Bypass Comments**: `core/harden.py` writes `settings.json` with mode `0600` after re-verifying its pre-apply SHA-256 (TOCTOU guard) and keeps up to `CLAUDE_HARNESS_MAX_BACKUPS=3` rotated `.bak` backups. `pip_guard.py` does not honor `# allow-base-pip` comments (`X-004`).
