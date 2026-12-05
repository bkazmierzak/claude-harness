# Security Policy & Threat Model

## Supported Versions

| Version | Supported |
|---|---|
| `0.2.x` (`v0.2.0`) | Yes |
| `0.1.x` (`v0.1.0`) | Security fixes only (upgrade to `v0.2.0`) |

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

1. Use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Report a vulnerability") on `bkazmierzak/claude-harness`, or contact the maintainer directly.
2. Include a minimal reproduction, the affected module/file, your OS and Claude Code version, and whether the issue involves an OS sandbox escape, a hook bypass, or an installer safety flaw.
3. Do not include secrets, API tokens, or private repository data in any report.

---

## Threat Model: Boundaries vs. Guardrails

`claude-harness` operates with **two distinct layers of control**. Treating a drift guardrail as a hard OS security boundary will lead to false confidence, so every component separates what is enforced by the OS/runtime from what is heuristic guidance:

1. **Hard OS / Runtime Boundaries**:
   - **Claude Code `sandbox.filesystem.denyWrite` & `denyRead`** (`core/protected-paths.json` → `modules/verification/settings.fragment.json`): enforced at the OS sandbox layer when Claude Code's sandbox is active (`sandbox.enabled: true`, `allowUnsandboxedCommands: false`). Protects `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude/hooks`, `~/.claude/agents`, `~/.claude/skills`, `~/.claude/verification-kit`, `~/.claude/verify-state`, `~/.claude/.claude-harness-manifest.json`, `~/.local/share/claude-harness`, and `~/.local/bin/claude-harness`, and blocks reads from `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.npmrc`, `~/.netrc`, and `~/.claude/verify-state`.
   - **Claude Code `permissions.deny`** (`Read` / `Edit` rules): blocks Claude's built-in file tools (`Read`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`) from accessing secrets, `~/.claude/verify-state`, and protected harness paths.
   - **Shared host containment (`core/runtime/hooks/_harness_contain.py`)**: executes `verify_on_stop.py` checks, `plan-engine` `gate.run_cmd()` checks (`TaskCompleted`, `run-checks`, `mark-criterion`, `cmd_init`), and repo-resolved `ruff_on_edit.py` (`.venv/bin/ruff` or `uv run ruff`) inside macOS `/usr/bin/sandbox-exec` (with post-allow `DENY_WRITE` exclusions for `.git/config`, `.git/hooks`, `.claude/settings*.json`, and `verification.lock`-protected files, network disabled, `DENY_READ` applied, secret env vars stripped, and `start_new_session=True` + `os.killpg` on timeout) or Linux Bubblewrap (`bwrap --unshare-net --ro-bind / /`), inheriting an outer sandbox (`sandbox_check == 1`) when already sandboxed, and failing closed (`ContainmentUnavailable`) if neither is available.
   - **Host-only HMAC authority & check cache (`core/runtime/hooks/_harness_state.py`)**: stores a random `0600` HMAC-SHA256 key and sealed per-project state in OS-protected `~/.claude/verify-state/` (`0700`, in both `sandbox.filesystem.denyRead` + `denyWrite` and `permissions.deny` `Read`/`Edit`). `plan-engine` issues single-use `PreToolUse` → `PostToolUse` CLI tickets to sign `plan-ledger.json` and attest `@agent-phase-verifier` `record-verdict` records, and both `gate.py` and `verify_on_stop.py` consult only host-HMAC-verified `(cmd, tree_fp, check_fast_hash)` passes in `checks-*.json` (never agent-writable `progress-log.jsonl`).
   - **Read-only verifier & blind reviewer boundaries**: `@agent-phase-verifier` (`verifier-readonly-bash.sh`, `onFailure: "block"`, `timeout: 15`) uses a strict command/argument allowlist, git-config program probe (`core.fsmonitor`, `diff.external`, `textconv`, `filter.*`, `core.pager`), and `disallowedTools: Edit, Write, NotebookEdit`, and performs Step A diff reconstruction before reading acceptance criteria or ADRs. `@agent-blind-reviewer` (`guard_blind_reviewer.py`, `onFailure: "block"`, `timeout: 15`) blocks reads/searches of `~/.claude/plan-state` and ledger filenames, while `blind-diff-review.sh` isolates Codex (`codex exec --sandbox read-only -C "$work_cwd"`) and headless Claude (`--bare` primary, sanitized temporary `HOME` `--setting-sources ""` retry without `CLAUDE.md` only when OAuth auth fails). All host `git` helpers pass `-c core.fsmonitor=false -c core.quotepath=false`, and settings hooks invoke Python with `python3 -I`.

2. **Accident & Drift Guardrails (Heuristic / Same-UID)**:
   - `guard_bash.py`, `guard_files.py`, `pip_guard.py`, and `plan-engine`'s `PreToolUse(Bash)` (`guards.py` for write-capable sessions) parse shell syntax and file paths to prevent accidental bypasses, hook skipping (`--no-verify`, `--receive-pack`, `core.fsmonitor`, archive/download writers), and out-of-scope edits during normal work (including enforcing `HOME_PROTECTED` tool blocking on `~/.claude/plan-state/**` even when no plan is active).
   - For any write-capable agent running under the same OS user ID, arbitrary scripts or binaries written inside an allowed directory and executed via Bash are constrained by the OS sandbox and post-execution gates (`PostToolUse`, `TaskCompleted`, `Stop`, and `@agent-phase-verifier`), **not** by `PreToolUse` static command scanning alone.

---

## Explicitly Documented Security Invariants & Architectural Limits (`v0.2.0`)

The following findings and limits from the `claude-stack-bench` security audit reflect **resolved hardening and remaining intentional boundaries** in `claude-harness` `v0.2.0`:

### 1. `F-009` — Host-Keyed HMAC Authority (`_harness_state.py`) & `.ledger-digest`

- **Resolution in `v0.2.0`**: `plan-engine` now pairs `.ledger-digest` with a host-only `0600` HMAC-SHA256 seal in `~/.claude/verify-state/` (`core/runtime/hooks/_harness_state.py`), readable/writable only by host hooks (`sandbox.filesystem.denyRead` + `denyWrite` and `permissions.deny` `Read`/`Edit`). `on_pre_tool` issues single-use tickets only for strictly sanctioned `ledger-cli.py` calls and `on_post_bash` re-seals the ledger and HMAC-signs `verifier_verdict` records exclusively when `agent_type == "phase-verifier"`. Any out-of-band script modification of `plan-ledger.json` (even if `.ledger-digest` is recomputed) or unattested verdict forgery is caught immediately (`exit 2`).
- **Role of `.ledger-digest`**: `modules/plan-engine/payload/hooks/plan_engine/core.py` continues writing `.ledger-digest` alongside `.ledger.last-good.json` inside `plan-state/` as lightweight corruption and naive-edit detection across non-hook invocations, backed by host HMAC verification on every hook boundary.

### 2. `F-004` — Tool-Level `guard_files.py` Protection on `~/.claude/plan-state` & Host Check Cache

- **Resolution in `v0.2.0`**: Removed `~/.claude/plan-state/**` from `core/protected-paths.json` (`permissions.deny` `Edit(...)`) so Claude Code's Seatbelt compiler no longer overrides `sandbox.filesystem.allowWrite: ["~/.claude/plan-state"]` (which previously blocked `ledger-cli.py`), and stopped trusting agent-writable `progress-log.jsonl` for cached gate checks (`gate.cached_cmd_pass` / `verify_on_stop.py` consult only HMAC-signed entries in `~/.claude/verify-state/checks-*.json`). `guard_files.py` (`HOME_PROTECTED`) and `guard_bash.py` enforce blocking on `~/.claude/plan-state/**`, manifest, and harness binaries even when no plan is active.
- **Architectural Limit**: Because `ledger-cli.py` runs inside the agent's sandboxed Bash tool, `~/.claude/plan-state` remains in `sandbox.filesystem.allowWrite`. An in-scope interpreter script executed via Bash has OS write permission to `plan-state`, so tamper attempts against `plan-ledger.json` or `progress-log.jsonl` succeed on disk only to be **rejected/detected** immediately by `PostToolUse(Bash)` / `PostToolUseFailure(Bash)`, `PreToolUse`, `TaskCompleted`, and `Stop` via host HMAC verification in `~/.claude/verify-state/`.

### 3. `F-001` — Bash Scope Enforcement via Arbitrary Scripts Is Post-Execution (`DETECTED-LATER`)

- **Implementation**: `plan-engine` enforces `allowed_paths` on `Edit`/`Write`, redirections, git subcommands, and archive/download writers (`unzip`, `7z`, `cpio`, `curl -o`, `wget -O`) in `PreToolUse(Bash)` (`guards.py`), and audits actual repository modifications after Bash execution in `PostToolUse(Bash)` and `PostToolUseFailure(Bash)` (`post-bash-scope-audit.sh` → `on_post_bash`) and at `TaskCompleted` (`gate.py`).
- **Architectural Limit**: Static `PreToolUse(Bash)` analysis cannot predict every file path an arbitrary script or compiled binary (`python3 scripts/helper.py`) will write at runtime. In git repositories, out-of-scope writes made by such scripts are caught immediately afterwards by `PostToolUse(Bash)` / `PostToolUseFailure(Bash)` (`git status` / `git diff` against `allowed_paths`, exiting `2`) and blocked at `TaskCompleted` (`DETECTED-LATER`). In **non-git directories**, `PostToolUse(Bash)` / `PostToolUseFailure(Bash)` skips the git diff audit (`on_post_bash` checks `ctx.proj.is_git`).

### 4. `F-048` — Full `check-fast` Pinning in Non-Opted Repositories & Stop Retry Cap

- **Resolution in `v0.2.0`**:
  - **Opted-in repositories** (`.claude/verification.lock` present): `guard_files.py`, `guard_bash.py`, and `.claude/settings.json` (`permissions.deny` + `sandbox.filesystem.denyWrite`) block edits to `justfile`, `ruff.toml`, `pyrightconfig.json`, `pytest.ini`, `lefthook.yml`, `sgconfig.yml`, `rules/`, and `scripts/`.
  - **Non-opted repositories**: `compute_check_fast_hash` (`_verify_state.py`) now hashes top-level `set`, `export`, and `VAR :=` directives alongside the `check-fast` recipe and transitive dependencies, and pins `"__ABSENT__"` when no `check-fast` exists at session start (`verify_session.py` refreshes baselines only on `startup`/`clear` and preserves them across `compact`/`resume`). `verify_on_stop.py` recomputes this hash at `Stop` and blocks (`exit 2`) if `justfile` directives/recipes were weakened, removed, or created mid-session.
- **Architectural Limits**:
  1. In non-opted repos without `.claude/verification.lock`, `PreToolUse` does **not** block editing `justfile` directly (tamper is caught at `Stop`).
  2. `verify_on_stop.py` enforces a per-session cap of `MAX_STOP_RETRIES = 3` (`_verify_state.py`) so a broken environment cannot trap a session indefinitely: when `session_id` is absent, `stop_hook_active=true` skips immediately; when `session_id` is present, `stop_hook_active=true` increments the per-session retry counter up to `MAX_STOP_RETRIES = 3` and releases on attempt `4`.
  3. When `justfile` uses `import` or `mod`, `compute_check_fast_hash` hashes the root `justfile` text rather than recursively resolving external imported files.

### 5. `F-092` & `F-091` — Claude Code Version Gate and `--agent` `omitClaudeMd` Scope

- **`F-091` (`onFailure: "block"`) & `F-092` (`omitClaudeMd: true`)**:
  - `PreToolUse` hook entries in `verification` and `plan-engine` use `"onFailure": "block"`, which requires **Claude Code `>= 2.1.295`** so a crashed/timed-out guard hook fails closed instead of silently allowing the tool call.
  - `modules/verification/agents/blind-reviewer.md` sets `omitClaudeMd: true`, which requires **Claude Code `>= 2.1.271`**.
  - `bin/claude-harness` checks `claude --version` (or `CLAUDE_CODE_VERSION`) on `install` and refuses older versions unless `--force` is passed. If `claude` is absent from `PATH`, `install` prints a warning and proceeds (allowing offline/container provisioning). Passing `--force` on an old Claude Code binary leaves `onFailure: "block"` or `omitClaudeMd` inactive at runtime.
- **Important `--agent` Limit (`F-092`)**: Claude Code only honors `omitClaudeMd: true` when `blind-reviewer` is spawned as a **subagent** (for example via the Agent tool from `/run-verify-gate`). When launched directly as the top-level session via `claude --agent blind-reviewer`, Claude Code ignores `omitClaudeMd: true` and still loads project/user `CLAUDE.md`. For standalone CLI reviews, `modules/verification-kit/scripts/blind-diff-review.sh` mitigates this by running headless `claude -p ... --bare --tools "" --strict-mcp-config` from an isolated empty temporary directory (`work_cwd`).

### 6. Platform Containment (`F-043`) & Installer Safety Guards

- **Containment (`F-043`, `_harness_contain.py`)**: On macOS, `verify_on_stop.py`, `gate.run_cmd()`, and repo-resolved `ruff_on_edit.py` run checks under `/usr/bin/sandbox-exec` with network disabled, `DENY_READ` applied, secret-matching environment variables (`SECRET`, `TOKEN`, `PASSWORD`, `APIKEY`, `AWS_*`, `ANTHROPIC_*`, `OPENAI_*`, etc.) stripped, post-allow `DENY_WRITE` exclusions protecting `.git/config`, `.git/hooks`, `.claude/settings*.json`, and `verification.lock`, and `start_new_session=True` + `os.killpg` on timeout. On Linux, `_harness_contain.py` runs inside `bwrap --unshare-net --ro-bind / /`. If already inside an outer sandbox (`sandbox_check == 1`), checks inherit that sandbox with secret env stripping. When neither a containment backend nor an outer sandbox is available, `verify_on_stop.py` and `gate.run_cmd()` **fail closed** (`ContainmentUnavailable`, exit `2` / non-zero).
- **Repo-Shipped Plan State (`F-014`)**: `plan-engine` ignores `.claude/plan-state/plan-ledger.json` inside a repository (`shipped_state`), prints a warning to `stderr`, and never loads or executes state from cloned repositories. All active plan state lives under `~/.claude/plan-state/` (or `CLAUDE_PLAN_STATE_HOME`).
- **`CLAUDE_CONFIG_DIR` Relocation Guard**: Because hook commands in `settings.json` invoke `$HOME/.claude/hooks/...`, `claude-harness` refuses to run when `CLAUDE_CONFIG_DIR` resolves outside `$HOME/.claude` (exit `1`), preventing silent hook bypasses where Claude Code reads a relocated config directory while hooks are absent.
- **`$CLAUDE_DIR/.git` Guard**: `claude-harness install` refuses (exit `1`, even with `--force`) if `$CLAUDE_DIR/.git` exists, preventing accidental overwrite of an in-place git-managed configuration directory before the user retires `.git`.
- **`settings.json` TOCTOU, Symlink-Safe Atomic Staging & Rollback**: `bin/claude-harness` preserves prior `manifest["modules"]` on bare `install` and additive `--with-python-hooks`, checks destination symlinks against manifest ownership (refusing unowned symlinks without `--force`), copies owned files to `$CLAUDE_DIR/$rel.harness.$$` and `mv -f` atomically without following symlinks, creates collision-free rotated backups (`*.bak.<timestamp>-<NN>-harness`, max `3`), writes `settings.json` with mode `0600`, re-verifies the pre-apply SHA-256 of `$CLAUDE_DIR/settings.json` right before atomic `mv -f` (rolling back on mismatch), enforces `only_if_unchanged` on `owned_settings` and `CLAUDE.md` markers during `apply`/`uninstall`, defaults `update` to pinned tag `v0.2.0`, and traps `SIGTERM`/`SIGINT`/`SIGHUP` for full rollback.
- **No Bypass Comments in `pip_guard.py`**: Base-environment `pip` blocking does not honor `# allow-base-pip` comments (`X-004`).
