# Security Policy & Threat Model

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`v0.1.0`) | Yes |

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

1. Use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Report a vulnerability") on `bkazmierzak/claude-harness`, or contact the maintainer directly.
2. Include a minimal reproduction, the affected module/file, your OS and Claude Code version, and whether the issue involves an OS sandbox escape, a hook bypass, or an installer safety flaw.
3. Do not include secrets, API tokens, or private repository data in any report.

---

## Threat Model: Boundaries vs. Guardrails

`claude-harness` operates with **two distinct layers of control**. Treating a drift guardrail as a hard OS security boundary will lead to false confidence, so every component separates what is enforced by the OS/runtime from what is heuristic guidance:

1. **Hard OS / Runtime Boundaries**:
   - **Claude Code `sandbox.filesystem.denyWrite` & `denyRead`** (`core/protected-paths.json` → `modules/verification/settings.fragment.json`): enforced at the OS sandbox layer when Claude Code's sandbox is active (`sandbox.enabled: true`, `allowUnsandboxedCommands: false`). Protects `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude/hooks`, `~/.claude/agents`, `~/.claude/skills`, `~/.claude/verification-kit`, and `~/.claude/verify-state`, and blocks reads from `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.npmrc`, and `~/.netrc`.
   - **Claude Code `permissions.deny`** (`Read` / `Edit` rules): blocks Claude's built-in file tools (`Read`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`) from accessing secrets and protected harness paths.
   - **Stop-hook check containment (`verify_on_stop.py`)**: executes `just check-fast` and auto-detected fallback checks inside macOS `/usr/bin/sandbox-exec` (no network, `denyRead`, limited writes, secret-looking env vars stripped) or inherits an outer sandbox (`sandbox_check == 1`), failing closed if neither is available.
   - **Read-only verifier & blind reviewer boundaries**: `@agent-phase-verifier` (`verifier-readonly-bash.sh`) uses a strict command/argument allowlist, git-config program probe (`core.fsmonitor`, `diff.external`, `textconv`, `filter.*`, `core.pager`), and `disallowedTools: Edit, Write, NotebookEdit`. `@agent-blind-reviewer` (`guard_blind_reviewer.py`) blocks reads/searches of `~/.claude/plan-state` and ledger filenames, while `blind-diff-review.sh` invokes headless Claude with `--bare --tools "" --strict-mcp-config` from an empty temporary directory.

2. **Accident & Drift Guardrails (Heuristic / Same-UID)**:
   - `guard_bash.py`, `guard_files.py`, `pip_guard.py`, and `plan-engine`'s `PreToolUse(Bash)` (`guards.py` for write-capable sessions) parse shell syntax and file paths to prevent accidental bypasses, hook skipping (`--no-verify`), and out-of-scope edits during normal work.
   - For any write-capable agent running under the same OS user ID, arbitrary scripts or binaries written inside an allowed directory and executed via Bash are constrained by the OS sandbox and post-execution gates (`PostToolUse`, `TaskCompleted`, `Stop`, and `@agent-phase-verifier`), **not** by `PreToolUse` static command scanning alone.

---

## Explicitly Documented Security Invariants & Architectural Limits

The following findings and limits from the `claude-stack-bench` security audit are **intentional design trade-offs or runtime boundaries** in `claude-harness` `v0.1.0`:

### 1. `F-009` — `.ledger-digest` Is Unkeyed SHA-256 (Corruption Detection Only)

- **Implementation**: `modules/plan-engine/payload/hooks/plan_engine/core.py` (`ledger_digest`, `save_ledger`, `load_ledger`) writes an unkeyed SHA-256 of the canonical JSON of `plan-ledger.json` to `.ledger-digest` alongside `.ledger.last-good.json`.
- **Purpose**: Detects partial writes, filesystem corruption, and naive out-of-band edits to `plan-ledger.json`, prompting `restore-ledger` and blocking `Edit` tools and `TaskCompleted`.
- **Architectural Limit**: Because `ledger-cli.py` runs inside the agent's sandboxed Bash tool (`~/.claude/plan-state` is writable) and `~/.claude/hooks/plan_engine/core.py` is readable by the agent, an adversarial script executed in Bash can recompute `sha256(canonical(plan-ledger.json))` and forge `.ledger-digest`. Do **not** rely on `.ledger-digest` as a cryptographic tamper-resistance guarantee against in-session code execution; independent verification (`@agent-phase-verifier` + `TaskCompleted` deterministic command execution + git diff audit) is the authoritative integrity layer.

### 2. `F-004` — `~/.claude/plan-state` Remains in `sandbox.filesystem.allowWrite`

- **Implementation**: `core/protected-paths.json` (schema 2) separates `edit_write_deny` (12 patterns, including `~/.claude/plan-state/**`) from `sandbox_deny_write` (7 patterns). `modules/verification/settings.fragment.json` populates `sandbox.filesystem.denyWrite` with those 7 paths (`~/.claude/CLAUDE.md`, `settings.json`, `hooks`, `agents`, `skills`, `verification-kit`, `verify-state`), while `modules/plan-engine/module.json` explicitly adds `~/.claude/plan-state` to `sandbox.filesystem.allowWrite`.
- **Rationale**: `ledger-cli.py` is invoked via Claude Code's sandboxed Bash tool to initialize plans, mark criteria, log ADRs, and record verdicts. Placing `~/.claude/plan-state` in `sandbox.filesystem.denyWrite` would break all plan-state updates inside the sandbox.
- **Architectural Limit**: `Edit`/`Write` tool calls to `~/.claude/plan-state/**` are denied by `permissions.deny` and `guards.py`, and direct Bash commands targeting `plan-state` are checked by `PreToolUse(Bash)`. However, an in-scope script written and executed via an interpreter (`sh script.sh`, `python3 script.py`) inside sandboxed Bash has OS write permission to `~/.claude/plan-state`. This is an accepted guardrail limit; `@agent-phase-verifier` (`verifier-readonly-bash.sh`) and `TaskCompleted` re-run deterministic checks independently.

### 3. `F-001` — Bash Scope Enforcement via Arbitrary Scripts Is Post-Execution (`DETECTED-LATER`)

- **Implementation**: `plan-engine` enforces `allowed_paths` on `Edit`/`Write` and known Bash write commands/redirections/git subcommands in `PreToolUse(Bash)` (`guards.py`), and audits actual repository modifications after Bash execution in `PostToolUse(Bash)` (`post-bash-scope-audit.sh` → `on_post_bash`) and at `TaskCompleted` (`gate.py`).
- **Architectural Limit**: Static `PreToolUse(Bash)` analysis cannot predict every file path an arbitrary script or compiled binary (`python3 scripts/helper.py`) will write at runtime. In git repositories, out-of-scope writes made by such scripts are caught immediately afterwards by `PostToolUse(Bash)` (`git status` / `git diff` against `allowed_paths`, exiting `2`) and blocked at `TaskCompleted` (`DETECTED-LATER`). In **non-git directories**, `PostToolUse(Bash)` skips the git diff audit (`on_post_bash` checks `ctx.proj.is_git`).

### 4. `F-048` — `check-fast` Pinning in Non-Opted Repositories & Stop Retry Cap

- **Implementation**:
  - **Opted-in repositories** (`.claude/verification.lock` present): `guard_files.py`, `guard_bash.py`, and `.claude/settings.json` (`permissions.deny` + `sandbox.filesystem.denyWrite`) block edits to `justfile`, `ruff.toml`, `pyrightconfig.json`, `pytest.ini`, `lefthook.yml`, `sgconfig.yml`, `rules/`, and `scripts/`.
  - **Non-opted repositories**: `verify_session.py` calls `compute_check_fast_hash` (`_verify_state.py`) at `SessionStart` (with lazy `ensure_baseline_fast` fallback on first allowed `PreToolUse` call) to pin the SHA-256 of the `check-fast` recipe and its transitive recipe dependencies (or the normalized `justfile` if `import`/`mod` is used) inside `~/.claude/verify-state/<repo_hash>.json`. `verify_on_stop.py` recomputes this hash at `Stop` and blocks (`exit 2`) if `check-fast` was weakened or removed.
- **Architectural Limits**:
  1. In non-opted repos without `.claude/verification.lock`, `PreToolUse` does **not** block editing `justfile` directly (the tamper is caught at `Stop`).
  2. If no `check-fast` recipe existed at session start (`check_fast_hash` is `None`), creating a new `justfile` with a trivial `check-fast` mid-session overrides the auto-detected fallback checks without tripping a hash mismatch.
  3. `verify_on_stop.py` enforces a per-session cap of `MAX_STOP_RETRIES = 3` (`_verify_state.py`) so a broken environment cannot trap a session indefinitely: when `session_id` is absent, `stop_hook_active=true` skips immediately; when `session_id` is present, `stop_hook_active=true` increments the per-session retry counter up to `MAX_STOP_RETRIES = 3` and releases on attempt `4`.
  4. When `justfile` uses `import` or `mod`, `compute_check_fast_hash` hashes the root `justfile` text rather than recursively resolving external imported files.

### 5. `F-092` & `F-091` — Claude Code Version Gate and `--agent` `omitClaudeMd` Scope

- **`F-091` (`onFailure: "block"`) & `F-092` (`omitClaudeMd: true`)**:
  - `PreToolUse` hook entries in `verification` and `plan-engine` use `"onFailure": "block"`, which requires **Claude Code `>= 2.1.295`** so a crashed/timed-out guard hook fails closed instead of silently allowing the tool call.
  - `modules/verification/agents/blind-reviewer.md` sets `omitClaudeMd: true`, which requires **Claude Code `>= 2.1.271`**.
  - `bin/claude-harness` checks `claude --version` (or `CLAUDE_CODE_VERSION`) on `install` and refuses older versions unless `--force` is passed. If `claude` is absent from `PATH`, `install` prints a warning and proceeds (allowing offline/container provisioning). Passing `--force` on an old Claude Code binary leaves `onFailure: "block"` or `omitClaudeMd` inactive at runtime.
- **Important `--agent` Limit (`F-092`)**: Claude Code only honors `omitClaudeMd: true` when `blind-reviewer` is spawned as a **subagent** (for example via the Agent tool from `/run-verify-gate`). When launched directly as the top-level session via `claude --agent blind-reviewer`, Claude Code ignores `omitClaudeMd: true` and still loads project/user `CLAUDE.md`. For standalone CLI reviews, `modules/verification-kit/scripts/blind-diff-review.sh` mitigates this by running headless `claude -p ... --bare --tools "" --strict-mcp-config` from an isolated empty temporary directory (`work_cwd`).

### 6. Platform Containment (`F-043`) & Installer Safety Guards

- **Stop-Hook Containment (`F-043`, `verify_on_stop.py`)**: On macOS, `verify_on_stop.py` runs repository checks under `/usr/bin/sandbox-exec` with network disabled, `DENY_READ` applied, secret-matching environment variables (`SECRET`, `TOKEN`, `PASSWORD`, `APIKEY`, `AWS_*`, `ANTHROPIC_*`, `OPENAI_*`, etc.) stripped, and writes limited to the repo, git common dir, `$TMPDIR`, and `ALLOW_WRITE` caches. If already inside an outer sandbox (`sandbox_check == 1`), it inherits that sandbox with secret env stripping. On Linux or environments with neither `sandbox-exec` nor an outer sandbox, `verify_on_stop.py` **fails closed** (`ContainmentUnavailable`, exit `2`) and instructs the agent to run checks inside the sandboxed Bash tool rather than running untrusted project checks uncontained.
- **Repo-Shipped Plan State (`F-014`)**: `plan-engine` ignores `.claude/plan-state/plan-ledger.json` inside a repository (`shipped_state`), prints a warning to `stderr`, and never loads or executes state from cloned repositories. All active plan state lives under `~/.claude/plan-state/` (or `CLAUDE_PLAN_STATE_HOME`).
- **`CLAUDE_CONFIG_DIR` Relocation Guard**: Because hook commands in `settings.json` invoke `$HOME/.claude/hooks/...`, `claude-harness` refuses to run when `CLAUDE_CONFIG_DIR` resolves outside `$HOME/.claude` (exit `1`), preventing silent hook bypasses where Claude Code reads a relocated config directory while hooks are absent.
- **`$CLAUDE_DIR/.git` Guard**: `claude-harness install` refuses (exit `1`, even with `--force`) if `$CLAUDE_DIR/.git` exists, preventing accidental overwrite of an in-place git-managed configuration directory before the user retires `.git`.
- **`settings.json` TOCTOU & Atomic Staging**: `bin/claude-harness` stages all rendered files in a temporary directory, creates collision-free rotated backups (`*.bak.<timestamp>-<NN>-harness`, max `3`), writes `settings.json` with mode `0600`, re-verifies the pre-apply SHA-256 of `$CLAUDE_DIR/settings.json` right before atomic `mv -f` (rolling back on mismatch), and traps `SIGTERM`/`SIGINT`/`SIGHUP` for full rollback.
- **No Bypass Comments in `pip_guard.py`**: Base-environment `pip` blocking does not honor `# allow-base-pip` comments (`X-004`).
