# Plan Engine

The `plan-engine` plugin (`plugins/plan-engine/`) provides a disk-backed multi-phase execution ledger, verbatim decision/prompt logs, compaction recovery, and deterministic completion barriers for complex tasks (`> 1` phase or `> 3` files). Where no active plan matches the current repository, `plan-engine` exits in pure Bash in a few milliseconds without launching Python.

---

## 1. State Layout & Repo-Shipped State Rule

By default, all runtime plan state is stored lazily on write outside the repository under `~/.claude/plan-state/` (overridable via `CLAUDE_PLAN_STATE_HOME`):

```text
~/.claude/plan-state/
├── active/
│   └── <project_key>.root           # Canonical git root + state_dir path
└── projects/
    └── <project_key>/               # <sanitized_basename[:40]>-<sha256(root)[:10]>
        ├── plan-ledger.json         # Active plan phases, criteria, allowed_paths, verifier_verdict
        ├── .ledger-digest           # Unkeyed SHA-256 of canonical plan-ledger.json (corruption detection)
        ├── .ledger.last-good.json   # Atomic backup of last valid ledger
        ├── decisions-adr.jsonl      # Append-only architecture/triage decisions
        ├── progress-log.jsonl       # Lifecycle event log
        ├── prompts.jsonl            # Recorded user prompts & AskUserQuestion answers
        ├── reconcile-checkpoint.md  # Compact 5500-byte state snapshot for compaction recovery
        ├── project-meta.json        # Baseline commit/worktree metadata
        ├── .needs-reanchor          # Random 16-byte nonce requiring explicit ack-reanchor.sh
        ├── .gate-retries.json       # TaskCompleted & Stop strike counters
        ├── .allow-dirty-compact     # One-shot dirty auto-compaction valve
        ├── .lock                    # File lock for concurrent ledger/reanchor operations
        └── archive/<plan_id>-<ts>/  # Archived state after `deactivate`
```

The ledger schema (`plan-ledger.schema.json`) is bundled inside the plugin at `plugins/plan-engine/schema/plan-ledger.schema.json` (resolved relative to `__file__` by `plan_engine/core.py`).

- **Root resolution (`find_root`)**: Walks up from `realpath(cwd)` to `.git` (handling both `.git` directories and worktree `.git` files).
- **Repo-shipped state ignored (`F-014`)**: If a cloned repository contains `.claude/plan-state/plan-ledger.json`, `plan-engine` flags `shipped_state`, prints a warning to `stderr`, and never loads or executes it.
- **Emergency bypass**: Export `CLAUDE_PLAN_HOOKS=off` to short-circuit `fastpath.sh` and `session-reinject.sh` immediately (`exit 0`).

---

## 2. Fast Path, RM-2 Delivery & Hook Architecture

`plugins/plan-engine/hooks/hooks.json` registers **11 plugin hooks across 9 Claude Code lifecycle events** (including promoted `verifier-readonly-bash.sh` gated by `matches_agent_type(..., "phase-verifier")`), plus the helper script `ack-reanchor.sh`.

### Fast Path (`hooks/lib/fastpath.sh`)

Every wrapper script (except `session-reinject.sh` and the `/bin/sh`-gated `verifier-readonly-bash.sh`) invokes `plan_fastpath <event>` before touching Python:

1. Checks `CLAUDE_PLAN_HOOKS=off`.
2. Scans `$CLAUDE_PLAN_STATE_HOME/active/*.root` (default `${CLAUDE_DIR:-${CLAUDE_CONFIG_DIR:-$HOME/.claude}}/plan-state/active/*.root`). For `pre-tool` and `post-bash`, if no `active/*.root` matches, it also checks whether sealed host HMAC records exist in `${CLAUDE_DIR:-${CLAUDE_CONFIG_DIR:-$HOME/.claude}}/verify-state/plan-*.json` so deleting `active/` or post-final-phase edits cannot bypass integrity verification. If neither matches, exits `0` immediately.
3. Extracts `cwd` in pure Bash (using `jq` as fallback if multiple `"cwd"` keys appear in JSON). For `pre-tool` and `post-bash`, also checks `file_path`, `notebook_path`, `CLAUDE_PROJECT_DIR`, and registered root substrings so sessions launched outside a repository still catch edits targeting an active plan.
4. Only when an active plan matches does it run `python3 -I -S "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1"` (`plan_exec_python` avoids `exec` for `pre-tool` and `verifier-bash` so RM-1's exit-code trap maps any unexpected failure or missing binary to `exit 2`).

### `SessionStart` Delivery & `CLAUDE_ENV_FILE` (`RM-2` Tier 0)

In `v0.3.0`, `plan-engine` uses **zero `~/.claude/CLAUDE.md` marker injection** and **zero `UserPromptSubmit` protocol micro-reminders**. Instead, `session-reinject.sh` (`SessionStart`: `startup|resume|clear|compact|fork`) runs unconditionally:

1. Appends `export PLAN_ENGINE_CLI=...` and `export PLAN_ENGINE_ACK=...` into `"$CLAUDE_ENV_FILE"` for Claude's Bash tool calls (`plan_engine/core.py` and `guards.py` also resolve `$PLAN_ENGINE_CLI` / `$PLAN_ENGINE_ACK` via `HOOKS_DIR` fallback inside hook subprocesses).
2. Unconditionally invokes `python3 -I -S "$PLUGIN_ROOT/hooks/ledger-cli.py" hook session-start` to emit `hookSpecificOutput.additionalContext` containing `protocol.md`, any `host_hardening_status()` / `detect_legacy_v2()` warnings (mirrored to `stderr`), and — when an active plan exists — `reconcile-checkpoint.md` plus any `REANCHOR-TOKEN`.
3. Every denial message across `hooks.py`, `guards.py`, `gate.py`, and `render.py` is self-teaching and names the exact recovery command (`python3 "$PLAN_ENGINE_CLI" status`, `bash "$PLAN_ENGINE_ACK" <TOKEN>`, `/plan-triage`).

### Complete Hook Table

| Script | Event (`Matcher`) | Timeout / Failure Mode | Responsibility |
|---|---|---|---|
| `pre-tool-scope-and-integrity.sh` | `PreToolUse` (`Edit\|Write\|MultiEdit\|NotebookEdit\|Bash`) | `20s`, `"onFailure": "block"` (**3-layer fail-closed**) | Blocks edits and non-exempt `Bash` commands while `.needs-reanchor`, `degraded_drift` / `needs_reseal` lockout, or ledger HMAC/tamper corruption is unresolved; blocks edits outside active phase `allowed_paths`; blocks direct tampering with `plan-state`, `verify-state`, hooks, plugin cache/roots, or settings; issues single-use host CLI tickets (`_harness_state`) for sanctioned `ledger-cli.py` calls; and checks Bash write commands, redirections, archive/download writers, git mutating subcommands, and shell expansions. |
| `verifier-readonly-bash.sh` | `PreToolUse` (`Bash`) | `15s`, `"onFailure": "block"` (**3-layer fail-closed**, single `/bin/sh` `*phase-verifier*` fastpath) | Immediate `matches_agent_type(agent_type, "phase-verifier")` check in `on_verifier_bash()` before importing `guards` (`RM-3`). Enforces `READONLY_CMDS` + `VERIFIER_ARG_POLICY`, inspects git config (`core.fsmonitor`, `diff.external`, `textconv`, `filter.*`, `core.pager`, hooks), restricts `ledger-cli.py` to `status`/`record-verdict`/`resolve-dir`/`run-checks`, and permits writes only inside `$TMPDIR`/`/tmp`. |
| `capture-user-answers.sh` | `PostToolUse` (`AskUserQuestion`) | `10s` (fail-open) | Captures verified non-empty user answers into `prompts.jsonl` for `/plan-triage` authorization. |
| `post-bash-scope-audit.sh` | `PostToolUse` & `PostToolUseFailure` (`Bash`) | `15s` (fail-open on hook crash; blocks `exit 2` on violation) | Re-seals authorized `ledger-cli.py` mutations (and `plan-engine:phase-verifier` `record-verdict` records on successful `PostToolUse`) with host HMACs in `~/.claude/verify-state/`, detects out-of-band `plan-state` tampering, and in git repos inspects `git status` and `git diff <base_commit>` (with `SAFE_GIT_ARGS`), exiting `2` if any file outside `allowed_paths` was modified (`DETECTED-LATER`). |
| `pre-compact-snapshot.sh` | `PreCompact` | `30s` | Refreshes `reconcile-checkpoint.md` (5500-byte budget, including the last 5 `rejected_hypothesis` records), defers `auto` compaction **once** (`exit 2` via `.allow-dirty-compact`) if a phase is `in_progress` with a dirty tree, else prints the `PLAN-ENGINE PRESERVATION` block (including active `allowed_paths` and unpassed AC IDs). |
| `post-compact-audit.sh` | `PostCompact` | `30s` | Clears `.allow-dirty-compact`, audits `compact_summary` for `[plan_id, active_phase_id, allowed_paths, unpassed AC IDs, last 2 ADR IDs]`, writes a 16-byte nonce to `.needs-reanchor` (no plaintext token), logs `post_compact_audit`, and refreshes the checkpoint. |
| `session-reinject.sh` | `SessionStart` (`startup\|resume\|clear\|compact`) | `20s` | Exports `PLAN_ENGINE_CLI` & `PLAN_ENGINE_ACK` to `"$CLAUDE_ENV_FILE"`, runs `host_hardening_status()` & `detect_legacy_v2()` warnings, clears `Stop` strikes for `session_id`, and emits `protocol.md`, `reconcile-checkpoint.md`, and an 8-hex `REANCHOR-TOKEN` via `additionalContext`. |
| `user-prompt-steering-guard.sh` | `UserPromptSubmit` | `10s` | Logs genuine user prompts to `prompts.jsonl` (filtering synthetic `<task-notification>` / `<agent-message>` blocks), resets per-session `Stop` strikes, and emits a compact `delta_reminder()` when the active phase context is unchanged. |
| `task-completed-gate.sh` | `TaskCompleted` | `1800s` (total check budget `1700s`) | Hard barrier matching `[<plan_id>:<Pn>]` or linked `task_id` (working in single-session execution without requiring `CLAUDE_CODE_TASK_LIST_ID`, and also honoring `CLAUDE_CODE_TASK_LIST_ID == plan_id`). Always exits `2` on failure; escalates wording after `STRIKE_LIMIT = 3`. |
| `stop-completion-gate.sh` | `Stop` | `20s` | Detects premature completion claims (`claims_completion()` minus `is_question()`, ignoring `background_tasks`) when a phase has unpassed criteria, pending re-anchor, or lockout. Defers silently if `verify_on_stop.py` already blocked (`F-094`, checked via `stop-<repo_hash>.json` + `installed_plugins.json`), otherwise blocks up to `STOP_STRIKE_LIMIT = 3`. |
| `ack-reanchor.sh` | *(CLI helper)* | — | Validates `<REANCHOR-TOKEN>` against `.needs-reanchor` nonce + `reconcile-checkpoint.md` hash and clears `.needs-reanchor` so the agent must read the checkpoint before resuming edits. |

---

## 3. Multi-Phase Lifecycle & Skills

`SessionStart` (`protocol.md`) establishes the thin-orchestrator workflow whenever multi-phase work (`> 1` phase or `> 3` files) is approved:

### `/plan-init` (`plugins/plan-engine/skills/plan-init/SKILL.md`)

1. Runs `python3 "$PLAN_ENGINE_CLI" resolve-dir` and `python3 "$PLAN_ENGINE_CLI" detect-baseline`.
   - `detect-baseline` probes `python3 -m pytest --version` before recommending `python3 -m pytest -q`, falling back to `python3 -m unittest discover -s tests -q` when a `tests/` suite exists without `pytest` installed.
2. Drafts a JSON spec with phases, `allowed_paths`, `criteria`, and verification commands.
3. Validates with `python3 "$PLAN_ENGINE_CLI" init --spec ... --dry-run`, then initializes the ledger (`init`).
4. Creates topological Tasks (`TaskCreate` with subject `[<plan_id>:<Pn>] <title>`, `link-task`, `addBlockedBy`) directly in the current session (enabled via `CLAUDE_CODE_ENABLE_TODO_TOOLS="1"` from `claude-harness harden`) and starts the first active phase (`transition-phase <first_active_phase> --status in_progress`, using `first_active_phase` returned by `init`). If pre-existing uncommitted files are all inside `<first_active_phase>`'s `allowed_paths`, confirm with the user and pass `--allow-in-scope-dirty`; otherwise ask the user to commit or stash unrelated work in their own shell (never running mutating `ledger-cli.py` via `!` or Terminal). Setting `CLAUDE_CODE_TASK_LIST_ID=<plan_id>` is optional and only needed if persisting native Tasks across `/clear` or a new session.

### Thin-Orchestrator Execution Loop

For each phase:

1. **Implement (`plan-engine:phase-implementer`)**: Runs with `tools: Read, Edit, Write, Grep, Glob, Bash`, `maxTurns: 80`, `model: inherit`. Works strictly within `allowed_paths`, marks criteria via `python3 "$PLAN_ENGINE_CLI" mark-criterion`, runs checks (`run-checks`), logs events (`log-event`), returns a JSON-only receipt, and never commits or transitions phases.
2. **Verify (`plan-engine:phase-verifier`)**: Spawned with **only the phase ID** (no implementation summary). Runs with `disallowedTools: Edit, Write, NotebookEdit`, `maxTurns: 40`, and plugin-enforced `verifier-readonly-bash.sh` (`timeout: 15`, `"onFailure": "block"`). Uses a two-stage clean-room order: **Step A** reconstructs behavior strictly from `git diff <base_commit>` into `"$TMPDIR/phase-reconstruction.md"` before **Step B** reads `plan-ledger.json` (`status --json`) and ADRs to reconcile criteria, run `run-checks` + anti-gaming diff audit, and record `PASS` or `FAIL` via `python3 "$PLAN_ENGINE_CLI" record-verdict` (quoted heredoc, attested by host HMAC in `~/.claude/verify-state/` when hardened).
3. **Hard Barrier (`TaskUpdate` → `TaskCompleted`)**: `gate.py` verifies host-attested ledger & `verifier_verdict` HMACs (`_harness_state`, enforcing `needs_reseal` / `degraded_drift`, and honoring genuine unhardened `.ledger-digest` mode when no `hmac.key` exists), all criteria `passes=true`, matching working-tree `fingerprint` (including **in-scope gitignored files** via `git ls-files -o -i --exclude-standard`, capped at 2,000 files / 5 MB), `tamper_scan` (blocking skip/only/xfail markers and net $\ge 3$ assertion removals unless allowlisted), scope audit, and deduplicated contained verification command execution (`_harness_contain`, ignoring agent-writable `progress-log.jsonl` and reusing only host-attested `~/.claude/verify-state/` passes for identical `(cmd, tree_fp, check_fast_hash)`).
4. **Phase Transition (`transition-phase <Pn> --status completed`)**: Auto-commits the phase checkpoint (rolling back if pre-commit hooks rewrite files) and advances to the next phase, followed by `python3 "$PLAN_ENGINE_CLI" deactivate` (archiving state) once all phases complete.

### `/plan-triage` (`plugins/plan-engine/skills/plan-triage/SKILL.md`)

When requirements or constraints change mid-execution:

1. Captures the verbatim directive (`--prompt latest|<seq>` or `--excerpt-stdin`, excluding synthetic task notifications).
2. Classifies into `ABSORB_INTO_CURRENT_PHASE`, `DEFER_NEW_PHASE`, or `REJECT_OUT_OF_SCOPE` and writes an immutable ADR to `decisions-adr.jsonl`.
3. Authority is tiered by risk:
   - **Tier 1** (non-wildcard `expand_allowed_paths`, `allow_test_changes`, and non-trivial `amend_criterion`) can be authorized by either a verified post-`init` `user_prompt` (`seq > init_prompt_seq`) or a verified `AskUserQuestion` answer in `prompts.jsonl`.
   - **Tier 2** (`retire_invariant`, `retire_criterion`, `amend_invariant`, wildcard path expansions, trivial `verify_cmd`, and `deactivate --abandon`) always requires a verified non-empty `AskUserQuestion` answer recorded in `prompts.jsonl`. Optionally triggers `--requires-context-reset` when architecture changes invalidate prior context.

---

## 4. Hardening States & `status --json`

`python3 "$PLAN_ENGINE_CLI" status --json` includes `"hardened"` (`bool`), `"hardening_state"` (`"hardened" | "unhardened" | "degraded_drift"`), and `"needs_reseal"` (`bool`):

- **`unhardened`** (no `hmac.key` on disk): `plan-engine` operates cleanly in unkeyed `.ledger-digest` mode while `SessionStart` warns to run `claude-harness harden`.
- **`degraded_drift`** or **`needs_reseal`** (or an unsigned/tampered sealed ledger): Sealed plans **fail closed** (blocking edits, mutating Bash, `TaskCompleted`, and `transition-phase --status completed`), allowing only read-only `status`/`resolve-dir`, `restore-ledger` (when a valid host `sealed-<key>.json` snapshot exists), and `deactivate --abandon --reason ... --prompt <latest|seq>` (requiring a verified `AskUserQuestion` answer). For a single unsigned or inspected plan without key drift, recover from Terminal with `claude-harness reseal-plan [target]` (inspecting the diff/summary before confirming). After host drift (`degraded_drift`), recover by running `claude-harness harden --rotate-key`, inspecting each listed `plan-ledger.json`, and running `claude-harness harden --reseal-plans` (or `claude-harness reseal-plan [target]` per plan).

---

## 5. Threat Model Boundary (ADR-008)

Inside `plan-engine`, write-capable `PreToolUse(Bash)` (`guards.py check_bash`) and `PostToolUse(Bash)` / `PostToolUseFailure(Bash)` (`post-bash-scope-audit.sh`) act as **accident and drift guardrails** for the orchestrator and `plan-engine:phase-implementer`. The adversarial security boundary is the combination of `plan-engine:phase-verifier` (`verifier-readonly-bash.sh`), the `TaskCompleted` hard barrier (`gate.py`), host-keyed HMAC verification (`~/.claude/verify-state/`), and `git diff` auditing against the baseline commit. See [`SECURITY.md`](../SECURITY.md) for documented limits (`F-009`, `F-004`, `F-001`, `RM-1`–`RM-7`).
