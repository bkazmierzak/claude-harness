---
name: plan-init
description: Convert an approved multi-phase plan (Plan Mode output or a user-approved phase list) into an active, hook-enforced plan ledger for the current project, then mirror its phases into native Tasks. Use when starting any multi-phase implementation (more than 1 phase or more than 3 files).
user-invocable: true
argument-hint: "[path-to-approved-plan.md]"
---

# /plan-init

CLI: `python3 "$PLAN_ENGINE_CLI"` on POSIX or `"$PLAN_ENGINE_PY" "$PLAN_ENGINE_CLI"` on Windows Git Bash (written as `ledger-cli` below; always invoke
`python3 "$PLAN_ENGINE_CLI" ...` / `"$PLAN_ENGINE_PY" "$PLAN_ENGINE_CLI" ...` directly and never alias it in a shell variable like `C=...`).
Schema with examples: `${CLAUDE_PLUGIN_ROOT}/schema/plan-ledger.schema.json`.
*(Note: SessionStart exports `PLAN_ENGINE_PY`, `PLAN_ENGINE_CLI`, `PLAN_ENGINE_ACK`, and a `TMPDIR` fallback from `TEMP`/`TMP` on Windows Git Bash.)*

## A. Before activation (this session)

1. **Resolve the project.** Run `ledger-cli resolve-dir`. If `plan_present` is true, stop. Tell the
   user a plan already exists, and point to `ledger-cli status` or `ledger-cli deactivate`.
2. **Baseline.** Run `ledger-cli detect-baseline`. Run each candidate once using the exact
   command/interpreter you plan to put in `verify_cmd`, and keep only commands that are green,
   deterministic and reasonably fast. If none are green, ask the user which command
   proves "nothing regressed". Never start a plan on a red baseline.
3. **Draft the spec JSON** using the `Write` tool into the session scratchpad or `$TMPDIR`
   (avoid large inline Bash heredocs):
   - `plan_id`: `<repo-slug>-<plan-slug>`, using only `[A-Za-z0-9_-]`.
   - `global_invariants`: the user's constraints **verbatim**; never paraphrase. Add an optional
     `check_cmd` when one is deterministic.
   - One phase per independently verifiable step.
   - `allowed_paths`: as tight as possible, covering both source and test paths. An entry with
     no glob characters (`*?[`) is a file or a prefix: it matches the path itself (a trailing `/`
     is ignored) or any path that starts with the entry's exact text. So `src/` covers `src/a.py`
     but not `srcx/a.py`; `tests/test_p1_` covers `tests/test_p1_x.py` but not
     `tests/test_p2_x.py`; and `src` (no slash) also covers `srcx/`, so end directories with `/`.
     Glob entries use fnmatch, where `*` crosses `/`. ADR test-change allowlists match the same way.
   - `acceptance_criteria`: each needs a deterministic `verify_cmd` (exit 0 = pass) unless it is
     truly manual (`null`).
   - `composition_checks`: commands proving the phase composes with earlier phases.
   - `blocked_by`: the phase DAG.
4. Run `ledger-cli init --spec <file> --dry-run` and fix every validation error.
5. Run `ledger-cli init --spec <file>`. The plan is now active and the hooks enforce it in this
   project.
   *(Optional: only if the user wants native Claude Tasks persisted across `/clear` or a new
   terminal session, share the printed `CLAUDE_CODE_TASK_LIST_ID=<plan_id> claude --settings '{"idleCompaction":false}'` command; Claude must not write `.claude/settings.local.json`.)*
6. **Mirror the phases** directly in the current session (topological order):
   1. `TaskCreate` with subject `[<plan_id>:<Pn>] <title>` and a description listing
      `allowed_paths` and the AC IDs.
   2. `ledger-cli link-task <Pn> <task_id>`.
   3. `TaskUpdate` with `addBlockedBy` set to the task IDs of the phase's `blocked_by`.

   The subject tag is how the TaskCompleted gate recognises a phase; keep it exact.
7. **Start.** Run `ledger-cli transition-phase <first_active_phase> --status in_progress`
   (using `first_active_phase` returned by `init`) immediately in this session. It checks for a
   clean tree:
   - If all dirty paths belong to `<first_active_phase>`'s `allowed_paths`, confirm with the user
     that this uncommitted work belongs to `<first_active_phase>`, then re-run with
     `--allow-in-scope-dirty`.
   - Otherwise, ask the user to commit or stash unrelated work in their own shell first (Claude
     runs `transition-phase <first_active_phase> --status in_progress`, and the user pops their
     stash afterward). Never let the user run mutating `ledger-cli` commands via `!` or Terminal
     — only Claude's in-session hooks can sign the ledger.
8. **Orchestrate each phase.** The main session stays a thin orchestrator:
   1. dispatch `plan-engine:phase-implementer` with "Implement <Pn>";
   2. read its receipt; route `scope_requests` through /plan-triage;
   3. `ledger-cli transition-phase <Pn> --status awaiting_verification`;
   4. dispatch `plan-engine:phase-verifier` with **only** "Verify <Pn>";
   5. on FAIL, send the counterexamples to a fresh implementer, then re-verify;
   6. on PASS, `TaskUpdate <task_id> status=completed` (the gate re-runs every check);
   7. `ledger-cli transition-phase <Pn> --status completed`, which auto-commits
      `plan(<plan_id>): <Pn> <title>`; never push.
9. When `active_phase_id` becomes null, run `ledger-cli deactivate` (if the user launched with
   `CLAUDE_CODE_TASK_LIST_ID`, tell them they can return to plain `claude`).
