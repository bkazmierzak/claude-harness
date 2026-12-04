---
name: plan-init
description: Convert an approved multi-phase plan (Plan Mode output or a user-approved phase list) into an active, hook-enforced plan ledger for the current project, then mirror its phases into native Tasks. Use when starting any multi-phase implementation (more than 1 phase or more than 3 files).
user-invocable: true
argument-hint: "[path-to-approved-plan.md]"
---

# /plan-init

CLI: `python3 "$PLAN_ENGINE_CLI"` (written as `ledger-cli` below). Schema with
examples: `~/.claude/plan-state/plan-ledger.schema.json`.

## A. Before activation (this session)

1. **Resolve the project.** Run `ledger-cli resolve-dir`. If `plan_present` is true, stop. Tell the
   user a plan already exists, and point to `ledger-cli status` or `ledger-cli deactivate`.
2. **Baseline.** Run `ledger-cli detect-baseline`. Run each candidate once and keep only commands
   that are green, deterministic and reasonably fast. If none are green, ask the user which command
   proves "nothing regressed". Never start a plan on a red baseline.
3. **Draft the spec JSON** in the session scratchpad (or `$TMPDIR`):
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
6. **Bind the task list.** Show the user the printed `launch_command`, for example:
   `CLAUDE_CODE_TASK_LIST_ID=<plan_id> claude --settings '{"idleCompaction":false}'`.
   - Ask them to exit and relaunch Claude Code in this project with it.
   - Claude must not write `.claude/settings.local.json` (human-owned). If the user prefers that
     file, they apply the printed snippet themselves.
   - Stop here.

## B. After the relaunch (the SessionStart checkpoint's "Next step" points here)

7. Run `ledger-cli status` and confirm the next step no longer reports a task-list mismatch.
8. **Mirror the phases** in topological order:
   1. `TaskCreate` with subject `[<plan_id>:<Pn>] <title>` and a description listing
      `allowed_paths` and the AC IDs.
   2. `ledger-cli link-task <Pn> <task_id>`.
   3. `TaskUpdate` with `addBlockedBy` set to the task IDs of the phase's `blocked_by`.

   The subject tag is how the TaskCompleted gate recognises a phase; keep it exact.
9. **Start.** Run `ledger-cli transition-phase P1 --status in_progress`. It needs a clean tree;
   ask the user to commit or stash unrelated work if it is dirty.
10. **Orchestrate each phase.** The main session stays a thin orchestrator:
    1. dispatch `@agent-phase-implementer` with "Implement <Pn>";
    2. read its receipt; route `scope_requests` through /plan-triage;
    3. `ledger-cli transition-phase <Pn> --status awaiting_verification`;
    4. dispatch `@agent-phase-verifier` with **only** "Verify <Pn>";
    5. on FAIL, send the counterexamples to a fresh implementer, then re-verify;
    6. on PASS, `TaskUpdate <task_id> status=completed` (the gate re-runs every check);
    7. `ledger-cli transition-phase <Pn> --status completed`, which auto-commits
       `plan(<plan_id>): <Pn> <title>`; never push.
11. When `active_phase_id` becomes null, run `ledger-cli deactivate` and tell the user they can
    relaunch with plain `claude`.
