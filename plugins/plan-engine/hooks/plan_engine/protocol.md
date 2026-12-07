## Multi-phase plan engine (plugin)
- Multi-phase work (>1 phase or >3 files): after the plan is approved, run `/plan-init` in that repo to create a hook-enforced ledger, then mirror its phases into Tasks (`TaskCreate` subject `[<plan_id>:<Pn>] <title>` + `addBlockedBy`).
- Single-step or ad-hoc work needs no ledger; the plan hooks stay silent where no plan is active.
- For simple <=3-file tasks with no active plan, stop once the edit and a single targeted verification pass without redundant exploration.
- With an active plan, the main session is a thin orchestrator:
  1. `plan-engine:phase-implementer` implements one phase.
  2. `plan-engine:phase-verifier`, given ONLY the phase ID, verifies independently.
  3. `TaskUpdate` completed runs the gate.
  4. `python3 "$PLAN_ENGINE_CLI" transition-phase <Pn> --status completed` (or `"$PLAN_ENGINE_PY" "$PLAN_ENGINE_CLI"` on Windows Git Bash) auto-commits the checkpoint (never push).
- Any mid-execution user decision, constraint change, or unscoped requirement -> `/plan-triage` (verbatim ADR) BEFORE further code edits.
- Plan state lives only on disk: `python3 "$PLAN_ENGINE_CLI" status` (or `"$PLAN_ENGINE_PY" "$PLAN_ENGINE_CLI" status`). Never reconstruct plan, scope or decisions from chat memory or a compaction summary.
- If an edit is blocked for re-anchoring: read the checkpoint file, then `bash "$PLAN_ENGINE_ACK" <REANCHOR-TOKEN>`.
- Never edit `plan-ledger.json`, hooks, plugin files, or settings directly, and never bypass hooks (`--no-verify`, `core.hooksPath`).
- Mutating `ledger-cli.py` commands must only be run by Claude inside the session (never via `!` or Terminal, which leaves ledgers unsigned); user-side recovery for an unsigned ledger is `claude-harness reseal-plan`.
