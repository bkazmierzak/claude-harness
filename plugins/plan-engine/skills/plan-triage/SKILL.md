---
name: plan-triage
description: Use whenever a plan ledger is active and the user makes a mid-execution decision, changes a constraint or scope, adds or drops a requirement, or answers a question that changes the plan; also when an Edit is blocked by the plan-engine scope lock or unscoped work is discovered. Logs a verbatim ADR and updates the phase DAG BEFORE any further code edits.
user-invocable: true
---

# /plan-triage

CLI: `python3 "$PLAN_ENGINE_CLI"` on POSIX or `"$PLAN_ENGINE_PY" "$PLAN_ENGINE_CLI"` on Windows Git Bash (written as `ledger-cli` below; `SessionStart` also exports `PLAN_ENGINE_PY` and a `TMPDIR` fallback on Windows). Mutating `ledger-cli` commands (`log-adr`, etc.) must only be run by Claude inside the session — never instruct the user to run them via `!` or Terminal, where hooks cannot sign the ledger. Do not edit
code until step 5.

## 1. Capture verbatim
The hooks already saved the user's words in `prompts.jsonl`: prompts via UserPromptSubmit, and
AskUserQuestion answers via PostToolUse. Reference them; never retype or paraphrase them.
Task notifications and subagent hand-backs also arrive through UserPromptSubmit. They are logged
under their own source (`task_notification`, `agent_message`) and never count as user input.
- Whole latest user message: `--prompt latest` picks the latest user-authored record (a user
  prompt or an AskUserQuestion answer), skipping later notifications and hand-backs.
  `--prompt <seq>` must name a user-authored record; a notification or hand-back seq is refused.
- An exact excerpt: `--excerpt-stdin` with a quoted heredoc. The CLI checks it is a verbatim
  substring of the user-authored text of the last 20 user prompts/answers. For AskUserQuestion
  only the answers count, not the question the model wrote.
- `--unverified-verbatim --source "<where>"` only when the words truly did not arrive through a
  prompt or answer. It is flagged in the checkpoint.

## 2. Classify (exactly one)

| Disposition | When to use it | Patch ops (JSON list via `--patch <file>`) |
|---|---|---|
| `ABSORB_INTO_CURRENT_PHASE` | Small, belongs to the active phase | `add_criterion`, `amend_criterion`, `expand_allowed_paths`, `add_composition_check`, `allow_test_changes`, `add_baseline_command` (active phase only) |
| `DEFER_NEW_PHASE` | New scope | `add_phase` with `blocked_by`. Then `TaskCreate` `[<plan_id>:<Pn>] <title>`, `ledger-cli link-task`, and `TaskUpdate addBlockedBy`, as printed by the CLI |
| `REJECT_OUT_OF_SCOPE` | Not doing it (record why in `--summary`) | none |

`--trigger` must be one of `human_decision`, `emergent_requirement`, `scope_change` or
`invariant_amendment`.
- Weakening patch operations use tiered authorization (never `--unverified-verbatim`):
  - **Tier 1** (non-wildcard `expand_allowed_paths`, `allow_test_changes`, and non-trivial
    `amend_criterion`): may cite **either** a verified post-`init` `user_prompt` (`--prompt latest`
    or `--prompt <seq>` / `--excerpt-stdin` matching a user prompt sent after plan `init`) **or**
    a verified non-empty `AskUserQuestion` answer from `prompts.jsonl`.
  - **Tier 2** (`retire_criterion`, `retire_invariant`, `amend_invariant`, wildcard
    `expand_allowed_paths`, empty/trivial `amend_criterion` `verify_cmd`, and
    `ledger-cli deactivate --abandon`): MUST cite a verified non-empty `AskUserQuestion` answer
    from `prompts.jsonl` (`--prompt <seq|latest>` or `--excerpt-stdin` matching an
    `ask_user_question` record; `--adr` backed by an `AskUserQuestion` record for `--abandon`).
- Invariant changes (`add_invariant`, `amend_invariant`, `retire_invariant`) need
  `invariant_amendment` and the user's explicit words.
- `retire_criterion` needs `scope_change`.
- Criteria and invariants are never deleted, only retired with an ADR.

Op shapes are in `${CLAUDE_PLUGIN_ROOT}/schema/plan-ledger.schema.json` under `x-patch-ops`.
Write the JSON patch ops array to `"$TMPDIR/adr-ops.json"` using the `Write` tool (never use
inline Bash heredocs or `--patch -`), then run:

```bash
ledger-cli log-adr --trigger human_decision --disposition DEFER_NEW_PHASE \
  --prompt latest --affected P4 --summary "CSV export deferred to new P4 after P3" \
  --patch "$TMPDIR/adr-ops.json" [--requires-context-reset]
```

## 3. Context reset?
Set `--requires-context-reset` if the decision invalidates assumptions already in this
conversation, such as a changed architecture, a reversed constraint or a rewritten criterion. The
CLI then sets the re-anchor sentinel and edits stay blocked until the refreshed checkpoint has been
read. Then do one of:
- record progress, run `/clear` (the task list ID persists and SessionStart re-injects the
  checkpoint), and continue from the ledger;
- dispatch a fresh `plan-engine:phase-implementer`.

## 4. Confirm to the user (≤10 lines)
State:
- the ADR ID and disposition;
- the quoted user words;
- the changed phases, criteria and paths;
- the updated DAG order from `ledger-cli status --json`;
- that invariants are unchanged, unless amended.

## 5. Resume
Continue strictly from `ledger-cli status` → **Next step**. Never resume from memory of the
pre-decision plan.
