---
name: run-verify-gate
description: Run the deterministic verification gate plus a clean-room blind review of the current branch, and report the results without editing anything.
argument-hint: "[base_ref]"
disable-model-invocation: true
user-invocable: true
disallowed-tools: Edit, Write, NotebookEdit
allowed-tools: Read, Grep, Glob, Bash(just:*), Bash(./scripts/*)
---

# Run the verification gate

Base ref: `$ARGUMENTS` if given, otherwise `main`. It is called BASE below.

This is a reporting procedure. Do not edit, fix, stage or commit anything, even when a check fails. If the Stop hook blocks you because a check fails, do not start fixing: restate the report and let the user decide.

## Steps

0. Run `just --summary`. If it fails or does not list `check-fast`, this repo has not been bootstrapped: say so, suggest `/verify-bootstrap`, and stop.
1. Run `just check-fast`. Record the exit code. On failure, record each failing `file:line` and the tool that reported it (basedpyright, ruff, ast-grep or pytest), quoted from the output.
2. Run `just anti-tamper BASE`. Record the exit code and whether it printed `SKIPPED`.
3. Run `just diff-for-review BASE`. Exit 1 means there is no diff against BASE: skip step 4 and say so.
4. Use the Agent tool to run the `verification:blind-reviewer` subagent with exactly this prompt and nothing else:
   `Blind-review the diff at .verify-tmp/review.diff.`
   Do not add the task, the plan, your rationale or a summary of the change. The review only means something if the reviewer reconstructs intent from the diff alone.
5. Only if the user asked for the headless review: run `just review-blind BASE` (which invokes `./scripts/blind-diff-review.sh` with `--bare` in an isolated empty directory for strict `CLAUDE.md` isolation) and record its exit code and `REVIEW_STATUS` line.

## Report

Use exactly these three sections.

### Observed Execution Facts
Each command you ran, its exit code, and the key output lines quoted verbatim. No interpretation.

### Deterministic Gate Verdict
`PASS` only if steps 1 and 2 both exited 0 (a `SKIPPED` anti-tamper exits 0 but must be mentioned). Otherwise `FAIL`, listing the failing checks. The blind review never changes this verdict.

### Advisory Review Findings
The reviewer's `path:line` findings verbatim, each marked **unconfirmed** until a deterministic test reproduces it. Say so if the reviewer reported `RATIONALE_LEAKED` or `NO_FINDINGS`.
