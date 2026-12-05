---
name: verify-bootstrap
description: Install the Tier-1 deterministic verification checks (justfile, lefthook git hooks, ast-grep anti-hack rules, strict basedpyright/ruff/pytest, blind review) into the current Python/uv repo, then verify them.
disable-model-invocation: true
user-invocable: true
disallowed-tools: Edit, Write, NotebookEdit
allowed-tools: Read, Grep, Glob, Bash(git rev-parse:*), Bash(git status:*), Bash(ls:*), Bash(just:*)
---

# Bootstrap verification checks into this repo

You inspect, explain and verify. The user runs the installer, because the global guards block Claude from writing verification files and `.git/hooks` (by design). Never try to write those files yourself or work around a block.

## 1. Inspect (read-only)

1. `git rev-parse --show-toplevel`. Not a git repo: say so and stop.
2. `.claude/verification.lock` exists: already bootstrapped. Suggest `just selftest` and `/run-verify-gate`, and stop.
3. Stack: the kit supports **Python projects managed with uv** (`pyproject.toml` and `uv.lock`). A Python repo without `uv.lock` needs `uv lock` first; say so. For any other stack, stop and list what a port would need (typecheck, lint, test commands and the ast-grep rule language). Do not improvise a non-Python setup.
4. Note what already exists. The installer **keeps** each of these and never overwrites:
   - `justfile`, `lefthook.yml`, `sgconfig.yml`, `rules/`
   - ruff config (`ruff.toml`, `.ruff.toml`, `[tool.ruff]` in pyproject)
   - type-checker config (`pyrightconfig.json`, `[tool.pyright]`, `[tool.basedpyright]`, `mypy.ini`, `[tool.mypy]`)
   - pytest config (`pytest.ini`, `[tool.pytest.ini_options]`, `setup.cfg`, `tox.ini`)
   - other hook managers (`.pre-commit-config.yaml`, `.husky/`)
   - `.claude/settings.json` (merged, not replaced)
5. Whether tests exist (`tests/`, `test_*.py`).

## 2. Present the plan

Show a short table of files to **add**, **keep** and **merge**, then flag what will need the user's attention:

- An existing `justfile` without a `check-fast` recipe: the git hooks will do nothing, and the global Stop hook falls back to its auto-detected checks (the configured type checkers, basedpyright or pyright and mypy, then `ruff check .` when ruff is configured, then `pytest`, plus any JS/TS typecheck/lint/test scripts) instead of the full gate, until the user copies the recipes from `${CLAUDE_PLUGIN_ROOT}/kit/justfile.template` by hand. The ast-grep rules only run through `check-fast`.
- A mypy setup: the kit's `typecheck` recipe uses basedpyright. Say the user may prefer to change that recipe to mypy after install.
- `.pre-commit-config.yaml` or `.husky/`: the installer skips `lefthook install` to avoid clobbering them.
- New strict basedpyright on existing code: the installer records a baseline (`.basedpyright/baseline.json`), so only new type errors fail.
- No tests: `just check-fast` fails (pytest exit 5) until at least one test exists.

## 3. Hand off

Ask the user to run this in their own terminal, from the repo root, and tell you when it has finished:

    claude-harness init-repo

(Or directly via the bundled kit script: `bash "${CLAUDE_PLUGIN_ROOT}/kit/install.sh"`.)
Do not run it yourself.

## 4. Verify and report

1. Run `just selftest` and `just check-fast`. Report each exit code and the failures grouped by tool.
2. Propose fixes, but do not apply them without the user's go-ahead:
   - Lint or format failures: `uv run ruff check --fix . && uv run ruff format .` (this rewrites source files).
   - Test failures: investigate like any other bug.
3. If the Stop hook blocks you because a check fails, do not start fixing. Restate the report and let the user decide.
4. Remind the user to:
   - commit the new files, including `.claude/verification.lock` and `.basedpyright/` if present;
   - restart Claude Code in this repo, so the new project sandbox rules take effect.
