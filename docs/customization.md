# Customization & Private Overlays

`claude-harness` is designed so shared verification and plan-integrity controls live cleanly in one place while personal settings, private skills, and repository-specific tooling sit alongside them without forks or merge conflicts.

---

## 1. Module Selection Flags

You can enable or disable modules at install time or later without editing `settings.json` by hand:

```bash
# Default modules (verification, verification-kit, plan-engine)
claude-harness install

# Default modules + opt-in python-hooks
claude-harness install --with-python-hooks

# Verification only (automatically includes verification-kit)
claude-harness install --only verification

# Plan-engine only (+ python-hooks)
claude-harness install --only plan-engine --with-python-hooks

# Disable all harness modules (strips owned files/settings cleanly)
claude-harness install --only none
```

When toggling modules off, `core/merge.py` removes only files and `settings.json` entries owned by the deselected module (skipping any locally modified entries unless `--force` is passed) and preserves your personal settings and any `--base` layer.

---

## 2. Thin Private Overlay Pattern (`--base <settings.base.json>`)

To keep personal Claude Code preferences (`model`, `theme`, `tui`, custom `permissions.allow`, user plugins, personal MCP servers, or custom hooks) in a separate private configuration repository without modifying `claude-harness`:

1. Maintain a private directory (for example, `my-claude-config/`) with:
   - `settings.base.json`: your personal Claude Code JSON settings.
   - Optional private skills/agents/notes (copied into `~/.claude/skills/...` or kept outside the `<!-- plan-engine:begin ... -->` marker block in `~/.claude/CLAUDE.md`).
   - A thin wrapper script calling `claude-harness`:

```bash
#!/usr/bin/env bash
set -euo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"

if ! command -v claude-harness >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.1.0/install.sh | \
    bash -s -- --with-python-hooks --base "$REPO/settings.base.json" "$@"
else
  claude-harness install --with-python-hooks --base "$REPO/settings.base.json" "$@"
fi
```

2. Layer precedence is deterministic:

$$\text{Enabled Harness Modules} \;>\; \text{\texttt{--base}} \;>\; \text{Existing Live User Keys}$$

3. When you run `claude-harness update` later, the CLI reads `modules` and `base_path` from `~/.claude/.claude-harness-manifest.json` and automatically re-applies the same module selection and `--base` file (warning if the `--base` path no longer exists).

---

## 3. `only_if_unchanged` vs. `--force` Semantics

`core/merge.py` avoids silently clobbering manual edits you make in `~/.claude`:

- **Live edits to unrelated keys**: Always preserved untouched and never claimed by the manifest.
- **Live edits to `--base` keys**: If you edit a key in `~/.claude/settings.json` that originally came from `--base`, and a later `--base` update removes or changes that key, `only_if_unchanged` keeps your live edit unless `--force` is passed.
- **Drop-refusal on conflicting values**: If live `settings.json` contains a different value for a key or hook command managed by an enabled module or `--base`, `apply` refuses (exit `1`) unless `--force` is passed.
- **`CLAUDE.md` marker blocks & owned files**: `apply` and `uninstall` refuse to overwrite or delete locally modified `owned_files` or locally modified content inside `<!-- plan-engine:begin ... --> ... <!-- plan-engine:end -->` unless `--force` is passed.

---

## 4. Project-Level Customization (`init-repo`)

`claude-harness init-repo [dir]` installs `modules/verification-kit/` non-destructively into a Python/`uv` git repository:

- **Existing files are never overwritten**: Keep your existing `justfile`, `lefthook.yml`, `sgconfig.yml`, `ruff.toml`, `pyrightconfig.json`, or `pytest.ini`, and `init-repo` reports them as kept.
- **Customizing `check-fast`**: `verify_on_stop.py` pins the `check-fast` recipe hash at `SessionStart`. Edit `justfile` as a human outside Claude (or temporarily remove `.claude/verification.lock` if you want Claude to assist, then restore the lock and restart the session).
- **Pre-existing type errors**: If `init-repo` creates a fresh `pyrightconfig.json` and `basedpyright` fails on legacy code, it automatically generates `.basedpyright/baseline.json` so only new type errors block.
- **Using `mypy` instead of `basedpyright`**: If your repo already has `mypy.ini`, `.mypy.ini`, or `[tool.mypy]`, `init-repo` warns you so you can point the `typecheck` recipe in `justfile` to `uv run mypy .` if preferred.
- **Environment knobs**:
  - `BLOCK_GIT_HISTORY=1`: block git history inspection (`log`, `reflog`, `blame`, `show`, etc.) in `guard_bash.py`.
  - `PROTECTED_TEST_GLOBS='tests/*:integration/*'`: prevent Claude from editing matching test files via `guard_files.py`.
  - `CLAUDE_VERIFY_TIMEOUT=110`: adjust the Stop-hook verification budget (seconds).
  - `git config claude.autoVerify false` or `CLAUDE_AUTO_VERIFY=0`: disable auto-detected fallback checks in repos that do not define `just check-fast`.

---

## 5. Opt-In `python-hooks` (`--with-python-hooks`)

Enabling `python-hooks` adds two Python-focused hooks:

- **`pip_guard.py` (`PreToolUse`, `Bash`, timeout `10s`)**: Denies `pip install`, `pip3 install`, `python -m pip install`, and `uv pip install --system` when targeting a base Python/conda environment, while allowing project `.venv`, named non-base conda environments (`conda run -n <env>`), `uv add`, and `--target`/`--prefix`/`--dry-run` installs. Does not honor bypass comments (`X-004`).
- **`ruff_on_edit.py` (`PostToolUse`, `Edit|Write|MultiEdit`, timeout `30s`)**: Opt-in per project — activates **only** when `ruff.toml`, `.ruff.toml`, or `[tool.ruff]` in `pyproject.toml` exists between the edited `.py`/`.pyi` file and the git root. Prefers `.venv/bin/ruff` or `uv run --frozen --offline ruff` (when `ruff` is in `uv.lock`) over `PATH`, runs `ruff check --fix` and `ruff format`, and surfaces up to 20 lines of remaining unfixable lint issues as `additionalContext` without ever blocking the edit.
