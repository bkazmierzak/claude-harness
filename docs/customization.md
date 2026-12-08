# Customization & Private Overlays

`claude-harness` separates shared plugin guardrails and host OS hardening from your personal Claude Code preferences, private skills, and repository-specific checks.

---

## 1. Selecting Plugins (`claude plugin`)

In `v0.3.0`, modules are native Claude Code plugins under `.claude-plugin/marketplace.json`. Install or enable only the plugins you want:

```bash
claude plugin marketplace add bkazmierzak/claude-harness

# Full stack (C4: verification + plan-engine + python-hooks)
claude plugin install verification@claude-harness
claude plugin install plan-engine@claude-harness
claude plugin install python-hooks@claude-harness

# Or pick subsets (e.g. C2: verification + python-hooks, or C1: python-hooks only)
claude plugin disable plan-engine@claude-harness
```

Host hardening (`claude-harness harden`) applies the shared `sandbox.*`, `permissions.deny`, `permissions.ask`, and `CLAUDE_CODE_ENABLE_TODO_TOOLS="1"` profile independently of which subset of harness plugins is currently enabled.

---

## 2. Thin Private Overlay Pattern (`--base <settings.base.json>`)

To keep personal Claude Code preferences (`model`, `theme`, `tui`, custom `permissions.allow`, extra `sandbox.network.allowedDomains`, personal MCP servers, or custom hooks) in a separate private configuration repository without modifying `claude-harness`:

1. Maintain a private directory (for example, `my-claude-config/`) with:
   - `settings.base.json`: your personal Claude Code JSON settings.
   - Optional private skills/agents/notes in `~/.claude/skills/...` or `~/.claude/CLAUDE.md` (harness plugins never mutate `~/.claude/CLAUDE.md` or `~/.claude/agents/`).
   - A thin wrapper script calling `claude-harness harden`:

```bash
#!/usr/bin/env bash
set -euo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"

if ! command -v claude-harness >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.3.3/install.sh | bash
fi

claude-harness harden --base "$REPO/settings.base.json" "$@"
```

2. Layer precedence is deterministic:

$$\text{Hardening Profile} \;>\; \text{\texttt{--base}} \;>\; \text{Existing Live User Keys}$$

3. When you run `claude-harness harden` or `claude-harness check` again, `core/harden.py` reads `base_path`, `base_hash`, and `owned_base` from `~/.claude/.claude-harness-hardening.json` (or accepts a new `--base <file>`) cleanly.

---

## 3. `only_if_unchanged` vs. `--force` Semantics

`core/harden.py` avoids silently clobbering manual edits you make in `~/.claude/settings.json`:

- **Live edits to unrelated keys**: Always preserved untouched and never claimed by `.claude-harness-hardening.json`.
- **Live edits to `--base` keys**: If you edit a key in `~/.claude/settings.json` that originally came from `--base`, and a later `--base` update changes or removes that key, `only_if_unchanged` keeps your live edit unless `--force` is passed.
- **Drop-refusal on conflicting values**: If live `settings.json` contains a different value for a key managed by `core/hardening-profile.json` or `--base`, `harden` refuses (`exit 1`) unless `--force` (or `--rotate-key` during `degraded_drift` recovery) is passed.
- **Preserved custom skills & agents during `migrate`**: `claude-harness migrate` checks `v0.2.0` content signatures before removing legacy `agents/` or `skills/` entries, warning and skipping unrecognized custom files unless `--force` is passed.

---

## 4. Sandbox Escape Mode (`harden --escape=off|prompt`)

By default the hardening profile is strict: `sandbox.allowUnsandboxedCommands: false`, so Claude Code ignores `dangerouslyDisableSandbox` and every Bash command runs in the OS sandbox. Some commands cannot work there. If you would rather approve those one at a time than run them yourself, opt in to prompt mode:

```bash
claude-harness harden --escape=prompt
```

Prompt mode changes two things in `~/.claude/settings.json` and records `"sandbox_escape": "prompt"` in `~/.claude/.claude-harness-hardening.json`:

| Setting | Strict (`off`, default) | `prompt` |
|---|---|---|
| `sandbox.allowUnsandboxedCommands` | `false` | `true` |
| `permissions.ask` | profile rules | profile rules + `Bash(dangerouslyDisableSandbox:true)` |

`sandbox.excludedCommands` is the same in both modes. The profile runs `git push *` and a fixed set of read-only and PR-creation `gh` subcommands outside the sandbox: `gh pr view|list|diff|checks|create|comment *`, `gh run view|list|watch *`, `gh issue view|list *` and `gh auth status`. A trailing ` *` also matches the bare command, such as `gh pr view`. Other `gh` subcommands stay sandboxed, including `gh api`, merges, closes, deletes and edits, and `release`, `repo`, `secret`, `workflow` and `extension`. Releases up to 0.3.2 excluded all of `gh *`. After upgrading, re-run `claude-harness harden`: it replaces the old entry, and `claude-harness check` reports it as drift until then. A `gh *` entry you added yourself is left alone.

The ask rule is what keeps escapes in front of you: a user-settings ask rule overrides auto mode, so Claude Code shows a "Bash command · unsandboxed" prompt for every escape instead of letting the auto-mode classifier approve it. `claude-harness status` and `check` treat `allowUnsandboxedCommands: true` as hardened **only** when the record says `prompt` and the ask rule is present; `true` without the record, or the record without the ask rule, is drift (`degraded_drift` once `hmac.key` exists, recovered with `claude-harness harden --rotate-key`). `check` also reports a strict `settings.json` under a `prompt` record as drift.

**What you are trusting**: a command you approve runs outside the sandbox with your full user permissions. It can read `~/.claude/verify-state/hmac.key`, the key that signs plan ledgers and verifier verdicts, and anything else the sandbox normally hides. Read each prompt before approving it. See [SECURITY.md](../SECURITY.md).

- **Keeping the mode**: `claude-harness harden` without `--escape` keeps the recorded mode (also with `--rotate-key` and `--reseal-plans`). A host with no record, or a record written before `v0.3.3`, is strict.
- **Switching back**: `claude-harness harden --escape=off` restores `allowUnsandboxedCommands: false` and removes the ask rule that prompt mode added. Entries you had before, or added yourself, stay. `unharden` removes them too.
- **Native Windows**: `hardened_no_sandbox` has no OS sandbox to escape from, so `--escape=prompt` is refused with a usage error (exit `2`).

---

## 5. Project-Level Customization (`init-repo`)

`claude-harness init-repo [dir]` locates `kit/` from (1) the installed `verification@claude-harness` plugin cache (`installed_plugins.json`), (2) local repo checkout `plugins/verification/kit/`, or (3) `$CLAUDE_HARNESS_SHARE_DIR/kit/` and installs it non-destructively into a Python/`uv` git repository:

- **Existing files are never overwritten**: Keep your existing `justfile`, `lefthook.yml`, `sgconfig.yml`, `ruff.toml`, `pyrightconfig.json`, or `pytest.ini`, and `init-repo` reports them as kept.
- **Customizing `check-fast`**: `verify_on_stop.py` pins the `check-fast` recipe hash in `~/.claude/verify-state/stop-<repo_hash>.json` at `SessionStart`. Edit `justfile` as a human outside Claude (or temporarily remove `.claude/verification.lock` if you want Claude to assist, then restore the lock and restart the session).
- **Pre-existing type errors**: If `init-repo` creates a fresh `pyrightconfig.json` and `basedpyright` fails on legacy code, it automatically generates `.basedpyright/baseline.json` so only new type errors block.
- **Using `mypy` instead of `basedpyright`**: If your repo already has `mypy.ini`, `.mypy.ini`, or `[tool.mypy]`, `init-repo` warns you so you can point the `typecheck` recipe in `justfile` to `uv run mypy .` if preferred.
- **Environment knobs**:
  - `BLOCK_GIT_HISTORY=1`: block git history inspection (`log`, `reflog`, `blame`, `show`, etc.) in `guard_bash.py`.
  - `PROTECTED_TEST_GLOBS='tests/*:integration/*'`: prevent Claude from editing matching test files via `guard_files.py`.
  - `CLAUDE_VERIFY_TIMEOUT=110`: adjust the Stop-hook verification budget (seconds).
  - `git config claude.autoVerify false` or `CLAUDE_AUTO_VERIFY=0`: disable auto-detected fallback checks in repos that do not define `just check-fast`.

---

## 6. `python-hooks` Plugin (`plugins/python-hooks/`)

Installing `python-hooks@claude-harness` adds three lightweight hooks:

- **`pip_guard.py` (`PreToolUse`, `Bash`, timeout `10s`)**: Uses a POSIX `/bin/sh` `case` fastpath before launching `python3 -I`. Denies `pip install`, `pip3 install`, `python -m pip install`, and `uv pip install --system` when targeting a base Python/conda environment, while allowing project `.venv`, named non-base conda environments (`conda run -n <env>`), `uv add`, and `--target`/`--prefix`/`--dry-run` installs. Does not honor bypass comments (`X-004`).
- **`ruff_on_edit.py` (`PostToolUse`, `Edit|Write|MultiEdit`, timeout `30s`)**: Opt-in per project — activates **only** when `ruff.toml`, `.ruff.toml`, or `[tool.ruff]` in `pyproject.toml` exists between the edited `.py`/`.pyi` file and the git root. Prefers `.venv/bin/ruff` or `uv run --frozen --offline ruff` (when `ruff` is in `uv.lock`) over `PATH`, executes inside `_harness_contain.run_contained()`, runs `ruff check --fix` and `ruff format`, and surfaces up to 20 lines of remaining unfixable lint issues as `additionalContext` without blocking the edit.
- **`session-env.sh` (`SessionStart`, `startup|resume|clear|compact|fork`, timeout `5s`)**: Exports `PIP_REQUIRE_VIRTUALENV=1` into `"$CLAUDE_ENV_FILE"` in pure Bash.
