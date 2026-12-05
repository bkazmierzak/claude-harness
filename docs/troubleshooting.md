# Troubleshooting

---

## 1. Windows Git Bash: `WindowsApps` `python3` Store Shim

**Symptom:**

```text
claude-harness: warning: python3 resolves to the Microsoft Store WindowsApps stub (...); hooks run 'python3 ...' and will fail. Install Python 3 from python.org and put a real python3 shim earlier on PATH.
```

or `install.sh` / `claude-harness` exits `2` with `python3 >= 3.9 is required`.

**Fix:**
1. Install Python 3.9+ from [python.org](https://www.python.org/downloads/windows/) (check "Add python.exe to PATH").
2. Disable the Microsoft Store app execution aliases (`python.exe` / `python3.exe`) in Windows Settings → *Apps* → *Advanced app settings* → *App execution aliases*, or place a real `python3` shim earlier in your Git Bash `PATH` than `$LOCALAPPDATA/Microsoft/WindowsApps`.
3. Confirm in Git Bash: `which python3 && python3 --version`.

---

## 2. Python `>= 3.9` Required

**Symptom:** `error: python3 >= 3.9 is required` (exit `2`).

**Fix:** Ensure `python3 --version` is `3.9` or newer. `claude-harness` uses only the Python standard library and needs no external packages (`pip` packages are not required).

---

## 3. Claude Code Version Gate (`>= 2.1.295` / `>= 2.1.271`)

**Symptom:**

```text
claude-harness: refused: unsupported Claude Code version (...; onFailure:block requires Claude Code >= 2.1.295). Upgrade Claude Code or rerun with --force.
```

**Why:**
- `onFailure: "block"` on `PreToolUse` hooks requires Claude Code `>= 2.1.295` so a hook crash or timeout fails closed.
- `omitClaudeMd: true` on `blind-reviewer.md` requires Claude Code `>= 2.1.271`.

**Fix:**
- Upgrade Claude Code (`claude update` or your package manager), **or**
- Rerun with `--force` if you explicitly accept degraded runtime enforcement on an older binary.
- Note: If `claude` is not on `PATH` (for example in CI or container provisioning), `claude-harness` prints a warning and continues; you can also override detection with `CLAUDE_CODE_VERSION`.

---

## 4. `CLAUDE_CONFIG_DIR` Relocation Refusal

**Symptom:**

```text
claude-harness: refusing CLAUDE_CONFIG_DIR=/some/other/dir (resolves outside ~/.claude): hook commands reference $HOME/.claude/hooks and will not run from a relocated config dir. Unset CLAUDE_CONFIG_DIR or point it at ~/.claude.
```

**Why:** Hook entries in `settings.json` reference `"$HOME/.claude/hooks/..."`. Running Claude Code with `CLAUDE_CONFIG_DIR` pointing elsewhere would cause Claude Code to read `settings.json` from the relocated directory while hooks live under `$HOME/.claude`, or vice versa.

**Fix:** `unset CLAUDE_CONFIG_DIR` (or set `CLAUDE_CONFIG_DIR="$HOME/.claude"`). For isolated/hermetic test runs, override `HOME` (or pass `CLAUDE_DIR` with `CLAUDE_CONFIG_DIR` unset).

---

## 5. `$CLAUDE_DIR/.git` Conflict

**Symptom:**

```text
claude-harness: refusing to apply: ~/.claude/.git exists (in-place git checkout).
  Retire it first, e.g.:  mv "~/.claude/.git" "~/claude-config-old.git"
```

**Why:** `install` refuses (even with `--force`) when `$CLAUDE_DIR` itself is a git repository, preventing `claude-harness` from mutating files tracked by an in-place checkout.

**Fix:** Back up or move the `.git` directory out of `~/.claude`:

```bash
mv "$HOME/.claude/.git" "$HOME/claude-config-old.git"
```

If you keep personal settings in a git repo, store that repo elsewhere and apply it via `--base /path/to/settings.base.json` (see [Customization](customization.md)).

---

## 6. `settings.json` TOCTOU Mismatch & Rollback Recovery

**Symptom:**

```text
claude-harness: refusing to overwrite <claude_dir>/settings.json: it changed while apply was running (concurrent edit preserved; other changes rolled back).
```

**Why:** Another process (or editor auto-save) modified `~/.claude/settings.json` between staging and final swap. `claude-harness` preserves the concurrent `settings.json`, restores all other modified harness files from its rollback directory, and exits `1`.

**Fix:** Close any editor modifying `~/.claude/settings.json`, verify its contents, and re-run `claude-harness install`. Rotated backups (`~/.claude/settings.json.bak.<timestamp>-<NN>-harness`, up to `CLAUDE_HARNESS_MAX_BACKUPS=3`) are available if needed.

---

## 7. Drop-Refusal Errors (`apply` / `check`)

**Symptom:** `core/merge.py` refuses with exit `1` because a key, env var, hook command, `owned_files` entry, or `CLAUDE.md` marker block was modified directly in `~/.claude` after installation.

**Fix:**
- Run `claude-harness check` to inspect the exact diff and drifted files.
- Move personal settings into `--base <settings.base.json>` or unrelated keys in `settings.json`.
- If you want `claude-harness` to overwrite your manual edit with the harness definition, rerun with `--force` (a backup is saved first).

---

## 8. `verify_on_stop.py` Fails Closed (`ContainmentUnavailable`)

**Symptom:** On Linux without Bubblewrap (`bwrap`) or an outer sandbox (or another host without `/usr/bin/sandbox-exec`), the `Stop` hook (or `plan-engine` `TaskCompleted` gate) blocks (`exit 2`) with `ContainmentUnavailable` when uncommitted git changes exist.

**Why:** `_harness_contain.py` executes `just check-fast`, `plan-engine` gate checks, and repo-local `ruff` inside macOS `/usr/bin/sandbox-exec`, Linux `bwrap`, or an inherited outer sandbox, and refuses to execute untrusted repository commands uncontained (`F-043`).

**Fix:**
- On Linux, install Bubblewrap (`apt install bubblewrap` / `dnf install bubblewrap` / `pacman -S bubblewrap`), or run Claude Code inside an outer sandbox / container.
- Alternatively, run your verification checks explicitly inside Claude Code's sandboxed Bash tool.
- For repositories without `just check-fast`, fallback auto-verification can be opted out per repo (`git config claude.autoVerify false`) or per session (`CLAUDE_AUTO_VERIFY=0`).

---

## 9. `plan-engine` Emergency Bypass (`CLAUDE_PLAN_HOOKS=off`)

**Symptom:** A stuck or broken `plan-engine` state prevents normal work and you need to inspect or recover without hooks firing.

**Fix:**

```bash
# Inspect current plan status or restore from .ledger.last-good.json
python3 "$HOME/.claude/hooks/ledger-cli.py" status
python3 "$HOME/.claude/hooks/ledger-cli.py" restore-ledger

# Temporary bypass for a single shell/session
CLAUDE_PLAN_HOOKS=off claude
```

To completely clear runtime plan state on uninstall:

```bash
claude-harness uninstall --purge
```

---

## 10. `init-repo` Prerequisites

**Symptom:** `claude-harness init-repo` exits with errors about `pyproject.toml`, `uv.lock`, or missing tools.

**Checklist:** `modules/verification-kit/install.sh` supports Python/`uv` git repositories and checks:
- Inside a git repository (`git rev-parse --show-toplevel`)
- `pyproject.toml` exists at the repo root
- `uv.lock` exists (`uv lock` to generate)
- `uv`, `just`, `ast-grep`, and `jq` are installed on `PATH` (plus `lefthook` recommended for git hook installation)

Run `claude-harness init-repo --dry-run` first to preview what will be added, kept, or merged.
