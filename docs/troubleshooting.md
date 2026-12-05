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
- Rerun `claude-harness harden --force` if you explicitly accept degraded runtime enforcement on an older binary.
- Note: If `claude` is not on `PATH` (for example in CI or container provisioning), `claude-harness` prints a warning and continues; you can also override detection with `CLAUDE_CODE_VERSION`.

---

## 4. `CLAUDE_CONFIG_DIR` Relocation Refusal (`D7`)

**Symptom:**

```text
claude-harness: refusing CLAUDE_CONFIG_DIR=/some/other/dir (resolves outside ~/.claude): hook and state paths require $HOME/.claude. Unset CLAUDE_CONFIG_DIR or point it at ~/.claude.
```

**Why:** Host hardening rules, `verify-state`, `plan-state`, and plugin paths expect `$HOME/.claude`. Running Claude Code with `CLAUDE_CONFIG_DIR` pointing outside `$HOME/.claude` would split settings from state/plugins.

**Fix:** `unset CLAUDE_CONFIG_DIR` (or set `CLAUDE_CONFIG_DIR="$HOME/.claude"`). For isolated/hermetic test runs, override `HOME` (or pass `CLAUDE_DIR` with `CLAUDE_CONFIG_DIR` unset).

---

## 5. `$CLAUDE_DIR/.git` Conflict

**Symptom:**

```text
claude-harness: refusing to harden: ~/.claude/.git exists (in-place git checkout).
  Retire it first, e.g.:  mv "~/.claude/.git" "~/claude-config-old.git"
```

**Why:** `harden` refuses (even with `--force`) when `$CLAUDE_DIR` itself is a git repository, preventing `claude-harness` from mutating files tracked by an in-place checkout.

**Fix:** Back up or move the `.git` directory out of `~/.claude`:

```bash
mv "$HOME/.claude/.git" "$HOME/claude-config-old.git"
```

If you keep personal settings in a git repo, store that repo elsewhere and apply it via `claude-harness harden --base /path/to/settings.base.json` (see [Customization](customization.md)).

---

## 6. Legacy `v0.2.0` Double-Firing Warning or Refusal (`RM-7`)

**Symptom:**
- `SessionStart` prints `CRITICAL [claude-harness]: Legacy v0.2.0 installation detected alongside v0.3.0 plugins — hooks are double-firing.`
- Or `claude-harness harden` / `claude-harness check` exits `1` with `Legacy v0.2.0 installation detected; run 'claude-harness migrate' before ...`.

**Why:** Legacy `$HOME/.claude/hooks/*` scripts, `.claude-harness-manifest.json`, `env.PLAN_ENGINE_CLI`, or legacy agent frontmatter hooks remain in `$CLAUDE_DIR` alongside `v0.3.0` plugins.

**Fix:**

```bash
claude-harness migrate
claude-harness harden
claude-harness check
```

`migrate` is idempotent (even if `.claude-harness-manifest.json` was manually deleted), strips legacy hook entries and `<!-- plan-engine:begin ... -->` markers, preserves your custom `CLAUDE.md`, user `settings.json`, custom skills, and `~/.claude/plan-state/`, and skips locally modified or unrecognized files unless `--force` is passed.

---

## 7. `degraded_drift` & `needs_reseal` Lockout (`RM-5` / `RM-6`)

**Symptom:**
- `SessionStart` prints `CRITICAL [claude-harness]: Host hardening drifted while hmac.key exists...`
- `claude-harness status` shows `hardening_state: degraded_drift` or `unresealed_plans`, plain `claude-harness harden` exits `1`, or `plan-engine` blocks edits/completions on a sealed plan.

**Why:** Mandatory hardening controls in `~/.claude/settings.json` (such as `sandbox.enabled`, `verify-state` `denyRead`/`denyWrite`, `Read(verify-state*)`, or `plugins/cache` protection) were removed while `~/.claude/verify-state/hmac.key` existed, potentially exposing `hmac.key`.

**Fix:**

```bash
# 1. Re-harden, purge untrusted caches/stops, lock active plans needs_reseal, and rotate hmac.key
claude-harness harden --rotate-key

# 2. Inspect every listed plan-ledger.json to confirm no untrusted edits occurred during drift
claude-harness status

# 3. Explicitly re-sign inspected plans with the rotated hmac.key
claude-harness harden --reseal-plans
```

---

## 8. `settings.json` TOCTOU Mismatch & Drop-Refusal Recovery

**Symptom:**
- `refusing to overwrite <claude_dir>/settings.json: settings.json changed while harden was running`, **or**
- `harden` exits `1` because a key in live `settings.json` conflicts with `core/hardening-profile.json` or `--base`.

**Fix:**
- Close any editor modifying `~/.claude/settings.json` and re-run `claude-harness harden` (rotated backups `~/.claude/settings.json.bak.<timestamp>-<NN>-harness`, max `CLAUDE_HARNESS_MAX_BACKUPS=3`, are saved before writes).
- Run `claude-harness check` to inspect the unified diff of drifted keys.
- Move personal settings into `--base <settings.base.json>` or unrelated keys in `settings.json`, or pass `--force` if you want `harden` to overwrite conflicting keys.

---

## 9. `verify_on_stop.py` Fails Closed (`ContainmentUnavailable`)

**Symptom:** On Linux without Bubblewrap (`bwrap`) or an outer sandbox (or another host without `/usr/bin/sandbox-exec`), the `Stop` hook (or `plan-engine` `TaskCompleted` gate) blocks (`exit 2`) with `ContainmentUnavailable` when uncommitted git changes exist.

**Why:** `_harness_contain.py` executes `just check-fast`, `plan-engine` gate checks, and repo-local `ruff` inside macOS `/usr/bin/sandbox-exec`, Linux `bwrap`, or an inherited outer sandbox, and refuses to execute untrusted repository commands uncontained (`F-043`).

**Fix:**
- On Linux, install Bubblewrap (`apt install bubblewrap` / `dnf install bubblewrap` / `pacman -S bubblewrap`), or run Claude Code inside an outer sandbox / container.
- Alternatively, run your verification checks explicitly inside Claude Code's sandboxed Bash tool.
- For repositories without `just check-fast`, fallback auto-verification can be opted out per repo (`git config claude.autoVerify false`) or per session (`CLAUDE_AUTO_VERIFY=0`).

---

## 10. `plan-engine` Emergency Bypass (`CLAUDE_PLAN_HOOKS=off`)

**Symptom:** A stuck or broken `plan-engine` state prevents normal work and you need to inspect or recover without hooks firing.

**Fix:**
- Inside an active Claude Code session, `$PLAN_ENGINE_CLI` points to the installed plugin's `ledger-cli.py`:
  ```bash
  python3 "$PLAN_ENGINE_CLI" status
  python3 "$PLAN_ENGINE_CLI" restore-ledger
  ```
- From your terminal, locate `ledger-cli.py` under `~/.claude/plugins/cache/` (or run with `CLAUDE_PLAN_HOOKS=off`):
  ```bash
  # Temporary bypass for a single shell/session
  CLAUDE_PLAN_HOOKS=off claude
  ```
- To completely clear runtime plan state on unharden/uninstall:
  ```bash
  claude-harness unharden --purge-state
  # or:
  claude-harness uninstall --purge-state
  ```

---

## 11. `init-repo` Prerequisites

**Symptom:** `claude-harness init-repo` exits with errors about `pyproject.toml`, `uv.lock`, missing tools, or missing `kit/`.

**Checklist:** `plugins/verification/kit/install.sh` supports Python/`uv` git repositories and checks:
- Inside a git repository (`git rev-parse --show-toplevel`)
- `pyproject.toml` exists at the repo root
- `uv.lock` exists (`uv lock` to generate)
- `uv`, `just`, `ast-grep`, and `jq` are installed on `PATH` (plus `lefthook` recommended for git hook installation)
- `kit/` is present in `installed_plugins.json` (`verification@claude-harness`), a local checkout's `plugins/verification/kit/`, or `$CLAUDE_HARNESS_SHARE_DIR/kit/` (installed by `install.sh`)

Run `claude-harness init-repo --dry-run` first to preview what will be added, kept, or merged.
