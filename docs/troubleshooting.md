# Troubleshooting

---

## 1. Native Windows (Git Bash): `WindowsApps` Stub Avoidance & `PATH` Hygiene

**Symptom:**

```text
claude-harness: error: python3/python resolved only to the Microsoft Store WindowsApps stub and no Python >= 3.9 fallback (python or py -3) was found on PATH
```

or `BLOCKED: python3 >= 3.9 not found` from a hook, or `bash` / `timeout` resolving to `C:\Windows\System32\...` (WSL `bash.exe` or Windows `timeout.exe`).

**Why:**
- `install.sh`, `bin/claude-harness`, plugin `hooks.json`, `fastpath.sh`, and `verify-selftest.sh` automatically skip Microsoft Store `WindowsApps` stubs (`python3` skipping `*WindowsApps*` → `python >= 3.9` → `py -3`, invoking with `-I -X utf8`). You do **not** need to create a manual `python3` shim.
- If no real Python `>= 3.9` exists on `PATH`, or if `C:\Windows\System32` precedes Git for Windows' `usr/bin` on `PATH`, Windows tools (`System32\bash.exe`, `System32\timeout.exe`) can shadow Git Bash / GNU utilities.
- Note: `claude-harness` CLI is Git Bash-only in Phase 1 (run from Git Bash, not `cmd.exe` or PowerShell directly).

**Fix:**
1. Install Python 3.9+ from [python.org](https://www.python.org/downloads/windows/) (check "Add python.exe to PATH" or include the `py` launcher) or via `uv python install`, and optionally disable the Store aliases (`python.exe` / `python3.exe`) under Windows Settings → *Apps* → *Advanced app settings* → *App execution aliases*.
2. Keep Git for Windows' `usr/bin` ahead of `C:\Windows\System32` on your Git Bash `PATH` (and/or set `CLAUDE_CODE_GIT_BASH_PATH` to your Git `bash.exe`). `_harness_platform.resolve_git_bash()` and `scripts/blind-diff-review.sh` also explicitly skip `System32\bash.exe` and `System32\timeout.exe`, and `justfile` configures `set windows-shell := ["bash", "-euo", "pipefail", "-c"]`.
3. Confirm in Git Bash: `which bash && python --version` (or `py -3 --version`).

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

**Why:**
- On POSIX hosts, mandatory hardening controls in `~/.claude/settings.json` (such as `sandbox.enabled`, `verify-state` `denyRead`/`denyWrite`, `Read(verify-state*)`, or `plugins/cache` protection) were removed while `~/.claude/verify-state/hmac.key` existed, potentially exposing `hmac.key`.
- On native Windows (`win32`), `hmac.key` is never minted and any unexpected `~/.claude/verify-state/hmac.key` on disk (for example, after copying `~/.claude/` from macOS/Linux) triggers `degraded_drift` (`unexpected verify-state/hmac.key on native Windows`).

**Fix:**

```bash
# 1. Re-harden, purge untrusted caches/stops, lock active plans needs_reseal,
#    and rotate hmac.key on POSIX (or unlink stray hmac.key on native Windows)
claude-harness harden --rotate-key   # add --allow-uncontained-windows on native Windows if not yet opted in

# 2. Inspect every listed plan-ledger.json to confirm no untrusted edits occurred during drift
claude-harness status

# 3. Explicitly re-sign inspected plans with the rotated hmac.key (POSIX)
#    or refresh .ledger-digest and clear needs_reseal without hmac.key (native Windows)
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

## 8a. `gh` or `git push` Fails Inside the Sandbox

**Symptom:** `gh pr merge`, other `gh` write commands, or `git push` can fail with an authentication or permission error, while `gh pr view`, `gh pr checks`, `gh run view`, `gh run list` and `gh pr create` work.

**Why:** `sandbox.excludedCommands` only lets those five `gh` commands run outside the sandbox. Everything else runs sandboxed, where `~/.config/gh` and `~/.ssh` are hidden. The default profile sets `sandbox.allowUnsandboxedCommands: false`, so Claude cannot retry outside the sandbox.

**Fix:** run the command yourself, or turn on the opt-in escape so Claude can ask each time (macOS, Linux, WSL2; refused on native Windows):

```bash
claude-harness harden --allow-sandbox-escape
```

Each `dangerouslyDisableSandbox` command then prompts, also in auto mode. A later `claude-harness harden` without the flag turns the escape off and prints `warning: sandbox escape turned off`; pass the flag again to keep it. If the `Bash(dangerouslyDisableSandbox:true)` ask rule is removed from `settings.json` while `allowUnsandboxedCommands` is `true`, the host counts as drifted (`sandbox.allowUnsandboxedCommands=false` missing); see section 7.

---

## 9. `verify_on_stop.py` Fails Closed (`ContainmentUnavailable`)

**Symptom:** On Linux without Bubblewrap (`bwrap`), on native Windows without `--allow-uncontained-windows` opt-in, or on another host without `/usr/bin/sandbox-exec`, the `Stop` hook (or `plan-engine` `TaskCompleted` gate) blocks (`exit 2`) with `ContainmentUnavailable` when uncommitted git changes exist.

**Why:** `_harness_contain.py` executes `just check-fast`, `plan-engine` gate checks, and repo-local `ruff` inside macOS `/usr/bin/sandbox-exec`, Linux `bwrap`, or an inherited outer sandbox, and refuses to execute untrusted repository commands uncontained (`F-043`) unless explicitly opted in on native Windows.

**Fix:**
- On Linux, install Bubblewrap (`apt install bubblewrap` / `dnf install bubblewrap` / `pacman -S bubblewrap`), or run Claude Code inside an outer sandbox / container.
- On native Windows (`win32`), either run inside **WSL2 + `bwrap`** for adversarial OS containment, or explicitly opt in to `hardened_no_sandbox` (using `sanitized_env()` + Win32 Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` tree-kill):
  ```bash
  claude-harness harden --allow-uncontained-windows
  # or per-session override:
  export CLAUDE_HARNESS_ALLOW_UNCONTAINED_WINDOWS=1
  ```
- Alternatively, run your verification checks explicitly inside Claude Code's sandboxed Bash tool.
- For repositories without `just check-fast`, fallback auto-verification can be opted out per repo (`git config claude.autoVerify false`) or per session (`CLAUDE_AUTO_VERIFY=0`).

---

## 10. `plan-engine` Recovery & Emergency Bypass (`CLAUDE_PLAN_HOOKS=off`)

**Symptom:** A stuck, unsigned, or broken `plan-engine` state prevents normal work and you need to inspect, re-sign, or recover.

**Fix:**
- Inside an active Claude Code session, `$PLAN_ENGINE_CLI` points to the installed plugin's `ledger-cli.py` (and `$PLAN_ENGINE_PY` names the resolved Python interpreter on Windows Git Bash). Let **Claude** run `status` or `restore-ledger` (when a trusted host snapshot exists) inside the session — **never** run mutating `ledger-cli.py` commands from Terminal or via `!`:
  ```bash
  python3 "$PLAN_ENGINE_CLI" status          # or "$PLAN_ENGINE_PY" "$PLAN_ENGINE_CLI" status on Windows
  python3 "$PLAN_ENGINE_CLI" restore-ledger  # only by Claude in-session (requires hook ticket)
  ```
  Sealed plans refuse unticketed mutating `ledger-cli.py` calls (even when `CLAUDE_PLAN_HOOKS=off` is set) because `PreToolUse`/`PostToolUse` hooks are what sign the ledger.
- From your terminal, use `claude-harness status` to diagnose tampered/unresealed plans and `claude-harness reseal-plan` to inspect and re-sign an unsigned or manually edited ledger:
  ```bash
  claude-harness status                  # list HMAC-mismatched, corrupt, or unresealed plans
  claude-harness reseal-plan --dry-run   # preview unified diff vs host snapshot (or summary)
  claude-harness reseal-plan             # inspect and confirm [y/N] to re-sign this repo's plan
  ```
- Temporary hook bypass for non-plan work in a single shell/session (note: does **not** bypass sealed-plan mutation ticket checks):
  ```bash
  CLAUDE_PLAN_HOOKS=off claude
  ```
- To clear disposable `verify-state/` caches and keys on unharden/uninstall (**preserves** `~/.claude/plan-state/`):
  ```bash
  claude-harness unharden --purge-state
  # or:
  claude-harness uninstall --purge-state
  ```
- To permanently delete all user plans under `~/.claude/plan-state/` (`--purge-plan-state` operates independently of `--purge-state`; combine both flags `--purge-state --purge-plan-state` to remove both `verify-state/` and `plan-state/` — lists existing plans and requires `[y/N]` confirmation, or `--yes`/`--force`; supports `--dry-run`):
  ```bash
  claude-harness unharden --purge-state --purge-plan-state
  # or:
  claude-harness uninstall --purge-state --purge-plan-state
  ```

---

## 11. `init-repo` Prerequisites

**Symptom:** `claude-harness init-repo` exits with errors about `pyproject.toml`, `uv.lock`, missing tools, or missing `kit/`.

**Checklist:** `plugins/verification/kit/install.sh` supports Python/`uv` git repositories and checks:
- Inside a git repository (`git rev-parse --show-toplevel`)
- `pyproject.toml` exists at the repo root
- `uv.lock` exists (`uv lock` to generate)
- `uv`, `just`, `ast-grep`, and `jq` are installed on `PATH` (via `brew` on macOS/Linux or `winget`/`scoop` on Windows; plus `lefthook` recommended for git hook installation)
- `kit/` is present in `installed_plugins.json` (`verification@claude-harness`), a local checkout's `plugins/verification/kit/`, or `$CLAUDE_HARNESS_SHARE_DIR/kit/` (installed by `install.sh`)

Run `claude-harness init-repo --dry-run` first to preview what will be added, kept, or merged.
