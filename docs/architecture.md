# Architecture & Hardening Engine

`claude-harness v0.3.0` is structured as a dual-purpose repository: a native **3-plugin Claude Code marketplace** (`.claude-plugin/marketplace.json` + `plugins/`) paired with a slim **stdlib-only host hardening CLI** (`core/harden.py`, `core/protected-paths.json`, `core/hardening-profile.json`, `bin/claude-harness`, `install.sh`).

---

## 1. Repository & Marketplace Layout

```text
claude-harness/
├── .claude-plugin/
│   └── marketplace.json            # Native Claude Code marketplace catalog (3 strict plugins)
├── plugins/
│   ├── verification/               # PreToolUse guards, Stop gate, SessionStart/UserPromptSubmit, blind-reviewer, skills, kit/
│   │   ├── .claude-plugin/plugin.json
│   │   ├── hooks/
│   │   │   ├── hooks.json          # Top-level {"hooks": {...}} (6 hooks; 3 fail-closed, 3 fail-open)
│   │   │   ├── _shared/            # Synced regular-file copies from core/runtime/ (zero symlinks)
│   │   │   ├── guard_bash.py
│   │   │   ├── guard_files.py
│   │   │   ├── guard_blind_reviewer.py
│   │   │   ├── verify_on_stop.py
│   │   │   └── verify_session.py
│   │   ├── agents/blind-reviewer.md
│   │   ├── skills/{run-verify-gate,verify-bootstrap}/SKILL.md
│   │   ├── kit/                    # Bundled Tier-1 templates installed by `claude-harness init-repo`
│   │   └── selftest.sh
│   ├── plan-engine/                # Multi-phase plan ledger, 11 hooks, phase-implementer/verifier, skills, schema
│   │   ├── .claude-plugin/plugin.json
│   │   ├── hooks/
│   │   │   ├── hooks.json          # Top-level {"hooks": {...}} (11 hooks; 2 fail-closed, 9 fail-open)
│   │   │   ├── _shared/            # Synced regular-file copies from core/runtime/
│   │   │   ├── lib/fastpath.sh
│   │   │   ├── plan_engine/        # Python 3.9+ stdlib package + protocol.md + selftest.sh + tests/
│   │   │   └── *.sh, ledger-cli.py
│   │   ├── agents/{phase-implementer,phase-verifier}.md
│   │   ├── skills/{plan-init,plan-triage}/SKILL.md
│   │   └── schema/plan-ledger.schema.json
│   └── python-hooks/               # Opt-in pip_guard.py, ruff_on_edit.py, session-env.sh
│       ├── .claude-plugin/plugin.json
│       └── hooks/
│           ├── hooks.json          # Top-level {"hooks": {...}} (3 hooks)
│           ├── _shared/            # Synced _harness_contain.py
│           ├── pip_guard.py
│           ├── ruff_on_edit.py
│           └── session-env.sh
├── core/
│   ├── runtime/                    # Canonical shared runtime modules (single source of truth)
│   │   ├── _harness_contain.py
│   │   ├── _harness_state.py
│   │   └── _verify_state.py
│   ├── protected-paths.json        # Schema 3 protected path rules (host + plugin cache/registries)
│   ├── hardening-profile.json      # Canonical sandbox.*, permissions.deny/ask, env (zero "hooks" keys)
│   └── harden.py                   # Python 3.9+ stdlib hardening, drift check, key rotation, migration engine
├── scripts/
│   └── sync-shared.py              # Syncs core/runtime/* -> plugins/*/hooks/_shared/* (+ --check in CI)
├── bin/
│   └── claude-harness              # Bash 3.2+ slim CLI (7 subcommands: harden, unharden, migrate, init-repo, status, check, uninstall)
├── install.sh                      # Non-mutating, pipe-safe CLI + share payload installer (+ --migrate)
├── docs/                           # User, operator, and specification documentation
├── benchmarks/                     # Methodology, sanitized benchmark report, JSON summary, Pages site
├── tests/                          # Hermetic unit & integration test suites
├── pyproject.toml                  # Ruff lint config, version 0.3.0 & Python >=3.9 metadata
├── VERSION                         # Release version string (0.3.0)
└── LICENSE                         # MIT License (Blake Kazmierzak, 2026)
```

---

## 2. Shared Runtime Sync (`core/runtime/` & `scripts/sync-shared.py`)

Claude Code copies plugin directories into `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/` during install and update, and external symlinks do not survive cache copying or release tarballs. Therefore:

- **Canonical source of truth**: `core/runtime/{_harness_contain.py,_harness_state.py,_verify_state.py}`.
- **Synced plugin copies**:
  - `plugins/verification/hooks/_shared/{_harness_contain.py,_harness_state.py,_verify_state.py}`
  - `plugins/plan-engine/hooks/_shared/{_harness_contain.py,_harness_state.py,_verify_state.py}`
  - `plugins/python-hooks/hooks/_shared/_harness_contain.py`
- **Verification (`scripts/sync-shared.py --check`)**: Enforced in CI (`macos-latest` and `ubuntu-latest`) and verifies:
  1. Every `_shared/` copy exists, is not a symlink, and matches `core/runtime/<file>` byte-for-byte (SHA-256).
  2. Zero symlinks anywhere under `plugins/` or `.claude-plugin/`.
  3. `.claude-plugin/marketplace.json`, all three `plugins/*/.claude-plugin/plugin.json`, and `pyproject.toml` match root `VERSION` (`0.3.0`).
  4. `core/protected-paths.json` uses `"schema": 3` and `core/hardening-profile.json` contains zero `"hooks"` keys, zero `Write(...)` rules, and zero blocks on `plan-state` or `plugins/data`.

Every Python hook resolves `_shared/` deterministically relative to `__file__`, working identically under `python3 -I`, `--plugin-dir`, and `~/.claude/plugins/cache/...`.

---

## 3. `core/protected-paths.json` (Schema 3) & `core/hardening-profile.json`

`core/protected-paths.json` (Schema `3`) is the single source of truth for human-owned files, secrets, host state, and plugin infrastructure:

1. **`read_deny`**: Expanded into `permissions.deny` `Read(<pattern>)` rules (secrets `.env*`, `**/secrets/**`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.npmrc`, `~/.netrc`, and `~/.claude/verify-state`).
2. **`edit_write_deny`**: Expanded into `permissions.deny` `Edit(<pattern>)` rules (never `Write(...)` rules, which Claude Code rejects). Protects repo `.env*`/`.claude/settings*.json`/`.git/hooks/**`/`.git/config`, `~/.claude/{CLAUDE.md,settings.json,settings.local.json,.claude-harness-hardening.json}`, `~/.claude/verify-state/**`, `~/.local/{share,bin}/claude-harness`, **and plugin infrastructure** (`~/.claude/plugins/cache/**`, `installed_plugins.json`, `known_marketplaces.json`).
3. **`sandbox_deny_read`**: Written into `sandbox.filesystem.denyRead` (user credential directories + `~/.claude/verify-state`).
4. **`sandbox_deny_write`**: Written into `sandbox.filesystem.denyWrite` (host config, `verify-state`, plugin cache & registries, CLI bin/share).
5. **`sandbox_allow_write`**: Written into `sandbox.filesystem.allowWrite` (`~/.claude/plan-state`, `~/.cache/uv`, `~/.npm`, `~/.cache/huggingface`).

**Critical invariants**:
- `~/.claude/plan-state` stays in `sandbox_allow_write` and is **never** added to `edit_write_deny` or `sandbox_deny_write` (Seatbelt turns `Edit(...)` denies into OS `denyWrite` overrides that would block `ledger-cli.py`).
- `~/.claude/plugins/data` is **never** denied so third-party plugins using `${CLAUDE_PLUGIN_DATA}` remain writable.
- `core/hardening-profile.json` also sets `"env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"}` (required on `claude >= 2.1.295` so `TaskCreate`/`TaskUpdate`/`TaskGet`/`TaskList` are available to `/plan-init`) and contains zero `"hooks"` keys.

---

## 4. `core/harden.py`: Non-Destructive Overlay & Key Lifecycle

`core/harden.py` replaces the legacy `v0.2.0` merge engine with five focused operations (`harden`, `unharden`, `migrate`, `check`, `status`) using only the Python 3.9+ standard library:

### Layer Precedence

$$\text{Hardening Profile} \;>\; \text{\texttt{--base} JSON} \;>\; \text{Existing Live User Keys}$$

- Unrelated user keys (`model`, `theme`, `tui`, `permissions.allow`, custom MCP servers, user hooks, user plugins) are untouched and never claimed by `.claude-harness-hardening.json`.
- Drop-refusal protection rejects conflicting live settings keys unless `--force` (or `--rotate-key` for owned hardening keys) is passed, and `unharden` respects `only_if_unchanged` unless `--force` is passed.

### Host Hardening State Machine (`host_hardening_status`)

`_harness_state.py` inspects `$CLAUDE_DIR/settings.json` for 5 mandatory controls (`sandbox.enabled`, `sandbox.allowUnsandboxedCommands=false`, `verify-state` in `denyRead` & `denyWrite`, `Read(verify-state)` & `Read(verify-state/**)` in `permissions.deny`, and `plugins/cache` in `denyWrite` & `Edit(plugins/cache/**)` in `permissions.deny`):

- **`"hardened"`**: All 5 controls present. `harden` mints `~/.claude/verify-state/hmac.key` (`0600`, 32 bytes) **only after** `settings.json` is atomically swapped.
- **`"unhardened"`**: Controls missing and `hmac.key` absent. Runtime hooks never mint `hmac.key`; `SessionStart` warns on `stderr` + `additionalContext`; `plan-engine` runs in unkeyed `.ledger-digest` mode.
- **`"degraded_drift"`**: Controls missing while `hmac.key` exists on disk. Runtime hooks distrust `hmac.key`, `checks-*.json`, `gate_passes`, and unsigned `stop-*.json` `"verified"` caches, and sealed plans fail closed. Plain `claude-harness harden` refuses (exit `1`), requiring `claude-harness harden --rotate-key` (which purges caches/stops, locks active plans with `needs_reseal: true`, and rotates `hmac.key`) followed by operator inspection and `claude-harness harden --reseal-plans`.

---

## 5. Hardening Metadata Schema (`.claude-harness-hardening.json`)

Written to `$CLAUDE_DIR/.claude-harness-hardening.json` (`schema: 3`):

| Field | Type | Description |
|---|---|---|
| `schema` | `int` (`3`) | Hardening metadata schema version. |
| `version` | `string` | Harness version (`"0.3.0"`). |
| `harness_ref` | `string` | `"local"` or release tag/ref from `.harness-ref`. |
| `applied_at` | `string` | UTC ISO-8601 timestamp (ignored by semantic `check`). |
| `base_path` | `string \| null` | Resolved path to `--base` JSON file, if used. |
| `base_hash` | `string \| null` | Canonical JSON SHA-256 of the `--base` file. |
| `owned_settings` | `object` | Exact `env`, `scalars`, and `lists` entries added by `core/hardening-profile.json` (plus `existed`/`previous` for lossless `unharden`). |
| `owned_base` | `object` | Exact settings contributions from `--base`. |

---

## 6. Semantic Drift Check (`check`) & Cross-Plugin State (`verify-state/`)

`claude-harness check` runs read-only:
- Refuses (exit `1`) if `detect_legacy_v2($CLAUDE_DIR)` detects unmigrated `v0.1.0`/`v0.2.0` artifacts.
- Verifies `host_hardening_status($CLAUDE_DIR) == "hardened"`, `verify-state/hmac.key` exists as a regular `0600` 32-byte file, `.claude-harness-hardening.json` matches `schema: 3`, and `canonicalize_json(live_settings) == canonicalize_json(expected_settings)` (emitting a unified diff on drift).

Plugins coordinate exclusively via versioned JSON under `$CLAUDE_DIR/verify-state/` (`0700`):
- `hmac.key` (`0600`, minted only by `claude-harness harden`)
- `checks-<repo_hash>.json` (shared HMAC-signed `just check-fast` pass cache between `verify_on_stop.py` and `plan_engine/gate.py`)
- `stop-<repo_hash>.json` (`verify_on_stop.py` baseline HEAD, stash snapshot, retry counters, and `last_stop` `F-094` deferral state)
- `plan-<project_hash>.json` (`plan-engine` HMAC ticket nonces, `verdicts`, `gate_passes`, `sealed`, `needs_reseal`)

---

## 7. Safety Guards, TOCTOU, Backups & Legacy Migration

1. **Pre-flight guards (`bin/claude-harness`)**:
   - `check_d7_guard`: Refuses `CLAUDE_CONFIG_DIR` resolving outside `$HOME/.claude` (`exit 1`).
   - `check_git_dir`: Refuses `harden` if `$CLAUDE_DIR/.git` exists (`exit 1`).
   - `check_claude_version`: Requires Claude Code `>= 2.1.295` for `onFailure: "block"` unless `--force` is passed or `claude` is absent from `PATH` (overridable via `CLAUDE_CODE_VERSION`).
2. **`settings.json` TOCTOU guard & rotated backups**:
   - Computes pre-apply SHA-256 of `$CLAUDE_DIR/settings.json`, creates a collision-free rotated backup (`*.bak.<YYYYmmdd-HHMMSS>-<NN>-harness`, max `CLAUDE_HARNESS_MAX_BACKUPS=3`), writes temp file (`0600`), re-verifies SHA-256 right before `os.replace()`, and aborts with exit `1` on concurrent modification.
3. **Idempotent `claude-harness migrate`**:
   - Works whether `.claude-harness-manifest.json` is present or deleted: removes SHA-256-verified `owned_files`, strips legacy hooks (all 19 script names) and `env.PLAN_ENGINE_CLI` from `settings.json`, removes signature-matched legacy agents/skills (skipping custom files unless `--force`), strips legacy `<!-- plan-engine:begin ... -->` markers from `CLAUDE.md`, and preserves all user settings, custom skills, user `CLAUDE.md` notes, and `~/.claude/plan-state/`.
4. **Non-mutating `install.sh` & clean `uninstall`**:
   - `install.sh` installs only `~/.local/bin/claude-harness` and `~/.local/share/claude-harness` (including `kit/` templates) without mutating `$CLAUDE_DIR` unless `--migrate` is explicitly passed.
   - `claude-harness uninstall [--purge-state]` runs `unharden`, removes `~/.local/bin/claude-harness` and `~/.local/share/claude-harness`, and prints `claude plugin uninstall ...` commands for active harness plugins.
