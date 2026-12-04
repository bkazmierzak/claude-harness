# Architecture & Merge Engine

`claude-harness` is structured as a modular monorepo with a stdlib-only Python merge engine (`core/merge.py`), a schema-driven path protection manifest (`core/protected-paths.json`), a Bash 3.2+ CLI (`bin/claude-harness`) and dual-mode installer (`install.sh`), and four self-contained modules (`modules/`).

---

## 1. Repository Layout

```text
claude-harness/
├── LICENSE                         # MIT License (Blake Kazmierzak, 2026)
├── pyproject.toml                  # Ruff lint config, version 0.1.0 & Python >=3.9 metadata
├── install.sh                      # Dual-mode installer (local checkout or pinned GitHub tarball)
├── bin/
│   └── claude-harness              # Bash 3.2+ CLI (version 0.1.0; install, check, update, uninstall, init-repo, status)
├── core/
│   ├── protected-paths.json        # Schema 2 protected path rules (edit_write_deny + sandbox_deny_write)
│   └── merge.py                    # Python 3.9+ stdlib overlay, manifest (0.1.0), semantic check, uninstall engine
├── modules/
│   ├── verification/               # Global PreToolUse, Stop, SessionStart, UserPromptSubmit hooks & blind-reviewer
│   ├── verification-kit/           # Project Tier-1 templates installed by `init-repo`
│   ├── plan-engine/                # Disk-backed multi-phase plan ledger, 9 hooks, agents & skills
│   └── python-hooks/               # Opt-in pip_guard.py and ruff_on_edit.py
├── docs/                           # User & operator documentation
├── benchmarks/                     # Methodology, sanitized benchmark report, JSON summary, Pages site
├── tests/                          # Hermetic unit & integration test suites
└── .github/workflows/              # ci.yml & pages.yml
```

---

## 2. `core/protected-paths.json` (Schema 2)

`core/protected-paths.json` is the single source of truth for human-owned configuration and harness paths. Schema `2` separates tool-level `Edit`/`Write` denials from OS-level `sandbox.filesystem.denyWrite` paths:

1. **`edit_write_deny` (12 patterns)**: Expanded by `core/merge.py` into both `Edit(<pattern>)` and `Write(<pattern>)` rules inside `permissions.deny` whenever a module sets `"uses_protected_paths": true` (`modules/verification`):
   - `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude/hooks/**`, `~/.claude/agents/**`, `~/.claude/skills/**`, `~/.claude/verification-kit/**`, `~/.claude/verify-state/**`, `~/.claude/plan-state/**`
   - `**/.claude/settings.json`, `**/.claude/settings.local.json`, `**/.git/hooks/**`, `**/.git/config`
2. **`sandbox_deny_write` (7 patterns)**: Written directly into `sandbox.filesystem.denyWrite` (matching `modules/verification/settings.fragment.json` identically):
   - `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude/hooks`, `~/.claude/agents`, `~/.claude/skills`, `~/.claude/verification-kit`, `~/.claude/verify-state`

Notice that `~/.claude/plan-state` is present in `edit_write_deny` (blocking `Edit`/`Write` tool calls) while intentionally **omitted** from `sandbox_deny_write` and explicitly added to `sandbox.filesystem.allowWrite` by `modules/plan-engine/module.json`, allowing `ledger-cli.py` to update plan state from inside sandboxed Bash (see [`SECURITY.md`](../SECURITY.md#2-f-004--claudeplan-state-remains-in-sandboxfilesystemallowwrite)).

---

## 3. Declarative Module Contract (`module.json`)

Each directory under `modules/<name>/` declares a `module.json` descriptor consumed by `core/merge.py`:

```json
{
  "name": "<name>",
  "version": "0.1.0",
  "default_enabled": true,
  "files": [
    {"src": "hooks/foo.py", "dest": "hooks/foo.py", "mode": "0755"}
  ],
  "runtime_dirs": ["plan-state/active", "plan-state/projects"],
  "settings_fragment": "settings.fragment.json",
  "claude_md_block": {"marker": "plan-engine", "file": "payload/CLAUDE.md.block"},
  "uses_protected_paths": true,
  "env": {},
  "sandbox": {},
  "permissions": {},
  "hooks": {}
}
```

- **Canonical module order**: `("verification", "verification-kit", "plan-engine", "python-hooks")`.
- **Defaults**: `verification`, `verification-kit`, and `plan-engine` have `default_enabled: true`; `python-hooks` has `default_enabled: false`.
- **CLI module resolution**: `claude-harness --only verification` automatically enables `verification-kit` alongside `verification`. Passing `--only none` disables all default modules (`--only none --with-python-hooks` installs only `python-hooks`).

---

## 4. `core/merge.py`: Non-Destructive Overlay & Layer Precedence

`core/merge.py` exposes four subcommands (`apply`, `check`, `uninstall`, `status`) using only the Python 3.9+ standard library.

### Layer Precedence

When merging `settings.json`, `core/merge.py` applies layers in deterministic precedence:

$$\text{Enabled Harness Modules} \;>\; \text{\texttt{--base} JSON} \;>\; \text{Existing Live User Keys}$$

1. **Strip previous harness contributions**: Prior `owned_settings` recorded in `.claude-harness-manifest.json` are removed cleanly (restoring any pre-existing user values recorded via `existed: true`).
2. **Apply `--base` (optional)**: If `--base <file>` is provided, previous `owned_base` entries are stripped with `only_if_unchanged=True` (unless `--force`), preserving any live edits the user made directly in `settings.json` to a previously `--base`-supplied key, then the new `--base` dict is applied. When `--base` is omitted on a subsequent `install` or module toggle, the previously recorded `owned_base`, `base_path`, and `base_hash` remain intact in the manifest.
3. **Apply active module settings**: Settings fragments and inline `env`/`permissions`/`sandbox`/`hooks` from enabled modules are overlaid on top.
4. **Preserve unrelated user keys**: Non-overlapping user keys such as `model`, `theme`, `tui`, `permissions.allow`, custom MCP servers, user plugins, and user-authored hooks are untouched and never claimed by the manifest.

### Drop-Refusal & `only_if_unchanged`

Before writing, `core/merge.py` checks every `env` key, scalar path, and hook command contributed by `--base` or enabled modules:

- If a target key or hook command already exists in live `settings.json`, is **not** marked as unmodified prior ownership from the manifest, and differs from the incoming effective value, `merge.py` refuses with exit `1` (`RefusalError`) unless `--force` is supplied.
- On `uninstall` or module toggle-off, `only_if_unchanged` checks prevent deleting files or keys that the user edited directly after installation unless `--force` is passed.

### Hook Deduplication & Path Expansion

- **Hook deduplication**: Hooks under each event (`PreToolUse`, `PostToolUse`, etc.) are deduplicated per exact `command` string while preserving shared matcher groups.
- **`$HOME/.claude/` vs. custom `--claude-dir`**:
  - Inside `hooks` command strings, `$HOME/.claude/...` is preserved verbatim when `realpath(claude_dir) == realpath("~/.claude")`, and expanded to `realpath(claude_dir)/...` only if `merge.py` targets a non-default directory.
  - Inside `env` values (e.g., `PLAN_ENGINE_CLI`), `$HOME/.claude/...` is always expanded to `realpath(claude_dir)/...`.
  - At the CLI level, `bin/claude-harness` refuses `CLAUDE_CONFIG_DIR` resolving outside `$HOME/.claude` so Claude Code never runs with hook commands pointing at a different directory.

### `CLAUDE.md` Marker Blocks

Modules with `claude_md_block` inject content delimited by HTML comments:

```markdown
<!-- plan-engine:begin v1 -->
...
<!-- plan-engine:end -->
```

- User notes outside the marker block are preserved verbatim.
- `core/merge.py` hashes the block contents into `claude_md_markers` in the manifest and refuses to overwrite locally edited block contents unless `--force` is passed.
- On `uninstall`, only the marker block is removed; `CLAUDE.md` itself is deleted only if nothing remains outside the block.

---

## 5. Manifest Schema (`.claude-harness-manifest.json`)

Installed at `$CLAUDE_DIR/.claude-harness-manifest.json`, the manifest tracks exact ownership for drift detection, module toggling, and lossless uninstall:

| Field | Type | Description |
|---|---|---|
| `schema` | `int` (`1`) | Manifest format version. |
| `version` | `string` | Harness version (`"0.1.0"`). |
| `harness_ref` | `string` | `"local"` or release tag/ref from `.harness-ref`. |
| `installed_at` | `string` | UTC ISO-8601 timestamp (ignored by semantic `check`). |
| `modules` | `list[string]` | Sorted list of currently enabled module names. |
| `base_path` | `string \| null` | Resolved path to `--base` JSON file, if used. |
| `base_hash` | `string \| null` | Canonical JSON SHA-256 of the `--base` file. |
| `owned_files` | `dict[relpath, sha256]` | Every installed file under `$CLAUDE_DIR` and its expected SHA-256. |
| `runtime_dirs` | `list[string]` | Created runtime directories (e.g., `plan-state/active`, `plan-state/projects`). |
| `claude_md_markers` | `dict[marker, sha256]` | Managed marker block names and expected SHA-256 digests. |
| `owned_settings` | `object` | Exact `env`, `scalars`, `lists`, and `hooks` entries contributed by modules (including `existed` + `previous` values for restoration). |
| `owned_base` | `object` | Exact settings contributions from `--base`. |

---

## 6. Semantic Drift Check (`check`)

`claude-harness check` runs `core/merge.py check` read-only:

- **Canonical JSON comparison**: `settings.json` is compared via `canonicalize_json` (recursively sorting dictionary keys and list elements), so key/list reordering never causes false drift failures while any changed, missing, or extra owned value emits a unified diff and exits `1`.
- **File & mode verification**: Every entry in `owned_files` must exist as a regular non-symlink file, match its recorded SHA-256, and preserve its executable bit (`0o100`) if installed executable.
- **Runtime dirs, stale files, `CLAUDE.md`, and manifest**: Verifies `runtime_dirs` exist, no files from disabled modules remain, `CLAUDE.md` marker blocks match `claude_md_markers`, and the manifest matches (excluding `installed_at`).

---

## 7. Atomic Staging, Backups, TOCTOU & Rollback

`bin/claude-harness` wraps `install`, `update`, and `uninstall` with transactional safety guarantees:

1. **Pre-flight guards**:
   - Refuses `CLAUDE_CONFIG_DIR` resolving outside `$HOME/.claude`.
   - Refuses `$CLAUDE_DIR/.git` on `install` (even with `--force`).
   - Checks Claude Code version (`>= 2.1.295` for `onFailure: "block"`, `>= 2.1.271` for `omitClaudeMd`) unless `--force` is passed or `claude` is absent.
2. **Staging**: `core/merge.py apply --stage-dir "$stage"` renders all files, `CLAUDE.md`, `settings.json`, and manifest into a temporary staging directory before touching `$CLAUDE_DIR`.
3. **Collision-free rotated backups**: Before modifying existing `settings.json` or modifying/deleting `CLAUDE.md`, creates `<file>.bak.<YYYYmmdd-HHMMSS>-<NN>-harness` (`NN` `00`–`99`, fallback PID) and rotates to keep at most `CLAUDE_HARNESS_MAX_BACKUPS` (default `3`).
4. **Signal rollback**: Traps `SIGTERM`, `SIGINT`, and `SIGHUP` during disk writes to restore prior file snapshots and delete newly created files.
5. **`settings.json` TOCTOU guard**: Computes the SHA-256 of `$CLAUDE_DIR/settings.json` before running `merge.py`, writes the new `settings.json` with mode `0600` to a temporary file, and re-hashes `$CLAUDE_DIR/settings.json` immediately before `mv -f`. If an external editor modified `settings.json` concurrently, `claude-harness` preserves the concurrent edit, rolls back all other harness files, and exits `1`.
6. **Clean `uninstall [--dry-run] [--purge]`**:
   - Removes unmodified `owned_files` (skipping locally modified files unless `--force`), cleans empty directories under `hooks/`, `agents/`, `skills/`, `verification-kit/`, `plan-state/` (and `__pycache__/`), restores `owned_settings` (leaving `--base` and user keys intact), strips `CLAUDE.md` marker blocks, and removes `.claude-harness-manifest.json`.
   - Adding `--purge` also removes `$CLAUDE_DIR/verify-state/` and `$CLAUDE_DIR/plan-state/`.
