# Verification & Verification Kit

The `verification` plugin (`plugins/verification/`) provides two complementary layers:

1. **Global Plugin Guards & Gates (`plugins/verification/`)**: Fail-closed `PreToolUse` Bash/file/blind-reviewer guards, OS-contained `Stop` verification (`verify_on_stop.py`), `SessionStart` hardening/legacy checks & baseline pinning (`verify_session.py`), `UserPromptSubmit` retry reset, the `verification:blind-reviewer` subagent, and the `/run-verify-gate` & `/verify-bootstrap` skills.
2. **Per-Repo Tier-1 Kit (`plugins/verification/kit/`)**: Human-owned repository checks (`justfile`, `lefthook`, `ast-grep`, `ruff`, `basedpyright`, `pytest`, headless `blind-diff-review.sh`, and `.claude/verification.lock`) installed via `claude-harness init-repo`.

---

## 1. Global Verification Hooks (`plugins/verification/hooks/hooks.json`)

`plugins/verification/hooks/hooks.json` registers **6 plugin hooks** across 4 lifecycle events (3 fail-closed `PreToolUse` guards using RM-1's 3-layer defense-in-depth, plus 3 fail-open hooks with `[ ! -f ... ] && exit 0;`):

| Hook Script | Event & Matcher | Timeout / Failure | Role |
|---|---|---|---|
| `guard_bash.py` | `PreToolUse` (`Bash`) | `10s`, `"onFailure": "block"`, POSIX `/bin/sh` exit-code trap + `python3 -I` + `BaseException -> 2` | Tokenizes Bash commands (`shlex`) across wrappers (`sudo`, `env`, `command`, `nohup`, `time`, `exec`, `builtin`, `nice`, `timeout`) and nested shells/substitutions (`MAX_SUBST_DEPTH=4`). Blocks git hook bypasses (`--no-verify`, `commit -n`, `core.hooksPath`, `LEFTHOOK=0`, `HUSKY=0`, `git push --receive-pack`/`--exec`, dangerous `-c` keys like `core.fsmonitor`/`core.sshCommand`), reads/writes to `~/.claude/verify-state`, writes to `~/.claude/{settings*.json,CLAUDE.md,.claude-harness-hardening.json}`, Schema 3 plugin cache/registries & active `${CLAUDE_PLUGIN_ROOT}` (`plugin_root_paths`, keeping `~/.claude/plugins/data/**` writable), `~/.local/{share,bin}/claude-harness`, legacy harness paths, and `.git/{hooks,config}`. In opted-in repos, blocks writes to repo verification files and lint/type suppression tampering. Optional `BLOCK_GIT_HISTORY=1` blocks git history inspection. |
| `guard_files.py` | `PreToolUse` (`Edit\|Write\|MultiEdit\|NotebookEdit`) | `10s`, `"onFailure": "block"`, POSIX `/bin/sh` exit-code trap + `python3 -I` + `BaseException -> 2` | Refuses `..` traversal and resolves symlinks. Blocks writes to `.env*`, `secrets/`, `.git/`, `.claude/settings*.json`, `~/.claude/{CLAUDE.md,settings*.json,verify-state,plan-state,.claude-harness-hardening.json}` (plus `$CLAUDE_PLAN_STATE_HOME`), Schema 3 `~/.claude/plugins/{cache,installed_plugins.json,known_marketplaces.json}` and dynamic `${CLAUDE_PLUGIN_ROOT}` roots (while keeping `~/.claude/plugins/data/**` writable), `~/.local/{share,bin}/claude-harness`, opted-in repo verification files, and optional `PROTECTED_TEST_GLOBS`. |
| `guard_blind_reviewer.py` | `PreToolUse` (`Read\|Grep\|Glob`) | `15s`, `"onFailure": "block"`, single `/bin/sh` `*blind-reviewer*` `case` fastpath + exit-code trap + `python3 -I` | Short-circuits immediately (`< 2 ms`) for non-reviewer main-session calls (`matches_agent_type(agent_type, "blind-reviewer")`). When active (`verification:blind-reviewer` or `blind-reviewer`), inspects `("file_path", "path", "pattern", "glob")`, blocks `..` traversal, `~/.claude/plan-state`, `$CLAUDE_PLAN_STATE_HOME`, `~/.claude/verify-state`, ledger/log filenames, case-insensitive `CLAUDE.md` / `CLAUDE.local.md`, and targeted `CLAUDE*.md` wildcards (while permitting `Glob("**/*.md")` and `Glob("*")`). |
| `verify_on_stop.py` | `Stop` | `120s` (`CLAUDE_VERIFY_TIMEOUT=110`), fail-open on missing script | Runs in git repositories with uncommitted or untracked changes, or (when `session_id` is present) if `HEAD` or `refs/stash` changed since session start. Resolves `claude_dir = _harness_state.resolve_claude_dir(home)` and checks `host_hardening_status(claude_dir)[0] == "hardened"` before trusting `"verified"` in `stop-<repo_hash>.json` or `lookup_check_pass()` (`RM-5` drift distrust). Runs `just check-fast` or auto-detected Python/JS checks inside `_harness_contain`, blocking (`exit 2`, up to `MAX_STOP_RETRIES = 3`) on failure or `check-fast` tampering. |
| `verify_session.py` | `SessionStart` (`startup\|resume\|clear\|compact`) | `10s`, fail-open on missing script | **Before** git-root resolution (`RM-5`/`RM-7`), runs `host_hardening_status()` and `detect_legacy_v2()` so `WARNING` (`unhardened`) and `CRITICAL` (`degraded_drift` / `legacy_v2`) fire on `stderr` and `hookSpecificOutput.additionalContext` even in `~` or non-git directories (never mints `hmac.key`). Inside git repos, pins `HEAD`, `refs/stash`, and `check_fast_hash` in `~/.claude/verify-state/stop-<repo_hash>.json` on `startup`/`clear` (preserving across `resume`/`compact`). |
| `verify_session.py` | `UserPromptSubmit` | `10s`, fail-open on missing script | Resets Stop retry counts in `stop-<repo_hash>.json` on genuine user prompts (ignoring `<task-notification>` and `<agent-message>` synthetic blocks). Never emits `additionalContext`. |

### Stop-Hook Containment & `check-fast` Pinning

- **Containment (`core/runtime/_harness_contain.py`, synced to `_shared/`)**:
  - On macOS, checks run inside `/usr/bin/sandbox-exec` with network access disabled, `DENY_READ` applied (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.npmrc`, `~/.netrc`, `~/.claude/verify-state`), writes restricted to the git repo, git common dir, `$TMPDIR`, and cache dirs (`~/.cache/uv`, `~/.npm`, `~/.cache/huggingface`) with post-allow write denies protecting `.git/config`, `.git/hooks`, `.claude/settings*.json`, and `.claude/verification.lock`, secret-looking env vars stripped, and `os.killpg` process-group cleanup on timeout.
  - On Linux, checks run inside Bubblewrap (`bwrap`) with `--unshare-net`, read-only filesystem bind, tmpfs-masked sensitive directories, and repo/cache read-write binds with protected files over-mounted read-only.
  - When already inside an outer sandbox (`sandbox_check == 1` on macOS or container/seccomp sandbox on Linux), checks inherit the outer sandbox with secret env vars stripped.
  - When neither `sandbox-exec`/`bwrap` nor an outer sandbox is available, checks fail closed (`ContainmentUnavailable`, exit `2`).
- **`check-fast` Pinning (`_verify_state.py`, `F-048`)**:
  - `compute_check_fast_hash` computes a SHA-256 digest of top-level `justfile` directives (`set`, `export`, `VAR :=`, aliases), the `check-fast` recipe (plus transitive recipe dependencies, or full normalized `justfile` when `import`/`mod` is used), or `"__ABSENT__"` when no `check-fast` recipe exists at `SessionStart(startup|clear)` (or lazily on first allowed `PreToolUse`).
  - At `Stop`, `verify_on_stop.py` recomputes the hash and blocks (`exit 2`) if `check-fast` was created, changed, or deleted during the session.
- **Fallback Opt-Out**: When no `justfile` `check-fast` recipe exists, auto-detected checks can be disabled per repo (`git config claude.autoVerify false`) or per session (`CLAUDE_AUTO_VERIFY=0`). An explicit `just check-fast` recipe always runs.

---

## 2. Clean-Room Blind Review (`verification:blind-reviewer` & `blind-diff-review.sh`)

### `verification:blind-reviewer` (`plugins/verification/agents/blind-reviewer.md`)

- **Tools**: `tools: Read, Glob, Grep`; `disallowedTools: Edit, Write, Bash, WebFetch, WebSearch`; `model: sonnet`; `maxTurns: 12`; `omitClaudeMd: true`.
- **Promoted Hook Guard (`guard_blind_reviewer.py`)**: Plugin-bundled agents ignore frontmatter `hooks:`, so `guard_blind_reviewer.py` is registered in `plugins/verification/hooks/hooks.json` (`PreToolUse: Read|Grep|Glob`, `timeout: 15`, `"onFailure": "block"`) and enforces `RM-3` (`/bin/sh` fastpath + immediate `matches_agent_type()` short-circuit) and `RM-4` (blocking `plan-state`, `verify-state`, ledger files, and `CLAUDE.md`/`CLAUDE.local.md` + `CLAUDE*.md` wildcards).
- **Invocation contract**: Receives **only** the path to `.verify-tmp/review.diff`, never the task or rationale (if rationale is present, it outputs `RATIONALE_LEAKED`). `omitClaudeMd: true` applies to subagent invocations (`>= 2.1.271`), not top-level `--agent` main sessions.

### Headless `scripts/blind-diff-review.sh` (`plugins/verification/kit/scripts/blind-diff-review.sh`)

- Builds a diff against `--base <ref>` (default `main`) or `--staged` (exiting `1` on empty diff before any model call).
- Supports `CROSS_MODEL_REVIEWER=AUTO` (prefers `codex` if installed, else `claude`), `codex`, or `claude-only`.
- Launches `codex exec --sandbox read-only -C "$work_cwd"` (isolated empty temp directory with no repo `CLAUDE.md`/`AGENTS.md` ancestry) when using Codex, or headless `claude -p ... --model sonnet --tools "" --output-format json --no-session-persistence --strict-mcp-config --bare` from an empty temporary `work_cwd` (retrying once with `--setting-sources ""` in a clean temp `HOME` containing only `.credentials.json` if `--bare` hits an OAuth error).
- Uses bounded execution (`REVIEW_TIMEOUT=180` seconds), typed failure reporting (`ERROR: process_crash|turn_failed|empty_response`, exit `3`), and writes durable logs under `.verify-tmp/reviews/<UTC-ts>-<pid>-<reviewer>/`.

### Skills (`plugins/verification/skills/`)

- **`/run-verify-gate [base_ref]`** (`/verification:run-verify-gate`): Read-only reporting skill (`disallowed-tools: Edit, Write, NotebookEdit`) that runs `just --summary`, `just check-fast`, `just anti-tamper BASE`, `just diff-for-review BASE`, dispatches `verification:blind-reviewer` with `"Blind-review the diff at .verify-tmp/review.diff."`, and optionally runs `just review-blind BASE`.
- **`/verify-bootstrap`** (`/verification:verify-bootstrap`): Read-only inspection skill that inventories existing repo configs and instructs the human user to run `claude-harness init-repo` (or `bash "${CLAUDE_PLUGIN_ROOT}/kit/install.sh"`).

---

## 3. Project Bootstrapping (`plugins/verification/kit/` & `init-repo`)

Running `claude-harness init-repo [dir]` (or `bash "${CLAUDE_PLUGIN_ROOT}/kit/install.sh"` from a repo root) installs the Tier-1 verification kit into a Python/`uv` git repository **without ever overwriting existing files**:

### Prerequisites

- Git repository root (`git rev-parse --show-toplevel`)
- `pyproject.toml` and `uv.lock`
- Installed binaries: `uv`, `just`, `ast-grep`, and `jq` (plus `lefthook` recommended for git hook activation)

### Installed Templates & Files

| Template / Source | Installed Path | Purpose |
|---|---|---|
| `justfile.template` | `justfile` | Single source of truth for `check-fast` (`typecheck lint ast-scan test-unit`), `anti-tamper`, `diff-for-review`, `review-blind`, `verify-pr`, `selftest`. |
| `lefthook.yml.template` | `lefthook.yml` | Pre-commit and pre-push git hook definitions (skips `lefthook install` if `.pre-commit-config.yaml` or `.husky/` already exists). |
| `sgconfig.yml.template` | `sgconfig.yml` | `ast-grep` configuration pointing to `rules/`. |
| `rules.template/anti-hack.yml` | `rules/anti-hack.yml` | 5 Python anti-reward-hacking rules: `no-trivial-true-assert-py`, `no-eq-always-true-py`, `no-test-env-sniffing-py`, `no-bare-except-py`, `no-skipped-tests-py`. |
| `ruff.toml.template` | `ruff.toml` | Default Ruff config (added only if no `ruff.toml`, `.ruff.toml`, or `[tool.ruff]` exists). |
| `pyrightconfig.json.template` | `pyrightconfig.json` | Strict `basedpyright` config (writes `.basedpyright/baseline.json` if existing errors exist; added only if no pyright/basedpyright config exists). |
| `pytest.ini.template` | `pytest.ini` | Default pytest config (added only if no pytest config exists). |
| `scripts/blind-diff-review.sh` | `scripts/blind-diff-review.sh` | Headless clean-room diff reviewer (`0755`). |
| `verify-selftest.sh` | `scripts/verify-selftest.sh` | Project-level check verifying `ast-grep` anti-hack rules and global guards (`0755`). |
| `settings.json` | `.claude/settings.json` | Merged (never overwritten) `permissions.deny` and `sandbox.filesystem.denyWrite` protecting all repo verification files. |
| *(generated)* | `.claude/verification.lock` | Human-owned opt-in marker activating strict repo protection in `guard_bash.py` and `guard_files.py`. Delete to opt out. |

`init-repo` also ensures `.gitignore` contains `.verify-tmp/`, `.env`, `.env.*`, `!.env.example`, and `.claude/settings.local.json`, adds missing dev dependencies (`pytest`, `ruff`, `basedpyright`) via `uv add --dev`, and runs `just selftest` and `just check-fast` at the end.
