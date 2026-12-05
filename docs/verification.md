# Verification & Verification Kit

The `verification` and `verification-kit` modules provide two complementary layers:

1. **Global (`modules/verification/`)**: Always-on Claude Code hooks, sandbox rules, clean-room subagent reviewer, and `/run-verify-gate` & `/verify-bootstrap` skills.
2. **Per-Repo Tier-1 (`modules/verification-kit/`)**: Human-owned repository checks (`justfile`, `lefthook`, `ast-grep`, `ruff`, `basedpyright`, `pytest`, headless `blind-diff-review.sh`, and `.claude/verification.lock`) installed via `claude-harness init-repo`.

---

## 1. Global Verification Hooks (`modules/verification/`)

`modules/verification/settings.fragment.json` registers 5 hook commands across 4 lifecycle events, plus `permissions.deny`, `permissions.ask` (`Bash(git push *)`, `Bash(gh *)`), and `sandbox` settings:

| Hook Script | Event & Matcher | Timeout / Failure | Role |
|---|---|---|---|
| `guard_bash.py` | `PreToolUse` (`Bash`) | `10s`, `onFailure: "block"`, `python3 -I` | Tokenizes Bash commands (`shlex`) across wrappers (`sudo`, `env`, `command`, `nohup`, `time`, `exec`, `builtin`, `nice`, `timeout`) and nested shells/substitutions (`MAX_SUBST_DEPTH=4`). Blocks git hook bypasses (`--no-verify`, `commit -n`, `core.hooksPath`, `LEFTHOOK=0`, `HUSKY=0`, `git push --receive-pack`/`--exec`, dangerous `-c` keys like `core.fsmonitor`/`core.sshCommand`), reads/writes to `~/.claude/verify-state`, writes to `~/.claude/{settings.json,CLAUDE.md,hooks,agents,skills,verification-kit,.claude-harness-manifest.json}`, `~/.local/{share,bin}/claude-harness`, and `.git/{hooks,config}`, and in opted-in repos blocks writes to repo verification files and lint/type suppression tampering. Optional `BLOCK_GIT_HISTORY=1` blocks git history inspection (`log`, `reflog`, `blame`, `show`, etc.). |
| `guard_files.py` | `PreToolUse` (`Edit\|Write\|MultiEdit\|NotebookEdit`) | `10s`, `onFailure: "block"`, `python3 -I` | Refuses `..` traversal and resolves symlinks. Blocks writes to `.env*`, `secrets/`, `.git/`, `.claude/settings*.json`, `~/.claude/{CLAUDE.md,settings.json,hooks,verify-state,plan-state,agents/blind-reviewer.md,skills/run-verify-gate,skills/verify-bootstrap,verification-kit,.claude-harness-manifest.json}` (plus `$CLAUDE_PLAN_STATE_HOME`), `~/.local/{share,bin}/claude-harness`, opted-in repo verification files, and optional `PROTECTED_TEST_GLOBS`. |
| `verify_on_stop.py` | `Stop` | `120s` (internal budget `110s`, `CLAUDE_VERIFY_TIMEOUT`) | Runs in git repositories with uncommitted or untracked changes, or (when `session_id` is present) if `HEAD` moved (`head != start_head`) or `refs/stash` changed (`stash != start_stash`) since session start (via single-`git` `status --porcelain=v2 --branch --show-stash -z` with `SAFE_GIT_ARGS`). Reuses host-attested `_harness_state` passes on unchanged `(tree_fp, check_fast_hash)`, otherwise executes `just check-fast` if present or auto-detects Python (`basedpyright`/`pyright`, `mypy`, `ruff`, `pytest`) and JS/TS (`typecheck`, `lint`, `test`) checks per changed subproject inside `_harness_contain`, blocking (`exit 2`, up to `MAX_STOP_RETRIES = 3`) if checks fail or `check-fast` was modified/created/deleted. |
| `verify_session.py` | `SessionStart` (`startup\|resume\|clear\|compact`) & `UserPromptSubmit` | `10s` | On `startup`/`clear`, records fresh session-start `HEAD`, `refs/stash`, and `check_fast_hash` in `~/.claude/verify-state/<repo_hash>.json` (preserving the pinned baseline across `resume`/`compact` so compaction cannot re-pin a tampered `justfile`), and resets Stop retry counts on genuine user prompts (ignoring `<task-notification>` and `<agent-message>` synthetic blocks). |

### Stop-Hook Containment & `check-fast` Pinning

- **Containment (`_harness_contain.py`, used by `verify_on_stop.py`, `plan-engine/gate.py`, and repo-local `ruff_on_edit.py`)**:
  - On macOS, checks run inside `/usr/bin/sandbox-exec` with network access disabled, `DENY_READ` applied (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.npmrc`, `~/.netrc`, `~/.claude/verify-state`), writes restricted to the git repo, git common dir, `$TMPDIR`, and cache dirs (`~/.cache/uv`, `~/.npm`, `~/.cache/huggingface`) with post-allow write denies protecting `.git/config`, `.git/hooks`, `.claude/settings*.json`, and `.claude/verification.lock`, secret-looking env vars stripped, and `os.killpg` process-group cleanup on timeout.
  - On Linux, checks run inside Bubblewrap (`bwrap`) with `--unshare-net`, read-only filesystem bind, tmpfs-masked sensitive directories, and repo/cache read-write binds with protected files over-mounted read-only.
  - When already inside an outer sandbox (`sandbox_check == 1` on macOS or container/seccomp sandbox on Linux), checks inherit the outer sandbox with secret env vars stripped.
  - When neither `sandbox-exec`/`bwrap` nor an outer sandbox is available, checks fail closed (`ContainmentUnavailable`, exit `2`) rather than executing untrusted repository commands uncontained.
- **`check-fast` Pinning (`_verify_state.py`, `F-048`)**:
  - `compute_check_fast_hash` computes a SHA-256 digest of top-level `justfile` directives (`set`, `export`, `VAR :=`, aliases), the `check-fast` recipe (plus transitive recipe dependencies, or full normalized `justfile` when `import`/`mod` is used), or the sentinel `"__ABSENT__"` when no `check-fast` recipe exists at `SessionStart(startup|clear)` (or lazily on first allowed `PreToolUse`).
  - At `Stop`, `verify_on_stop.py` recomputes the hash and blocks (`exit 2`) if `check-fast` was created, changed, or deleted during the session.
- **Fallback Opt-Out**: When no `justfile` `check-fast` recipe exists, auto-detected checks can be disabled per repo (`git config claude.autoVerify false`) or per session (`CLAUDE_AUTO_VERIFY=0`). An explicit `just check-fast` recipe always runs.

---

## 2. Clean-Room Blind Review (`blind-reviewer` & `blind-diff-review.sh`)

### `@agent-blind-reviewer` (`modules/verification/agents/blind-reviewer.md`)

- **Tools**: `tools: Read, Glob, Grep`; `disallowedTools: Edit, Write, Bash, WebFetch, WebSearch`; `model: sonnet`; `maxTurns: 12`; `omitClaudeMd: true`.
- **Plan-state isolation (`guard_blind_reviewer.py`)**: Agent-frontmatter `PreToolUse(Read|Grep|Glob)` hook (`timeout: 15`, `onFailure: "block"`, `python3 -I`) blocks `..` traversal and any read/search targeting `~/.claude/plan-state`, `$CLAUDE_PLAN_STATE_HOME`, `~/.claude/verify-state`, or ledger/log filenames (`plan-ledger.json`, `decisions-adr.jsonl`, `prompts.jsonl`, `progress-log.jsonl`, `.ledger-digest`, `.ledger.last-good.json`, `.needs-reanchor`, `.gate-retries.json`).
- **Invocation contract**: Receives **only** the path to `.verify-tmp/review.diff`, never the task or rationale (if rationale is present, it outputs `RATIONALE_LEAKED`). Note that `omitClaudeMd: true` applies to subagent invocations (requiring Claude Code `>= 2.1.271`), not top-level `--agent` main sessions.

### Headless `scripts/blind-diff-review.sh` (`modules/verification-kit/scripts/blind-diff-review.sh`)

- Builds a diff against `--base <ref>` (default `main`) or `--staged` (exiting `1` on empty diff before any model call).
- Supports `CROSS_MODEL_REVIEWER=AUTO` (prefers `codex` if installed, else `claude`), `codex`, or `claude-only`.
- Launches `codex exec --sandbox read-only -C "$work_cwd"` (isolated empty temp directory with no repo `CLAUDE.md`/`AGENTS.md` ancestry) when using Codex, or headless `claude -p ... --model sonnet --tools "" --output-format json --no-session-persistence --strict-mcp-config --bare` from an empty temporary `work_cwd` (automatically retrying once with `--setting-sources ""` in a clean temp `HOME` containing only `.credentials.json` if `--bare` hits an OAuth authentication error).
- Uses bounded execution (`REVIEW_TIMEOUT=180` seconds via `timeout`, `gtimeout`, or `perl` alarm), typed failure reporting (`ERROR: process_crash|turn_failed|empty_response`, exit `3`), and writes durable logs under `.verify-tmp/reviews/<UTC-ts>-<pid>-<reviewer>/`.

### Skills (`modules/verification/skills/`)

- **`/run-verify-gate [base_ref]`**: Read-only reporting skill (`disallowed-tools: Edit, Write, NotebookEdit`) that runs `just --summary`, `just check-fast`, `just anti-tamper BASE`, `just diff-for-review BASE`, dispatches `@agent-blind-reviewer` with `"Blind-review the diff at .verify-tmp/review.diff."`, and optionally runs `just review-blind BASE`.
- **`/verify-bootstrap`**: Read-only inspection skill that inventories existing repo configs (`justfile`, `lefthook.yml`, `ruff.toml`, `pyrightconfig.json`, `pytest.ini`, `.pre-commit-config.yaml`/`.husky/`) and instructs the human user to run `~/.claude/verification-kit/install.sh` (or `claude-harness init-repo`).

---

## 3. Project Bootstrapping (`verification-kit` & `init-repo`)

Running `claude-harness init-repo [dir]` (or `~/.claude/verification-kit/install.sh` from a repo root) installs the Tier-1 verification kit into a Python/`uv` git repository **without ever overwriting existing files**:

### Prerequisites

- Git repository root (`git rev-parse --show-toplevel`)
- `pyproject.toml` and `uv.lock`
- Installed binaries: `uv`, `just`, `ast-grep`, and `jq` (plus `lefthook` recommended for git hook activation)

### Installed Templates & Files

| Template / Source | Installed Path | Purpose |
|---|---|---|
| `justfile.template` | `justfile` | Single source of truth for `check-fast` (`typecheck lint ast-scan test-unit`), `anti-tamper`, `diff-for-review`, `review-blind`, `verify-pr`, `selftest`. |
| `lefthook.yml.template` | `lefthook.yml` | Pre-commit and pre-push git hook definitions (skipped `lefthook install` if `.pre-commit-config.yaml` or `.husky/` already exists). |
| `sgconfig.yml.template` | `sgconfig.yml` | `ast-grep` configuration pointing to `rules/`. |
| `rules.template/anti-hack.yml` | `rules/anti-hack.yml` | 5 Python anti-reward-hacking rules: `no-trivial-true-assert-py`, `no-eq-always-true-py`, `no-test-env-sniffing-py`, `no-bare-except-py`, `no-skipped-tests-py`. |
| `ruff.toml.template` | `ruff.toml` | Default Ruff config (only added if no `ruff.toml`, `.ruff.toml`, or `[tool.ruff]` exists). |
| `pyrightconfig.json.template` | `pyrightconfig.json` | Strict `basedpyright` config (writes `.basedpyright/baseline.json` if existing errors exist; only added if no pyright/basedpyright config exists). |
| `pytest.ini.template` | `pytest.ini` | Default pytest config (only added if no pytest config exists). |
| `scripts/blind-diff-review.sh` | `scripts/blind-diff-review.sh` | Headless clean-room diff reviewer (`0755`). |
| `verify-selftest.sh` | `scripts/verify-selftest.sh` | Project-level check verifying `ast-grep` anti-hack rules and global guards (`0755`). |
| `settings.json` | `.claude/settings.json` | Merged (never overwritten) `permissions.deny` and `sandbox.filesystem.denyWrite` protecting all repo verification files. |
| *(generated)* | `.claude/verification.lock` | Human-owned opt-in marker activating strict repo protection in `guard_bash.py` and `guard_files.py`. Delete to opt out. |

`init-repo` also ensures `.gitignore` contains `.verify-tmp/`, `.env`, `.env.*`, `!.env.example`, and `.claude/settings.local.json`, adds missing dev dependencies (`pytest`, `ruff`, `basedpyright`) via `uv add --dev`, and runs `just selftest` and `just check-fast` at the end.
