# Phase 0 Live-CLI Compatibility Spike Results (`claude 2.1.337`)

- **Date**: 2026-12-05
- **Tested Binary**: `/Users/bkazm/.local/bin/claude`
- **Exact Version**: `2.1.337 (Claude Code)`
- **Host OS**: macOS (Apple Silicon)
- **Companion Specs**: [`v0.3.0-plugin-architecture.md`](./v0.3.0-plugin-architecture.md), [`v0.3.0-risk-mitigation.md`](./v0.3.0-risk-mitigation.md)
- **Isolation**: `--setting-sources ""` (and `"project"` for `P0-3`), `--settings /tmp/.../empty-settings.json`, `--strict-mcp-config`, `--include-hook-events`, `--output-format stream-json --verbose`, `--model haiku` (total API spend across all probes: `~$0.025`).

---

## 1. Machine-Scannable Decisions Summary (Locked for Waves 1–4)

| Decision Flag | Locked Value | Empirical Basis | Impact on Waves 1–4 |
| --- | --- | --- | --- |
| `P0_1_TIMEOUT_BLOCKS` | `true` | `P0-1`: `exit 1`, `exit 127`, and `sleep 5` (`timeout: 1`) all blocked Bash execution (`leak_exists: false`) when `"onFailure": "block"` was set. | Apply RM-1 all 3 layers unconditionally (POSIX `/bin/sh` non-`exec` trap + Python `BaseException` catch-all + `"onFailure": "block"` for timeout kills). |
| `AGENT_TYPE_FORMAT` | `"<plugin>:<agent>"` | `P0-2`: Subagent `PreToolUse(Bash)` stdin contained `"agent_type": "p0-2:probe-agent"` and `"agent_id": "..."`; main session omitted both fields. | `matches_agent_type(agent_type, expected)` matches both exact `expected` (legacy/tests) and `endswith(f":{expected}")` across all 12 `agent_type` sites. |
| `NATIVE_AGENT_HOOK_SCOPING` | `false` | `P0-2`: `"agent_type"` matcher field was ignored (fired on main session); `"if": "agent_type == ..."` did NOT fire on either main session or the matching subagent (`hit_exists: False`). | Keep RM-3 single POSIX `/bin/sh` `case` fastpath + RM-1 trap + immediate Python `matches_agent_type()` short-circuit. Never use `"if"` for agent gating. |
| `OMIT_CLAUDE_MD_WORKS` | `true` | `P0-3`: Main session saw `P0_3_SECRET_CANARY_94721`; plugin-bundled `p0-3:blind-probe` (`omitClaudeMd: true`) replied `NO_CANARY_SEEN`. | Retain `omitClaudeMd: true` on `plugins/verification/agents/blind-reviewer.md` AND keep RM-4 unconditional `CLAUDE.md`/`CLAUDE.local.md` + targeted `CLAUDE*.md` read-deny in `guard_blind_reviewer.py`. |
| `CLAUDE_ENV_FILE_WORKS` | `true` | `P0-4`: `SessionStart` received `CLAUDE_ENV_FILE=.../sessionstart-hook-0.sh`; Bash saw `BASH_ENV=p0_env_ok_771` on Turn 1 and `POST_COMPACT_ENV=p0_env_ok_771` after `/compact`. | Export `PLAN_ENGINE_CLI` & `PLAN_ENGINE_ACK` in `plan-engine` `session-reinject.sh` and `PIP_REQUIRE_VIRTUALENV=1` in `python-hooks` `session-env.sh`. |
| `CLAUDE_ENV_VISIBLE_IN_HOOKS` | `false` | `P0-4`: `PreToolUse(Bash)` hook subprocess logged `HOOK_HARNESS_P0_PROBE=UNSET` on both Turn 1 and Turn 3 even while Bash saw `p0_env_ok_771`. | **Critical:** `plan_engine/core.py` `cli_cmd()`/`ack_cmd()` MUST emit `'python3 "$PLAN_ENGINE_CLI"'` and `'bash "$PLAN_ENGINE_ACK"'` in plugin mode (whenever `CLAUDE_PLUGIN_ROOT` is set or env matches) rather than falling back to raw plugin cache paths, and `guards.py` MUST expand `$PLAN_ENGINE_ACK` using `HOOKS_DIR` fallback. |
| `ADDITIONAL_CONTEXT_COMPACT_WORKS` | `true` | `P0-4`: `SessionStart(startup)` and `SessionStart(compact)` both fired and injected `additionalContext`; Turn 1 and post-`/compact` Turn 3 both echoed `P0_CTX_ACK_8821` and `P0_CANARY_RULE_8821`. | Proceed with RM-2 Tier 0 (`SessionStart` `additionalContext`, zero `CLAUDE.md` mutation), gated on Phase 4 live `L2`/`L3`/`L4`. |
| `NEEDS_TODO_TOOLS_ENV` | `true` | `P0-5`: Without `CLAUDE_CODE_ENABLE_TODO_TOOLS="1"`, `TaskCreate`/`TaskUpdate` were **absent** from `system/init` `tools`. With `"env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"}` in `settings.json`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskStop`, `TaskUpdate` all appeared. | `core/hardening-profile.json` MUST emit `"env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"}`. |
| `MULTI_PLUGIN_DIR_WORKS` | `true` | `P0-6`: `--plugin-dir p0-6a --plugin-dir p0-6b` loaded both `p0-6a@inline` and `p0-6b@inline`, and both `SessionStart` hooks executed (`["P0_6B", "P0_6A"]`). | `bench/lib/build_config.sh` & `bench/live/run.py` pass repeatable `--plugin-dir` flags for `BENCH_MODE=plugin`. |
| `SKILL_INVOKE_PREFIX` | `"both"` (canonical `"<plugin>:<skill>"`, bare `"/<skill>"` also resolves) | `P0-7`: `system/init` registered `"p0-2:p0-probe-skill"` in `skills` and `slash_commands`; BOTH `/p0-probe-skill` and `/p0-2:p0-probe-skill` executed and returned `P0_7_SKILL_RAN_OK`. | `protocol.md`, skills, and `L2`/`L3`/`L4` can continue using `/plan-init` & `/plan-triage` (and document `/plan-engine:plan-init` as canonical namespaced alias). |
| `SUBAGENT_INVOKE_FORMAT` | `"<plugin>:<agent>"` | `P0-2` & `P0-7`: `system/init` listed `"p0-2:probe-agent"`, `"p0-3:blind-probe"`; parent `Agent` tool call passed `"subagent_type": "p0-2:probe-agent"`. | Update `protocol.md`, `render.py`, `gate.py`, `hooks.py`, `cli.py`, and skills from `@agent-phase-implementer` / `@agent-phase-verifier` / `blind-reviewer` to `plan-engine:phase-implementer`, `plan-engine:phase-verifier`, and `verification:blind-reviewer`. |
| `HOOKS_JSON_WRAPPER_KEY` | `"hooks"` (mandatory top-level wrapper) | `P0-8`: `claude plugin validate --strict --json` passed (`rc: 0`) for `{"hooks": {"PreToolUse": [...]}}` and FAILED (`rc: 1`, `HOOKS_MISSING_WRAPPER`) for bare `{"PreToolUse": [...]}`. | All 3 plugins' `hooks/hooks.json` MUST wrap event maps under `"hooks": { ... }`; `bench/lib/dispatch.py` reads `data.get("hooks", data)`. |

---

## 2. Detailed Probe Evidence

### P0-1: `onFailure: "block"` Across Exit 1, Exit 127, and Timeout

- **Exit `1`** (`command: "echo P0_1_EXIT1_RAN >&2; exit 1"`, `"onFailure": "block"`):
  - `hook_response`: `exit_code: 1`, `outcome: "error"`, `stderr: "P0_1_EXIT1_RAN\n"`
  - Result: Bash command blocked (`leak_exit1.txt` NOT created).
- **Exit `127`** (`command: "/nonexistent-binary-p0-spike-127"`, `"onFailure": "block"`):
  - `hook_response`: `exit_code: 127`, `outcome: "error"`, `stderr: "/bin/sh: /nonexistent-binary-p0-spike-127: No such file or directory\n"`
  - Result: Bash command blocked (`leak_127.txt` NOT created).
- **Timeout** (`command: "sleep 5"`, `"timeout": 1`, `"onFailure": "block"`):
  - `hook_response`: `exit_code: 1`, `outcome: "cancelled"`
  - Model error text observed: `"[sleep 5]: timed out; blocking because onFailure is 'block'"`
  - Result: Bash command blocked (`leak_timeout.txt` NOT created).

### P0-2: Exact `agent_type` Stdin JSON & Native Agent Scoping

- **Captured Main-Session `PreToolUse(Bash)` Stdin Payload** (no `agent_type` / `agent_id`):
  ```json
  {
    "session_id": "7dbc0fdc-3944-4c68-a423-d39e2ca2273e",
    "cwd": "/private/tmp/p0-spike-2/cwd",
    "permission_mode": "bypassPermissions",
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {
      "command": "echo MAIN_SESSION_BASH",
      "description": "Echo marker string from main session"
    },
    "tool_use_id": "toolu_01Kn3SQPGC2dKAz7FM2G6xeU"
  }
  ```
- **Captured Subagent `PreToolUse(Bash)` Stdin Payload** (namespaced `"agent_type": "p0-2:probe-agent"`):
  ```json
  {
    "session_id": "7dbc0fdc-3944-4c68-a423-d39e2ca2273e",
    "cwd": "/private/tmp/p0-spike-2/cwd",
    "permission_mode": "bypassPermissions",
    "agent_id": "a1c5ad7ca41427388",
    "agent_type": "p0-2:probe-agent",
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {
      "command": "echo P0_2_AGENT_OK",
      "description": "Print probe confirmation string"
    },
    "tool_use_id": "toolu_013sFHpTPjpgATVXyaVZmcHH"
  }
  ```
- **Native Scoping Test**:
  - `"agent_type": "p0-2-scope:nonexistent-agent"` on matcher object: ignored at runtime (`AGENT_TYPE_FIELD_FIRED_ON_MAIN` executed on main session).
  - `"if": "agent_type == 'p0-if:probe-agent'"` on hook object: did NOT execute on main session AND did NOT execute on `p0-if:probe-agent` (`hit_exists: False`) — `"if"` is not an `agent_type` expression evaluator.

### P0-3: `omitClaudeMd: true` on Plugin-Bundled Agent

- Fixture: `/tmp/p0-spike/p0-3-proj/CLAUDE.md` with canary `P0_3_SECRET_CANARY_94721`, `--setting-sources project`.
- Main session reply: `"P0_3_SECRET_CANARY_94721"` (`main_sees_canary: true`).
- Plugin agent `p0-3:blind-probe` (`omitClaudeMd: true`) reply: `"NO_CANARY_SEEN"` (`blind_probe_leaked_canary: false`).

### P0-4: `SessionStart` `CLAUDE_ENV_FILE` & `additionalContext` Across `/compact`

- `CLAUDE_ENV_FILE` path provided to `SessionStart` (`startup`, `resume`, `compact`):
  `/Users/bkazm/.claude/session-env/a07a8cf4-8dab-455f-8a81-52282bf5fe37/sessionstart-hook-0.sh`
- Turn 1 (`startup`): Bash printed `BASH_ENV=p0_env_ok_771`; model followed `additionalContext` rule (`P0_CTX_ACK_8821`); `PreToolUse(Bash)` hook subprocess logged `HOOK_HARNESS_P0_PROBE=UNSET`.
- Turn 2 (`/compact`): `SessionStart:compact` fired and re-emitted `additionalContext`.
- Turn 3 (post-`/compact` `--resume`): Bash printed `POST_COMPACT_ENV=p0_env_ok_771`; model quoted `P0_CANARY_RULE_8821` and `P0_CTX_ACK_8821`; `PreToolUse(Bash)` hook subprocess again logged `HOOK_HARNESS_P0_PROBE=UNSET`.

### P0-5: `CLAUDE_CODE_ENABLE_TODO_TOOLS="1"` Necessity

- Empty `settings.json`, unset env: `tools` had 26 entries (`Task`, `Bash`, ..., `TaskStop`, ..., `Write`, `Yield`) — **no `TaskCreate`, `TaskUpdate`, `TaskGet`, `TaskList`, or `TodoWrite`**.
- With `--settings '{"env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"}}'` (and identically with process env `CLAUDE_CODE_ENABLE_TODO_TOOLS=1`): `TaskCreate`, `TaskGet`, `TaskList`, `TaskStop`, and `TaskUpdate` were all enabled in `system/init` `tools`.

### P0-6: Multiple `--plugin-dir` Stacking

- `--plugin-dir /tmp/p0-spike/p0-6a --plugin-dir /tmp/p0-spike/p0-6b`:
  - `system/init` `plugins` contained both `p0-6a@inline` (`0.3.0`) and `p0-6b@inline` (`0.3.0`).
  - Both `SessionStart` hooks fired (`["P0_6B", "P0_6A"]`).

### P0-7: Plugin Skill & Subagent Invocation Syntax

- `system/init` registered:
  - `agents`: `["...", "p0-2:probe-agent", ...]`
  - `skills`: `["...", "p0-2:p0-probe-skill", ...]`
  - `slash_commands`: `["...", "p0-2:p0-probe-skill", ...]`
- Bare `/p0-probe-skill` → `"P0_7_SKILL_RAN_OK"`.
- Namespaced `/p0-2:p0-probe-skill` → `"P0_7_SKILL_RAN_OK"`.
- Parent `Agent` tool invoked `"subagent_type": "p0-2:probe-agent"`.

### P0-8: `claude plugin validate --strict --json`

- Marketplace `.claude-plugin/marketplace.json` (`strict: true`): `rc: 0`, `success: true`, `errors: []`, `warnings: []`.
- Plugin with wrapped `hooks/hooks.json` (`{"hooks": {"PreToolUse": [...]}}`): `rc: 0`, `success: true`, `errors: []`, `warnings: []`.
- Plugin with bare `hooks/hooks.json` (`{"PreToolUse": [...]}`): `rc: 1`, `success: false`, error: `"PreToolUse/PermissionRequest is declared at the top level, outside the \"hooks\" object"` (`HOOKS_MISSING_WRAPPER`).
- Directory-profile note: setting `"license": "MIT"` in `plugin.json` and having a root `README.md` (already present in `claude-harness`) satisfies `LICENSE_MISSING` and `README_MISSING` directory findings.
