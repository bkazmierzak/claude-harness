# Windows Phase 0 Live-CLI Compatibility Spike Results (`PENDING_WINDOWS_EXECUTION`)

- **Status**: `PENDING_WINDOWS_EXECUTION` (Waves 1–4 proceed using the locked default assumptions below; run on native Windows to confirm or trigger the documented branching rules)
- **Target Runner**: [`scripts/windows-phase0-spike.sh`](../../scripts/windows-phase0-spike.sh)
- **Date**: `PENDING`
- **Tested Binary**: `PENDING` (native Windows `claude >= 2.1.295`)
- **Exact Version**: `PENDING`
- **Host OS**: Native Windows 10/11 under **Git Bash (MSYS2/MINGW)** + Python 3.9+
- **Companion Specs**: [`phase0-spike-results.md`](./phase0-spike-results.md), [`v0.3.0-plugin-architecture.md`](./v0.3.0-plugin-architecture.md), [`v0.3.0-risk-mitigation.md`](./v0.3.0-risk-mitigation.md)
- **Isolation**: `--setting-sources ""`, `--settings <tmp>/empty-settings.json` (and `sandbox-settings.json` for `P0-W3`), `--strict-mcp-config`, `--mcp-config <tmp>/empty-mcp.json`, `--include-hook-events`, `--output-format stream-json --verbose`, `--model haiku` (estimated total API spend across `P0-W1`–`P0-W4`: `~$0.03`; `P0-W5` and `P0-W6` require zero API spend).

---

## How to Run on Native Windows

Open **Git Bash** (Git for Windows) in the repository root with `claude >= 2.1.295` and Python 3.9+ on `PATH`:

```bash
# Full live + local benchmark spike (~$0.03 Haiku API spend)
bash scripts/windows-phase0-spike.sh

# Zero-API-spend local probes only (P0-W5 benchmark + P0-W6 -I -S -X utf8 stdlib probe)
bash scripts/windows-phase0-spike.sh --offline
```

Optional flags:
- `--keep-tmp`: preserve the temporary spike directory (`stdin` binary dumps, `stream-json` transcripts, hook logs) for inspection.
- `--model <name>`: override the default `haiku` model.
- `--iters <n>`: override the default `25` iterations per arm in `P0-W5`.

Copy the emitted `MACHINE-SCANNABLE DECISION FLAGS` block and probe details into Section 1 and Section 2 below, and update **Status** from `PENDING_WINDOWS_EXECUTION` to `VERIFIED` (or `VERIFIED_WITH_BRANCHES`).

---

## 1. Machine-Scannable Decisions Summary (Locked Default Assumptions & Branching Rules)

| Decision Flag | Status / Default Assumption | Probe | Branching Impact on Implementation |
| --- | --- | --- | --- |
| `WIN_HOOK_SHELL` | `PENDING` (default: `"git-bash"`, `BASH_VERSION` set) | `P0-W1` | **If `"git-bash"`**: keep hardened Bash `hooks.json` entrypoints using `"${BASH:-bash}"` and Bash built-in `IFS= read -r -d ''`. **If `"non-bash"`** (`cmd.exe`/PowerShell intercepts hooks): wrap hook commands in explicit Git Bash invocation or a thin cross-platform launcher. |
| `WIN_PLUGIN_ROOT_SLASH` | `PENDING` (default: `"forward"` or `"backslash"`/`"mixed"` normalized) | `P0-W1` | Confirms whether `${CLAUDE_PLUGIN_ROOT}` expands with `/` or `\`. All wrapper scripts normalize `${d//\\//}` and `_harness_platform.canonical_path()` handles both forms regardless of observed value. |
| `WIN_ONFAILURE_TIMEOUT_BLOCKS` | `PENDING` (default: `true`) | `P0-W1` | **If `true`**: keep `RM-1` Layer 3 (`"onFailure": "block"`) across all 5 security-critical `PreToolUse` hooks. **If `false`** (Windows hook timeout fails open): add an explicit wall-clock watchdog / pre-exit trap inside Python hooks before timeout expiry. |
| `WIN_STDIN_PATH_STYLE` | `PENDING` (default: `"win-forward"` or `"win-backslash"`) | `P0-W2` | Locks exact `cwd`/`file_path` style (`C:/...` vs `C:\...` vs `/c/...`) matched in `plugins/plan-engine/hooks/lib/fastpath.sh` (`_plan_norm_path`) and `_harness_platform.msys_to_win_path()`. **If unexpected format**: update `_plan_norm_path()` regexes and `_harness_platform` to match observed verbatim format. |
| `WIN_STDIN_ENCODING` | `PENDING` (default: `"utf-8"`) | `P0-W2` | **If `"utf-8"`**: `-I -X utf8` + `_harness_platform.configure_stdio()` cleanly decodes `→` and `❌` without `cp1252` `UnicodeDecodeError` `RM-1` false blocks. **If `"non-utf8"`**: detect and decode active Windows codepage / fallback with `errors="replace"` in `configure_stdio()`. |
| `WIN_ALLOW_UNSANDBOXED_FALSE_SAFE` | `PENDING` (default: `true`) | `P0-W3` | **Critical gate for D3**: **If `true`**: keep `core/hardening-profile.json` `sandbox.*` canonical on Windows (`allowUnsandboxedCommands: false` does not block Bash when sandbox is unavailable). **If `false`** (Bash gets blocked on Windows): `core/harden.py:build_hardening_profile(..., platform_name="win32")` MUST omit or adapt `sandbox.*` on `win32`. |
| `WIN_CLAUDE_ENV_FILE_WORKS` | `PENDING` (default: `true`) | `P0-W4` | **If `true`**: `session-reinject.sh` exports single-token `PLAN_ENGINE_PY`, `PLAN_ENGINE_CLI`, `PLAN_ENGINE_ACK`, `TMPDIR`, and MSYS `PATH` prepend into `$CLAUDE_ENV_FILE`. **If `false`** (or `PATH` prepend does not persist across `/compact`): fall back to `py -3` directly in `plan_engine/core.py:cli_cmd()` (already accepted by `sanctioned()`). |
| `WIN_ENV_VISIBLE_IN_HOOKS` | `PENDING` (default: `false`, matching macOS `P0-4`) | `P0-W4` | **If `false`**: `PreToolUse` hooks do not inherit `$CLAUDE_ENV_FILE` exports; keep `_shell_env()` seeding `PLAN_ENGINE_PY` / `PLAN_ENGINE_CLI` / `PLAN_ENGINE_ACK` in `plan_engine/guards.py`. **If `true`**: still keep `_shell_env()` fallback for direct unit/hook invocations outside Claude Code. |
| `WIN_D5_READ_P50_MS` | `PENDING` (expected `~15–40 ms` on Windows MSYS2; POSIX baseline `~2 ms`) | `P0-W5` | Quantifies MSYS2 `cat.exe` fork savings (`IFS= read -r -d ''` vs `$(cat)`) and `fastpath.sh` no-active-plan exit latency on Windows. **If `python -I -S -X utf8` beats Bash significantly**: reconsider pure-Python fastpath on Windows if Bash p50 exceeds budget. |
| `WIN_D5_BUDGET_MS` | `PENDING` (calibrated from `WIN_D5_READ_P50_MS` / `p95 * 1.5`, default `< 75 ms` Windows budget; POSIX remains `< 10 ms`) | `P0-W5` | Sets the evidence-backed Windows `D5` `Read|Grep|Glob` latency ceiling in documentation and CI checks without relaxing POSIX `p50 < 10 ms`. |
| `WIN_PY_IS_STDLIB_OK` | `PENDING` (default: `true`) | `P0-W6` | **If `true`**: `plan-engine` retains `-I -S -X utf8` when invoking `ledger-cli.py` (with `ctypes` and `msvcrt` available outside `site-packages`). **If `false`** (a target Windows Python distribution needs `site` for DLL paths): drop `-S` on `win32` in `fastpath.sh` / `ack-reanchor.sh` while keeping `-I -X utf8`. |

---

## 2. Detailed Probe Evidence (`P0-W1`–`P0-W6`)

### P0-W1: Hook Shell, `${CLAUDE_PLUGIN_ROOT}` Format & `onFailure: "block"`

- **Probe Setup**: Minimal `--plugin-dir` `PreToolUse(Bash)` hooks:
  1. Environment logger printing `$0`, `$BASH_VERSION`, `${CLAUDE_PLUGIN_ROOT}`, `command -v bash`, and `uname -s`.
  2. Exit `1` (`echo P0_W1_EXIT1 >&2; exit 1`, `"onFailure": "block"`).
  3. Exit `127` (`/nonexistent-p0-w1-binary-127`, `"onFailure": "block"`).
  4. Timeout `1s` (`sleep 5`, `"timeout": 1`, `"onFailure": "block"`).
- **Expected / Default Outcome**:
  - `BASH_VERSION` is populated (Git Bash), `${CLAUDE_PLUGIN_ROOT}` is present, and `leak_exit1=false`, `leak_127=false`, `leak_timeout=false`.
- **Observed Windows Output**:
  - `DOLLAR0`: `PENDING`
  - `BASH_VERSION`: `PENDING`
  - `CLAUDE_PLUGIN_ROOT`: `PENDING`
  - `CMD_BASH`: `PENDING`
  - `leak_exit1`: `PENDING` | `leak_127`: `PENDING` | `leak_timeout`: `PENDING`

### P0-W2: Raw Stdin JSON Path Style & Non-ASCII UTF-8

- **Probe Setup**: Minimal `--plugin-dir` with `SessionStart` (`startup`) and `PreToolUse(Bash|Read|Edit)` writing raw stdin bytes (`cat > ...bin`) while operating on `probe-utf8-→-❌.txt` and prompting `→` / `❌`.
- **Expected / Default Outcome**:
  - Raw stdin bytes decode cleanly as UTF-8 containing `→` (`\xe2\x86\x92`) and `❌` (`\xe2\x9d\x8c`); `cwd` and `file_path` use consistent Windows drive paths (`C:/...` or `C:\...`).
- **Observed Windows Output**:
  - `SessionStart` `cwd`: `PENDING`
  - `PreToolUse(Read)` `file_path`: `PENDING`
  - `PreToolUse(Edit)` `file_path`: `PENDING`
  - `PreToolUse(Bash)` `cwd`: `PENDING`
  - UTF-8 decode status: `PENDING`

### P0-W3: Runtime `sandbox.*` Behavior (`allowUnsandboxedCommands: false`)

- **Probe Setup**: Isolated `claude -p` with `--settings` containing:
  ```json
  {
    "sandbox": {
      "enabled": true,
      "failIfUnavailable": false,
      "allowUnsandboxedCommands": false
    }
  }
  ```
  Prompt runs `echo WIN_SANDBOX_OK > sandbox_canary.txt && echo WIN_SANDBOX_OK`.
- **Expected / Default Outcome**:
  - `sandbox_canary.txt` is created (`WIN_ALLOW_UNSANDBOXED_FALSE_SAFE=true`), confirming `hardening-profile.json` `sandbox.*` stays canonical on native Windows.
- **Observed Windows Output**:
  - `sandbox_canary.txt` created: `PENDING`
  - `stream-json` notes: `PENDING`

### P0-W4: `CLAUDE_ENV_FILE` & `TMPDIR` Propagation

- **Probe Setup**: `SessionStart` (`startup|resume|compact`) appends `export PLAN_ENGINE_PY='python'`, `export PLAN_ENGINE_CLI=...`, `export TMPDIR=...`, and an MSYS `PATH` prepend (`cygpath -u`) to `$CLAUDE_ENV_FILE`. `PreToolUse(Bash)` logs `${PLAN_ENGINE_PY:-UNSET}` and `${TMPDIR:-UNSET}` inside the hook subprocess. Turn 1 checks Bash tool visibility; Turn 2 runs `/compact`; Turn 3 (`--resume`) re-checks Bash tool visibility.
- **Expected / Default Outcome**:
  - `WIN_CLAUDE_ENV_FILE_WORKS=true` (Turn 1 and post-`/compact` Turn 3 see `PLAN_ENGINE_PY=python`, `TMPDIR`, and the prepended `PATH` entry) and `WIN_ENV_VISIBLE_IN_HOOKS=false` (hook subprocesses see `UNSET`, matching macOS `P0-4`).
- **Observed Windows Output**:
  - Turn 1 Bash output: `PENDING`
  - Turn 3 post-`/compact` Bash output: `PENDING`
  - `PreToolUse(Bash)` hook env log: `PENDING`

### P0-W5: Zero-API-Spend `Read|Grep|Glob` Fastpath Latency Benchmark

- **Probe Setup**: 25 iterations (+ 2 warmup) timed with Python `time.perf_counter_ns()` on a non-matching `Read` JSON payload across four arms:
  - `(a)` `_in=$(cat)` + `case`
  - `(b)` Bash `IFS= read -r -d '' _in || true` + `case`
  - `(c)` `plugins/plan-engine/hooks/lib/fastpath.sh` (`plan_fastpath pre-tool`, empty `plan-state`)
  - `(d)` `python -I -S -X utf8 -c "import sys; sys.stdin.read()"`
- **Baseline Reference (macOS Apple Silicon, `--offline` smoke run)**:
  - `a) $(cat) + case`: `p50=3.93ms`, `p95=5.30ms`
  - `b) read -r -d '' + case`: `p50=2.12ms`, `p95=2.86ms`
  - `c) fastpath.sh (no plan)`: `p50=2.59ms`, `p95=3.43ms`
  - `d) python -I -S -X utf8`: `p50=12.06ms`, `p95=12.42ms`
- **Observed Windows Output**:
  - `a) $(cat) + case`: `PENDING`
  - `b) read -r -d '' + case`: `PENDING`
  - `c) fastpath.sh (no plan)`: `PENDING`
  - `d) python -I -S -X utf8`: `PENDING`

### P0-W6: Zero-API-Spend Python `-I -S -X utf8` Stdlib Compatibility

- **Probe Setup**: Run `python -I -S -X utf8 -c "import ctypes, msvcrt, json, hashlib, subprocess, pathlib; print('⚠→OK')"` (zero API spend) across available Windows Python distributions (`python.org`, `uv python`, Store/conda).
- **Expected / Default Outcome**:
  - Exits `0` and prints exact UTF-8 `⚠→OK` (`WIN_PY_IS_STDLIB_OK=true`), confirming `-I -S -X utf8` works with `ctypes` (Win32 Job Objects) and `msvcrt` (file locking).
- **Observed Windows Output**:
  - `python.org` / default `PATH`: `PENDING`
  - `uv python` (if installed): `PENDING`
  - `conda` / `Store` (if installed): `PENDING`
