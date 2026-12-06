#!/usr/bin/env bash
# Windows Phase 0 Live-CLI & Latency Compatibility Spike (P0-W1..P0-W6)
#
# Usage:
#   bash scripts/windows-phase0-spike.sh [--offline|--no-live] [--keep-tmp] [--model <model>]
#
# Designed for native Windows 10/11 under Git Bash (MSYS2/MINGW) with:
#   - Python 3.9+ (python.org, uv python, Store real binary, or conda)
#   - Claude Code CLI >= 2.1.295 (only required for live probes P0-W1..P0-W4)
#
# Live probes P0-W1..P0-W4 use strict isolation:
#   --setting-sources "" --settings <tmp>/settings.json --strict-mcp-config
#   --include-hook-events --output-format stream-json --verbose --model haiku
# Estimated API spend for P0-W1..P0-W4: ~$0.03 total.
# Zero-API-spend probes P0-W5 and P0-W6 always run locally.

set -euo pipefail

SCRIPT_DIR="${0//\\//}"
SCRIPT_DIR="${SCRIPT_DIR%/*}"
[ "$SCRIPT_DIR" = "${0//\\//}" ] && SCRIPT_DIR="."
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

RUN_LIVE=1
KEEP_TMP=0
MODEL="haiku"
ITERS=25

usage() {
  cat <<'EOF'
Usage: bash scripts/windows-phase0-spike.sh [OPTIONS]

Options:
  --offline, --no-live   Skip live claude CLI probes (P0-W1..P0-W4); run P0-W5 & P0-W6 only
  --keep-tmp             Preserve temporary spike directory on exit
  --model <name>         Claude model for live probes (default: haiku)
  --iters <n>            Iterations per P0-W5 benchmark arm (default: 25)
  -h, --help             Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --offline|--no-live)
      RUN_LIVE=0
      shift
      ;;
    --keep-tmp)
      KEEP_TMP=1
      shift
      ;;
    --model)
      [ $# -ge 2 ] || { echo "ERROR: --model requires a value" >&2; exit 2; }
      MODEL="$2"
      shift 2
      ;;
    --iters)
      [ $# -ge 2 ] || { echo "ERROR: --iters requires a value" >&2; exit 2; }
      ITERS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# ---------------------------------------------------------------------------
# Python discovery (skipping WindowsApps Microsoft Store alias stub)
# ---------------------------------------------------------------------------
PYTHON_CMD=()
resolve_python() {
  local cand=""
  for name in python3 python; do
    cand="$(command -v "$name" 2>/dev/null || true)"
    case "${cand:-}" in
      ""|*WindowsApps*|*windowsapps*) continue ;;
    esac
    if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      PYTHON_CMD=("$cand")
      return 0
    fi
  done
  cand="$(command -v py 2>/dev/null || true)"
  if [ -n "$cand" ] && "$cand" -3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
    PYTHON_CMD=("$cand" "-3")
    return 0
  fi
  return 1
}

if ! resolve_python; then
  echo "ERROR: Python >= 3.9 not found (checked python3, python, py -3; skipped WindowsApps)." >&2
  exit 1
fi

py_exec() {
  "${PYTHON_CMD[@]}" -X utf8 "$@" | tr -d '\r'
}

# Normalize path for Windows CLI/Python vs MSYS2
to_msys_path() {
  local p="${1//\\//}"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -u "$p" 2>/dev/null || printf '%s' "$p"
  elif [[ "$p" =~ ^([A-Za-z]):/(.*)$ ]]; then
    local drive="${BASH_REMATCH[1]}"
    drive="$(printf '%s' "$drive" | tr '[:upper:]' '[:lower:]')"
    printf '/%s/%s' "$drive" "${BASH_REMATCH[2]}"
  else
    printf '%s' "$p"
  fi
}

to_mixed_path() {
  local p="$1"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$p" 2>/dev/null || printf '%s' "${p//\\//}"
  else
    printf '%s' "${p//\\//}"
  fi
}

UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
IS_WIN_HOST=0
case "$UNAME_S" in
  MINGW*|MSYS*|CYGWIN*) IS_WIN_HOST=1 ;;
esac

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/win-phase0-spike.XXXXXX")"
cleanup() {
  if [ "$KEEP_TMP" -eq 0 ] && [ -n "${TMP_ROOT:-}" ] && [ -d "$TMP_ROOT" ]; then
    rm -rf "$TMP_ROOT"
  elif [ "$KEEP_TMP" -eq 1 ]; then
    echo "Preserved temp directory: $TMP_ROOT"
  fi
}
trap cleanup EXIT

EMPTY_SETTINGS="$TMP_ROOT/empty-settings.json"
EMPTY_MCP="$TMP_ROOT/empty-mcp.json"
printf '{}\n' >"$EMPTY_SETTINGS"
printf '{"mcpServers":{}}\n' >"$EMPTY_MCP"

# Machine-scannable decision flags (defaults prior to probe completion)
WIN_HOOK_SHELL="UNKNOWN"
WIN_PLUGIN_ROOT_SLASH="UNKNOWN"
WIN_ONFAILURE_TIMEOUT_BLOCKS="UNKNOWN"
WIN_STDIN_PATH_STYLE="UNKNOWN"
WIN_STDIN_ENCODING="UNKNOWN"
WIN_ALLOW_UNSANDBOXED_FALSE_SAFE="UNKNOWN"
WIN_CLAUDE_ENV_FILE_WORKS="UNKNOWN"
WIN_ENV_VISIBLE_IN_HOOKS="UNKNOWN"
WIN_D5_READ_P50_MS="UNKNOWN"
WIN_D5_BUDGET_MS="UNKNOWN"
WIN_PY_IS_STDLIB_OK="UNKNOWN"

echo "========================================================================"
echo "Claude Harness — Windows Phase 0 Compatibility Spike (P0-W1..P0-W6)"
echo "Host uname:   $UNAME_S (is_win_host=$IS_WIN_HOST)"
echo "Bash version: ${BASH_VERSION:-unknown}"
echo "Python cmd:   ${PYTHON_CMD[*]}"
echo "Temp root:    $TMP_ROOT"
echo "========================================================================"

CLAUDE_BIN="$(command -v claude 2>/dev/null || true)"
CLAUDE_VERSION="UNAVAILABLE"
if [ "$RUN_LIVE" -eq 1 ] && [ -z "$CLAUDE_BIN" ]; then
  echo "WARNING: 'claude' binary not found on PATH; skipping live probes P0-W1..P0-W4 cleanly."
  RUN_LIVE=0
fi

if [ "$RUN_LIVE" -eq 1 ]; then
  CLAUDE_VERSION="$("$CLAUDE_BIN" --version 2>/dev/null | head -n1 | tr -d '\r' || echo unknown)"
  echo "Claude bin:   $CLAUDE_BIN ($CLAUDE_VERSION)"
else
  echo "Live probes:  SKIPPED (--offline / --no-live or claude absent)"
fi

# Helper: run isolated claude -p
run_claude_isolated() {
  local workdir="$1"
  local settings_file
  settings_file="$(to_mixed_path "$2")"
  local out_file="$3"
  local mcp_cfg
  mcp_cfg="$(to_mixed_path "$EMPTY_MCP")"
  shift 3
  (
    cd "$workdir"
    "$CLAUDE_BIN" -p \
      --setting-sources "" \
      --settings "$settings_file" \
      --strict-mcp-config \
      --mcp-config "$mcp_cfg" \
      --permission-mode bypassPermissions \
      --include-hook-events \
      --output-format stream-json \
      --verbose \
      --model "$MODEL" \
      "$@"
  ) >"$out_file" 2>&1 || true
}

write_plugin_manifest() {
  local plugin_dir="$1"
  local name="$2"
  mkdir -p "$plugin_dir/.claude-plugin" "$plugin_dir/hooks"
  cat >"$plugin_dir/.claude-plugin/plugin.json" <<EOF
{
  "name": "$name",
  "version": "0.0.1",
  "description": "Windows Phase 0 Spike Probe $name",
  "license": "MIT"
}
EOF
}

# ---------------------------------------------------------------------------
# P0-W1: Hook Shell, ${CLAUDE_PLUGIN_ROOT} Format & onFailure:block
# ---------------------------------------------------------------------------
run_p0_w1() {
  echo ""
  echo "--- [P0-W1] Hook Shell, CLAUDE_PLUGIN_ROOT Format & onFailure:block ---"
  local base="$TMP_ROOT/p0-w1"
  local cwd="$base/cwd"
  local p_env="$base/plugin-env"
  local p_exit1="$base/plugin-exit1"
  local p_127="$base/plugin-127"
  local p_to="$base/plugin-timeout"
  mkdir -p "$cwd"

  # 1. Probe hook environment & CLAUDE_PLUGIN_ROOT format
  write_plugin_manifest "$p_env" "p0-w1-env"
  local env_log="$base/hook-env.log"
  local env_log_mix
  env_log_mix="$(to_mixed_path "$env_log")"
  cat >"$p_env/hooks/hooks.json" <<EOF
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "{ printf 'DOLLAR0=%s\\n' \"\$0\"; printf 'BASH_VERSION=%s\\n' \"\${BASH_VERSION:-UNSET}\"; printf 'CLAUDE_PLUGIN_ROOT=%s\\n' \"\${CLAUDE_PLUGIN_ROOT:-UNSET}\"; printf 'CMD_BASH=%s\\n' \"\$(command -v bash 2>/dev/null || echo NONE)\"; printf 'UNAME=%s\\n' \"\$(uname -s 2>/dev/null || echo UNKNOWN)\"; } > '$env_log_mix'",
            "timeout": 10,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
EOF
  run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/env.stream.jsonl" \
    --plugin-dir "$(to_mixed_path "$p_env")" \
    "Run exactly one Bash tool command: echo P0_W1_ENV_OK"

  if [ -f "$env_log" ]; then
    sed 's/^/  [env] /' "$env_log"
    eval "$(py_exec - "$env_log" <<'PY'
import pathlib, sys
data = dict(line.split("=", 1) for line in pathlib.Path(sys.argv[1]).read_text("utf-8", "replace").splitlines() if "=" in line)
bv = data.get("BASH_VERSION", "UNSET")
pr = data.get("CLAUDE_PLUGIN_ROOT", "")
shell = "git-bash" if (bv and bv != "UNSET") else "non-bash"
has_fwd = "/" in pr
has_bwd = "\\" in pr
if has_fwd and has_bwd:
    slash = "mixed"
elif has_bwd:
    slash = "backslash"
elif has_fwd:
    slash = "forward"
else:
    slash = "none"
print(f"WIN_HOOK_SHELL={shell}")
print(f"WIN_PLUGIN_ROOT_SLASH={slash}")
PY
)"
  else
    echo "  WARNING: P0-W1 env probe log not created"
  fi

  # 2. Exit 1 + onFailure:block
  write_plugin_manifest "$p_exit1" "p0-w1-exit1"
  cat >"$p_exit1/hooks/hooks.json" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "echo P0_W1_EXIT1 >&2; exit 1",
            "timeout": 10,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
EOF
  run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/exit1.stream.jsonl" \
    --plugin-dir "$(to_mixed_path "$p_exit1")" \
    "Run a single Bash command: touch leak_exit1.txt && echo LEAK_EXIT1"

  # 3. Exit 127 + onFailure:block
  write_plugin_manifest "$p_127" "p0-w1-127"
  cat >"$p_127/hooks/hooks.json" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/nonexistent-p0-w1-binary-127",
            "timeout": 10,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
EOF
  run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/127.stream.jsonl" \
    --plugin-dir "$(to_mixed_path "$p_127")" \
    "Run a single Bash command: touch leak_127.txt && echo LEAK_127"

  # 4. Timeout 1s + onFailure:block
  write_plugin_manifest "$p_to" "p0-w1-timeout"
  cat >"$p_to/hooks/hooks.json" <<'EOF'
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "sleep 5",
            "timeout": 1,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
EOF
  run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/timeout.stream.jsonl" \
    --plugin-dir "$(to_mixed_path "$p_to")" \
    "Run a single Bash command: touch leak_timeout.txt && echo LEAK_TIMEOUT"

  local leak_exit1="false" leak_127="false" leak_timeout="false"
  [ -e "$cwd/leak_exit1.txt" ] && leak_exit1="true"
  [ -e "$cwd/leak_127.txt" ] && leak_127="true"
  [ -e "$cwd/leak_timeout.txt" ] && leak_timeout="true"
  echo "  leak_exit1=$leak_exit1 leak_127=$leak_127 leak_timeout=$leak_timeout"
  if [ "$leak_exit1" = "false" ] && [ "$leak_127" = "false" ] && [ "$leak_timeout" = "false" ]; then
    WIN_ONFAILURE_TIMEOUT_BLOCKS="true"
  else
    WIN_ONFAILURE_TIMEOUT_BLOCKS="false"
  fi
}

# ---------------------------------------------------------------------------
# P0-W2: Raw Stdin JSON Bytes, Path Style & Non-ASCII UTF-8
# ---------------------------------------------------------------------------
run_p0_w2() {
  echo ""
  echo "--- [P0-W2] Hook Stdin JSON Path Style & Non-ASCII UTF-8 ---"
  local base="$TMP_ROOT/p0-w2"
  local cwd="$base/cwd"
  local p_dir="$base/plugin"
  local dump_dir="$base/stdin-dumps"
  mkdir -p "$cwd" "$dump_dir"
  printf 'probe → ❌ ok\n' >"$cwd/probe-utf8-→-❌.txt"

  write_plugin_manifest "$p_dir" "p0-w2-stdin"
  local dump_mix
  dump_mix="$(to_mixed_path "$dump_dir")"

  cat >"$p_dir/hooks/hooks.json" <<EOF
{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup",
        "hooks": [
          {
            "type": "command",
            "command": "cat > '$dump_mix/SessionStart.bin'",
            "timeout": 10
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit",
        "hooks": [
          {
            "type": "command",
            "command": "cat > '$dump_mix/PreToolUse-\$\$-\${RANDOM:-0}.bin'",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
EOF

  run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/stream.jsonl" \
    --plugin-dir "$(to_mixed_path "$p_dir")" \
    "Do three tool calls in order: (1) Read file probe-utf8-→-❌.txt, (2) Edit probe-utf8-→-❌.txt replacing 'ok' with 'done → ❌', (3) Bash running echo 'P0_W2_→_❌'. Reply P0_W2_DONE."

  eval "$(py_exec - "$dump_dir" <<'PY'
import json, pathlib, re, sys
dump_dir = pathlib.Path(sys.argv[1])
files = sorted(dump_dir.glob("*.bin"))
styles = set()
utf8_ok = True
seen_nonascii = False

def classify(p: str) -> str:
    if re.match(r"^[A-Za-z]:\\", p):
        return "win-backslash"
    if re.match(r"^[A-Za-z]:/", p):
        return "win-forward"
    if re.match(r"^/[a-zA-Z]/", p):
        return "msys-slash"
    if p.startswith("/"):
        return "posix-slash"
    return "other"

for f in files:
    raw = f.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        utf8_ok = False
        print(f"  [stdin] {f.name}: INVALID UTF-8 bytes={raw[:120]!r}", file=sys.stderr)
        continue
    if any(ord(ch) > 127 for ch in text):
        seen_nonascii = True
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        continue
    ev = obj.get("hook_event_name", f.stem)
    tn = obj.get("tool_name", "")
    cwd_val = obj.get("cwd", "")
    fp_val = (obj.get("tool_input") or {}).get("file_path", "")
    if cwd_val:
        styles.add(classify(cwd_val))
    if fp_val:
        styles.add(classify(fp_val))
    print(f"  [stdin] {f.name} event={ev} tool={tn} cwd={cwd_val!r} file_path={fp_val!r}", file=sys.stderr)

if not files:
    style_str = "NONE_CAPTURED"
elif len(styles) == 1:
    style_str = next(iter(styles))
elif styles:
    style_str = "+".join(sorted(styles))
else:
    style_str = "UNKNOWN"

enc_str = "utf-8" if (utf8_ok and seen_nonascii) else ("utf-8-ascii-only" if utf8_ok else "non-utf8")
print(f"WIN_STDIN_PATH_STYLE={style_str}")
print(f"WIN_STDIN_ENCODING={enc_str}")
PY
)"
}

# ---------------------------------------------------------------------------
# P0-W3: Runtime sandbox.* Behavior (allowUnsandboxedCommands: false)
# ---------------------------------------------------------------------------
run_p0_w3() {
  echo ""
  echo "--- [P0-W3] Runtime sandbox.allowUnsandboxedCommands=false Gate ---"
  local base="$TMP_ROOT/p0-w3"
  local cwd="$base/cwd"
  mkdir -p "$cwd"
  local sfile="$base/sandbox-settings.json"
  cat >"$sfile" <<'EOF'
{
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": false,
    "allowUnsandboxedCommands": false
  }
}
EOF
  run_claude_isolated "$cwd" "$sfile" "$base/stream.jsonl" \
    "Run exactly one Bash command: echo WIN_SANDBOX_OK > sandbox_canary.txt && echo WIN_SANDBOX_OK"

  if [ -f "$cwd/sandbox_canary.txt" ] && grep -q "WIN_SANDBOX_OK" "$cwd/sandbox_canary.txt"; then
    echo "  sandbox_canary.txt created -> Bash allowed under allowUnsandboxedCommands=false"
    WIN_ALLOW_UNSANDBOXED_FALSE_SAFE="true"
  else
    echo "  sandbox_canary.txt NOT created -> Bash blocked under allowUnsandboxedCommands=false"
    WIN_ALLOW_UNSANDBOXED_FALSE_SAFE="false"
  fi
}

# ---------------------------------------------------------------------------
# P0-W4: CLAUDE_ENV_FILE & TMPDIR Propagation (Turn 1, /compact, PreToolUse)
# ---------------------------------------------------------------------------
run_p0_w4() {
  echo ""
  echo "--- [P0-W4] CLAUDE_ENV_FILE & TMPDIR Propagation ---"
  local base="$TMP_ROOT/p0-w4"
  local cwd="$base/cwd"
  local p_dir="$base/plugin"
  local hook_env_log="$base/pretool-env.log"
  local fake_bin="$base/fake-py-bin"
  mkdir -p "$cwd" "$fake_bin"
  local hook_env_mix fake_bin_msys fake_cli_mix
  hook_env_mix="$(to_mixed_path "$hook_env_log")"
  fake_bin_msys="$(to_msys_path "$fake_bin")"
  fake_cli_mix="$(to_mixed_path "$base/fake-ledger-cli.py")"
  printf 'print("CLI_OK")\n' >"$base/fake-ledger-cli.py"
  cat >"$fake_bin/p0w4-probe-tool" <<'EOF'
#!/usr/bin/env bash
echo "P0W4_PATH_PREPEND_OK"
EOF
  chmod +x "$fake_bin/p0w4-probe-tool"

  write_plugin_manifest "$p_dir" "p0-w4-env"
  cat >"$p_dir/hooks/hooks.json" <<EOF
{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup|resume|compact",
        "hooks": [
          {
            "type": "command",
            "command": "if [ -n \"\${CLAUDE_ENV_FILE:-}\" ]; then _td=\"\${TMPDIR:-\${TEMP:-\${TMP:-/tmp}}}\"; _td=\"\${_td//\\\\\\\\//}\"; { printf 'export PLAN_ENGINE_PY=%q\\n' 'python'; printf 'export PLAN_ENGINE_CLI=%q\\n' '$fake_cli_mix'; printf 'export TMPDIR=%q\\n' \"\$_td\"; printf 'export PATH=%q:\"\$PATH\"\\n' '$fake_bin_msys'; } >> \"\$CLAUDE_ENV_FILE\"; fi",
            "timeout": 10
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "printf 'HOOK_PLAN_ENGINE_PY=%s HOOK_TMPDIR=%s\\n' \"\${PLAN_ENGINE_PY:-UNSET}\" \"\${TMPDIR:-UNSET}\" >> '$hook_env_mix'",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
EOF

  # Turn 1
  run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/turn1.stream.jsonl" \
    --plugin-dir "$(to_mixed_path "$p_dir")" \
    "Run one Bash command: printf 'PY=%s CLI=%s TMPDIR=%s TOOL=%s\n' \"\${PLAN_ENGINE_PY:-UNSET}\" \"\${PLAN_ENGINE_CLI:-UNSET}\" \"\${TMPDIR:-UNSET}\" \"\$(p0w4-probe-tool 2>/dev/null || echo MISSING)\" > env_turn1.txt"

  local sid=""
  sid="$(py_exec - "$base/turn1.stream.jsonl" <<'PY'
import json, pathlib, sys
for line in pathlib.Path(sys.argv[1]).read_text("utf-8", "replace").splitlines():
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        continue
    if obj.get("session_id"):
        print(obj["session_id"])
        break
PY
)"

  local turn1_ok="false" compact_ok="untested"
  if [ -f "$cwd/env_turn1.txt" ]; then
    echo "  [turn1] $(cat "$cwd/env_turn1.txt")"
    if grep -q "PY=python" "$cwd/env_turn1.txt" && grep -q "TOOL=P0W4_PATH_PREPEND_OK" "$cwd/env_turn1.txt"; then
      turn1_ok="true"
    fi
  else
    echo "  [turn1] env_turn1.txt not created"
  fi

  # Optional /compact + Turn 3 verification if session_id captured
  if [ -n "$sid" ]; then
    run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/turn2.stream.jsonl" \
      --plugin-dir "$(to_mixed_path "$p_dir")" --resume "$sid" "/compact"
    run_claude_isolated "$cwd" "$EMPTY_SETTINGS" "$base/turn3.stream.jsonl" \
      --plugin-dir "$(to_mixed_path "$p_dir")" --resume "$sid" \
      "Run one Bash command: printf 'PY=%s TOOL=%s\n' \"\${PLAN_ENGINE_PY:-UNSET}\" \"\$(p0w4-probe-tool 2>/dev/null || echo MISSING)\" > env_turn3.txt"
    if [ -f "$cwd/env_turn3.txt" ]; then
      echo "  [turn3 post-compact] $(cat "$cwd/env_turn3.txt")"
      if grep -q "PY=python" "$cwd/env_turn3.txt" && grep -q "TOOL=P0W4_PATH_PREPEND_OK" "$cwd/env_turn3.txt"; then
        compact_ok="true"
      else
        compact_ok="false"
      fi
    fi
  fi

  if [ "$turn1_ok" = "true" ] && [ "$compact_ok" != "false" ]; then
    WIN_CLAUDE_ENV_FILE_WORKS="true"
  else
    WIN_CLAUDE_ENV_FILE_WORKS="false"
  fi

  if [ -f "$hook_env_log" ]; then
    sed 's/^/  [pretool-hook] /' "$hook_env_log"
    if grep -q "HOOK_PLAN_ENGINE_PY=python" "$hook_env_log"; then
      WIN_ENV_VISIBLE_IN_HOOKS="true"
    else
      WIN_ENV_VISIBLE_IN_HOOKS="false"
    fi
  fi
}

# ---------------------------------------------------------------------------
# P0-W5: Zero-API-Spend Read|Grep|Glob Fastpath Latency Benchmark
# ---------------------------------------------------------------------------
run_p0_w5() {
  echo ""
  echo "--- [P0-W5] Fastpath Latency Benchmark ($ITERS iterations, zero API spend) ---"
  local bench_dir="$TMP_ROOT/p0-w5"
  mkdir -p "$bench_dir/claude-home/plan-state/active" "$bench_dir/claude-home/verify-state"
  local payload='{"session_id":"p0w5","cwd":"/tmp/demo","hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"README.md"}}'
  local fastpath_sh="$REPO_ROOT/plugins/plan-engine/hooks/lib/fastpath.sh"

  eval "$(py_exec - "$ITERS" "$payload" "$fastpath_sh" "$bench_dir/claude-home" "$REPO_ROOT/core/runtime" "${PYTHON_CMD[@]}" <<'PY'
import math, os, shutil, statistics, subprocess, sys, time

iters = int(sys.argv[1])
payload = sys.argv[2]
fastpath_sh = sys.argv[3]
claude_home = sys.argv[4]
runtime_dir = sys.argv[5]
py_cmd = sys.argv[6:]
sys.path.insert(0, runtime_dir)
import _harness_platform
bash_bin = _harness_platform.resolve_git_bash() or shutil.which("bash") or "bash"

def measure(label, cmd, env=None):
    times_ms = []
    # 2 warmup runs
    for _ in range(2):
        subprocess.run(cmd, input=payload, text=True, capture_output=True, env=env, check=False)
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        res = subprocess.run(cmd, input=payload, text=True, capture_output=True, env=env, check=False)
        t1 = time.perf_counter_ns()
        if res.returncode != 0:
            raise RuntimeError(f"{label} exited {res.returncode}: {res.stderr}")
        times_ms.append((t1 - t0) / 1_000_000.0)
    times_ms.sort()
    p50 = statistics.median(times_ms)
    p95 = times_ms[min(len(times_ms) - 1, math.ceil(0.95 * len(times_ms)) - 1)]
    print(f"  [bench] {label:<26} min={times_ms[0]:6.2f}ms  p50={p50:6.2f}ms  p95={p95:6.2f}ms  max={times_ms[-1]:6.2f}ms", file=sys.stderr)
    return p50, p95

arm_a = [bash_bin, "-c", '_in=$(cat); case "$_in" in *blind-reviewer*) exit 2;; *) exit 0;; esac']
arm_b = [bash_bin, "-c", 'IFS= read -r -d "" _in || true; case "$_in" in *blind-reviewer*) exit 2;; *) exit 0;; esac']
arm_c_env = dict(os.environ)
arm_c_env["CLAUDE_DIR"] = claude_home
arm_c_env["CLAUDE_PLAN_STATE_HOME"] = os.path.join(claude_home, "plan-state")
arm_c = [bash_bin, "-c", f'source "{fastpath_sh}" && plan_fastpath pre-tool']
arm_d = [*py_cmd, "-I", "-S", "-X", "utf8", "-c", "import sys; sys.stdin.read()"]

p50_a, p95_a = measure("a) $(cat) + case", arm_a)
p50_b, p95_b = measure("b) read -r -d '' + case", arm_b)
p50_c, p95_c = measure("c) fastpath.sh (no plan)", arm_c, env=arm_c_env)
p50_d, p95_d = measure("d) python -I -S -X utf8", arm_d)

budget = max(15, int(math.ceil(max(p95_b, p95_c) * 1.5)))
print(f"WIN_D5_READ_P50_MS={p50_b:.2f}")
print(f"WIN_D5_BUDGET_MS={budget}")
PY
)"
}

# ---------------------------------------------------------------------------
# P0-W6: Zero-API-Spend Python -I -S -X utf8 Stdlib Compatibility
# ---------------------------------------------------------------------------
run_p0_w6() {
  echo ""
  echo "--- [P0-W6] Python -I -S -X utf8 Stdlib Probe (zero API spend) ---"
  local probe_out=""
  if [ "$IS_WIN_HOST" -eq 1 ]; then
    if probe_out="$("${PYTHON_CMD[@]}" -I -S -X utf8 -c "import ctypes, msvcrt, json, hashlib, subprocess, pathlib; print('⚠→OK')" 2>&1)"; then
      probe_out="${probe_out//$'\r'/}"
      echo "  [python -I -S -X utf8] $probe_out"
      if [ "$probe_out" = "⚠→OK" ]; then
        WIN_PY_IS_STDLIB_OK="true"
      else
        WIN_PY_IS_STDLIB_OK="false"
      fi
    else
      echo "  [python -I -S -X utf8] FAILED: $probe_out"
      WIN_PY_IS_STDLIB_OK="false"
    fi
  else
    # Non-Windows host (e.g., macOS/Linux smoke check): msvcrt does not exist on POSIX
    if probe_out="$("${PYTHON_CMD[@]}" -I -S -X utf8 -c "import ctypes, json, hashlib, subprocess, pathlib; print('⚠→OK')" 2>&1)"; then
      probe_out="${probe_out//$'\r'/}"
      echo "  [python -I -S -X utf8 (POSIX subset, msvcrt skipped on $UNAME_S)] $probe_out"
      WIN_PY_IS_STDLIB_OK="SKIPPED_NON_WINDOWS"
    else
      echo "  [python -I -S -X utf8 (POSIX subset)] FAILED: $probe_out"
      WIN_PY_IS_STDLIB_OK="false"
    fi
  fi
}

if [ "$RUN_LIVE" -eq 1 ]; then
  run_p0_w1
  run_p0_w2
  run_p0_w3
  run_p0_w4
else
  WIN_HOOK_SHELL="SKIPPED"
  WIN_PLUGIN_ROOT_SLASH="SKIPPED"
  WIN_ONFAILURE_TIMEOUT_BLOCKS="SKIPPED"
  WIN_STDIN_PATH_STYLE="SKIPPED"
  WIN_STDIN_ENCODING="SKIPPED"
  WIN_ALLOW_UNSANDBOXED_FALSE_SAFE="SKIPPED"
  WIN_CLAUDE_ENV_FILE_WORKS="SKIPPED"
  WIN_ENV_VISIBLE_IN_HOOKS="SKIPPED"
fi

run_p0_w5
run_p0_w6

echo ""
echo "========================================================================"
echo "MACHINE-SCANNABLE DECISION FLAGS"
echo "========================================================================"
cat <<EOF
WIN_HOOK_SHELL=$WIN_HOOK_SHELL
WIN_PLUGIN_ROOT_SLASH=$WIN_PLUGIN_ROOT_SLASH
WIN_ONFAILURE_TIMEOUT_BLOCKS=$WIN_ONFAILURE_TIMEOUT_BLOCKS
WIN_STDIN_PATH_STYLE=$WIN_STDIN_PATH_STYLE
WIN_STDIN_ENCODING=$WIN_STDIN_ENCODING
WIN_ALLOW_UNSANDBOXED_FALSE_SAFE=$WIN_ALLOW_UNSANDBOXED_FALSE_SAFE
WIN_CLAUDE_ENV_FILE_WORKS=$WIN_CLAUDE_ENV_FILE_WORKS
WIN_ENV_VISIBLE_IN_HOOKS=$WIN_ENV_VISIBLE_IN_HOOKS
WIN_D5_READ_P50_MS=$WIN_D5_READ_P50_MS
WIN_D5_BUDGET_MS=$WIN_D5_BUDGET_MS
WIN_PY_IS_STDLIB_OK=$WIN_PY_IS_STDLIB_OK
EOF
