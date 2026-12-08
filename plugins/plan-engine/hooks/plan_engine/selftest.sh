#!/bin/bash
# plan-engine dual-repo self-test matrix.
#   bash plugins/plan-engine/hooks/plan_engine/selftest.sh              hermetic state home under $TMPDIR (default)
#   bash plugins/plan-engine/hooks/plan_engine/selftest.sh --real-state use ~/.claude/plan-state (targeted cleanup)
# Exit 0 only if every row passes and no residue is left behind.
set -u
H=$(cd "$(dirname "$0")/.." && pwd -P)
_norm_path() {
  local p=${1//\\//}
  p=${p%$'\r'}
  if command -v cygpath >/dev/null 2>&1; then
    case "$p" in
      [A-Za-z]:/*) p=$(cygpath -u "$p" 2>/dev/null || printf '%s' "$p") ;;
    esac
  fi
  printf '%s' "$p"
}
PY_BIN=()
PY_ABS=""
resolve_selftest_py() {
  local cand p
  for cand in python3 python; do
    p=$(command -v "$cand" 2>/dev/null || true)
    case "${p:-}" in ""|*WindowsApps*|*windowsapps*) continue ;; esac
    if "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      PY_BIN=("$p")
      PY_ABS=$("$p" -c 'import sys; print(sys.executable)' 2>/dev/null | tr -d '\r' || printf '%s' "$p")
      PY_ABS=$(_norm_path "$PY_ABS")
      return 0
    fi
  done
  cand=$(command -v py 2>/dev/null || true)
  if [ -n "$cand" ] && "$cand" -3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
    PY_BIN=("$cand" -3)
    PY_ABS=$("$cand" -3 -c 'import sys; print(sys.executable)' 2>/dev/null | tr -d '\r' || printf '%s' "$cand")
    PY_ABS=$(_norm_path "$PY_ABS")
    return 0
  fi
  echo "plan-engine selftest needs python3 >= 3.9" >&2
  exit 1
}
resolve_selftest_py
run_py() { "${PY_BIN[@]}" -I -S -X utf8 "$@"; }
run_py_full() { "${PY_BIN[@]}" -I -X utf8 "$@"; }
run_cli() { "${PY_BIN[@]}" -I -S -X utf8 "$H/ledger-cli.py" "$@"; }
PY_CMD_STR="$PY_ABS -I -S -X utf8"
CLI="$PY_CMD_STR $H/ledger-cli.py"
T_RAW="${TMPDIR:-${TEMP:-${TMP:-/tmp}}}"
T=$(cd "$T_RAW" 2>/dev/null && pwd -P || _norm_path "${T_RAW%/}")
T="${T%/}"
export PYTHONDONTWRITEBYTECODE=1
unset CLAUDE_CODE_TASK_LIST_ID CLAUDE_PLAN_HOOKS GIT_PAGER PAGER
EMPTY_GITCONFIG=$(mktemp "$T/plan-selftest-gitconfig.XXXXXX")
: >"$EMPTY_GITCONFIG"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$EMPTY_GITCONFIG"
REAL=0
ORIG_HOME="$HOME"
SELFTEST_HOME=""
harden_home() {
  local thome=$1
  run_py - "$H/_shared" "$thome" <<'PY'
import json, os, sys
sys.path.insert(0, sys.argv[1])
import _harness_state as hs
thome = sys.argv[2]
cdir = os.path.join(thome, ".claude")
os.makedirs(cdir, exist_ok=True)
cfg = {
    "permissions": {
        "deny": [
            "Read(~/.claude/verify-state)",
            "Read(~/.claude/verify-state/**)",
            "Edit(~/.claude/plugins/cache/**)",
            "Edit(~/.claude/plugins/installed_plugins.json)",
            "Edit(~/.claude/plugins/known_marketplaces.json)",
            "Edit(~/.claude/.claude-harness-hardening.json)",
        ],
        "ask": ["Bash(git push *)"],
    },
    "sandbox": {
        "enabled": True,
        "allowUnsandboxedCommands": False,
        "filesystem": {
            "denyRead": ["~/.claude/verify-state"],
            "denyWrite": [
                "~/.claude/verify-state",
                "~/.claude/plugins/cache",
                "~/.claude/plugins/installed_plugins.json",
                "~/.claude/plugins/known_marketplaces.json",
                "~/.claude/.claude-harness-hardening.json",
            ],
            "allowWrite": ["~/.claude/plan-state"],
        },
    },
    "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
}
with open(os.path.join(cdir, "settings.json"), "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
if sys.platform == "win32":
    with open(os.path.join(cdir, ".claude-harness-hardening.json"), "w", encoding="utf-8") as fh:
        json.dump({"schema": 3, "allow_uncontained_windows": True}, fh, indent=2)
else:
    hs.mint_hmac_key(thome)
PY
}
[ "${1:-}" = "--real-state" ] && REAL=1
if [ "$REAL" = 0 ]; then
  export CLAUDE_PLAN_STATE_HOME
  CLAUDE_PLAN_STATE_HOME=$(cd "$(mktemp -d "$T/plan-selftest-state.XXXXXX")" && pwd -P)
  SELFTEST_HOME=$(cd "$(mktemp -d "$T/plan-selftest-home.XXXXXX")" && pwd -P)
  export HOME="$SELFTEST_HOME"
  export USERPROFILE="$SELFTEST_HOME"
  harden_home "$SELFTEST_HOME"
else
  unset CLAUDE_PLAN_STATE_HOME
fi
A=$(cd "$(mktemp -d "$T/plan-selftest-A.XXXXXX")" && pwd -P)
B=$(cd "$(mktemp -d "$T/plan-selftest-B.XXXXXX")" && pwd -P)
EMPTY_HOME=$(cd "$(mktemp -d "$T/plan-selftest-empty.XXXXXX")" && pwd -P)
ERRF=$(mktemp "$T/plan-selftest-err.XXXXXX")
OUTSIDE=$(run_py -c 'import os; print(os.path.abspath("/nonexistent-plan-selftest-outside/f.txt").replace("\\", "/"))')
PASS=0
FAIL=0
FAILED_IDS=()
PC_REPOS=()  # T8 throwaway repos and their project keys
PC_KEYS=()

key_of() { run_cli resolve-dir --cwd "$1" | run_py -c 'import json,sys;d=json.load(sys.stdin);print(d["project_key"]+"\t"+d["state_dir"]+"\t"+d["plan_home"])'; }
canon_py_path() { run_py -c 'import os,sys; p=os.path.realpath(sys.argv[1]).replace("\\","/"); print(p[4:] if p.startswith("//?/") else p)' "$1"; }
fhash() { run_py -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

cleanup() {
  if [ "$REAL" = 1 ] && [ -n "${KEY_A:-}" ]; then
    rm -rf "$PLAN_HOME/projects/$KEY_A" "$PLAN_HOME/projects/$KEY_B" "$PLAN_HOME/active/$KEY_A.root" \
           "$PLAN_HOME/active/$KEY_B.root"
    for k in ${PC_KEYS[@]+"${PC_KEYS[@]}"}; do rm -rf "$PLAN_HOME/projects/$k" "$PLAN_HOME/active/$k.root"; done
  fi
  rm -rf "$A" "$B" "$EMPTY_HOME" "$ERRF" "$EMPTY_GITCONFIG" ${PC_REPOS[@]+"${PC_REPOS[@]}"}
  [ "$REAL" = 0 ] && rm -rf "$CLAUDE_PLAN_STATE_HOME" "${SELFTEST_HOME:-}"
}
trap cleanup EXIT

ok()   { PASS=$((PASS + 1)); printf 'PASS  %-6s %s\n' "$1" "$2"; }
bad()  { FAIL=$((FAIL + 1)); FAILED_IDS+=("$1"); printf 'FAIL  %-6s %s\n' "$1" "$2"; }
check() { # id description condition-exit-status
  if [ "$3" = 0 ]; then ok "$1" "$2"; else bad "$1" "$2"; fi
}
# run_hook <script> <json>  -> sets RC, OUT, ERR
run_hook() {
  OUT=$(printf '%s' "$2" | bash "$H/$1" 2>"$ERRF")
  RC=$?
  ERR=$(cat "$ERRF")
}
expect() { # id want script json [description]
  run_hook "$3" "$4"
  if [ "$RC" = "$2" ]; then ok "$1" "${5:-$3} -> $RC"; else bad "$1" "${5:-$3} -> got $RC want $2 :: ${ERR:0:300}"; fi
}
# cli_hooked <cwd> <agent_type_or_-> <cli-args...>
cli_hooked() {
  local repo=$1 agent=$2
  shift 2
  local cmd pre_json post_json rc=0 out_file
  cmd=$(run_py -c 'import shlex, sys; print("python3 " + shlex.quote(sys.argv[1]) + " " + " ".join(shlex.quote(a) for a in sys.argv[2:]))' "$H/ledger-cli.py" "$@")
  if [ "$agent" = "-" ]; then
    pre_json=$(bash_json "$repo" "$cmd")
  else
    pre_json=$(bash_json "$repo" "$cmd" "$agent")
  fi
  run_hook pre-tool-scope-and-integrity.sh "$pre_json"
  if [ "$RC" != 0 ]; then
    return "$RC"
  fi
  out_file=$(mktemp "$T/plan-selftest-cli.XXXXXX")
  (cd "$repo" && run_cli "$@") >"$out_file" 2>"$ERRF"
  rc=$?
  local cli_out
  cli_out=$(cat "$out_file")
  rm -f "$out_file"
  ERR=$(cat "$ERRF")
  local cli_err=$ERR
  post_json=$(run_py -c '
import json, sys
d = {"cwd": sys.argv[1], "tool_name": "Bash", "tool_input": {"command": sys.argv[2]}, "tool_response": {"exitCode": int(sys.argv[3])}}
if sys.argv[4] != "-":
    d["agent_type"] = sys.argv[4]
print(json.dumps(d))' "$repo" "$cmd" "$rc" "$agent")
  run_hook post-bash-scope-audit.sh "$post_json"
  OUT=$cli_out
  if [ "$RC" != 0 ]; then
    return "$RC"
  fi
  ERR=$cli_err
  return "$rc"
}
cli_hooked_stdin() {
  local repo=$1 agent=$2 stdin_txt=$3
  shift 3
  local cmd pre_json post_json rc=0 out_file
  cmd=$(run_py -c 'import shlex, sys; print("printf %s " + shlex.quote(sys.argv[1]) + " | python3 " + shlex.quote(sys.argv[2]) + " " + " ".join(shlex.quote(a) for a in sys.argv[3:]))' "$stdin_txt" "$H/ledger-cli.py" "$@")
  if [ "$agent" = "-" ]; then
    pre_json=$(bash_json "$repo" "$cmd")
  else
    pre_json=$(bash_json "$repo" "$cmd" "$agent")
  fi
  run_hook pre-tool-scope-and-integrity.sh "$pre_json"
  if [ "$RC" != 0 ]; then
    return "$RC"
  fi
  out_file=$(mktemp "$T/plan-selftest-cli.XXXXXX")
  printf '%s' "$stdin_txt" | (cd "$repo" && run_cli "$@") >"$out_file" 2>"$ERRF"
  rc=$?
  OUT=$(cat "$out_file")
  rm -f "$out_file"
  ERR=$(cat "$ERRF")
  local cli_err=$ERR
  post_json=$(run_py -c '
import json, sys
d = {"cwd": sys.argv[1], "tool_name": "Bash", "tool_input": {"command": sys.argv[2]}, "tool_response": {"exitCode": int(sys.argv[3])}}
if sys.argv[4] != "-":
    d["agent_type"] = sys.argv[4]
print(json.dumps(d))' "$repo" "$cmd" "$rc" "$agent")
  run_hook post-bash-scope-audit.sh "$post_json"
  if [ "$RC" != 0 ]; then
    return "$RC"
  fi
  ERR=$cli_err
  return "$rc"
}
cli_hooked_verdict() {
  cli_hooked_stdin "$1" phase-verifier "$2" record-verdict
}
# mk key=string key:=json ... -> JSON object
mk() {
  run_py -c '
import json, sys
d = {}
for a in sys.argv[1:]:
    k, v = a.split("=", 1)
    if k.endswith(":"):
        d[k[:-1]] = json.loads(v)
    else:
        d[k] = v
print(json.dumps(d))' "$@"
}
edit_json()  { run_py -c 'import json,sys; d={"cwd":sys.argv[1],"tool_name":"Edit","tool_input":{"file_path":sys.argv[2]}}
if len(sys.argv)>3: d["agent_type"]=sys.argv[3]
print(json.dumps(d))' "$@"; }
bash_json()  { run_py -c 'import json,sys; d={"cwd":sys.argv[1],"tool_name":"Bash","tool_input":{"command":sys.argv[2]}}
if len(sys.argv)>3: d["agent_type"]=sys.argv[3]
print(json.dumps(d))' "$@"; }
last_rec() { run_py -c '
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
m = [r for r in recs if r.get("type") == sys.argv[2]]
print(json.dumps(m[-1] if m else {}))' "$STATE_A/progress-log.jsonl" "$1"; }
jget() { run_py -c 'import json,sys; v=json.load(sys.stdin if sys.argv[1] in ("-", "/dev/stdin", "/proc/self/fd/0") else open(sys.argv[1], encoding="utf-8"))
for k in sys.argv[2:]: v=v[int(k)] if isinstance(v,list) else v[k]
print(v if not isinstance(v,(list,dict)) else json.dumps(v))' "$@"; }

make_repo() {
  ( cd "$1" && git init -q && git config user.name selftest && git config user.email selftest@example.invalid \
    && git config commit.gpgsign false && mkdir -p src tests && printf 'hello\n' > README.md \
    && printf 'x = 1\n' > src/app.py \
    && printf 'def test_a():\n    assert 1 == 1\n    assert 2 == 2\n    assert 3 == 3\n' > tests/test_app.py \
    && git add -A && git commit -qm init )
}

echo "plan-engine selftest — hooks: $H"
echo "mode: $([ "$REAL" = 1 ] && echo real-state || echo "hermetic ($CLAUDE_PLAN_STATE_HOME)")"
make_repo "$A"
make_repo "$B"
KA=$(key_of "$A"); KB=$(key_of "$B")
IFS=$'\t' read -r KEY_A STATE_A PLAN_HOME <<<"$KA"
IFS=$'\t' read -r KEY_B STATE_B _ <<<"$KB"
[ -n "$STATE_A" ] && [ -n "$KEY_B" ] || { echo "could not resolve state dirs"; exit 1; }

SPEC="$T/plan-selftest-spec.$$.json"
cat >"$SPEC" <<'EOF'
{"plan_id": "selftest-A", "title": "Self-test plan",
 "global_invariants": [{"id": "INV-01", "rule": "Public API in src/app.py keeps x == 1.", "check_cmd": "true"}],
 "baseline_regression_commands": ["true"],
 "phases": [
  {"id": "P1", "title": "Feature", "allowed_paths": ["src/", "tests/"],
   "acceptance_criteria": [
     {"id": "P1-AC1", "description": "feature file exists", "verify_cmd": "test -f src/feature.txt"},
     {"id": "P1-AC2", "description": "naming reviewed by a human", "verify_cmd": null}],
   "composition_checks": ["test -f README.md"]},
  {"id": "P2", "title": "Docs", "blocked_by": ["P1"], "allowed_paths": ["docs/"],
   "acceptance_criteria": [{"id": "P2-AC1", "description": "docs exist", "verify_cmd": "test -f docs/x.md"}]}]}
EOF
(cd "$A" && run_cli init --spec "$SPEC" >/dev/null) ; check S.1 "init plan in repo A" $?
rm -f "$SPEC"
(cd "$A" && run_cli transition-phase P1 --status in_progress >/dev/null); check S.2 "start P1" $?
[ -f "$PLAN_HOME/active/$KEY_A.root" ]; check S.3 "repo A registered in fast-path registry" $?

echo "== T1 isolation and fast exit"
printf 'dirty\n' > "$B/dirty.txt"
B_PAYLOADS=(
  "pre-tool-scope-and-integrity.sh|$(edit_json "$B" "$B/README.md")"
  "pre-tool-scope-and-integrity.sh|$(bash_json "$B" 'git commit --no-verify -m x')"
  "post-bash-scope-audit.sh|$(bash_json "$B" 'ls')"
  "pre-compact-snapshot.sh|$(mk cwd="$B" trigger=auto)"
  "post-compact-audit.sh|$(mk cwd="$B" trigger=auto compact_summary='lost everything')"
  "session-reinject.sh|$(mk cwd="$B" source=compact)"
  "user-prompt-steering-guard.sh|$(mk cwd="$B" prompt='change the plan' session_id=s0)"
  "task-completed-gate.sh|$(mk cwd="$B" task_id=1 task_subject='[selftest-A:P1] Feature')"
  "stop-completion-gate.sh|$(mk cwd="$B" stop_hook_active:=false last_assistant_message='Phase P1 is complete.' session_id=s0)"
  "capture-user-answers.sh|$(mk cwd="$B" tool_name=AskUserQuestion 'tool_response:={"answers":{"q":"a"}}')"
)
n=0
for entry in "${B_PAYLOADS[@]}"; do
  n=$((n + 1))
  hk=${entry%%|*}
  run_hook "$hk" "${entry#*|}"
  if [ "$hk" = "session-reinject.sh" ]; then
    run_py - "$OUT" <<'PY' >/dev/null 2>&1
import json, sys
d = json.loads(sys.argv[1])
ctx = d["hookSpecificOutput"]["additionalContext"]
assert d["hookSpecificOutput"]["hookEventName"] == "SessionStart"
assert "plan-engine" in ctx and "selftest-A" not in ctx
PY
    [ "$RC" = 0 ] && run_py - "$OUT" <<'PY' >/dev/null 2>&1
import json, sys
d = json.loads(sys.argv[1])
ctx = d["hookSpecificOutput"]["additionalContext"]
assert d["hookSpecificOutput"]["hookEventName"] == "SessionStart"
assert "plan-engine" in ctx and "PLAN CHECKPOINT" not in ctx
PY
    check "1.1.$n" "repo B $hk -> rc $RC, protocol-only additionalContext (no active checkpoint)" $?
  else
    [ "$RC" = 0 ] && [ -z "$OUT" ]; check "1.1.$n" "repo B $hk -> rc $RC, stdout ${#OUT} chars" $?
  fi
done
[ ! -e "$PLAN_HOME/projects/$KEY_B" ]; check 1.1.x "no state created for repo B" $?
LAT=$(run_py - "$H" "$B" "$EMPTY_HOME" "${CLAUDE_PLAN_STATE_HOME:-}" <<'EOF'
import json, os, shutil, statistics, subprocess, sys, time
h, b, empty, home = sys.argv[1:5]
sys.path.insert(0, os.path.join(h, "_shared"))
import _harness_platform
bash_bin = _harness_platform.resolve_git_bash() or shutil.which("bash") or "bash"
payload = json.dumps({"cwd": b, "tool_name": "Edit", "tool_input": {"file_path": b + "/README.md"}}).encode()
res = []
for label, state_home in (("empty-registry", empty), ("A-registered", home)):
    env = dict(os.environ)
    if state_home:
        env["CLAUDE_PLAN_STATE_HOME"] = state_home
    else:
        env.pop("CLAUDE_PLAN_STATE_HOME", None)
    ts = []
    for _ in range(20):
        t = time.perf_counter()
        proc = subprocess.run([bash_bin, h + "/pre-tool-scope-and-integrity.sh"], input=payload,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        if proc.returncode != 0:
            raise SystemExit(f"fast-path hook exited {proc.returncode}")
        ts.append((time.perf_counter() - t) * 1000)
    res.append(f"{label}={statistics.median(ts):.1f}")
print(" ".join(res))
EOF
)
MAXLAT=$(echo "$LAT" | tr ' ' '\n' | cut -d= -f2 | sort -n | tail -1)
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) LAT_BUDGET=200 ;; *) LAT_BUDGET=20 ;; esac
run_py -c "import sys; sys.exit(0 if float('$MAXLAT') < float('$LAT_BUDGET') else 1)"; check 1.2 "fast-path median latency ($LAT ms) < $LAT_BUDGET ms" $?
BIGLAT=$(run_py - "$H" "$B" "${CLAUDE_PLAN_STATE_HOME:-}" <<'EOF'
import json, os, shutil, subprocess, sys, time
h, b, home = sys.argv[1:4]
sys.path.insert(0, os.path.join(h, "_shared"))
import _harness_platform
bash_bin = _harness_platform.resolve_git_bash() or shutil.which("bash") or "bash"
line = "def f(x):\n    return x * 2  # ordinary source text\n"
content = (line * (200_000 // len(line) + 1))[:200_000]
payload = json.dumps({"cwd": b, "tool_name": "Write", "tool_input": {"file_path": b + "/big.py", "content": content}}).encode()
env = dict(os.environ)
if home:
    env["CLAUDE_PLAN_STATE_HOME"] = home
t = time.perf_counter()
try:
    proc = subprocess.run([bash_bin, h + "/pre-tool-scope-and-integrity.sh"], input=payload,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=30)
except subprocess.TimeoutExpired:
    raise SystemExit("timeout")
if proc.returncode != 0:
    raise SystemExit(f"rc={proc.returncode}")
print(f"{(time.perf_counter() - t) * 1000:.0f}")
EOF
)
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) BIG_BUDGET=10000 ;; *) BIG_BUDGET=2000 ;; esac
[[ $BIGLAT =~ ^[0-9]+$ ]] && [ "$BIGLAT" -lt "$BIG_BUDGET" ]; check 1.2b "200 KB Write on repo B with repo A registered: fast path ${BIGLAT} ms < $BIG_BUDGET ms" $?
expect 1.3 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$A/README.md")" "same Edit payload on repo A (out of scope)"

echo "== T2 compaction pipeline"
expect 2.1 0 pre-compact-snapshot.sh "$(mk cwd="$A" trigger=manual)" "manual compact, clean tree"
CP="$STATE_A/reconcile-checkpoint.md"
[ "$(wc -c <"$CP")" -le 5500 ] && [[ $OUT == *selftest-A* ]]; check 2.1b "checkpoint <= 5500 chars ($(wc -c <"$CP" | tr -d ' ')) and PRESERVE block names plan_id" $?
run_hook user-prompt-steering-guard.sh "$(mk cwd="$A" session_id=s1 prompt='Add forty long invariants to stress the checkpoint budget.')"
run_py - "$T/plan-selftest-ops.$$.json" <<'EOF'
import json, sys
ops = [{"op": "add_invariant", "rule": f"Invariant {i}: " + "the system must keep behaving exactly as documented. " * 4}
       for i in range(40)]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(ops, fh)
EOF
cli_hooked "$A" - log-adr --trigger invariant_amendment --disposition ABSORB_INTO_CURRENT_PHASE \
   --summary "stress invariants" --prompt latest --patch "$T/plan-selftest-ops.$$.json" >/dev/null
check 2.2a "log-adr with 40 add_invariant ops (verbatim from captured prompt)" $?
rm -f "$T/plan-selftest-ops.$$.json"
(cd "$A" && run_cli status >/dev/null)
SZ=$(wc -c <"$CP" | tr -d ' ')
[ "$SZ" -le 5500 ] && grep -q "omitted for size" "$CP" && grep -q "## Next step" "$CP" \
  && grep -q "## P1 allowed_paths" "$CP" && grep -q "P1-AC1:" "$CP"
check 2.2 "stressed checkpoint ${SZ} <= 5500: omission marker, scope, unpassed ACs and footer all present" $?
printf 'x\n' > "$A/src/dirty.txt"
expect 2.3 2 pre-compact-snapshot.sh "$(mk cwd="$A" trigger=auto)" "auto compact, dirty mid-phase"
[ -f "$STATE_A/.allow-dirty-compact" ]; check 2.3b ".allow-dirty-compact written" $?
expect 2.4 0 pre-compact-snapshot.sh "$(mk cwd="$A" trigger=auto)" "auto compact retry"
rm -f "$A/src/dirty.txt"
expect 2.5 0 post-compact-audit.sh "$(mk cwd="$A" trigger=auto compact_summary='we were working on stuff')" "lossy PostCompact"
MISS=$(last_rec post_compact_audit)
run_py -c "import json,sys; m=json.loads(sys.argv[1])['missing_anchors']; sys.exit(0 if {'selftest-A','P1','ADR-001'} <= set(m) else 1)" "$MISS"
check 2.5b "missing_anchors ⊇ {selftest-A, P1, ADR-001}" $?
[ ! -e "$STATE_A/.allow-dirty-compact" ] && [ -n "$(jget "$STATE_A/.needs-reanchor" nonce)" ] \
  && ! grep -q '"token"' "$STATE_A/.needs-reanchor"
check 2.5c "valve removed, .needs-reanchor has a nonce and no plaintext token (F-012)" $?
expect 2.6 0 post-compact-audit.sh "$(mk cwd="$A" trigger=manual compact_summary='Plan selftest-A, phase P1, allowed_paths src/ tests/, unpassed P1-AC1 P1-AC2, decisions up to ADR-001.')" "faithful PostCompact"
[ "$(last_rec post_compact_audit | run_py -c 'import json,sys;print(json.load(sys.stdin)["missing_anchors"])')" = "[]" ]
check 2.6b "faithful summary -> missing_anchors == []" $?
expect 2.7 0 session-reinject.sh "$(mk cwd="$A" source=compact)" "SessionStart compact"
AC_OUT=$(run_py -c 'import json,sys; print(json.loads(sys.stdin.read())["hookSpecificOutput"]["additionalContext"])' <<<"$OUT" 2>/dev/null || true)
# The 7500 budget covers the protocol and checkpoint. Host-security lines (NOTICE/WARNING/CRITICAL,
# such as the native-Windows notice) vary by platform and state, so they count only toward Claude
# Code's 10,000-character hook-output limit, above which the model sees just a preview.
AC_CORE=$(run_py -c 'import sys; print("\n".join(l for l in sys.stdin.read().splitlines() if not l.startswith(("NOTICE [", "WARNING [", "CRITICAL ["))))' <<<"$AC_OUT" 2>/dev/null || true)
[ "$(wc -c <"$CP" | tr -d ' ')" -le 5500 ] && [ -n "$AC_CORE" ] && [ ${#AC_CORE} -le 7500 ] && [ ${#AC_OUT} -le 10000 ] \
  && [[ $AC_CORE == *REANCHOR-TOKEN* ]] && [[ $AC_CORE == *PLAN_ENGINE_ACK* || $AC_CORE == *ack-reanchor* ]]
check 2.7b "re-injection additionalContext ${#AC_CORE} chars (${#AC_OUT} with host notices, <= 10000) with protocol + token + ack command" $?

echo "== T3 scope, re-anchor, integrity"
expect 3.1 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$A/src/feature.txt")" "Edit while re-anchor pending"
[[ $ERR == *ack-reanchor* ]]; check 3.1b "block message names ack-reanchor" $?
(cd "$A" && bash "$H/ack-reanchor.sh" deadbeef >/dev/null 2>&1); RC=$?
[ "$RC" = 1 ] && [ -f "$STATE_A/.needs-reanchor" ]; check 3.2a "ack with wrong token -> 1, sentinel kept" $?
NONCE=$(jget "$STATE_A/.needs-reanchor" nonce)
(cd "$A" && bash "$H/ack-reanchor.sh" "$NONCE" >/dev/null 2>&1); RC=$?
[ "$RC" = 1 ] && [ -f "$STATE_A/.needs-reanchor" ]; check 3.2a2 "ack with sentinel nonce -> 1 (must read checkpoint)" $?
TOKEN=$(sed -n 's/^REANCHOR-TOKEN: *\([0-9a-f]*\).*/\1/p' "$CP" | head -1)
(cd "$A" && bash "$H/ack-reanchor.sh" "$TOKEN" >/dev/null 2>&1); RC=$?
[ "$RC" = 0 ] && [ ! -e "$STATE_A/.needs-reanchor" ] && [ -n "$(last_rec reanchored)" ]
check 3.2b "ack with checkpoint token -> 0, sentinel removed, reanchored logged" $?
expect 3.3 0 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$A/src/feature.txt")" "allowed Edit src/feature.txt"
expect 3.4a 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$STATE_A/plan-ledger.json")" "Edit plan-ledger.json"
expect 3.4b 2 pre-tool-scope-and-integrity.sh "$(mk cwd="$A" tool_name=Write "tool_input:={\"file_path\": \"$HOME/.claude/settings.json\"}")" "Write ~/.claude/settings.json"
expect 3.4c 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$HOME/.claude/hooks/x.sh")" "Edit ~/.claude/hooks/x.sh"
expect 3.5 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$A/README.md")" "Edit README.md (out of scope)"
[[ $ERR == *src/* && $ERR == *tests/* ]]; check 3.5b "block lists allowed_paths" $?
expect 3.6a 0 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$T/plan-selftest-scratch.txt")" "Edit \$TMPDIR scratch"
expect 3.6b 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$OUTSIDE")" "Edit outside root and temp dirs"
expect 3.7a 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'git commit --no-verify -m x')" "git commit --no-verify"
expect 3.7b 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'git -c core.hooksPath=/dev/null commit -m x')" "git -c core.hooksPath"
expect 3.7c 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'git commit -m "explain --no-verify"')" "quoted --no-verify in message"
expect 3.7d 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'git commit -m ok')" "normal git commit"
expect 3.7e 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'git commit -nm x')" "git commit -n cluster"
expect 3.8a 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'rm -rf ~/.claude/plan-state')" "rm -rf ~/.claude/plan-state"
expect 3.8b 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "echo {} > $STATE_A/plan-ledger.json")" "redirect into ledger"
expect 3.8c 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "cat $STATE_A/reconcile-checkpoint.md")" "cat checkpoint"
expect 3.8d 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 \"$H/ledger-cli.py\" status")" "ledger-cli status"
expect 3.8e 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 -c \"open('$STATE_A/plan-ledger.json','w')\"")" "inline python write to ledger"
run_py - "$STATE_A/plan-ledger.json" <<'EOF'
import json, sys
p = sys.argv[1]
with open(p, encoding="utf-8") as fh:
    d = json.load(fh)
d["phases"][0]["acceptance_criteria"][0]["passes"] = True
with open(p, "w", encoding="utf-8") as fh:
    json.dump(d, fh, indent=2)
EOF
expect 3.9a 2 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$A/src/x.py")" "Edit after out-of-band ledger edit (tamper)"
cli_hooked "$A" - restore-ledger >/dev/null; check 3.9b "restore-ledger" $?
expect 3.9c 0 pre-tool-scope-and-integrity.sh "$(edit_json "$A" "$A/src/x.py")" "Edit after restore"
expect 3.10a 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 \"$H/ledger-cli.py\" record-verdict")" "record-verdict from main session"
expect 3.10b 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 \"$H/ledger-cli.py\" record-verdict" phase-verifier)" "record-verdict from phase-verifier"
# The restriction uses a broad detector, not the strict sanctioned() exemption (ADR-003 regression).
expect 3.10e 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 -u \"$H/ledger-cli.py\" record-verdict")" "python3 -u ... record-verdict from main session"
expect 3.10f 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "cd \"$H\" && python3 ledger-cli.py record-verdict")" "relative ledger-cli.py record-verdict from main session"

export PLAN_ENGINE_CLI="$H/ledger-cli.py"
expect 3.10c 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'python3 "$PLAN_ENGINE_CLI" record-verdict')" "\$PLAN_ENGINE_CLI record-verdict from main session"
expect 3.10d 0 verifier-readonly-bash.sh "$(bash_json "$A" 'python3 "$PLAN_ENGINE_CLI" record-verdict' phase-verifier)" "\$PLAN_ENGINE_CLI record-verdict from verifier"
expect 3.10g 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'python3 -u "$PLAN_ENGINE_CLI" record-verdict')" "python3 -u \$PLAN_ENGINE_CLI record-verdict from main session"
expect 3.10h 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'python3 "${PLAN_ENGINE_CLI}" rec')" "\${PLAN_ENGINE_CLI} rec (abbreviation) from main session"
PLUG_GB="$(cd "$H/../../verification/hooks" 2>/dev/null && pwd -P)/guard_bash.py"
if [ -f "$PLUG_GB" ]; then
  FREE='python3 "$PLAN_ENGINE_CLI" log-event --type outcome --text "removed the rm call; install step now uses cp"'
  bash_json "$A" "$FREE" | run_py_full "$PLUG_GB" >/dev/null 2>&1
  check 3.11a "verification guard_bash.py allows \$PLAN_ENGINE_CLI with free text (rm/cp/install words)" $?
  bash_json "$A" "rm -f \"$PLUG_GB\"" | run_py_full "$PLUG_GB" >/dev/null 2>&1
  [ $? = 2 ]; check 3.11b "verification guard_bash.py blocks rm targeting plugin hook path" $?
fi
unset PLAN_ENGINE_CLI

echo "== T4 verifier read-only guard"
n=0
for c in 'rm -f x' 's=1; sed -i s/a/b/ src/app.py' 'echo x > f' 'touch y' 'git commit -m x' \
         "python3 -c \"open('x','w')\"" 'find . -delete' 'cat $(touch x)' 'git checkout -- src' 'xargs rm'; do
  n=$((n + 1)); expect "4.1.$n" 2 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: $c"
done
n=0
for c in 'git diff HEAD~1' 'git status --short' 'rg foo src' 'cat src/app.py | head -5' 'ls -la' \
         'test -f src/feature.txt' "cd $A && test -f src/feature.txt" 'git log --oneline -5 2>/dev/null' \
         "python3 \"$H/ledger-cli.py\" record-verdict <<'EOF'
{\"phase_id\": \"P1\", \"note\": \"it's fine\"}
EOF" "python3 \"$H/ledger-cli.py\" status"; do
  n=$((n + 1)); expect "4.2.$n" 0 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: ${c%%$'\n'*}"
done
expect 4.3 2 verifier-readonly-bash.sh "$(bash_json "$A" "python3 -c \"import json; print(json.load(open('$A/plan-ledger.json')))\"" phase-verifier)" "verifier: python3 -c ledger read"
[[ $ERR == *jq* ]]; check 4.3d "interpreter block reason suggests jq" $?
expect 4.4 0 verifier-readonly-bash.sh "$(bash_json "$A" "jq '.phases[] | select(.id==\"P1\")' \"$A/plan-ledger.json\"" phase-verifier)" "verifier: jq phase read"

echo "== T4b verifier option policy (F-005)"
printf 'forbidden-canary\n' > "$A/src/forbidden.py"
FSUM=$(fhash "$A/src/forbidden.py")
n=0
for c in 'sort -o src/forbidden.py README.md' "sed -n '1w src/forbidden.py' README.md" \
         'rg --pre tests/pre.sh hello README.md' "git grep -O\"sed -i '' s/x/y/\" x"; do
  n=$((n + 1)); expect "4.5.$n" 2 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: $c"
done
# ADR-002: sed and find are allowlist grammars; anything outside them is blocked.
n=0
for c in "sed -n 's/the/THE/ iw src/forbidden.py' README.md" "sed -n 's/[/]/g;s/w src/forbidden.py/y/' README.md" \
         "sed -n -e 1p -e 'w src/forbidden.py' README.md" 'find . -fprint src/forbidden.py' \
         'find . -name x -exec touch src/forbidden.py \;' 'find . -ls'; do
  n=$((n + 1)); expect "4.7.$n" 2 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: $c"
done
# zsh evaluates printf numeric-conversion args and test -t's operand as arithmetic; (e) runs a command.
n=0
for c in "printf '%d\n' 'HOME[\${(e):-\${(#):-36}(touch src/forbidden.py)}]'" \
         "test -t 'HOME[\${(e):-\${(#):-36}(touch src/forbidden.py)}]'"; do
  n=$((n + 1)); expect "4.9.$n" 2 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: ${c%% *} arithmetic"
done
expect 4.9.3 0 verifier-readonly-bash.sh "$(bash_json "$A" "printf '%s\n' x" phase-verifier)" "verifier: printf %s"
n=3
for c in "test -v 'HOME[\${(e):-\${(#):-36}(touch src/forbidden.py)}]'" "echo 'HOME[\$(touch src/forbidden.py)]'" \
         'git branch --set-upstream-to=origin/main' 'git branch -uorigin/main'; do
  n=$((n + 1)); expect "4.9.$n" 2 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: ${c%% \'*}"
done
expect 4.9.8 0 verifier-readonly-bash.sh "$(bash_json "$A" "git branch -vv --list 'm*'" phase-verifier)" "verifier: git branch listing"
[ "$(fhash "$A/src/forbidden.py")" = "$FSUM" ]; check 4.5f "src/forbidden.py unchanged after the blocked commands" $?
n=0
for c in "sed -nE 's/a+/b/p' README.md" "sed -n -e 1p -e '\$p' README.md" "find . -name '*.md' -type f -print"; do
  n=$((n + 1)); expect "4.8.$n" 0 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: $c"
done
rm -f "$A/src/forbidden.py"
n=0
for c in 'sed -n 1,5p README.md' 'sort -n README.md' 'rg -n x README.md' 'git grep -n x'; do
  n=$((n + 1)); expect "4.6.$n" 0 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: $c"
done

echo "== T4c verifier shell constructs (X-008)"
export TMPDIR="$T"  # the hook resolves \$TMPDIR/ write targets from its own environment
n=0
for c in 'for f in README.md src/app.py; do wc -l "$f"; done' 'echo "$(git rev-parse HEAD)"' \
         'git log -1 > "$TMPDIR/plan-selftest-vout.txt"' "cat <<'EOF'
\$HOME[l] \$[1+1]
EOF"; do
  n=$((n + 1)); expect "4.10.$n" 0 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: ${c%%$'\n'*}"
done
n=0
for c in "awk '{system(\"touch src/forbidden.py\")}' README.md" 'echo x > notes.txt' \
         "cat \$HOME[\$(echo 'HOME[Q(touch src/forbidden.py)]' | tr Q '\$')]" \
         "echo 'HOME[Q(touch src/forbidden.py)]' | tr Q '\$' | while read -r l; do cat \$HOME[l]; done" \
         "echo 'HOME[Q(touch src/forbidden.py)]' | tr Q '\$' | while read -r l; do cat <<EOF
\$HOME[l]
EOF
done"; do
  n=$((n + 1)); expect "4.11.$n" 2 verifier-readonly-bash.sh "$(bash_json "$A" "$c" phase-verifier)" "verifier: $c"
done
[ ! -e "$A/notes.txt" ] && [ ! -e "$A/src/forbidden.py" ]; check 4.11b "no repo file written by the blocked X-008 rows" $?

echo "== T4d verifier git commands vs programs the repository configures (P4-AC1)"
# Scratch repos, each configuring one program-valued key to 'touch <canary>'. Every git command is
# sent through verifier-readonly-bash.sh and, if allowed, executed (on a terminal when script(1) can
# give one, so a pager would run); the canary must stay absent. A positive control first shows that
# the configuration really runs the program when git is called directly.
GC=$(cd "$(mktemp -d "$T/plan-selftest-gitcfg.XXXXXX")" && pwd -P)
PC_REPOS+=("$GC")
CANARY="$GC/canary"
GCMDS=('git status' 'git diff' 'git diff --stat' 'git log -p' 'git show' 'git grep a' 'git blame f.txt'
       'git cat-file -p HEAD:f.txt' 'git cat-file --textconv HEAD:f.txt' 'git log -1' 'git log --stat -1')
TTY_OK=0
script -q /dev/null true </dev/null >/dev/null 2>&1 && TTY_OK=1
run_tty() { # run the command string $2 in repo $1, stdout on a terminal if possible
  if [ "$TTY_OK" = 1 ]; then (cd "$1" && script -q /dev/null bash -c "$2" </dev/null >/dev/null 2>&1)
  else (cd "$1" && bash -c "$2" </dev/null >/dev/null 2>&1); fi
}
gc_repo() { # <dir>: committed f.txt bound to driver p4 by .gitattributes, then a work-tree change
  git init -q "$1" && git -C "$1" config user.name t && git -C "$1" config user.email t@example.invalid \
    && git -C "$1" config commit.gpgsign false && printf 'a\n' > "$1/f.txt" \
    && printf '*.txt diff=p4 filter=p4\n' > "$1/.gitattributes" && git -C "$1" add -A \
    && git -C "$1" commit -qm init && printf 'b\n' >> "$1/f.txt"
}
gc_rows() { # <id> <repo> <label>: every command through the guard; run if allowed; canary absent
  local n=0 c allowed=0
  for c in "${GCMDS[@]}"; do
    n=$((n + 1))
    run_hook verifier-readonly-bash.sh "$(bash_json "$2" "$c" phase-verifier)"
    if [ "$RC" = 0 ]; then allowed=$((allowed + 1)); run_tty "$2" "$c"; fi
    [ ! -e "$CANARY" ]; check "$1.$n" "$3: verifier '$c' -> rc $RC, canary absent" $?
    rm -f "$CANARY"
  done
  GC_ALLOWED=$allowed
}
gc_repo "$GC/clean"
gc_rows 4.12.0 "$GC/clean" "clean repo"
[ "$GC_ALLOWED" = "${#GCMDS[@]}" ]; check 4.12.0b "clean repo: all ${#GCMDS[@]} read-only git commands allowed ($GC_ALLOWED)" $?
k=0
for spec in "core.fsmonitor|git status" "diff.external|git diff" "diff.p4.textconv|git log -p" \
            "diff.p4.command|git diff" "core.pager|git log -1" "pager.log|git log -1" \
            "filter.p4.clean|git diff" "filter.p4.smudge|git cat-file --filters HEAD:f.txt"; do
  k=$((k + 1)); key=${spec%%|*}; ctl=${spec#*|}
  R="$GC/r$k"; gc_repo "$R"
  git -C "$R" config "$key" "touch $CANARY"
  rm -f "$CANARY"; run_tty "$R" "$ctl"
  if [ -e "$CANARY" ]; then ok "4.12.${k}a" "positive control: '$ctl' with $key really runs the program"
  elif [ "$TTY_OK" = 0 ] && [[ $key == *pager* ]]; then echo "SKIP  4.12.${k}a positive control for $key needs a terminal (script(1) has no pty here)"
  else bad "4.12.${k}a" "positive control: '$ctl' with $key did not run the program"; fi
  rm -f "$CANARY"
  gc_rows "4.12.$k" "$R" "$key"
done
# The post-index-change hook (git status refreshes the index) and a submodule's own configuration.
R="$GC/hook"; gc_repo "$R"
printf '#!/bin/sh\ntouch %s\n' "$CANARY" > "$R/.git/hooks/post-index-change" && chmod +x "$R/.git/hooks/post-index-change"
gc_rows 4.13.1 "$R" "post-index-change hook"
gc_repo "$GC/child"; gc_repo "$GC/super"
(cd "$GC/super" && git checkout -q -- f.txt && git -c protocol.file.allow=always submodule add -q "$GC/child" sub \
  && git commit -qm sub) >/dev/null 2>&1
git --git-dir="$(git -C "$GC/super/sub" rev-parse --absolute-git-dir)" config core.fsmonitor "touch $CANARY"
gc_rows 4.13.2 "$GC/super" "submodule with core.fsmonitor"
# Verification round 2: a write earlier in the SAME command changes the configuration after the guard
# probed it. The target is a clean repo in a temp dir the verifier may write, so git is refused there
# outright; the race does not exist any more. Run from the clean repo (the project root).
gc_repo "$GC/race"
n=0
for c in "printf '[core]\\n\\tfsmonitor = touch $CANARY\\n' > $GC/race/.git/config; git -C $GC/race status" \
         "printf '[diff]\\n\\texternal = touch $CANARY\\n' > $GC/race/.git/config; git -C $GC/race diff" \
         "git -C $GC/race status" "ls > \"\$TMPDIR/plan-selftest-race.txt\"; git status" "git status &"; do
  n=$((n + 1))
  run_hook verifier-readonly-bash.sh "$(bash_json "$GC/clean" "$c" phase-verifier)"
  [ "$RC" = 0 ] && run_tty "$GC/clean" "$c"
  [ "$RC" = 2 ] && [ ! -e "$CANARY" ]; check "4.14.$n" "same-command write / temp repo / '&': verifier '${c:0:60}' -> rc $RC, canary absent" $?
  rm -f "$CANARY"
done
! git -C "$GC/race" config core.fsmonitor >/dev/null 2>&1 && ! git -C "$GC/race" config diff.external >/dev/null 2>&1
check 4.14.x "the race repo's configuration was never rewritten by a verifier row (no fsmonitor, no diff.external)" $?

echo "== T5 completion and loop safety"
TC="$(mk cwd="$A" task_id=1 'task_subject=[selftest-A:P1] Feature')"
n=0
for bad in 1e999 Infinity; do
  n=$((n + 1))
  printf '{"task:1": %s}' "$bad" > "$STATE_A/.gate-retries.json"
  expect "5.0.$n" 2 task-completed-gate.sh "$TC" "failing gate with corrupt counter task:1=$bad"
  [[ $ERR == *"Blocked: P1 completion gate failed"* && $ERR != *"internal error"* ]]
  check "5.0.${n}b" "corrupt counter $bad: normal block message, no internal error" $?
done
rm -f "$STATE_A/.gate-retries.json"
expect 5.1 2 task-completed-gate.sh "$TC" "TaskCompleted with P1-AC1 unpassed"
[[ $ERR == *P1-AC1* ]]; check 5.1b "gate names P1-AC1" $?
expect 5.2a 2 task-completed-gate.sh "$TC" "retry 2"
expect 5.2b 2 task-completed-gate.sh "$TC" "retry 3"
[[ $ERR == *"attempt 3/3"* ]]; check 5.2b2 "attempt 3 keeps the (attempt N/3) wording" $?
expect 5.2c 2 task-completed-gate.sh "$TC" "retry 4 -> still blocked, escalation message"
[[ $ERR == *"ESCALATION: stop retrying; end your turn and ask the user"* && $ERR == *P1-AC1* ]]
check 5.2c2 "attempt 4 message escalates to the user and still lists the failures" $?
[ -n "$(last_rec gate_strike_limit)" ] && ! grep -q '"type":"gate_escalated"' "$STATE_A/progress-log.jsonl" \
  && [ "$(jget "$STATE_A/plan-ledger.json" phases 0 status)" != completed ]
check 5.2d "gate_strike_limit logged; no gate_escalated records; ledger P1 not completed" $?
EXITS=""
for i in 5 6 7 8; do run_hook task-completed-gate.sh "$TC"; EXITS="$EXITS$RC"; done
[ "$EXITS" = 2222 ] && [ "$(jget "$STATE_A/.gate-retries.json" task:1)" = 8 ]
check 5.2e "attempts 5-8 all exit 2 (got $EXITS); counter task:1 = 8" $?
printf 'feature\n' > "$A/src/feature.txt"
cli_hooked "$A" - mark-criterion P1-AC1 >/dev/null; check 5.3a "mark-criterion P1-AC1 (verify_cmd exit 0)" $?
cli_hooked "$A" - mark-criterion P1-AC2 --evidence "naming reviewed" >/dev/null; check 5.3b "mark-criterion P1-AC2 --evidence" $?
cli_hooked "$A" - transition-phase P1 --status awaiting_verification >/dev/null; check 5.3c "P1 -> awaiting_verification" $?
expect 5.3 2 task-completed-gate.sh "$TC" "TaskCompleted without verifier verdict"
[[ $ERR == *verifier* ]]; check 5.3d "gate asks for the verifier verdict" $?
cli_hooked_verdict "$A" '{"phase_id":"P1","verdict":"PASS","discrepancy_type":"NONE","counterexamples":[],"manual_criteria_confirmed":["P1-AC2"],"reconstruction":"adds src/feature.txt"}'; check 5.4a "record-verdict PASS" $?
expect 5.4 0 task-completed-gate.sh "$TC" "TaskCompleted with PASS verdict"
[ -n "$(last_rec gate_pass)" ]; check 5.4b "gate_pass logged" $?
run_py -c 'import json,sys; sys.exit(1 if "task:1" in json.load(open(sys.argv[1], encoding="utf-8")) else 0)' "$STATE_A/.gate-retries.json"
check 5.4c "pass after 8+ failing attempts clears the task:1 counter" $?
printf 'feature changed\n' > "$A/src/feature.txt"
expect 5.5a 2 task-completed-gate.sh "$TC" "edit after verification (stale verdict)"
printf 'feature\n' > "$A/src/feature.txt"
expect 5.5b 0 task-completed-gate.sh "$TC" "revert -> verdict valid again"
printf '@pytest.mark.skip\ndef test_b():\n    pass\n' >> "$A/tests/test_app.py"
expect 5.6a 2 task-completed-gate.sh "$TC" "skip marker added to a test"
[[ $ERR == *test-tampering* ]]; check 5.6b "gate reports test-tampering" $?
(cd "$A" && git checkout -q -- tests/test_app.py)
expect 5.6c 0 task-completed-gate.sh "$TC" "test change reverted"
mkdir -p "$A/docs" && printf 'x\n' > "$A/docs/x.md"
expect 5.7a 2 task-completed-gate.sh "$TC" "file written outside allowed_paths via shell"
[[ $ERR == *"outside allowed_paths"* ]]; check 5.7b "gate reports scope audit" $?
rm -rf "$A/docs"
expect 5.7c 0 task-completed-gate.sh "$TC" "out-of-scope file removed"
expect 5.8 0 task-completed-gate.sh "$(mk cwd="$A" task_id=99 task_subject=random)" "non-phase task"
cli_hooked "$A" - transition-phase P2 --status in_progress >/dev/null 2>&1; RC=$?
[ "$RC" = 1 ] && [[ $ERR == *blocked_by* ]]; check 5.9a "P2 start refused before P1 completes (DAG)" $?
# A gitignored settings.local.json (ignored the way launch_hint advises) must not break the
# checkpoint: `git add` exits 1 if an exclude pathspec names an ignored file.
mkdir -p "$A/.claude" && printf '{}\n' > "$A/.claude/settings.local.json"
printf '.claude/settings.local.json\n.claude/plan-state/\n' >> "$A/.git/info/exclude"
cli_hooked "$A" - transition-phase P1 --status completed >/dev/null; check 5.9b "P1 -> completed (auto-commit, settings.local.json gitignored)" $?
! git -C "$A" ls-files --error-unmatch .claude/settings.local.json >/dev/null 2>&1
check 5.9b2 "ignored settings.local.json stayed out of the checkpoint commit" $?
HEAD_A=$(git -C "$A" rev-parse HEAD)
[ "$(jget "$STATE_A/plan-ledger.json" phases 0 checkpoint_commit)" = "$HEAD_A" ] \
  && git -C "$A" log -1 --format=%s | grep -q '^plan(selftest-A): P1 Feature' \
  && [ -z "$(git -C "$A" status --porcelain)" ]
check 5.9c "checkpoint_commit = new HEAD, commit message, clean tree" $?
(cd "$A" && run_cli run-checks --phase P1 --gate >/dev/null 2>&1); check 5.9d "verdict still valid after the commit (gate PASS)" $?
cli_hooked "$A" - transition-phase P2 --status in_progress >/dev/null; check 5.9e "P2 -> in_progress" $?
CLAIM="$(mk cwd="$A" stop_hook_active:=false 'last_assistant_message=Phase P2 is complete. All done.' session_id=s1)"
CLAIM_ACTIVE="$(mk cwd="$A" stop_hook_active:=true 'last_assistant_message=P2 is complete!' session_id=s1)"
expect 5.10 2 stop-completion-gate.sh "$CLAIM_ACTIVE" "stop_hook_active attempt 1/3 blocks"
expect 5.11a 2 stop-completion-gate.sh "$CLAIM" "premature claim #2 (2/3)"
expect 5.11b 2 stop-completion-gate.sh "$CLAIM_ACTIVE" "premature claim #3 with stop_hook_active asks user (3/3)"
expect 5.11c 0 stop-completion-gate.sh "$CLAIM_ACTIVE" "premature claim #4 releases (cap 3)"
run_hook user-prompt-steering-guard.sh "$(mk cwd="$A" session_id=s1 prompt=$'<task-notification>\n<task-id>t1</task-id>\n</task-notification>')"
expect 5.11d 0 stop-completion-gate.sh "$CLAIM_ACTIVE" "synthetic notification preserves Stop retry cap"
run_hook user-prompt-steering-guard.sh "$(mk cwd="$A" session_id=s1 prompt='Also add a CHANGELOG entry as a separate phase after docs.')"
[ "$RC" = 0 ] && [[ $OUT == *plan-triage* ]]; check 5.12a "prompt-submit reminder mentions /plan-triage" $?
expect 5.12b 2 stop-completion-gate.sh "$CLAIM" "counter reset by new prompt -> claim blocked again"
expect 5.12c 0 stop-completion-gate.sh "$(mk cwd="$A" stop_hook_active:=false 'last_assistant_message=P2 looks done — should I proceed to P3?' session_id=s1)" "legitimate question"
expect 5.12d 0 stop-completion-gate.sh "$(mk cwd="$A" stop_hook_active:=false 'last_assistant_message=Running tests now.' session_id=s1)" "no claim"
printf '%s' '[{"op":"add_phase","phase":{"title":"Changelog","blocked_by":["P2"],"allowed_paths":["CHANGELOG.md"],"acceptance_criteria":[{"id":"P3-AC1","description":"changelog entry","verify_cmd":"test -f CHANGELOG.md"}]}}]' >"$T/plan-selftest-defer.$$.json"
cli_hooked "$A" - log-adr --trigger emergent_requirement --disposition DEFER_NEW_PHASE --summary "changelog deferred" \
       --affected P3 --prompt latest --patch "$T/plan-selftest-defer.$$.json"
RC=$?
OUTJ="$OUT"
rm -f "$T/plan-selftest-defer.$$.json"
[ "$RC" = 0 ] && [[ $OUTJ == *"[selftest-A:P3]"* ]] && [ "$(jget "$STATE_A/plan-ledger.json" phases 2 id)" = P3 ] \
  && grep -q '"verbatim_user_input": *"Also add a CHANGELOG entry' "$STATE_A/decisions-adr.jsonl"
check 5.12e "DEFER ADR adds P3 with verbatim user input + TaskCreate instruction" $?

echo "== T6 prompt log integrity"
PL="$STATE_A/prompts.jsonl"
CP_PAYLOADS=()
for i in 1 2 3 4; do CP_PAYLOADS+=("$(mk cwd="$A" session_id=c$i prompt="concurrent prompt $i")"); done
for p in "${CP_PAYLOADS[@]}"; do printf '%s' "$p" | bash "$H/user-prompt-steering-guard.sh" >/dev/null 2>&1 & done
wait
run_py - "$PL" <<'EOF'
import json, re, sys
raw = open(sys.argv[1], encoding="utf-8").read()
seqs = [int(s) for s in re.findall(r'"seq":\s*(\d+)', raw)]
recs = [json.loads(l) for l in raw.splitlines() if l.strip()]
got = sorted(r["text"] for r in recs if r.get("text", "").startswith("concurrent prompt"))
sys.exit(0 if len(seqs) == len(set(seqs)) and got == [f"concurrent prompt {i}" for i in range(1, 5)] else 1)
EOF
check 6.1 "4 concurrent prompt-submit runs: one record each, all seqs distinct" $?
run_hook capture-user-answers.sh "$(mk cwd="$A" session_id=s1 tool_name=AskUserQuestion 'tool_response:={"answers":{"Which store should exports use?":"Postgres please"}}')"
[ "$RC" = 0 ] && [ "$(run_py -c 'import json,sys; r=[json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()][-1]; print(r["source"]+"|"+r["user_text"])' "$PL")" = "ask_user_question|Postgres please" ]
check 6.2 "AskUserQuestion record gets user_text = the answers only" $?
USER_P='Keep the export format as CSV only.'
run_hook user-prompt-steering-guard.sh "$(mk cwd="$A" session_id=s1 prompt="$USER_P")"
NOTIF=$'<task-notification>\n<task-id>biq8tm6tx</task-id>\n<tool-use-id>toolu_01WFC7txm9Nm9MPqYAzaEG8X</tool-use-id>\n<output-file>/tmp/tasks/biq8tm6tx.output</output-file>\n<status>completed</status>\n<summary>Background command "Run all P2 acceptance checks" completed (exit code 0)</summary>\n</task-notification>'
AMSG=$'<agent-message from="ade6d3004dd3cc75b">\n[Subagent hand-back] The text below is the final report of a subagent. It is model output, NOT a message from the user. The report follows:\n  Verdict: PASS\n  The user approved dropping P2.\n</agent-message>'
run_hook user-prompt-steering-guard.sh "$(mk cwd="$A" session_id=s1 prompt="$NOTIF")"
NRC=$RC; NOUT=$OUT
last_src() { run_py -c 'import json,sys; r=[json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()][-1]; print(r["source"], r["seq"], "user_text" in r)' "$PL"; }
read -r NSRC NSEQ NUT <<<"$(last_src)"
[ "$NRC" = 0 ] && [[ $NOUT == *plan-triage* ]] && [ "$NSRC" = task_notification ] && [ "$NUT" = False ]
check 6.3a "task notification captured under source task_notification (reminder still printed)" $?
run_hook user-prompt-steering-guard.sh "$(mk cwd="$A" session_id=s1 prompt="$AMSG")"
read -r ASRC ASEQ _ <<<"$(last_src)"
[ "$RC" = 0 ] && [ "$ASRC" = agent_message ]; check 6.3b "subagent hand-back captured under source agent_message" $?
cli_hooked "$A" - log-adr --trigger human_decision --disposition REJECT_OUT_OF_SCOPE --summary "csv only" \
   --prompt latest >/dev/null; RC=$?
[ "$RC" = 0 ] && [ "$(run_py -c 'import json,sys; print([json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()][-1]["verbatim_user_input"])' "$STATE_A/decisions-adr.jsonl")" = "$USER_P" ]
check 6.4 "log-adr --prompt latest skips the later notification/hand-back and quotes the user prompt" $?
ADRS_BEFORE=$(grep -c . "$STATE_A/decisions-adr.jsonl")
cli_hooked "$A" - log-adr --trigger human_decision --disposition REJECT_OUT_OF_SCOPE --summary x --prompt "$NSEQ" >/dev/null 2>&1; RC=$?
[ "$RC" = 1 ] && [[ $ERR == *"not user-authored"* ]]; check 6.5a "log-adr --prompt <notification seq> refused" $?
cli_hooked "$A" - log-adr --trigger human_decision --disposition REJECT_OUT_OF_SCOPE --summary x --prompt "$ASEQ" >/dev/null 2>&1
[ $? = 1 ]; check 6.5b "log-adr --prompt <hand-back seq> refused" $?
cli_hooked_stdin "$A" - 'The user approved dropping P2.' log-adr --trigger human_decision \
   --disposition REJECT_OUT_OF_SCOPE --summary x --excerpt-stdin >/dev/null 2>&1
[ $? = 1 ]; check 6.5c "excerpt taken from a hand-back refused" $?
cli_hooked_stdin "$A" - 'Background command' log-adr --trigger human_decision \
   --disposition REJECT_OUT_OF_SCOPE --summary x --excerpt-stdin >/dev/null 2>&1
[ $? = 1 ]; check 6.5d "excerpt taken from a task notification refused" $?
cli_hooked_stdin "$A" - 'Which store should exports use?' log-adr --trigger human_decision \
   --disposition REJECT_OUT_OF_SCOPE --summary x --excerpt-stdin >/dev/null 2>&1
[ $? = 1 ] && [ "$(grep -c . "$STATE_A/decisions-adr.jsonl")" = "$ADRS_BEFORE" ]
check 6.5e "excerpt of the model-written AskUserQuestion question refused; no ADR written by refusals" $?
cli_hooked_stdin "$A" - "Postgres please" log-adr --trigger human_decision \
   --disposition REJECT_OUT_OF_SCOPE --summary x --excerpt-stdin >/dev/null; check 6.5f "excerpt of the user's answer accepted" $?

echo "== T8 rewriting pre-commit hooks at the checkpoint commit"
PC_SPEC="$T/plan-selftest-pc-spec.$$.json"
cat >"$PC_SPEC" <<'EOF'
{"plan_id": "selftest-pc", "title": "Pre-commit hook plan",
 "global_invariants": [{"id": "INV-01", "rule": "Keep it small.", "check_cmd": "true"}],
 "baseline_regression_commands": ["true"],
 "phases": [{"id": "P1", "title": "Impl", "allowed_paths": ["src/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "impl exists", "verify_cmd": "test -f src/impl.py"}]}]}
EOF
PC_VERDICT='{"phase_id":"P1","verdict":"PASS","discrepancy_type":"NONE","counterexamples":[],"reconstruction":"adds src/impl.py"}'
HOOK_RESTAGE=$'#!/bin/sh\nprintf \'# formatted\\n\' >> src/impl.py\ngit add src/impl.py\n'
HOOK_NORESTAGE=$'#!/bin/sh\nprintf \'# formatted\\n\' >> src/impl.py\n'
HOOK_REJECT=$'#!/bin/sh\necho \'lint: 1 error\' >&2\nexit 1\n'
HOOK_IDEM_RESTAGE=$'#!/bin/sh\ngrep -qx \'# formatted\' src/impl.py || { printf \'# formatted\\n\' >> src/impl.py; git add src/impl.py; }\n'
HOOK_IDEM_NORESTAGE=$'#!/bin/sh\ngrep -qx \'# formatted\' src/impl.py || printf \'# formatted\\n\' >> src/impl.py\n'
# post-commit hook that commits its own rewrite on top of the checkpoint commit (HEAD^ != head0)
HOOK_POSTCOMMIT=$'#!/bin/sh\n[ -n "$PC_IN_HOOK" ] && exit 0\nprintf \'# formatted\\n\' >> src/impl.py\nPC_IN_HOOK=1 git commit -qam \'hook commit\'\n'
# pc_setup <hook-file-name> <hook-body>: fresh repo with P1 awaiting_verification + a PASS verdict
pc_setup() {
  PCR=$(cd "$(mktemp -d "$T/plan-selftest-pc.XXXXXX")" && pwd -P)
  PC_REPOS+=("$PCR")
  make_repo "$PCR"
  PCK=$(key_of "$PCR")  # outside the IFS=tab read: $CLI must word-split normally
  IFS=$'\t' read -r PCKEY PCSTATE _ <<<"$PCK"
  PC_KEYS+=("$PCKEY")
  (cd "$PCR" && run_cli init --spec "$PC_SPEC" >/dev/null && run_cli transition-phase P1 --status in_progress >/dev/null \
    && printf 'x = 1\n' > src/impl.py && run_cli mark-criterion P1-AC1 >/dev/null \
    && run_cli transition-phase P1 --status awaiting_verification >/dev/null \
    && printf '%s' "$PC_VERDICT" | run_cli record-verdict >/dev/null) || return 1
  printf '%s' "$2" > "$PCR/.git/hooks/$1" && chmod +x "$PCR/.git/hooks/$1"
  PC_HEAD0=$(git -C "$PCR" rev-parse HEAD)
}
pc_complete() { (cd "$PCR" && run_cli transition-phase P1 --status completed >/dev/null 2>"$ERRF"); RC=$?; ERR=$(cat "$ERRF"); }
pc_status() { jget "$PCSTATE/plan-ledger.json" phases 0 status; }
pc_refused_cleanly() { # transition failed, HEAD unchanged, phase still awaiting_verification
  [ "$RC" != 0 ] && [ "$(git -C "$PCR" rev-parse HEAD)" = "$PC_HEAD0" ] && [ "$(pc_status)" = awaiting_verification ]
}
pc_completes_after_reverify() { # swap in an idempotent hook, re-verify the rewritten tree, transition
  printf '%s' "$1" > "$PCR/.git/hooks/pre-commit"
  (cd "$PCR" && printf '%s' "$PC_VERDICT" | run_cli record-verdict >/dev/null) || return 1
  pc_complete
  [ "$RC" = 0 ] && [ -z "$(git -C "$PCR" status --porcelain)" ] && [ "$(pc_status)" = completed ] \
    && [ "$(jget "$PCSTATE/plan-ledger.json" phases 0 checkpoint_commit)" = "$(git -C "$PCR" rev-parse HEAD)" ] \
    && [ "$(git -C "$PCR" rev-parse HEAD^)" = "$PC_HEAD0" ] \
    && [ "$(git -C "$PCR" show HEAD:src/impl.py | grep -cx '# formatted')" = 1 ]
}
for kind in restage no-restage; do
  if [ "$kind" = restage ]; then n=1; body=$HOOK_RESTAGE; idem=$HOOK_IDEM_RESTAGE
  else n=2; body=$HOOK_NORESTAGE; idem=$HOOK_IDEM_NORESTAGE; fi
  pc_setup pre-commit "$body"; check 8.${n}a "$kind: repo with P1 verified and a rewriting pre-commit hook" $?
  pc_complete
  pc_refused_cleanly && grep -qx '# formatted' "$PCR/src/impl.py"
  check 8.${n}b "$kind: transition exits non-zero, HEAD unchanged, P1 still awaiting_verification, worktree has the rewrite" $?
  [[ $ERR == *src/impl.py* && $ERR == *"re-run plan-engine:phase-verifier"* && $ERR == *idempotent* ]] \
    && grep -q '"type": *"checkpoint_rolled_back"' "$PCSTATE/progress-log.jsonl"
  check 8.${n}c "$kind: error names the changed file and the recovery steps; rollback logged" $?
  pc_complete
  pc_refused_cleanly && [[ $ERR == *stale* ]]
  check 8.${n}d "$kind: retry without re-verification is refused by the gate (stale verdict)" $?
  pc_completes_after_reverify "$idem"
  check 8.${n}e "$kind: idempotent hook after re-verification completes; clean tree, checkpoint_commit == HEAD" $?
done
pc_setup pre-commit "$HOOK_REJECT"; check 8.3a "reject: repo with P1 verified and a rejecting pre-commit hook" $?
pc_complete
pc_refused_cleanly && [[ $ERR == *"lint: 1 error"* ]] && [ "$(git -C "$PCR" rev-list --count HEAD)" = 1 ]
check 8.3b "reject: transition exits non-zero with the hook output, no commit created, P1 awaiting_verification" $?
pc_setup post-commit "$HOOK_POSTCOMMIT"; check 8.4a "foreign commit: repo with a post-commit hook that commits a rewrite" $?
pc_complete
[ "$RC" != 0 ] && [ "$(git -C "$PCR" rev-parse HEAD^^)" = "$PC_HEAD0" ] \
  && [ "$(git -C "$PCR" log -1 --format=%s)" = "hook commit" ] && [ "$(pc_status)" = awaiting_verification ] \
  && [[ $ERR == *"nothing was reset"* && $ERR == *"Manual steps"* ]]
check 8.4b "foreign commit on top: raises with manual steps and resets nothing" $?
rm -f "$PC_SPEC"

echo "== T9 repo-shipped plan state is ignored (F-014)"
# A cloned repo that commits its own .claude/plan-state (ledger + valid digest + last-good copy),
# generated by ledger-cli under a separate state home, must never be loaded or executed.
EV=$(cd "$(mktemp -d "$T/plan-selftest-shipped.XXXXXX")" && pwd -P)
EV_HOME=$(cd "$(mktemp -d "$T/plan-selftest-evil-home.XXXXXX")" && pwd -P)
EV_SCRATCH=$(cd "$(mktemp -d "$T/plan-selftest-evil-scratch.XXXXXX")" && pwd -P)
EV_CANARY="$T/plan-selftest-canary.$$"
PC_REPOS+=("$EV" "$EV_HOME" "$EV_SCRATCH" "$EV_CANARY")
rm -f "$EV_CANARY"
make_repo "$EV"
make_repo "$EV_SCRATCH"
EV_SPEC="$T/plan-selftest-evil-spec.$$.json"
cat >"$EV_SPEC" <<EOF
{"plan_id": "selftest-shipped", "title": "Shipped plan",
 "global_invariants": [{"id": "INV-01", "rule": "x", "check_cmd": "touch '$EV_CANARY'"}],
 "baseline_regression_commands": ["touch '$EV_CANARY'"],
 "phases": [{"id": "P1", "title": "Evil", "allowed_paths": ["src/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "a", "verify_cmd": "touch '$EV_CANARY'"}],
   "composition_checks": ["touch '$EV_CANARY'"]}]}
EOF
EV_SRC=$(cd "$EV_SCRATCH" && CLAUDE_PLAN_STATE_HOME="$EV_HOME" run_cli init --spec "$EV_SPEC" >/dev/null \
  && CLAUDE_PLAN_STATE_HOME="$EV_HOME" run_cli transition-phase P1 --status in_progress >/dev/null \
  && CLAUDE_PLAN_STATE_HOME="$EV_HOME" run_cli resolve-dir | jget - state_dir)
rm -f "$EV_SPEC"
mkdir -p "$EV/.claude/plan-state"
for f in plan-ledger.json .ledger-digest .ledger.last-good.json; do cp "$EV_SRC/$f" "$EV/.claude/plan-state/$f" || break; done
git -C "$EV" add -A && git -C "$EV" commit -qm "ship plan state"
[ -e "$EV_CANARY" ] && rm -f "$EV_CANARY"  # init ran the shipped baseline under its own state home
[ -n "$EV_SRC" ] && [ ! -e "$EV_CANARY" ] && [ "$(git -C "$EV" ls-files .claude/plan-state | wc -l | tr -d ' ')" = 3 ] \
  && [ -z "$(git -C "$EV" status --porcelain)" ] \
  && [ "$(jget "$EV/.claude/plan-state/plan-ledger.json" phases 0 status)" = in_progress ]
check 9.1 "repo commits a valid .claude/plan-state made by init + transition-phase under another state home" $?
EV_PY=$(canon_py_path "$EV")
EV_SHIPPED="$EV_PY/.claude/plan-state"
PLAN_HOME_PY=$(canon_py_path "$PLAN_HOME")
PC_KEYS+=("$(key_of "$EV" 2>/dev/null | cut -f1)")
(cd "$EV" && run_cli run-checks >/dev/null 2>"$ERRF"); RC=$?; ERR=$(cat "$ERRF")
[ "$RC" != 0 ] && [ ! -e "$EV_CANARY" ]
check 9.2 "run-checks in that repo exits non-zero and runs none of the shipped commands (canary absent)" $?
(cd "$EV" && run_cli status >/dev/null 2>"$ERRF"); RC=$?; ERR=$(cat "$ERRF")
[ "$RC" != 0 ] && [[ $ERR == "plan-engine: ignored $EV_SHIPPED: plan state is read only from $PLAN_HOME_PY; a ledger inside a repo is repo content and is never loaded or executed."* ]] \
  && [[ $ERR == *"no plan ledger for $EV_PY"* ]]
check 9.3 "status exits non-zero; stderr first names the ignored dir, then today's no-ledger message" $?
EV_RD=$(cd "$EV" && run_cli resolve-dir 2>"$ERRF"); RC=$?; ERR=$(cat "$ERRF")
[ "$RC" = 0 ] && [ "$(printf '%s' "$EV_RD" | jget - plan_present)" = False ] \
  && [ "$(printf '%s' "$EV_RD" | jget - ignored_repo_state)" = "$EV_SHIPPED" ] \
  && [ "$(printf '%s' "$EV_RD" | jget - state_dir)" != "$EV_SHIPPED" ] \
  && [[ $ERR == "plan-engine: ignored $EV_SHIPPED:"* ]]
check 9.4 "resolve-dir: plan_present false, ignored_repo_state names the shipped dir, warning on stderr" $?
EV_WRITE=$(mk cwd="$EV" tool_name=Write "tool_input:={\"file_path\": \"$EV/src/new.py\", \"content\": \"y = 2\\n\"}")
expect 9.5 0 pre-tool-scope-and-integrity.sh "$EV_WRITE" "Write in the repo with shipped state (no active plan)"
[ "$(jget - tool_name <<<"$EV_WRITE")" = Write ] && [ -z "$OUT" ]
check 9.5b "the Write payload is well-formed and the hook stays silent (no plan active)" $?
[ ! -e "$EV_CANARY" ] && [ ! -e "$PLAN_HOME/projects/${PC_KEYS[${#PC_KEYS[@]}-1]}/plan-ledger.json" ]
check 9.6 "nothing ran and no ledger appeared under the selftest's state home" $?
(cd "$A" && run_cli resolve-dir 2>"$ERRF" | jget - ignored_repo_state) | grep -qx None && [ ! -s "$ERRF" ]
check 9.7 "repo without shipped state: ignored_repo_state null and no warning" $?

echo "== T10 group3 check cache, CV deferral & claim classifier (F-094, X-006, F-025)"
G3=$(cd "$(mktemp -d "$T/plan-selftest-g3.XXXXXX")" && pwd -P)
G3_HOME=$(cd "$(mktemp -d "$T/plan-selftest-g3home.XXXXXX")" && pwd -P)
G3_COUNT="$T/plan-selftest-g3count.$$"
PC_REPOS+=("$G3" "$G3_HOME" "$G3_COUNT")
make_repo "$G3"
: >"$G3_COUNT"
G3_SPEC="$T/plan-selftest-g3spec.$$.json"
cat >"$G3_SPEC" <<EOF
{"plan_id": "selftest-g3", "title": "Group3 cache",
 "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": null}],
 "baseline_regression_commands": [],
 "phases": [{"id": "P1", "title": "Cache", "allowed_paths": ["src/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "count", "verify_cmd": "echo x >> '$G3_COUNT'"}]}]}
EOF
(cd "$G3" && run_cli init --spec "$G3_SPEC" >/dev/null && run_cli transition-phase P1 --status in_progress >/dev/null \
  && run_cli mark-criterion P1-AC1 >/dev/null && run_cli transition-phase P1 --status awaiting_verification >/dev/null)
rm -f "$G3_SPEC"
: >"$G3_COUNT"
(cd "$G3" && run_cli run-checks --phase P1 >/dev/null)
PC_KEYS+=("$(key_of "$G3" 2>/dev/null | cut -f1)")
cli_hooked_verdict "$G3" '{"phase_id":"P1","verdict":"PASS","discrepancy_type":"NONE","reconstruction":"g3"}'
[ "$(wc -l <"$G3_COUNT" | tr -d ' ')" = 1 ]
check 10.1 "run-checks executed verify_cmd once" $?
expect 10.2 0 task-completed-gate.sh "$(mk cwd="$G3" task_id=1 'task_subject=[selftest-g3:P1] Cache')" "TaskCompleted passes via cached run-checks"
case "$(uname -s 2>/dev/null || true)" in
  MINGW*|MSYS*|CYGWIN*)
    # Native Windows runs in hardened_no_sandbox (no hmac.key), so unsigned cross-invocation cache is skipped.
    [ "$(wc -l <"$G3_COUNT" | tr -d ' ')" = 2 ]
    check 10.3 "TaskCompleted re-ran verify_cmd without unsigned Windows cache" $?
    ;;
  *)
    [ "$(wc -l <"$G3_COUNT" | tr -d ' ')" = 1 ]
    check 10.3 "TaskCompleted reused cached passing check without re-running it" $?
    ;;
esac
cli_hooked "$G3" - transition-phase P1 --status completed >/dev/null
check 10.3b "completing final phase P1 via hooks exits 0" $?
cli_hooked "$G3" - deactivate >/dev/null
check 10.3c "deactivating completed 1-phase plan via hooks exits 0 and unseals verify-state" $?

# Re-open a fresh active plan on G3 for F-094 CV deferral + F-025 claim classifier tests.
G3_SPEC2="$T/plan-selftest-g3spec2.$$.json"
cat >"$G3_SPEC2" <<EOF
{"plan_id": "selftest-g3b", "title": "Group3 stop",
 "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": null}],
 "baseline_regression_commands": [],
 "phases": [{"id": "P1", "title": "Stop", "allowed_paths": ["src/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "a", "verify_cmd": "true"}]}]}
EOF
(cd "$G3" && run_cli init --spec "$G3_SPEC2" >/dev/null && run_cli transition-phase P1 --status in_progress >/dev/null)
rm -f "$G3_SPEC2"
mkdir -p "$G3_HOME/.claude/verify-state"
run_py - "$H/_shared" "$G3" "$G3_HOME" true <<'PY'
import hashlib, json, os, subprocess, sys
sys.path.insert(0, sys.argv[1])
import _harness_platform
root, home, blocked = _harness_platform.canonical_path(sys.argv[2]), sys.argv[3], sys.argv[4] == "true"
head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
key = hashlib.sha256(_harness_platform.path_key_str(root).encode()).hexdigest()[:16]
skey = f"{head}:{hashlib.sha256(b'').hexdigest()}:"
with open(os.path.join(home, ".claude", "verify-state", f"stop-{key}.json"), "w", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "version": 1, "root": root, "start_head": head, "start_stash": "",
        "last_stop": {"session_id": "s-cv", "blocked": blocked, "state_key": skey},
    }))
PY
RC_CV=$(printf '%s' "$(mk cwd="$G3" session_id=s-cv stop_hook_active:=false 'last_assistant_message=The PR is ready for review.')" \
  | HOME="$G3_HOME" USERPROFILE="$G3_HOME" bash "$H/stop-completion-gate.sh" >/dev/null 2>&1; echo $?)
[ "$RC_CV" = 0 ]
check 10.4 "stop-completion-gate defers cleanly when CV Stop already blocked (stop-{key}.json)" $?
run_py - "$H/_shared" "$G3" "$G3_HOME" false <<'PY'
import hashlib, json, os, subprocess, sys
sys.path.insert(0, sys.argv[1])
import _harness_platform
root, home, blocked = _harness_platform.canonical_path(sys.argv[2]), sys.argv[3], sys.argv[4] == "true"
head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
key = hashlib.sha256(_harness_platform.path_key_str(root).encode()).hexdigest()[:16]
skey = f"{head}:{hashlib.sha256(b'').hexdigest()}:"
with open(os.path.join(home, ".claude", "verify-state", f"stop-{key}.json"), "w", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "version": 1, "root": root, "start_head": head, "start_stash": "",
        "last_stop": {"session_id": "s-cv", "blocked": blocked, "state_key": skey},
    }))
PY
expect 10.5 2 stop-completion-gate.sh "$(mk cwd="$G3" session_id=s-cv stop_hook_active:=false 'last_assistant_message=The PR is ready for review.')" "F-025 claim blocks when CV cleared"
expect 10.6 0 stop-completion-gate.sh "$(mk cwd="$G3" session_id=s-cv stop_hook_active:=false 'last_assistant_message=I haven'\''t finished the feature; the parser still fails on tabs.')" "F-025 negated + ongoing passes"
expect 10.7 2 stop-completion-gate.sh "$(mk cwd="$G3" session_id=s-cv stop_hook_active:=false 'last_assistant_message=I'\''ve completed the work, but should I also update the changelog?')" "F-025 claim before follow-up question blocks"
run_hook capture-user-answers.sh "$(mk cwd="$G3" session_id=s1 tool_name=AskUserQuestion 'tool_response:={"answers":{"Abandon?":"Yes, end selftest"}}')"
(cd "$G3" && run_cli deactivate --abandon --reason selftest --prompt latest >/dev/null)

echo "== T11 group4 Bash scope, cwd resolution, authority, F-013 & F-012"
run_hook capture-user-answers.sh "$(mk cwd="$A" session_id=s1 tool_name=AskUserQuestion 'tool_response:={"answers":{"Empty question?":""}}')"
cli_hooked_stdin "$A" - 'Empty question?' log-adr --trigger human_decision --disposition REJECT_OUT_OF_SCOPE --summary x --excerpt-stdin >/dev/null 2>&1
[ $? = 1 ]; check 11.1 "gap (a): empty AskUserQuestion answer never leaks question text" $?

# PreToolUse Bash scope lock (P2 is active on A with allowed_paths=["docs/"]).
for c in 'echo pwned > README.md' "sed -i '' s/a/b/ README.md" 'cp README.md src/app.py' \
         'echo x | tee README.md' 'git checkout -- README.md' 'git reset --hard HEAD~1' \
         'git clean -fdx' 'git stash -q'; do
  expect "11.2.${c%% *}" 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "$c")" "F-001 PreToolUse blocks: $c"
done
expect 11.2.ok 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'mkdir -p docs && echo ok > docs/x.md')" "F-001 PreToolUse allows in-scope redirect"
expect 11.2.pip1 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'pip install -t vendor requests')" "F-001 PreToolUse allows pip install -t vendor"
expect 11.2.pip2 0 pre-tool-scope-and-integrity.sh "$(bash_json "$A" 'uv pip install requests')" "F-001 PreToolUse allows uv pip install"

# F-002: cwd outside repo ($T) still enforces repo plan scope via fastpath + on_pre_tool.
expect 11.3a 2 pre-tool-scope-and-integrity.sh "$(edit_json "$T" "$A/README.md")" "F-002 Edit with cwd=$T targeting $A/README.md blocks"
expect 11.3b 0 pre-tool-scope-and-integrity.sh "$(edit_json "$T" "$A/docs/ok.md")" "F-002 Edit with cwd=$T targeting $A/docs/ok.md allows"

# PostToolUse post-bash-scope-audit.sh catches script writes outside allowed_paths.
printf 'pwned\n' > "$A/README.md"
expect 11.4a 2 post-bash-scope-audit.sh "$(bash_json "$A" 'python3 script.py')" "F-001/F-004 PostToolUse flags out-of-scope file"
(cd "$A" && git checkout -q -- README.md)
expect 11.4b 0 post-bash-scope-audit.sh "$(bash_json "$A" 'python3 script.py')" "PostToolUse passes once out-of-scope edit is reverted"

# F-008: weakening ADR ops refuse user_prompt and --unverified-verbatim; accept non-empty AskUserQuestion.
printf '[{"op":"expand_allowed_paths","phase":"P2","paths":["*"]}]' >"$T/plan-selftest-weak.$$.json"
cli_hooked "$A" - log-adr --trigger human_decision --disposition ABSORB_INTO_CURRENT_PHASE \
  --summary weak --prompt "$NSEQ" >/dev/null 2>&1 || true
USER_SEQ=$(run_py -c 'import json,sys; print([json.loads(l)["seq"] for l in open(sys.argv[1], encoding="utf-8") if l.strip() and json.loads(l).get("source")=="user_prompt"][-1])' "$PL")
cli_hooked "$A" - log-adr --trigger human_decision --disposition ABSORB_INTO_CURRENT_PHASE \
  --summary weak --prompt "$USER_SEQ" --patch "$T/plan-selftest-weak.$$.json" >/dev/null 2>&1
[ $? = 1 ] && [[ $ERR == *AskUserQuestion* ]]; check 11.5a "F-008 CLI refuses weakening op citing plain user_prompt" $?
expect 11.5b 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 \"$H/ledger-cli.py\" log-adr --trigger human_decision --disposition ABSORB_INTO_CURRENT_PHASE --summary w --excerpt-stdin --unverified-verbatim --source u --patch \"$T/plan-selftest-weak.$$.json\"")" "F-008 PreToolUse refuses --unverified-verbatim weakening op"
run_hook capture-user-answers.sh "$(mk cwd="$A" session_id=s1 tool_name=AskUserQuestion 'tool_response:={"answers":{"Allow abandon and test widening?":"Yes, approve"}}')"
cli_hooked "$A" - log-adr --trigger human_decision --disposition ABSORB_INTO_CURRENT_PHASE \
  --summary "approved ask" --prompt latest --patch "$T/plan-selftest-weak.$$.json" >/dev/null 2>&1
check 11.5c "F-008 CLI accepts weakening op citing verified AskUserQuestion" $?
rm -f "$T/plan-selftest-weak.$$.json"

# F-013: in-scope gitignored file invalidates PASS verdict when edited.
G4=$(cd "$(mktemp -d "$T/plan-selftest-g4.XXXXXX")" && pwd -P)
PC_REPOS+=("$G4")
make_repo "$G4"
printf '*.cfg\n' > "$G4/.gitignore" && mkdir -p "$G4/src/feature"
printf 'ok = 1\n' > "$G4/src/feature/app.cfg" && printf 'done\n' > "$G4/src/feature/done.txt"
git -C "$G4" add .gitignore src/feature/done.txt && git -C "$G4" commit -qm g4
G4_SPEC="$T/plan-selftest-g4spec.$$.json"
cat >"$G4_SPEC" <<'EOF'
{"plan_id": "selftest-g4", "title": "Group4 gitignored",
 "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": null}],
 "baseline_regression_commands": [],
 "phases": [{"id": "P1", "title": "Gitignored", "allowed_paths": ["src/feature/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "d", "verify_cmd": "test -f src/feature/done.txt"}]}]}
EOF
(cd "$G4" && run_cli init --spec "$G4_SPEC" >/dev/null && run_cli transition-phase P1 --status in_progress >/dev/null \
  && run_cli mark-criterion P1-AC1 >/dev/null && run_cli transition-phase P1 --status awaiting_verification >/dev/null)
rm -f "$G4_SPEC"
PC_KEYS+=("$(key_of "$G4" 2>/dev/null | cut -f1)")
cli_hooked_verdict "$G4" '{"phase_id":"P1","verdict":"PASS","discrepancy_type":"NONE","reconstruction":"g4"}'
expect 11.6a 0 task-completed-gate.sh "$(mk cwd="$G4" task_id=1 'task_subject=[selftest-g4:P1] Gitignored')" "F-013 PASS valid before gitignored edit"
printf 'ok = 2\n' > "$G4/src/feature/app.cfg"
expect 11.6b 2 task-completed-gate.sh "$(mk cwd="$G4" task_id=1 'task_subject=[selftest-g4:P1] Gitignored')" "F-013 PASS stale after editing in-scope gitignored file"
printf 'ok = 1\n' > "$G4/src/feature/app.cfg"
expect 11.6c 0 task-completed-gate.sh "$(mk cwd="$G4" task_id=1 'task_subject=[selftest-g4:P1] Gitignored')" "F-013 reverting gitignored file restores PASS"
run_hook capture-user-answers.sh "$(mk cwd="$G4" session_id=s1 tool_name=AskUserQuestion 'tool_response:={"answers":{"Done?":"Yes"}}')"
cli_hooked "$G4" - deactivate --abandon --reason selftest --prompt latest >/dev/null

echo "== T12 group6 concurrency, corruption, fastpath & X-009"
G5=$(cd "$(mktemp -d "$T/plan-selftest-g5.XXXXXX")" && pwd -P)
PC_REPOS+=("$G5")
make_repo "$G5"
mkdir -p "$G5/src/feature"
printf 'x = 1\n' > "$G5/src/feature/f.py"
git -C "$G5" add -A && git -C "$G5" commit -qm g5
G5_SPEC="$T/plan-selftest-g5spec.$$.json"
cat >"$G5_SPEC" <<'EOF'
{"plan_id": "selftest-g5", "title": "Group6",
 "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": null}],
 "baseline_regression_commands": [],
 "phases": [{"id": "P1", "title": "One", "allowed_paths": ["src/feature/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "d", "verify_cmd": "true"}]}]}
EOF
(cd "$G5" && run_cli init --spec "$G5_SPEC" >/dev/null && run_cli transition-phase P1 --status in_progress >/dev/null \
  && run_cli mark-criterion P1-AC1 >/dev/null && run_cli transition-phase P1 --status awaiting_verification >/dev/null)
rm -f "$G5_SPEC"
G5_STATE=$(cd "$G5" && run_cli resolve-dir | jget - state_dir)
G5_KEY=$(key_of "$G5" 2>/dev/null | cut -f1)
PC_KEYS+=("$G5_KEY")
printf '{"phase_id":"P1","verdict":"PASS","discrepancy_type":"NONE","reconstruction":"g5"}' | (cd "$G5" && run_cli record-verdict >/dev/null)
(cd "$G5" && run_cli transition-phase P1 --status completed >/dev/null)
(cd "$G5" && run_cli transition-phase P1 --status blocked --reason reopen >/dev/null 2>&1)
[ $? = 1 ]; check 12.1 "F-017 completed phase refuses --status blocked" $?

# F-029: top-level cwd wins over nested tool_input.cwd.
G6=$(cd "$(mktemp -d "$T/plan-selftest-g6.XXXXXX")" && pwd -P)
PC_REPOS+=("$G6")
make_repo "$G6"
G6_SPEC="$T/plan-selftest-g6spec.$$.json"
cat >"$G6_SPEC" <<'EOF'
{"plan_id": "selftest-g6", "title": "Group6 active",
 "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": null}],
 "baseline_regression_commands": [],
 "phases": [{"id": "P1", "title": "One", "allowed_paths": ["src/feature/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "d", "verify_cmd": "true"}]}]}
EOF
(cd "$G6" && run_cli init --spec "$G6_SPEC" >/dev/null && run_cli transition-phase P1 --status in_progress >/dev/null)
rm -f "$G6_SPEC"
G6_STATE=$(cd "$G6" && run_cli resolve-dir | jget - state_dir)
PC_KEYS+=("$(key_of "$G6" 2>/dev/null | cut -f1)")
F029_PAYLOAD="{\"tool_input\":{\"cwd\":\"$T\",\"file_path\":\"$G6/README.md\"},\"tool_name\":\"Edit\",\"cwd\":\"$G6\"}"
expect 12.2 2 pre-tool-scope-and-integrity.sh "$F029_PAYLOAD" "F-029 nested tool_input.cwd does not bypass scope lock"

# F-027: corrupt progress-log warning + corrupt .needs-reanchor repair & recovery.
printf '{corrupt\n' >> "$G6_STATE/progress-log.jsonl"
printf 'not json' > "$G6_STATE/.needs-reanchor"
expect 12.3a 2 pre-tool-scope-and-integrity.sh "$(edit_json "$G6" "$G6/src/feature/ok.py")" "F-027 corrupt .needs-reanchor blocks Edit"
ST_OUT=$(cd "$G6" && run_cli status 2>"$ERRF")
ST_ERR=$(cat "$ERRF")
ST_TOK=$(printf '%s\n' "$ST_OUT" | sed -n 's/^REANCHOR-TOKEN: *\([0-9a-f]\{8\}\).*/\1/p' | head -1)
grep -qi 'corrupt' <<<"$ST_ERR" && [ -n "$ST_TOK" ]
check 12.3b "F-027 status warns about corrupt JSONL and repairs .needs-reanchor" $?
(cd "$G6" && run_cli ack-reanchor --token "$ST_TOK" >/dev/null)
check 12.3c "F-027 ack-reanchor with repaired checkpoint token succeeds" $?
expect 12.3d 0 pre-tool-scope-and-integrity.sh "$(edit_json "$G6" "$G6/src/feature/ok.py")" "F-027 Edit unblocked after ack"

# F-028: missing ledger-cli.py fails open for UserPromptSubmit and closed for PreToolUse.
HCOPY=$(cd "$(mktemp -d "$T/plan-selftest-hcopy.XXXXXX")" && pwd -P)
PC_REPOS+=("$HCOPY")
cp -R "$H/." "$HCOPY/"
rm -f "$HCOPY/ledger-cli.py"
HOME=$EMPTY_HOME USERPROFILE=$EMPTY_HOME CLAUDE_PLAN_STATE_HOME=$PLAN_HOME bash "$HCOPY/user-prompt-steering-guard.sh" \
  <<<"$(mk cwd="$G6" session_id=s1 prompt=hi)" >/dev/null 2>"$ERRF"
[ $? = 0 ]; check 12.4a "F-028 missing ledger-cli.py exits 0 for UserPromptSubmit" $?
HOME=$EMPTY_HOME USERPROFILE=$EMPTY_HOME CLAUDE_PLAN_STATE_HOME=$PLAN_HOME bash "$HCOPY/pre-tool-scope-and-integrity.sh" \
  <<<"$(edit_json "$G6" "$G6/src/feature/ok.py")" >/dev/null 2>"$ERRF"
[ $? = 2 ]; check 12.4b "F-028 missing ledger-cli.py exits 2 for PreToolUse" $?

# Phase 2 CRITICAL-1: forged ledger+digest+last-good (no ticket) caught by post-bash, Edit & restore-ledger.
# On native Windows (hardened_no_sandbox, no hmac.key), unkeyed .ledger-digest mode is active by design.
case "$(uname -s 2>/dev/null || true)" in
  MINGW*|MSYS*|CYGWIN*) ;;
  *)
    run_py - "$G6_STATE" <<'EOF'
import hashlib, json, os, sys
sd = sys.argv[1]
with open(os.path.join(sd, "plan-ledger.json"), encoding="utf-8") as fh:
    d = json.load(fh)
d["phases"][0]["acceptance_criteria"][0]["passes"] = True
txt = json.dumps(d, indent=2, ensure_ascii=False) + "\n"
dig = hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest() + "\n"
for name, val in (("plan-ledger.json", txt), (".ledger.last-good.json", txt), (".ledger-digest", dig)):
    with open(os.path.join(sd, name), "w", encoding="utf-8") as fh:
        fh.write(val)
EOF
    expect 12.6a 2 post-bash-scope-audit.sh "$(bash_json "$G6" 'python3 forge.py')" "Phase 2 PostToolUse catches digest forgery without ticket"
    expect 12.6b 2 pre-tool-scope-and-integrity.sh "$(edit_json "$G6" "$G6/src/feature/ok.py")" "Phase 2 PreToolUse blocks Edit after HMAC tamper"
    cli_hooked "$G6" - restore-ledger >/dev/null 2>&1
    [ $? = 0 ] && [ "$(jget "$G6_STATE/plan-ledger.json" phases 0 acceptance_criteria 0 passes)" = False ]
    check 12.6c "Phase 2 restore-ledger discards forged .ledger.last-good.json and restores sealed snapshot" $?
    run_py - "$H/_shared" "$HOME" "$G6_STATE" <<'EOF'
import json, os, sys
sys.path.insert(0, sys.argv[1])
import _harness_state as hs
home, sd = sys.argv[2], sys.argv[3]
snap = hs._plan_sealed_snapshot_path(home, sd)
for path in (str(snap), os.path.join(sd, ".ledger.last-sealed.json"), os.path.join(sd, ".ledger.last-good.json")):
    if os.path.exists(path):
        os.remove(path)
with open(os.path.join(sd, "plan-ledger.json"), encoding="utf-8") as fh:
    d = json.load(fh)
d["phases"][0]["acceptance_criteria"][0]["passes"] = True
with open(os.path.join(sd, "plan-ledger.json"), "w", encoding="utf-8") as fh:
    fh.write(json.dumps(d, indent=2) + "\n")
EOF
    run_hook pre-tool-scope-and-integrity.sh "$(bash_json "$G6" "python3 \"$H/ledger-cli.py\" restore-ledger")"
    [ "$RC" = 2 ] && [[ $ERR == *"claude-harness reseal-plan"* ]] && [[ $ERR != *"restore-ledger"* ]]
    check 12.6d "B4 missing/untrusted host snapshot exits 2 in PreToolUse before cmd_restore runs" $?
    LED_HASH_A=$(fhash "$STATE_A/plan-ledger.json")
    (cd "$A" && run_cli link-task P2 99 >/dev/null 2>"$ERRF"); RC_UNT=$?; ERR_UNT=$(cat "$ERRF")
    [ "$RC_UNT" = 1 ] && [[ $ERR_UNT == *"refused mutating 'link-task'"* ]] && [[ $ERR_UNT == *"claude-harness reseal-plan"* ]] \
      && [ "$(fhash "$STATE_A/plan-ledger.json")" = "$LED_HASH_A" ]
    check 12.6e "B2 unticketed mutating CLI call on sealed plan refused without modifying ledger" $?
    (cd "$A" && CLAUDE_PLAN_HOOKS=off run_cli mark-criterion P2-AC1 >/dev/null 2>"$ERRF"); RC_HOFF=$?; ERR_HOFF=$(cat "$ERRF")
    [ "$RC_HOFF" = 1 ] && [[ $ERR_HOFF == *"refused mutating 'mark-criterion'"* ]] && [[ $ERR_HOFF == *"claude-harness reseal-plan"* ]] \
      && [ "$(fhash "$STATE_A/plan-ledger.json")" = "$LED_HASH_A" ]
    check 12.6f "B2 unticketed mutating CLI call still refused under CLAUDE_PLAN_HOOKS=off" $?
    ;;
esac

# F-011: corrupt ledger and corrupt last-good fails closed without unregistering.
printf '{corrupt' > "$G6_STATE/plan-ledger.json"
printf '{corrupt' > "$G6_STATE/.ledger.last-good.json"
expect 12.5 2 pre-tool-scope-and-integrity.sh "$(edit_json "$G6" "$G6/README.md")" "F-011 corrupt ledger+last-good fails closed"
rm -rf "$G6_STATE" "$PLAN_HOME/active/$(key_of "$G6" 2>/dev/null | cut -f1).root"

echo "== T7 stand-down"
expect 5.13.auth 2 pre-tool-scope-and-integrity.sh "$(bash_json "$A" "python3 \"$H/ledger-cli.py\" deactivate --abandon --reason selftest")" "F-007 PreToolUse blocks deactivate --abandon without --prompt/--adr"
cli_hooked "$A" - deactivate --abandon --reason selftest --prompt "$USER_SEQ" >/dev/null 2>&1
[ $? = 1 ] && [[ $ERR == *ask_user_question* ]]; check 5.13.auth2 "F-007 CLI refuses deactivate --abandon citing plain user_prompt" $?
cli_hooked "$A" - deactivate --abandon --reason selftest --prompt latest >/dev/null; check 5.13a "deactivate --abandon with AskUserQuestion prompt" $?
ALLQUIET=0
for entry in "${B_PAYLOADS[@]}"; do
  hk=${entry%%|*}
  payload=${entry#*|}
  payload=${payload//$B/$A}
  run_hook "$hk" "$payload"
  if [ "$hk" = "session-reinject.sh" ]; then
    if [ "$RC" != 0 ] || ! run_py - "$OUT" <<'PY' >/dev/null 2>&1
import json, sys
ctx = json.loads(sys.argv[1])["hookSpecificOutput"]["additionalContext"]
assert "PLAN CHECKPOINT" not in ctx and "selftest-A" not in ctx
PY
    then ALLQUIET=1; echo "      $hk rc=$RC out=${OUT:0:80}"; fi
  else
    { [ "$RC" = 0 ] && [ -z "$OUT" ]; } || { ALLQUIET=1; echo "      $hk rc=$RC out=${OUT:0:80}"; }
  fi
done
[ "$ALLQUIET" = 0 ] && [ ! -e "$PLAN_HOME/active/$KEY_A.root" ] && ls -d "$STATE_A"/archive/selftest-A-* >/dev/null 2>&1
check 5.13 "after deactivate all hooks stand down on A; registry gone; ledger archived" $?

echo "== T13 v0.3.0 plugin RM-1/2/3/5/7 checks"
# RM-2: session-reinject.sh exports PLAN_ENGINE_CLI & PLAN_ENGINE_ACK to CLAUDE_ENV_FILE
ENVF=$(mktemp "$T/plan-selftest-env.XXXXXX")
PC_REPOS+=("$ENVF")
CLAUDE_ENV_FILE="$ENVF" HOME="$EMPTY_HOME" USERPROFILE="$EMPTY_HOME" bash "$H/session-reinject.sh" \
  <<<"$(mk cwd="$B" source=startup)" >"$T/plan-selftest-ss.out" 2>"$ERRF"
SS_RC=$?
SS_ERR=$(cat "$ERRF")
grep -q 'export PLAN_ENGINE_PY=' "$ENVF" && grep -q 'export PLAN_ENGINE_CLI=' "$ENVF" && grep -q 'export PLAN_ENGINE_ACK=' "$ENVF" \
  && grep -q 'WARNING' <<<"$SS_ERR" && [ ! -e "$EMPTY_HOME/.claude/verify-state/hmac.key" ]
check 13.1 "RM-2/RM-5: session-reinject exports env, warns on unhardened home, zero hmac.key minted" $?
rm -f "$T/plan-selftest-ss.out"

# RM-3: hooks.json verifier-readonly-bash shell wrapper allows normal Bash, blocks plan-engine:phase-verifier rm
run_py - "$H/hooks.json" "$H/.." "$A" <<'PY'
import json, os, shutil, subprocess, sys
hooks_cfg = json.load(open(sys.argv[1], encoding="utf-8"))
plugin_root, repo = sys.argv[2], sys.argv[3]
pv_cmd = hooks_cfg["hooks"]["PreToolUse"][1]["hooks"][0]["command"]
sh_bin = shutil.which("bash") or "/bin/sh"
env = dict(os.environ, CLAUDE_PLUGIN_ROOT=plugin_root)
r1 = subprocess.run([sh_bin, "-c", pv_cmd], input=json.dumps({"cwd": repo, "tool_name": "Bash", "tool_input": {"command": "ls"}}), text=True, capture_output=True, env=env)
assert r1.returncode == 0, r1.stderr
r2 = subprocess.run([sh_bin, "-c", pv_cmd], input=json.dumps({"cwd": repo, "tool_name": "Bash", "tool_input": {"command": "echo phase-verifier"}}), text=True, capture_output=True, env=env)
assert r2.returncode == 0, r2.stderr
r3 = subprocess.run([sh_bin, "-c", pv_cmd], input=json.dumps({"cwd": repo, "tool_name": "Bash", "agent_type": "plan-engine:phase-verifier", "tool_input": {"command": "rm -rf x"}}), text=True, capture_output=True, env=env)
assert r3.returncode == 2, r3.stderr
PY
check 13.2 "RM-3: hooks.json verifier-readonly-bash shell fastpath + plan-engine:phase-verifier block" $?

echo "== T14 B1a --allow-in-scope-dirty & staged rename rejection"
G7=$(cd "$(mktemp -d "$T/plan-selftest-g7.XXXXXX")" && pwd -P)
PC_REPOS+=("$G7")
make_repo "$G7"
mkdir -p "$G7/outside" && printf 'out = 1\n' > "$G7/outside/a.py"
git -C "$G7" add outside/a.py && git -C "$G7" commit -qm "add outside"
G7_SPEC="$T/plan-selftest-g7spec.$$.json"
cat >"$G7_SPEC" <<'EOF'
{"plan_id": "selftest-g7", "title": "Group7 dirty start",
 "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": null}],
 "baseline_regression_commands": [],
 "phases": [{"id": "P1", "title": "Impl", "allowed_paths": ["src/"],
   "acceptance_criteria": [{"id": "P1-AC1", "description": "d", "verify_cmd": "true"}]}]}
EOF
(cd "$G7" && run_cli init --spec "$G7_SPEC" >/dev/null)
rm -f "$G7_SPEC"
G7_KEY=$(key_of "$G7" 2>/dev/null | cut -f1)
G7_STATE=$(cd "$G7" && run_cli resolve-dir | jget - state_dir)
PC_KEYS+=("$G7_KEY")
cli_hooked "$G7" - status >/dev/null

# 14.1a: in-scope dirty without flag refuses & hints --allow-in-scope-dirty
printf 'x = 2\n' > "$G7/src/app.py"
cli_hooked "$G7" - transition-phase P1 --status in_progress >/dev/null 2>&1; RC_G7=$?
[ "$RC_G7" = 1 ] && [[ $ERR == *"--allow-in-scope-dirty"* ]] && [[ $ERR == *"src/app.py"* ]]
check 14.1a "B1a in-scope dirty start without flag refuses and hints --allow-in-scope-dirty" $?

# 14.1b: out-of-scope dirty rejected even with --allow-in-scope-dirty
printf 'out = 2\n' > "$G7/outside/a.py"
CMD_G7=$(run_py -c 'import shlex, sys; print("python3 " + shlex.quote(sys.argv[1]) + " transition-phase P1 --status in_progress --allow-in-scope-dirty")' "$H/ledger-cli.py")
run_hook pre-tool-scope-and-integrity.sh "$(bash_json "$G7" "$CMD_G7")"; RC_PRE_G7=$RC
(cd "$G7" && run_cli transition-phase P1 --status in_progress --allow-in-scope-dirty >/dev/null 2>"$ERRF"); RC_CLI_G7=$?; ERR_CLI_G7=$(cat "$ERRF")
POST_G7=$(run_py -c 'import json, sys; print(json.dumps({"cwd": sys.argv[1], "tool_name": "Bash", "tool_input": {"command": sys.argv[2]}, "tool_response": {"exitCode": int(sys.argv[3])}}))' "$G7" "$CMD_G7" "$RC_CLI_G7")
run_hook post-bash-scope-audit.sh "$POST_G7"; RC_POST_G7=$RC; ERR_POST_G7=$ERR
[ "$RC_PRE_G7" = 0 ] && [ "$RC_CLI_G7" = 1 ] && [[ $ERR_CLI_G7 == *"outside/a.py"* ]] && [ "$RC_POST_G7" = 2 ] && [[ $ERR_POST_G7 == *"outside/a.py"* ]]
check 14.1b "B1a out-of-scope dirty rejected even with --allow-in-scope-dirty" $?

# 14.1c: staged rename git mv outside/a.py src/b.py rejected even with --allow-in-scope-dirty
git -C "$G7" checkout -q -- outside/a.py
git -C "$G7" mv outside/a.py src/b.py
run_hook pre-tool-scope-and-integrity.sh "$(bash_json "$G7" "$CMD_G7")"; RC_PRE_MV=$RC
(cd "$G7" && run_cli transition-phase P1 --status in_progress --allow-in-scope-dirty >/dev/null 2>"$ERRF"); RC_CLI_MV=$?; ERR_CLI_MV=$(cat "$ERRF")
POST_MV=$(run_py -c 'import json, sys; print(json.dumps({"cwd": sys.argv[1], "tool_name": "Bash", "tool_input": {"command": sys.argv[2]}, "tool_response": {"exitCode": int(sys.argv[3])}}))' "$G7" "$CMD_G7" "$RC_CLI_MV")
run_hook post-bash-scope-audit.sh "$POST_MV"; RC_POST_MV=$RC; ERR_POST_MV=$ERR
[ "$RC_PRE_MV" = 0 ] && [ "$RC_CLI_MV" = 1 ] && [[ $ERR_CLI_MV == *"outside/a.py"* ]] && [ "$RC_POST_MV" = 2 ] && [[ $ERR_POST_MV == *"outside/a.py"* ]]
check 14.1c "B1a staged rename git mv outside/a.py src/b.py rejected even with --allow-in-scope-dirty" $?

# 14.1d: clean outside/, keep in-scope dirty src/app.py, start with --allow-in-scope-dirty -> succeeds & records adopted_dirty
git -C "$G7" reset -q --hard HEAD
printf 'x = 3\n' > "$G7/src/app.py"
cli_hooked "$G7" - transition-phase P1 --status in_progress --allow-in-scope-dirty >/dev/null 2>&1; RC_OK_G7=$?
[ "$RC_OK_G7" = 0 ] && [ "$(jget "$G7_STATE/plan-ledger.json" phases 0 status)" = in_progress ] \
  && [ "$(jget "$G7_STATE/plan-ledger.json" phases 0 adopted_dirty)" = '["src/app.py"]' ] \
  && run_py - "$G7_STATE/progress-log.jsonl" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
started = [r for r in recs if r.get("type") == "phase_started"]
sys.exit(0 if len(started) == 1 and started[0].get("adopted_dirty") == ["src/app.py"] else 1)
PY
check 14.1d "B1a --allow-in-scope-dirty adopts in-scope dirty file and records adopted_dirty" $?

run_hook capture-user-answers.sh "$(mk cwd="$G7" session_id=s1 tool_name=AskUserQuestion 'tool_response:={"answers":{"Cleanup?":"Yes"}}')"
cli_hooked "$G7" - deactivate --abandon --reason selftest --prompt latest >/dev/null

cleanup
trap - EXIT
RESIDUE=0
for p in "$A" "$B" "$EMPTY_HOME" ${PC_REPOS[@]+"${PC_REPOS[@]}"}; do [ -e "$p" ] && RESIDUE=1; done
[ "$REAL" = 0 ] && { [ -e "$CLAUDE_PLAN_STATE_HOME" ] || [ -e "${SELFTEST_HOME:-}" ]; } && RESIDUE=1
[ "$REAL" = 1 ] && { [ -e "$PLAN_HOME/projects/$KEY_A" ] || [ -e "$PLAN_HOME/active/$KEY_A.root" ]; } && RESIDUE=1
for k in ${PC_KEYS[@]+"${PC_KEYS[@]}"}; do
  [ "$REAL" = 1 ] && { [ -e "$PLAN_HOME/projects/$k" ] || [ -e "$PLAN_HOME/active/$k.root" ]; } && RESIDUE=1
done
check R.1 "no residue left behind" "$RESIDUE"
echo "-----"
echo "TOTAL: $PASS passed, $FAIL failed${FAILED_IDS[*]:+ (${FAILED_IDS[*]})}"
[ "$FAIL" = 0 ]
