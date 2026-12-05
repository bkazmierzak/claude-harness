# shellcheck shell=bash
# Plan-engine hook fast path (sourced by ${CLAUDE_PLUGIN_ROOT}/hooks/*.sh). Pure bash: no subprocess
# unless an active plan is registered for a root that contains the hook's cwd.
#
#   CLAUDE_PLAN_HOOKS=off        user-only kill switch (set when launching claude)
#   CLAUDE_PLAN_STATE_HOME=dir   alternate state home (hermetic tests only)

PLAN_HOOKS_DIR="${BASH_SOURCE[0]%/lib/*}"
PLAN_HOOK_INPUT=""
PLAN_HOOK_HAVE_INPUT=0

plan_exec_python() {
  # $1 = hook event. Fail-closed events (pre-tool, verifier-bash) block on missing python3 /
  # ledger-cli.py or any unexpected exit != 0/2 (RM-1); all other events fail open (exit 0 + warning).
  if ! command -v python3 >/dev/null 2>&1; then
    case "$1" in
      pre-tool|verifier-bash)
        echo "BLOCKED: python3 not found; refusing an unchecked tool call for an active plan." >&2
        exit 2 ;;
      *) exit 0 ;;
    esac
  fi
  if [ ! -f "$PLAN_HOOKS_DIR/ledger-cli.py" ]; then
    case "$1" in
      pre-tool|verifier-bash)
        echo "BLOCKED: $PLAN_HOOKS_DIR/ledger-cli.py missing; refusing an unchecked tool call for an active plan." >&2
        exit 2 ;;
      *)
        echo "plan-engine: $PLAN_HOOKS_DIR/ledger-cli.py missing; skipping non-blocking $1 hook." >&2
        exit 0 ;;
    esac
  fi
  case "$1" in
    pre-tool|verifier-bash)
      local rc=0
      if [ "$PLAN_HOOK_HAVE_INPUT" = 1 ]; then
        python3 -I -S "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1" <<<"$PLAN_HOOK_INPUT"
        rc=$?
      else
        python3 -I -S "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1"
        rc=$?
      fi
      [ "$rc" -eq 0 ] && exit 0
      [ "$rc" -eq 2 ] && exit 2
      echo "BLOCKED: ledger-cli.py hook $1 failed unexpectedly (exit $rc)" >&2
      exit 2 ;;
  esac
  if [ "$PLAN_HOOK_HAVE_INPUT" = 1 ]; then
    exec python3 -I -S "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1" <<<"$PLAN_HOOK_INPUT"
  fi
  exec python3 -I -S "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1"
}

_plan_path_matches_reg() {
  local target="$1" real d next root f
  [ -n "$target" ] || return 1
  if [ -e "$target" ]; then
    if [ -d "$target" ]; then
      real=$(cd -P -- "$target" 2>/dev/null && pwd -P) || real="$target"
    else
      d="${target%/*}"
      [ "$d" = "$target" ] && d="."
      real=$(cd -P -- "$d" 2>/dev/null && pwd -P) || real="$d"
    fi
  else
    d="$target"
    while [ -n "$d" ] && [ "$d" != "/" ] && [ ! -e "$d" ]; do
      next="${d%/*}"
      [ "$next" = "$d" ] && break
      d="$next"
    done
    if [ -d "$d" ]; then
      real=$(cd -P -- "$d" 2>/dev/null && pwd -P) || real="$target"
    else
      real="$target"
    fi
  fi
  for f in "${reg[@]}"; do
    root=""
    IFS= read -r root <"$f" || true
    [ -n "$root" ] || continue
    case "$real/" in "$root"/*) return 0 ;; esac
  done
  return 1
}

plan_fastpath() {
  local event="$1"
  [ "${CLAUDE_PLAN_HOOKS:-on}" = "off" ] && exit 0
  local claude_dir="${CLAUDE_DIR:-${CLAUDE_CONFIG_DIR:-$HOME/.claude}}"
  if [ "${claude_dir#\~/}" != "$claude_dir" ]; then
    claude_dir="$HOME/${claude_dir#\~/}"
  fi
  local state_home="${CLAUDE_PLAN_STATE_HOME:-$claude_dir/plan-state}"
  IFS= read -r -d '' PLAN_HOOK_INPUT || true
  PLAN_HOOK_HAVE_INPUT=1
  local -a reg vplans=()
  shopt -s nullglob
  reg=("$state_home"/active/*.root)
  if [ "$event" = "pre-tool" ] || [ "$event" = "post-bash" ]; then
    vplans=("$claude_dir/verify-state"/plan-*.json)
  fi
  shopt -u nullglob
  [ ${#reg[@]} -eq 0 ] && [ ${#vplans[@]} -eq 0 ] && exit 0
  local hit=0 have_cwd=0 matched_cwd=""
  local rest="${PLAN_HOOK_INPUT#*\"cwd\"}"
  local re='"cwd"[[:space:]]*:[[:space:]]*"([^"\\]*)"'
  if [ "$rest" != "$PLAN_HOOK_INPUT" ] && [[ "$rest" == *'"cwd"'* ]]; then
    if command -v jq >/dev/null 2>&1; then
      matched_cwd=$(jq -r '.cwd // empty' <<<"$PLAN_HOOK_INPUT" 2>/dev/null || true)
      [ -n "$matched_cwd" ] && have_cwd=1
    else
      plan_exec_python "$event"
    fi
  elif [[ $PLAN_HOOK_INPUT =~ $re ]]; then
    matched_cwd="${BASH_REMATCH[1]}"
    have_cwd=1
  fi
  if [ "$have_cwd" = 1 ]; then
    if _plan_path_matches_reg "$matched_cwd"; then
      hit=1
    fi
    if [ "$hit" = 0 ] && [ "$event" = "pre-tool" -o "$event" = "post-bash" ]; then
      local pre='"file_path"[[:space:]]*:[[:space:]]*"([^"\\]*)"'
      local nre='"notebook_path"[[:space:]]*:[[:space:]]*"([^"\\]*)"'
      if [[ $PLAN_HOOK_INPUT =~ $pre ]]; then
        _plan_path_matches_reg "${BASH_REMATCH[1]}" && hit=1
      elif [[ $PLAN_HOOK_INPUT =~ $nre ]]; then
        _plan_path_matches_reg "${BASH_REMATCH[1]}" && hit=1
      elif [ -n "${CLAUDE_PROJECT_DIR:-}" ]; then
        _plan_path_matches_reg "$CLAUDE_PROJECT_DIR" && hit=1
      fi
      if [ "$hit" = 0 ]; then
        local root f
        for f in "${reg[@]}"; do
          root=""
          IFS= read -r root <"$f" || true
          [ -n "$root" ] || continue
          case "$PLAN_HOOK_INPUT" in *"$root"*) hit=1; break ;; esac
        done
      fi
      if [ "$hit" = 0 ] && [ ${#vplans[@]} -gt 0 ]; then
        hit=1
      fi
    fi
    [ "$hit" = 1 ] || exit 0
  fi
  # cwd missing or JSON-escaped: let Python decide (slow but exact).
  plan_exec_python "$event"
}
