# shellcheck shell=bash
# Plan-engine hook fast path (sourced by ${CLAUDE_PLUGIN_ROOT}/hooks/*.sh). Pure bash: no subprocess
# unless an active plan is registered for a root that contains the hook's cwd.
#
#   CLAUDE_PLAN_HOOKS=off        user-only kill switch (set when launching claude)
#   CLAUDE_PLAN_STATE_HOME=dir   alternate state home (hermetic tests only)

_plan_fp_src="${BASH_SOURCE[0]//\\//}"
PLAN_HOOKS_DIR="${_plan_fp_src%/lib/*}"
[ "$PLAN_HOOKS_DIR" = "$_plan_fp_src" ] && PLAN_HOOKS_DIR="."
PLAN_HOOK_INPUT=""
PLAN_HOOK_HAVE_INPUT=0
PLAN_PY_BIN=""
PLAN_PY_ARGS=()

_plan_norm_path() {
  local p="$1" d rest
  p="${p//$'\r'/}"
  p="${p//\\\\//}"
  p="${p//\\//}"
  if [[ $p =~ ^/([A-Za-z])(/.*)?$ ]]; then
    p="${BASH_REMATCH[1]}:${BASH_REMATCH[2]:-/}"
  fi
  if [[ $p =~ ^([A-Za-z]):(/.*)?$ ]]; then
    d="${BASH_REMATCH[1]}"
    rest="${BASH_REMATCH[2]:-/}"
    if [ "${BASH_VERSINFO[0]:-0}" -ge 4 ]; then
      p="${d,,}:${rest,,}"
    else
      case "$d" in
        A) d=a;; B) d=b;; C) d=c;; D) d=d;; E) d=e;; F) d=f;; G) d=g;;
        H) d=h;; I) d=i;; J) d=j;; K) d=k;; L) d=l;; M) d=m;; N) d=n;;
        O) d=o;; P) d=p;; Q) d=q;; R) d=r;; S) d=s;; T) d=t;; U) d=u;;
        V) d=v;; W) d=w;; X) d=x;; Y) d=y;; Z) d=z;;
      esac
      p="${d}:${rest}"
    fi
  fi
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ] && [[ ! $p =~ ^[a-zA-Z]:/$ ]]; do
    p="${p%/}"
  done
  printf -v "$2" '%s' "$p"
}

plan_resolve_python() {
  PLAN_PY_BIN=""
  PLAN_PY_ARGS=()
  local _p3 _x _rc
  _p3=$(command -v python3 2>/dev/null || true)
  case "${_p3:-}" in *WindowsApps*|*windowsapps*) _p3="";; esac
  if [ -n "$_p3" ]; then
    "$_p3" -c "import sys;sys.exit(0 if sys.version_info>=(3,9) else 1)" >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -eq 0 ] || [ "$_rc" -ne 1 ]; then
      PLAN_PY_BIN="$_p3"
      return 0
    fi
  fi
  _x=$(command -v python 2>/dev/null || true)
  case "${_x:-}" in
    ""|*WindowsApps*|*windowsapps*) ;;
    *)
      if "$_x" -c "import sys;sys.exit(0 if sys.version_info>=(3,9) else 1)" >/dev/null 2>&1; then
        PLAN_PY_BIN="$_x"
        return 0
      fi ;;
  esac
  _x=$(command -v py 2>/dev/null || true)
  if [ -n "$_x" ] && "$_x" -3 -c "import sys;sys.exit(0 if sys.version_info>=(3,9) else 1)" >/dev/null 2>&1; then
    PLAN_PY_BIN="$_x"
    PLAN_PY_ARGS=(-3)
    return 0
  fi
  return 1
}

plan_exec_python() {
  # $1 = hook event. Fail-closed events (pre-tool, verifier-bash) block on missing python3 /
  # ledger-cli.py or any unexpected exit != 0/2 (RM-1); all other events fail open (exit 0 + warning).
  if ! plan_resolve_python; then
    case "$1" in
      pre-tool|verifier-bash)
        echo "BLOCKED: python3 >= 3.9 not found; refusing an unchecked tool call for an active plan." >&2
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
        "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1" <<<"$PLAN_HOOK_INPUT"
        rc=$?
      else
        "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1"
        rc=$?
      fi
      [ "$rc" -eq 0 ] && exit 0
      [ "$rc" -eq 2 ] && exit 2
      echo "BLOCKED: ledger-cli.py hook $1 failed unexpectedly (exit $rc)" >&2
      exit 2 ;;
  esac
  if [ "$PLAN_HOOK_HAVE_INPUT" = 1 ]; then
    exec "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1" <<<"$PLAN_HOOK_INPUT"
  fi
  exec "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$PLAN_HOOKS_DIR/ledger-cli.py" hook "$1"
}

_plan_path_matches_reg() {
  local target="$1" real d next root f norm_real norm_root
  [ -n "$target" ] || return 1
  target="${target//\\\\//}"
  target="${target//\\//}"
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
    if [ -n "$d" ] && [ -d "$d" ]; then
      real=$(cd -P -- "$d" 2>/dev/null && pwd -P) || real="$target"
      if [ "$d" != "$target" ]; then
        real="${real%/}/${target#$d/}"
      fi
    else
      real="$target"
    fi
  fi
  _plan_norm_path "$real" norm_real
  for f in "${reg[@]}"; do
    root=""
    IFS= read -r root <"$f" || true
    root="${root%$'\r'}"
    [ -n "$root" ] || continue
    _plan_norm_path "$root" norm_root
    case "$real/" in "$root"/*) return 0 ;; esac
    case "$norm_real/" in "$norm_root"/*) return 0 ;; esac
  done
  return 1
}

plan_fastpath() {
  local event="$1"
  [ "${CLAUDE_PLAN_HOOKS:-on}" = "off" ] && exit 0
  local home_dir="${HOME:-${USERPROFILE:-}}"
  if [ -n "$home_dir" ]; then
    _plan_norm_path "$home_dir" home_dir
  fi
  local claude_dir="${CLAUDE_DIR:-${CLAUDE_CONFIG_DIR:-$home_dir/.claude}}"
  if [ "${claude_dir#\~/}" != "$claude_dir" ]; then
    claude_dir="$home_dir/${claude_dir#\~/}"
  fi
  _plan_norm_path "$claude_dir" claude_dir
  local state_home="${CLAUDE_PLAN_STATE_HOME:-$claude_dir/plan-state}"
  _plan_norm_path "$state_home" state_home
  if [ -n "${BASH_VERSION:-}" ]; then
    IFS= read -r -d '' PLAN_HOOK_INPUT || true
  else
    PLAN_HOOK_INPUT=$(cat) || true
  fi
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
  local re='"cwd"[[:space:]]*:[[:space:]]*"(([^"\\]|\\\\)*)"'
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
      local pre='"file_path"[[:space:]]*:[[:space:]]*"(([^"\\]|\\\\)*)"'
      local nre='"notebook_path"[[:space:]]*:[[:space:]]*"(([^"\\]|\\\\)*)"'
      if [[ $PLAN_HOOK_INPUT =~ $pre ]]; then
        _plan_path_matches_reg "${BASH_REMATCH[1]}" && hit=1
      elif [[ $PLAN_HOOK_INPUT =~ $nre ]]; then
        _plan_path_matches_reg "${BASH_REMATCH[1]}" && hit=1
      elif [ -n "${CLAUDE_PROJECT_DIR:-}" ]; then
        _plan_path_matches_reg "$CLAUDE_PROJECT_DIR" && hit=1
      fi
      if [ "$hit" = 0 ]; then
        # Pre-filter only: hand the call to Python (exact) when the payload mentions a registered
        # root in any spelling. Every spelling of a root (/, \ or \\ separators, any case, or a
        # relative ../name) contains its last path component verbatim, so search for that,
        # case-insensitively, and never rewrite the payload: bash rebuilds the string for each
        # match of a global substitution, so rewriting every backslash in a JSON payload (one per
        # escaped newline) took over a minute for a 100 KB Write.
        local root norm_root base f
        shopt -s nocasematch
        for f in "${reg[@]}"; do
          root=""
          IFS= read -r root <"$f" || true
          root="${root%$'\r'}"
          [ -n "$root" ] || continue
          _plan_norm_path "$root" norm_root
          base="${norm_root##*/}"
          base="${base#*:}"
          if [ -z "$base" ]; then
            hit=1
            break
          fi
          case "$PLAN_HOOK_INPUT" in *"$base"*) hit=1; break ;; esac
        done
        shopt -u nocasematch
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
