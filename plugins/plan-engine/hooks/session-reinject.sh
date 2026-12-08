#!/bin/bash
# plan-engine: SessionStart (startup|resume|clear|compact|fork) — exports PLAN_ENGINE_PY,
# PLAN_ENGINE_CLI, PLAN_ENGINE_ACK (& TMPDIR fallback) to CLAUDE_ENV_FILE and unconditionally
# invokes session-start to emit protocol.md, hardening/legacy warnings, and any active checkpoint.
[ "${CLAUDE_PLAN_HOOKS:-on}" = "off" ] && exit 0
_self="${0//\\//}"
d=${_self%/*}; [ "$d" = "$_self" ] && d=.
PLUGIN_ROOT=$(cd "$d/.." && pwd -P)
. "$d/lib/fastpath.sh"
if ! plan_resolve_python; then
  echo "plan-engine: python3 >= 3.9 not found; skipping session-start." >&2
  exit 0
fi
[ -f "$PLUGIN_ROOT/hooks/ledger-cli.py" ] || exit 0
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  _win_to_posix_path() {
    local p="${1//\\//}" ch
    p="${p%$'\r'}"
    if [[ $p =~ ^([A-Za-z]):(/.*)?$ ]]; then
      ch="${BASH_REMATCH[1]}"
      case "$ch" in
        A) ch=a;; B) ch=b;; C) ch=c;; D) ch=d;; E) ch=e;; F) ch=f;; G) ch=g;;
        H) ch=h;; I) ch=i;; J) ch=j;; K) ch=k;; L) ch=l;; M) ch=m;; N) ch=n;;
        O) ch=o;; P) ch=p;; Q) ch=q;; R) ch=r;; S) ch=s;; T) ch=t;; U) ch=u;;
        V) ch=v;; W) ch=w;; X) ch=x;; Y) ch=y;; Z) ch=z;;
      esac
      p="/$ch${BASH_REMATCH[2]:-}"
    fi
    printf '%s' "$p"
  }
  _py_tok="${PLAN_PY_BIN##*/}"
  if [ ${#PLAN_PY_ARGS[@]} -gt 0 ]; then
    _py_dir=$("$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -c "import os,sys;print(os.path.dirname(sys.executable))" 2>/dev/null || true)
    _py_dir="${_py_dir%$'\r'}"
    if [ -n "$_py_dir" ]; then
      if command -v cygpath >/dev/null 2>&1; then
        _py_posix=$(cygpath -u "$_py_dir" 2>/dev/null || _win_to_posix_path "$_py_dir")
      else
        _py_posix=$(_win_to_posix_path "$_py_dir")
      fi
      [ -n "$_py_posix" ] && printf 'export PATH=%q:"$PATH"\n' "$_py_posix" >> "$CLAUDE_ENV_FILE"
    fi
    _py_tok="python"
  fi
  _raw_tmp="${TMPDIR:-${TEMP:-${TMP:-/tmp}}}"
  if command -v cygpath >/dev/null 2>&1; then
    _cli_path=$(cygpath -m "$PLUGIN_ROOT/hooks/ledger-cli.py" 2>/dev/null || printf '%s' "${PLUGIN_ROOT//\\//}/hooks/ledger-cli.py")
    _ack_path=$(cygpath -m "$PLUGIN_ROOT/hooks/ack-reanchor.sh" 2>/dev/null || printf '%s' "${PLUGIN_ROOT//\\//}/hooks/ack-reanchor.sh")
    _tmp_path=$(cygpath -m "$_raw_tmp" 2>/dev/null || printf '%s' "${_raw_tmp//\\//}")
  else
    _cli_path="${PLUGIN_ROOT//\\//}/hooks/ledger-cli.py"
    _ack_path="${PLUGIN_ROOT//\\//}/hooks/ack-reanchor.sh"
    _tmp_path="${_raw_tmp//\\//}"
  fi
  printf 'export PLAN_ENGINE_PY=%q\n' "$_py_tok" >> "$CLAUDE_ENV_FILE"
  printf 'export PLAN_ENGINE_CLI=%q\n' "$_cli_path" >> "$CLAUDE_ENV_FILE"
  printf 'export PLAN_ENGINE_ACK=%q\n' "$_ack_path" >> "$CLAUDE_ENV_FILE"
  if command -v cygpath >/dev/null 2>&1 || [ -z "${TMPDIR:-}" ]; then
    printf 'export TMPDIR=%q\n' "$_tmp_path" >> "$CLAUDE_ENV_FILE"
  fi
fi
exec "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$PLUGIN_ROOT/hooks/ledger-cli.py" hook session-start
