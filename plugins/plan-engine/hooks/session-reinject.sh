#!/bin/bash
# plan-engine: SessionStart (startup|resume|clear|compact) — exports PLAN_ENGINE_CLI &
# PLAN_ENGINE_ACK to CLAUDE_ENV_FILE and unconditionally invokes session-start to emit
# protocol.md, hardening/legacy warnings, and any active checkpoint.
[ "${CLAUDE_PLAN_HOOKS:-on}" = "off" ] && exit 0
d=${0%/*}; [ "$d" = "$0" ] && d=.
PLUGIN_ROOT=$(cd "$d/.." && pwd -P)
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  printf 'export PLAN_ENGINE_CLI=%q\n' "$PLUGIN_ROOT/hooks/ledger-cli.py" >> "$CLAUDE_ENV_FILE"
  printf 'export PLAN_ENGINE_ACK=%q\n' "$PLUGIN_ROOT/hooks/ack-reanchor.sh" >> "$CLAUDE_ENV_FILE"
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "plan-engine: python3 not found; skipping session-start." >&2
  exit 0
fi
[ -f "$PLUGIN_ROOT/hooks/ledger-cli.py" ] || exit 0
exec python3 -I -S "$PLUGIN_ROOT/hooks/ledger-cli.py" hook session-start
