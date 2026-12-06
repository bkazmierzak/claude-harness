#!/bin/bash
# plan-engine helper: acknowledge re-anchoring after reading reconcile-checkpoint.md.
#   bash "$PLAN_ENGINE_ACK" <REANCHOR-TOKEN> [project-dir]
_self="${0//\\//}"
d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh"
if ! plan_resolve_python; then
  echo "plan-engine: python3 >= 3.9 not found; cannot run ack-reanchor." >&2
  exit 1
fi
if [ -n "${2:-}" ]; then
  exec "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$d/ledger-cli.py" ack-reanchor --token "${1:-}" --cwd "${2//\\//}"
fi
exec "$PLAN_PY_BIN" ${PLAN_PY_ARGS[@]+"${PLAN_PY_ARGS[@]}"} -I -S -X utf8 "$d/ledger-cli.py" ack-reanchor --token "${1:-}"
