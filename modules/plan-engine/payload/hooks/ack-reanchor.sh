#!/bin/bash
# plan-engine helper: acknowledge re-anchoring after reading reconcile-checkpoint.md.
#   bash ~/.claude/hooks/ack-reanchor.sh <REANCHOR-TOKEN> [project-dir]
d=${0%/*}; [ "$d" = "$0" ] && d=.
if [ -n "${2:-}" ]; then
  exec python3 -I -S "$d/ledger-cli.py" ack-reanchor --token "${1:-}" --cwd "$2"
fi
exec python3 -I -S "$d/ledger-cli.py" ack-reanchor --token "${1:-}"
