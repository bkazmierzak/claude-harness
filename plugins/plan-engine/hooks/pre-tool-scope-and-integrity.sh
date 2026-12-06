#!/bin/bash
# plan-engine: PreToolUse (Edit|Write|MultiEdit|NotebookEdit|Bash) — integrity, re-anchor and scope guards.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath pre-tool
