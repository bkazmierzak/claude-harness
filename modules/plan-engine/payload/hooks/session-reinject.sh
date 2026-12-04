#!/bin/bash
# plan-engine: SessionStart (startup|resume|clear|compact) — re-injects reconcile-checkpoint.md.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
d=${0%/*}; [ "$d" = "$0" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath session-start
