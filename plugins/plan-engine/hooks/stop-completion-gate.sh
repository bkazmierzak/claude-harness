#!/bin/bash
# plan-engine: Stop — bounded 3-retry premature-completion-claim guard (defers when CV Stop blocked).
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath stop
