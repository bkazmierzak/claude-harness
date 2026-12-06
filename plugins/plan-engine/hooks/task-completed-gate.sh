#!/bin/bash
# plan-engine: TaskCompleted — deterministic completion gate and a hard barrier: the gate runs on
# every attempt and every failure exits 2. After 3 strikes the block message escalates (stop
# retrying, ask the user); nothing is ever let through.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath task-completed
