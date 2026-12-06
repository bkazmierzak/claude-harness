#!/bin/bash
# plan-engine: PreCompact (all triggers) — checkpoint snapshot, compaction preserve block, one-shot dirty deferral.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath pre-compact
