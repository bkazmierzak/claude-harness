#!/bin/bash
# plan-engine: PostCompact — anchor audit of compact_summary, sets the re-anchor sentinel.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath post-compact
