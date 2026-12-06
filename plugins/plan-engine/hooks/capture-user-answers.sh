#!/bin/bash
# plan-engine: PostToolUse (AskUserQuestion) — verbatim capture of user answers.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath capture-answers
