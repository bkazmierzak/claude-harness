#!/bin/bash
# plan-engine: PostToolUse / PostToolUseFailure (Bash) — flag out-of-scope working-tree changes after a Bash command.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath post-bash
