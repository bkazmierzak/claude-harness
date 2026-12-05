#!/bin/bash
# plan-engine: PostToolUse / PostToolUseFailure (Bash) — flag out-of-scope working-tree changes after a Bash command.
# Pure-bash fast exit unless an active plan is registered for this cwd (see lib/fastpath.sh).
d=${0%/*}; [ "$d" = "$0" ] && d=.
. "$d/lib/fastpath.sh" && plan_fastpath post-bash
