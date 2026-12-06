#!/bin/bash
# plan-engine: PreToolUse(Bash) guard for plan-engine:phase-verifier (promoted to hooks/hooks.json).
# Always enforces the read-only allowlist (no fast path): the verifier verifies, it never repairs.
_self="${0//\\//}"; d=${_self%/*}; [ "$d" = "$_self" ] && d=.
. "$d/lib/fastpath.sh" && plan_exec_python verifier-bash
