#!/bin/bash
# plan-engine: PreToolUse(Bash) guard registered in ~/.claude/agents/phase-verifier.md frontmatter.
# Always enforces the read-only allowlist (no fast path): the verifier verifies, it never repairs.
d=${0%/*}; [ "$d" = "$0" ] && d=.
. "$d/lib/fastpath.sh" && plan_exec_python verifier-bash
