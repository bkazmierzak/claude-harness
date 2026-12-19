# Phase 0 results: wsl

- Run on 2026-12-10.

P0_CC_VERSION=2.1.341
P0_2_TERMINAL_SHOWN=true
P0_2_TERMINAL_MODEL_SAW=false
- P0-2 terminal: notice shown at startup in the header area as "SessionStart:startup says: phase0 probe notice: PHASE0-CANARY-…", plain hook-output text, not styled as an error.
- WSL: fresh Ubuntu 24.04 has no node; four SessionStart hooks from other installed plugins failed with "node: not found" (the probe uses python3 only).
P0_1_DEBUG_TIMEOUT_LINE=present
P0_1_TIMEOUT_SIGNAL=TERM
P0_1_TIMEOUT_GRACE_MS=1476
P0_1_TREE_KILLED=true
P0_1_EXIT_SIGNAL=TERM
P0_3_VERSION_SOURCE=unknown
P0_3_VERSION_MS=0.160
P0_3_INSTALL=native
- P0-3: native install 2.1.341 (claude -> ~/.local/share/claude/versions/2.1.341). No version source worked (VERSION_SOURCE=unknown); P0_3_INSTALL set by hand from the symlink target, since summarize needs an exec path to derive it.
P0_13_BASH_WRITE=ok
P0_13_BASH_READ=ok
P0_13_FILE_MODE=0644
P0_13_HARDENING_STATE=unknown
P0_13_HOOK_WRITE=ok
- P0-6: wslview not installed; the browser opened through the cmd.exe /c start fallback.
P0_6_CLAUDECODE_IN_BASH=true
P0_6_SESSION_ID_IN_BASH=true
P0_6_CLIPBOARD=ok
P0_6_BROWSER_OPEN=ok
P0_6_OUTSIDE_FILE=ok
- P0-6: default --url about:blank made Windows offer a Store app (no handler for about:), though cmd.exe exited 0; re-run with --url https://example.com opened the page in the Windows browser. BROWSER_OPEN=ok is from that run.
- P0-6: Claude Code did not ask permission before running p06_reporter.py (fresh WSL install, no harness hardening).
P0_7_SPOOL_LOST=0
P0_7_SPOOL_TORN=0
P0_7_SPOOL_P95_MS=1.29
P0_7_SPOOL_P99_MS=2.72
P0_7_SPOOL_MAX_MS=12.21
P0_7_JSONL_LOST=0
P0_7_JSONL_TORN=0
P0_7_JSONL_P95_MS=0.06
P0_7_JSONL_P99_MS=0.29
P0_7_JSONL_MAX_MS=6.56
P0_7_PERPROC_LOST=0
P0_7_PERPROC_TORN=0
P0_7_PERPROC_P95_MS=0.02
P0_7_PERPROC_P99_MS=0.05
P0_7_PERPROC_MAX_MS=2.53
- P0-6 (re-run) and P0-7 ran on 2026-12-19, in the same WSL install.
