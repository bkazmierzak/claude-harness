# Phase 0 results: windows

- Run on 2026-12-19.

P0_CC_VERSION=2.1.353
- Windows: native Claude Code 2.1.353 and the Python install manager (py, Python 3.13.9) were installed fresh for this sitting, in Git Bash; Defender real-time protection confirmed on (Get-MpComputerStatus RealTimeProtectionEnabled True).
P0_2_TERMINAL_SHOWN=true
P0_2_TERMINAL_MODEL_SAW=false
- P0-2 terminal: notice shown under the startup header as a plain "SessionStart:startup says:" line, not styled as an error; the model answered NONE.
P0_1_DEBUG_TIMEOUT_LINE=present
P0_1_TIMEOUT_SIGNAL=KILL
P0_1_TIMEOUT_GRACE_MS=0
P0_1_TREE_KILLED=true
P0_1_EXIT_SIGNAL=KILL
P0_3_VERSION_SOURCE=unknown
P0_3_VERSION_MS=2.575
P0_3_INSTALL=native
- P0-3: native install 2.1.353 (~/.local/bin/claude.exe is a standalone binary, ~/.local/share/claude/versions/2.1.353 present). No version source worked (VERSION_SOURCE=unknown); P0_3_INSTALL set by hand, since summarize needs an exec path to derive it.
P0_6_CLAUDECODE_IN_BASH=true
P0_6_SESSION_ID_IN_BASH=true
P0_6_CLIPBOARD=ok
P0_6_BROWSER_OPEN=ok
P0_6_OUTSIDE_FILE=ok
P0_13_BASH_WRITE=ok
P0_13_BASH_READ=ok
P0_13_FILE_MODE=ntfs
P0_13_HARDENING_STATE=unknown
P0_13_HOOK_WRITE=ok
- P0-6: Claude Code did not ask permission before running p06_reporter.py (fresh native install, no harness hardening). The browser opened https://example.com through cmd.exe /c start.
P0_7_SPOOL_LOST=0
P0_7_SPOOL_TORN=0
P0_7_SPOOL_P95_MS=12.29
P0_7_SPOOL_P99_MS=15.52
P0_7_SPOOL_MAX_MS=55.57
P0_7_JSONL_LOST=2249
P0_7_JSONL_TORN=28
P0_7_JSONL_P95_MS=3.24
P0_7_JSONL_P99_MS=4.59
P0_7_JSONL_MAX_MS=65.99
P0_7_PERPROC_LOST=0
P0_7_PERPROC_TORN=0
P0_7_PERPROC_P95_MS=3.92
P0_7_PERPROC_P99_MS=5.40
P0_7_PERPROC_MAX_MS=34.81
- P0-7: Defender real-time protection on. Shared JSONL lost events at every writer count (lost 2249/1309/1497 of 10000 at 4/8/16 writers; torn 5/0/28); spool and per-process lost 0 and tore 0. Spool p99 15.52 ms at 16 writers vs about 2.5 ms on Mac/WSL.
