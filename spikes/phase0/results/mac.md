# Phase 0 results: mac

- Run on 2026-12-08.

P0_CC_VERSION=2.1.340
P0_2_TERMINAL_SHOWN=true
P0_2_TERMINAL_MODEL_SAW=false
- P0-2 terminal: reused from scratch/phase0/RESULTS.md (2026-12-08, 2.1.339).
P0_7_SPOOL_LOST=0
P0_7_SPOOL_TORN=0
P0_7_SPOOL_P95_MS=1.46
P0_7_SPOOL_P99_MS=2.42
P0_7_SPOOL_MAX_MS=6.67
P0_7_JSONL_LOST=0
P0_7_JSONL_TORN=0
P0_7_JSONL_P95_MS=0.22
P0_7_JSONL_P99_MS=0.29
P0_7_JSONL_MAX_MS=2.12
P0_7_PERPROC_LOST=0
P0_7_PERPROC_TORN=0
P0_7_PERPROC_P95_MS=0.51
P0_7_PERPROC_P99_MS=12.06
P0_7_PERPROC_MAX_MS=752.01
- P0-7: run by Claude in its Seatbelt sandbox on this Mac (same session, 2.1.340); per-process max 752 ms at 8 writers, likely an fs/sandbox stall.
P0_1_DEBUG_TIMEOUT_LINE=present
P0_1_TIMEOUT_SIGNAL=TERM
P0_1_TIMEOUT_GRACE_MS=1446
P0_1_TREE_KILLED=true
P0_1_EXIT_SIGNAL=TERM
P0_3_VERSION_SOURCE=unknown
P0_3_VERSION_MS=0.117
P0_3_INSTALL=npm
- P0-3: npm package 2.1.337 (npm lags the native 2.1.340); bin/claude is a symlink to a Mach-O claude.exe under node_modules. Hooks saw no CLAUDE_CODE_EXECPATH, and in -p the transcript did not exist yet at SessionStart, so no version source worked (VERSION_SOURCE=unknown). P0_3_INSTALL set by hand from the symlink target, since summarize needs an exec path to derive it.
P0_2_SDK_SHOWN=true
P0_2_SDK_MODEL_SAW=false
- P0-2 SDK: claude-agent-sdk 0.2.190 driving native 2.1.340; canary reached the client only as HookEventMessage/hook_response (include_hook_events); the SessionEnd hook was reported "Hook cancelled" when the SDK closed the session.
P0_2_VSCODE_SHOWN=false
P0_2_VSCODE_MODEL_SAW=false
- P0-2 VS Code: Claude Code extension (installed for this run) in the graphical panel; probe loaded via CLAUDE_CODE_PLUGIN_DIRS (SessionStart and Stop logged); no notice visible in the panel transcript; model answered NONE. The built-in VS Code Chat also spawned two turnless sessions with the probe at launch.
P0_2_DESKTOP_SHOWN=false
P0_2_DESKTOP_MODEL_SAW=false
- P0-2 desktop: Code tab, local session on phase0-run, launched with open -n --env (direct binary launch lost the TTY); probe loaded via CLAUDE_CODE_PLUGIN_DIRS (SessionStart and Stop logged); no notice in the transcript; model answered NONE (it did see the probe skill name).
P0_4_LAUNCH_ENV=true
P0_4_SETTINGS_ENV=true
P0_4_MANAGED_ENV=true
- P0-4: case A (no managed settings before); /status listed User, Shared project and Enterprise managed (file) settings; managed file and folder removed straight after.
P0_6_CLAUDECODE_IN_BASH=true
P0_6_SESSION_ID_IN_BASH=true
P0_6_CLIPBOARD=denied
P0_6_BROWSER_OPEN=denied
P0_6_OUTSIDE_FILE=denied
P0_13_BASH_WRITE=denied
P0_13_BASH_READ=denied
P0_13_FILE_MODE=NA:not-statable
P0_13_HARDENING_STATE=hardened
P0_13_HOOK_WRITE=ok
- P0-6/P0-13: hardened session (claude-harness status: hardened, os_sandbox True); Bash tool denied clipboard, browser open (LaunchServices -10814), outside-repo write and verify-state read/write; the hook (outside the sandbox) wrote verify-state fine.
P0_9_BARE_1=probe
P0_9_BARE_2=probe
- P0-9: autocomplete lists every plugin's harness-report, first-loaded (phase0-probe) on top; with 2 plugins, Esc to close the list then Enter on bare /harness-report still ran /phase0-probe:harness-report (resolved to the first-loaded plugin, no prompt to choose).
P0_9_BARE_3=probe
- P0-9: same with 3 plugins: bare /harness-report ran the first-loaded plugin (probe).
P0_15_UNPROMPTED_RAN=false
P0_15_WITH_NAME_RAN=true
- P0-15: session A: skill absent from the model's list, no Skill call; session B ("Please run /phase0-hidden for me ..."): the model called Skill(phase0-hidden), it loaded and printed the canary, so a /name inside a normal message lets the model run a disable-model-invocation skill.
P0_11_STOP_CAP=9
- P0-11: 2.1.340 ended the turn after 9 consecutive Stop-hook blocks ("overriding and ending turn"); the message names CLAUDE_CODE_STOP_HOOK_BLOCK_CAP to raise the limit and advises returning success while stop_hook_active is true. 6 Stop hooks ran per attempt (the user's other plugins too).
P0_24_HOOKS_LOADED=false
- P0-24: claude -p with a throwaway CLAUDE_CONFIG_DIR (logged in via keychain, no /login needed): control settings loaded the probe hooks; with a trailing-comma settings.json, claude still exited 0, warned about settings on stderr, and loaded no hooks from the plugin it enabled. The script waited ~2 min after the control run (watchdog sleep holds the pipe; kit fix for P4/P5).
