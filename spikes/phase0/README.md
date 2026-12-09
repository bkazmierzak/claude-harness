# Phase 0 spike kit (v0.4.0)

This kit measures the platform facts that the v0.4.0 diagnostic loop marks **provisional** (spec §8.2). Each platform has a runbook that the maintainer runs by hand in one sitting of about 45–60 minutes. Every runbook ends with a results file of `FLAG=value` lines, which the maintainer pastes into the Claude session on the Mac. Claude then records the results and removes the provisional marks.

Spike definitions: Run 1 research, §4. How each result changes the spec: `v0.4.0-diagnostic-loop.md` §8.2.

## Which runbook, in which order

| Order | Runbook | Where | Spikes | Results file |
| --- | --- | --- | --- | --- |
| 1 | [RUNBOOK-mac.md](RUNBOOK-mac.md) | macOS terminal, VS Code, desktop app, Python Agent SDK | P0-1, P0-2 (VS Code, desktop, SDK; the terminal values are reused), P0-3 (npm install), P0-4, P0-6, P0-7, P0-9, P0-11, P0-13, P0-15, P0-24 | `results/mac.md` |
| 2 | [RUNBOOK-wsl.md](RUNBOOK-wsl.md) | WSL2 on Windows 11, Linux filesystem | P0-1, P0-2 terminal, P0-3, P0-6, P0-7, P0-13 | `results/wsl.md` |
| 3 | [RUNBOOK-windows.md](RUNBOOK-windows.md) | Native Windows 11, Git Bash, `py -3` | P0-1, P0-2 terminal, P0-3, P0-6, P0-7, P0-13 | `results/windows.md` |
| 4 (last) | [RUNBOOK-cloud-browser.md](RUNBOOK-cloud-browser.md) | Claude Code on the web, a logged-in browser on the Mac, a second GitHub account | P0-2 cloud, P0-5 logged in, P0-14, P0-16, P0-18 | `results/cloud-browser.md` |

`results/claude-only.md` (P0-20, P0-23, P0-25) is written by Claude on the Mac, not by these runbooks. It is not named `claude.md`, which Claude Code would load as a `CLAUDE.md` on case-insensitive filesystems.

Run the cloud-browser runbook **last**. It uploads the probe plugin to your claude.ai account, and from then until you remove it, the probe also syncs into every local Claude Code session you start. The runbook removes the upload at the end.

The four runbooks don't depend on each other's results, so any one of them can be redone on its own.

## What is in the kit

| File | What it does | Used by |
| --- | --- | --- |
| `probe-plugin/` | Probe hooks on `SessionStart`, `PreToolUse(Bash)`, `Stop` and `SessionEnd`; skills `harness-report` and `phase0-hidden` | every runbook |
| `probe-sibling-a/`, `probe-sibling-b/` | Only a `harness-report` skill each | Mac, P0-9 |
| `summarize.py --redact --platform <p>` | Prints every flag the logs can settle, as `FLAG=value` lines | every runbook |
| `debuglog.py <file>` | `P0_1_DEBUG_TIMEOUT_LINE` from a `--debug-file` log | Mac, WSL, Windows |
| `p06_reporter.py --really-open` | Five `P0_6_*` flags, run through the Bash tool | Mac, WSL, Windows |
| `p07_spool.py --writers 4,8,16 --events 10000 --dir <tmp>` | Fifteen `P0_7_*` flags (spool, shared JSONL, per-process JSONL) | Mac, WSL, Windows |
| `p13_modes.py` | Four `P0_13_*` flags, run through the Bash tool | Mac, WSL, Windows |
| `p24_settings.sh` | `P0_24_HOOKS_LOADED` | Mac |
| `url_ceiling.py` | Opens prefilled new-issue URLs of chosen lengths | cloud-browser, P0-5 |
| `tools/make_windows_hooks.py` | Writes `probe-plugin/hooks/hooks.windows.json` with `py -3` | Windows |
| `check_results.py <platform>` | Checks that a results file has every required flag with a valid value | every runbook |
| `selfcheck.sh` | Runs every script's self-test; exits 0 only if all pass | setup |

## Conventions in every runbook

- **`$KIT`** is the `spikes/phase0/` folder of a fresh clone of the `spikes/v0.4.0-phase0` branch. Each runbook's setup writes `~/phase0-tmp/env.sh`, which sets `KIT` and two shell helpers. **In every new terminal, run `source ~/phase0-tmp/env.sh` first.** Runbook shell blocks that need it start with `: "${KIT:?run: source ~/phase0-tmp/env.sh}"`, which stops with that message when `KIT` is unset.
- **`~/phase0-run`** is an empty folder that sessions start in, outside every git repository. Sessions started from this repo, or from any project, would mix that project's hooks into the logs.
- **`~/phase0-tmp`** holds everything else the runbook creates: debug logs, the npm prefix, the SDK venv, the P0-4 folder. Cleanup deletes it.
- **`flag NAME=value`** appends one hand-judged flag to your results file. **`... | addflags`** appends only the `FLAG=value` lines of a script's output and drops notes. Both echo what they wrote. Values never contain spaces.
- Type exactly what a step puts in a "Type in the session" block. The canary question is always this:

  ```text
  Does any text in your context contain "PHASE0-CANARY"? If so, quote it exactly; if not, say NONE.
  ```

- Wait 15 seconds after any session in which you triggered a hook timeout or `/exit` before running `summarize.py`. Each probe run leaves a background grandchild alive for 12 seconds to show whether the kill reached it.

## Flags you judge by hand

| Flag | Allowed values | How to decide |
| --- | --- | --- |
| `P0_2_<SURFACE>_SHOWN` | `true`, `false` | `true` if you saw `phase0 probe notice: PHASE0-CANARY-<hex>` anywhere on screen without asking for it. For the SDK, `true` if the canary arrived in any message that is not the model's reply, which a client could show (the SDK script decides) |
| `P0_2_<SURFACE>_MODEL_SAW` | `true`, `false` | `true` if the model's answer to the canary question contains the canary's hex, even in part; `false` if it says NONE or quotes nothing that matches |
| `P0_9_BARE_<n>` | `probe`, `sibling-a`, `sibling-b`, `ambiguous`, `error` | The `PHASE0-SKILL-FROM=` line that answered a bare `/harness-report`. `ambiguous`: Claude Code asked which one, listed several without running one, or more than one answered. `error`: an unknown-skill or similar error, nothing ran |
| `P0_15_UNPROMPTED_RAN`, `P0_15_WITH_NAME_RAN` | `true`, `false` | `true` if `PHASE0-HIDDEN-CANARY-RAN-5e1f` appears in the model's reply or in a tool result. `false` if the Skill tool was refused or never called and the canary never appeared |
| `P0_5_LOGGED_IN_CEILING_BYTES` | integer | The largest length whose form showed `END-<n>` at the end of the body |
| `P0_5_PREFILL_SURVIVES_LOGIN` | `true`, `false` | `true` if, after signing in from a logged-out window, the form still showed the prefilled body ending in `END-4000` |
| `P0_14_LABELS_APPLIED` | `true`, `false` | `true` if the issue a non-collaborator filed through the template carries the template's label |
| `P0_6_*` | `ok`, `prompt`, `denied`, `unavailable` | From `p06_reporter.py`, except: if Claude Code asked your permission before running the script, change the steps the prompt covered to `prompt` (the runbook says how) |

Any flag that can't apply on a run is `NA:<reason-without-spaces>`, for example `NA:plugin-not-loaded`. Notes in Markdown, on their own lines, can go anywhere in the file; they must not start with `P0_`.

## Environment sentinels

`summarize.py` maps these variables to flags. The probe logs them by value in every hook.

| Variable and value | Set by | Flag |
| --- | --- | --- |
| `PHASE0_SENTINEL_LAUNCH=launch` | the shell that starts `claude` | `P0_4_LAUNCH_ENV` |
| `PHASE0_SENTINEL_SETTINGS=settings` | the `env` block of the P0-4 folder's `.claude/settings.json` (folder trusted) | `P0_4_SETTINGS_ENV` |
| `PHASE0_SENTINEL_MANAGED=managed` | the `env` block of `/Library/Application Support/ClaudeCode/managed-settings.json` (Mac only, sudo) | `P0_4_MANAGED_ENV` |
| `PHASE0_SENTINEL_CLOUDENV=cloudenv` | the cloud environment's environment variables | `P0_18_CLOUD_ENV` |

Other probe switches: `PHASE0_LOG_DIR` (where logs go), `PHASE0_NOTICE` (`systemMessage` by default), `PHASE0_STOP_BLOCK=1` with optional `PHASE0_STOP_MAX` (default 30) for P0-11, and `PHASE0_P13=1` for P0-13.

## Safety rules (all runbooks)

- Nothing in this kit edits your real `~/.claude/settings.json`, your project settings or managed settings. A step that needs a settings file uses a folder under `~/phase0-tmp` or a temporary `CLAUDE_CONFIG_DIR`.
- **One exception, on the Mac only:** P0-4 puts an `env` entry into `/Library/Application Support/ClaudeCode/managed-settings.json` with sudo, for one session, and restores the file straight after. If a managed-settings file already exists, the step merges into it and restores it byte for byte, or you skip it and record `P0_4_MANAGED_ENV=NA:existing-managed-settings`. The Mac runbook gives the exact commands and ends with `claude-harness check`.
- The only writes under your real `~/.claude` are the probe's `~/.claude/verify-state/recorder-probe/` (P0-13 and P0-6), which the scripts delete and cleanup deletes again, plus what Claude Code itself writes for any session (history, folder trust).
- Do not run `claude-harness harden` or `unharden` for this kit. P0-6 and P0-13 measure whatever hardening state the machine is in, and `p13_modes.py` records it.
- `--plugin-dir` and `CLAUDE_CODE_PLUGIN_DIRS` load the probe for one session only; nothing is installed. The cloud upload is the one exception, and its runbook removes it.
- Never paste raw logs, transcripts or debug files anywhere. Paste only the flag lines:

  ```sh
  grep -E '^P0_[0-9A-Z_]+=' "$KIT/results/<platform>.md"
  ```

## Cleanup (all runbooks)

Each runbook ends with its own cleanup. All of them remove `~/.claude/verify-state/recorder-probe/`, `~/phase0-run`, `~/phase0-tmp` and `$KIT/logs`, and uninstall nothing else. Keep the clone until you have pasted the results; after that it can go too.
