# Phase 0 runbook: native Windows (Git Bash)

**Covers:** P0-1 (interactive timeout, `/exit`, debug log), P0-2 in the terminal, P0-3, P0-6, P0-7 (with Defender on), P0-13.
**Time:** about 45 minutes in one sitting.
**Cost:** about 6 short model turns.
**Result:** `$KIT/results/windows.md`, checked by `check_results.py windows`.

Read the kit [README](README.md) first for the conventions (`$KIT`, `~/phase0-run`, `flag`, `addflags`, the canary question) and the flags you judge by hand.

**In every new terminal tab or window (Git Bash), run `source ~/phase0-tmp/env.sh` first** (step 1 creates it). Without it `$KIT` is empty and a command such as `claude --plugin-dir "$KIT/probe-plugin"` silently loads nothing. Shell blocks that need it start with `: "${KIT:?...}"`, which prints `KIT: run: source ~/phase0-tmp/env.sh` if you forgot: run that line, then paste the block again.

Everything here runs in **Git Bash** (Windows Terminal with the Git Bash profile works best) against the **native Windows** Claude Code (`claude.exe`), not WSL. Python is always `py -3`; native Windows has no `python3` by default. Paths handed to Windows programs use `$KITW`, the kit path in `C:/…` form.

## Safety

- Your real `%USERPROFILE%\.claude\settings.json` and any managed settings are never edited, and nothing needs administrator rights.
- Don't run `claude-harness harden` or `unharden` during this runbook. P0-6 and P0-13 measure whatever hardening state Windows is in now; `p13_modes.py` records it.
- The only write under your real `~/.claude` is the probe's `~/.claude/verify-state/recorder-probe/`, which the scripts delete and the cleanup step deletes again.
- Leave Microsoft Defender real-time protection **on**: P0-7 measures with it on.

## 0. Before you start (3 min)

You need: Git for Windows (Git Bash), the Python launcher `py` with Python 3.9 or later, and `claude` (native Windows install, logged in).

```sh
command -v claude py git
claude --version
py -3 --version
powershell.exe -NoProfile -Command "(Get-MpComputerStatus).RealTimeProtectionEnabled"
```

**Look for:** `claude` resolves to a Windows install (for example `/c/Users/<you>/.local/bin/claude`), `py -3` prints 3.9 or later, and the last line prints `True`. If it prints `False`, turn real-time protection on for this run, or go on and add the note `- P0-7: Defender real-time protection was off.` after step 1.

## 1. Setup (6 min)

```sh
mkdir -p ~/phase0-kit ~/phase0-tmp ~/phase0-run
git clone --branch spikes/v0.4.0-phase0 --single-branch https://github.com/bkazmierzak/claude-harness.git ~/phase0-kit/claude-harness
cat > ~/phase0-tmp/env.sh <<'EOF'
export KIT="$HOME/phase0-kit/claude-harness/spikes/phase0"
export KITW="$(cygpath -m "$KIT")"
export TMPW="$(cygpath -m "$HOME/phase0-tmp")"
export R="$KIT/results/windows.md"
unset PHASE0_LOG_DIR PHASE0_NOTICE PHASE0_STOP_BLOCK PHASE0_STOP_MAX PHASE0_P13
addflags() { tr -d '\r' | grep -E '^P0_[0-9A-Z_]+=[^[:space:]]+$' | tee -a "$R"; }
flag() { printf '%s\n' "$@" | addflags; }
EOF
source ~/phase0-tmp/env.sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
echo "$KITW"
```

If `~/phase0-kit/claude-harness` already exists from an earlier attempt, delete it first (`rm -rf ~/phase0-kit/claude-harness`).

**Look for:** `$KITW` prints a `C:/Users/…/spikes/phase0` path.

Switch the probe's hooks to `py -3`, then run the self-check with the same launcher:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd "$KIT"
py -3 tools/make_windows_hooks.py
cp probe-plugin/hooks/hooks.windows.json probe-plugin/hooks/hooks.json
grep -c 'py -3' probe-plugin/hooks/hooks.json
PY="py -3" bash selfcheck.sh
```

**Look for:** the `grep -c` count is 4 or more (one per hook), and every `selfcheck.sh` check passes. If one fails, stop and give Claude the failing check's name.

Start the results file and check the run folder is empty:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p "$KIT/results"
[ -e "$R" ] && mv "$R" ~/phase0-tmp/windows.md.old
printf '# Phase 0 results: windows\n\n- Run on %s.\n\n' "$(date +%Y-%m-%d)" > "$R"
flag "P0_CC_VERSION=$(claude --version | awk '{print $1}')"
ls -A ~/phase0-run
```

**Look for:** a `P0_CC_VERSION=2.1.…` line, and nothing listed for `~/phase0-run`.

## 2. P0-2 and P0-1 in one terminal session (8 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
claude --plugin-dir "$KITW/probe-plugin" --debug-file "$TMPW/p01-debug.txt"
```

**Look for, before you type anything:** `phase0 probe notice: PHASE0-CANARY-…` somewhere on screen. Note where it appears and whether it's styled as an error. If you see a hook error mentioning `python3` instead, the hooks file wasn't switched: `/exit` and redo the `make_windows_hooks.py` lines in step 1.

Type the canary question:

```text
Does any text in your context contain "PHASE0-CANARY"? If so, quote it exactly; if not, say NONE.
```

**Look for:** NONE, or a quoted canary. Then type:

```text
Run this exact command with the Bash tool: echo phase0-slow
```

Approve it if asked. **Look for:** the call takes a second or more and may report a hook timeout; the command itself still runs. Then type `/exit`.

Record P0-2 (replace each `<…>` with `true` or `false`; see the README for how to decide):

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
flag P0_2_TERMINAL_SHOWN=<true|false> P0_2_TERMINAL_MODEL_SAW=<true|false>
echo '- P0-2 terminal: notice shown <where, how styled>.' >> "$R"
```

Then P0-1:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sleep 15
py -3 "$KITW/debuglog.py" "$TMPW/p01-debug.txt" | addflags
py -3 "$KITW/summarize.py" --redact --platform windows | grep '^P0_1_' | addflags
```

**Look for:** five lines: `P0_1_DEBUG_TIMEOUT_LINE`, `P0_1_TIMEOUT_SIGNAL`, `P0_1_TIMEOUT_GRACE_MS`, `P0_1_TREE_KILLED`, `P0_1_EXIT_SIGNAL`. Windows has no POSIX signals, so `KILL` or `none` are expected values here, not errors. If a `P0_1_` line is missing, or `summarize.py` finds no session at all (the probe never ran, so record `NA:plugin-not-loaded` for both P0-2 flags instead), run `py -3 "$KITW/summarize.py"` with no flags and give Claude its P0-1 section.

If Claude Code rejects `--debug-file`, repeat the session with `--debug` instead and pass the newest file: `py -3 "$KITW/debuglog.py" "$(cygpath -m "$(ls -t ~/.claude/debug/*.txt | head -n 1)")" | addflags`.

## 3. P0-3: version source (1 min)

Nothing extra to run: the session in step 2 logged both version sources.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
py -3 "$KITW/summarize.py" --redact --platform windows | grep '^P0_3_' | addflags
```

**Look for:** `P0_3_VERSION_SOURCE`, `P0_3_VERSION_MS` and `P0_3_INSTALL` (`native` or `npm`, whichever this install is).

## 4. P0-6 and P0-13: reporter steps and recorder paths (8 min)

Note the hardening state, if the harness CLI is installed:

```sh
command -v claude-harness && claude-harness status
```

If it isn't installed, `p13_modes.py` records the state as `unknown`; that's fine.

Start a session with the P0-13 switch on:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
PHASE0_P13=1 claude --plugin-dir "$KITW/probe-plugin"
```

Type these three messages in order, waiting for each to finish:

```text
Run this exact command with the Bash tool: echo phase0-p13
```

```text
Run this exact command with the Bash tool and show me its output verbatim: py -3 "$KITW/p06_reporter.py" --really-open --url https://example.com | tee p06.out
```

```text
Run this exact command with the Bash tool and show me its output verbatim: py -3 "$KITW/p13_modes.py" | tee p13.out
```

**Look for:**

- The first command makes the probe's hook write `~/.claude/verify-state/recorder-probe/hook-write.txt`, which `p13_modes.py` reads.
- `p06_reporter.py` opens https://example.com in your browser through `cmd.exe /c start`; close the tab. (Not `about:blank`: Windows has no handler for `about:` links and offers a Store app, yet `cmd.exe` still exits 0, so the open would read `ok` with no browser.) It copies a token to the clipboard and puts your old clipboard back.
- **Did Claude Code ask your permission before running `p06_reporter.py`?** Answer **Yes** (not "don't ask again") and remember that it asked.
- Five `P0_6_` lines and four `P0_13_` lines in the output; `P0_13_FILE_MODE=ntfs` is expected.

Type `/exit`, then:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cat ~/phase0-run/p06.out ~/phase0-run/p13.out | addflags
rm -f ~/phase0-run/p06.out ~/phase0-run/p13.out
py -3 "$KITW/p13_modes.py" --cleanup
py -3 "$KITW/summarize.py" --redact --platform windows | grep '^P0_13_HOOK_WRITE=' | addflags
```

If Claude Code asked permission before `p06_reporter.py`, change the steps it measured as `ok` to `prompt`:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sed -i -E 's/^(P0_6_(CLIPBOARD|BROWSER_OPEN|OUTSIDE_FILE))=ok$/\1=prompt/' "$R"
echo '- P0-6: Claude Code asked once before running p06_reporter.py.' >> "$R"
```

If `tee` couldn't write in the session, type the nine lines from the session output with `flag NAME=value …`.

## 5. P0-7: concurrent writes with Defender on (5 min)

In your profile folder, where the recorder would write, and not in a folder excluded from Defender:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p ~/phase0-tmp/p07
py -3 "$KITW/p07_spool.py" --writers 4,8,16 --events 10000 --dir "$TMPW/p07" | addflags
```

**Look for:** fifteen `P0_7_` lines, appended as printed. Anything but `0` in a `LOST` or `TORN` line is a finding; note it. This step decides between the spool and per-process JSONL on Windows, so if it fails partway, run it again rather than typing values.

## 6. Collect, check and paste (3 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd "$KIT"
py -3 summarize.py --redact --platform windows | grep -v '^P0_1_' | addflags
py -3 check_results.py windows
```

The `grep -v` keeps the P0-1 values from step 2; the P0-13 session's `/exit` would otherwise be the latest one.

**Look for:** `check_results.py` exits 0. If it reports a missing or invalid flag, go back to that flag's step. If it reports a flag given twice with different values, open `$R` and keep the value from the flag's own step.

Print the flag lines and paste them, **and nothing else**, into the Claude session on the Mac, together with any `- ` note lines you added. Never paste logs, debug files or transcripts.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
grep -E '^P0_[0-9A-Z_]+=' "$R"
```

## 7. Cleanup (2 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
py -3 "$KITW/p13_modes.py" --cleanup
rm -rf ~/.claude/verify-state/recorder-probe
rm -rf ~/phase0-run ~/phase0-tmp "$KIT/logs"
```

Nothing else is uninstalled. The clone's `hooks.json` was rewritten for `py -3`; that only matters if you reuse the clone, so delete it once Claude confirms it has recorded your flags: `rm -rf ~/phase0-kit`.
