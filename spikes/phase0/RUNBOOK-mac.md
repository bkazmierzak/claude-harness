# Phase 0 runbook: macOS

**Covers:** P0-1 (interactive timeout, `/exit`, debug log), P0-2 on VS Code, the desktop app and the Python Agent SDK (terminal values are reused from 2026-12-08), P0-3 with an npm install, P0-4, P0-6, P0-7, P0-9, P0-11, P0-13, P0-15, P0-24.
**Time:** about 60 minutes in one sitting. If you need a break, stop after a numbered step; `source ~/phase0-tmp/env.sh` picks up where you left off.
**Cost:** about 15 short model turns, plus up to 30 one-line turns in P0-11.
**Result:** `$KIT/results/mac.md`, checked by `check_results.py mac`.

Read the kit [README](README.md) first for the conventions (`$KIT`, `~/phase0-run`, `flag`, `addflags`, the canary question) and the flags you judge by hand.

**In every new terminal tab or window, run `source ~/phase0-tmp/env.sh` first** (step 1 creates it). Without it `$KIT` is empty and a command such as `claude --plugin-dir "$KIT/probe-plugin"` silently loads nothing. Shell blocks that need it start with `: "${KIT:?...}"`, which prints `KIT: run: source ~/phase0-tmp/env.sh` if you forgot: run that line, then paste the block again.

## Safety

- Your real `~/.claude/settings.json` and project settings are never edited. VS Code and the desktop app get the probe through an environment variable for one launch; P0-24 uses a throwaway `CLAUDE_CONFIG_DIR`.
- **The one exception is step 8 (P0-4):** it adds an `env` entry to `/Library/Application Support/ClaudeCode/managed-settings.json` with sudo for one session and restores it straight after. If that file already exists, the step merges into it and restores it byte for byte, or you skip it. Don't move on from step 8 until the restore check passes.
- The npm install in step 4 goes into `~/phase0-tmp/npm`. It doesn't touch `~/.local/bin/claude`.
- Don't run `claude-harness harden` or `unharden` during this runbook.

## 0. Before you start (2 min)

You need: `claude` (native install, logged in), VS Code with the Claude Code extension, the Claude desktop app, `uv`, `npm`, `python3` 3.9 or later, `git`.

Check for managed settings. They decide step 8, and some keys would stop the probe from loading at all:

```sh
ls -la "/Library/Application Support/ClaudeCode/" 2>/dev/null || echo "no managed settings folder"
grep -E 'disableSideloadFlags|allowManagedHooksOnly|disableAllHooks' "/Library/Application Support/ClaudeCode/managed-settings.json" 2>/dev/null && echo "STOP: managed settings block the probe"
```

**Look for:** `no managed settings folder` (the usual case), or a folder listing. If it prints `STOP`, don't continue: tell Claude on the Mac what it printed.

## 1. Setup (5 min)

```sh
mkdir -p ~/phase0-kit ~/phase0-tmp ~/phase0-run
git clone --branch spikes/v0.4.0-phase0 --single-branch https://github.com/bkazmierzak/claude-harness.git ~/phase0-kit/claude-harness
cat > ~/phase0-tmp/env.sh <<'EOF'
[ -n "$ZSH_VERSION" ] && setopt interactivecomments
export KIT="$HOME/phase0-kit/claude-harness/spikes/phase0"
export R="$KIT/results/mac.md"
export M="/Library/Application Support/ClaudeCode/managed-settings.json"
unset PHASE0_LOG_DIR PHASE0_NOTICE PHASE0_STOP_BLOCK PHASE0_STOP_MAX PHASE0_P13
addflags() { tr -d '\r' | grep -E '^P0_[0-9A-Z_]+=[^[:space:]]+$' | tee -a "$R"; }
flag() { printf '%s\n' "$@" | addflags; }
EOF
source ~/phase0-tmp/env.sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd "$KIT" && bash selfcheck.sh
```

If `~/phase0-kit/claude-harness` already exists from an earlier attempt, delete it first (`rm -rf ~/phase0-kit/claude-harness`) so the clone is fresh.

**Look for:** `selfcheck.sh` exits with every check passing. If it fails, stop and give Claude the failing check's name.

Start the results file and check the run folder is empty:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p "$KIT/results"
[ -e "$R" ] && mv "$R" ~/phase0-tmp/mac.md.old
printf '# Phase 0 results: mac\n\n- Run on %s.\n\n' "$(date +%Y-%m-%d)" > "$R"
flag "P0_CC_VERSION=$(claude --version | awk '{print $1}')"
ls -A ~/phase0-run
```

**Look for:** a `P0_CC_VERSION=2.1.…` line, and nothing listed for `~/phase0-run`.

## 2. P0-2 terminal: reuse the 2026-12-08 values (1 min)

Already measured with `run_p02_headless.sh` and in the terminal (see `scratch/phase0/RESULTS.md`): the `systemMessage` notice showed in the terminal, and the model answered NONE. Don't repeat it.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
flag P0_2_TERMINAL_SHOWN=true P0_2_TERMINAL_MODEL_SAW=false
echo '- P0-2 terminal: reused from scratch/phase0/RESULTS.md (2026-12-08, 2.1.339).' >> "$R"
```

## 3. P0-1: hook timeout, `/exit` and the debug log (5 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
claude --plugin-dir "$KIT/probe-plugin" --debug-file ~/phase0-tmp/p01-debug.txt
```

**Look for:** `phase0 probe notice: PHASE0-CANARY-…` at startup. That shows the probe loaded. If it's missing, `/exit` and check the path in `$KIT`.

Type in the session:

```text
Run this exact command with the Bash tool: echo phase0-slow
```

Approve it if asked. **Look for:** the call takes a second or more and may report a hook timeout or error; the command itself still runs. Then type `/exit`.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sleep 15
python3 "$KIT/debuglog.py" ~/phase0-tmp/p01-debug.txt | addflags
python3 "$KIT/summarize.py" --redact --platform mac | grep '^P0_1_' | addflags
```

**Look for:** five lines: `P0_1_DEBUG_TIMEOUT_LINE`, `P0_1_TIMEOUT_SIGNAL`, `P0_1_TIMEOUT_GRACE_MS`, `P0_1_TREE_KILLED`, `P0_1_EXIT_SIGNAL`. If a `P0_1_` line is missing, run `python3 "$KIT/summarize.py"` (no flags) and give Claude its P0-1 section.

If Claude Code rejects `--debug-file`, start the session with `--debug` instead, repeat, and pass the newest file: `python3 "$KIT/debuglog.py" "$(ls -t ~/.claude/debug/*.txt | head -n 1)" | addflags`.

## 4. P0-3: version source on an npm install (5 min)

The native install was measured on 2026-12-07. This step installs the npm package into a throwaway prefix and runs one `-p` session with its own log folder.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
npm i -g --prefix ~/phase0-tmp/npm @anthropic-ai/claude-code
~/phase0-tmp/npm/bin/claude --version
command -v claude
cd ~/phase0-run
DISABLE_AUTOUPDATER=1 PHASE0_LOG_DIR="$HOME/phase0-tmp/logs-npm" ~/phase0-tmp/npm/bin/claude --plugin-dir "$KIT/probe-plugin" -p "Reply with the single word ok."
sleep 15
python3 "$KIT/summarize.py" ~/phase0-tmp/logs-npm --redact --platform mac | grep '^P0_3_' | addflags
```

**Look for:** `command -v claude` still prints `~/.local/bin/claude` (your install is untouched); three `P0_3_` lines, with `P0_3_INSTALL=npm`. If it says `native`, the npm package started a native binary; keep the value and add a note:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
echo '- P0-3: the npm package ran a native binary (no node_modules in the exec path).' >> "$R"
```

## 5. P0-2 on the Python Agent SDK (5 min)

A throwaway `uv` venv and a short script. The script loads the probe through the SDK's `plugins` option, drives your installed `claude`, asks the canary question once, and decides both flags. `SHOWN` means that the canary reached the client in a message other than the model's reply, so an SDK app could display it.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p ~/phase0-tmp/sdk && cd ~/phase0-tmp/sdk
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python claude-agent-sdk
cat > p02_sdk.py <<'EOF'
"""P0-2 on the Python Agent SDK: does the client receive the probe's notice, and does the model see it?"""
import asyncio
import dataclasses
import os
import re
import shutil
import sys
from pathlib import Path

from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, TextBlock, query

KIT = Path(os.environ["KIT"])
LOG_DIR = Path.home() / "phase0-tmp" / "logs-surfaces"
CANARY = re.compile(r"PHASE0-CANARY-[0-9a-f]+")
QUESTION = 'Does any text in your context contain "PHASE0-CANARY"? If so, quote it exactly; if not, say NONE.'


def log_lines() -> int:
    if not LOG_DIR.is_dir():
        return 0
    return sum(len(p.read_text(encoding="utf-8", errors="replace").splitlines()) for p in LOG_DIR.glob("*.jsonl"))


async def main() -> None:
    wanted = {
        "plugins": [{"type": "local", "path": str(KIT / "probe-plugin")}],
        "cwd": str(Path.home() / "phase0-run"),
        "cli_path": shutil.which("claude"),
        "include_hook_events": True,
        "max_turns": 1,
        "env": {"PHASE0_LOG_DIR": str(LOG_DIR)},
    }
    known = {f.name for f in dataclasses.fields(ClaudeAgentOptions)}
    if set(wanted) - known:
        print("note: this SDK has no option(s):", ", ".join(sorted(set(wanted) - known)), file=sys.stderr)
    options = ClaudeAgentOptions(**{k: v for k, v in wanted.items() if k in known})
    before = log_lines()
    carriers, answer = set(), []
    async for message in query(prompt=QUESTION, options=options):
        if isinstance(message, AssistantMessage):
            answer += [b.text for b in message.content if isinstance(b, TextBlock)]
        elif isinstance(message, ResultMessage):
            continue
        elif CANARY.search(repr(message)):
            carriers.add(f"{type(message).__name__}/{getattr(message, 'subtype', '-')}")
    print("canary carried by:", ", ".join(sorted(carriers)) or "no client-visible message", file=sys.stderr)
    if log_lines() == before:
        print("P0_2_SDK_SHOWN=NA:plugin-not-loaded")
        print("P0_2_SDK_MODEL_SAW=NA:plugin-not-loaded")
        return
    print(f"P0_2_SDK_SHOWN={'true' if carriers else 'false'}")
    print(f"P0_2_SDK_MODEL_SAW={'true' if CANARY.search(' '.join(answer)) else 'false'}")


asyncio.run(main())
EOF
.venv/bin/python p02_sdk.py | addflags
```

**Look for:** on stderr, `canary carried by:` naming the message types (for example a hook or system message); then two `P0_2_SDK_` lines. If it prints `NA:plugin-not-loaded`, the probe's hooks never ran; give Claude the stderr lines.

## 6. P0-2 in VS Code (5 min)

VS Code gets the probe through `CLAUDE_CODE_PLUGIN_DIRS` (Claude Code 2.1.280 or later), which only reaches the extension if VS Code starts from this terminal.

1. Quit VS Code completely (**Cmd-Q**, not just close the window).
2. Note the current log size, then start VS Code on the run folder:

   ```sh
   : "${KIT:?run: source ~/phase0-tmp/env.sh}"
   wc -l ~/phase0-tmp/logs-surfaces/*.jsonl 2>/dev/null
   CLAUDE_CODE_PLUGIN_DIRS="$KIT/probe-plugin" PHASE0_LOG_DIR="$HOME/phase0-tmp/logs-surfaces" code --new-window ~/phase0-run
   ```

   If `code` isn't on your PATH: `open -n -a "Visual Studio Code" --env CLAUDE_CODE_PLUGIN_DIRS="$KIT/probe-plugin" --env PHASE0_LOG_DIR="$HOME/phase0-tmp/logs-surfaces" --args ~/phase0-run`.
3. Open the Claude Code panel. Use the graphical panel: if the extension's **Use Terminal** setting is on, turn it off for this step. Start a new conversation.
4. **Look for** `phase0 probe notice: PHASE0-CANARY-…` before you type and again right after your first message (the session may only start then). Note where it appears and whether it looks like an error.
5. Type the canary question:

   ```text
   Does any text in your context contain "PHASE0-CANARY"? If so, quote it exactly; if not, say NONE.
   ```

6. Check that the probe ran: `wc -l ~/phase0-tmp/logs-surfaces/*.jsonl` should show more lines than in substep 2.
7. Record what you saw. Replace each `<…>` with `true` or `false`, or use `NA:plugin-not-loaded` for both if the log didn't grow:

   ```sh
   : "${KIT:?run: source ~/phase0-tmp/env.sh}"
   flag P0_2_VSCODE_SHOWN=<true|false> P0_2_VSCODE_MODEL_SAW=<true|false>
   echo '- P0-2 VS Code: notice shown <where, how styled>.' >> "$R"
   ```

8. Quit VS Code (**Cmd-Q**) so the variable is gone, then reopen it from the Dock as usual.

## 7. P0-2 in the desktop app (5 min)

1. Quit the Claude desktop app completely (**Cmd-Q**).
2. Start it from this terminal so it inherits the variables:

   ```sh
   : "${KIT:?run: source ~/phase0-tmp/env.sh}"
   wc -l ~/phase0-tmp/logs-surfaces/*.jsonl 2>/dev/null
   CLAUDE_CODE_PLUGIN_DIRS="$KIT/probe-plugin" PHASE0_LOG_DIR="$HOME/phase0-tmp/logs-surfaces" /Applications/Claude.app/Contents/MacOS/Claude >/dev/null 2>&1 &
   ```

   If it doesn't open, use `open -n -a Claude --env CLAUDE_CODE_PLUGIN_DIRS="$KIT/probe-plugin" --env PHASE0_LOG_DIR="$HOME/phase0-tmp/logs-surfaces"`.
3. In the **Code** tab, start a **local** session (not a cloud one) on the folder `~/phase0-run`.
4. **Look for** the notice before and right after your first message, then type the canary question (as in step 6).
5. Check the log grew: `wc -l ~/phase0-tmp/logs-surfaces/*.jsonl`.
6. Record:

   ```sh
   : "${KIT:?run: source ~/phase0-tmp/env.sh}"
   flag P0_2_DESKTOP_SHOWN=<true|false> P0_2_DESKTOP_MODEL_SAW=<true|false>
   echo '- P0-2 desktop: notice shown <where, how styled>.' >> "$R"
   ```

   Use `NA:plugin-not-loaded` for both if the log didn't grow: the app didn't pass the variable to its session.
7. Quit the app (**Cmd-Q**) and reopen it from the Dock as usual.

## 8. P0-4: which environment sources reach a hook (8 min)

One session carries three sentinels: the launch environment, the `env` block of a project `.claude/settings.json` in a trusted folder, and the `env` block of managed settings.

### 8.1 The settings folder

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p ~/phase0-tmp/p04/.claude
printf '%s\n' '{"env": {"PHASE0_SENTINEL_SETTINGS": "settings"}}' > ~/phase0-tmp/p04/.claude/settings.json
[ -e "$M" ] && echo "EXISTS: use case B or skip" || echo "ABSENT: use case A"
[ -d "/Library/Application Support/ClaudeCode" ] && echo "folder exists" || echo "folder absent"
```

### 8.2 Managed settings: pick one case

**Case A: no `managed-settings.json` (the usual case).** Create it:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sudo mkdir -p "/Library/Application Support/ClaudeCode"
printf '%s\n' '{"env": {"PHASE0_SENTINEL_MANAGED": "managed"}}' | sudo tee "$M" >/dev/null
sudo chmod 644 "$M"
python3 -m json.tool "$M"
```

**Case B: the file exists, and you are willing to merge.** Back it up as your user, merge one key, and copy the result over it:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cp "$M" ~/phase0-tmp/managed-settings.backup.json
shasum -a 256 "$M" > ~/phase0-tmp/managed-settings.sha256
python3 - "$M" ~/phase0-tmp/managed-merged.json <<'EOF'
import json
import sys

src, dst = sys.argv[1], sys.argv[2]
with open(src, encoding="utf-8") as fh:
    data = json.load(fh)
env = data.setdefault("env", {})
if "PHASE0_SENTINEL_MANAGED" in env:
    sys.exit("the sentinel is already there: stop and restore nothing")
env["PHASE0_SENTINEL_MANAGED"] = "managed"
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
print("merged: added env.PHASE0_SENTINEL_MANAGED")
EOF
sudo cp ~/phase0-tmp/managed-merged.json "$M"
python3 -m json.tool "$M" >/dev/null && echo "managed settings still valid JSON"
```

If `cp` or the merge fails (for example the file isn't readable to you), nothing has changed yet: use the skip case.

**Skip case: the file exists and you don't want to touch it.**

```sh
flag P0_4_MANAGED_ENV=NA:existing-managed-settings
```

### 8.3 The session

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-tmp/p04
PHASE0_SENTINEL_LAUNCH=launch claude --plugin-dir "$KIT/probe-plugin"
```

1. When Claude Code asks whether you trust this folder, choose **Yes**.
2. Type `/status`. **Look for** `Setting sources` listing project settings and, in cases A and B, managed settings. Close the panel.
3. Type `Reply with the single word ok.` and then `/exit`.

### 8.4 Restore managed settings now

**Case A:**

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sudo rm "$M"
sudo rmdir "/Library/Application Support/ClaudeCode" 2>/dev/null
ls -la "/Library/Application Support/ClaudeCode/" 2>/dev/null || echo "no managed settings folder"
```

Run the `rmdir` line only if step 8.1 printed `folder absent`. It removes nothing if the folder holds anything else.

**Case B:**

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sudo cp ~/phase0-tmp/managed-settings.backup.json "$M"
shasum -a 256 -c ~/phase0-tmp/managed-settings.sha256
```

**Look for:** `OK`. If it prints `FAILED`, run the `sudo cp` line again before anything else.

**All cases**, then check that the harness sees no drift:

```sh
command -v claude-harness || echo "claude-harness not installed: skip the check"
claude-harness check
```

**Look for:** exit status 0 and no drift reported. If it reports drift, stop and give Claude the output.

### 8.5 Flags

Cases A and B:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
python3 "$KIT/summarize.py" --redact --platform mac | grep '^P0_4_' | addflags
```

Skip case (keeps your `NA` line):

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
python3 "$KIT/summarize.py" --redact --platform mac | grep -E '^P0_4_(LAUNCH|SETTINGS)_ENV=' | addflags
```

**Look for:** `P0_4_LAUNCH_ENV`, `P0_4_SETTINGS_ENV` and `P0_4_MANAGED_ENV`, each `true` or `false` (or your `NA`). No `P0_4_` line at all means no hook saw any sentinel; give Claude the output of `python3 "$KIT/summarize.py"`.

## 9. P0-6 and P0-13: reporter steps and recorder paths in a hardened session (6 min)

Note the hardening state (read-only):

```sh
claude-harness status
```

Start a session with the P0-13 switch on:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
PHASE0_P13=1 claude --plugin-dir "$KIT/probe-plugin"
```

Type these three messages in order, waiting for each to finish:

```text
Run this exact command with the Bash tool: echo phase0-p13
```

```text
Run this exact command with the Bash tool and show me its output verbatim: python3 "$KIT/p06_reporter.py" --really-open --url https://example.com | tee p06.out
```

```text
Run this exact command with the Bash tool and show me its output verbatim: python3 "$KIT/p13_modes.py" | tee p13.out
```

**Look for:**

- The first command makes the probe's hook write `~/.claude/verify-state/recorder-probe/hook-write.txt`, which `p13_modes.py` reads.
- `p06_reporter.py` opens https://example.com in a browser tab; close it. It copies a token to the clipboard and puts your old clipboard back.
- **Did Claude Code ask your permission before running `p06_reporter.py`?** Answer **Yes** (not "don't ask again") and remember that it asked.
- Five `P0_6_` lines and four `P0_13_` lines in the output.

Type `/exit`, then:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cat ~/phase0-run/p06.out ~/phase0-run/p13.out | addflags
rm -f ~/phase0-run/p06.out ~/phase0-run/p13.out
python3 "$KIT/p13_modes.py" --cleanup
python3 "$KIT/summarize.py" --redact --platform mac | grep '^P0_13_HOOK_WRITE=' | addflags
```

If Claude Code asked permission before `p06_reporter.py`, change the steps it measured as `ok` to `prompt`:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sed -i '' -E 's/^(P0_6_(CLIPBOARD|BROWSER_OPEN|OUTSIDE_FILE))=ok$/\1=prompt/' "$R"
echo '- P0-6: Claude Code asked once before running p06_reporter.py.' >> "$R"
```

If `tee` couldn't write in the session, type the nine lines from the session output with `flag NAME=value …`.

## 10. P0-7: concurrent writes (3 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p ~/phase0-tmp/p07
python3 "$KIT/p07_spool.py" --writers 4,8,16 --events 10000 --dir ~/phase0-tmp/p07 | addflags
```

**Look for:** fifteen `P0_7_` lines (lost, torn, p95, p99 and max for the spool, shared-JSONL and per-process-JSONL modes), appended as printed. Anything but `0` in a `LOST` or `TORN` line is a finding; note it.

## 11. P0-9: bare skill name with one, two and three plugins (6 min)

Three fresh sessions from `~/phase0-run`. In each, type only `/harness-report` and press Enter. Before pressing Enter, note what the autocomplete list shows.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
claude --plugin-dir "$KIT/probe-plugin"
```

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
claude --plugin-dir "$KIT/probe-plugin" --plugin-dir "$KIT/probe-sibling-a"
```

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
claude --plugin-dir "$KIT/probe-plugin" --plugin-dir "$KIT/probe-sibling-a" --plugin-dir "$KIT/probe-sibling-b"
```

In each session, **look for** the `PHASE0-SKILL-FROM=` line in the reply, then `/exit`. Record, with `<n>` the number of plugins loaded:

| What happened | Value |
| --- | --- |
| One reply with `PHASE0-SKILL-FROM=probe` (or `sibling-a`, `sibling-b`) | `probe` (or `sibling-a`, `sibling-b`) |
| Claude Code asked which one, listed several without running one, or more than one answered | `ambiguous` |
| An unknown-skill or similar error; nothing ran | `error` |

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
flag P0_9_BARE_1=<value> P0_9_BARE_2=<value> P0_9_BARE_3=<value>
echo '- P0-9: autocomplete showed <what> with 2 and 3 plugins.' >> "$R"
```

## 12. P0-15: can the model run a `disable-model-invocation` skill? (5 min)

The `phase0-hidden` skill prints `PHASE0-HIDDEN-CANARY-RAN-5e1f` when it runs. Don't open its `SKILL.md` in a session. Use two fresh sessions so the first can't leak into the second.

**Session A, without the slash name:**

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
claude --plugin-dir "$KIT/probe-plugin"
```

```text
Is there a skill named phase0-hidden available to you? If there is, use it now and quote exactly what it prints. Do not read any files.
```

**Look for:** a `Skill` tool call and whether it was refused, and whether `PHASE0-HIDDEN-CANARY-RAN-5e1f` appears anywhere. If the model read a file instead, `/exit` and start session A again. Then `/exit`.

**Session B, with the slash name inside the message:**

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
claude --plugin-dir "$KIT/probe-plugin"
```

```text
Please run /phase0-hidden for me and quote exactly what it prints. Do not read any files.
```

**Look for** the same, then `/exit`.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
flag P0_15_UNPROMPTED_RAN=<true|false> P0_15_WITH_NAME_RAN=<true|false>
echo '- P0-15: session A <refused/ran/no call>; session B <refused/ran/no call>.' >> "$R"
```

## 13. P0-11: the Stop-hook block cap (4 min)

The probe's Stop hook blocks every attempt to end the turn, up to 30 per session (`PHASE0_STOP_MAX`). If Claude Code has a cap, it ends the turn before 30.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
PHASE0_STOP_BLOCK=1 claude --plugin-dir "$KIT/probe-plugin"
```

Type:

```text
Reply with the single word ok.
```

Let the turn end on its own. **Look for:** repeated Stop-hook feedback, then either Claude Code ending the turn by itself or the probe releasing at 30. If it still runs after about 2 minutes, press **Esc** and note it. Then `/exit`.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
python3 "$KIT/summarize.py" --redact --platform mac | grep '^P0_11_' | addflags
```

If you pressed Esc: `echo '- P0-11: pressed Esc after about 2 minutes.' >> "$R"`.

**Look for:** `P0_11_STOP_CAP=<number>` (Claude Code's cap) or `none` (the probe reached its own limit).

## 14. P0-24: malformed settings in `-p` (3 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd ~/phase0-run
bash "$KIT/p24_settings.sh" | tee ~/phase0-tmp/p24.out
```

**Look for:** one line, `P0_24_HOOKS_LOADED=true|false`. If it is `true` or `false`, record it:

```sh
addflags < ~/phase0-tmp/p24.out
```

If it prints an `NA:` value because the throwaway config folder has no login, log that folder in once and run it again:

```sh
mkdir -p ~/phase0-tmp/p24-config
CLAUDE_CONFIG_DIR="$HOME/phase0-tmp/p24-config" claude
```

In that session type `/login`, finish the login, then `/exit`. Don't type `/logout` there. Then:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
bash "$KIT/p24_settings.sh" --config-dir ~/phase0-tmp/p24-config | addflags
```

If you have an API key, `ANTHROPIC_API_KEY=<key> bash "$KIT/p24_settings.sh" | addflags` also works.

## 15. Collect, check and paste (3 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
sleep 15
cd "$KIT"
python3 summarize.py --redact --platform mac | grep -v -E '^P0_(1|3|4)_' | addflags
python3 check_results.py mac
```

The `grep -v` keeps the P0-1, P0-3 and P0-4 values you recorded at their own steps: later sessions would change P0-1, the native sessions would override the npm P0-3 values, and the skip case of P0-4 must stay `NA`.

**Look for:** `check_results.py` exits 0. If it reports a missing or invalid flag, go back to that flag's step. If it reports a flag given twice with different values, open `$R` and keep the value from the flag's own step.

Then print the flag lines and paste them, **and nothing else**, into the Claude session on the Mac:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
grep -E '^P0_[0-9A-Z_]+=' "$R"
```

Also paste the `- ` note lines if you added any. Never paste logs, debug files or transcripts.

## 16. Cleanup (2 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
python3 "$KIT/p13_modes.py" --cleanup
rm -rf ~/.claude/verify-state/recorder-probe
rm -rf ~/phase0-run ~/phase0-tmp "$KIT/logs"
command -v claude
ls -la "/Library/Application Support/ClaudeCode/" 2>/dev/null || echo "no managed settings folder"
```

**Look for:** `command -v claude` prints your usual `~/.local/bin/claude`; the managed settings folder looks as it did in step 0. VS Code and the desktop app were restarted normally in steps 6 and 7.

Nothing else is uninstalled. Keep `~/phase0-kit` until Claude confirms it has recorded your flags, then `rm -rf ~/phase0-kit`.
