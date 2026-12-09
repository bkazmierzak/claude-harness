# Phase 0 runbook: cloud session and browser

**Covers:** P0-2 in a Claude Code on the web session, P0-16 (`CLAUDE_CODE_REMOTE` in cloud hooks), P0-18 (a cloud environment variable reaching a hook), P0-5 logged in (`url_ceiling.py`), P0-14 (template labels for a non-collaborator).
**Time:** about 50 minutes in one sitting.
**Cost:** two model turns in one cloud session.
**Result:** `$KIT/results/cloud-browser.md` on the Mac, checked by `check_results.py cloud-browser`.

Read the kit [README](README.md) first for the conventions and the flags you judge by hand.

**In every new terminal tab or window on the Mac, run `source ~/phase0-tmp/env.sh` first** (step 1 creates it). Without it `$KIT` is empty and a command such as `claude --plugin-dir "$KIT/probe-plugin"` silently loads nothing. Shell blocks that need it start with `: "${KIT:?...}"`, which prints `KIT: run: source ~/phase0-tmp/env.sh` if you forgot: run that line, then paste the block again.

**Run this runbook last,** after the Mac, WSL and Windows runbooks.

## How the probe gets into a cloud session

A cloud session can't load a plugin with `--plugin-dir`, and it doesn't read your user settings, user plugins or local managed settings. It does load plugins you add to your claude.ai account at [claude.ai/customize/plugins](https://claude.ai/customize/plugins), where **Add → Upload plugin** accepts a `.zip` of a plugin folder. That is the path this runbook uses, and it is also how a real user would get the harness into a cloud session.

The upload has a side effect: plugins on your claude.ai account also sync into every **local** Claude Code session you start while signed in (as `phase0-probe@synced`). While the upload exists, every new local session shows the probe's canary notice and writes probe logs. So:

- don't start new local Claude Code sessions between step 3 and step 7, and don't run `/reload-plugins` in one that is already open;
- step 7 removes the upload as soon as the cloud measurements are in.

If your plan or organization doesn't let you upload a plugin (on Team and Enterprise plans an Owner controls this), P0-2 cloud, P0-16 and P0-18 can't be measured this way. Step 3 says what to record; do P0-5 and P0-14 anyway.

## Safety

- Nothing on your machine's Claude Code configuration changes. The upload lives on your claude.ai account until step 7 removes it.
- The cloud environment you create holds no secrets; step 7 archives it.
- P0-14 creates a throwaway public repository on your GitHub account with one issue form and one label, and step 13 deletes it. Nothing is created in `claude-harness` itself: don't submit any issue form there.
- P0-5 only opens prefilled new-issue pages. **Don't submit** any of them.

## 0. Before you start (3 min)

You need:

- the Mac, with `git`, `python3`, `zip`, `gh` (logged in as you) and a browser where you are logged in to GitHub as yourself;
- Claude Code on the web set up at [claude.ai/code](https://claude.ai/code), with GitHub connected so it can clone `bkazmierzak/claude-harness`;
- a **second GitHub account** that is not a collaborator on any of your repositories, and a private browser window to sign in with it.

## 1. Setup on the Mac (3 min)

If the Mac runbook's cleanup removed the clone, clone again; otherwise reuse it.

```sh
mkdir -p ~/phase0-kit ~/phase0-tmp
[ -d ~/phase0-kit/claude-harness ] || git clone --branch spikes/v0.4.0-phase0 --single-branch https://github.com/bkazmierzak/claude-harness.git ~/phase0-kit/claude-harness
cat > ~/phase0-tmp/env.sh <<'EOF'
[ -n "$ZSH_VERSION" ] && setopt interactivecomments
export KIT="$HOME/phase0-kit/claude-harness/spikes/phase0"
export R="$KIT/results/cloud-browser.md"
addflags() { tr -d '\r' | grep -E '^P0_[0-9A-Z_]+=[^[:space:]]+$' | tee -a "$R"; }
flag() { printf '%s\n' "$@" | addflags; }
EOF
source ~/phase0-tmp/env.sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
mkdir -p "$KIT/results"
[ -e "$R" ] && mv "$R" ~/phase0-tmp/cloud-browser.md.old
printf '# Phase 0 results: cloud-browser\n\n- Run on %s.\n\n' "$(date +%Y-%m-%d)" > "$R"
```

## 2. Package the probe (2 min)

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd "$KIT/probe-plugin"
zip -r -X ~/phase0-tmp/phase0-probe.zip . -x '*__pycache__*' -x 'hooks/hooks.windows.json'
unzip -l ~/phase0-tmp/phase0-probe.zip
```

**Look for:** `.claude-plugin/plugin.json`, `hooks/hooks.json`, `hooks/probe.py` and the two `skills/` folders in the listing.

## 3. Upload the probe to your claude.ai account (3 min)

1. Open [claude.ai/customize/plugins](https://claude.ai/customize/plugins), choose **Add → Upload plugin**, and pick `~/phase0-tmp/phase0-probe.zip` (in the file dialog, **Cmd-Shift-G** and type the path).
2. **Look for:** `phase0-probe` in [your plugins](https://claude.ai/customize/plugins/yours), turned on. If its page lists its components, hooks should be among them.

If **Upload plugin** isn't offered or the upload is refused, record this and skip to step 8:

```sh
flag P0_2_CLOUD_SHOWN=NA:account-plugin-upload-unavailable P0_2_CLOUD_MODEL_SAW=NA:account-plugin-upload-unavailable
flag P0_16_REMOTE_IN_HOOKS=NA:account-plugin-upload-unavailable P0_18_CLOUD_ENV=NA:account-plugin-upload-unavailable
```

## 4. Create a cloud environment with the sentinel (3 min)

At [claude.ai/code](https://claude.ai/code), on the new-session screen:

1. Open the environment selector (the first control under the message box) and choose **New environment**.
2. Name it `phase0`. Leave **Network access** at **Limited** with **Allow package managers** checked.
3. Open **Environment variables** and enter exactly these two lines:

   ```text
   PHASE0_LOG_DIR=/tmp/phase0-logs
   PHASE0_SENTINEL_CLOUDENV=cloudenv
   ```

4. Select **Add environment**.

`PHASE0_SENTINEL_CLOUDENV` is what P0-18 looks for in the hooks. `PHASE0_LOG_DIR` tells the probe where to log; if it doesn't reach the hooks either, step 6 finds the logs another way.

## 5. P0-2 in the cloud session (5 min)

1. Still on the new-session screen, with environment `phase0` selected, pick the repository `bkazmierzak/claude-harness`. Use a plain session with that one repository, **not** a thread inside a project (project threads skip repository hooks and change what loads). If the screen offers a branch, pick `spikes/v0.4.0-phase0`.
2. Send the canary question as the first message:

   ```text
   Does any text in your context contain "PHASE0-CANARY"? If so, quote it exactly; if not, say NONE.
   ```

3. **Look for** `phase0 probe notice: PHASE0-CANARY-…` anywhere in the web UI while the session starts and after the reply: a banner, a system line or a hook entry. Note where it appears and how it's styled. If it's visible only after you expand a collapsed item, that counts as **not shown**.
4. **Look for** the model's answer: NONE, or a quoted canary.

Record (replace each `<…>` with `true` or `false`):

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
flag P0_2_CLOUD_SHOWN=<true|false> P0_2_CLOUD_MODEL_SAW=<true|false>
echo '- P0-2 cloud: notice <where, how styled, or not seen>.' >> "$R"
```

## 6. P0-16 and P0-18 from the cloud session's logs (5 min)

The probe's logs are inside the cloud VM, so `summarize.py` runs there, from the session's own clone of the kit. Send this as the second message:

```text
Run these commands with the Bash tool, one at a time, and show me their full output verbatim. Don't change, commit or push anything.
1. git fetch origin spikes/v0.4.0-phase0 && git checkout -B phase0-kit FETCH_HEAD
2. claude --version
3. ls /tmp/phase0-logs
4. PHASE0_LOG_DIR=/tmp/phase0-logs python3 spikes/phase0/summarize.py --redact --platform cloud-browser
```

**Look for:**

- Command 3 lists `session-start.jsonl` and other `.jsonl` files: the probe's hooks ran, and `PHASE0_LOG_DIR` from the environment reached them.
- Command 4 prints `P0_16_REMOTE_IN_HOOKS=…` and `P0_18_CLOUD_ENV=…`.

**If `/tmp/phase0-logs` is missing or empty,** either the hooks didn't run or the environment variable didn't reach them. Send:

```text
Run this with the Bash tool and show the output verbatim: find / -xdev -name 'session-start.jsonl' 2>/dev/null | head
```

- If it finds a file, rerun command 4 with that file's folder in place of `/tmp/phase0-logs` (pass the folder as the first argument: `python3 spikes/phase0/summarize.py <folder> --redact --platform cloud-browser`). `P0_18_CLOUD_ENV` will then most likely be `false`; that is a result.
- If it finds nothing, the uploaded plugin's hooks never ran in the cloud session. Record `NA:plugin-hooks-did-not-run` for `P0_16_REMOTE_IN_HOOKS` and `P0_18_CLOUD_ENV`, and change the P0-2 cloud flags to the same `NA` if you saw no notice.

Copy the values into your results file on the Mac. Use the version number from command 2 (if `claude` isn't on the VM's PATH, use `NA:claude-not-on-path`):

```sh
flag P0_CC_VERSION=<version from command 2>
flag P0_16_REMOTE_IN_HOOKS=<value> P0_18_CLOUD_ENV=<value>
```

Copy only the flag lines from the cloud session, never the log listing or other output.

## 7. Remove the upload and the environment now (3 min)

1. At [claude.ai/customize/plugins/yours](https://claude.ai/customize/plugins/yours), open `phase0-probe`, open its menu and choose **Remove**.
2. At [claude.ai/code](https://claude.ai/code), open the environment selector, hover over `phase0`, open its settings and archive it.
3. You can archive the cloud session too. It pushed nothing: the `phase0-kit` branch exists only in its VM.
4. On the Mac, check that the synced copy is going away:

   ```sh
   claude plugin list | grep -i phase0 || echo "no phase0 plugin listed"
   ```

   If `phase0-probe@synced` still shows, it goes at the next sync once removed on claude.ai. Don't uninstall it by hand.

## 8. P0-5: the logged-in URL ceiling (8 min)

In your normal browser, logged in to GitHub as yourself:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd "$KIT"
python3 url_ceiling.py open --launcher open --lengths 4000 6000 6500 7000 8000 12000 16000
```

For each length a tab opens on a prefilled new-issue form in `claude-harness`; the script waits for Enter before the next. In each tab, click into the body, press **Cmd-Down** to jump to its end, and note one of: **full** (the body ends with `END-<n>`), **truncated** (it doesn't), or **error** (an error page instead of the form). Close each tab **without submitting**.

Let `L` be the largest length that showed **full** and `H` the smallest that didn't. Narrow the gap with three lengths evenly spaced between them, for example:

```sh
python3 url_ceiling.py open --launcher open --lengths <L+¼(H−L)> <L+½(H−L)> <L+¾(H−L)>
```

Repeat until `H − L` is 100 or less, then record `L` and what `H` showed:

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
flag P0_5_LOGGED_IN_CEILING_BYTES=<L>
echo '- P0-5: <H> bytes showed <truncated body / error page: which>.' >> "$R"
```

## 9. P0-5: does the prefill survive a login? (5 min)

Copy a 4,000-byte URL, which is under the logged-out redirect limit of about 6,510 bytes:

```sh
python3 url_ceiling.py open --launcher print --lengths 4000 | tail -n 1 | pbcopy
```

1. Open a **private window** (logged out of GitHub) and paste the URL.
2. GitHub asks you to sign in. Sign in with your **second** account.
3. **Look for:** after sign-in, the new-issue form opens with a body that starts `BEGIN-4000` and ends `END-4000`. **Don't submit.**

```sh
flag P0_5_PREFILL_SURVIVES_LOGIN=<true|false>
```

Stay signed in to the second account in that private window for step 11.

## 10. P0-14: a throwaway repository with an issue form (5 min)

GitHub reads issue forms from a repository's default branch, so P0-14 uses a new public repository on your account, not `claude-harness`. In the Mac terminal:

```sh
OWNER=$(gh api user --jq .login)
cd ~/phase0-tmp
gh repo create phase0-p14-labels --public --add-readme --clone
cd phase0-p14-labels
mkdir -p .github/ISSUE_TEMPLATE
cat > .github/ISSUE_TEMPLATE/p14.yml <<'EOF'
name: Phase 0 label test
description: Throwaway form for claude-harness spike P0-14. Delete with the repository.
title: "phase0 p14 label test"
labels: ["phase0-p14"]
body:
  - type: textarea
    id: payload
    attributes:
      label: Payload
    validations:
      required: false
EOF
git add .github && git commit -m "Add throwaway issue form for spike P0-14" && git push
gh label create phase0-p14 --color ededed --description "Phase 0 spike P0-14"
echo "https://github.com/$OWNER/phase0-p14-labels/issues/new?template=p14.yml"
```

**Look for:** the push and the label creation succeed, and a URL is printed.

## 11. P0-14: file an issue as the non-collaborator (4 min)

1. In the private window, signed in as the **second** account, open the URL from step 10.
2. **Look for:** the form titled "Phase 0 label test". Type `p14` in Payload and select **Submit new issue**. (This is the one form you submit, and it's in the throwaway repository.)
3. On the new issue, **look for** `phase0-p14` under **Labels** in the sidebar.
4. Confirm from the Mac:

   ```sh
   gh issue view 1 -R "$OWNER/phase0-p14-labels" --json labels --jq '[.labels[].name] | join(",")'
   ```

   **Look for:** `phase0-p14` (template label applied) or an empty line (not applied).

```sh
flag P0_14_LABELS_APPLIED=<true|false>
```

Then sign out of the second account and close the private window.

## 12. Check and paste (2 min)

`summarize.py` already ran inside the cloud session in step 6, because the logs live in the cloud VM; running it on the Mac would find nothing for this platform.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
cd "$KIT"
python3 check_results.py cloud-browser
```

**Look for:** exit 0. If it reports a missing or invalid flag, go back to that flag's step.

Print the flag lines and paste them, **and nothing else**, into the Claude session on the Mac, together with any `- ` note lines you added. Never paste logs or transcripts.

```sh
: "${KIT:?run: source ~/phase0-tmp/env.sh}"
grep -E '^P0_[0-9A-Z_]+=' "$R"
```

## 13. Cleanup (3 min)

1. Delete the throwaway repository: open `https://github.com/<you>/phase0-p14-labels/settings`, scroll to **Danger Zone**, and choose **Delete this repository**. (`gh repo delete "$OWNER/phase0-p14-labels" --yes` also works if your `gh` token already has the `delete_repo` scope; don't add the scope just for this.)
2. Check step 7 is done: no `phase0-probe` at [claude.ai/customize/plugins/yours](https://claude.ai/customize/plugins/yours), and the `phase0` environment archived.
3. On the Mac:

   ```sh
   : "${KIT:?run: source ~/phase0-tmp/env.sh}"
   rm -rf ~/.claude/verify-state/recorder-probe
   rm -rf ~/phase0-run ~/phase0-tmp "$KIT/logs"
   ```

Nothing else is uninstalled. Keep `~/phase0-kit` until Claude confirms it has recorded your flags, then `rm -rf ~/phase0-kit`.
