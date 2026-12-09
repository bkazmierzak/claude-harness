#!/usr/bin/env bash
# P0-24: does a malformed settings.json that enables a plugin still load that plugin's hooks in `claude -p`?
#
# Builds a throwaway CLAUDE_CONFIG_DIR, adds a local marketplace holding a copy of probe-plugin/, installs
# the probe into it (user scope, which writes enabledPlugins into that settings.json), then runs
# `claude -p "say ok"` twice from an empty folder, each with its own PHASE0_LOG_DIR:
#   control    the settings.json exactly as `claude plugin install` left it (must load the hooks)
#   malformed  the same text with a trailing comma before the closing brace (invalid JSON)
# Hooks count as loaded when the probe wrote any log line. Prints one line on stdout:
#   P0_24_HOOKS_LOADED=true|false   (the malformed run), or NA:<reason> if the control run did not
#   load the hooks either, in which case nothing can be concluded.
# Notes go to stderr. The real ~/.claude/settings.json is never read or written.
#
# A fresh config folder has no login. If the control run fails for that reason, either export
# ANTHROPIC_API_KEY for this run, or log in once with CLAUDE_CONFIG_DIR=<throwaway folder> claude
# and pass --config-dir <throwaway folder> (its settings.json is backed up and restored).
#
# Usage: bash p24_settings.sh [--config-dir DIR] [--timeout SECONDS] [--keep] [--dry-run] [--help]
#   --dry-run  build the marketplace and both settings variants and check them; never runs claude.
set -u

usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; }

config_dir="" timeout_s=120 keep=0 dry_run=0
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --config-dir) [ $# -ge 2 ] || { echo "p24: --config-dir needs a folder" >&2; exit 2; }; config_dir=$2; shift 2 ;;
    --timeout) [ $# -ge 2 ] || { echo "p24: --timeout needs seconds" >&2; exit 2; }; timeout_s=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    *) echo "p24: unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
case "$timeout_s" in ''|*[!0-9]*) echo "p24: --timeout takes whole seconds" >&2; exit 2 ;; esac

kit=$(cd "$(dirname "$0")" && pwd)
if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1; then py=(python3)
elif command -v py >/dev/null 2>&1; then py=(py -3)
else echo "p24: no python3 or py found" >&2; exit 2; fi

note() { printf 'p24: %s\n' "${1//$HOME/<home>}" >&2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/p24.XXXXXX") || exit 2
cleanup() {
  if [ -n "${backup:-}" ] && [ -n "$config_dir" ]; then
    if [ -f "$backup" ]; then cp "$backup" "$config_dir/settings.json"; else rm -f "$config_dir/settings.json"; fi
  fi
  if [ "$keep" = 1 ]; then note "kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

real_cfg=$(cd "$HOME/.claude" 2>/dev/null && pwd -P || echo "$HOME/.claude")
if [ -n "$config_dir" ]; then
  mkdir -p "$config_dir" || exit 2
  config_dir=$(cd "$config_dir" && pwd -P)
  if [ "$config_dir" = "$real_cfg" ] || [ "$config_dir" = "$(cd "$HOME" && pwd -P)" ]; then
    note "refusing: --config-dir must be a throwaway folder, not your real Claude config"; exit 2
  fi
  backup="$work/settings.backup.json"
  if [ -f "$config_dir/settings.json" ]; then cp "$config_dir/settings.json" "$backup"; else backup="$work/none"; fi
  cfg=$config_dir
else
  cfg="$work/config"; mkdir -p "$cfg"
fi

# Local marketplace with a copy of the probe plugin.
mkt="$work/mkt"
mkdir -p "$mkt/.claude-plugin" || exit 2
cp -R "$kit/probe-plugin" "$mkt/probe-plugin" || { note "probe-plugin/ not found next to this script"; exit 2; }
name=$("${py[@]}" -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' \
  "$mkt/probe-plugin/.claude-plugin/plugin.json") || { note "cannot read probe-plugin's plugin.json"; exit 2; }
cat >"$mkt/.claude-plugin/marketplace.json" <<EOF
{"name": "phase0-p24", "owner": {"name": "phase0"},
 "plugins": [{"name": "$name", "source": "./probe-plugin", "description": "Phase 0 probe (P0-24)"}]}
EOF

# make_malformed <in> <out>: trailing comma before the last closing brace.
make_malformed() {
  "${py[@]}" - "$1" "$2" <<'PYEOF'
import sys
text = open(sys.argv[1], encoding="utf-8").read().rstrip()
assert text.endswith("}"), "settings.json does not end with }"
open(sys.argv[2], "w", encoding="utf-8").write(text[:-1].rstrip() + ',\n  "phase0Malformed": true,\n}\n')
PYEOF
}
# check_variant <file> <expect: valid|invalid> <plugin id>
check_variant() {
  "${py[@]}" - "$1" "$2" "$3" <<'PYEOF'
import json, sys
path, expect, plugin = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
try:
    data = json.loads(text)
except ValueError:
    ok = expect == "invalid" and plugin in text
else:
    ok = expect == "valid" and bool((data.get("enabledPlugins") or {}).get(plugin))
sys.exit(0 if ok else 1)
PYEOF
}

plugin_id="$name@phase0-p24"
if [ "$dry_run" = 1 ]; then
  printf '{\n  "enabledPlugins": {\n    "%s": true\n  }\n}\n' "$plugin_id" >"$work/control.json"
  make_malformed "$work/control.json" "$work/malformed.json" || exit 1
  check_variant "$work/control.json" valid "$plugin_id" || { note "dry run: control variant wrong"; exit 1; }
  check_variant "$work/malformed.json" invalid "$plugin_id" || { note "dry run: malformed variant wrong"; exit 1; }
  note "dry run ok: marketplace for $plugin_id built, control parses, malformed does not; claude not run"
  exit 0
fi

command -v claude >/dev/null 2>&1 || { echo "P0_24_HOOKS_LOADED=NA:claude-not-found"; exit 0; }
export CLAUDE_CONFIG_DIR="$cfg"
unset PHASE0_NOTICE PHASE0_STOP_BLOCK PHASE0_P13
claude plugin marketplace add "$mkt" >"$work/mkt-add.log" 2>&1 \
  || { note "marketplace add failed (see --keep and $work/mkt-add.log)"; echo "P0_24_HOOKS_LOADED=NA:install-failed"; exit 0; }
claude plugin install "$plugin_id" --scope user >"$work/install.log" 2>&1 \
  || { note "plugin install failed (see --keep and $work/install.log)"; echo "P0_24_HOOKS_LOADED=NA:install-failed"; exit 0; }
check_variant "$cfg/settings.json" valid "$plugin_id" \
  || { note "install did not write enabledPlugins"; echo "P0_24_HOOKS_LOADED=NA:not-enabled"; exit 0; }
cp "$cfg/settings.json" "$work/control.json"
make_malformed "$work/control.json" "$work/malformed.json" || exit 1

# run_claude <variant>: prints true/false (hooks loaded) on stdout.
run_claude() {
  local variant=$1 logs="$work/logs-$1" cwd="$work/cwd-$1" pid wd rc sleeps
  mkdir -p "$logs" "$cwd"
  cp "$work/$variant.json" "$cfg/settings.json"
  (cd "$cwd" && PHASE0_LOG_DIR="$logs" exec claude -p "say ok" </dev/null >"$work/$variant.out" 2>"$work/$variant.err") &
  pid=$!
  # The watchdog must not inherit stdout: this function runs inside $(...), and a sleep left holding
  # that pipe would keep the caller waiting until the timeout. Its sleep is also killed explicitly
  # (pgrep where available; Git Bash has none, and the redirect alone keeps the caller unblocked).
  ( sleep "$timeout_s"; kill -TERM "$pid" 2>/dev/null ) >/dev/null 2>&1 &
  wd=$!
  wait "$pid"; rc=$?
  sleeps=$(pgrep -P "$wd" 2>/dev/null)
  kill "$wd" 2>/dev/null; wait "$wd" 2>/dev/null
  [ -n "$sleeps" ] && kill $sleeps 2>/dev/null
  note "$variant: claude exit $rc; stderr mentions settings: $(grep -qi 'settings' "$work/$variant.err" && echo yes || echo no)"
  if find "$logs" -type f -size +0c 2>/dev/null | grep -q .; then echo true; else echo false; fi
}

control=$(run_claude control)
malformed=$(run_claude malformed)
note "hooks loaded: control=$control malformed=$malformed"
if [ "$control" != true ]; then
  note "control run loaded no hooks (often: no login in the fresh config folder; see --help)"
  echo "P0_24_HOOKS_LOADED=NA:control-hooks-not-loaded"
else
  echo "P0_24_HOOKS_LOADED=$malformed"
fi
