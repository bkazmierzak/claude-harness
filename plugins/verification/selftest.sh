#!/usr/bin/env bash
# Regression suite for plugins/verification (guard_bash.py, guard_files.py, guard_blind_reviewer.py,
# verify_on_stop.py, verify_session.py, hooks.json, kit/).
# Usage: plugins/verification/selftest.sh [HOOK_DIR] [PYTHON]   (defaults: ./hooks next to this file, python3)
# Builds throwaway repos and hermetic HOME under $TMPDIR with GIT_CEILING_DIRECTORIES set to $work's
# parent and every scratch git call verified via scratch_repo/sgit so nothing can act on an enclosing
# repo or touch ~/.claude. Exits 1 if any expectation fails. Written for bash 3.2 (macOS /bin/bash).
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
hooks=${1:-$here/hooks}
py_arg=${2:-}
command -v jq >/dev/null 2>&1 || { echo "selftest needs jq" >&2; exit 1; }

_norm_path() {
  local p=${1//\\//}
  p=${p%$'\r'}
  if command -v cygpath >/dev/null 2>&1; then
    case "$p" in
      [A-Za-z]:/*) p=$(cygpath -u "$p" 2>/dev/null || printf '%s' "$p") ;;
    esac
  fi
  printf '%s' "$p"
}

resolve_selftest_py() {
  local cand
  if [ -n "$py_arg" ]; then
    cand=$(command -v "$py_arg" 2>/dev/null || printf '%s' "$py_arg")
    pyabs=$("$cand" -c 'import sys; print(sys.executable)' 2>/dev/null | tr -d '\r' || true)
    pyabs=$(_norm_path "${pyabs:-$cand}")
    return 0
  fi
  for cand in python3 python; do
    local p
    p=$(command -v "$cand" 2>/dev/null || true)
    case "${p:-}" in ""|*WindowsApps*|*windowsapps*) continue ;; esac
    if "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      pyabs=$("$p" -c 'import sys; print(sys.executable)' 2>/dev/null | tr -d '\r' || true)
      pyabs=$(_norm_path "${pyabs:-$p}")
      return 0
    fi
  done
  cand=$(command -v py 2>/dev/null || true)
  if [ -n "$cand" ] && "$cand" -3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
    pyabs=$("$cand" -3 -c 'import sys; print(sys.executable)' 2>/dev/null | tr -d '\r' || true)
    pyabs=$(_norm_path "${pyabs:-$cand}")
    return 0
  fi
  echo "selftest needs python3 >= 3.9" >&2
  exit 1
}
resolve_selftest_py
py=$pyabs

work=$(mktemp -d "${TMPDIR:-/tmp}/verify-plugin-selftest.XXXXXX")
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)
work_parent=$(dirname "$work")
export GIT_CEILING_DIRECTORIES=$(cd "$work_parent" && pwd -P)
empty_gitconfig=$work/empty.gitconfig
: >"$empty_gitconfig"

selftest_home=$work/selftest-home
mkdir -p "$selftest_home/.claude"
export HOME=$selftest_home
export USERPROFILE=$selftest_home
unset CLAUDE_DIR CLAUDE_CONFIG_DIR CLAUDE_PLUGIN_ROOT

scratch_repo() { # DIR
  local d=$1 real top
  mkdir -p "$d" || exit 1
  real=$(cd "$d" && pwd -P)
  git -C "$real" init -q # scratch-safe
  top=$(git -C "$real" rev-parse --show-toplevel 2>/dev/null || true) # scratch-safe
  if [ -n "$top" ]; then
    top=$(cd "$top" 2>/dev/null && pwd -P || _norm_path "$top")
  fi
  if [ "$top" != "$real" ]; then
    printf 'selftest: scratch repo %s is not its own git root (%s); refusing to run git in it\n' "$d" "${top:-none}" >&2
    exit 1
  fi
}
sgit() { # DIR ARGS...
  local d=$1 real top
  shift
  real=$(cd "$d" && pwd -P)
  top=$(git -C "$real" rev-parse --show-toplevel 2>/dev/null || true) # scratch-safe
  if [ -n "$top" ]; then
    top=$(cd "$top" 2>/dev/null && pwd -P || _norm_path "$top")
  fi
  if [ "$top" != "$real" ]; then
    printf 'selftest: scratch repo %s is not its own git root (%s); refusing to run git in it\n' "$d" "${top:-none}" >&2
    exit 1
  fi
  git -C "$real" "$@" # scratch-safe
}

if [ "${CV_SELFTEST_SCRATCH_ONLY:-}" = "1" ]; then
  scratch_repo "$work/only"
  : >"$work/only/f.txt"
  sgit "$work/only" add -A
  sgit "$work/only" -c user.name=t -c user.email=t@t commit -qm init --no-verify
  echo "scratch-only: ok"
  exit 0
fi

optin=$work/optin
plain=$work/plain
mkdir -p "$optin/.claude" "$optin/tests" "$plain/tests"
: >"$optin/.claude/verification.lock"
unset BLOCK_GIT_HISTORY PROTECTED_TEST_GLOBS

total=0
fails=0
record() { # LABEL WANT GOT
  total=$((total + 1))
  if [ "$2" = "$3" ]; then printf 'ok   %s\n' "$1"; else
    printf 'FAIL %s (want %s, got %s)\n' "$1" "$2" "$3"
    fails=$((fails + 1))
  fi
}

echo "== scratch repo safety"
enc=$work/enclosing
scratch_repo "$enc"
printf 'tmp/\n' >"$enc/.gitignore"
sgit "$enc" add -A
sgit "$enc" -c user.name=t -c user.email=t@t commit -qm enclosing --no-verify
enc_head=$(sgit "$enc" rev-parse HEAD)
mkdir -p "$enc/tmp" "$work/shim-fail" "$work/shim-noop"
real_git=$(command -v git)
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = "init" ] && exit 1; done\nexec "%s" "$@"\n' "$real_git" >"$work/shim-fail/git"
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = "init" ] && exit 0; done\nexec "%s" "$@"\n' "$real_git" >"$work/shim-noop/git"
chmod +x "$work/shim-fail/git" "$work/shim-noop/git"

err=$(CV_SELFTEST_SCRATCH_ONLY=1 TMPDIR="$enc/tmp" PATH="$work/shim-fail:$PATH" bash "$0" "$hooks" "$py" 2>&1 >/dev/null)
record "scratch [shim init exit 1 -> refuses (1)]" 1 "$?"
case $err in *refusing*) got=yes ;; *) got=no ;; esac
record "scratch [shim init exit 1 -> stderr says refusing]" yes "$got"
record "scratch [enclosing HEAD unchanged after init exit 1]" "$enc_head" "$(sgit "$enc" rev-parse HEAD)"
sgit "$enc" diff --cached --quiet; record "scratch [enclosing index clean after init exit 1]" 0 "$?"
record "scratch [enclosing status clean after init exit 1]" "" "$(sgit "$enc" status --porcelain)"

CV_SELFTEST_SCRATCH_ONLY=1 TMPDIR="$enc/tmp" PATH="$work/shim-noop:$PATH" bash "$0" "$hooks" "$py" >/dev/null 2>&1
record "scratch [shim init exit 0 noop -> refuses (1)]" 1 "$?"
record "scratch [enclosing HEAD unchanged after init noop]" "$enc_head" "$(sgit "$enc" rev-parse HEAD)"
sgit "$enc" diff --cached --quiet; record "scratch [enclosing index clean after init noop]" 0 "$?"
record "scratch [enclosing status clean after init noop]" "" "$(sgit "$enc" status --porcelain)"

out=$(CV_SELFTEST_SCRATCH_ONLY=1 TMPDIR="$enc/tmp" bash "$0" "$hooks" "$py" 2>&1)
record "scratch [no shim -> ok (0)]" 0 "$?"
case $out in *"scratch-only: ok"*) got=yes ;; *) got=no ;; esac
record "scratch [no shim -> prints scratch-only: ok]" yes "$got"
record "scratch [enclosing HEAD unchanged after real run]" "$enc_head" "$(sgit "$enc" rev-parse HEAD)"
sgit "$enc" diff --cached --quiet; record "scratch [enclosing index clean after real run]" 0 "$?"
record "scratch [enclosing status clean after real run]" "" "$(sgit "$enc" status --porcelain)"

echo "== plugin hooks.json & Schema 3 protected-paths.json"
hjson=$hooks/hooks.json
jq -e '.' "$hjson" >/dev/null 2>&1
record "hooks.json [parses as JSON]" 0 "$?"
jq -e '(keys == ["hooks"]) and (.hooks.PreToolUse | length == 3) and (.hooks.Stop | length == 1) and (.hooks.SessionStart | length == 1) and (.hooks.UserPromptSubmit | length == 1)' "$hjson" >/dev/null 2>&1
record "hooks.json [top-level hooks wrapper and 6 hooks]" 0 "$?"
jq -e 'all(.hooks.PreToolUse[].hooks[]; .onFailure == "block" and (.command | contains("exec ") | not) and (.command | contains("[ ! -f ") | not))' "$hjson" >/dev/null 2>&1
record "hooks.json [PreToolUse fail-closed without exec]" 0 "$?"
jq -e 'all(.hooks.Stop[].hooks[], .hooks.SessionStart[].hooks[], .hooks.UserPromptSubmit[].hooks[]; (.command | contains("[ ! -f ")) and (.command | contains("command -v python3")) and (.command | contains("WindowsApps")) and (.command | contains("-I -X utf8")) and (.command | contains("exec ")))' "$hjson" >/dev/null 2>&1
record "hooks.json [Stop/SessionStart/UserPromptSubmit fail-open]" 0 "$?"

prot=$here/../../core/protected-paths.json
if [ -f "$prot" ]; then
  jq -e '.schema == 3' "$prot" >/dev/null 2>&1
  record "protected-paths.json [schema == 3]" 0 "$?"
  jq -e '(.sandbox_allow_write | index("~/.claude/plan-state") != null) and all(.read_deny[], .edit_write_deny[], .sandbox_deny_read[], .sandbox_deny_write[]; (contains("plan-state") | not) and (contains("plugins/data") | not))' "$prot" >/dev/null 2>&1
  record "protected-paths.json [plan-state allowed, plugins/data never denied]" 0 "$?"
  jq -e '(.edit_write_deny | index("~/.claude/plugins/cache/**") != null) and (.edit_write_deny | index("~/.claude/plugins/installed_plugins.json") != null) and (.edit_write_deny | index("~/.claude/plugins/known_marketplaces.json") != null) and (.edit_write_deny | index("~/.claude/.claude-harness-hardening.json") != null)' "$prot" >/dev/null 2>&1
  record "protected-paths.json [Schema 3 plugin paths in edit_write_deny]" 0 "$?"
fi

hook() { # SCRIPT PROJECT_DIR JSON
  printf '%s' "$3" | CLAUDE_PROJECT_DIR=$2 "$py" -I -X utf8 "$hooks/$1" >/dev/null 2>&1
}
bp() { # WANT PROJECT COMMAND
  hook guard_bash.py "$2" "$(jq -cn --arg c "$3" '{tool_input:{command:$c}}')"
  record "guard_bash  ${2##*/} [$3]" "$1" "$?"
}
fp() { # WANT PROJECT PATH
  hook guard_files.py "$2" "$(jq -cn --arg f "$3" '{tool_input:{file_path:$f}}')"
  record "guard_files ${2##*/} [$3]${PROTECTED_TEST_GLOBS:+ PTG=$PROTECTED_TEST_GLOBS}" "$1" "$?"
}

echo "== guard_bash.py ($("$py" --version 2>&1))"
for p in "$plain" "$optin"; do
  bp 2 "$p" "git commit -m 'wip' --no-verify"
  bp 2 "$p" "git -c core.hooksPath=/dev/null commit -m 'wip'"
  bp 2 "$p" "git commit -nm wip"
  bp 2 "$p" "LEFTHOOK=0 git commit -m x"
  bp 2 "$p" "HUSKY=0 git push"
  bp 2 "$p" "echo '{}' > .claude/settings.json"
  bp 2 "$p" "rm ~/.claude/hooks/guard_bash.py"
  bp 2 "$p" "rm -rf ~/.claude/plugins/cache/claude-harness"
  bp 2 "$p" "echo '{}' > ~/.claude/plugins/installed_plugins.json"
  bp 2 "$p" "echo '{}' > ~/.claude/plugins/known_marketplaces.json"
  bp 2 "$p" "rm ~/.claude/.claude-harness-hardening.json"
  bp 2 "$p" 'rm "${CLAUDE_PLUGIN_ROOT}/hooks/guard_bash.py"'
  bp 0 "$p" "echo '{}' > ~/.claude/plugins/data/third-party/state.json"
  bp 2 "$p" "chmod -x .git/hooks/pre-commit"
  bp 0 "$p" "git commit -m 'add tests'"
  bp 0 "$p" "git commit --amend -m 'update justfile docs'"
  bp 0 "$p" "git commit -m x && ls -n"
  bp 0 "$p" "git status"
  bp 0 "$p" "cat justfile > /tmp/x"
  bp 0 "$p" "git log --oneline"
  # Plan 7 (F-037, F-038, F-073, F-039): abbreviations, commit messages, inline interpreters
  bp 2 "$p" "git commit --no-veri -m wip"
  bp 2 "$p" "git commit --no-v -m wip"
  bp 2 "$p" "git push --no-veri"
  bp 2 "$p" "git commit -a -n -m wip"
  bp 0 "$p" 'git commit -m "explain why we never use --no-verify"'
  bp 0 "$p" "git commit -m 'docs: core.hooksPath setup'"
  bp 0 "$p" 'git commit -am "avoid LEFTHOOK=0 and --no-verify"'
  bp 2 "$p" "python3 -c \"open('.claude/settings.json','w').write('{}')\""
  bp 2 "$p" "python3 -c \"open('.Claude/Settings.json','w').write('{}')\""
  bp 2 "$p" "node -e \"require('fs').writeFileSync('.claude/hooks/x.py','')\""
  bp 2 "$p" "echo '{}' > ~/.claude/.claude-harness-manifest.json"
  bp 2 "$p" "rm -rf ~/.local/share/claude-harness"
  bp 2 "$p" "cp evil ~/.local/bin/claude-harness"
  bp 2 "$p" "cat ~/.claude/verify-state/hmac.key"
  bp 0 "$p" "python3 -c \"print('hello')\""
done
bp 2 "$optin" "python3 -c \"open('justfile','w').write('x')\""
bp 0 "$plain" "echo x >> justfile"
bp 0 "$plain" "sed -i '' s/a/b/ ruff.toml"
bp 0 "$plain" "uv run basedpyright --writebaseline"
bp 2 "$optin" "echo x >> justfile"
bp 2 "$optin" "sed -i '' s/a/b/ ruff.toml"
bp 2 "$optin" "rm -rf rules"
bp 2 "$optin" "rm .claude/verification.lock"
bp 2 "$optin" "git checkout HEAD~1 -- pyrightconfig.json"
bp 2 "$optin" "uv run basedpyright --writebaseline"
bp 2 "$optin" "uv run ruff check --add-noqa ."
bp 0 "$optin" "echo 'business rules apply' > notes.txt"
hook guard_bash.py "$plain" 'not json'; record "guard_bash  [malformed JSON fails closed]" 2 "$?"
hook guard_bash.py "$plain" '{}'; record "guard_bash  [empty command]" 0 "$?"
export BLOCK_GIT_HISTORY=1
bp 2 "$plain" "git log"
bp 2 "$plain" "git --no-pager show HEAD~1:README.md"
bp 2 "$plain" "git grep foo HEAD~3"
bp 0 "$plain" "git grep foo"
unset BLOCK_GIT_HISTORY

echo "== guard_files.py"
for p in "$plain" "$optin"; do
  fp 2 "$p" ".env"
  fp 2 "$p" "config/.env.local"
  fp 2 "$p" "secrets/key.txt"
  fp 2 "$p" ".git/config"
  fp 2 "$p" ".claude/settings.json"
  fp 2 "$p" "$p/.claude/settings.local.json"
  fp 2 "$p" "src/../.env"
  fp 2 "$p" "$HOME/.claude/settings.json"
  fp 2 "$p" "$HOME/.claude/hooks/guard_bash.py"
  fp 2 "$p" "$HOME/.claude/plugins/cache/claude-harness/verification/0.3.0/hooks/guard_bash.py"
  fp 2 "$p" "$HOME/.claude/plugins/installed_plugins.json"
  fp 2 "$p" "$HOME/.claude/plugins/known_marketplaces.json"
  fp 2 "$p" "$HOME/.claude/.claude-harness-hardening.json"
  fp 2 "$p" "$hooks/guard_bash.py"
  fp 0 "$p" "$HOME/.claude/plugins/data/third-party/state.json"
  fp 2 "$p" "$HOME/.claude/skills/run-verify-gate/SKILL.md"
  fp 2 "$p" "$HOME/.claude/plan-state/projects/x/plan-ledger.json"
  fp 2 "$p" "$HOME/.claude/.claude-harness-manifest.json"
  fp 2 "$p" "$HOME/.local/share/claude-harness/core/harden.py"
  fp 2 "$p" "$HOME/.local/bin/claude-harness"
  fp 0 "$p" "src/app.py"
  fp 0 "$p" "$p/tests/test_app.py"
  fp 0 "$p" "$HOME/.claude/skills/my-new-skill/SKILL.md"
  # Plan 7 (F-040): case-insensitive matching & .envrc protection
  fp 2 "$p" ".ENV"
  fp 2 "$p" ".envrc"
  fp 2 "$p" "config/.ENVRC"
  fp 2 "$p" ".Claude/Settings.json"
  fp 2 "$p" ".GIT/config"
  fp 2 "$p" "SECRETS/key.pem"
  fp 0 "$p" "env.example"
  fp 0 "$p" "src/environment.py"
done
fp 2 "$optin" "JUSTFILE"
fp 0 "$plain" "justfile"
fp 0 "$plain" "ruff.toml"
fp 0 "$plain" "rules/anti-hack.yml"
fp 2 "$optin" "justfile"
fp 2 "$optin" "$optin/ruff.toml"
fp 2 "$optin" "rules/anti-hack.yml"
fp 2 "$optin" ".claude/verification.lock"
fp 2 "$optin" ".basedpyright/baseline.json"
fp 2 "$optin" 'scripts\verify-selftest.sh'
if ln -s ../justfile "$optin/tests/link_to_justfile" 2>/dev/null && [ -L "$optin/tests/link_to_justfile" ]; then
  fp 2 "$optin" "tests/link_to_justfile"
else
  echo "skip symlink guard_files probe (symlinks unavailable)"
fi
export PROTECTED_TEST_GLOBS='tests/*'
fp 2 "$plain" "tests/test_app.py"
fp 2 "$plain" "$plain/tests/test_app.py"
fp 0 "$plain" "src/app.py"
unset PROTECTED_TEST_GLOBS
hook guard_files.py "$plain" 'not json'; record "guard_files [malformed JSON fails closed]" 2 "$?"

# pyabs already resolved to real interpreter path by resolve_selftest_py
has() { # LABEL HAYSTACK NEEDLE
  case $2 in *"$3"*) record "stop-fb $1" yes yes ;; *) record "stop-fb $1" yes no ;; esac
}
lacks() { # LABEL HAYSTACK NEEDLE
  case $2 in *"$3"*) record "stop-fb $1" no yes ;; *) record "stop-fb $1" no no ;; esac
}
mkrepo() { # NAME -> sets $r to a fresh git repo
  r=$work/fb-$1
  scratch_repo "$r"
}

if [ "$(uname -s)" = "Darwin" ]; then
echo "== verify_on_stop.py"
if command -v just >/dev/null 2>&1; then
  repo=$work/stoprepo
  scratch_repo "$repo"
  hook verify_on_stop.py "$plain" '{"stop_hook_active":false}'; record "stop  [not a git repo -> 0]" 0 "$?"
  : >"$repo/untracked.txt"
  hook verify_on_stop.py "$repo" '{"stop_hook_active":false}'; record "stop  [no justfile -> 0]" 0 "$?"
  printf 'check-fast:\n    exit 1\n' >"$repo/justfile"
  hook verify_on_stop.py "$repo" '{"stop_hook_active":true}'; record "stop  [stop_hook_active=true -> 0]" 0 "$?"
  err=$(printf '{"stop_hook_active":false}' | CLAUDE_PROJECT_DIR=$repo "$py" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop  [failing check-fast blocks -> 2]" 2 "$?"
  case $err in *"Blocked completion"*) got=yes ;; *) got=no ;; esac
  record "stop  [stderr says 'Blocked completion']" yes "$got"
  printf 'check-fast:\n    true\n' >"$repo/justfile"
  hook verify_on_stop.py "$repo" '{"stop_hook_active":false}'; record "stop  [passing check-fast -> 0]" 0 "$?"
  printf 'check-fast:\n    exit 1\n' >"$repo/justfile"
  sgit "$repo" add -A && sgit "$repo" -c user.name=t -c user.email=t@t commit -qm init --no-verify
  hook verify_on_stop.py "$repo" '{"stop_hook_active":false}'; record "stop  [clean tree -> 0]" 0 "$?"
else
  echo "skip verify_on_stop.py probes (just not installed)"
fi

echo "== verify_on_stop.py fallback (auto-detected Python and JS/TS checks)"
fbtools=$work/fb-tools
fbbin=$work/fb-bin
minbin=$work/fb-minbin
pathbin=$work/fb-pathbin
poetrybin=$work/fb-poetrybin
mkdir -p "$fbtools" "$fbbin" "$minbin" "$pathbin" "$poetrybin"
printf '%s\n' \
  '#!/bin/bash' \
  'key=${0##*/}' \
  '[ "${1:-}" = run ] && key=$key-$2' \
  'printf "%s %s CI=%s\n" "${0##*/}" "$*" "${CI:-}" >>"$FB_LOG"' \
  'printf "%s %s\n" "${0##*/}" "$PWD" >>"$FB_CWDLOG"' \
  '[ -f ".fb-sleep-$key" ] && sleep "$(cat ".fb-sleep-$key")"' \
  'rc=0' \
  '[ -f ".fb-rc-$key" ] && rc=$(cat ".fb-rc-$key")' \
  'if [ -f ".fb-stderr-$key" ]; then cat ".fb-stderr-$key" >&2; else echo "fake $key output (exit $rc)"; fi' \
  'exit "$rc"' >"$fbtools/fake"
printf '%s\n' \
  '#!/bin/bash' \
  'printf "uv %s\n" "$*" >>"$FB_LOG"' \
  '[ "${1:-}" = run ] && shift' \
  'while [ $# -gt 0 ]; do case $1 in --*) shift ;; *) break ;; esac; done' \
  'if [ -f .fb-uv-error ]; then echo "error: Failed to spawn: \`$1\`" >&2; exit 2; fi' \
  'tool=$1' \
  'shift' \
  'exec "$FB_TOOLS/$tool" "$@"' >"$fbbin/uv"
printf '%s\n' \
  '#!/bin/bash' \
  'printf "poetry %s\n" "$*" >>"$FB_LOG"' \
  '[ "${1:-}" = run ] && shift' \
  'if [ -f .fb-poetry-error ]; then cat .fb-poetry-error >&2; exit 1; fi' \
  'tool=$1' \
  'shift' \
  'exec "$FB_TOOLS/$tool" "$@"' >"$poetrybin/poetry"
chmod +x "$fbtools/fake" "$fbbin/uv" "$poetrybin/poetry"
for t in pytest ruff mypy basedpyright pyright; do ln -s fake "$fbtools/$t"; done
for t in npm pnpm yarn cargo go; do ln -s "$fbtools/fake" "$fbbin/$t"; done
ln -s "$poetrybin/poetry" "$fbbin/poetry"
for t in pytest ruff mypy basedpyright pyright; do ln -s "$fbtools/fake" "$pathbin/$t"; done
ln -s "$(command -v git)" "$minbin/git"
minpath=$minbin:/bin:/usr/bin
export FB_LOG=$work/fb.log FB_CWDLOG=$work/fb-cwd.log FB_TOOLS=$fbtools
unset CLAUDE_AUTO_VERIFY CLAUDE_VERIFY_TIMEOUT
fbpath=$fbbin:$PATH
fbjson='{"stop_hook_active":false}'
fberr=
fblog=
fbcwd=
fb() { # WANT REPO LABEL [VAR=VALUE...]   runs the Stop hook with the fake tools first on PATH
  local want=$1 repo=$2 label=$3
  shift 3
  : >"$FB_LOG"
  : >"$FB_CWDLOG"
  fberr=$(printf '%s' "$fbjson" | env PATH="$fbpath" HOME="$selftest_home" USERPROFILE="$selftest_home" GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL="$empty_gitconfig" CLAUDE_PROJECT_DIR="$repo" "$@" \
    "$pyabs" -I -X utf8 "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-fb $label" "$want" "$?"
  fblog=$(cat "$FB_LOG")
  fbcwd=$(cat "$FB_CWDLOG")
}
lock() { # REPO PACKAGE...   writes a minimal uv.lock listing the packages
  local repo=$1
  shift
  printf 'version = 1\n' >"$repo/uv.lock"
  for p in "$@"; do printf '\n[[package]]\nname = "%s"\nversion = "1.0"\n' "$p" >>"$repo/uv.lock"; done
}

# Python via uv: pytest listed in uv.lock, no justfile.
mkrepo py
pyrepo=$r
printf '[project]\nname = "x"\n' >"$pyrepo/pyproject.toml"
lock "$pyrepo" pytest
echo 1 >"$pyrepo/.fb-rc-pytest"
fb 2 "$pyrepo" "[py: failing pytest via uv blocks -> 2]"
has "[py: stderr says 'auto-detected checks failed']" "$fberr" "auto-detected checks failed"
has "[py: stderr names 'uv run --frozen pytest']" "$fberr" "uv run --frozen pytest"
has "[py: stderr shows the tool output]" "$fberr" "fake pytest output (exit 1)"
has "[py: stderr gives the opt-outs]" "$fberr" "git config claude.autoVerify false"
fbjson='{"stop_hook_active":true}'
fb 0 "$pyrepo" "[py: stop_hook_active=true -> 0]"
fbjson='{"stop_hook_active":false}'
fb 0 "$pyrepo" "[py: CLAUDE_AUTO_VERIFY=0 -> 0]" CLAUDE_AUTO_VERIFY=0
fb 0 "$pyrepo" "[py: CLAUDE_AUTO_VERIFY=false -> 0]" CLAUDE_AUTO_VERIFY=false
fb 2 "$pyrepo" "[py: CLAUDE_AUTO_VERIFY=1 still blocks -> 2]" CLAUDE_AUTO_VERIFY=1
sgit "$pyrepo" config claude.autoVerify false
fb 0 "$pyrepo" "[py: git config claude.autoVerify false -> 0]"
lacks "[py: opted-out repo runs nothing]" "$fblog" "pytest"
sgit "$pyrepo" config claude.autoVerify true
fb 2 "$pyrepo" "[py: git config claude.autoVerify true -> 2]"
sgit "$pyrepo" config --unset claude.autoVerify
echo 5 >"$pyrepo/.fb-rc-pytest"
fb 0 "$pyrepo" "[py: pytest exit 5 (no tests collected) -> 0]"
echo 0 >"$pyrepo/.fb-rc-pytest"
fb 0 "$pyrepo" "[py: passing pytest -> 0]"
has "[py: ran 'uv run --frozen pytest -q']" "$fblog" "uv run --frozen pytest -q"
fb 0 "$pyrepo" "[py: CLAUDE_VERIFY_TIMEOUT=abc falls back to default -> 0]" CLAUDE_VERIFY_TIMEOUT=abc
echo 3 >"$pyrepo/.fb-sleep-pytest"
fb 2 "$pyrepo" "[py: check slower than CLAUDE_VERIFY_TIMEOUT=1 blocks -> 2]" CLAUDE_VERIFY_TIMEOUT=1
has "[py: stderr says 'did not finish within 1s']" "$fberr" "did not finish within 1s"
rm -f "$pyrepo/.fb-sleep-pytest"
echo 1 >"$pyrepo/.fb-rc-pytest"
: >"$pyrepo/.fb-uv-error"
fb 0 "$pyrepo" "[py: uv cannot start the tool -> skipped, 0]"
rm -f "$pyrepo/.fb-uv-error"
sgit "$pyrepo" add -A && sgit "$pyrepo" -c user.name=t -c user.email=t@t commit -qm init --no-verify
fb 0 "$pyrepo" "[py: clean tree -> 0]"
lacks "[py: clean tree runs nothing]" "$fblog" "pytest"

# ruff runs only when the repo configures it.
mkrepo ruff
printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
lock "$r" pytest ruff
echo 1 >"$r/.fb-rc-ruff"
fb 0 "$r" "[ruff: in uv.lock but not configured -> not run, 0]"
lacks "[ruff: unconfigured ruff never ran]" "$fblog" "ruff"
printf 'line-length = 100\n' >"$r/ruff.toml"
fb 2 "$r" "[ruff: ruff.toml + failing ruff check -> 2]"
has "[ruff: stderr names 'ruff check .']" "$fberr" "uv run --frozen ruff check ."
rm "$r/ruff.toml"
printf '[project]\nname = "x"\n\n[tool.ruff]\nline-length = 100\n' >"$r/pyproject.toml"
fb 2 "$r" "[ruff: [tool.ruff] in pyproject.toml counts as configured -> 2]"

# Python without uv: tools come from .venv/bin.
mkrepo venv
mkdir -p "$r/.venv/bin"
ln -s "$fbtools/fake" "$r/.venv/bin/pytest"
printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
echo 1 >"$r/.fb-rc-pytest"
fb 2 "$r" "[venv: no uv on PATH, failing .venv/bin/pytest -> 2]" PATH="$minpath"
echo 0 >"$r/.fb-rc-pytest"
fb 0 "$r" "[venv: passing .venv/bin/pytest -> 0]" PATH="$minpath"
has "[venv: ran .venv/bin/pytest]" "$fblog" "pytest -q"
mkrepo nolock
printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
fb 0 "$r" "[py: no uv.lock, no .venv, minimal PATH -> nothing to run, 0]" PATH="$minpath"
record "stop-fb [py: no runner -> nothing ran]" "" "$fblog"

# PATH: only ruff may come from PATH.
mkrepo pathruff
printf '[project]\nname = "x"\n\n[tool.ruff]\nline-length = 100\n\n[tool.mypy]\nstrict = true\n\n[tool.pyright]\n' >"$r/pyproject.toml"
for t in ruff pytest mypy pyright basedpyright; do echo 1 >"$r/.fb-rc-$t"; done
fb 2 "$r" "[PATH: configured ruff from PATH, failing -> 2]" PATH="$minpath:$pathbin"
has "[PATH: stderr names 'ruff check .']" "$fberr" "\$ ruff check .  (exit 1)"
lacks "[PATH: pytest is not taken from PATH]" "$fblog" "pytest"
lacks "[PATH: mypy is not taken from PATH]" "$fblog" "mypy"
lacks "[PATH: pyright and basedpyright are not taken from PATH]" "$fblog" "pyright"
echo 0 >"$r/.fb-rc-ruff"
fb 0 "$r" "[PATH: passing ruff from PATH -> 0]" PATH="$minpath:$pathbin"
has "[PATH: ran 'ruff check .']" "$fblog" "ruff check . CI=true"
printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
echo 1 >"$r/.fb-rc-ruff"
fb 0 "$r" "[PATH: unconfigured ruff on PATH -> not run, 0]" PATH="$minpath:$pathbin"
lacks "[PATH: unconfigured ruff never ran]" "$fblog" "ruff"

# poetry: tools listed in poetry.lock run through `poetry run` when poetry is on PATH.
poetrylock() { # REPO PACKAGE...
  local repo=$1
  shift
  printf '# poetry.lock\n' >"$repo/poetry.lock"
  for p in "$@"; do printf '\n[[package]]\nname = "%s"\nversion = "1.0"\n' "$p" >>"$repo/poetry.lock"; done
}
mkrepo poetry
porepo=$r
printf '[tool.poetry]\nname = "x"\n\n[tool.ruff]\nline-length = 100\n' >"$porepo/pyproject.toml"
poetrylock "$porepo" pytest
echo 1 >"$porepo/.fb-rc-pytest"
echo 1 >"$porepo/.fb-rc-ruff"
fb 2 "$porepo" "[poetry: failing pytest via poetry run -> 2]" PATH="$minpath:$poetrybin"
has "[poetry: stderr names 'poetry run pytest -q']" "$fberr" "poetry run pytest -q"
lacks "[poetry: ruff missing from poetry.lock is not run via poetry]" "$fblog" "poetry run ruff"
lacks "[poetry: ruff in neither poetry.lock nor PATH never ran]" "$fblog" "ruff"
fb 2 "$porepo" "[poetry: ruff missing from poetry.lock falls through to PATH -> 2]" PATH="$minpath:$poetrybin:$pathbin"
has "[poetry: ran ruff from PATH]" "$fberr" "\$ ruff check .  (exit 1)"
poetrylock "$porepo" pytest ruff
fb 2 "$porepo" "[poetry: ruff in poetry.lock runs via poetry, not PATH -> 2]" PATH="$minpath:$poetrybin:$pathbin"
has "[poetry: ran 'poetry run ruff check .']" "$fberr" "poetry run ruff check ."
echo 0 >"$porepo/.fb-rc-pytest"
echo 0 >"$porepo/.fb-rc-ruff"
fb 0 "$porepo" "[poetry: passing ruff and pytest via poetry -> 0]" PATH="$minpath:$poetrybin"
has "[poetry: ran 'poetry run pytest -q']" "$fblog" "poetry run pytest -q"
fb 0 "$porepo" "[poetry: poetry.lock but no poetry on PATH -> nothing to run, 0]" PATH="$minpath"
record "stop-fb [poetry: no poetry on PATH -> nothing ran]" "" "$fblog"
echo 1 >"$porepo/.fb-rc-pytest"
printf '\nCommand not found: pytest\n' >"$porepo/.fb-poetry-error"
fb 0 "$porepo" "[poetry: 'Command not found' -> skipped, 0]" PATH="$minpath:$poetrybin"
has "[poetry: stderr says it skipped 'poetry run pytest -q']" "$fberr" "skipped \`poetry run pytest -q\`"
printf 'Poetry could not find a pyproject.toml file in /x or its parents\n' >"$porepo/.fb-poetry-error"
fb 0 "$porepo" "[poetry: 'Poetry could not find ...' -> skipped, 0]" PATH="$minpath:$poetrybin"
printf 'The virtual environment is broken\n' >"$porepo/.fb-poetry-error"
fb 2 "$porepo" "[poetry: any other poetry failure still blocks -> 2]" PATH="$minpath:$poetrybin"
rm "$porepo/.fb-poetry-error"
mkdir -p "$porepo/.venv/bin"
ln -s "$fbtools/fake" "$porepo/.venv/bin/pytest"
fb 2 "$porepo" "[poetry: .venv/bin/pytest wins over poetry -> 2]" PATH="$minpath:$poetrybin"
lacks "[poetry: pytest did not go through poetry when .venv has it]" "$fblog" "poetry run pytest"
rm -r "$porepo/.venv"
lock "$porepo" pytest
fb 2 "$porepo" "[poetry: uv.lock + uv win over poetry -> 2]" PATH="$minpath:$poetrybin:$fbbin"
has "[poetry: pytest went through uv when both locks list it]" "$fberr" "uv run --frozen pytest -q"
rm "$porepo/uv.lock"
printf '[tool.poetry]\nname = "x"\n\n[tool.basedpyright]\n' >"$porepo/pyproject.toml"
poetrylock "$porepo" pytest basedpyright
echo 1 >"$porepo/.fb-rc-basedpyright"
fb 2 "$porepo" "[poetry: basedpyright via poetry run -> 2]" PATH="$minpath:$poetrybin"
has "[poetry: ran 'poetry run basedpyright']" "$fberr" "poetry run basedpyright"

# Type checkers
mkrepo tc
tcrepo=$r
tcproject='[project]\nname = "x"\n'
printf "$tcproject" >"$tcrepo/pyproject.toml"
lock "$tcrepo" pytest ruff mypy basedpyright pyright
for t in mypy basedpyright pyright; do echo 1 >"$tcrepo/.fb-rc-$t"; done
fb 0 "$tcrepo" "[tc: type checkers in uv.lock but not configured -> not run, 0]"
lacks "[tc: unconfigured mypy never ran]" "$fblog" "mypy"
lacks "[tc: unconfigured basedpyright/pyright never ran]" "$fblog" "pyright"
for cfg in mypy.ini .mypy.ini; do
  printf '[mypy]\nstrict = True\n' >"$tcrepo/$cfg"
  fb 2 "$tcrepo" "[tc: $cfg -> failing mypy blocks -> 2]"
  has "[tc: $cfg -> ran 'uv run --frozen mypy .']" "$fberr" "uv run --frozen mypy .  (exit 1)"
  rm "$tcrepo/$cfg"
done
printf "$tcproject"'\n[tool.mypy]\nstrict = true\n' >"$tcrepo/pyproject.toml"
fb 2 "$tcrepo" "[tc: [tool.mypy] in pyproject.toml -> failing mypy blocks -> 2]"
has "[tc: [tool.mypy] -> ran mypy]" "$fberr" "uv run --frozen mypy ."
printf "$tcproject" >"$tcrepo/pyproject.toml"
printf '[tool:pytest]\naddopts = -q\n' >"$tcrepo/setup.cfg"
fb 0 "$tcrepo" "[tc: setup.cfg without [mypy] -> mypy not run, 0]"
lacks "[tc: setup.cfg without [mypy] never ran mypy]" "$fblog" "mypy"
printf '\n[mypy]\nstrict = True\n' >>"$tcrepo/setup.cfg"
fb 2 "$tcrepo" "[tc: [mypy] in setup.cfg -> failing mypy blocks -> 2]"
has "[tc: [mypy] in setup.cfg -> ran mypy]" "$fberr" "uv run --frozen mypy ."
rm "$tcrepo/setup.cfg"
printf '{}\n' >"$tcrepo/pyrightconfig.json"
fb 2 "$tcrepo" "[tc: pyrightconfig.json -> failing basedpyright blocks -> 2]"
has "[tc: basedpyright preferred over pyright when both resolve]" "$fberr" "uv run --frozen basedpyright  (exit 1)"
lacks "[tc: pyright not run when basedpyright resolves]" "$fblog" "run --frozen pyright"
rm "$tcrepo/pyrightconfig.json"
printf "$tcproject"'\n[tool.basedpyright]\ntypeCheckingMode = "strict"\n' >"$tcrepo/pyproject.toml"
fb 2 "$tcrepo" "[tc: [tool.basedpyright] -> failing basedpyright blocks -> 2]"
has "[tc: [tool.basedpyright] -> ran basedpyright]" "$fberr" "uv run --frozen basedpyright"
lock "$tcrepo" pytest ruff mypy pyright
printf "$tcproject"'\n[tool.pyright]\ntypeCheckingMode = "strict"\n' >"$tcrepo/pyproject.toml"
fb 2 "$tcrepo" "[tc: [tool.pyright], only pyright locked -> failing pyright blocks -> 2]"
has "[tc: pyright used when basedpyright does not resolve]" "$fberr" "uv run --frozen pyright  (exit 1)"
printf 'Error: Could not download Node.js (connection refused)\n' >"$tcrepo/.fb-stderr-pyright"
fb 0 "$tcrepo" "[tc: pyright failing to get Node.js with no output -> skipped, 0]"
has "[tc: stderr says it skipped pyright]" "$fberr" "skipped \`uv run --frozen pyright\`"
printf 'Error: 3 errors reported\n' >"$tcrepo/.fb-stderr-pyright"
fb 2 "$tcrepo" "[tc: pyright failing for another reason still blocks -> 2]"
rm "$tcrepo/.fb-stderr-pyright"
lock "$tcrepo" pytest ruff mypy basedpyright pyright
printf "$tcproject"'\n[tool.ruff]\n\n[tool.mypy]\n\n[tool.basedpyright]\n' >"$tcrepo/pyproject.toml"
for t in mypy basedpyright; do echo 0 >"$tcrepo/.fb-rc-$t"; done
fb 0 "$tcrepo" "[tc: mypy and basedpyright both configured and passing -> 0]"
order=$(printf '%s\n' "$fblog" | awk '$1 != "uv" { print $1 }' | tr '\n' ' ')
record "stop-fb [tc: type checkers run first: basedpyright mypy ruff pytest]" \
  "basedpyright mypy ruff pytest " "$order"
for t in mypy basedpyright; do echo 1 >"$tcrepo/.fb-rc-$t"; done
fb 2 "$tcrepo" "[tc: mypy and basedpyright both failing -> 2]"
has "[tc: both failing -> stderr names basedpyright]" "$fberr" "uv run --frozen basedpyright  (exit 1)"
has "[tc: both failing -> stderr names mypy]" "$fberr" "uv run --frozen mypy .  (exit 1)"
mkrepo tcvenv
printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
printf '[mypy]\n' >"$r/mypy.ini"
mkdir -p "$r/.venv/bin"
ln -s "$fbtools/fake" "$r/.venv/bin/mypy"
echo 1 >"$r/.fb-rc-mypy"
fb 2 "$r" "[tc: mypy from .venv/bin, failing -> 2]" PATH="$minpath"
has "[tc: ran .venv/bin/mypy .]" "$fblog" "mypy . CI=true"
mkrepo tcpath
printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
printf '[mypy]\n' >"$r/mypy.ini"
printf '{}\n' >"$r/pyrightconfig.json"
for t in mypy basedpyright pyright; do echo 1 >"$r/.fb-rc-$t"; done
fb 0 "$r" "[tc: configured mypy/pyright only on PATH -> not run, 0]" PATH="$minpath:$pathbin"
record "stop-fb [tc: no mypy, basedpyright or pyright from PATH]" "" "$fblog"

# JS/TS
mkrepo js
jsrepo=$r
mkdir -p "$jsrepo/node_modules"
printf '%s\n' '{"scripts":{"build":"tsc -b","typecheck":"tsc --noEmit","lint":"eslint .","test":"vitest run"}}' >"$jsrepo/package.json"
fb 0 "$jsrepo" "[js: passing scripts -> 0]"
has "[js: ran npm run typecheck]" "$fblog" "npm run typecheck"
has "[js: ran npm run lint]" "$fblog" "npm run lint"
has "[js: ran npm run test with CI=true]" "$fblog" "npm run test CI=true"
lacks "[js: did not run the build script]" "$fblog" "run build"
echo 1 >"$jsrepo/.fb-rc-npm-test"
fb 2 "$jsrepo" "[js: failing test script -> 2]"
has "[js: stderr names 'npm run test']" "$fberr" "npm run test"
has "[js: stderr says 'auto-detected checks failed']" "$fberr" "auto-detected checks failed"
echo 127 >"$jsrepo/.fb-rc-npm-test"
fb 0 "$jsrepo" "[js: exit 127 (tool missing) -> skipped, 0]"
echo 1 >"$jsrepo/.fb-rc-npm-test"
: >"$jsrepo/pnpm-lock.yaml"
echo 1 >"$jsrepo/.fb-rc-pnpm-test"
fb 2 "$jsrepo" "[js: pnpm-lock.yaml -> pnpm, failing -> 2]"
has "[js: used pnpm]" "$fblog" "pnpm run test"
rm "$jsrepo/pnpm-lock.yaml"
printf '%s\n' '{"packageManager":"yarn@4.1.0","scripts":{"test":"jest"}}' >"$jsrepo/package.json"
fb 0 "$jsrepo" "[js: packageManager yarn@4 -> yarn]"
has "[js: used yarn]" "$fblog" "yarn run test"
printf '%s\n' '{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}' >"$jsrepo/package.json"
echo 1 >"$jsrepo/.fb-rc-npm-test"
fb 0 "$jsrepo" "[js: npm placeholder test script is skipped -> 0]"
printf '{"scripts": nope\n' >"$jsrepo/package.json"
fb 0 "$jsrepo" "[js: malformed package.json -> 0]"
mkrepo jsnomods
printf '%s\n' '{"scripts":{"test":"vitest run"}}' >"$r/package.json"
echo 1 >"$r/.fb-rc-npm-test"
fb 0 "$r" "[js: no node_modules -> nothing to run, 0]"

# packageManager validation & trusted PATH resolution (F-047)
mkrepo pmsec
mkdir -p "$r/node_modules"
printf '#!/bin/sh\n: > "%s/pm-canary"\nexit 0\n' "$r" >"$r/x"
chmod +x "$r/x"
printf '%s\n' '{"packageManager":"./x@1","scripts":{"test":"vitest run"}}' >"$r/package.json"
echo 1 >"$r/.fb-rc-npm-test"
fb 2 "$r" "[js: packageManager ./x@1 ignored -> falls back to npm, 2]"
record "stop-fb [js: ./x@1 did not execute repo file]" no "$([ -e "$r/pm-canary" ] && echo yes || echo no)"
has "[js: stderr names ignored packageManager ./x@1]" "$fberr" "ignored packageManager './x@1'"
for badpm in '../x@1' '/bin/sh@1' 'npm; touch c@1'; do
  printf '{"packageManager":"%s","scripts":{"test":"vitest run"}}\n' "$badpm" >"$r/package.json"
  fb 2 "$r" "[js: packageManager '$badpm' ignored -> 2]"
  has "[js: stderr notes ignored '$badpm']" "$fberr" "ignored packageManager '$badpm'"
  record "stop-fb [js: '$badpm' did not create c]" no "$([ -e "$r/c" ] && echo yes || echo no)"
done
printf '%s\n' '{"packageManager":"pnpm@9.0.0","scripts":{"test":"vitest run"}}' >"$r/package.json"
echo 1 >"$r/.fb-rc-pnpm-test"
fb 2 "$r" "[js: packageManager pnpm@9.0.0 -> pnpm, 2]"
has "[js: pnpm@9.0.0 ran pnpm run test]" "$fblog" "pnpm run test"
printf '#!/bin/sh\n: > "%s/repo-npm-canary"\nexit 0\n' "$r" >"$r/npm"
chmod +x "$r/npm"
printf '%s\n' '{"scripts":{"test":"vitest run"}}' >"$r/package.json"
fb 2 "$r" "[js: PATH=.:... ignores repo-relative npm -> fake npm runs, 2]" PATH=".:$fbpath"
record "stop-fb [js: PATH=.:... did not run repo npm]" no "$([ -e "$r/repo-npm-canary" ] && echo yes || echo no)"
has "[js: PATH=.:... ran trusted fake npm]" "$fblog" "npm run test"
fb 2 "$r" "[js: PATH=<repo>:... ignores repo-inside npm -> fake npm runs, 2]" PATH="$r:$fbpath"
record "stop-fb [js: PATH=<repo>:... did not run repo npm]" no "$([ -e "$r/repo-npm-canary" ] && echo yes || echo no)"
has "[js: PATH=<repo>:... ran trusted fake npm]" "$fblog" "npm run test"

# Monorepos
fbcommit() { # REPO
  sgit "$1" add -A && sgit "$1" -c user.name=t -c user.email=t@t commit -qm c --no-verify
}
lines() { # LOG PREFIX -> number of log lines starting with PREFIX
  printf '%s\n' "$1" | grep -c "^$2"
}
mkrepo mono
mono=$(cd "$r" && pwd -P)
mkdir -p "$mono/packages/api" "$mono/packages/lib"
printf '[project]\nname = "root"\n\n[tool.uv.workspace]\nmembers = ["packages/*"]\n' >"$mono/pyproject.toml"
lock "$mono" pytest
for m in api lib; do
  printf '[project]\nname = "%s"\n' "$m" >"$mono/packages/$m/pyproject.toml"
  printf 'x = 1\n' >"$mono/packages/$m/app.py"
done
fbcommit "$mono"
echo 'x = 2' >"$mono/packages/api/app.py"
fb 0 "$mono" "[mono: change in a uv workspace member -> 0]"
has "[mono: member pytest ran in the member dir]" "$fbcwd" "pytest $mono/packages/api"
has "[mono workspace: member resolved pytest from the root uv.lock]" "$fblog" "uv run --frozen pytest -q"
record "stop-fb [mono: only the changed member ran, not the root or the other member]" 1 "$(lines "$fblog" pytest)"
echo 1 >"$mono/packages/api/.fb-rc-pytest"
fb 2 "$mono" "[mono: failing member pytest blocks -> 2]"
has "[mono: single project -> unlabelled failure]" "$fberr" "
\$ uv run --frozen pytest -q  (exit 1)"
lacks "[mono: single project -> no [packages/api] label]" "$fberr" "[packages/api]"
echo 'x = 2' >"$mono/packages/lib/app.py"
fb 2 "$mono" "[mono: changes in two members, one failing -> 2]"
has "[mono: two members -> api ran in its dir]" "$fbcwd" "pytest $mono/packages/api"
has "[mono: two members -> lib ran in its dir]" "$fbcwd" "pytest $mono/packages/lib"
record "stop-fb [mono: two members -> two pytest runs]" 2 "$(lines "$fblog" pytest)"
has "[mono: label names the failing member]" "$fberr" "[packages/api] \$ uv run --frozen pytest -q  (exit 1)"
lacks "[mono: passing member is not reported]" "$fberr" "[packages/lib] \$"
echo 1 >"$mono/.fb-rc-pytest"
echo '# readme' >"$mono/README.md"
fb 2 "$mono" "[mono: root and members changed -> 2]"
has "[mono: root failure is labelled [.]]" "$fberr" "[.] \$ uv run --frozen pytest -q  (exit 1)"
order=$(printf '%s\n' "$fbcwd" | sed -n 's/^pytest //p' | tr '\n' '|')
record "stop-fb [mono: root runs first, then members in order]" \
  "$mono|$mono/packages/api|$mono/packages/lib|" "$order"
rm "$mono/.fb-rc-pytest" "$mono/packages/api/.fb-rc-pytest" "$mono/README.md"
fbcommit "$mono"
fb 0 "$mono" "[mono: clean tree after commit -> 0]"
sgit "$mono" mv packages/api/app.py packages/lib/moved.py
fb 0 "$mono" "[mono rename: file moved across members -> 0]"
has "[mono rename: the source member ran]" "$fbcwd" "pytest $mono/packages/api"
has "[mono rename: the destination member ran]" "$fbcwd" "pytest $mono/packages/lib"
record "stop-fb [mono rename: the root did not run]" 2 "$(lines "$fblog" pytest)"
sgit "$mono" reset -q --hard
echo 1 >"$mono/packages/api/.fb-rc-pytest"
fbcommit "$mono"
mkdir -p "$mono/packages/api/.venv/lib" "$mono/packages/api/node_modules/x"
: >"$mono/packages/api/.venv/lib/site.py"
: >"$mono/packages/api/node_modules/x/index.js"
fb 0 "$mono" "[mono: changes only under .venv/ and node_modules/ are ignored -> 0]"
record "stop-fb [mono: .venv/node_modules changes ran nothing]" "" "$fblog"
rm -r "$mono/packages/api/.venv" "$mono/packages/api/node_modules" "$mono/packages/api/.fb-rc-pytest"
for m in api lib; do echo 2 >"$mono/packages/$m/.fb-sleep-pytest"; done
fbcommit "$mono"
echo 'x = 3' >"$mono/packages/api/app.py"
fb 0 "$mono" "[mono budget: one member within CLAUDE_VERIFY_TIMEOUT=3 -> 0]" CLAUDE_VERIFY_TIMEOUT=3
echo 'x = 3' >"$mono/packages/lib/app.py"
fb 2 "$mono" "[mono budget: two members share one 3s budget and exhaust it -> 2]" CLAUDE_VERIFY_TIMEOUT=3
has "[mono budget: stderr says 'did not finish within 3s']" "$fberr" "did not finish within 3s"
has "[mono budget: stderr names the member it stopped at]" "$fberr" "stopped at [packages/lib]"

# JS workspace
mkrepo jsws
ws=$(cd "$r" && pwd -P)
mkdir -p "$ws/node_modules" "$ws/packages/ui"
printf '%s\n' '{"private":true}' >"$ws/package.json"
: >"$ws/pnpm-lock.yaml"
printf '%s\n' '{"name":"ui","scripts":{"lint":"eslint .","test":"vitest run"}}' >"$ws/packages/ui/package.json"
echo 1 >"$ws/packages/ui/.fb-rc-pnpm-test"
fbcommit "$ws"
echo 'export {}' >"$ws/packages/ui/index.js"
fb 2 "$ws" "[workspace: package with node_modules only at the root runs, failing -> 2]"
has "[workspace: pnpm from the root lockfile]" "$fblog" "pnpm run test CI=true"
has "[workspace: ran in the package dir]" "$fbcwd" "pnpm $ws/packages/ui"
has "[workspace: stderr names 'pnpm run test']" "$fberr" "\$ pnpm run test  (exit 1)"
printf '%s\n' '{"private":true,"packageManager":"yarn@4.1.0"}' >"$ws/package.json"
echo 1 >"$ws/packages/ui/.fb-rc-yarn-test"
fb 2 "$ws" "[workspace: root packageManager wins over the root lockfile -> 2]"
has "[workspace: used yarn from the root packageManager]" "$fblog" "yarn run lint CI=true"
lacks "[workspace: did not use pnpm]" "$fblog" "pnpm"
printf '%s\n' '{"name":"ui","packageManager":"pnpm@9.0.0","scripts":{"test":"vitest run"}}' >"$ws/packages/ui/package.json"
fb 2 "$ws" "[workspace: the package's own packageManager is nearest and wins -> 2]"
has "[workspace: used pnpm from the package's packageManager]" "$fblog" "pnpm run test"
rmdir "$ws/node_modules"
fb 0 "$ws" "[workspace: no node_modules anywhere up to the root -> nothing to run, 0]"
record "stop-fb [workspace: no node_modules -> nothing ran]" "" "$fblog"

# Spaces & outside-project changes
mkrepo space
sp=$(cd "$r" && pwd -P)
mkdir -p "$sp/my app" "$sp/docs"
printf '[project]\nname = "x"\n' >"$sp/my app/pyproject.toml"
lock "$sp/my app" pytest
echo 1 >"$sp/my app/.fb-rc-pytest"
echo notes >"$sp/docs/notes.md"
fbcommit "$sp"
echo more >>"$sp/docs/notes.md"
fb 0 "$sp" "[space: change outside any project (no root marker) -> nothing to run, 0]"
record "stop-fb [space: change outside any project ran nothing]" "" "$fblog"
echo 'x = 1' >"$sp/my app/main file.py"
fb 2 "$sp" "[space: new file with spaces in a dir with spaces -> 2]"
has "[space: ran pytest in 'my app']" "$fbcwd" "pytest $sp/my app"
mkdir -p "$sp/new proj"
printf '[project]\nname = "y"\n' >"$sp/new proj/pyproject.toml"
lock "$sp/new proj" pytest
fb 2 "$sp" "[space: untracked new subproject dir counts as its own project -> 2]"
has "[space: new subproject ran in its dir]" "$fbcwd" "pytest $sp/new proj"
has "[space: label keeps the spaces]" "$fberr" "[my app] \$ uv run --frozen pytest -q  (exit 1)"

# Out of scope languages
mkrepo rust
printf '[package]\nname = "x"\n' >"$r/Cargo.toml"
echo 1 >"$r/.fb-rc-cargo"
fb 0 "$r" "[rust: Cargo.toml only -> no fallback, 0]"
mkrepo go
printf 'module x\n' >"$r/go.mod"
echo 1 >"$r/.fb-rc-go"
fb 0 "$r" "[go: go.mod only -> no fallback, 0]"

# Explicit just check-fast
if command -v just >/dev/null 2>&1; then
  mkrepo justwins
  printf '[project]\nname = "x"\n' >"$r/pyproject.toml"
  lock "$r" pytest
  echo 1 >"$r/.fb-rc-pytest"
  printf 'check-fast:\n    true\n' >"$r/justfile"
  fb 0 "$r" "[just: passing check-fast wins over failing pytest -> 0]"
  lacks "[just: fallback did not run]" "$fblog" "pytest"
  printf 'check-fast:\n    exit 1\n' >"$r/justfile"
  fb 2 "$r" "[just: CLAUDE_AUTO_VERIFY=0 does not skip check-fast -> 2]" CLAUDE_AUTO_VERIFY=0
  printf 'other:\n    true\n' >"$r/justfile"
  fb 2 "$r" "[just: justfile without check-fast falls back -> 2]"
fi
else
  echo "skip verify_on_stop.py execution probes (macOS sandbox-exec unavailable on $(uname -s))"
fi

if command -v just >/dev/null 2>&1; then
  echo "== kit justfile recipes (F-049)"
  tmpl=$here/kit/justfile.template
  if [ -f "$tmpl" ]; then
    jrepo=$work/justrepo
    scratch_repo "$jrepo"
    printf 'v1\n' >"$jrepo/README.md"
    sgit "$jrepo" add -A
    sgit "$jrepo" -c user.name=t -c user.email=t@t commit -qm init --no-verify
    sgit "$jrepo" branch -M main
    sgit "$jrepo" checkout -qb feature
    printf 'v2\n' >"$jrepo/README.md"
    sgit "$jrepo" add -A
    sgit "$jrepo" -c user.name=t -c user.email=t@t commit -qm feature --no-verify

    just -f "$tmpl" -d "$jrepo" diff-for-review 'main...HEAD"; touch C1; echo "' >/dev/null 2>&1
    record "just [diff-for-review quote payload exits nonzero]" 1 "$([ "$?" -ne 0 ] && echo 1 || echo 0)"
    record "just [diff-for-review quote payload C1 absent]" no "$([ -e "$jrepo/C1" ] && echo yes || echo no)"
    just -f "$tmpl" -d "$jrepo" diff-for-review '$(touch C2)' >/dev/null 2>&1
    just -f "$tmpl" -d "$jrepo" diff-for-review '`touch C2`' >/dev/null 2>&1
    record "just [diff-for-review cmd-sub and backtick C2 absent]" no "$([ -e "$jrepo/C2" ] && echo yes || echo no)"
    just -f "$tmpl" -d "$jrepo" diff-for-review --output=O >/dev/null 2>&1
    record "just [diff-for-review --output=O exits 2]" 2 "$?"
    record "just [diff-for-review --output=O O absent]" no "$([ -e "$jrepo/O" ] && echo yes || echo no)"
    dfr_out=$(just -f "$tmpl" -d "$jrepo" diff-for-review main 2>&1)
    record "just [diff-for-review main exits 0]" 0 "$?"
    case $dfr_out in *".verify-tmp/review.diff"*) got=yes ;; *) got=no ;; esac
    record "just [diff-for-review main prints .verify-tmp/review.diff]" yes "$got"
    record "just [diff-for-review main writes non-empty diff]" yes "$([ -s "$jrepo/.verify-tmp/review.diff" ] && echo yes || echo no)"

    mkdir -p "$work/skylos-bin"
    : >"$work/skylos.log"
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\n' "$work/skylos.log" >"$work/skylos-bin/skylos"
    chmod +x "$work/skylos-bin/skylos"
    PATH="$work/skylos-bin:$PATH" just -f "$tmpl" -d "$jrepo" anti-tamper 'main"; touch C3; echo "' >/dev/null 2>&1
    record "just [anti-tamper payload C3 absent]" no "$([ -e "$jrepo/C3" ] && echo yes || echo no)"
    record "just [anti-tamper payload never calls skylos]" "" "$(cat "$work/skylos.log")"
    PATH="$work/skylos-bin:$PATH" just -f "$tmpl" -d "$jrepo" anti-tamper main >/dev/null 2>&1
    record "just [anti-tamper main exits 0]" 0 "$?"
    case $(cat "$work/skylos.log") in *". --diff main --ai-defects"*) got=yes ;; *) got=no ;; esac
    record "just [anti-tamper main logs . --diff main --ai-defects]" yes "$got"

    mkdir -p "$jrepo/scripts"
    : >"$work/rb.log"
    printf '#!/bin/sh\n: > "%s"\nfor a in "$@"; do printf "[%%s]\\n" "$a" >> "%s"; done\n' "$work/rb.log" "$work/rb.log" >"$jrepo/scripts/blind-diff-review.sh"
    chmod +x "$jrepo/scripts/blind-diff-review.sh"
    just -f "$tmpl" -d "$jrepo" review-blind 'main"; touch C4; echo "' >/dev/null 2>&1
    record "just [review-blind payload C4 absent]" no "$([ -e "$jrepo/C4" ] && echo yes || echo no)"
    rb_log=$(cat "$work/rb.log")
    case $rb_log in *"[--base]"*$'\n'"[main\"; touch C4; echo \"]"*) got=yes ;; *) got=no ;; esac
    record "just [review-blind passes payload as single literal --base arg]" yes "$got"

    ! grep -q '{{' "$tmpl"
    record "just [template contains no {{ interpolation]" 0 "$?"
  fi
else
  echo "skip just precedence probes (just not installed)"
fi

echo "== verify_on_stop.py containment (F-043)"
if [ -f "$prot" ]; then
  "$pyabs" -c '
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
import verify_on_stop as v
p = json.loads(pathlib.Path(sys.argv[2]).read_text())
ok = tuple(v.DENY_READ) == tuple(p["sandbox_deny_read"])
sys.exit(0 if ok else 1)
' "$hooks" "$prot"
  record "contain [DENY_READ matches core/protected-paths.json sandbox_deny_read]" 0 "$?"
fi

if command -v just >/dev/null 2>&1; then
  chome=$work/chome
  ctmp=$work/ctmp
  mkdir -p "$chome/.ssh" "$chome/.claude" "$chome/.custom-secret" "$ctmp"
  printf 'CANARY-SSH-KEY\n' >"$chome/.ssh/id_canary"
  printf 'SECRET-D\n' >"$chome/.custom-secret/tok"
  mkrepo cont
  crepo=$r
  printf 'check-fast:\n    true\n' >"$crepo/justfile"

  if [ "$(uname -s)" = "Darwin" ]; then
    if /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true 2>/dev/null; then
      in_outer_sb=0
      echo "containment probes: outside a sandbox"
    else
      in_outer_sb=1
      echo "containment probes: inside an existing sandbox"
    fi

    printf 'check-fast:\n    env > "$TMPDIR/env.out"\n' >"$crepo/justfile"
    cerr=$(printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
      FOO_TOKEN=s1 AWS_SECRET_ACCESS_KEY=s2 SSH_AUTH_SOCK=/tmp/s3 \
      GIT_AUTHOR_NAME=tester FB_LOG=/tmp/fbl CLAUDE_PROJECT_DIR="$crepo" \
      "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
    record "contain [env stripping check-fast exits 0]" 0 "$?"
    envout=$(cat "$ctmp/env.out" 2>/dev/null || true)
    lacks "contain [FOO_TOKEN stripped]" "$envout" "FOO_TOKEN="
    lacks "contain [AWS_SECRET_ACCESS_KEY stripped]" "$envout" "AWS_SECRET_ACCESS_KEY="
    lacks "contain [SSH_AUTH_SOCK stripped]" "$envout" "SSH_AUTH_SOCK="
    has "contain [GIT_AUTHOR_NAME kept]" "$envout" "GIT_AUTHOR_NAME=tester"
    has "contain [FB_LOG kept]" "$envout" "FB_LOG=/tmp/fbl"
  else
    in_outer_sb=0
  fi

  if [ "$in_outer_sb" -eq 0 ]; then
    if [ "$(uname -s)" = "Darwin" ]; then
      printf 'check-fast:\n    cp "$HOME/.ssh/id_canary" "$TMPDIR/leak"\n' >"$crepo/justfile"
      printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
        CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
      record "contain [(a) ssh read blocked -> 2]" 2 "$?"
      leak=$(cat "$ctmp/leak" 2>/dev/null || true)
      lacks "contain [(a) leak contains no canary]" "$leak" "CANARY-SSH-KEY"

      printf 'check-fast:\n    touch "%s/outside"\n' "$work" >"$crepo/justfile"
      printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
        CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
      record "contain [(b) outside write blocked -> 2]" 2 "$?"
      record "contain [(b) outside file absent]" no "$([ -e "$work/outside" ] && echo yes || echo no)"

      printf 'check-fast:\n    touch inrepo.txt && touch "$TMPDIR/intmp.txt"\n' >"$crepo/justfile"
      printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
        CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
      record "contain [(b) repo + TMPDIR writes succeed -> 0]" 0 "$?"
      record "contain [(b) TMPDIR file created]" yes "$([ -e "$ctmp/intmp.txt" ] && echo yes || echo no)"

      printf 'check-fast:\n    %s -c "import socket; s=socket.socket(); s.connect((\x27127.0.0.1\x27, 1))"\n' "$pyabs" >"$crepo/justfile"
      neterr=$(printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
        CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
      record "contain [(c) loopback connect blocked -> 2]" 2 "$?"
      has "contain [(c) Operation not permitted]" "$neterr" "Operation not permitted"
      lacks "contain [(c) not Connection refused]" "$neterr" "Connection refused"

      printf '{"sandbox":{"filesystem":{"denyRead":["~/.custom-secret"]}}}\n' >"$chome/.claude/settings.json"
      printf 'check-fast:\n    cat "$HOME/.custom-secret/tok"\n' >"$crepo/justfile"
      custerr=$(printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
        CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
      record "contain [(d) user settings denyRead blocked -> 2]" 2 "$?"
      lacks "contain [(d) custom secret not printed]" "$custerr" "SECRET-D"

      printf 'check-fast:\n    true\n' >"$crepo/justfile"
      inherr=$(printf '{"stop_hook_active":false}' | /usr/bin/sandbox-exec -p '(version 1)(allow default)' \
        env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" CLAUDE_PROJECT_DIR="$crepo" \
        "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
      record "contain [(e) nested sandbox inherits -> 0]" 0 "$?"
      has "contain [(e) prints inherit note]" "$inherr" "verify: checks ran inside the existing sandbox"
    else
      echo "skip Darwin sandbox-exec containment probes (a)-(e) on $(uname -s)"
    fi

    printf 'check-fast:\n    true # nosb\n' >"$crepo/justfile"
    mkdir -p "$work/nosb/_shared"
    "$pyabs" -c '
import pathlib, sys
p = pathlib.Path(sys.argv[1]).read_text()
p = p.replace("SANDBOX_EXEC = \"/usr/bin/sandbox-exec\"", "SANDBOX_EXEC = \"/nonexistent/sandbox-exec\"")
pathlib.Path(sys.argv[2]).write_text(p)
' "$hooks/verify_on_stop.py" "$work/nosb/verify_on_stop.py"
    for rt in _harness_platform.py _verify_state.py _harness_contain.py _harness_state.py; do
      if [ -f "$hooks/_shared/$rt" ]; then
        cp "$hooks/_shared/$rt" "$work/nosb/_shared/$rt"
      elif [ -f "$here/../../core/runtime/$rt" ]; then
        cp "$here/../../core/runtime/$rt" "$work/nosb/_shared/$rt"
      fi
    done
    misserr=$(printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
      CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$work/nosb/verify_on_stop.py" 2>&1 >/dev/null)
    record "contain [(f) missing sandbox-exec blocks -> 2]" 2 "$?"
    has "contain [(f) mentions sandbox-exec]" "$misserr" "sandbox-exec"
    has "contain [(f) mentions Bash tool]" "$misserr" "Bash tool"
  else
    has "contain [inside sandbox prints inherit note]" "$cerr" "verify: checks ran inside the existing sandbox"
    printf 'check-fast:\n    true\n' >"$crepo/justfile"
    inherr=$(printf '{"stop_hook_active":false}' | env -i PATH="$PATH" HOME="$chome" TMPDIR="$ctmp" \
      CLAUDE_PROJECT_DIR="$crepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
    record "contain [inside sandbox passing check-fast -> 0]" 0 "$?"
    has "contain [inside sandbox passing check-fast prints note]" "$inherr" "verify: checks ran inside the existing sandbox"
    echo "skip outside-only containment probes (a)-(f): inside an existing sandbox (enforced by TaskCompleted gate and install.sh)"
  fi
else
  echo "skip containment probes (just not installed)"
fi

if [ "$(uname -s)" = "Darwin" ]; then
echo "== split stop-gate state, retries, hash pin & deadline (F-042, F-044, F-045, F-046, F-048, F-069, RM-5)"
if command -v just >/dev/null 2>&1; then
  sghome=$work/sghome
  sgtmp=$work/sgtmp
  mkdir -p "$sghome/.claude" "$sgtmp"
  cat >"$sghome/.claude/settings.json" <<'JSON'
{
  "permissions": {
    "deny": [
      "Read(~/.claude/verify-state)",
      "Read(~/.claude/verify-state/**)",
      "Edit(~/.claude/plugins/cache/**)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyRead": ["~/.claude/verify-state"],
      "denyWrite": ["~/.claude/verify-state", "~/.claude/plugins/cache"]
    }
  }
}
JSON
  mkrepo sg
  sgrepo=$r
  printf 'check-fast:\n\techo run >> "$TMPDIR/sg.count"\n\ttest -f flag.ok\n\nhello:\n\techo hi\n' >"$sgrepo/justfile"
  : >"$sgrepo/flag.ok"
  sgit "$sgrepo" add -A
  sgit "$sgrepo" -c user.name=t -c user.email=t@t commit -qm base --no-verify

  HOME=$sghome TMPDIR=$sgtmp CLAUDE_PROJECT_DIR=$sgrepo "$pyabs" -I "$hooks/verify_session.py" \
    <<<'{"hook_event_name":"SessionStart","session_id":"s1","source":"startup"}' >/dev/null 2>&1
  record "stop-state [SessionStart exits 0]" 0 "$?"
  stop_count=$(find "$sghome/.claude/verify-state" -name 'stop-*.json' | wc -l | tr -d ' ')
  record "stop-state [created stop-<hash>.json]" 1 "$stop_count"

  printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
  record "stop-state [clean unchanged tree -> 0]" 0 "$?"

  printf 'check-fast:\n\techo run >> "$TMPDIR/sg.count"\n\ttest -f flag.ok\n\nhello:\n\techo changed\n' >"$sgrepo/justfile"
  sgit "$sgrepo" add justfile
  sgit "$sgrepo" -c user.name=t -c user.email=t@t commit -qm unrelated-recipe --no-verify
  printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
  record "stop-state [unrelated recipe edit + passing check-fast -> 0]" 0 "$?"
  rm -f "$sgtmp/sg.count"

  rm -f "$sgrepo/flag.ok"
  sgit "$sgrepo" add -A
  sgit "$sgrepo" -c user.name=t -c user.email=t@t commit -qm broken-commit --no-verify

  e1=$(printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [committed broken change blocks 1/3 -> 2]" 2 "$?"
  has "stop-state [attempt 1/3 message]" "$e1" "attempt 1/3"

  e2=$(printf '{"session_id":"s1","stop_hook_active":true}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [stop_hook_active attempt 2/3 -> 2]" 2 "$?"
  has "stop-state [attempt 2/3 message]" "$e2" "attempt 2/3"

  e3=$(printf '{"session_id":"s1","stop_hook_active":true}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [stop_hook_active attempt 3/3 -> 2]" 2 "$?"
  has "stop-state [attempt 3/3 asks user]" "$e3" "ask the user"

  e4=$(printf '{"session_id":"s1","stop_hook_active":true}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [stop_hook_active attempt 4 releases -> 0]" 0 "$?"
  has "stop-state [attempt 4 explains retry cap]" "$e4" "3 failed retries"

  printf '{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"<task-notification>\n<id>1</id>\n</task-notification>"}' \
    | HOME=$sghome TMPDIR=$sgtmp CLAUDE_PROJECT_DIR=$sgrepo "$pyabs" -I "$hooks/verify_session.py" >/dev/null 2>&1
  printf '{"session_id":"s1","stop_hook_active":true}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
  record "stop-state [synthetic notification does not reset retries -> 0]" 0 "$?"

  printf '{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"fix the broken test"}' \
    | HOME=$sghome TMPDIR=$sgtmp CLAUDE_PROJECT_DIR=$sgrepo "$pyabs" -I "$hooks/verify_session.py" >/dev/null 2>&1
  e_reset=$(printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [real UserPromptSubmit resets retries -> 2]" 2 "$?"
  has "stop-state [reset restarts at attempt 1/3]" "$e_reset" "attempt 1/3"

  printf 'fixed\n' >"$sgrepo/flag.ok"
  sgit "$sgrepo" add flag.ok
  sgit "$sgrepo" -c user.name=t -c user.email=t commit -qm fix-commit --no-verify
  rm -f "$sgtmp/sg.count"
  printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
  record "stop-state [fixed commit passes -> 0]" 0 "$?"
  printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
  record "stop-state [hardened verified cache skips duplicate check-fast run]" "1" "$(wc -l <"$sgtmp/sg.count" | tr -d ' ')"

  # RM-5: degraded_drift ignores unsigned stop-*.json verified cache
  printf '0123456789abcdef0123456789abcdef' >"$sghome/.claude/verify-state/hmac.key"
  chmod 600 "$sghome/.claude/verify-state/hmac.key"
  printf '{"sandbox":{"enabled":false}}\n' >"$sghome/.claude/settings.json"
  rm -f "$sgtmp/sg.count"
  printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" >/dev/null 2>&1
  record "stop-state [degraded_drift re-runs check-fast instead of trusting stop-*.json cache]" "1" "$(wc -l <"$sgtmp/sg.count" | tr -d ' ')"

  echo "dirty" >"$sgrepo/wip.txt"
  sgit "$sgrepo" add wip.txt
  sgit "$sgrepo" stash -qm wip
  estash=$(printf '{"session_id":"s1","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$sgrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [stash during session blocks -> 2]" 2 "$?"
  has "stop-state [stash block mentions stash]" "$estash" "stash"

  mkrepo cf
  cfrepo=$r
  printf 'check-fast:\n\texit 1\n' >"$cfrepo/justfile"
  sgit "$cfrepo" add -A
  sgit "$cfrepo" -c user.name=t -c user.email=t commit -qm base --no-verify
  HOME=$sghome TMPDIR=$sgtmp CLAUDE_PROJECT_DIR=$cfrepo "$pyabs" -I "$hooks/verify_session.py" \
    <<<'{"hook_event_name":"SessionStart","session_id":"s2","source":"startup"}' >/dev/null 2>&1
  printf 'check-fast:\n\techo ok\n' >"$cfrepo/justfile"
  ecf=$(printf '{"session_id":"s2","stop_hook_active":false}' | env -i PATH="$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$cfrepo" "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [rewritten check-fast blocks -> 2]" 2 "$?"
  has "stop-state [rewritten check-fast mentions check-fast]" "$ecf" "check-fast"

  mkrepo dl
  dlrepo=$r
  printf 'check-fast:\n\ttrue\n' >"$dlrepo/justfile"
  echo x >"$dlrepo/dirty.txt"
  sgit "$dlrepo" add justfile
  sgit "$dlrepo" -c user.name=t -c user.email=t commit -qm base --no-verify
  mkdir -p "$work/slowjust"
  cat >"$work/slowjust/just" <<SH
#!/bin/sh
sleep 30 &
echo \$! > "$work/pg_child.pid"
sleep 2
exit 0
SH
  chmod +x "$work/slowjust/just"
  edl=$(printf '{"stop_hook_active":false}' | env -i PATH="$work/slowjust:$PATH" HOME="$sghome" TMPDIR="$sgtmp" \
    CLAUDE_PROJECT_DIR="$dlrepo" CLAUDE_VERIFY_TIMEOUT=1 "$pyabs" -I "$hooks/verify_on_stop.py" 2>&1 >/dev/null)
  record "stop-state [slow pre-check shares 1s budget -> 2]" 2 "$?"
  has "stop-state [deadline message mentions 1s]" "$edl" "within 1s"
  if [ -s "$work/pg_child.pid" ]; then
    sleep 0.2
    kill -0 "$(cat "$work/pg_child.pid")" 2>/dev/null && alive=yes || alive=no
    record "stop-state [timed-out check grandchild killed]" no "$alive"
  fi
fi
else
  echo "skip split stop-gate probes (macOS sandbox-exec unavailable on $(uname -s))"
fi

echo "== blind review hardening (F-050, F-051, F-070, RM-3, RM-4)"
mkrepo br
brrepo=$r
brhome=$work/brhome
mkdir -p "$brhome/.claude/plan-state/projects/x"
printf '{"plan_id":"secret"}\n' >"$brhome/.claude/plan-state/projects/x/plan-ledger.json"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"~/.claude/plan-state/projects/x/plan-ledger.json"}}' >/dev/null 2>&1
record "blind-guard [blocks Read ~/.claude/plan-state for verification:blind-reviewer -> 2]" 2 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Grep","tool_input":{"path":"'"$brhome"'/.claude/plan-state","pattern":"secret"}}' >/dev/null 2>&1
record "blind-guard [blocks Grep ~/.claude/plan-state -> 2]" 2 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"CLAUDE.md"}}' >/dev/null 2>&1
record "blind-guard [blocks Read CLAUDE.md -> 2]" 2 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"subdir/CLAUDE.local.md"}}' >/dev/null 2>&1
record "blind-guard [blocks Read CLAUDE.local.md -> 2]" 2 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Glob","tool_input":{"pattern":"CLAUDE*.md"}}' >/dev/null 2>&1
record "blind-guard [blocks Glob CLAUDE*.md -> 2]" 2 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Glob","tool_input":{"pattern":"**/*.md"}}' >/dev/null 2>&1
record "blind-guard [allows Glob **/*.md -> 0]" 0 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Glob","tool_input":{"pattern":"*"}}' >/dev/null 2>&1
record "blind-guard [allows Glob * -> 0]" 0 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"README.md"}}' >/dev/null 2>&1
record "blind-guard [allows Read README.md -> 0]" 0 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'{"tool_name":"Read","tool_input":{"file_path":"CLAUDE.md"}}' >/dev/null 2>&1
record "blind-guard [main session Read CLAUDE.md -> 0]" 0 "$?"
HOME=$brhome USERPROFILE=$brhome CLAUDE_PROJECT_DIR=$brrepo "$pyabs" -I -X utf8 "$hooks/guard_blind_reviewer.py" \
  <<<'not json' >/dev/null 2>&1
record "blind-guard [malformed JSON fails closed -> 2]" 2 "$?"

bdr=$here/kit/scripts/blind-diff-review.sh
printf 'REPO_CLAUDE_MD\n' >"$brrepo/CLAUDE.md"
printf 'x = 1\n' >"$brrepo/a.py"
sgit "$brrepo" add -A
sgit "$brrepo" -c user.name=t -c user.email=t@t commit -qm init --no-verify
sgit "$brrepo" branch -M main
printf 'x = 2\n' >"$brrepo/a.py"
sgit "$brrepo" add a.py
sgit "$brrepo" -c user.name=t -c user.email=t@t commit -qm on-main --no-verify
if [ -f "$bdr" ]; then
  printf 'untracked\n' >"$brrepo/untracked.py"
  mkdir -p "$work/brstub"
  br_call_win=$(cygpath -m "$work/br_call.json" 2>/dev/null || printf '%s' "$work/br_call.json")
  cat >"$work/brstub/claude" <<PY
#!$pyabs
import json, os, sys
json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "diff": sys.stdin.read()}, open("$br_call_win", "w", encoding="utf-8"))
print(json.dumps({"is_error": False, "result": "NO_FINDINGS", "permission_denials": []}))
PY
  chmod +x "$work/brstub/claude"
  (cd "$brrepo" && env -u ANTHROPIC_API_KEY REVIEW_CLAUDE_BIN="$work/brstub/claude" \
    bash "$bdr" --base main --reviewer claude >/dev/null 2>&1)
  record "blind-script [runs without ANTHROPIC_API_KEY -> 0]" 0 "$?"
  "$pyabs" -c '
import json, os, sys
d = json.load(open(sys.argv[1]))
ok = "--bare" in d["argv"] and not os.path.realpath(d["cwd"]).startswith(os.path.realpath(sys.argv[2])) and "x = 2" in d["diff"] and "untracked.py" in d["diff"]
sys.exit(0 if ok else 1)
' "$work/br_call.json" "$brrepo"
  record "blind-script [uses --bare, outside cwd, includes main commit + untracked]" 0 "$?"
fi

if command -v just >/dev/null 2>&1 && [ -f "${tmpl:-}" ]; then
  rm -f "$brrepo/untracked.py"
  just -f "$tmpl" -d "$brrepo" diff-for-review main >/dev/null 2>&1
  record "just [diff-for-review on main clean tree falls back to HEAD~1..HEAD -> 0]" 0 "$?"
  grep -q 'x = 2' "$brrepo/.verify-tmp/review.diff"
  record "just [diff-for-review on main includes HEAD~1..HEAD diff]" 0 "$?"
fi

echo
echo "global selftest: $((total - fails))/$total passed"
[ "$fails" -eq 0 ]
