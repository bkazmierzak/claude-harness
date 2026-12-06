#!/usr/bin/env bash
# Clean-room blind review of a diff by a fresh model context (codex or claude).
#
# Contract:
#   1. Empty diff -> exit 1 before any model call or log directory is created.
#   2. Reviewer: CROSS_MODEL_REVIEWER=AUTO (codex if installed, else claude) | codex | claude-only.
#   3. Read-only launch: claude gets no tools (--tools ""), runs from an empty directory (so no
#      project CLAUDE.md is loaded) with hooks disabled; codex runs in its read-only sandbox.
#   4. Bounded: REVIEW_TIMEOUT seconds (default 180) via timeout, gtimeout or perl alarm.
#   5. Typed failures: prints "ERROR: process_crash|turn_failed|empty_response" and exits 3.
#      A failed run is never reported as "no findings".
#   6. Per-attempt logs in .verify-tmp/reviews/<UTC timestamp>-<pid>-<reviewer>/.
# Findings are advisory: exit 0 whenever a review was produced (last line: REVIEW_STATUS: ...).
#
# Usage: scripts/blind-diff-review.sh [--base REF | --staged] [--reviewer auto|codex|claude]
# Test hooks: REVIEW_CLAUDE_BIN / REVIEW_CODEX_BIN override the reviewer binaries.
set -uo pipefail

die() { printf 'blind-diff-review: %s\n' "$1" >&2; exit "${2:-2}"; }

base=main
staged=0
reviewer=${CROSS_MODEL_REVIEWER:-AUTO}
while [ $# -gt 0 ]; do
  case $1 in
    --base) [ $# -ge 2 ] || die "--base needs a value"; base=$2; shift 2 ;;
    --base=*) base=${1#--base=}; shift ;;
    --staged) staged=1; shift ;;
    --reviewer) [ $# -ge 2 ] || die "--reviewer needs a value"; reviewer=$2; shift 2 ;;
    -h | --help) sed -n '2,19p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

root=$(git rev-parse --show-toplevel 2>/dev/null) || die "not inside a git repository"
cd "$root" || die "cannot cd to $root"

# 1. Build diff before anything touches the network.
diff_tmp=$(mktemp "${TMPDIR:-/tmp}/blind-review-diff.XXXXXX")
work_cwd=""
cleanup() { rm -rf "$diff_tmp" "${work_cwd:-}"; }
trap cleanup EXIT

if [ "$staged" = 1 ]; then
  label="staged changes"
  git diff --cached >"$diff_tmp" || die "git diff --cached failed"
else
  git rev-parse --verify --quiet --end-of-options "${base}^{commit}" >/dev/null || die "base ref '$base' does not exist"
  label="${base}...working-tree"
  mb=$(git merge-base "$base" HEAD 2>/dev/null || printf '%s' "$base")
  git diff "$mb" >"$diff_tmp" || die "git diff $mb failed"
  if [ ! -s "$diff_tmp" ] && [ "$(git rev-parse HEAD)" = "$(git rev-parse "${base}^{commit}")" ] && git rev-parse --verify --quiet HEAD~1 >/dev/null; then
    label="HEAD~1..working-tree"
    git diff "HEAD~1..HEAD" >"$diff_tmp" || die "git diff HEAD~1..HEAD failed"
  fi
  git ls-files --others --exclude-standard | while IFS= read -r f; do
    [ -n "$f" ] || continue
    case $f in .verify-tmp | .verify-tmp/*) continue ;; esac
    git diff --no-index -- /dev/null "$f" >>"$diff_tmp" 2>/dev/null || true
  done
fi
[ -s "$diff_tmp" ] || die "empty diff (${label}); nothing to review and no model was called" 1

# 2. Choose the reviewer.
claude_bin=${REVIEW_CLAUDE_BIN:-claude}
codex_bin=${REVIEW_CODEX_BIN:-codex}
case $reviewer in
  AUTO | auto) if command -v "$codex_bin" >/dev/null 2>&1; then reviewer=codex; else reviewer=claude; fi ;;
  codex) ;;
  claude | claude-only) reviewer=claude ;;
  *) die "unknown reviewer '$reviewer' (use AUTO, codex or claude-only)" ;;
esac

# 4. Bounded execution.
secs=${REVIEW_TIMEOUT:-180}
_timeout_bin=""
while IFS= read -r _cand; do
  case "$_cand" in
    "" | *[Ss][Yy][Ss][Tt][Ee][Mm]32*) continue ;;
  esac
  if "$_cand" --version 2>/dev/null | grep -qi 'GNU'; then
    _timeout_bin="$_cand"
    break
  fi
done <<EOF
$(type -ap timeout 2>/dev/null || true)
EOF
if [ -n "$_timeout_bin" ]; then
  to=("$_timeout_bin" "$secs")
elif command -v gtimeout >/dev/null 2>&1; then
  to=(gtimeout "$secs")
else
  to=(perl -e 'alarm shift; exec @ARGV or die "exec failed: $!\n"' "$secs")
fi

# 6. Durable per-attempt logs.
run_dir="$root/.verify-tmp/reviews/$(date -u +%Y%m%dT%H%M%SZ)-$$-${reviewer}"
work_cwd=$(mktemp -d "${TMPDIR:-/tmp}/blind-review-cwd.XXXXXX")
mkdir -p "$run_dir" || die "cannot create $run_dir"
cp "$diff_tmp" "$run_dir/input.diff"

prompt="You are a clean-room code reviewer. You see ONLY a unified diff; the author's intent is deliberately withheld.
1. In at most 3 sentences, state what problem and behavioral scope the patch appears to implement, inferred from the diff alone.
2. Find concrete defects: changed or removed signatures that could break callers not shown, silent contract drift, weakened or deleted assertions, over-mocking, type escape hatches (Any, cast, '# type: ignore', '# pyright: ignore', '# noqa'), new exports nothing references, swallowed exceptions, and logic errors.
3. Report each finding on its own line as: path:line — defect — minimal counterexample (input -> wrong behavior). Report nothing you cannot tie to a specific line.
If there are no concrete findings, end with a line containing exactly: NO_FINDINGS
Do not comment on style. Do not ask questions."
printf '%s\n' "$prompt" > "$run_dir/prompt.txt"

fail() { # 5. Typed failure: never silently "no findings".
  printf 'ERROR: %s\n' "$1" >&2
  printf '%s\n' "$1" > "$run_dir/error"
  printf 'logs: %s\n' "${run_dir#"$root"/}" >&2
  exit 3
}
timed_out() { [ "$1" -eq 124 ] || [ "$1" -eq 142 ]; }

if [ "$reviewer" = claude ]; then
  # 3. No tools, no project context, no hooks (F-050: always pass --bare from an outside empty cwd).
  (cd "$work_cwd" && "${to[@]}" "$claude_bin" -p "$prompt" --model sonnet --tools "" \
    --output-format json --no-session-persistence --strict-mcp-config --bare \
    <"$run_dir/input.diff" >"$run_dir/result.json" 2>"$run_dir/stderr.log")
  rc=$?
  echo "$rc" >"$run_dir/exit_code"
  if ! timed_out "$rc" && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    should_retry=0
    if [ "$rc" -ne 0 ]; then
      should_retry=1
    elif [ -s "$run_dir/result.json" ] && jq -e '.is_error == true' "$run_dir/result.json" >/dev/null 2>&1; then
      should_retry=1
    fi
    if [ "$should_retry" -eq 1 ] && grep -qiE 'api.key|not logged in|authentication|oauth|bare.*auth|login' "$run_dir/stderr.log" "$run_dir/result.json" 2>/dev/null; then
      clean_home="$work_cwd/home"
      mkdir -p "$clean_home/.claude"
      _orig_home="${HOME:-${USERPROFILE:-}}"
      if [ -n "$_orig_home" ] && [ -e "$_orig_home/.claude/.credentials.json" ]; then
        ln -s "$_orig_home/.claude/.credentials.json" "$clean_home/.claude/.credentials.json" 2>/dev/null \
          || cp "$_orig_home/.claude/.credentials.json" "$clean_home/.claude/.credentials.json" 2>/dev/null || true
      fi
      if [ -n "$_orig_home" ] && [ -d "$_orig_home/Library/Keychains" ]; then
        mkdir -p "$clean_home/Library"
        ln -s "$_orig_home/Library/Keychains" "$clean_home/Library/Keychains" 2>/dev/null || true
      fi
      (cd "$work_cwd" && HOME="$clean_home" USERPROFILE="$clean_home" "${to[@]}" "$claude_bin" -p "$prompt" --model sonnet --tools "" \
        --output-format json --no-session-persistence --strict-mcp-config --setting-sources "" \
        <"$run_dir/input.diff" >"$run_dir/result.json" 2>"$run_dir/stderr.log")
      rc=$?
      echo "$rc" >"$run_dir/exit_code"
    fi
  fi
  timed_out "$rc" && fail "process_crash (timed out after ${secs}s)"
  # The -s test matters: jq 1.6 exits 0 for `-e` on empty input, so jq alone can't detect a crash.
  [ -s "$run_dir/result.json" ] && jq -e 'type == "object"' "$run_dir/result.json" >/dev/null 2>&1 \
    || fail "process_crash (exit $rc, no JSON result; see stderr.log)"
  jq -e '.is_error == false' "$run_dir/result.json" >/dev/null 2>&1 \
    || fail "turn_failed (is_error is not false; exit $rc)"
  jq -e '((.permission_denials // []) | length) == 0' "$run_dir/result.json" >/dev/null 2>&1 \
    || fail "turn_failed (permission denials recorded)"
  jq -r '.result // empty' "$run_dir/result.json" >"$run_dir/review.md"
  [ -n "$(tr -d '[:space:]' <"$run_dir/review.md")" ] || fail "empty_response"
  [ "$rc" -eq 0 ] || fail "process_crash (exit $rc despite a result)"
else
  # codex: isolated empty cwd with explicit read-only sandbox so repo AGENTS.md/CLAUDE.md
  # cannot be loaded and no files can be mutated.
  { printf '%s\n\n```diff\n' "$prompt"; cat "$run_dir/input.diff"; printf '```\n'; } >"$run_dir/codex-input.txt"
  (cd "$work_cwd" && "${to[@]}" "$codex_bin" exec --sandbox read-only -C "$work_cwd" --json -o "$run_dir/review.md" - \
    <"$run_dir/codex-input.txt" >"$run_dir/events.jsonl" 2>"$run_dir/stderr.log")
  rc=$?
  echo "$rc" >"$run_dir/exit_code"
  timed_out "$rc" && fail "process_crash (timed out after ${secs}s)"
  [ "$rc" -eq 0 ] || fail "process_crash (exit $rc; see stderr.log)"
  jq -s -e 'all(.[]; .type != "turn.failed")' "$run_dir/events.jsonl" >/dev/null 2>&1 \
    || fail "turn_failed (turn.failed event in events.jsonl)"
  [ -s "$run_dir/review.md" ] && [ -n "$(tr -d '[:space:]' <"$run_dir/review.md")" ] \
    || fail "empty_response"
fi

cat "$run_dir/review.md"
echo
if grep -q '^[[:space:]]*NO_FINDINGS[[:space:]]*$' "$run_dir/review.md"; then
  status=no_findings
else
  status=findings
fi
printf 'logs: %s\n' "${run_dir#"$root"/}"
printf 'REVIEW_STATUS: %s\n' "$status"
exit 0
