#!/usr/bin/env bash
# Phase 0 kit self-check. Needs no Claude Code session and writes only to temporary folders.
#   1. every script's --help (each *.py here and in tools/, plus p24_settings.sh)
#   2. a short p07_spool.py run (--quick): fifteen P0_7 flags
#   3. p13_modes.py --dry-run with a temporary HOME: four P0_13 flags
#   4. summarize.py --redact on fixtures/*.ndjson (copied to a temp log dir as *.jsonl): FLAG=value lines only
#   5. check_results.py --self-test
# Exits 0 only if every check passes. Set PY to override the Python launcher (default python3, else py -3).
# Usage: bash selfcheck.sh [--help]
set -u

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0; fi

kit=$(cd "$(dirname "$0")" && pwd)
cd "$kit" || exit 1
if [ -n "${PY:-}" ]; then read -r -a py <<<"$PY"
elif command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1; then py=(python3)
elif command -v py >/dev/null 2>&1; then py=(py -3)
else echo "FAIL no python3 or py launcher found"; exit 1; fi

fails=0
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/phase0-selfcheck.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT

# flag_lines <file> <prefix> <count>: every line is FLAG=value without spaces, exactly <count> start with <prefix>.
flag_lines() {
  tr -d '\r' <"$1" >"$1.lf"
  [ -s "$1.lf" ] || return 1
  if grep -Evq '^[A-Z0-9_]+=[^[:space:]]+$' "$1.lf"; then return 1; fi
  [ "$(grep -c "^$2" "$1.lf")" -eq "$3" ]
}
no_home() { ! grep -Fq "$HOME" "$1"; }

# 1. --help for every script; the contract's scripts are required.
required="p07_spool.py p13_modes.py p06_reporter.py check_results.py summarize.py debuglog.py tools/make_windows_hooks.py p24_settings.sh"
for f in $required; do [ -f "$f" ] || fail "missing required script: $f"; done
for f in *.py tools/*.py p24_settings.sh; do
  [ -f "$f" ] || continue
  case "$f" in
    *.sh) runner=(bash) ;;
    *) runner=("${py[@]}" -I) ;;
  esac
  if "${runner[@]}" "$f" --help >"$tmp/help.out" 2>&1 && [ -s "$tmp/help.out" ]; then pass "$f --help"
  else fail "$f --help (exit or empty output)"; fi
done

# 2. p07 short run.
if [ -f p07_spool.py ]; then
  if "${py[@]}" -I p07_spool.py --quick --dir "$tmp" >"$tmp/p07.out" 2>"$tmp/p07.err" && flag_lines "$tmp/p07.out" P0_7_ 15
  then pass "p07_spool.py --quick"; else fail "p07_spool.py --quick (see output below)"; cat "$tmp/p07.out" "$tmp/p07.err"; fi
fi

# 3. p13 dry run with a temporary HOME (the script also makes its own temporary home).
if [ -f p13_modes.py ]; then
  home13="$tmp/home13"; mkdir -p "$home13"
  native13=$home13
  command -v cygpath >/dev/null 2>&1 && native13=$(cygpath -w "$home13")
  if HOME="$home13" USERPROFILE="$native13" "${py[@]}" -I p13_modes.py --dry-run >"$tmp/p13.out" 2>"$tmp/p13.err" \
     && flag_lines "$tmp/p13.out" P0_13_ 4 && grep -q '^P0_13_BASH_WRITE=ok' "$tmp/p13.out.lf" \
     && grep -q '^P0_13_BASH_READ=ok' "$tmp/p13.out.lf" && [ -z "$(ls -A "$home13")" ]
  then pass "p13_modes.py --dry-run"; else fail "p13_modes.py --dry-run (see output below)"; cat "$tmp/p13.out" "$tmp/p13.err"; fi
fi

# 4. summarize on the fixtures. They are stored as *.ndjson so that no *.jsonl is ever tracked (raw logs
#    stay out of git); copy them into a temporary log folder under the names the probe writes.
fixlogs="$tmp/fixture-logs"; mkdir -p "$fixlogs"
for f in fixtures/*.ndjson; do [ -f "$f" ] && cp "$f" "$fixlogs/$(basename "$f" .ndjson).jsonl"; done
if [ ! -f summarize.py ] || [ -z "$(ls -A "$fixlogs")" ]; then
  fail "summarize.py or fixtures/*.ndjson missing (both are required)"
elif "${py[@]}" -I summarize.py "$fixlogs" --redact --platform any >"$tmp/sum.out" 2>"$tmp/sum.err" \
     && tr -d '\r' <"$tmp/sum.out" >"$tmp/sum.lf" && [ -s "$tmp/sum.lf" ] \
     && ! grep -Evq '^[A-Z0-9_]+=[^[:space:]]+$' "$tmp/sum.lf" && no_home "$tmp/sum.lf"
then pass "summarize.py --redact on fixtures/ ($(wc -l <"$tmp/sum.lf" | tr -d ' ') flags)"
else fail "summarize.py --redact on fixtures/ (see output below)"; cat "$tmp/sum.out" "$tmp/sum.err"; fi

# 5. check_results self-test.
if [ -f check_results.py ] && "${py[@]}" -I check_results.py --self-test >"$tmp/cr.out" 2>&1
then pass "check_results.py --self-test"; else fail "check_results.py --self-test"; cat "$tmp/cr.out" 2>/dev/null; fi

if [ "$fails" -eq 0 ]; then echo "selfcheck: PASS"; exit 0; fi
echo "selfcheck: FAIL ($fails)"; exit 1
