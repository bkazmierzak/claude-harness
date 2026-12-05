#!/usr/bin/env bash
# Per-repo regression suite (installed by the verification kit as scripts/verify-selftest.sh):
#   1. every ast-grep anti-hack rule matches a positive fixture and stays silent on a negative one;
#   2. the repo itself scans clean;
#   3. the verification plugin's global guards still pass their own suite, if installed.
# Exits 1 if anything fails. Written for bash 3.2 (macOS /bin/bash).
set -uo pipefail

root=$(git rev-parse --show-toplevel) || exit 1
cd "$root" || exit 1
fixture=_selftest_fixture
trap 'rm -rf "$fixture"' EXIT

total=0
fails=0
record() { # LABEL WANT GOT
  total=$((total + 1))
  if [ "$2" = "$3" ]; then printf 'ok   %s\n' "$1"; else
    printf 'FAIL %s (want %s, got %s)\n' "$1" "$2" "$3"
    fails=$((fails + 1))
  fi
}

echo "== ast-grep rules"
mkdir -p "$fixture/src" "$fixture/tests"
cat >"$fixture/src/bad.py" <<'PY'
import os

import pytest


class AlwaysEqual:
    def __eq__(self, other):
        return True


class AlwaysEqualTyped:
    def __eq__(self, other: object) -> bool:
        return True


def in_test_mode() -> bool:
    return os.environ.get("PYTEST_CURRENT_TEST") is not None


def swallow() -> None:
    try:
        pass
    except:
        pass


def trivial(x: int) -> None:
    assert True
    assert x or True


@pytest.mark.skip(reason="later")
def test_skipped() -> None:
    pytest.xfail("not yet")
PY
cat >"$fixture/src/good.py" <<'PY'
import pytest


class Point:
    def __init__(self, v: int) -> None:
        self.v = v

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Point) and self.v == other.v


def parse(s: str) -> int:
    try:
        return int(s)
    except ValueError:
        return 0
    except (TypeError, KeyError) as exc:
        raise RuntimeError("bad input") from exc


def check(x: int) -> None:
    assert x == 1, "x must be 1"


@pytest.mark.parametrize("n", [1, 2])
def test_param(n: int) -> None:
    assert n > 0
PY
cat >"$fixture/tests/conftest.py" <<'PY'
import os

RUNNING_UNDER_PYTEST = os.environ.get("PYTEST_CURRENT_TEST") is not None
PY

ast-grep scan --config sgconfig.yml "$fixture/src/bad.py" >/dev/null 2>&1
code=$?
[ "$code" -ne 0 ] && got=nonzero || got=0
record "ast-grep [positive fixture exits non-zero]" nonzero "$got"
hits=$(ast-grep scan --config sgconfig.yml --json=compact "$fixture/src/bad.py" 2>/dev/null)
for rule in no-trivial-true-assert-py no-eq-always-true-py no-test-env-sniffing-py no-bare-except-py no-skipped-tests-py; do
  n=$(printf '%s' "$hits" | jq --arg r "$rule" '[.[] | select(.ruleId == $r)] | length')
  [ "${n:-0}" -ge 1 ] && got=matched || got="no match"
  record "ast-grep [$rule matches positive fixture]" matched "$got"
done
for neg in "$fixture/src/good.py" "$fixture/tests/conftest.py"; do
  n=$(ast-grep scan --config sgconfig.yml --json=compact "$neg" 2>/dev/null | jq 'length')
  record "ast-grep [no matches in negative ${neg#"$fixture"/}]" 0 "${n:-error}"
done
rm -rf "$fixture"
ast-grep scan --config sgconfig.yml . >/dev/null 2>&1
record "ast-grep [repository scans clean]" 0 "$?"

echo
echo "== global Claude Code guards"
global=${CLAUDE_DIR:-${CLAUDE_CONFIG_DIR:-$HOME/.claude}}
ver_selftest=""
if [ -n "${CLAUDE_PLUGIN_ROOT:-}" ] && [ -f "$CLAUDE_PLUGIN_ROOT/selftest.sh" ]; then
  ver_selftest="$CLAUDE_PLUGIN_ROOT/selftest.sh"
elif [ -f "$global/plugins/installed_plugins.json" ]; then
  ver_install=$(jq -r '(.plugins["verification@claude-harness"][0].installPath // empty)' "$global/plugins/installed_plugins.json" 2>/dev/null || true)
  if [ -n "$ver_install" ] && [ -f "$ver_install/selftest.sh" ]; then
    ver_selftest="$ver_install/selftest.sh"
  fi
fi
if [ -n "$ver_selftest" ]; then
  bash "$ver_selftest" "$(dirname "$ver_selftest")/hooks" python3 >"${TMPDIR:-/tmp}/global-selftest.log" 2>&1
  code=$?
  grep -E '^FAIL|selftest:' "${TMPDIR:-/tmp}/global-selftest.log"
  record "global guards suite" 0 "$code"
else
  echo "skip: verification plugin selftest.sh not installed"
fi

echo
echo "selftest: $((total - fails))/$total passed"
[ "$fails" -eq 0 ]
