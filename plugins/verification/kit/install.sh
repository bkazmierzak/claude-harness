#!/usr/bin/env bash
# Install the Tier-1 verification checks into the current Python/uv git repo.
# Run from the repo root in a normal terminal:
#   claude-harness init-repo   (or: bash "${CLAUDE_PLUGIN_ROOT}/kit/install.sh")
# (Claude is blocked from writing these files and .git/hooks by design.)
# Never overwrites an existing file: anything already present is kept and reported.
# Written for bash 3.2 (macOS /bin/bash).
set -euo pipefail

kit=$(cd "$(dirname "$0")" && pwd)
die() { printf 'verification-kit: %s\n' "$1" >&2; exit 1; }

root=$(git rev-parse --show-toplevel 2>/dev/null) || die "not inside a git repository"
cd "$root"
if [ -f .claude/verification.lock ]; then
  echo "Already bootstrapped (.claude/verification.lock exists). Run 'just selftest' to check it."
  exit 0
fi
[ -f pyproject.toml ] || die "no pyproject.toml: the kit supports Python projects only"
[ -f uv.lock ] || die "no uv.lock: the kit expects a uv project. Run 'uv lock' first to adopt uv."
is_windows=0
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW* | MSYS* | CYGWIN*) is_windows=1 ;;
esac

for tool in uv just ast-grep jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    if [ "$is_windows" -eq 1 ]; then
      die "$tool is not installed (winget/scoop install $tool)"
    else
      die "$tool is not installed (brew install $tool)"
    fi
  fi
done

added=""
kept=""
warnings=""
add_line() { printf '%s\n    %s' "$1" "$2"; }
put() { # TEMPLATE DEST
  if [ -e "$2" ]; then
    kept=$(add_line "$kept" "$2 (existing, unchanged)")
  else
    mkdir -p "$(dirname "$2")"
    cp "$kit/$1" "$2"
    added=$(add_line "$added" "$2")
  fi
}
has() { tr -d '\r' < pyproject.toml 2>/dev/null | grep -Eq "$1"; }

echo "Installing verification checks into $root"
put justfile.template justfile
put lefthook.yml.template lefthook.yml
put sgconfig.yml.template sgconfig.yml
put rules.template/anti-hack.yml rules/anti-hack.yml
if [ -e "$kit/scripts/blind-diff-review.sh" ]; then
  put scripts/blind-diff-review.sh scripts/blind-diff-review.sh
else
  put blind-diff-review.sh scripts/blind-diff-review.sh
fi
put verify-selftest.sh scripts/verify-selftest.sh
chmod +x scripts/blind-diff-review.sh scripts/verify-selftest.sh

if [ -f ruff.toml ] || [ -f .ruff.toml ] || has '^\[tool\.ruff'; then
  kept=$(add_line "$kept" "ruff config (existing, unchanged)")
else
  put ruff.toml.template ruff.toml
fi
new_typecheck=no
if [ -f pyrightconfig.json ] || has '^\[tool\.(basedpyright|pyright)\]'; then
  kept=$(add_line "$kept" "pyright config (existing, unchanged)")
else
  put pyrightconfig.json.template pyrightconfig.json
  new_typecheck=yes
fi
if [ -f mypy.ini ] || [ -f .mypy.ini ] || has '^\[tool\.mypy\]'; then
  warnings=$(add_line "$warnings" "mypy config found: the typecheck recipe uses basedpyright; switch it to mypy if you prefer.")
fi
if [ -f pytest.ini ] || has '^\[tool\.pytest' || { [ -f setup.cfg ] && tr -d '\r' < setup.cfg 2>/dev/null | grep -q '^\[tool:pytest\]'; } \
  || { [ -f tox.ini ] && tr -d '\r' < tox.ini 2>/dev/null | grep -q '^\[pytest\]'; }; then
  kept=$(add_line "$kept" "pytest config (existing, unchanged)")
else
  put pytest.ini.template pytest.ini
fi

missing=""
for dep in pytest ruff basedpyright; do
  tr -d '\r' < uv.lock | grep -q "^name = \"$dep\"$" || missing="$missing $dep"
done
if [ -n "$missing" ]; then
  echo "Adding dev dependencies:$missing"
  # shellcheck disable=SC2086  # word-splitting the dependency list is intended
  uv add --dev $missing
fi

mkdir -p .claude
if [ -f .claude/settings.json ]; then
  tmp=$(mktemp "${TMPDIR:-/tmp}/verify-kit-settings.XXXXXX")
  jq --slurpfile k "$kit/settings.json" '
    def add_new(a; b): (a // []) as $a | $a + [(b // [])[] | select(. as $x | any($a[]; . == $x) | not)];
    .permissions.deny = add_new(.permissions.deny; $k[0].permissions.deny)
    | .sandbox.filesystem.denyWrite = add_new(.sandbox.filesystem.denyWrite; $k[0].sandbox.filesystem.denyWrite)
  ' .claude/settings.json >"$tmp"
  mv "$tmp" .claude/settings.json
  added=$(add_line "$added" ".claude/settings.json (merged protection rules into the existing file)")
else
  put settings.json .claude/settings.json
fi

touch .gitignore
for line in ".verify-tmp/" ".env" ".env.*" "!.env.example" ".claude/settings.local.json"; do
  tr -d '\r' < .gitignore | grep -qxF -- "$line" || printf '%s\n' "$line" >>.gitignore
done

if [ "$new_typecheck" = yes ] && ! uv run basedpyright >/dev/null 2>&1; then
  uv run basedpyright --writebaseline >/dev/null 2>&1 || true
  added=$(add_line "$added" ".basedpyright/baseline.json (existing type errors grandfathered; only new ones fail)")
fi

if [ -f .pre-commit-config.yaml ] || [ -d .husky ]; then
  warnings=$(add_line "$warnings" "pre-commit/husky found: skipped 'lefthook install' so your hooks are not replaced.")
elif command -v lefthook >/dev/null 2>&1; then
  lefthook install >/dev/null
else
  if [ "$is_windows" -eq 1 ]; then
    warnings=$(add_line "$warnings" "lefthook not installed: git hooks inactive (winget/scoop install lefthook, then 'lefthook install').")
  else
    warnings=$(add_line "$warnings" "lefthook not installed: git hooks inactive (brew install lefthook, then 'lefthook install').")
  fi
fi

if ! just --summary 2>/dev/null | tr -d '\r' | tr ' ' '\n' | grep -qx check-fast; then
  warnings=$(add_line "$warnings" "justfile has no check-fast recipe: copy the recipes from $kit/justfile.template. Until then the git hooks do nothing and the global Stop hook falls back to auto-detected checks (configured type checkers, ruff and pytest, but not the ast-grep rules) instead of the full gate.")
fi

printf 'Tier-1 verification kit installed %s. Human-owned; delete this file to opt the repo out.\n' \
  "$(date -u +%Y-%m-%d)" >.claude/verification.lock
added=$(add_line "$added" ".claude/verification.lock")

echo
echo "Added:$added"
[ -n "$kept" ] && echo "Kept:$kept"
[ -n "$warnings" ] && echo "Needs attention:$warnings"

echo
set +e
just selftest >/dev/null 2>&1
st=$?
just check-fast >/dev/null 2>&1
cf=$?
set -e
echo "just selftest   -> exit $st"
echo "just check-fast -> exit $cf$([ "$cf" -ne 0 ] && echo '  (run it to see the failures; ask Claude to propose fixes)')"
echo
echo "Next: commit the new files (including .claude/verification.lock), then restart Claude Code in this repo."
