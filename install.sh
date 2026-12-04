#!/usr/bin/env bash
# install.sh - Dual-mode entrypoint for claude-harness (local checkout or pinned release tarball).
# Piped-stdin safe (curl -fsSL ... | bash -s -- ...) and written for bash 3.2 (macOS/Linux/Git Bash).
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

say() { printf '==> %s\n' "$*"; }
warn() { printf 'claude-harness install: warning: %s\n' "$*" >&2; }
die() { printf 'claude-harness install: error: %s\n' "$*" >&2; exit 2; }
refuse() { printf 'claude-harness install: refused: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Install claude-harness CLI + share payload and configure $CLAUDE_DIR non-destructively.
Supports both local checkout execution and piped remote execution:
  curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.2.0/install.sh | bash

Options:
  --check                     Read-only drift check (does not write share/bin or $CLAUDE_DIR)
  --dry-run                   Preview install without writing share/bin or $CLAUDE_DIR
  --only <modules>            Select modules: verification, plan-engine, python-hooks, none, or CSV
  --with-python-hooks         Enable opt-in python-hooks module
  --base <file>               Merge user settings.base.json beneath harness modules
  --force                     Override version gate, drop-refusal, and file conflicts
  --no-fetch                  Disallow network downloads
  --no-selftest               Compatibility no-op flag
  --ref <tag>                 Release tag/ref to download in remote mode [v0.2.0]
  --json                      Emit machine-readable JSON output
  -h, --help                  Show this help message
  -V, --version               Show version

Environment overrides:
  CLAUDE_DIR                  Target Claude config dir [$HOME/.claude]
  CLAUDE_HARNESS_SHARE_DIR    Share payload dir [$HOME/.local/share/claude-harness]
  CLAUDE_HARNESS_BIN_DIR      CLI binary dir [$HOME/.local/bin]
  CLAUDE_HARNESS_REPO         GitHub owner/repo [bkazmierzak/claude-harness]
  CLAUDE_HARNESS_REF          Default pinned release tag [v0.2.0]
  CLAUDE_HARNESS_TARBALL_URL  Override tarball URL (file:// or http(s)://)
  CLAUDE_HARNESS_TMP          Scratch parent dir [$TMPDIR or /tmp]
  GH_TOKEN / GITHUB_TOKEN     Optional Bearer token for private GitHub tarball download
EOF
}

MODE="install"
DRY_RUN=0
NO_FETCH=0
REF_ARG=""
JSON_MODE=0
FORWARD_ARGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check)
      MODE="check"
      shift ;;
    --dry-run)
      DRY_RUN=1
      shift ;;
    --no-fetch)
      NO_FETCH=1
      FORWARD_ARGS+=(--no-fetch)
      shift ;;
    --ref)
      [ "$#" -ge 2 ] || die "--ref requires a tag or ref"
      REF_ARG=$2
      shift 2 ;;
    --ref=*)
      REF_ARG=${1#*=}
      shift ;;
    --only)
      [ "$#" -ge 2 ] || die "--only requires a value"
      FORWARD_ARGS+=(--only "$2")
      shift 2 ;;
    --only=*)
      FORWARD_ARGS+=("$1")
      shift ;;
    --with-python-hooks)
      FORWARD_ARGS+=(--with-python-hooks)
      shift ;;
    --base)
      [ "$#" -ge 2 ] || die "--base requires a file path"
      FORWARD_ARGS+=(--base "$2")
      shift 2 ;;
    --base=*)
      FORWARD_ARGS+=("$1")
      shift ;;
    --force)
      FORWARD_ARGS+=(--force)
      shift ;;
    --no-selftest)
      shift ;;
    --json)
      JSON_MODE=1
      FORWARD_ARGS+=(--json)
      shift ;;
    -h | --help)
      usage
      exit 0 ;;
    -V | --version)
      printf 'claude-harness installer 0.2.0\n'
      exit 0 ;;
    *)
      die "unknown option: $1 (see --help)" ;;
  esac
done

check_python() {
  if ! command -v python3 >/dev/null 2>&1; then
    die "python3 is required but was not found on PATH (need python3 >= 3.9)"
  fi
  case "$(uname -s 2>/dev/null || echo unknown)" in
    MINGW* | MSYS* | CYGWIN*)
      case "$(command -v python3)" in
        *WindowsApps*)
          warn "python3 resolves to the Microsoft Store WindowsApps stub ($(command -v python3)); hooks run 'python3 ...' and will fail. Install Python 3 from python.org and put a real python3 shim earlier on PATH."
          ;;
      esac
      ;;
  esac
  if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
    die "python3 >= 3.9 is required (found: $(python3 --version 2>&1 || echo 'not runnable'))"
  fi
}

check_python

SCRIPT_DIR=""
_self="${BASH_SOURCE[0]:-${0:-}}"
if [ -n "$_self" ] && [ -f "$_self" ] && [ "$_self" != "/dev/stdin" ]; then
  _dir=${_self%/*}
  [ "$_dir" = "$_self" ] && _dir=.
  SCRIPT_DIR=$(cd "$_dir" 2>/dev/null && pwd -P || true)
fi

SHARE_DIR="${CLAUDE_HARNESS_SHARE_DIR:-$HOME/.local/share/claude-harness}"
SHARE_DIR="${SHARE_DIR%/}"
BIN_DIR="${CLAUDE_HARNESS_BIN_DIR:-$HOME/.local/bin}"
BIN_DIR="${BIN_DIR%/}"
TMP_PARENT="${CLAUDE_HARNESS_TMP:-${BOOTSTRAP_TMP:-${TMPDIR:-/tmp}}}"
TMP_PARENT="${TMP_PARENT%/}"

WORK=""
made_parent=0
cleanup() {
  if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
    rm -rf "$WORK"
  fi
  if [ "${made_parent:-0}" = 1 ] && [ -n "${TMP_PARENT:-}" ]; then
    rmdir "$TMP_PARENT" 2>/dev/null || true
  fi
}
trap cleanup EXIT

REF="${REF_ARG:-${CLAUDE_HARNESS_REF:-v0.2.0}}"
SRC_ROOT=""
SRC_REF="local"

if [ -n "$SCRIPT_DIR" ] \
  && [ -f "$SCRIPT_DIR/core/merge.py" ] \
  && [ -f "$SCRIPT_DIR/bin/claude-harness" ] \
  && [ -z "${CLAUDE_HARNESS_TARBALL_URL:-}" ] \
  && [ -z "$REF_ARG" ]; then
  SRC_ROOT="$SCRIPT_DIR"
  SRC_REF="local"
else
  if [ "$NO_FETCH" = 1 ]; then
    if [ -f "$SHARE_DIR/core/merge.py" ] && [ -f "$SHARE_DIR/bin/claude-harness" ]; then
      SRC_ROOT="$SHARE_DIR"
      if [ -f "$SHARE_DIR/.harness-ref" ]; then
        IFS= read -r SRC_REF <"$SHARE_DIR/.harness-ref" || SRC_REF="local"
      fi
    else
      refuse "--no-fetch set and no local checkout or installed claude-harness found"
    fi
  else
    command -v curl >/dev/null 2>&1 || die "curl is required for remote installation"
    command -v tar >/dev/null 2>&1 || die "tar is required for remote installation"
    if [ ! -d "$TMP_PARENT" ]; then
      mkdir -p "$TMP_PARENT"
      made_parent=1
    fi
    WORK=$(mktemp -d "${TMP_PARENT}/claude-harness-install.XXXXXX")
    REPO="${CLAUDE_HARNESS_REPO:-bkazmierzak/claude-harness}"
    TARBALL_URL="${CLAUDE_HARNESS_TARBALL_URL:-https://api.github.com/repos/${REPO}/tarball/${REF}}"
    TGZ="$WORK/harness.tar.gz"
    TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
    if [ -n "$TOKEN" ]; then
      curl -fsSL -H "Authorization: Bearer ${TOKEN}" -H "Accept: application/vnd.github+json" -o "$TGZ" "$TARBALL_URL" \
        || refuse "failed to download release tarball from $TARBALL_URL"
    else
      curl -fsSL -o "$TGZ" "$TARBALL_URL" \
        || refuse "failed to download release tarball from $TARBALL_URL"
    fi
    mkdir -p "$WORK/extract"
    tar -xzf "$TGZ" -C "$WORK/extract" || refuse "failed to extract tarball"
    if [ -f "$WORK/extract/core/merge.py" ]; then
      SRC_ROOT="$WORK/extract"
    else
      for cand in "$WORK/extract"/*; do
        if [ -d "$cand" ] && [ -f "$cand/core/merge.py" ]; then
          SRC_ROOT="$cand"
          break
        fi
      done
    fi
    [ -n "$SRC_ROOT" ] || refuse "downloaded tarball missing core/merge.py"
    [ -f "$SRC_ROOT/core/protected-paths.json" ] || refuse "downloaded tarball missing core/protected-paths.json"
    [ -f "$SRC_ROOT/bin/claude-harness" ] || refuse "downloaded tarball missing bin/claude-harness"
    [ -d "$SRC_ROOT/modules" ] || refuse "downloaded tarball missing modules/"
    SRC_REF="$REF"
  fi
fi

# Read-only --check or --dry-run must NOT mutate $SHARE_DIR or $BIN_DIR.
if [ "$MODE" = "check" ] || [ "$DRY_RUN" = 1 ]; then
  SUBCMD="install"
  if [ "$MODE" = "check" ]; then
    SUBCMD="check"
  elif [ "$DRY_RUN" = 1 ]; then
    FORWARD_ARGS+=(--dry-run)
  fi
  CLAUDE_HARNESS_SHARE_DIR="$SRC_ROOT" \
  CLAUDE_HARNESS_BIN_DIR="$BIN_DIR" \
    bash "$SRC_ROOT/bin/claude-harness" "$SUBCMD" ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}
  exit $?
fi

# Install share payload and CLI binary atomically.
SHARE_PARENT="${SHARE_DIR%/*}"
mkdir -p "$SHARE_PARENT" "$BIN_DIR"
NEW_SHARE="${SHARE_DIR}.new.$$"
BAK_SHARE="${SHARE_DIR}.bak.$$"
rm -rf "$NEW_SHARE" "$BAK_SHARE"
mkdir -p "$NEW_SHARE"

python3 - "$SRC_ROOT" "$NEW_SHARE" <<'EOF'
import os, shutil, sys
src, dst = sys.argv[1:3]
ignore = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".DS_Store", ".venv", ".ruff_cache", ".pytest_cache", ".verify-tmp")
for item in ("core", "modules", "bin"):
    s = os.path.join(src, item)
    if os.path.isdir(s):
        shutil.copytree(s, os.path.join(dst, item), symlinks=True, ignore=ignore, dirs_exist_ok=True)
for f in ("LICENSE", "pyproject.toml", "README.md", "SECURITY.md", "CHANGELOG.md", "VERSION"):
    s = os.path.join(src, f)
    if os.path.isfile(s):
        shutil.copy2(s, os.path.join(dst, f))
EOF
printf '%s\n' "$SRC_REF" >"$NEW_SHARE/.harness-ref"

if [ -e "$SHARE_DIR" ]; then
  mv "$SHARE_DIR" "$BAK_SHARE"
fi
if mv "$NEW_SHARE" "$SHARE_DIR"; then
  rm -rf "$BAK_SHARE"
else
  if [ -e "$BAK_SHARE" ]; then
    mv "$BAK_SHARE" "$SHARE_DIR"
  fi
  rm -rf "$NEW_SHARE"
  refuse "failed to install share directory $SHARE_DIR"
fi

cp "$SHARE_DIR/bin/claude-harness" "$BIN_DIR/.claude-harness.new.$$"
chmod 0755 "$BIN_DIR/.claude-harness.new.$$"
mv -f "$BIN_DIR/.claude-harness.new.$$" "$BIN_DIR/claude-harness"

CLAUDE_HARNESS_SHARE_DIR="$SHARE_DIR" \
CLAUDE_HARNESS_BIN_DIR="$BIN_DIR" \
  "$BIN_DIR/claude-harness" install ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}

if [ "$JSON_MODE" = 0 ]; then
  case ":${PATH:-}:" in
    *":${BIN_DIR}:"*) ;;
    *)
      say "Add $BIN_DIR to your PATH:"
      echo "  export PATH=\"$BIN_DIR:\$PATH\""
      ;;
  esac
fi
