#!/usr/bin/env bash
# install.sh - Non-mutating, pipe-safe CLI installer for claude-harness v0.3.3.
# Installs slim CLI (~/.local/bin/claude-harness) + share payload (~/.local/share/claude-harness).
# Never mutates $CLAUDE_DIR unless --migrate is explicitly passed.
# Written for bash 3.2 (macOS /bin/bash), Linux bash, and Windows Git Bash (MINGW/MSYS).
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

say() { printf '==> %s\n' "$*"; }
warn() { printf 'claude-harness install: warning: %s\n' "$*" >&2; }
die() { printf 'claude-harness install: error: %s\n' "$*" >&2; exit 2; }
refuse() { printf 'claude-harness install: refused: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Install the slim claude-harness CLI + share payload (including verification-kit templates).
Safe for non-interactive piped execution and NEVER mutates $CLAUDE_DIR by default:
  curl -fsSL https://raw.githubusercontent.com/bkazmierzak/claude-harness/v0.3.3/install.sh | bash

Options:
  --migrate                   Run 'claude-harness migrate' after installing CLI to clean legacy v0.2.0
  --dry-run                   Preview installation without writing share/bin or $CLAUDE_DIR
  --no-fetch                  Disallow network downloads (uses local checkout or installed share dir)
  --ref <tag>                 Release tag/ref to download in remote mode [v0.3.3]
  --force                     Forward --force to migrate (when --migrate is set)
  --json                      Emit machine-readable JSON output
  -h, --help                  Show this help message
  -V, --version               Show version

Environment overrides:
  CLAUDE_DIR                  Target Claude config dir [$HOME/.claude]
  CLAUDE_HARNESS_SHARE_DIR    Share payload dir [$HOME/.local/share/claude-harness]
  CLAUDE_HARNESS_BIN_DIR      CLI binary dir [$HOME/.local/bin]
  CLAUDE_HARNESS_REPO         GitHub owner/repo [bkazmierzak/claude-harness]
  CLAUDE_HARNESS_REF          Default pinned release tag [v0.3.3]
  CLAUDE_HARNESS_TARBALL_URL  Override tarball URL (file:// or http(s)://)
  CLAUDE_HARNESS_TMP          Scratch parent dir [$TMPDIR or /tmp]
  GH_TOKEN / GITHUB_TOKEN     Optional Bearer token for private GitHub tarball download
EOF
}

MIGRATE=0
DRY_RUN=0
NO_FETCH=0
REF_ARG=""
FORCE=0
JSON_MODE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --migrate)
      MIGRATE=1
      shift ;;
    --dry-run)
      DRY_RUN=1
      shift ;;
    --no-fetch)
      NO_FETCH=1
      shift ;;
    --ref)
      [ "$#" -ge 2 ] || die "--ref requires a tag or ref"
      REF_ARG=$2
      shift 2 ;;
    --ref=*)
      REF_ARG=${1#*=}
      shift ;;
    --force)
      FORCE=1
      shift ;;
    --json)
      JSON_MODE=1
      shift ;;
    -h | --help)
      usage
      exit 0 ;;
    -V | --version)
      printf 'claude-harness installer 0.3.3\n'
      exit 0 ;;
    *)
      die "unknown option: $1 (see --help)" ;;
  esac
done

PYTHON_CMD=()
resolve_python() {
  PYTHON_CMD=()
  local cand=""
  local saw_windowsapps=0
  local bad_py3_ver=""

  cand=$(command -v python3 2>/dev/null || true)
  if [ -n "$cand" ]; then
    case "$cand" in
      *WindowsApps* | *windowsapps*)
        saw_windowsapps=1
        ;;
      *)
        if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
          PYTHON_CMD=("$cand")
          return 0
        fi
        bad_py3_ver=$("$cand" --version 2>&1 || echo "not runnable")
        bad_py3_ver=${bad_py3_ver%$'\r'}
        ;;
    esac
  fi

  cand=$(command -v python 2>/dev/null || true)
  if [ -n "$cand" ]; then
    case "$cand" in
      *WindowsApps* | *windowsapps*)
        saw_windowsapps=1
        ;;
      *)
        if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
          PYTHON_CMD=("$cand")
          return 0
        fi
        ;;
    esac
  fi

  cand=$(command -v py 2>/dev/null || true)
  if [ -n "$cand" ]; then
    if "$cand" -3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      PYTHON_CMD=("$cand" -3)
      return 0
    fi
  fi

  if [ -n "$bad_py3_ver" ]; then
    die "python3 >= 3.9 is required (found: $bad_py3_ver)"
  fi
  if [ "$saw_windowsapps" = 1 ]; then
    die "python3/python resolved only to the Microsoft Store WindowsApps stub and no Python >= 3.9 fallback (python or py -3) was found on PATH"
  fi
  die "python >= 3.9 is required (tried python3, python, py -3)"
}

resolve_python

SCRIPT_DIR=""
_self="${BASH_SOURCE[0]:-${0:-}}"
_self="${_self//\\//}"
if [ -n "$_self" ] && [ -f "$_self" ] && [ "$_self" != "/dev/stdin" ]; then
  _dir=${_self%/*}
  [ "$_dir" = "$_self" ] && _dir=.
  SCRIPT_DIR=$(cd "$_dir" 2>/dev/null && pwd -P || true)
fi

SHARE_DIR="${CLAUDE_HARNESS_SHARE_DIR:-$HOME/.local/share/claude-harness}"
SHARE_DIR="${SHARE_DIR//\\//}"
SHARE_DIR="${SHARE_DIR%/}"
BIN_DIR="${CLAUDE_HARNESS_BIN_DIR:-$HOME/.local/bin}"
BIN_DIR="${BIN_DIR//\\//}"
BIN_DIR="${BIN_DIR%/}"
TMP_PARENT="${CLAUDE_HARNESS_TMP:-${BOOTSTRAP_TMP:-${TMPDIR:-${TEMP:-${TMP:-/tmp}}}}}"
TMP_PARENT="${TMP_PARENT//\\//}"
if command -v cygpath >/dev/null 2>&1; then
  case "$TMP_PARENT" in
    [A-Za-z]:/*) TMP_PARENT=$(cygpath -u "$TMP_PARENT" 2>/dev/null || printf '%s' "$TMP_PARENT") ;;
  esac
fi
TMP_PARENT="${TMP_PARENT%/}"
CLAUDE_DIR="${CLAUDE_DIR:-${CLAUDE_CONFIG_DIR:-$HOME/.claude}}"
CLAUDE_DIR="${CLAUDE_DIR//\\//}"
CLAUDE_DIR="${CLAUDE_DIR%/}"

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

REF="${REF_ARG:-${CLAUDE_HARNESS_REF:-v0.3.3}}"
SRC_ROOT=""
SRC_REF="local"

if [ -n "$SCRIPT_DIR" ] \
  && [ -f "$SCRIPT_DIR/core/harden.py" ] \
  && [ -f "$SCRIPT_DIR/bin/claude-harness" ] \
  && [ -z "${CLAUDE_HARNESS_TARBALL_URL:-}" ] \
  && [ -z "$REF_ARG" ]; then
  SRC_ROOT="$SCRIPT_DIR"
  SRC_REF="local"
else
  if [ "$NO_FETCH" = 1 ]; then
    if [ -f "$SHARE_DIR/core/harden.py" ] && [ -f "$SHARE_DIR/bin/claude-harness" ]; then
      SRC_ROOT="$SHARE_DIR"
      if [ -f "$SHARE_DIR/.harness-ref" ]; then
        IFS= read -r SRC_REF <"$SHARE_DIR/.harness-ref" || SRC_REF="local"
        SRC_REF=${SRC_REF%$'\r'}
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
    tar -xz -C "$WORK/extract" <"$TGZ" || refuse "failed to extract tarball"
    if [ -f "$WORK/extract/core/harden.py" ]; then
      SRC_ROOT="$WORK/extract"
    else
      for cand in "$WORK/extract"/*; do
        if [ -d "$cand" ] && [ -f "$cand/core/harden.py" ]; then
          SRC_ROOT="$cand"
          break
        fi
      done
    fi
    [ -n "$SRC_ROOT" ] || refuse "downloaded tarball missing core/harden.py"
    [ -f "$SRC_ROOT/core/protected-paths.json" ] || refuse "downloaded tarball missing core/protected-paths.json"
    [ -f "$SRC_ROOT/core/hardening-profile.json" ] || refuse "downloaded tarball missing core/hardening-profile.json"
    [ -f "$SRC_ROOT/core/runtime/_harness_state.py" ] || refuse "downloaded tarball missing core/runtime/_harness_state.py"
    [ -f "$SRC_ROOT/core/runtime/_harness_platform.py" ] || refuse "downloaded tarball missing core/runtime/_harness_platform.py"
    [ -f "$SRC_ROOT/bin/claude-harness" ] || refuse "downloaded tarball missing bin/claude-harness"
    SRC_REF="$REF"
  fi
fi

detect_legacy() {
  local share_path=$1
  local out
  out=$("${PYTHON_CMD[@]}" -X utf8 - "$share_path" "$CLAUDE_DIR" <<'EOF'
import json, os, sys
share_path, claude_dir = sys.argv[1:3]
rt_dir = os.path.join(share_path, "core", "runtime")
if rt_dir not in sys.path:
    sys.path.insert(0, rt_dir)
import _harness_state
findings = _harness_state.detect_legacy_v2(claude_dir)
print(json.dumps(findings))
EOF
  )
  printf '%s\n' "${out%$'\r'}"
}

if [ "$DRY_RUN" = 1 ]; then
  LEGACY_JSON=$(detect_legacy "$SRC_ROOT")
  if [ "$JSON_MODE" = 1 ]; then
    "${PYTHON_CMD[@]}" -X utf8 - "$BIN_DIR/claude-harness" "$SHARE_DIR" "$SRC_REF" "$CLAUDE_DIR" "$MIGRATE" "$LEGACY_JSON" <<'EOF'
import json, sys
bin_p, share_p, ref, cdir, mig, leg = sys.argv[1:7]
print(json.dumps({
    "status": "ok",
    "action": "install_cli",
    "dry_run": True,
    "bin_path": bin_p,
    "share_dir": share_p,
    "ref": ref,
    "claude_dir": cdir,
    "migrate": mig == "1",
    "legacy_findings": json.loads(leg),
}, indent=2))
EOF
  else
    say "[dry-run] would install CLI -> $BIN_DIR/claude-harness"
    say "[dry-run] would install share payload -> $SHARE_DIR (ref: $SRC_REF)"
    if [ "$MIGRATE" = 1 ]; then
      say "[dry-run] would run: claude-harness migrate"
    fi
  fi
  exit 0
fi

# Install share payload and slim CLI atomically (never mutating $CLAUDE_DIR).
SHARE_DIR_NORM="${SHARE_DIR//\\//}"
SHARE_PARENT="${SHARE_DIR_NORM%/*}"
[ "$SHARE_PARENT" = "$SHARE_DIR_NORM" ] && SHARE_PARENT="."
mkdir -p "$SHARE_PARENT" "$BIN_DIR"
NEW_SHARE="${SHARE_DIR}.new.$$"
BAK_SHARE="${SHARE_DIR}.bak.$$"
rm -rf "$NEW_SHARE" "$BAK_SHARE"
mkdir -p "$NEW_SHARE"

"${PYTHON_CMD[@]}" -X utf8 - "$SRC_ROOT" "$NEW_SHARE" <<'EOF'
import os, shutil, sys
src, dst = sys.argv[1:3]
ignore = shutil.ignore_patterns(
    ".git", "__pycache__", "*.pyc", ".DS_Store", ".venv", ".ruff_cache", ".pytest_cache", ".verify-tmp"
)
for item in ("core", "bin"):
    s = os.path.join(src, item)
    if os.path.isdir(s):
        shutil.copytree(s, os.path.join(dst, item), symlinks=False, ignore=ignore, dirs_exist_ok=True)

plugin_kit = os.path.join(src, "plugins", "verification", "kit")
fallback_kit = os.path.join(src, "kit")
if os.path.isdir(plugin_kit):
    shutil.copytree(plugin_kit, os.path.join(dst, "kit"), symlinks=False, ignore=ignore, dirs_exist_ok=True)
elif os.path.isdir(fallback_kit):
    shutil.copytree(fallback_kit, os.path.join(dst, "kit"), symlinks=False, ignore=ignore, dirs_exist_ok=True)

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

LEGACY_JSON=$(detect_legacy "$SHARE_DIR")
MIGRATE_OUT=""
if [ "$MIGRATE" = 1 ]; then
  mig_args=()
  [ "$FORCE" = 1 ] && mig_args+=(--force)
  if [ "$JSON_MODE" = 1 ]; then
    mig_args+=(--json)
  fi
  mig_rc=0
  MIGRATE_OUT=$(
    CLAUDE_HARNESS_SHARE_DIR="$SHARE_DIR" \
    CLAUDE_HARNESS_BIN_DIR="$BIN_DIR" \
      "$BIN_DIR/claude-harness" migrate ${mig_args[@]+"${mig_args[@]}"}
  ) || mig_rc=$?
  if [ "$mig_rc" -ne 0 ]; then
    [ -n "$MIGRATE_OUT" ] && printf '%s\n' "$MIGRATE_OUT"
    exit "$mig_rc"
  fi
fi

if [ "$JSON_MODE" = 1 ]; then
  "${PYTHON_CMD[@]}" -X utf8 - "$BIN_DIR/claude-harness" "$SHARE_DIR" "$SRC_REF" "$CLAUDE_DIR" "$MIGRATE" "$LEGACY_JSON" "$MIGRATE_OUT" <<'EOF'
import json, sys
bin_p, share_p, ref, cdir, mig, leg, mig_out = sys.argv[1:8]
payload = {
    "status": "ok",
    "action": "install_cli",
    "dry_run": False,
    "bin_path": bin_p,
    "share_dir": share_p,
    "ref": ref,
    "claude_dir": cdir,
    "legacy_findings": json.loads(leg),
    "migrated": mig == "1",
}
if mig == "1" and mig_out:
    try:
        payload["migrate_result"] = json.loads(mig_out)
    except ValueError:
        payload["migrate_result"] = mig_out
print(json.dumps(payload, indent=2))
EOF
  exit 0
fi

say "installed claude-harness CLI -> $BIN_DIR/claude-harness (share: $SHARE_DIR, ref: $SRC_REF)"
if [ "$MIGRATE" = 1 ] && [ -n "$MIGRATE_OUT" ]; then
  printf '%s\n' "$MIGRATE_OUT"
fi

HAS_LEGACY=$("${PYTHON_CMD[@]}" -X utf8 -c 'import json,sys; print("1" if json.loads(sys.argv[1]) else "0")' "$LEGACY_JSON")
HAS_LEGACY=${HAS_LEGACY%$'\r'}
_harden_hint="claude-harness harden"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW* | MSYS* | CYGWIN*)
    _harden_hint="claude-harness harden --allow-uncontained-windows"
    ;;
esac
if [ "$MIGRATE" = 0 ] && [ "$HAS_LEGACY" = 1 ]; then
  echo
  say "Legacy v0.2.0 claude-harness artifacts detected in $CLAUDE_DIR:"
  "${PYTHON_CMD[@]}" -X utf8 -c 'import json,sys; [print(f"  - {x}") for x in json.loads(sys.argv[1])]' "$LEGACY_JSON"
  echo
  echo "Next steps (upgrade to v0.3.3):"
  echo "  1. claude-harness migrate"
  echo "  2. claude plugin marketplace add bkazmierzak/claude-harness"
  echo "  3. claude plugin install verification@claude-harness plan-engine@claude-harness"
  echo "  4. $_harden_hint"
else
  echo
  echo "Next steps:"
  echo "  1. claude plugin marketplace add bkazmierzak/claude-harness"
  echo "  2. claude plugin install verification@claude-harness plan-engine@claude-harness"
  echo "  3. $_harden_hint"
fi

case ":${PATH:-}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo
    say "Add $BIN_DIR to your PATH:"
    echo "  export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac
