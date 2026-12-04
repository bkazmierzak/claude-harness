"""Global PreToolUse(Edit|Write|MultiEdit|NotebookEdit) guard. Exit 2 blocks the write.

Everywhere:      secrets (.env, .env.*, .envrc, secrets/), anything inside .git/, Claude settings
                 files, ~/.claude/hooks/ and this setup's global agent and skills (matched
                 case-insensitively for APFS/Windows safety).
Opted-in repos   (a committed .claude/verification.lock at $CLAUDE_PROJECT_DIR): also the repo's
                 verification files.
PROTECTED_TEST_GLOBS='tests/*:...' (exported before starting claude): locks matching files.

Paths with '..' are refused and symlinks are resolved, so neither can smuggle a write into a
protected path. Unparseable input fails closed. Python 3.9+, stdlib only.
"""

from __future__ import annotations

import fnmatch
import json
import os
import sys
from pathlib import Path
from typing import NoReturn

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import _verify_state  # noqa: E402

OWNED = "is verification infrastructure and is human-owned; ask the user to change it."
OPTIN_FILES = {
    "justfile",
    "lefthook.yml",
    "sgconfig.yml",
    "ruff.toml",
    "pyrightconfig.json",
    "pytest.ini",
    "scripts/blind-diff-review.sh",
    "scripts/verify-selftest.sh",
    ".claude/verification.lock",
}
OPTIN_DIRS = ("rules/", "scripts/hooks/", ".claude/agents/", ".claude/skills/", ".basedpyright/")
HOME_PROTECTED = (
    ".claude/hooks",
    ".claude/verify-state",
    ".claude/plan-state",
    ".claude/.claude-harness-manifest.json",
    ".claude/agents/blind-reviewer.md",
    ".claude/skills/run-verify-gate",
    ".claude/skills/verify-bootstrap",
    ".claude/verification-kit",
    ".local/share/claude-harness",
    ".local/bin/claude-harness",
)
OPTIN_FILES_CF = frozenset(p.casefold() for p in OPTIN_FILES)
OPTIN_DIRS_CF = tuple(p.casefold() for p in OPTIN_DIRS)


def _expand_home_tilde(path: str, home: str) -> str:
    if path == "~":
        return home.rstrip("/") or "/"
    if path.startswith("~/"):
        return (home.rstrip("/") or "") + "/" + path[2:]
    return path


def deny(message: str) -> NoReturn:
    print(f"BLOCKED by ~/.claude/hooks/guard_files.py: {message}", file=sys.stderr)
    sys.exit(2)


def read_input() -> tuple[str, str]:
    try:
        data = json.loads(sys.stdin.read())
    except ValueError:
        deny("could not parse the hook input as JSON; refusing an unchecked write.")
    if not isinstance(data, dict):
        deny("hook input is not a JSON object; refusing an unchecked write.")
    session_id = data.get("session_id")
    sid = session_id if isinstance(session_id, str) else ""
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        return "", sid
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not isinstance(path, str):
        deny("the target path is not a string; refusing an unchecked write.")
    return path, sid


def relative_to(path: str, root: str) -> str | None:
    root = root.rstrip("/")
    path_cf = path.casefold()
    root_cf = root.casefold()
    if path_cf == root_cf:
        return ""
    if path_cf.startswith(root_cf + "/"):
        return path[len(root) + 1 :]
    return None


def check(path: str, root: str, home: str, opted: bool) -> None:
    p = _expand_home_tilde(path.replace("\\", "/"), home)
    if "/../" in f"/{p}/":
        deny(f"'{path}' contains '..'. Use a normalized path.")
    rel = relative_to(p, root)
    if rel is None and not p.startswith("/"):
        rel = p
    if rel is not None:
        while rel.startswith("./"):
            rel = rel[2:]
    shown = rel if rel is not None else p
    anywhere = "/" + (rel if rel is not None else p.lstrip("/"))
    name = anywhere.rsplit("/", 1)[-1]
    anywhere_cf = anywhere.casefold()
    name_cf = name.casefold()
    rel_cf = rel.casefold() if rel is not None else None

    if name_cf in (".env", ".envrc") or name_cf.startswith(".env."):
        deny(f"{shown} is a secrets file; agents may not write it.")
    if "/secrets/" in anywhere_cf:
        deny(f"{shown} is under secrets/; agents may not write it.")
    if "/.git/" in anywhere_cf + "/":
        deny(f"{shown} is inside .git/. Use git commands instead of editing git internals.")
    if anywhere_cf.endswith(("/.claude/settings.json", "/.claude/settings.local.json")):
        deny(f"{shown} is a Claude Code settings file and is human-owned.")
    home_clean = home.rstrip("/")
    home_rel = relative_to(p, home_clean)
    if home_rel is not None:
        for prot in HOME_PROTECTED:
            if relative_to(home_rel, prot) is not None:
                deny(f"{shown} {OWNED}")
    plan_state_env = os.environ.get("CLAUDE_PLAN_STATE_HOME", "")
    if plan_state_env:
        psh_exp = _expand_home_tilde(plan_state_env.replace("\\", "/"), home_clean)
        for psh_base in (os.path.abspath(psh_exp), os.path.realpath(psh_exp)):
            if relative_to(p, psh_base) is not None:
                deny(f"{shown} is plan-engine state and may only be modified via ledger-cli.py.")

    if rel_cf is None:
        return
    if opted and (rel_cf in OPTIN_FILES_CF or rel_cf.startswith(OPTIN_DIRS_CF)):
        deny(f"{rel} {OWNED}")
    for pattern in filter(None, os.environ.get("PROTECTED_TEST_GLOBS", "").split(":")):
        if fnmatch.fnmatchcase(rel_cf, pattern.casefold()):
            deny(
                f"{rel} is locked (PROTECTED_TEST_GLOBS={os.environ['PROTECTED_TEST_GLOBS']}). "
                "Fix the code under test, not the test."
            )


def main() -> int:
    path, session_id = read_input()
    if not path:
        return 0
    root = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    home = os.path.expanduser("~")
    opted = (Path(root) / ".claude" / "verification.lock").is_file()
    check(path, root, home, opted)

    # Re-check the symlink-resolved target (or its resolved parent for a new file).
    expanded = os.path.expanduser(path)
    absolute = expanded if os.path.isabs(expanded) else os.path.join(root, expanded)
    real_root = os.path.realpath(root)
    real_home = os.path.realpath(home)
    if os.path.lexists(absolute):
        check(os.path.realpath(absolute), real_root, real_home, opted)
    elif os.path.isdir(os.path.dirname(absolute)):
        parent = os.path.realpath(os.path.dirname(absolute))
        check(os.path.join(parent, os.path.basename(absolute)), real_root, real_home, opted)
    if session_id:
        _verify_state.ensure_baseline_fast(root, home, session_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
