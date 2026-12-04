"""PreToolUse(Read|Grep|Glob) guard for the blind-reviewer agent (`F-051`).

Refuses reads or searches targeting ~/.claude/plan-state, $CLAUDE_PLAN_STATE_HOME, or
plan-state ledger/log files so a clean-room reviewer only inspects the diff and repo code.
Fails closed on unparseable input or malformed tool_input. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import json
import os
import sys
from typing import NoReturn

PROTECTED_FILE_NAMES = frozenset(
    {
        "plan-ledger.json",
        "decisions-adr.jsonl",
        "prompts.jsonl",
        "progress-log.jsonl",
        ".ledger-digest",
        ".ledger.last-good.json",
        ".needs-reanchor",
        ".gate-retries.json",
    }
)


def deny(message: str) -> NoReturn:
    print(f"BLOCKED by ~/.claude/hooks/guard_blind_reviewer.py: {message}", file=sys.stderr)
    sys.exit(2)


def _expand(raw: str, home: str, cwd: str) -> list[str]:
    norm = raw.replace("\\", "/")
    if norm == "~":
        expanded = home
    elif norm.startswith("~/"):
        expanded = os.path.join(home, norm[2:])
    elif os.path.isabs(norm):
        expanded = norm
    else:
        expanded = os.path.join(cwd, norm)
    cands = [norm, os.path.normpath(expanded), os.path.realpath(expanded)]
    return [c.replace("\\", "/").casefold() for c in cands]


def _forbidden_bases(home: str) -> list[str]:
    bases = [os.path.join(home, ".claude", "plan-state")]
    env_home = os.environ.get("CLAUDE_PLAN_STATE_HOME", "").strip()
    if env_home:
        bases.append(env_home)
    out: list[str] = []
    for base in bases:
        for form in (os.path.normpath(base), os.path.realpath(base)):
            cf = form.replace("\\", "/").rstrip("/").casefold()
            if cf and cf not in out:
                out.append(cf)
    return out


def check_target(raw: str, home: str, cwd: str, bases: list[str]) -> None:
    if not raw:
        return
    if "/../" in f"/{raw.replace(chr(92), '/')}/":
        deny(f"path '{raw}' contains '..'; use a normalized path.")
    variants = _expand(raw, home, cwd)
    for var in variants:
        if "/.claude/plan-state" in var or var.endswith("/.claude/plan-state"):
            deny("blind-reviewer may not read plan-state files.")
        for base in bases:
            if var == base or var.startswith(base + "/"):
                deny("blind-reviewer may not read plan-state files.")
        name = var.rsplit("/", 1)[-1]
        if name in PROTECTED_FILE_NAMES:
            deny(f"blind-reviewer may not read plan-state file '{name}'.")


def main() -> int:
    try:
        data = json.loads(sys.stdin.read())
    except ValueError:
        deny("could not parse hook input JSON.")
    if not isinstance(data, dict):
        deny("hook input is not a JSON object.")
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        return 0
    home = os.path.expanduser("~")
    cwd_raw = data.get("cwd")
    cwd = cwd_raw if isinstance(cwd_raw, str) and cwd_raw else os.getcwd()
    bases = _forbidden_bases(home)
    for field in ("file_path", "path", "pattern"):
        val = tool_input.get(field)
        if val is None:
            continue
        if not isinstance(val, str):
            deny(f"tool_input.{field} is not a string.")
        check_target(val, home, cwd, bases)
    return 0


if __name__ == "__main__":
    sys.exit(main())
