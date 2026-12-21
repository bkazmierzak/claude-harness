"""PreToolUse(Read|Grep|Glob) guard for the blind-reviewer agent (`F-051`, RM-3, RM-4).

Refuses reads or searches targeting ~/.claude/plan-state, $CLAUDE_PLAN_STATE_HOME,
~/.claude/verify-state, plan-state ledger/log files, or CLAUDE.md/CLAUDE.local.md
for agent_type matching `blind-reviewer`. Immediately returns 0 for non-reviewer
sessions before any filesystem resolution. Fails closed on unparseable input or
malformed tool_input. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import NoReturn

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_SHARED_DIR = os.path.join(_HOOK_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)

import _harness_platform  # noqa: E402
import _harness_state  # noqa: E402

_harness_platform.configure_stdio()

_WIN_ABS_RE = re.compile(r"^[A-Za-z]:/")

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
        ".ledger.last-sealed.json",
        ".pending-cli-tickets.json",
        ".sealed",
    }
)
FORBIDDEN_CLAUDE_MD_NAMES = frozenset({"claude.md", "claude.local.md"})
WILDCARD_CHARS = "*?[{"
TARGET_FIELDS = ("file_path", "path", "pattern", "glob")


def deny(site: str, message: str) -> NoReturn:
    """Refuse with message. site is the literal denial-site ID (DL §4.1, core/recorder/denial-sites.json)."""
    print(f"BLOCKED by verification/hooks/guard_blind_reviewer.py: {message}", file=sys.stderr)
    sys.exit(2)


def _is_abs_norm(path: str) -> bool:
    return path.startswith("/") or bool(_WIN_ABS_RE.match(path))


def _expand(raw: str, home: str, cwd: str) -> list[str]:
    norm_home = _harness_platform.msys_to_win_path(home).replace("\\", "/").rstrip("/")
    norm_cwd = _harness_platform.msys_to_win_path(cwd).replace("\\", "/").rstrip("/")
    norm = _harness_platform.msys_to_win_path(raw).replace("\\", "/")
    if norm == "~":
        expanded = norm_home or "/"
    elif norm.startswith("~/"):
        expanded = f"{norm_home}/{norm[2:]}" if norm_home else f"/{norm[2:]}"
    elif _is_abs_norm(norm):
        expanded = norm
    else:
        expanded = f"{norm_cwd}/{norm}" if norm_cwd else norm
    cands = [norm]
    if _WIN_ABS_RE.match(expanded) and not _harness_platform.IS_WINDOWS:
        cands.append(expanded)
    else:
        cands.append(os.path.normpath(expanded))
        cands.append(_harness_platform.canonical_path(expanded))
    return [_harness_platform.msys_to_win_path(c).replace("\\", "/").casefold() for c in cands]


def _forbidden_bases(home: str) -> list[str]:
    cdir = _harness_state.resolve_claude_dir(home)
    bases = [
        os.path.join(home, ".claude", "plan-state"),
        os.path.join(home, ".claude", "verify-state"),
        str(cdir / "plan-state"),
        str(cdir / "verify-state"),
    ]
    env_home = os.environ.get("CLAUDE_PLAN_STATE_HOME", "").strip()
    if env_home:
        bases.append(_harness_platform.msys_to_win_path(env_home))
    out: list[str] = []
    for base in bases:
        norm_base = _harness_platform.msys_to_win_path(base).replace("\\", "/")
        forms = [norm_base]
        if not (_WIN_ABS_RE.match(norm_base) and not _harness_platform.IS_WINDOWS):
            forms.append(os.path.normpath(norm_base))
            forms.append(_harness_platform.canonical_path(norm_base))
        for form in forms:
            cf = form.replace("\\", "/").rstrip("/").casefold()
            if cf and cf not in out:
                out.append(cf)
    return out


def _is_forbidden_claude_md_segment(seg: str, *, allow_wildcard: bool) -> bool:
    if seg in FORBIDDEN_CLAUDE_MD_NAMES:
        return True
    return bool(allow_wildcard and "claude" in seg and any(ch in seg for ch in WILDCARD_CHARS))


def check_target(
    raw: str,
    home: str,
    cwd: str,
    bases: list[str],
    *,
    is_grep_regex: bool = False,
) -> None:
    if not raw:
        return
    if "/../" in f"/{raw.replace(chr(92), '/')}/":
        deny("vf.br.dotdot_path", f"path '{raw}' contains '..'; use a normalized path.")
    variants = _expand(raw, home, cwd)
    for var in variants:
        if "/.claude/plan-state" in var or var.endswith("/.claude/plan-state"):
            deny("vf.br.plan_state", "blind-reviewer may not read plan-state files.")
        if "/.claude/verify-state" in var or var.endswith("/.claude/verify-state"):
            deny("vf.br.verify_state", "blind-reviewer may not read verify-state files.")
        for base in bases:
            if _harness_platform.is_under(var, base) or var == base or var.startswith(base + "/"):
                deny("vf.br.plan_or_verify_state", "blind-reviewer may not read plan-state or verify-state files.")
        segments = [seg for seg in var.split("/") if seg]
        if segments:
            name = segments[-1]
            if name in PROTECTED_FILE_NAMES:
                deny("vf.br.plan_state_file", f"blind-reviewer may not read plan-state file '{name}'.")
            if any(
                _is_forbidden_claude_md_segment(seg, allow_wildcard=not is_grep_regex)
                for seg in segments
            ):
                deny("vf.br.claude_md", f"blind-reviewer may not read CLAUDE.md files ('{raw}').")


def main() -> int:
    try:
        data = json.loads(sys.stdin.read())
    except ValueError:
        deny("vf.br.bad_json_input", "could not parse hook input JSON.")
    if not isinstance(data, dict):
        deny("vf.br.input_not_object", "hook input is not a JSON object.")

    # RM-3: Check agent_type FIRST before any expanduser/getcwd/realpath/_forbidden_bases.
    if not _harness_state.matches_agent_type(data.get("agent_type"), "blind-reviewer"):
        return 0

    tool_input = data.get("tool_input")
    if tool_input is None:
        return 0
    if not isinstance(tool_input, dict):
        deny("vf.br.tool_input_not_object", "tool_input is not a JSON object.")

    tool_name = data.get("tool_name")
    home = _harness_platform.resolve_home()
    cwd_raw = data.get("cwd")
    cwd = (
        _harness_platform.msys_to_win_path(cwd_raw)
        if isinstance(cwd_raw, str) and cwd_raw
        else os.getcwd()
    )
    bases = _forbidden_bases(home)
    for field in TARGET_FIELDS:
        val = tool_input.get(field)
        if val is None:
            continue
        if not isinstance(val, str):
            deny("vf.br.field_not_string", f"tool_input.{field} is not a string.")
        check_target(
            val,
            home,
            cwd,
            bases,
            is_grep_regex=(tool_name == "Grep" and field == "pattern"),
        )
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) and not isinstance(exc.code, bool) else 2
        sys.exit(0 if code == 0 else 2)
    except BaseException as exc:
        print(f"BLOCKED: internal guard error ({type(exc).__name__}: {exc})", file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if rc == 0 else 2)
