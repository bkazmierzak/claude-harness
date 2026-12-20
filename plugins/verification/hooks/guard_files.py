"""Global PreToolUse(Edit|Write|MultiEdit|NotebookEdit) guard. Exit 2 blocks the write.

Everywhere:      secrets (.env, .env.*, .envrc, secrets/), anything inside .git/, Claude settings
                 files, Schema 3 plugin cache/registries/hardening metadata, dynamic plugin roots,
                 ~/.claude/verify-state, ~/.claude/plan-state, and legacy harness paths (matched
                 case-insensitively for APFS/Windows safety). Keeps ~/.claude/plugins/data/** writable.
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
import re
import sys
from pathlib import Path
from typing import NoReturn

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_SHARED_DIR = os.path.join(_HOOK_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import _harness_contain  # noqa: E402
import _harness_platform  # noqa: E402
import _verify_state  # noqa: E402

_harness_platform.configure_stdio()

_WIN_ABS_RE = re.compile(r"^[A-Za-z]:/")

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
LEGACY_HOME_PROTECTED = (
    ".claude/hooks",
    ".claude/plan-state",
    ".claude/.claude-harness-manifest.json",
    ".claude/agents/blind-reviewer.md",
    ".claude/skills/run-verify-gate",
    ".claude/skills/verify-bootstrap",
    ".claude/verification-kit",
)
HOME_PROTECTED = tuple(dict.fromkeys((*_harness_contain.HOME_PROTECTED_REL, *LEGACY_HOME_PROTECTED)))
CLAUDE_DIR_PROTECTED_REL = (
    "CLAUDE.md",
    "settings.json",
    "settings.local.json",
    "verify-state",
    "plan-state",
    "plugins/cache",
    "plugins/installed_plugins.json",
    "plugins/known_marketplaces.json",
    ".claude-harness-hardening.json",
    ".claude-harness-manifest.json",
    "hooks",
    "agents/blind-reviewer.md",
    "skills/run-verify-gate",
    "skills/verify-bootstrap",
    "verification-kit",
)
OPTIN_FILES_CF = frozenset(p.casefold() for p in OPTIN_FILES)
OPTIN_DIRS_CF = tuple(p.casefold() for p in OPTIN_DIRS)


def _is_abs_norm(path: str) -> bool:
    return path.startswith("/") or bool(_WIN_ABS_RE.match(path))


def _expand_home_tilde(path: str, home: str) -> str:
    norm_home = home.replace("\\", "/").rstrip("/") or "/"
    if path == "~":
        return norm_home
    if path.startswith("~/"):
        return ("" if norm_home == "/" else norm_home) + "/" + path[2:]
    return path


def deny(site: str, message: str) -> NoReturn:
    """Refuse with message. site is the literal denial-site ID (DL §4.1, core/recorder/denial-sites.json)."""
    print(f"BLOCKED by verification/hooks/guard_files.py: {message}", file=sys.stderr)
    sys.exit(2)


def read_input() -> tuple[str, str]:
    try:
        data = json.loads(sys.stdin.read())
    except ValueError:
        deny("vf.gf.bad_json_input", "could not parse the hook input as JSON; refusing an unchecked write.")
    if not isinstance(data, dict):
        deny("vf.gf.input_not_object", "hook input is not a JSON object; refusing an unchecked write.")
    session_id = data.get("session_id")
    sid = session_id if isinstance(session_id, str) else ""
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        return "", sid
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not isinstance(path, str):
        deny("vf.gf.path_not_string", "the target path is not a string; refusing an unchecked write.")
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


def _protected_plugin_roots(home: str) -> list[str]:
    roots = _harness_contain.plugin_root_paths(__file__, home=home)
    out: list[str] = []
    seen: set[str] = set()
    for r in roots:
        norm = _harness_platform.msys_to_win_path(r).replace("\\", "/").rstrip("/")
        if norm and norm.casefold() not in seen:
            seen.add(norm.casefold())
            out.append(norm)
    return out


def check(path: str, root: str, home: str, opted: bool) -> None:
    norm_home = _harness_platform.msys_to_win_path(home).replace("\\", "/").rstrip("/")
    norm_root = _harness_platform.msys_to_win_path(root).replace("\\", "/").rstrip("/")
    p = _expand_home_tilde(
        _harness_platform.msys_to_win_path(path).replace("\\", "/"),
        norm_home,
    )
    if "/../" in f"/{p}/":
        deny("vf.gf.dotdot_path", f"'{path}' contains '..'. Use a normalized path.")
    rel = relative_to(p, norm_root)
    if rel is None and not _is_abs_norm(p):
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
        deny("vf.gf.secrets_file", f"{shown} is a secrets file; agents may not write it.")
    if "/secrets/" in anywhere_cf:
        deny("vf.gf.secrets_dir", f"{shown} is under secrets/; agents may not write it.")
    if "/.git/" in anywhere_cf + "/":
        deny("vf.gf.git_internals", f"{shown} is inside .git/. Use git commands instead of editing git internals.")
    if anywhere_cf.endswith(("/.claude/settings.json", "/.claude/settings.local.json")):
        deny("vf.gf.claude_settings", f"{shown} is a Claude Code settings file and is human-owned.")
    home_clean = norm_home
    home_rel = relative_to(p, home_clean)
    if home_rel is not None:
        for prot in HOME_PROTECTED:
            if relative_to(home_rel, prot) is not None:
                deny("vf.gf.home_owned", f"{shown} {OWNED}")

    cdir = _harness_contain._resolve_claude_dir(home_clean)
    cdir_clean = _harness_platform.msys_to_win_path(str(cdir)).replace("\\", "/").rstrip("/")
    cdir_rel = relative_to(p, cdir_clean)
    if cdir_rel is not None:
        for prot in CLAUDE_DIR_PROTECTED_REL:
            if relative_to(cdir_rel, prot) is not None:
                deny("vf.gf.claude_dir_owned", f"{shown} {OWNED}")

    for plugin_root in _protected_plugin_roots(home_clean):
        if _harness_platform.is_under(p, plugin_root) or relative_to(p, plugin_root) is not None:
            deny("vf.gf.plugin_root_owned", f"{shown} {OWNED}")

    plan_state_env = os.environ.get("CLAUDE_PLAN_STATE_HOME", "")
    if plan_state_env:
        psh_exp = _expand_home_tilde(
            _harness_platform.msys_to_win_path(plan_state_env).replace("\\", "/"),
            home_clean,
        )
        psh_abs = psh_exp if _is_abs_norm(psh_exp) else os.path.abspath(psh_exp).replace("\\", "/")
        psh_canon = (
            psh_exp
            if (_WIN_ABS_RE.match(psh_exp) and not _harness_platform.IS_WINDOWS)
            else _harness_platform.canonical_path(psh_exp)
        )
        for psh_base in (psh_abs, psh_canon):
            if _harness_platform.is_under(p, psh_base) or relative_to(p, psh_base) is not None:
                deny("vf.gf.plan_state", f"{shown} is plan-engine state and may only be modified via ledger-cli.py.")

    if rel_cf is None:
        return
    if opted and (rel_cf in OPTIN_FILES_CF or rel_cf.startswith(OPTIN_DIRS_CF)):
        deny("vf.gf.optin_owned", f"{rel} {OWNED}")
    for pattern in filter(None, os.environ.get("PROTECTED_TEST_GLOBS", "").split(":")):
        if fnmatch.fnmatchcase(rel_cf, pattern.replace("\\", "/").casefold()):
            deny(
                "vf.gf.protected_test",
                f"{rel} is locked (PROTECTED_TEST_GLOBS={os.environ['PROTECTED_TEST_GLOBS']}). "
                "Fix the code under test, not the test."
            )


def main() -> int:
    path, session_id = read_input()
    if not path:
        return 0
    root = _harness_platform.msys_to_win_path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    home = _harness_platform.resolve_home()
    opted = (Path(root) / ".claude" / "verification.lock").is_file()
    check(path, root, home, opted)

    # Re-check the symlink-resolved target (or its resolved parent for a new file).
    path_win = _harness_platform.msys_to_win_path(path).replace("\\", "/")
    expanded = _expand_home_tilde(path_win, home)
    absolute = expanded if _is_abs_norm(expanded) else os.path.join(root, expanded)
    real_root = _harness_platform.canonical_path(root)
    real_home = _harness_platform.canonical_path(home)
    if os.path.lexists(absolute):
        check(_harness_platform.canonical_path(absolute), real_root, real_home, opted)
    elif os.path.isdir(os.path.dirname(absolute)):
        parent = _harness_platform.canonical_path(os.path.dirname(absolute))
        check(
            os.path.join(parent, os.path.basename(absolute.rstrip("/\\"))),
            real_root,
            real_home,
            opted,
        )
    if session_id:
        _verify_state.ensure_baseline_fast(root, home, session_id)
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
