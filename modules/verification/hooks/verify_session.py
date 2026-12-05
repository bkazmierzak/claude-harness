"""SessionStart and UserPromptSubmit hook for verify_on_stop baseline & retry state.

On SessionStart (startup|resume|clear|compact): records the repo's session-start HEAD, stash list,
and check-fast recipe hash in ~/.claude/verify-state/<key>.json and resets retry counts.
On UserPromptSubmit: resets the Stop retry count for session_id on genuine user prompts (ignoring
synthetic <task-notification> and <agent-message> wrappers).

Always exits 0 (fail-open telemetry). Python 3.9+ stdlib only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_RUNTIME_HOOKS_DIR = os.path.normpath(
    os.path.join(_HOOK_DIR, "..", "..", "..", "core", "runtime", "hooks")
)
if os.path.isdir(_RUNTIME_HOOKS_DIR) and _RUNTIME_HOOKS_DIR not in sys.path:
    sys.path.append(_RUNTIME_HOOKS_DIR)
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import _harness_contain  # noqa: E402
import _verify_state  # noqa: E402

INPUT_ERRORS = (OSError, ValueError)
GIT_ERRORS = (OSError, subprocess.SubprocessError)


def resolve_git_root(start_dir: str) -> str | None:
    try:
        top = subprocess.run(
            ["git", *_harness_contain.SAFE_GIT_ARGS, "rev-parse", "--show-toplevel"],
            cwd=start_dir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3.0,
            check=False,
        )
    except GIT_ERRORS:
        return None
    if top.returncode != 0:
        return None
    root = top.stdout.strip()
    return root or None


def main() -> int:
    try:
        data = json.loads(sys.stdin.read())
    except INPUT_ERRORS:
        return 0
    if not isinstance(data, dict):
        return 0

    event = data.get("hook_event_name")
    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        return 0

    cwd = data.get("cwd")
    start_dir = (
        os.environ.get("CLAUDE_PROJECT_DIR")
        or (cwd if isinstance(cwd, str) and cwd else "")
        or os.getcwd()
    )
    if not os.path.isdir(start_dir):
        return 0
    root = resolve_git_root(start_dir)
    if root is None:
        return 0
    home = os.path.expanduser("~")

    if event == "SessionStart":
        source = data.get("source")
        force = source in (None, "", "startup", "clear")
        _verify_state.record_baseline(root, home, session_id, force=force)
        if not force:
            _verify_state.reset_retries(root, home, session_id)
    elif event == "UserPromptSubmit":
        prompt = data.get("prompt")
        if (
            isinstance(prompt, str)
            and prompt.strip()
            and not _verify_state.is_synthetic_prompt(prompt)
        ):
            if _verify_state.read_state(root, home) is None:
                _verify_state.record_baseline(root, home, session_id, force=True)
            else:
                _verify_state.reset_retries(root, home, session_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
