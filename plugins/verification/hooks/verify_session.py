"""SessionStart and UserPromptSubmit hook for verify_on_stop baseline, retry state, and host security checks.

On SessionStart (startup|resume|clear|compact|fork):
  - Checks host hardening status and legacy v0.2.0 artifacts BEFORE git-root resolution (RM-5/RM-7),
    emitting WARNING/CRITICAL to stderr and hookSpecificOutput.additionalContext when unhardened,
    drifted, or legacy artifacts exist. Never mints hmac.key.
  - When inside a git repo with a valid session_id, records the repo's session-start HEAD, stash list,
    and check-fast recipe hash in verify-state/stop-<key>.json and resets retry counts.
On UserPromptSubmit:
  - Resets the Stop retry count for session_id on genuine user prompts (ignoring synthetic
    <task-notification> and <agent-message> wrappers). Never emits additionalContext.

Always exits 0 (fail-open telemetry). Python 3.9+ stdlib only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_SHARED_DIR = os.path.join(_HOOK_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import _harness_contain  # noqa: E402
import _harness_platform  # noqa: E402
import _harness_state  # noqa: E402
import _verify_state  # noqa: E402

_harness_platform.configure_stdio()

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
            **_harness_platform.UTF8_SUBPROCESS_KWARGS,
            timeout=3.0,
            check=False,
        )
    except GIT_ERRORS:
        return None
    if top.returncode != 0:
        return None
    root = top.stdout.strip()
    return root or None


def _collect_host_warnings(claude_dir: Path) -> list[str]:
    warnings: list[str] = []
    status, missing = _harness_state.host_hardening_status(claude_dir)
    if status == "unhardened":
        missing_txt = ", ".join(missing) if missing else "host hardening controls"
        warnings.append(
            f"WARNING [claude-harness]: Host is NOT hardened (missing: {missing_txt}). "
            "Verification hmac.key is disabled and state caches are unprotected. "
            "Run 'claude-harness harden' in your terminal."
        )
    elif status == "hardened_no_sandbox":
        warnings.append(
            "NOTICE [claude-harness]: Native Windows is running WITHOUT OS sandbox containment "
            "(hmac.key disabled, Stop checks run fresh). Use WSL2 + bwrap for adversarial OS containment."
        )
    elif status == "degraded_drift":
        missing_txt = ", ".join(missing) if missing else "host hardening controls"
        warnings.append(
            f"CRITICAL [claude-harness]: Host hardening drifted while hmac.key exists "
            f"(missing: {missing_txt}). Exposed hmac.key and caches are distrusted and "
            "sealed plans fail closed. Run 'claude-harness harden --rotate-key' in your terminal."
        )

    legacy = _harness_state.detect_legacy_v2(claude_dir)
    if legacy:
        warnings.append(
            "CRITICAL [claude-harness]: Legacy v0.2.0 installation detected alongside v0.3.0 "
            f"plugins — hooks are double-firing ({'; '.join(legacy)}). "
            "Run 'claude-harness migrate && claude-harness harden' in your terminal."
        )
    return warnings


def main() -> int:
    try:
        data = json.loads(sys.stdin.read())
    except INPUT_ERRORS:
        return 0
    if not isinstance(data, dict):
        return 0

    event = data.get("hook_event_name")
    home = _harness_platform.resolve_home()
    if event == "SessionStart":
        claude_dir = _harness_state.resolve_claude_dir(home)
        warnings = _collect_host_warnings(claude_dir)
        if warnings:
            combined = "\n".join(warnings)
            print(combined, file=sys.stderr)
            print(
                json.dumps(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "SessionStart",
                            "additionalContext": combined,
                        }
                    }
                )
            )

    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        return 0

    cwd = data.get("cwd")
    start_dir = _harness_platform.msys_to_win_path(
        os.environ.get("CLAUDE_PROJECT_DIR")
        or (cwd if isinstance(cwd, str) and cwd else "")
        or os.getcwd()
    )
    if not os.path.isdir(start_dir):
        return 0
    root = resolve_git_root(start_dir)
    if root is None:
        return 0

    if event == "SessionStart":
        source = data.get("source")
        # startup and clear begin a new conversation, so take a fresh baseline. resume,
        # compact and fork continue an existing one (a fork copies its parent's transcript),
        # so keep the baseline and reset only this session's retries.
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
