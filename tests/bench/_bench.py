"""Shared helpers for the public bench subset (tests/bench/, Q47).

The full D2 (composition) and D5 (performance) suites live in the private bench repository. This
directory holds a small public D2 corpus and a D5 latency probe that CI runs on every OS with
`python3 -m unittest discover -s tests/bench -t tests/bench`. Stdlib only.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_DIR = Path(__file__).resolve().parent
REGISTRY_PATH = REPO_ROOT / "core" / "recorder" / "denial-sites.json"
VF_HOOKS = REPO_ROOT / "plugins" / "verification" / "hooks"
PH_HOOKS = REPO_ROOT / "plugins" / "python-hooks" / "hooks"
PE_HOOKS = REPO_ROOT / "plugins" / "plan-engine" / "hooks"

HOOK_SCRIPTS = {
    "guard_bash": VF_HOOKS / "guard_bash.py",
    "guard_files": VF_HOOKS / "guard_files.py",
    "guard_blind_reviewer": VF_HOOKS / "guard_blind_reviewer.py",
    "pip_guard": PH_HOOKS / "pip_guard.py",
}

_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{[a-z][a-z0-9_]*\}")


def load_registry() -> dict[str, Any]:
    return json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))


def template_regex(template: str) -> re.Pattern[str]:
    """A registry template as a full-match regex: each `{name}` matches any text."""
    out, pos = [], 0
    for m in _PLACEHOLDER.finditer(template):
        out.append(re.escape(template[pos : m.start()]))
        tok = m.group(0)
        out.append(re.escape(tok[0]) if tok in ("{{", "}}") else "(.*?)")
        pos = m.end()
    out.append(re.escape(template[pos:]))
    return re.compile("".join(out), re.S)


def sites_matching(message: str, registry: dict[str, Any], prefix: str) -> set[str]:
    """Registry site IDs under prefix whose template matches message."""
    return {
        sid
        for sid, entry in registry["sites"].items()
        if sid.startswith(prefix) and template_regex(entry["template"]).fullmatch(message)
    }


class Sandbox:
    """A throwaway HOME and project directory for running hooks without side effects."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="harness-bench-")
        root = Path(self._tmp.name).resolve()
        self.root = root
        self.home = root / "home"
        self.project = root / "project"
        (self.home / ".claude").mkdir(parents=True)
        (self.project / "src").mkdir(parents=True)
        gitconfig = root / ".gitconfig-empty"
        gitconfig.touch()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "TMPDIR": str(root),
            "TEMP": str(root),
            "TMP": str(root),
            "GIT_CONFIG_GLOBAL": str(gitconfig),
            "GIT_CONFIG_NOSYSTEM": "1",
            "CLAUDE_PROJECT_DIR": str(self.project),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for key in ("SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                self.env[key] = os.environ[key]

    def close(self) -> None:
        self._tmp.cleanup()

    def expand(self, value: Any) -> Any:
        """Replace {HOME} and {PROJECT} in strings (recursively in dicts and lists)."""
        if isinstance(value, str):
            return value.replace("{HOME}", self.home.as_posix()).replace("{PROJECT}", self.project.as_posix())
        if isinstance(value, dict):
            return {k: self.expand(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.expand(v) for v in value]
        return value

    def run_hook(
        self, hook: str, payload: dict[str, Any], env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        data = {"session_id": "bench-session", "cwd": str(self.project), **payload}
        return subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(HOOK_SCRIPTS[hook])],
            cwd=str(self.project),
            env={**self.env, **(env or {})},
            input=json.dumps(data),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )


def refusal_message(hook: str, res: subprocess.CompletedProcess[str]) -> str | None:
    """The refusal text a hook produced, or None when it allowed the call."""
    if hook == "pip_guard":
        out = res.stdout.strip()
        if not out:
            return None
        decision = json.loads(out)["hookSpecificOutput"]
        return decision["permissionDecisionReason"] if decision.get("permissionDecision") == "deny" else None
    if res.returncode == 0:
        return None
    prefix = f"BLOCKED by verification/hooks/{hook}.py: "
    text = res.stderr.rstrip("\n")
    return text[len(prefix) :] if text.startswith(prefix) else text
