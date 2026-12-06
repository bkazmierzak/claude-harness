"""Shared stdlib-only reliability test helpers (Python 3.9+ compatible)."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = REPO_ROOT / "core"
CORE_RUNTIME_DIR = CORE_DIR / "runtime"

_JSON_ERRORS = (OSError, ValueError)

LEGACY_V1_EDIT_WRITE_DENY: tuple[str, ...] = (
    "Write(~/.claude/CLAUDE.md)",
    "Write(~/.claude/settings.json)",
    "Write(~/.claude/hooks/**)",
    "Write(~/.claude/agents/**)",
    "Write(~/.claude/skills/**)",
    "Write(~/.claude/verification-kit/**)",
    "Write(~/.claude/verify-state/**)",
    "Write(~/.claude/plan-state/**)",
    "Write(**/.claude/settings.json)",
    "Write(**/.claude/settings.local.json)",
    "Write(**/.git/hooks/**)",
    "Write(**/.git/config)",
    "Edit(~/.claude/plan-state/**)",
)

LEGACY_19_SCRIPTS: tuple[str, ...] = (
    "guard_bash.py",
    "guard_files.py",
    "guard_blind_reviewer.py",
    "verify_on_stop.py",
    "verify_session.py",
    "ack-reanchor.sh",
    "capture-user-answers.sh",
    "ledger-cli.py",
    "post-bash-scope-audit.sh",
    "post-compact-audit.sh",
    "pre-compact-snapshot.sh",
    "pre-tool-scope-and-integrity.sh",
    "session-reinject.sh",
    "stop-completion-gate.sh",
    "task-completed-gate.sh",
    "user-prompt-steering-guard.sh",
    "verifier-readonly-bash.sh",
    "pip_guard.py",
    "ruff_on_edit.py",
)

REAL_PLAN_ENGINE_MARKER = (
    "<!-- plan-engine:begin v1 -->\n"
    "## Multi-phase plan engine (global)\n"
    "- Multi-phase work (>1 phase or >3 files): run `/plan-init`.\n"
    "<!-- plan-engine:end -->\n"
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot_tree(root: Path) -> dict[str, tuple[str, int | None, str | None]]:
    """Capture recursive (kind, mode_or_none, sha256_or_linktarget) under root without following symlinks."""
    if not os.path.lexists(str(root)):
        return {}
    root_st = os.lstat(str(root))
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return {}
    out: dict[str, tuple[str, int | None, str | None]] = {}
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dp = Path(dirpath)
        for name in sorted(dirnames):
            p = dp / name
            rel = p.relative_to(root).as_posix()
            st = os.lstat(str(p))
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("symlink", None, os.readlink(str(p)))
            else:
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), None)
        for name in sorted(filenames):
            p = dp / name
            rel = p.relative_to(root).as_posix()
            st = os.lstat(str(p))
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("symlink", None, os.readlink(str(p)))
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", stat.S_IMODE(st.st_mode), _sha256_bytes(p.read_bytes()))
            else:
                out[rel] = ("other", stat.S_IMODE(st.st_mode), None)
    return out


def run_harden_main(*argv: str) -> tuple[int, str, str, dict[str, Any] | None]:
    """Run harden.main(list(argv)) in-process, capturing stdout/stderr and optional --json dict."""
    for p in (str(CORE_DIR), str(CORE_RUNTIME_DIR)):
        if p not in sys.path:
            sys.path.insert(0, p)
    import harden  # type: ignore[import-not-found]

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = harden.main(list(argv))
    stdout = out_buf.getvalue()
    stderr = err_buf.getvalue()
    parsed: dict[str, Any] | None = None
    if "--json" in argv and stdout.strip():
        try:
            obj = json.loads(stdout)
            if isinstance(obj, dict):
                parsed = obj
        except _JSON_ERRORS:
            parsed = None
    return rc, stdout, stderr, parsed


def fail_once_on_path(
    target_fn: Callable[..., Any],
    predicate: Callable[..., bool],
    exc: BaseException | None = None,
) -> Callable[..., Any]:
    """Raise exc (default EIO) on the first call where predicate(*args, **kwargs) is truthy."""
    fired = False
    err = exc if exc is not None else OSError(errno.EIO, "injected I/O failure")

    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        nonlocal fired
        if not fired and predicate(*args, **kwargs):
            fired = True
            raise err
        return target_fn(*args, **kwargs)

    return _wrapper


def seed_v01_host(
    claude_dir: Path,
    *,
    include_manifest: bool = True,
    corrupt_manifest: bool = False,
    modify_files: tuple[str, ...] = (),
    modify_claude_md_block: bool = False,
) -> dict[str, Path]:
    """Seed a realistic v0.1.0 host layout under claude_dir and return key paths."""
    claude_dir.mkdir(parents=True, exist_ok=True)
    owned_files: dict[str, str] = {}

    for script in LEGACY_19_SCRIPTS:
        p = claude_dir / "hooks" / script
        p.parent.mkdir(parents=True, exist_ok=True)
        raw = f"#!/bin/sh\n# claude-harness v0.1.0 {script}\nexit 0\n".encode()
        p.write_bytes(raw)
        owned_files[f"hooks/{script}"] = _sha256_bytes(raw)

    agents_dir = claude_dir / "agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    agent_payloads = {
        "blind-reviewer.md": (
            "---\nname: blind-reviewer\nomitClaudeMd: true\nhooks:\n  PreToolUse:\n"
            '    - command: "python3 \\"$HOME/.claude/hooks/guard_blind_reviewer.py\\""\n---\n'
            "You are a clean-room code reviewer.\n"
        ),
        "phase-verifier.md": (
            "---\nname: phase-verifier\nhooks:\n  PreToolUse:\n"
            '    - command: "bash \\"$HOME/.claude/hooks/verifier-readonly-bash.sh\\""\n---\n'
            "You are an independent verifier. You **verify; you never repair**.\n"
        ),
        "phase-implementer.md": (
            "---\nname: phase-implementer\n---\n"
            "You implement exactly one phase of the project's active plan.\n"
        ),
    }
    for name, body in agent_payloads.items():
        ap = agents_dir / name
        ap.write_text(body, encoding="utf-8", newline="\n")
        owned_files[f"agents/{name}"] = _sha256_bytes(body.encode("utf-8"))

    skill_payloads = {
        "plan-init": "---\nname: plan-init\n---\n# /plan-init\n~/.claude/plan-state/plan-ledger.schema.json\n",
        "plan-triage": "---\nname: plan-triage\n---\n# /plan-triage\n~/.claude/plan-state/plan-ledger.schema.json\n",
        "run-verify-gate": "---\nname: run-verify-gate\n---\n# Run the verification gate\nUse blind-reviewer.\n",
        "verify-bootstrap": "---\nname: verify-bootstrap\n---\n# Bootstrap verification checks\n~/.claude/verification-kit/install.sh\n",
    }
    for sname, body in skill_payloads.items():
        sp = claude_dir / "skills" / sname / "SKILL.md"
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(body, encoding="utf-8", newline="\n")
        owned_files[f"skills/{sname}/SKILL.md"] = _sha256_bytes(body.encode("utf-8"))

    for rel in modify_files:
        target = claude_dir / rel
        target.write_text(target.read_text(encoding="utf-8") + "\n# local user edit\n", encoding="utf-8", newline="\n")

    custom_agent = agents_dir / "my-custom-agent.md"
    custom_agent.write_text("---\nname: my-custom-agent\n---\nKeep me.\n", encoding="utf-8")
    custom_skill = claude_dir / "skills" / "private-skill" / "SKILL.md"
    custom_skill.parent.mkdir(parents=True, exist_ok=True)
    custom_skill.write_text("# Private User Skill\n", encoding="utf-8")
    plan_ledger = claude_dir / "plan-state" / "projects" / "demo" / "plan-ledger.json"
    plan_ledger.parent.mkdir(parents=True, exist_ok=True)
    plan_ledger.write_text('{"plan_id":"demo-p1"}\n', encoding="utf-8")

    marker_sha = _sha256_bytes((REAL_PLAN_ENGINE_MARKER.replace("\r\n", "\n").strip() + "\n").encode("utf-8"))
    marker_text = REAL_PLAN_ENGINE_MARKER
    if modify_claude_md_block:
        marker_text = marker_text.replace("<!-- plan-engine:end -->", "- Custom user note.\n<!-- plan-engine:end -->")
    claude_md = claude_dir / "CLAUDE.md"
    claude_md.write_text(
        "# User Top\nKeep top.\n\n" + marker_text + "\n# User Bottom\nKeep bottom.\n",
        encoding="utf-8",
    )

    hook_groups = [
        {
            "matcher": "Bash",
            "hooks": [
                {
                    "type": "command",
                    "command": (
                        f'python3 "$HOME/.claude/hooks/{s}"' if s.endswith(".py") else f'bash "$HOME/.claude/hooks/{s}"'
                    ),
                }
            ],
        }
        for s in LEGACY_19_SCRIPTS
    ]
    hook_groups.append({"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user-custom-hook"}]})
    settings_path = claude_dir / "settings.json"
    settings_path.write_text(
        json.dumps(
            {
                "theme": "monokai",
                "permissions": {"deny": list(LEGACY_V1_EDIT_WRITE_DENY)},
                "env": {"PLAN_ENGINE_CLI": f"{claude_dir}/hooks/ledger-cli.py", "USER_ENV": "keep-me"},
                "hooks": {"PreToolUse": hook_groups},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    manifest_path = claude_dir / ".claude-harness-manifest.json"
    if include_manifest:
        if corrupt_manifest:
            manifest_path.write_text("{corrupt manifest json", encoding="utf-8")
        else:
            manifest = {
                "schema": 1,
                "version": "0.1.0",
                "owned_files": owned_files,
                "claude_md_markers": {"plan-engine": marker_sha},
                "owned_settings": {
                    "env": {
                        "PLAN_ENGINE_CLI": {
                            "value": f"{claude_dir}/hooks/ledger-cli.py",
                            "existed": False,
                            "previous": None,
                        }
                    },
                    "scalars": {},
                    "lists": {"permissions.deny": list(LEGACY_V1_EDIT_WRITE_DENY)},
                    "hooks": {},
                },
            }
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "custom_agent": custom_agent,
        "custom_skill": custom_skill,
        "plan_ledger": plan_ledger,
        "settings": settings_path,
        "claude_md": claude_md,
        "manifest": manifest_path,
    }
