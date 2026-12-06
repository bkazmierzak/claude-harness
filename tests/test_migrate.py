"""Tests for v0.2.0 -> v0.3.0 idempotent migration (manifest-present & manifest-deleted, RM-7)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
HARDEN_PY = REPO_ROOT / "core" / "harden.py"
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"

LEGACY_19_SCRIPTS = (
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


class TestMigrateV2ToV3(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True)
        self.claude_dir = self.home / ".claude"
        self.claude_dir.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_harden_py(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["USERPROFILE"] = str(self.home)
        env["CLAUDE_DIR"] = str(self.claude_dir)
        env.pop("CLAUDE_CONFIG_DIR", None)
        return subprocess.run(
            [
                sys.executable,
                str(HARDEN_PY),
                *args,
                "--claude-dir",
                str(self.claude_dir),
                "--harness-dir",
                str(REPO_ROOT),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _seed_v02_host(self, *, modify_owned_hook: bool = False) -> dict[str, Path]:
        owned_files: dict[str, str] = {}
        created: dict[str, Path] = {}

        # Legacy hooks
        for script in LEGACY_19_SCRIPTS:
            p = self.claude_dir / "hooks" / script
            p.parent.mkdir(parents=True, exist_ok=True)
            content = f"#!/bin/sh\n# claude-harness v0.2.0 {script}\nexit 0\n".encode()
            p.write_bytes(content)
            owned_files[f"hooks/{script}"] = _sha256_bytes(content)
            created[script] = p

        if modify_owned_hook:
            (self.claude_dir / "hooks" / "guard_bash.py").write_text("# user edited\n", encoding="utf-8")

        # Legacy agents
        agents_dir = self.claude_dir / "agents"
        agents_dir.mkdir(parents=True, exist_ok=True)
        agent_payloads = {
            "blind-reviewer.md": (
                "---\nname: blind-reviewer\nomitClaudeMd: true\nhooks:\n  PreToolUse:\n"
                '    - command: "python3 -I \\"$HOME/.claude/hooks/guard_blind_reviewer.py\\""\n---\n'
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
            ap.write_text(body, encoding="utf-8")
            owned_files[f"agents/{name}"] = _sha256_bytes(body.encode("utf-8"))

        # Legacy skills
        skill_payloads = {
            "plan-init": "---\nname: plan-init\n---\n# /plan-init\n~/.claude/plan-state/plan-ledger.schema.json\n",
            "plan-triage": "---\nname: plan-triage\n---\n# /plan-triage\n~/.claude/plan-state/plan-ledger.schema.json\n",
            "run-verify-gate": "---\nname: run-verify-gate\n---\n# Run the verification gate\nUse blind-reviewer.\n",
            "verify-bootstrap": "---\nname: verify-bootstrap\n---\n# Bootstrap verification checks\n~/.claude/verification-kit/install.sh\n",
        }
        for sname, body in skill_payloads.items():
            sp = self.claude_dir / "skills" / sname / "SKILL.md"
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(body, encoding="utf-8")
            owned_files[f"skills/{sname}/SKILL.md"] = _sha256_bytes(body.encode("utf-8"))

        # Custom user agent & skill (must ALWAYS be preserved)
        custom_agent = agents_dir / "my-custom-agent.md"
        custom_agent.write_text("---\nname: my-custom-agent\n---\nKeep me.\n", encoding="utf-8")
        custom_skill = self.claude_dir / "skills" / "private-skill" / "SKILL.md"
        custom_skill.parent.mkdir(parents=True, exist_ok=True)
        custom_skill.write_text("# Private User Skill\n", encoding="utf-8")

        # Active plan-state (must ALWAYS be preserved)
        plan_ledger = self.claude_dir / "plan-state" / "projects" / "repo1" / "plan-ledger.json"
        plan_ledger.parent.mkdir(parents=True, exist_ok=True)
        plan_ledger.write_text('{"plan_id":"repo1-p1"}\n', encoding="utf-8")

        # Legacy CLAUDE.md with user notes before & after real v1 marker
        (self.claude_dir / "CLAUDE.md").write_text(
            "# User Top\nKeep top.\n\n" + REAL_PLAN_ENGINE_MARKER + "\n# User Bottom\nKeep bottom.\n",
            encoding="utf-8",
        )

        # Legacy settings.json with all 19 hooks + user hook + legacy env.PLAN_ENGINE_CLI + user settings
        hook_groups = [
            {
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": f'bash "$HOME/.claude/hooks/{script}"'}],
            }
            for script in LEGACY_19_SCRIPTS
        ]
        hook_groups.append(
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user-custom-hook"}]}
        )
        legacy_settings: dict[str, Any] = {
            "theme": "monokai",
            "env": {
                "PLAN_ENGINE_CLI": f"{self.claude_dir}/hooks/ledger-cli.py",
                "USER_ENV": "keep-me",
            },
            "hooks": {"PreToolUse": hook_groups},
        }
        (self.claude_dir / "settings.json").write_text(json.dumps(legacy_settings, indent=2), encoding="utf-8")

        manifest = {
            "schema": 1,
            "version": "0.2.0",
            "owned_files": owned_files,
            "claude_md_markers": {
                "plan-engine": _sha256_bytes(REAL_PLAN_ENGINE_MARKER.strip().encode("utf-8"))
            },
            "owned_settings": {
                "env": {
                    "PLAN_ENGINE_CLI": {
                        "value": f"{self.claude_dir}/hooks/ledger-cli.py",
                        "existed": False,
                        "previous": None,
                    }
                },
                "scalars": {},
                "lists": {},
                "hooks": {},
            },
        }
        (self.claude_dir / ".claude-harness-manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        return {
            "custom_agent": custom_agent,
            "custom_skill": custom_skill,
            "plan_ledger": plan_ledger,
        }

    def test_migrate_full_v02_and_idempotent_rerun_preserves_user_claude_md_settings_and_plan_state(self) -> None:
        kept = self._seed_v02_host(modify_owned_hook=True)

        # Before migrate: harden & check refuse
        self.assertEqual(self._run_harden_py("harden").returncode, 1)
        self.assertEqual(self._run_harden_py("check").returncode, 1)

        # Dry-run migrate makes zero changes
        dry = self._run_harden_py("migrate", "--dry-run", "--json")
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertTrue((self.claude_dir / ".claude-harness-manifest.json").is_file())

        # Actual migrate (without --force): skips modified guard_bash.py, removes rest
        res = self._run_harden_py("migrate", "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["action"], "migrate")
        self.assertIn("hooks/guard_bash.py", data["skipped_modified"])
        self.assertTrue((self.claude_dir / "hooks" / "guard_bash.py").is_file())
        self.assertFalse((self.claude_dir / "hooks" / "guard_files.py").exists())
        self.assertFalse((self.claude_dir / ".claude-harness-manifest.json").exists())

        # Settings stripped all 19 legacy hooks & PLAN_ENGINE_CLI while keeping user settings & user hook
        settings = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(settings["theme"], "monokai")
        self.assertEqual(settings["env"], {"USER_ENV": "keep-me"})
        remaining_cmds = [
            hk["command"]
            for g in settings.get("hooks", {}).get("PreToolUse", [])
            for hk in g.get("hooks", [])
        ]
        self.assertEqual(remaining_cmds, ["echo user-custom-hook"])

        # CLAUDE.md stripped marker block while preserving user text
        md = (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertIn("Keep top.", md)
        self.assertIn("Keep bottom.", md)
        self.assertNotIn("plan-engine:begin", md)
        self.assertNotIn("plan-engine:end", md)

        # Custom files & plan-state preserved
        self.assertTrue(kept["custom_agent"].is_file())
        self.assertTrue(kept["custom_skill"].is_file())
        self.assertTrue(kept["plan_ledger"].is_file())

        # Idempotent second run is clean no-op
        res2 = self._run_harden_py("migrate", "--json")
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertEqual(json.loads(res2.stdout)["removed_files"], [])

        # Now harden & check succeed
        harden_args = ("harden", "--allow-uncontained-windows") if sys.platform == "win32" else ("harden",)
        self.assertEqual(self._run_harden_py(*harden_args).returncode, 0)
        self.assertEqual(self._run_harden_py("check").returncode, 0)

    def test_migrate_manifest_deleted_cleans_residual_hooks_env_markers_and_signature_matched_agents_skills_skipping_custom(
        self,
    ) -> None:
        kept = self._seed_v02_host()
        # Simulate manual manifest deletion
        (self.claude_dir / ".claude-harness-manifest.json").unlink()

        # Replace one legacy-named agent & one legacy-named skill with custom user content (non-matching signature)
        custom_named_agent = self.claude_dir / "agents" / "blind-reviewer.md"
        custom_named_agent.write_text("# My custom personal blind reviewer notes\n", encoding="utf-8")
        custom_named_skill = self.claude_dir / "skills" / "plan-init" / "SKILL.md"
        custom_named_skill.write_text("# My personal project init checklist\n", encoding="utf-8")

        # Harden refuses before migrate
        self.assertEqual(self._run_harden_py("harden").returncode, 1)

        res = self._run_harden_py("migrate", "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)

        # Signature-matched legacy agents & skills removed
        self.assertFalse((self.claude_dir / "agents" / "phase-verifier.md").exists())
        self.assertFalse((self.claude_dir / "agents" / "phase-implementer.md").exists())
        self.assertFalse((self.claude_dir / "skills" / "plan-triage").exists())
        self.assertFalse((self.claude_dir / "skills" / "run-verify-gate").exists())
        self.assertFalse((self.claude_dir / "skills" / "verify-bootstrap").exists())

        # Unrecognized custom content at legacy paths skipped & warned
        self.assertTrue(custom_named_agent.is_file())
        self.assertTrue(custom_named_skill.is_file())
        self.assertIn("agents/blind-reviewer.md", data["skipped_custom"])
        self.assertIn("skills/plan-init", data["skipped_custom"])
        self.assertTrue(any("blind-reviewer.md" in w for w in data["warnings"]))

        # Unrelated custom files and plan-state always preserved
        self.assertTrue(kept["custom_agent"].is_file())
        self.assertTrue(kept["custom_skill"].is_file())
        self.assertTrue(kept["plan_ledger"].is_file())

        # Residual hooks, env.PLAN_ENGINE_CLI, and CLAUDE.md marker cleaned
        settings = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(settings["env"], {"USER_ENV": "keep-me"})
        remaining_cmds = [
            hk["command"]
            for g in settings.get("hooks", {}).get("PreToolUse", [])
            for hk in g.get("hooks", [])
        ]
        self.assertEqual(remaining_cmds, ["echo user-custom-hook"])
        self.assertNotIn("plan-engine:begin", (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8"))

        # Now harden & check succeed
        harden_args = ("harden", "--allow-uncontained-windows") if sys.platform == "win32" else ("harden",)
        self.assertEqual(self._run_harden_py(*harden_args).returncode, 0)
        self.assertEqual(self._run_harden_py("check").returncode, 0)

        # With --force, custom content at legacy paths CAN be cleaned while unrelated custom files stay safe
        res_force = self._run_harden_py("migrate", "--force", "--json")
        self.assertEqual(res_force.returncode, 0)
        self.assertFalse(custom_named_agent.exists())
        self.assertFalse((self.claude_dir / "skills" / "plan-init").exists())
        self.assertTrue(kept["custom_agent"].is_file())
        self.assertTrue(kept["custom_skill"].is_file())


if __name__ == "__main__":
    unittest.main()
