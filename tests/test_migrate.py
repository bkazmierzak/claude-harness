"""Tests for v0.2.0 -> v0.3.0 idempotent migration (manifest-present & manifest-deleted, RM-7)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
HARDEN_PY = REPO_ROOT / "core" / "harden.py"
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"

for _p in (TESTS_DIR, CORE_RUNTIME_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import _harness_platform  # noqa: E402
from _reliability_helpers import (  # noqa: E402
    LEGACY_V1_EDIT_WRITE_DENY,
    fail_once_on_path,
    run_harden_main,
    seed_v01_host,
    snapshot_tree,
)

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
            (self.claude_dir / "hooks" / "guard_bash.py").write_text("# user edited\n", encoding="utf-8", newline="\n")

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
            ap.write_text(body, encoding="utf-8", newline="\n")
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
            sp.write_text(body, encoding="utf-8", newline="\n")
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
                "plan-engine": _sha256_bytes((REAL_PLAN_ENGINE_MARKER.strip() + "\n").encode("utf-8"))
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

    def _harden_args(self) -> tuple[str, ...]:
        base = ("harden", "--allow-uncontained-windows") if sys.platform == "win32" else ("harden",)
        return (*base, "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT))

    def test_migrate_v01_valid_manifest_strips_v1_write_rules_and_zero_bogus_skipped_custom(self) -> None:
        kept = seed_v01_host(self.claude_dir)
        dry_rc, _, dry_err, dry_data = run_harden_main(
            "migrate", "--dry-run", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(dry_rc, 0, dry_err)
        assert dry_data is not None
        self.assertEqual(dry_data["skipped_custom"], [])

        rc, out, err, data = run_harden_main(
            "migrate", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc, 0, out + err)
        assert data is not None
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["skipped_custom"], [])
        self.assertEqual(data["removed_files"], dry_data["removed_files"])
        self.assertEqual(data["skipped_custom"], dry_data["skipped_custom"])
        self.assertTrue(data["removed_manifest"])

        settings = json.loads(kept["settings"].read_text(encoding="utf-8"))
        self.assertEqual(settings["theme"], "monokai")
        self.assertEqual(settings["env"], {"USER_ENV": "keep-me"})
        self.assertEqual(settings.get("permissions", {}).get("deny", []), [])
        remaining_cmds = [
            hk["command"]
            for g in settings.get("hooks", {}).get("PreToolUse", [])
            for hk in g.get("hooks", [])
        ]
        self.assertEqual(remaining_cmds, ["echo user-custom-hook"])
        self.assertTrue(kept["custom_agent"].is_file())
        self.assertTrue(kept["custom_skill"].is_file())
        self.assertTrue(kept["plan_ledger"].is_file())

        h_rc, h_out, h_err, _ = run_harden_main(*self._harden_args(), "--json")
        self.assertEqual(h_rc, 0, h_out + h_err)
        c_rc, c_out, c_err, _ = run_harden_main(
            "check", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(c_rc, 0, c_out + c_err)

    def test_migrate_v01_manifest_deleted_strips_known_v1_deny_rules_and_keeps_user_deny_rules(self) -> None:
        kept = seed_v01_host(self.claude_dir, include_manifest=False)
        settings = json.loads(kept["settings"].read_text(encoding="utf-8"))
        user_rules = ["Edit(~/my-secret-notes/**)", "Write(~/user-custom-write/**)"]
        settings["permissions"]["deny"].extend(user_rules)
        kept["settings"].write_text(json.dumps(settings, indent=2), encoding="utf-8")

        rc, out, err, data = run_harden_main(
            "migrate", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc, 0, out + err)
        assert data is not None

        after = json.loads(kept["settings"].read_text(encoding="utf-8"))
        after_deny = after.get("permissions", {}).get("deny", [])
        for v1_rule in LEGACY_V1_EDIT_WRITE_DENY:
            self.assertNotIn(v1_rule, after_deny)
        for user_rule in user_rules:
            self.assertIn(user_rule, after_deny)
        self.assertEqual(after["theme"], "monokai")
        self.assertEqual(after["env"], {"USER_ENV": "keep-me"})
        self.assertTrue(kept["custom_agent"].is_file())
        self.assertTrue(kept["custom_skill"].is_file())
        self.assertTrue(kept["plan_ledger"].is_file())

    def test_migrate_invalid_settings_refuses_before_any_mutation_even_with_force(self) -> None:
        for case in ("malformed_json", "broken_symlink", "directory"):
            for use_force in (False, True):
                with self.subTest(case=case, force=use_force):
                    cdir = self.tmp / f"cdir-{case}-{use_force}"
                    kept = seed_v01_host(cdir)
                    settings_p = kept["settings"]
                    if case == "malformed_json":
                        settings_p.write_text("{not valid json", encoding="utf-8")
                    elif case == "broken_symlink":
                        settings_p.unlink()
                        os.symlink(str(self.tmp / "nonexistent-target.json"), str(settings_p))
                    else:
                        settings_p.unlink()
                        settings_p.mkdir()
                        (settings_p / "nested.txt").write_text("keep", encoding="utf-8")

                    before = snapshot_tree(cdir)
                    argv = ["migrate", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)]
                    if use_force:
                        argv.insert(1, "--force")
                    rc, out, err, data = run_harden_main(*argv)
                    self.assertEqual(rc, 1, out + err)
                    assert data is not None
                    self.assertEqual(data["status"], "refused")
                    self.assertEqual(snapshot_tree(cdir), before)

    def test_migrate_non_utf8_claude_md_refuses_before_any_mutation(self) -> None:
        kept = seed_v01_host(self.claude_dir)
        kept["claude_md"].write_bytes(b"\xff\xfe\x00")
        before = snapshot_tree(self.claude_dir)

        for use_force in (False, True):
            argv = ["migrate", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            if use_force:
                argv.insert(1, "--force")
            rc, out, err, data = run_harden_main(*argv)
            self.assertEqual(rc, 1, out + err)
            assert data is not None
            self.assertEqual(data["status"], "refused")
            self.assertEqual(snapshot_tree(self.claude_dir), before)

    def test_migrate_modified_legacy_agent_and_skill_preserved_across_idempotent_reruns(self) -> None:
        seed_v01_host(
            self.claude_dir,
            modify_files=("agents/blind-reviewer.md", "skills/plan-init/SKILL.md"),
        )
        sibling = self.claude_dir / "skills" / "plan-init" / "my-notes.md"
        sibling.write_text("keep these sibling notes\n", encoding="utf-8")

        # Run 1 (no --force): preserves modified agent/skill, retains trimmed manifest with warning
        rc1, out1, err1, d1 = run_harden_main(
            "migrate", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc1, 0, out1 + err1)
        assert d1 is not None
        self.assertFalse(d1["removed_manifest"])
        self.assertIn("agents/blind-reviewer.md", d1["skipped_modified"])
        self.assertIn("skills/plan-init/SKILL.md", d1["skipped_modified"])
        self.assertTrue((self.claude_dir / "agents" / "blind-reviewer.md").is_file())
        self.assertTrue((self.claude_dir / "skills" / "plan-init" / "SKILL.md").is_file())
        self.assertTrue(sibling.is_file())
        self.assertTrue((self.claude_dir / ".claude-harness-manifest.json").is_file())
        self.assertFalse((self.claude_dir / "agents" / "phase-verifier.md").exists())
        self.assertFalse((self.claude_dir / "skills" / "plan-triage").exists())
        self.assertTrue(any("blind-reviewer.md" in w or "plan-init" in w for w in d1["warnings"]))

        # Run 2 (no --force): STILL preserves both modified legacy files
        rc2, out2, err2, d2 = run_harden_main(
            "migrate", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc2, 0, out2 + err2)
        assert d2 is not None
        self.assertEqual(d2["removed_files"], [])
        self.assertFalse(d2["removed_manifest"])
        self.assertTrue((self.claude_dir / "agents" / "blind-reviewer.md").is_file())
        self.assertTrue((self.claude_dir / "skills" / "plan-init" / "SKILL.md").is_file())
        self.assertTrue(sibling.is_file())

        # Run 3 (--force): cleans modified legacy files while preserving unknown sibling file
        rc3, out3, err3, d3 = run_harden_main(
            "migrate", "--force", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc3, 0, out3 + err3)
        assert d3 is not None
        self.assertTrue(d3["removed_manifest"])
        self.assertFalse((self.claude_dir / ".claude-harness-manifest.json").exists())
        self.assertFalse((self.claude_dir / "agents" / "blind-reviewer.md").exists())
        self.assertFalse((self.claude_dir / "skills" / "plan-init" / "SKILL.md").exists())
        self.assertTrue(sibling.is_file())

    def test_migrate_modified_claude_md_marker_block_preserved_unless_force(self) -> None:
        kept = seed_v01_host(self.claude_dir, modify_claude_md_block=True)

        # Run 1 (no --force): preserves modified marker block and warns
        rc1, out1, err1, d1 = run_harden_main(
            "migrate", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc1, 0, out1 + err1)
        assert d1 is not None
        self.assertEqual(d1["claude_md_action"], "preserved_modified")
        md1 = kept["claude_md"].read_text(encoding="utf-8")
        self.assertIn("plan-engine:begin", md1)
        self.assertIn("Custom user note.", md1)
        self.assertTrue(any("CLAUDE.md" in w or "plan-engine" in w for w in d1["warnings"]))

        # Run 2 (--force): strips marker block with backup
        rc2, out2, err2, d2 = run_harden_main(
            "migrate", "--force", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc2, 0, out2 + err2)
        assert d2 is not None
        self.assertEqual(d2["claude_md_action"], "stripped_markers")
        md2 = kept["claude_md"].read_text(encoding="utf-8")
        self.assertNotIn("plan-engine:begin", md2)
        self.assertIn("Keep top.", md2)
        self.assertIn("Keep bottom.", md2)
        self.assertGreaterEqual(len(list(self.claude_dir.glob("CLAUDE.md.bak.*-harness"))), 1)

    def test_migrate_invalid_and_structurally_malformed_manifest_force_uses_strict_signature_cleanup(
        self,
    ) -> None:
        cases: dict[str, str] = {
            "corrupt_json": "{corrupt json",
            "non_dict_owned_files": json.dumps({"schema": 1, "owned_files": ["not-a-dict"]}),
            "null_expected_sha": json.dumps({"schema": 1, "owned_files": {"hooks/guard_bash.py": None}}),
            "int_expected_sha": json.dumps({"schema": 1, "owned_files": {"hooks/guard_bash.py": 123}}),
        }
        for name, bad_manifest in cases.items():
            with self.subTest(case=name):
                cdir = self.tmp / f"bad-manifest-{name}"
                kept = seed_v01_host(cdir)
                custom_agent_at_legacy = cdir / "agents" / "blind-reviewer.md"
                custom_agent_at_legacy.write_text("# My custom personal blind reviewer notes\n", encoding="utf-8")
                custom_skill_at_legacy = cdir / "skills" / "plan-init" / "SKILL.md"
                custom_skill_at_legacy.write_text("# My personal init checklist\n", encoding="utf-8")
                sibling_in_triage = cdir / "skills" / "plan-triage" / "notes.txt"
                sibling_in_triage.write_text("keep sibling\n", encoding="utf-8")
                kept["manifest"].write_text(bad_manifest, encoding="utf-8")

                before = snapshot_tree(cdir)
                rc_no, out_no, err_no, d_no = run_harden_main(
                    "migrate", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                )
                self.assertEqual(rc_no, 1, out_no + err_no)
                assert d_no is not None
                self.assertEqual(d_no["status"], "refused")
                self.assertEqual(snapshot_tree(cdir), before)

                rc_f, out_f, err_f, d_f = run_harden_main(
                    "migrate", "--force", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                )
                self.assertEqual(rc_f, 0, out_f + err_f)
                assert d_f is not None
                self.assertGreater(len(d_f["warnings"]), 0)
                self.assertFalse((cdir / "agents" / "phase-verifier.md").exists())
                self.assertFalse((cdir / "agents" / "phase-implementer.md").exists())
                self.assertFalse((cdir / "skills" / "run-verify-gate").exists())
                self.assertFalse((cdir / "skills" / "plan-triage" / "SKILL.md").exists())
                # Custom user content at legacy paths and sibling files MUST be preserved
                self.assertTrue(custom_agent_at_legacy.is_file())
                self.assertTrue(custom_skill_at_legacy.is_file())
                self.assertTrue(sibling_in_triage.is_file())
                self.assertIn("agents/blind-reviewer.md", d_f["skipped_custom"])
                self.assertIn("skills/plan-init", d_f["skipped_custom"])
                after_settings = json.loads(kept["settings"].read_text(encoding="utf-8"))
                for v1_rule in LEGACY_V1_EDIT_WRITE_DENY:
                    self.assertNotIn(v1_rule, after_settings.get("permissions", {}).get("deny", []))

    def test_migrate_dry_run_strict_tree_non_mutation(self) -> None:
        v01_dir = self.tmp / "v01-dry"
        seed_v01_host(v01_dir)
        self._seed_v02_host()

        for label, cdir in (("v01", v01_dir), ("v02", self.claude_dir)):
            for force_flag in ((), ("--force",)):
                with self.subTest(host=label, force=bool(force_flag)):
                    before = snapshot_tree(cdir)
                    rc, out, err, _ = run_harden_main(
                        "migrate", "--dry-run", *force_flag, "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                    )
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(snapshot_tree(cdir), before)

    def test_migrate_interrupted_at_each_boundary_recovers_safely_on_rerun(self) -> None:
        for boundary in ("owned_unlink", "settings_replace", "claude_md_replace", "manifest_unlink"):
            with self.subTest(boundary=boundary):
                cdir = self.tmp / f"interrupt-{boundary}"
                kept = seed_v01_host(cdir)
                real_unlink = os.unlink
                real_replace = _harness_platform.atomic_replace

                if boundary == "owned_unlink":
                    patch_ctx = mock.patch.object(
                        os,
                        "unlink",
                        side_effect=fail_once_on_path(
                            real_unlink, lambda p, *_a, **_k: os.path.basename(str(p)) == "guard_bash.py"
                        ),
                    )
                elif boundary == "settings_replace":
                    patch_ctx = mock.patch.object(
                        _harness_platform,
                        "atomic_replace",
                        side_effect=fail_once_on_path(
                            real_replace, lambda _s, d, *_a, **_k: os.path.basename(str(d)) == "settings.json"
                        ),
                    )
                elif boundary == "claude_md_replace":
                    patch_ctx = mock.patch.object(
                        _harness_platform,
                        "atomic_replace",
                        side_effect=fail_once_on_path(
                            real_replace, lambda _s, d, *_a, **_k: os.path.basename(str(d)) == "CLAUDE.md"
                        ),
                    )
                else:
                    patch_ctx = mock.patch.object(
                        os,
                        "unlink",
                        side_effect=fail_once_on_path(
                            real_unlink,
                            lambda p, *_a, **_k: os.path.basename(str(p)) == ".claude-harness-manifest.json",
                        ),
                    )

                with patch_ctx:
                    rc_fail, out_fail, err_fail, data_fail = run_harden_main(
                        "migrate", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                    )
                self.assertEqual(rc_fail, 1, out_fail + err_fail)
                assert data_fail is not None
                self.assertEqual(data_fail["status"], "error")
                self.assertTrue(kept["custom_agent"].is_file())
                self.assertTrue(kept["custom_skill"].is_file())
                self.assertTrue(kept["plan_ledger"].is_file())

                rc_ok, out_ok, err_ok, _ = run_harden_main(
                    "migrate", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                )
                self.assertEqual(rc_ok, 0, out_ok + err_ok)

                h_base = ("harden", "--allow-uncontained-windows") if sys.platform == "win32" else ("harden",)
                rc_h, out_h, err_h, _ = run_harden_main(
                    *h_base, "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                )
                self.assertEqual(rc_h, 0, out_h + err_h)
                rc_c, out_c, err_c, _ = run_harden_main(
                    "check", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)
                )
                self.assertEqual(rc_c, 0, out_c + err_c)
                shutil.rmtree(cdir)

    def test_migrate_legacy_agent_directory_and_symlink_to_dir_handling(self) -> None:
        # 1. Real directory at agents/blind-reviewer.md/keep.txt with --force
        cdir_dir = self.tmp / "agent-real-dir"
        cdir_dir.mkdir(parents=True)
        agent_dir = cdir_dir / "agents" / "blind-reviewer.md"
        agent_dir.mkdir(parents=True)
        keep_file = agent_dir / "keep.txt"
        keep_file.write_text("preserve real directory\n", encoding="utf-8")

        rc1, out1, err1, d1 = run_harden_main(
            "migrate", "--force", "--json", "--claude-dir", str(cdir_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc1, 0, out1 + err1)
        assert d1 is not None
        self.assertTrue(agent_dir.is_dir())
        self.assertTrue(keep_file.is_file())
        self.assertNotIn("agents/blind-reviewer.md", d1["removed_files"])

        # 2. Symlink at agents/blind-reviewer.md -> external_dir (without --force, then with --force)
        cdir_sym = self.tmp / "agent-symlink-dir"
        (cdir_sym / "agents").mkdir(parents=True)
        external_dir = self.tmp / "external-agent-dir"
        external_dir.mkdir(parents=True)
        outside_file = external_dir / "outside.txt"
        outside_file.write_text("external content untouched\n", encoding="utf-8")
        link_path = cdir_sym / "agents" / "blind-reviewer.md"
        os.symlink(str(external_dir), str(link_path))

        rc2, out2, err2, d2 = run_harden_main(
            "migrate", "--json", "--claude-dir", str(cdir_sym), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc2, 0, out2 + err2)
        assert d2 is not None
        self.assertTrue(os.path.lexists(str(link_path)))
        self.assertTrue(link_path.is_symlink())
        self.assertIn("agents/blind-reviewer.md", d2["skipped_custom"])
        self.assertNotIn("agents/blind-reviewer.md", d2["removed_files"])
        self.assertTrue(outside_file.is_file())

        rc3, out3, err3, d3 = run_harden_main(
            "migrate", "--force", "--json", "--claude-dir", str(cdir_sym), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc3, 0, out3 + err3)
        assert d3 is not None
        self.assertFalse(os.path.lexists(str(link_path)))
        self.assertIn("agents/blind-reviewer.md", d3["removed_files"])
        self.assertTrue(outside_file.is_file())


if __name__ == "__main__":
    unittest.main()
