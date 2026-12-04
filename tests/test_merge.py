"""Hermetic unittest suite for core/merge.py."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
MERGE_PY = REPO_ROOT / "core" / "merge.py"


def _run_merge(
    args: list[str],
    *,
    home_dir: Path,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home_dir),
        "LC_ALL": "C",
        "LANG": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(MERGE_PY), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _hook_pairs(settings: dict[str, Any]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for event, groups in settings.get("hooks", {}).items():
        for group in groups:
            for hook in group.get("hooks", []):
                pairs.append((event, hook["command"]))
    return pairs


def _tree_snapshot(root: Path) -> dict[str, tuple[str, int]]:
    snap: dict[str, tuple[str, int]] = {}
    if not root.exists():
        return snap
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            p = Path(dp) / fn
            rel = p.relative_to(root).as_posix()
            mode = stat.S_IMODE(p.stat().st_mode)
            snap[rel] = (p.read_bytes().hex(), mode)
    return snap


class BaseMergeTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.claude_dir = self.home_dir / ".claude"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def read_settings(self, claude_dir: Path | None = None) -> dict[str, Any]:
        target = (claude_dir or self.claude_dir) / "settings.json"
        return json.loads(target.read_text(encoding="utf-8"))

    def read_manifest(self, claude_dir: Path | None = None) -> dict[str, Any]:
        target = (claude_dir or self.claude_dir) / ".claude-harness-manifest.json"
        return json.loads(target.read_text(encoding="utf-8"))


class TestCliValidation(BaseMergeTest):
    def test_invalid_subcommand_and_bad_harness_dir_exit_2(self) -> None:
        bad_sub = _run_merge(["bogus"], home_dir=self.home_dir)
        self.assertEqual(bad_sub.returncode, 2)

        missing_harness = self.tmp_root / "nope"
        res = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--harness-dir", str(missing_harness)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 2)

    def test_unknown_module_and_combined_none_exit_2(self) -> None:
        res1 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "does-not-exist"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res1.returncode, 2)

        res2 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "verification,none"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res2.returncode, 2)

    def test_invalid_base_json_and_non_dict_exit_2(self) -> None:
        bad_json = self.tmp_root / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        res1 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(bad_json)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res1.returncode, 2)

        list_json = self.tmp_root / "list.json"
        list_json.write_text("[1, 2, 3]", encoding="utf-8")
        res2 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(list_json)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res2.returncode, 2)

    def test_json_output_valid_across_all_subcommands(self) -> None:
        for cmd in (
            ["status", "--claude-dir", str(self.claude_dir), "--json"],
            ["apply", "--claude-dir", str(self.claude_dir), "--json"],
            ["check", "--claude-dir", str(self.claude_dir), "--json"],
            ["uninstall", "--claude-dir", str(self.claude_dir), "--json"],
        ):
            res = _run_merge(cmd, home_dir=self.home_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            parsed = json.loads(res.stdout)
            self.assertIsInstance(parsed, dict)


class TestModuleCountsAndProtectedPaths(BaseMergeTest):
    def test_module_matrix_hook_counts_c0_to_c4(self) -> None:
        matrix = [
            ("none", 0),
            ("python-hooks", 2),
            ("verification,verification-kit,python-hooks", 7),
            ("plan-engine,python-hooks", 11),
            ("verification,verification-kit,plan-engine,python-hooks", 16),
        ]
        for mod_spec, expected_count in matrix:
            with self.subTest(mod_spec=mod_spec):
                cdir = self.tmp_root / f"cfg-{expected_count}" / ".claude"
                res = _run_merge(
                    ["apply", "--claude-dir", str(cdir), "--modules", mod_spec],
                    home_dir=cdir.parent,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                settings = self.read_settings(cdir)
                pairs = _hook_pairs(settings)
                self.assertEqual(len(pairs), expected_count, pairs)
                self.assertEqual(len(set(pairs)), expected_count)
                if mod_spec == "none":
                    self.assertEqual(settings, {})

    def test_default_modules_and_verify_session_per_event(self) -> None:
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        settings = self.read_settings()
        pairs = _hook_pairs(settings)
        self.assertEqual(len(pairs), 14)

        session_cmds = [c for ev, c in pairs if ev == "SessionStart"]
        prompt_cmds = [c for ev, c in pairs if ev == "UserPromptSubmit"]
        self.assertTrue(any("verify_session.py" in c for c in session_cmds))
        self.assertTrue(any("verify_session.py" in c for c in prompt_cmds))

    def test_protected_paths_schema2_rules_and_allow_write(self) -> None:
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        settings = self.read_settings()
        prot = json.loads((REPO_ROOT / "core" / "protected-paths.json").read_text(encoding="utf-8"))

        deny = settings["permissions"]["deny"]
        self.assertEqual(len(deny), len(set(deny)))
        self.assertEqual([r for r in deny if r.startswith("Write(")], [])
        self.assertNotIn("Edit(~/.claude/plan-state/**)", deny)
        for pat in prot["edit_write_deny"]:
            self.assertIn(f"Edit({pat})", deny)
        for pat in (
            "~/.claude/.claude-harness-manifest.json",
            "~/.local/share/claude-harness/**",
            "~/.local/bin/claude-harness",
        ):
            self.assertIn(f"Edit({pat})", deny)

        deny_read = settings["sandbox"]["filesystem"]["denyRead"]
        for pat in prot.get("sandbox_deny_read", []):
            self.assertIn(pat, deny_read)
            clean = pat.rstrip("/")
            self.assertIn(f"Read({clean})", deny)
            self.assertIn(f"Read({clean}/**)", deny)
        self.assertIn("~/.claude/verify-state", deny_read)
        self.assertIn("Read(~/.claude/verify-state)", deny)
        self.assertIn("Read(~/.claude/verify-state/**)", deny)

        self.assertEqual(
            settings["sandbox"]["filesystem"]["denyWrite"],
            prot["sandbox_deny_write"],
        )
        for pat in (
            "~/.claude/.claude-harness-manifest.json",
            "~/.local/share/claude-harness",
            "~/.local/bin/claude-harness",
        ):
            self.assertIn(pat, settings["sandbox"]["filesystem"]["denyWrite"])
        self.assertIn("~/.claude/plan-state", settings["sandbox"]["filesystem"]["allowWrite"])


class TestPathExpansion(BaseMergeTest):
    def test_default_home_preserves_home_token_in_hooks_and_expands_plan_engine_cli(self) -> None:
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        settings = self.read_settings()
        cli = settings["env"]["PLAN_ENGINE_CLI"]
        expected_cli = os.path.join(os.path.realpath(self.claude_dir), "hooks", "ledger-cli.py")
        self.assertEqual(cli, expected_cli)
        self.assertTrue(os.path.isfile(cli))

        for _ev, cmd in _hook_pairs(settings):
            m = re.search(r'"\$HOME/(\.claude/[^"]+)"', cmd)
            self.assertIsNotNone(m, cmd)
            assert m is not None
            self.assertTrue((self.home_dir / m.group(1)).is_file(), cmd)

    def test_custom_claude_dir_expands_both_hooks_and_cli(self) -> None:
        custom_dir = self.tmp_root / "custom-claude"
        res = _run_merge(["apply", "--claude-dir", str(custom_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        settings = self.read_settings(custom_dir)
        real_custom = os.path.realpath(custom_dir)
        self.assertEqual(
            settings["env"]["PLAN_ENGINE_CLI"],
            os.path.join(real_custom, "hooks", "ledger-cli.py"),
        )
        for _ev, cmd in _hook_pairs(settings):
            self.assertNotIn("$HOME/.claude", cmd)
            self.assertIn(real_custom, cmd)


class TestNonDestructiveOverlayAndBase(BaseMergeTest):
    def test_preserves_live_user_keys_and_does_not_claim_preexisting_items(self) -> None:
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        user_settings = {
            "model": "sonnet-custom",
            "theme": "light",
            "tui": "compact",
            "userPlugins": {"demo-plugin": True},
            "customSkillSettings": {"demo-skill": "on"},
            "permissions": {
                "allow": ["mcp__demo__ping"],
                "deny": ["Read(**/.env)"],
            },
            "sandbox": {
                "filesystem": {"allowWrite": ["~/.claude/plan-state", "~/workspace/out"]},
                "network": {"allowLocalBinding": True},
            },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Read",
                        "hooks": [{"type": "command", "command": "echo user-hook"}],
                    }
                ]
            },
        }
        (self.claude_dir / "settings.json").write_text(
            json.dumps(user_settings, indent=2), encoding="utf-8"
        )

        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)

        merged = self.read_settings()
        self.assertEqual(merged["model"], "sonnet-custom")
        self.assertEqual(merged["theme"], "light")
        self.assertEqual(merged["tui"], "compact")
        self.assertEqual(merged["userPlugins"], {"demo-plugin": True})
        self.assertEqual(merged["customSkillSettings"], {"demo-skill": "on"})
        self.assertEqual(merged["permissions"]["allow"], ["mcp__demo__ping"])
        self.assertTrue(merged["sandbox"]["network"]["allowLocalBinding"])
        self.assertIn("~/workspace/out", merged["sandbox"]["filesystem"]["allowWrite"])
        self.assertIn(("PreToolUse", "echo user-hook"), _hook_pairs(merged))

        manifest = self.read_manifest()
        self.assertNotIn("Read(**/.env)", manifest["owned_settings"]["lists"]["permissions.deny"])
        self.assertNotIn(
            "~/.claude/plan-state",
            manifest["owned_settings"]["lists"]["sandbox.filesystem.allowWrite"],
        )

        # Uninstall leaves user items AND pre-existing shared items intact
        ures = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures.returncode, 0, ures.stderr)
        after = self.read_settings()
        self.assertIn("Read(**/.env)", after["permissions"]["deny"])
        self.assertIn("~/.claude/plan-state", after["sandbox"]["filesystem"]["allowWrite"])
        self.assertEqual(after["model"], "sonnet-custom")
        self.assertIn(("PreToolUse", "echo user-hook"), _hook_pairs(after))

    def test_base_layer_update_removal_and_conflict(self) -> None:
        base_file = self.tmp_root / "settings.base.json"
        base_file.write_text(
            json.dumps({"model": "base-v1", "theme": "dark", "permissions": {"allow": ["Bash(ls *)"]}}),
            encoding="utf-8",
        )
        res = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.read_settings()["model"], "base-v1")

        # Update base cleanly without --force, removing theme and updating model
        base_file.write_text(
            json.dumps({"model": "base-v2", "permissions": {"allow": ["Bash(ls *)"]}}),
            encoding="utf-8",
        )
        res2 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)
        s2 = self.read_settings()
        self.assertEqual(s2["model"], "base-v2")
        self.assertNotIn("theme", s2)

        # Live edit to base-owned key conflicts with updated base unless --force
        s2["model"] = "live-edited"
        (self.claude_dir / "settings.json").write_text(json.dumps(s2, indent=2), encoding="utf-8")
        base_file.write_text(json.dumps({"model": "base-v3"}), encoding="utf-8")
        res3 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res3.returncode, 1)
        self.assertEqual(self.read_settings()["model"], "live-edited")

        res4 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(base_file), "--force"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res4.returncode, 0, res4.stderr)
        self.assertEqual(self.read_settings()["model"], "base-v3")

    def test_base_overlapping_module_scalar_env_and_hook_precedence(self) -> None:
        pip_cmd = (
            r'[ ! -f "$HOME/.claude/hooks/pip_guard.py" ] && exit 0; _in=$(cat); '
            r'case "$_in" in *[Pp][Ii][Pp]*|*[Uu][Vv]*|*[Cc][Oo][Nn][Dd][Aa]*|*[Pp][Yy][Tt][Hh][Oo][Nn]*|'
            r'*[Pp][Yy][Pp][Yy]*|*[Pp][Oo][Ee][Tt][Rr][Yy]*|*[Pp][Dd][Mm]*|*[Rr][Yy][Ee]*|'
            r'*[Hh][Aa][Tt][Cc][Hh]*|*[Mm][Aa][Mm][Bb][Aa]*|*easy_install*|*\\*) '
            "printf '%s' "
            r'"$_in" | exec python3 -I "$HOME/.claude/hooks/pip_guard.py" ;; *) exit 0 ;; esac'
        )
        base_file = self.tmp_root / "settings.base.json"
        base_data = {
            "model": "base-custom",
            "sandbox": {"enabled": False},
            "env": {
                "CLAUDE_CODE_ENABLE_TODO_TOOLS": "0",
                "BASE_ONLY_ENV": "keep-me",
            },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Edit",
                        "hooks": [{"type": "command", "command": pip_cmd, "timeout": 99}],
                    }
                ]
            },
        }
        base_file.write_text(json.dumps(base_data, indent=2), encoding="utf-8")

        mods = "verification,verification-kit,plan-engine,python-hooks"
        # Fresh apply --base without --force: module_settings takes precedence over base
        res = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", mods, "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        s1 = self.read_settings()
        self.assertEqual(s1["model"], "base-custom")
        self.assertTrue(s1["sandbox"]["enabled"])
        self.assertEqual(s1["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "1")
        self.assertEqual(s1["env"]["BASE_ONLY_ENV"], "keep-me")
        pip_groups = [
            (g.get("matcher"), h)
            for g in s1["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == pip_cmd
        ]
        self.assertEqual(len(pip_groups), 1)
        self.assertEqual(pip_groups[0][0], "Bash")
        self.assertEqual(pip_groups[0][1]["timeout"], 10)

        # check --base passes cleanly
        chk = _run_merge(
            ["check", "--claude-dir", str(self.claude_dir), "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

        # Idempotent re-apply --base without --force succeeds
        reapply = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", mods, "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(reapply.returncode, 0, reapply.stderr)

        # Uninstall strips owned_settings and restores --base values
        ures = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures.returncode, 0, ures.stderr)
        after = self.read_settings()
        self.assertEqual(after["model"], "base-custom")
        self.assertFalse(after["sandbox"]["enabled"])
        self.assertEqual(after["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "0")
        self.assertEqual(after["env"]["BASE_ONLY_ENV"], "keep-me")
        restored_pip = [
            (g.get("matcher"), h)
            for g in after["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == pip_cmd
        ]
        self.assertEqual(restored_pip, [("Edit", {"type": "command", "command": pip_cmd, "timeout": 99})])

    def test_unowned_live_conflict_with_overlapping_base_still_refuses_without_force(self) -> None:
        base_file = self.tmp_root / "settings.base.json"
        base_file.write_text(
            json.dumps({"sandbox": {"enabled": False}, "model": "from-base"}),
            encoding="utf-8",
        )
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        # Pre-existing unowned live settings.json already sets sandbox.enabled=False
        (self.claude_dir / "settings.json").write_text(
            json.dumps({"sandbox": {"enabled": False}}),
            encoding="utf-8",
        )
        res = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 1)
        self.assertFalse(self.read_settings()["sandbox"]["enabled"])

        res_f = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--base", str(base_file), "--force"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res_f.returncode, 0, res_f.stderr)
        self.assertTrue(self.read_settings()["sandbox"]["enabled"])
        self.assertEqual(
            _run_merge(
                ["check", "--claude-dir", str(self.claude_dir), "--base", str(base_file)],
                home_dir=self.home_dir,
            ).returncode,
            0,
        )

    def test_base_hook_live_edit_refuses_reapply_and_is_preserved_when_dropped(self) -> None:
        base_v1 = self.tmp_root / "base_v1.json"
        base_v2 = self.tmp_root / "base_v2.json"
        base_v1.write_text(
            json.dumps(
                {
                    "customBaseScalar": "keep-or-drop",
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Custom",
                                "hooks": [{"type": "command", "command": "echo base-hook", "timeout": 5}],
                            }
                        ]
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        base_v2.write_text(json.dumps({}, indent=2), encoding="utf-8")

        res1 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "none", "--base", str(base_v1)],
            home_dir=self.home_dir,
        )
        self.assertEqual(res1.returncode, 0, res1.stderr)

        # Live-edit owned --base hook (timeout 5 -> 777) and scalar
        s = self.read_settings()
        s["customBaseScalar"] = "live-edited-scalar"
        s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 777
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        # Re-apply base_v1 without --force must refuse (exit 1) and leave live edit intact
        re_refuse = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "none", "--base", str(base_v1)],
            home_dir=self.home_dir,
        )
        self.assertEqual(re_refuse.returncode, 1)
        self.assertEqual(
            self.read_settings()["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"],
            777,
        )

        # Update base_v1 -> base_v2 (drops both scalar and hook) without --force:
        # live-edited hook (timeout: 777) and scalar must be preserved!
        upd = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "none", "--base", str(base_v2)],
            home_dir=self.home_dir,
        )
        self.assertEqual(upd.returncode, 0, upd.stderr)
        s_after = self.read_settings()
        self.assertEqual(s_after["customBaseScalar"], "live-edited-scalar")
        base_hooks_after = [
            (g.get("matcher"), h)
            for g in s_after.get("hooks", {}).get("PreToolUse", [])
            for h in g.get("hooks", [])
            if h.get("command") == "echo base-hook"
        ]
        self.assertEqual(
            base_hooks_after,
            [("Custom", {"type": "command", "command": "echo base-hook", "timeout": 777})],
        )
        self.assertEqual(
            _run_merge(
                ["check", "--claude-dir", str(self.claude_dir), "--modules", "none", "--base", str(base_v2)],
                home_dir=self.home_dir,
            ).returncode,
            0,
        )

    def test_module_layers_over_unmodified_base_hook_but_refuses_tampered_mod_hook_matching_base(self) -> None:
        pip_cmd = (
            r'[ ! -f "$HOME/.claude/hooks/pip_guard.py" ] && exit 0; _in=$(cat); '
            r'case "$_in" in *[Pp][Ii][Pp]*|*[Uu][Vv]*|*[Cc][Oo][Nn][Dd][Aa]*|*[Pp][Yy][Tt][Hh][Oo][Nn]*|'
            r'*[Pp][Yy][Pp][Yy]*|*[Pp][Oo][Ee][Tt][Rr][Yy]*|*[Pp][Dd][Mm]*|*[Rr][Yy][Ee]*|'
            r'*[Hh][Aa][Tt][Cc][Hh]*|*[Mm][Aa][Mm][Bb][Aa]*|*easy_install*|*\\*) '
            "printf '%s' "
            r'"$_in" | exec python3 -I "$HOME/.claude/hooks/pip_guard.py" ;; *) exit 0 ;; esac'
        )
        base_file = self.tmp_root / "pip.base.json"
        base_file.write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Edit",
                                "hooks": [{"type": "command", "command": pip_cmd, "timeout": 99}],
                            }
                        ]
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Step 1: apply --modules none --base
        r1 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "none", "--base", str(base_file)],
            home_dir=self.home_dir,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)

        # Step 2: layer python-hooks over unmodified --base hook without --force
        r2 = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "python-hooks",
                "--base",
                str(base_file),
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)

        # Step 3: tamper live pip_guard.py to match the shadowed --base value ("Edit", timeout 99);
        # old_mod_hooks priority must still refuse re-apply without --force
        s = self.read_settings()
        for g in s["hooks"]["PreToolUse"]:
            for h in g.get("hooks", []):
                if h.get("command") == pip_cmd:
                    g["matcher"] = "Edit"
                    h["timeout"] = 99
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        r3 = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "python-hooks",
                "--base",
                str(base_file),
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(r3.returncode, 1)


class TestDropRefusalAndConflicts(BaseMergeTest):
    def test_scalar_and_env_drop_refusal_and_force_restore(self) -> None:
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "sandbox": {"enabled": False},
                    "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "0"},
                }
            ),
            encoding="utf-8",
        )
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 1)
        self.assertFalse(self.read_settings()["sandbox"]["enabled"])

        res_f = _run_merge(["apply", "--claude-dir", str(self.claude_dir), "--force"], home_dir=self.home_dir)
        self.assertEqual(res_f.returncode, 0, res_f.stderr)
        s = self.read_settings()
        self.assertTrue(s["sandbox"]["enabled"])
        self.assertEqual(s["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "1")

        # Uninstall restores original previous values
        ures = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures.returncode, 0, ures.stderr)
        restored = self.read_settings()
        self.assertFalse(restored["sandbox"]["enabled"])
        self.assertEqual(restored["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "0")

    def test_unowned_file_conflict_and_identical_adoption(self) -> None:
        hooks_dir = self.claude_dir / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        guard_p = hooks_dir / "guard_bash.py"
        guard_p.write_text("# user custom file\n", encoding="utf-8")

        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(guard_p.read_text(encoding="utf-8"), "# user custom file\n")

        # Identical file is adopted without --force
        src_guard = REPO_ROOT / "modules" / "verification" / "hooks" / "guard_bash.py"
        shutil.copyfile(src_guard, guard_p)
        res_adopt = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res_adopt.returncode, 0, res_adopt.stderr)

    def test_invalid_live_settings_json_requires_force(self) -> None:
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text("{corrupt", encoding="utf-8")
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 1)

        res_f = _run_merge(["apply", "--claude-dir", str(self.claude_dir), "--force"], home_dir=self.home_dir)
        self.assertEqual(res_f.returncode, 0, res_f.stderr)
        self.assertIsInstance(self.read_settings(), dict)

    def test_force_hook_override_matcher_changes_and_shared_group_preservation(self) -> None:
        guard_cmd = 'python3 -I "$HOME/.claude/hooks/guard_bash.py"'
        verify_cmd = '[ ! -f "$HOME/.claude/hooks/verify_session.py" ] && exit 0; exec python3 -I "$HOME/.claude/hooks/verify_session.py"'
        self.claude_dir.mkdir(parents=True, exist_ok=True)

        # Case 1: Identical hook dict, matcher differs ("Edit" -> "Bash") AND matcher -> None ("Custom" -> None)
        (self.claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Edit",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": guard_cmd,
                                        "timeout": 10,
                                        "onFailure": "block",
                                    }
                                ],
                            }
                        ],
                        "UserPromptSubmit": [
                            {
                                "matcher": "Custom",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": verify_cmd,
                                        "timeout": 10,
                                    }
                                ],
                            }
                        ],
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        refuse_res = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "verification,verification-kit"],
            home_dir=self.home_dir,
        )
        self.assertEqual(refuse_res.returncode, 1)

        force_res = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "verification,verification-kit",
                "--force",
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(force_res.returncode, 0, force_res.stderr)
        self.assertEqual(
            _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode,
            0,
        )

        # Uninstall restores original matchers ("Edit" and "Custom")
        ures = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures.returncode, 0, ures.stderr)
        restored = self.read_settings()
        self.assertEqual(restored["hooks"]["PreToolUse"][0]["matcher"], "Edit")
        self.assertEqual(restored["hooks"]["UserPromptSubmit"][0]["matcher"], "Custom")

        # Case 2: Shared multi-hook group ("CustomMatcher" with sibling echo keep-me + guard_bash.py)
        # AND matcherless -> matcher ("None" -> "Bash")
        (self.claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "CustomMatcher",
                                "hooks": [
                                    {"type": "command", "command": "echo keep-me", "timeout": 5},
                                    {"type": "command", "command": guard_cmd, "timeout": 5},
                                ],
                            }
                        ]
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        force2 = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "verification,verification-kit",
                "--force",
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(force2.returncode, 0, force2.stderr)
        mid = self.read_settings()
        keep_matchers_mid = [
            g.get("matcher")
            for g in mid["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == "echo keep-me"
        ]
        guard_matchers_mid = [
            g.get("matcher")
            for g in mid["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == guard_cmd
        ]
        self.assertEqual(keep_matchers_mid, ["CustomMatcher"])
        self.assertEqual(guard_matchers_mid, ["Bash"])

        ures2 = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures2.returncode, 0, ures2.stderr)
        post = self.read_settings()
        keep_after = [
            (g.get("matcher"), h)
            for g in post["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == "echo keep-me"
        ]
        guard_after = [
            (g.get("matcher"), h)
            for g in post["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == guard_cmd
        ]
        self.assertEqual(keep_after, [("CustomMatcher", {"type": "command", "command": "echo keep-me", "timeout": 5})])
        self.assertEqual(guard_after, [("CustomMatcher", {"type": "command", "command": guard_cmd, "timeout": 5})])

        # Case 3: Matcherless user hook (None -> "Bash") restores without "matcher" key on uninstall
        (self.claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "hooks": [{"type": "command", "command": guard_cmd, "timeout": 7}],
                            }
                        ]
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        force3 = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "verification,verification-kit",
                "--force",
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(force3.returncode, 0, force3.stderr)
        ures3 = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures3.returncode, 0, ures3.stderr)
        post3 = self.read_settings()
        self.assertEqual(len(post3["hooks"]["PreToolUse"]), 1)
        self.assertNotIn("matcher", post3["hooks"]["PreToolUse"][0])
        self.assertEqual(post3["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"], 7)

    def test_owned_module_hook_live_edit_refuses_without_force_and_overwrites_with_force(self) -> None:
        guard_cmd = 'python3 -I "$HOME/.claude/hooks/guard_bash.py"'
        res = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "verification,verification-kit"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # Live-edit owned module hook timeout: 10 -> 999
        s = self.read_settings()
        edited = False
        for g in s["hooks"]["PreToolUse"]:
            for h in g.get("hooks", []):
                if h.get("command") == guard_cmd:
                    h["timeout"] = 999
                    edited = True
        self.assertTrue(edited)
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        # check detects drift
        self.assertEqual(
            _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode,
            1,
        )

        # apply without --force must refuse (exit 1) and preserve timeout=999
        refuse = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "verification,verification-kit"],
            home_dir=self.home_dir,
        )
        self.assertEqual(refuse.returncode, 1)
        guard_after_refuse = [
            h["timeout"]
            for g in self.read_settings()["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == guard_cmd
        ]
        self.assertEqual(guard_after_refuse, [999])

        # apply --force succeeds and restores timeout=10
        forced = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "verification,verification-kit",
                "--force",
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(forced.returncode, 0, forced.stderr)
        guard_after_force = [
            h["timeout"]
            for g in self.read_settings()["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == guard_cmd
        ]
        self.assertEqual(guard_after_force, [10])
        self.assertEqual(
            _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode,
            0,
        )


class TestModuleToggling(BaseMergeTest):
    def test_toggle_off_plan_engine_and_python_hooks_then_to_none(self) -> None:
        res = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "verification,verification-kit,plan-engine,python-hooks",
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.claude_dir / "hooks" / "ledger-cli.py").is_file())
        self.assertTrue((self.claude_dir / "hooks" / "pip_guard.py").is_file())
        self.assertTrue((self.claude_dir / "plan-state" / "active").is_dir())
        self.assertTrue((self.claude_dir / "CLAUDE.md").is_file())

        # Toggle down to verification + verification-kit only
        res2 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "verification,verification-kit"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertFalse((self.claude_dir / "hooks" / "ledger-cli.py").exists())
        self.assertFalse((self.claude_dir / "hooks" / "pip_guard.py").exists())
        self.assertFalse((self.claude_dir / "plan-state" / "active").exists())
        self.assertFalse((self.claude_dir / "CLAUDE.md").exists())
        self.assertTrue((self.claude_dir / "hooks" / "guard_bash.py").is_file())

        chk = _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

        # Toggle to none
        res3 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", "none"],
            home_dir=self.home_dir,
        )
        self.assertEqual(res3.returncode, 0, res3.stderr)
        self.assertEqual(self.read_settings(), {})
        self.assertFalse((self.claude_dir / "hooks" / "guard_bash.py").exists())
        chk2 = _run_merge(
            ["check", "--claude-dir", str(self.claude_dir), "--modules", "none"],
            home_dir=self.home_dir,
        )
        self.assertEqual(chk2.returncode, 0, chk2.stdout + chk2.stderr)


class TestClaudeMdMarkers(BaseMergeTest):
    def test_preserves_user_notes_and_detects_in_block_edits(self) -> None:
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        md_path = self.claude_dir / "CLAUDE.md"
        user_header = "# My Sandbox Notes\nKeep these intact.\n<!-- end sandbox notes -->\n"
        md_path.write_text(user_header, encoding="utf-8")

        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        content = md_path.read_text(encoding="utf-8")
        self.assertTrue(content.startswith("# My Sandbox Notes\nKeep these intact.\n<!-- end sandbox notes -->\n\n<!-- plan-engine:begin"))

        # User edits outside block do NOT trigger check drift
        md_path.write_text(content.replace("Keep these intact.", "User edited outside."), encoding="utf-8")
        chk_ok = _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)

        # Edits inside managed block DO trigger check drift and apply refusal without --force
        tampered = md_path.read_text(encoding="utf-8").replace("Multi-phase plan engine", "Tampered header")
        md_path.write_text(tampered, encoding="utf-8")
        chk_bad = _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(chk_bad.returncode, 1)
        app_refuse = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(app_refuse.returncode, 1)

        # Uninstall without --force preserves modified marker blocks; --force strips only the block
        ures_preserve = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures_preserve.returncode, 0, ures_preserve.stderr)
        self.assertIn("Tampered header", md_path.read_text(encoding="utf-8"))

        # Re-install with --force to re-create manifest, then uninstall --force strips marker keeping notes
        self.assertEqual(
            _run_merge(["apply", "--claude-dir", str(self.claude_dir), "--force"], home_dir=self.home_dir).returncode,
            0,
        )
        md_path.write_text(
            md_path.read_text(encoding="utf-8").replace("Multi-phase plan engine", "Tampered header"),
            encoding="utf-8",
        )
        ures = _run_merge(
            ["uninstall", "--claude-dir", str(self.claude_dir), "--force"], home_dir=self.home_dir
        )
        self.assertEqual(ures.returncode, 0, ures.stderr)
        self.assertIn("User edited outside.", md_path.read_text(encoding="utf-8"))
        self.assertNotIn("plan-engine:begin", md_path.read_text(encoding="utf-8"))


class TestSemanticDriftCheckAndStageDir(BaseMergeTest):
    def test_semantic_json_check_and_drift_mutations(self) -> None:
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        before_snap = _tree_snapshot(self.claude_dir)

        chk = _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(chk.returncode, 0)
        self.assertEqual(before_snap, _tree_snapshot(self.claude_dir))

        # Reorder dict keys & arrays + change installed_at -> still clean (exit 0)
        s = self.read_settings()
        reordered = {
            k: (list(reversed(v)) if isinstance(v, list) else v)
            for k, v in reversed(list(s.items()))
        }
        reordered["permissions"]["deny"] = list(reversed(reordered["permissions"]["deny"]))
        (self.claude_dir / "settings.json").write_text(json.dumps(reordered, indent=2), encoding="utf-8")
        m = self.read_manifest()
        m["installed_at"] = "2099-01-01T00:00:00Z"
        (self.claude_dir / ".claude-harness-manifest.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
        chk_reordered = _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(chk_reordered.returncode, 0, chk_reordered.stdout + chk_reordered.stderr)

        # Modify a hook timeout -> drift (exit 1)
        s_bad = self.read_settings()
        s_bad["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] += 1
        (self.claude_dir / "settings.json").write_text(json.dumps(s_bad, indent=2), encoding="utf-8")
        self.assertEqual(_run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode, 1)

        # Restore settings, then test chmod -x, byte corruption, missing runtime dir, stale file
        _run_merge(["apply", "--claude-dir", str(self.claude_dir), "--force"], home_dir=self.home_dir)
        script_p = self.claude_dir / "hooks" / "ack-reanchor.sh"
        script_p.chmod(0o644)
        self.assertEqual(_run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode, 1)
        script_p.chmod(0o755)

        guard_p = self.claude_dir / "hooks" / "guard_bash.py"
        guard_p.write_text(guard_p.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
        self.assertEqual(_run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode, 1)

        _run_merge(["apply", "--claude-dir", str(self.claude_dir), "--force"], home_dir=self.home_dir)
        shutil.rmtree(self.claude_dir / "plan-state" / "active")
        self.assertEqual(_run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode, 1)

    def test_stage_dir_does_not_mutate_claude_dir_and_reports_stale(self) -> None:
        _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        snap_before = _tree_snapshot(self.claude_dir)
        stage = self.tmp_root / "stage"

        res = _run_merge(
            [
                "apply",
                "--claude-dir",
                str(self.claude_dir),
                "--modules",
                "verification,verification-kit",
                "--stage-dir",
                str(stage),
                "--json",
            ],
            home_dir=self.home_dir,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(snap_before, _tree_snapshot(self.claude_dir))
        data = json.loads(res.stdout)
        self.assertIn("hooks/ledger-cli.py", data["stale_files"])
        self.assertTrue(data["delete_claude_md"])
        self.assertTrue((stage / "settings.json").is_file())
        self.assertTrue((stage / ".claude-harness-manifest.json").is_file())
        self.assertFalse((stage / "CLAUDE.md").exists())


class TestUninstallDryRunPurgeStatus(BaseMergeTest):
    def test_uninstall_dry_run_and_purge_and_status(self) -> None:
        st0 = _run_merge(["status", "--claude-dir", str(self.claude_dir), "--json"], home_dir=self.home_dir)
        self.assertEqual(st0.returncode, 0)
        self.assertFalse(json.loads(st0.stdout)["installed"])

        _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        # Create user custom skill, verify-state, and plan-state/projects content
        custom_skill = self.claude_dir / "skills" / "my-custom" / "SKILL.md"
        custom_skill.parent.mkdir(parents=True, exist_ok=True)
        custom_skill.write_text("# custom\n", encoding="utf-8")
        (self.claude_dir / "verify-state").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "verify-state" / "state.json").write_text("{}", encoding="utf-8")
        proj_file = self.claude_dir / "plan-state" / "projects" / "p1.json"
        proj_file.write_text("{}", encoding="utf-8")

        st1 = _run_merge(["status", "--claude-dir", str(self.claude_dir), "--json"], home_dir=self.home_dir)
        self.assertEqual(st1.returncode, 0)
        d1 = json.loads(st1.stdout)
        self.assertTrue(d1["installed"])
        self.assertEqual(d1["drift"], "clean")

        snap = _tree_snapshot(self.claude_dir)
        dry = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir), "--dry-run", "--json"], home_dir=self.home_dir)
        self.assertEqual(dry.returncode, 0)
        self.assertEqual(snap, _tree_snapshot(self.claude_dir))

        ures = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(ures.returncode, 0, ures.stderr)
        self.assertFalse((self.claude_dir / "CLAUDE.md").exists())
        self.assertFalse((self.claude_dir / ".claude-harness-manifest.json").exists())
        self.assertTrue(custom_skill.is_file())
        self.assertTrue(proj_file.is_file())
        self.assertTrue((self.claude_dir / "verify-state" / "state.json").is_file())

        # Idempotent uninstall + --purge
        ures2 = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir), "--purge"], home_dir=self.home_dir)
        self.assertEqual(ures2.returncode, 0, ures2.stderr)
        self.assertFalse((self.claude_dir / "verify-state").exists())
        self.assertFalse((self.claude_dir / "plan-state").exists())


class TestPhase5LifecycleAndUpgrade(BaseMergeTest):
    def test_bare_apply_preserves_manifest_selected_modules(self) -> None:
        mods = "verification,verification-kit,python-hooks"
        res1 = _run_merge(
            ["apply", "--claude-dir", str(self.claude_dir), "--modules", mods],
            home_dir=self.home_dir,
        )
        self.assertEqual(res1.returncode, 0, res1.stderr)
        self.assertEqual(
            self.read_manifest()["modules"],
            ["verification", "verification-kit", "python-hooks"],
        )

        # Bare apply without --modules must preserve manifest["modules"], not reset to defaults
        res2 = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertEqual(
            self.read_manifest()["modules"],
            ["verification", "verification-kit", "python-hooks"],
        )
        self.assertFalse((self.claude_dir / "hooks" / "ledger-cli.py").exists())
        self.assertTrue((self.claude_dir / "hooks" / "pip_guard.py").is_file())

    def test_v010_to_v020_upgrade_strips_legacy_write_and_plan_state_rules_without_force(self) -> None:
        import hashlib

        self.claude_dir.mkdir(parents=True, exist_ok=True)
        legacy_patterns = [
            "~/.claude/CLAUDE.md",
            "~/.claude/settings.json",
            "~/.claude/hooks/**",
            "~/.claude/agents/**",
            "~/.claude/skills/**",
            "~/.claude/verification-kit/**",
            "~/.claude/verify-state/**",
            "~/.claude/plan-state/**",
            "**/.claude/settings.json",
            "**/.claude/settings.local.json",
            "**/.git/hooks/**",
            "**/.git/config",
        ]
        legacy_deny = ["Read(**/.env)", "Edit(~/.claude/settings.json)"]
        for pat in legacy_patterns:
            legacy_deny.append(f"Edit({pat})")
            legacy_deny.append(f"Write({pat})")

        legacy_hooks = {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": 'python3 "$HOME/.claude/hooks/guard_bash.py"',
                            "timeout": 10,
                            "onFailure": "block",
                        }
                    ],
                },
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": 'python3 "$HOME/.claude/hooks/pip_guard.py"',
                            "timeout": 10,
                        }
                    ],
                },
            ]
        }
        v010_settings = {
            "theme": "user-keep",
            "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
            "sandbox": {
                "enabled": True,
                "failIfUnavailable": False,
                "allowUnsandboxedCommands": False,
                "filesystem": {
                    "denyRead": ["~/.ssh"],
                    "denyWrite": ["~/.claude/hooks", "~/.claude/verify-state"],
                    "allowWrite": ["~/.claude/plan-state"],
                },
            },
            "permissions": {"deny": list(legacy_deny), "ask": ["Bash(git push *)"]},
            "hooks": legacy_hooks,
        }
        (self.claude_dir / "settings.json").write_text(
            json.dumps(v010_settings, indent=2), encoding="utf-8"
        )
        v010_block = "<!-- plan-engine:begin v1 -->\n## Multi-phase plan engine (global)\n- legacy block\n<!-- plan-engine:end -->\n"
        (self.claude_dir / "CLAUDE.md").write_text(
            "# User Header\n\n" + v010_block, encoding="utf-8"
        )
        block_sha = hashlib.sha256(v010_block.encode("utf-8")).hexdigest()
        (self.claude_dir / "hooks").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "hooks" / "guard_bash.py").write_text("# v0.1.0\n", encoding="utf-8")

        v010_manifest = {
            "schema": 1,
            "version": "0.1.0",
            "harness_ref": "v0.1.0",
            "installed_at": "2026-12-01T00:00:00Z",
            "modules": ["verification", "verification-kit", "plan-engine", "python-hooks"],
            "base_path": None,
            "base_hash": None,
            "owned_files": {
                "hooks/guard_bash.py": hashlib.sha256(b"# v0.1.0\n").hexdigest(),
            },
            "runtime_dirs": ["plan-state/active", "plan-state/projects"],
            "claude_md_markers": {"plan-engine": block_sha},
            "owned_settings": {
                "env": {
                    "CLAUDE_CODE_ENABLE_TODO_TOOLS": {"value": "1", "existed": False, "previous": None}
                },
                "scalars": {
                    "sandbox.enabled": {"value": True, "existed": False, "previous": None},
                    "sandbox.failIfUnavailable": {"value": False, "existed": False, "previous": None},
                    "sandbox.allowUnsandboxedCommands": {"value": False, "existed": False, "previous": None},
                },
                "lists": {
                    "permissions.deny": list(legacy_deny),
                    "permissions.ask": ["Bash(git push *)"],
                    "sandbox.filesystem.denyRead": ["~/.ssh"],
                    "sandbox.filesystem.denyWrite": ["~/.claude/hooks", "~/.claude/verify-state"],
                    "sandbox.filesystem.allowWrite": ["~/.claude/plan-state"],
                },
                "hooks": {
                    "PreToolUse": [
                        {
                            "command": 'python3 "$HOME/.claude/hooks/guard_bash.py"',
                            "matcher": "Bash",
                            "hook": {
                                "type": "command",
                                "command": 'python3 "$HOME/.claude/hooks/guard_bash.py"',
                                "timeout": 10,
                                "onFailure": "block",
                            },
                            "existed": False,
                        },
                        {
                            "command": 'python3 "$HOME/.claude/hooks/pip_guard.py"',
                            "matcher": "Bash",
                            "hook": {
                                "type": "command",
                                "command": 'python3 "$HOME/.claude/hooks/pip_guard.py"',
                                "timeout": 10,
                            },
                            "existed": False,
                        },
                    ]
                },
            },
            "owned_base": {"env": {}, "scalars": {}, "lists": {}, "hooks": {}},
        }
        (self.claude_dir / ".claude-harness-manifest.json").write_text(
            json.dumps(v010_manifest, indent=2), encoding="utf-8"
        )

        # Upgrade without --force must succeed cleanly and strip all 0.1.0 Write(...) + plan-state Edit rules
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        upgraded = self.read_settings()
        self.assertEqual(upgraded["theme"], "user-keep")
        deny = upgraded["permissions"]["deny"]
        self.assertEqual([r for r in deny if r.startswith("Write(")], [])
        self.assertNotIn("Edit(~/.claude/plan-state/**)", deny)
        self.assertEqual(self.read_manifest()["version"], "0.2.0")
        self.assertEqual(
            self.read_manifest()["modules"],
            ["verification", "verification-kit", "plan-engine", "python-hooks"],
        )
        self.assertIn("# User Header", (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertEqual(
            _run_merge(["check", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode,
            0,
        )

    def test_uninstall_preserves_modified_claude_md_marker_and_settings_without_force(self) -> None:
        res = _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir)
        self.assertEqual(res.returncode, 0, res.stderr)

        # User edits inside CLAUDE.md marker block and modifies an owned hook + scalar
        md_path = self.claude_dir / "CLAUDE.md"
        md_path.write_text(
            "# User Header\n\n"
            + md_path.read_text(encoding="utf-8").replace(
                "Multi-phase plan engine", "Custom Modified Plan Header"
            ),
            encoding="utf-8",
        )
        s = self.read_settings()
        s["sandbox"]["enabled"] = False
        for g in s["hooks"]["PreToolUse"]:
            for h in g.get("hooks", []):
                if "guard_bash.py" in h.get("command", ""):
                    h["timeout"] = 777
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        # Uninstall without --force must preserve modified CLAUDE.md block AND modified owned settings
        u1 = _run_merge(["uninstall", "--claude-dir", str(self.claude_dir), "--json"], home_dir=self.home_dir)
        self.assertEqual(u1.returncode, 0, u1.stderr)
        u1_data = json.loads(u1.stdout)
        self.assertNotIn("plan-engine", u1_data["removed_markers"])
        self.assertIn("plan-engine", u1_data["skipped_markers"])
        self.assertEqual(u1_data["claude_md_action"], "preserved_modified")
        self.assertEqual(u1_data["settings_action"], "stripped_owned")
        self.assertIn("Custom Modified Plan Header", md_path.read_text(encoding="utf-8"))
        after1 = self.read_settings()
        self.assertFalse(after1["sandbox"]["enabled"])
        guard_timeouts = [
            h["timeout"]
            for g in after1.get("hooks", {}).get("PreToolUse", [])
            for h in g.get("hooks", [])
            if "guard_bash.py" in h.get("command", "")
        ]
        self.assertEqual(guard_timeouts, [777])

        # On a fresh install, --force strips user-modified CLAUDE.md block AND modified owned settings
        (self.claude_dir / "settings.json").unlink()
        md_path.unlink()
        self.assertEqual(
            _run_merge(["apply", "--claude-dir", str(self.claude_dir)], home_dir=self.home_dir).returncode,
            0,
        )
        md_path.write_text(
            "# User Header\n\n"
            + md_path.read_text(encoding="utf-8").replace("Multi-phase plan engine", "Custom Force Test"),
            encoding="utf-8",
        )
        s2 = self.read_settings()
        s2["sandbox"]["enabled"] = False
        for g in s2["hooks"]["PreToolUse"]:
            for h in g.get("hooks", []):
                if "guard_bash.py" in h.get("command", ""):
                    h["timeout"] = 777
        (self.claude_dir / "settings.json").write_text(json.dumps(s2, indent=2), encoding="utf-8")

        u2 = _run_merge(
            ["uninstall", "--claude-dir", str(self.claude_dir), "--force", "--json"],
            home_dir=self.home_dir,
        )
        self.assertEqual(u2.returncode, 0, u2.stderr)
        u2_data = json.loads(u2.stdout)
        self.assertIn("plan-engine", u2_data["removed_markers"])
        self.assertEqual(u2_data["claude_md_action"], "stripped_markers")
        self.assertEqual(md_path.read_text(encoding="utf-8"), "# User Header\n")
        self.assertNotIn("plan-engine:begin", md_path.read_text(encoding="utf-8"))
        self.assertEqual(self.read_settings(), {})


if __name__ == "__main__":
    unittest.main()
