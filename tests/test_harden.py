"""Tests for core/hardening-profile.json and core/harden.py (harden, unharden, check, status, RM-5, RM-6, RM-7)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
HARDENING_PROFILE_PATH = REPO_ROOT / "core" / "hardening-profile.json"
PROTECTED_PATHS_PATH = REPO_ROOT / "core" / "protected-paths.json"
HARDEN_PY = REPO_ROOT / "core" / "harden.py"
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"


def _import_harden():
    core_dir = str(REPO_ROOT / "core")
    if core_dir not in sys.path:
        sys.path.insert(0, core_dir)
    if str(CORE_RUNTIME_DIR) not in sys.path:
        sys.path.insert(0, str(CORE_RUNTIME_DIR))
    import harden  # type: ignore[import-not-found]

    return harden


def _import_runtime_state():
    if str(CORE_RUNTIME_DIR) not in sys.path:
        sys.path.insert(0, str(CORE_RUNTIME_DIR))
    import _harness_state  # type: ignore[import-not-found]

    return _harness_state


class TestHardeningProfile(unittest.TestCase):
    def test_hardening_profile_matches_schema3_and_todo_tools_and_no_hooks(self) -> None:
        self.assertTrue(HARDENING_PROFILE_PATH.is_file(), f"Missing {HARDENING_PROFILE_PATH}")
        profile = json.loads(HARDENING_PROFILE_PATH.read_text(encoding="utf-8"))
        prot = json.loads(PROTECTED_PATHS_PATH.read_text(encoding="utf-8"))

        self.assertNotIn("hooks", profile)
        self.assertEqual(profile.get("env", {}).get("CLAUDE_CODE_ENABLE_TODO_TOOLS"), "1")

        sandbox = profile.get("sandbox", {})
        self.assertIs(sandbox.get("enabled"), True)
        self.assertIs(sandbox.get("allowUnsandboxedCommands"), False)
        fs = sandbox.get("filesystem", {})
        self.assertEqual(fs.get("denyRead"), prot["sandbox_deny_read"])
        self.assertEqual(fs.get("denyWrite"), prot["sandbox_deny_write"])
        self.assertEqual(fs.get("allowWrite"), prot["sandbox_allow_write"])

        perms = profile.get("permissions", {})
        deny = perms.get("deny", [])
        self.assertIsInstance(deny, list)
        self.assertIsInstance(perms.get("ask"), list)
        self.assertGreater(len(perms["ask"]), 0)

        for rule in deny:
            self.assertFalse(rule.startswith("Write("), f"Write(...) rule forbidden: {rule}")
            self.assertNotIn("plan-state", rule)
            self.assertNotIn("plugins/data", rule)

        for pat in prot["read_deny"]:
            self.assertIn(f"Read({pat})", deny)
        for pat in prot["edit_write_deny"]:
            self.assertIn(f"Edit({pat})", deny)

    def test_build_hardening_profile_win32_overlay_does_not_affect_posix(self) -> None:
        harden_mod = _import_harden()
        canonical_profile = json.loads(HARDENING_PROFILE_PATH.read_text(encoding="utf-8"))

        for posix_plat in ("linux", "darwin"):
            with self.subTest(platform_name=posix_plat):
                posix_profile = harden_mod.build_hardening_profile(str(REPO_ROOT), platform_name=posix_plat)
                self.assertEqual(posix_profile, canonical_profile)

        win_profile = harden_mod.build_hardening_profile(str(REPO_ROOT), platform_name="win32")
        win_deny = win_profile["permissions"]["deny"]
        self.assertIn("Read(~/_netrc)", win_deny)
        self.assertIn("Read(~/_netrc/**)", win_deny)
        self.assertIn("Read(~/AppData/Roaming/GitHub CLI)", win_deny)
        self.assertIn("Read(~/AppData/Roaming/GitHub CLI/**)", win_deny)
        for rule in win_deny:
            self.assertFalse(rule.startswith("Write("), f"Write(...) rule forbidden: {rule}")
            self.assertNotIn("plan-state", rule)
            self.assertNotIn("plugins/data", rule)

        win_fs = win_profile["sandbox"]["filesystem"]
        self.assertIn("~/_netrc", win_fs["denyRead"])
        self.assertIn("~/AppData/Roaming/GitHub CLI", win_fs["denyRead"])
        self.assertIn("~/AppData/Local/uv/cache", win_fs["allowWrite"])
        self.assertIn("~/AppData/Local/ruff", win_fs["allowWrite"])
        self.assertIn("~/AppData/Local/npm-cache", win_fs["allowWrite"])
        self.assertIs(win_profile["sandbox"]["enabled"], True)
        self.assertIs(win_profile["sandbox"]["allowUnsandboxedCommands"], False)


class TestHardenEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True)
        self.claude_dir = self.home / ".claude"
        self.repo = self.tmp / "repo"
        self.repo.mkdir(parents=True)
        self.state_dir = self.tmp / "plan-state" / "projects" / "demo-proj"
        self.state_dir.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["USERPROFILE"] = str(self.home)
        env["CLAUDE_DIR"] = str(self.claude_dir)
        env.pop("CLAUDE_CONFIG_DIR", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(HARDEN_PY), *args, "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_harden_merges_profile_mints_0600_hmac_key_never_touches_agents_and_preserves_user_settings(self) -> None:
        self.claude_dir.mkdir(parents=True)
        user_settings = {
            "theme": "dark",
            "model": "claude-sonnet",
            "permissions": {"allow": ["Bash(pytest *)"], "deny": ["Edit(custom/secret.txt)"]},
            "env": {"USER_CUSTOM_VAR": "keep"},
            "sandbox": {"network": {"allowedDomains": ["example.com"]}},
        }
        (self.claude_dir / "settings.json").write_text(json.dumps(user_settings, indent=2), encoding="utf-8")

        harden_args = ("harden", "--allow-uncontained-windows", "--json") if sys.platform == "win32" else ("harden", "--json")
        res = self._run_cli(*harden_args)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["action"], "harden")
        expected_state = "hardened_no_sandbox" if sys.platform == "win32" else "hardened"
        self.assertEqual(payload["hardening_state"], expected_state)

        # Never touches ~/.claude/agents/
        self.assertFalse((self.claude_dir / "agents").exists())

        # Preserves user settings and merges hardening profile
        live = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE((self.claude_dir / "settings.json").stat().st_mode), 0o600)
        self.assertEqual(live["theme"], "dark")
        self.assertEqual(live["model"], "claude-sonnet")
        self.assertEqual(live["env"]["USER_CUSTOM_VAR"], "keep")
        self.assertEqual(live["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "1")
        self.assertIn("Bash(pytest *)", live["permissions"]["allow"])
        self.assertIn("Edit(custom/secret.txt)", live["permissions"]["deny"])
        self.assertIn("example.com", live["sandbox"]["network"]["allowedDomains"])
        self.assertNotIn("hooks", live)

        # Mints 0600 hmac.key on POSIX ONLY after settings.json succeeds; never mints on win32
        kpath = self.claude_dir / "verify-state" / "hmac.key"
        if sys.platform == "win32":
            self.assertFalse(kpath.exists())
        else:
            self.assertTrue(kpath.is_file())
            self.assertEqual(len(kpath.read_bytes()), 32)
            self.assertEqual(stat.S_IMODE(kpath.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((self.claude_dir / "verify-state").stat().st_mode), 0o700)

        # Hardening tracking file schema 3
        hfile = self.claude_dir / ".claude-harness-hardening.json"
        self.assertTrue(hfile.is_file())
        hdata = json.loads(hfile.read_text(encoding="utf-8"))
        self.assertEqual(hdata["schema"], 3)

        # check passes clean
        chk = self._run_cli("check", "--json")
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
        self.assertEqual(json.loads(chk.stdout)["status"], "clean")

    def test_harden_and_check_refuse_on_dual_signal_legacy_v2(self) -> None:
        self.claude_dir.mkdir(parents=True)
        # Signal 1: manifest present
        (self.claude_dir / ".claude-harness-manifest.json").write_text('{"version":"0.2.0"}', encoding="utf-8")
        for subcmd in ("harden", "check"):
            res = self._run_cli(subcmd)
            self.assertEqual(res.returncode, 1, f"{subcmd} must refuse legacy manifest")
            self.assertIn("migrate", res.stderr.lower())
        self.assertFalse((self.claude_dir / "verify-state" / "hmac.key").exists())
        (self.claude_dir / ".claude-harness-manifest.json").unlink()

        # Signal 2: manifest deleted, residual legacy hook in settings.json
        (self.claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Bash",
                                "hooks": [{"type": "command", "command": 'python3 -I "$HOME/.claude/hooks/guard_bash.py"'}],
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        for subcmd in ("harden", "check"):
            res = self._run_cli(subcmd)
            self.assertEqual(res.returncode, 1, f"{subcmd} must refuse residual settings hook")
            self.assertIn("migrate", res.stderr.lower())

        # Signal 3: residual env.PLAN_ENGINE_CLI
        (self.claude_dir / "settings.json").write_text(
            json.dumps({"env": {"PLAN_ENGINE_CLI": "$HOME/.claude/hooks/ledger-cli.py"}}),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli("harden").returncode, 1)
        self.assertEqual(self._run_cli("check").returncode, 1)
        (self.claude_dir / "settings.json").unlink()

        # Signal 4: legacy agent frontmatter hooks
        agents = self.claude_dir / "agents"
        agents.mkdir(parents=True)
        (agents / "blind-reviewer.md").write_text(
            '---\nname: blind-reviewer\nhooks:\n  PreToolUse:\n    - command: "$HOME/.claude/hooks/guard_blind_reviewer.py"\n---\n',
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli("harden").returncode, 1)
        self.assertEqual(self._run_cli("check").returncode, 1)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key flow; win32 drift covered in test_cmd_harden_win32_stray_hmac_key_refuses_and_rotate_purges")
    def test_plain_harden_refuses_in_degraded_drift_requiring_rotate_key(self) -> None:
        self.assertEqual(self._run_cli("harden").returncode, 0)
        kpath = self.claude_dir / "verify-state" / "hmac.key"
        orig_key = kpath.read_bytes()

        # Drop verify-state from sandbox.filesystem.denyRead -> degraded_drift
        s = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        s["sandbox"]["filesystem"]["denyRead"] = ["~/.ssh"]
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        res = self._run_cli("harden")
        self.assertEqual(res.returncode, 1)
        self.assertIn("--rotate-key", res.stderr)
        self.assertEqual(kpath.read_bytes(), orig_key)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key flow; win32 rotate/reseal covered in test_cmd_harden_win32_stray_hmac_key_refuses_and_rotate_purges")
    def test_harden_rotate_key_purges_caches_and_stops_reports_unresealed_plans_and_reseal_plans_resigns(self) -> None:
        hs = _import_runtime_state()
        self.assertEqual(self._run_cli("harden").returncode, 0)
        old_key = (self.claude_dir / "verify-state" / "hmac.key").read_bytes()

        # Seed sealed plan, check cache, gate pass, and stop-*.json verified
        ledger_obj = {"plan_id": "demo", "active_phase_id": "P1", "project_root": str(self.repo)}
        ledger_bytes = (json.dumps(ledger_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)
        hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes, claude_dir=self.claude_dir)
        hs.record_check_pass(str(self.home), str(self.repo), "pytest", "fp1", "cf1", "out1", claude_dir=self.claude_dir)
        hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1", claude_dir=self.claude_dir)

        repo_key = hashlib.sha256(os.path.realpath(str(self.repo)).encode("utf-8")).hexdigest()[:16]
        stop_file = self.claude_dir / "verify-state" / f"stop-{repo_key}.json"
        stop_file.write_text(json.dumps({"verified": ["k1"], "retries": {"s1": 2}}), encoding="utf-8")

        # Induce degraded_drift
        s = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        s["sandbox"]["allowUnsandboxedCommands"] = True
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        # --rotate-key restores hardening, rotates key, purges caches/stops, reports unresealed_plans
        rot = self._run_cli("harden", "--rotate-key", "--json")
        self.assertEqual(rot.returncode, 0, rot.stdout + rot.stderr)
        rot_data = json.loads(rot.stdout)
        self.assertTrue(rot_data["rotated_key"])
        self.assertEqual(len(rot_data["unresealed_plans"]), 1)
        self.assertEqual(rot_data["unresealed_plans"][0]["state_dir"], os.path.realpath(str(self.state_dir)))
        self.assertEqual(list((self.claude_dir / "verify-state").glob("checks-*.json")), [])
        self.assertEqual(json.loads(stop_file.read_text(encoding="utf-8"))["verified"], [])

        new_key = (self.claude_dir / "verify-state" / "hmac.key").read_bytes()
        self.assertNotEqual(old_key, new_key)
        self.assertEqual(stat.S_IMODE((self.claude_dir / "verify-state" / "hmac.key").stat().st_mode), 0o600)
        self.assertTrue(hs.is_needs_reseal(str(self.home), str(self.state_dir), claude_dir=self.claude_dir))

        # Status reports unresealed_plans
        st = self._run_cli("status", "--json")
        self.assertEqual(st.returncode, 0)
        st_data = json.loads(st.stdout)
        self.assertEqual(st_data["hardening_state"], "hardened")
        self.assertEqual(len(st_data["unresealed_plans"]), 1)

        # --reseal-plans re-signs active plan
        reseal = self._run_cli("harden", "--reseal-plans", "--json")
        self.assertEqual(reseal.returncode, 0, reseal.stdout + reseal.stderr)
        reseal_data = json.loads(reseal.stdout)
        self.assertEqual(len(reseal_data["resealed_plans"]), 1)
        self.assertEqual(reseal_data["resealed_plans"][0]["status"], "resealed")
        self.assertFalse(hs.is_needs_reseal(str(self.home), str(self.state_dir), claude_dir=self.claude_dir))
        self.assertTrue(hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes, claude_dir=self.claude_dir))

        # --reseal-plans fails when unhardened
        unh = self._run_cli("unharden")
        self.assertEqual(unh.returncode, 0)
        # Drop settings to be unhardened and verify reseal_plans raises PermissionError
        with self.assertRaises(PermissionError):
            hs.reseal_plans(str(self.home), claude_dir=self.claude_dir)

    def test_harden_drop_refusal_base_layering_toctou_and_3_slot_backup_rotation(self) -> None:
        harden_mod = _import_harden()

        # 1. Base layering & drop refusal
        base_file = self.tmp / "base.json"
        base_file.write_text(
            json.dumps(
                {
                    "model": "base-model",
                    "sandbox": {"enabled": False},
                    "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "0"},
                }
            ),
            encoding="utf-8",
        )
        # User pre-existing conflicting setting without --base -> drop-refusal without --force
        self.claude_dir.mkdir(parents=True)
        (self.claude_dir / "settings.json").write_text(
            json.dumps({"sandbox": {"enabled": False}}),
            encoding="utf-8",
        )
        win_opt = ("--allow-uncontained-windows",) if sys.platform == "win32" else ()
        res_refuse = self._run_cli("harden", *win_opt)
        self.assertEqual(res_refuse.returncode, 1)
        self.assertFalse((self.claude_dir / "verify-state" / "hmac.key").exists())

        # With --base and --force -> succeeds, tracks base, hardening wins
        res_ok = self._run_cli("harden", *win_opt, "--base", str(base_file), "--force")
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        live = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertIs(live["sandbox"]["enabled"], True)
        self.assertEqual(live["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "1")
        self.assertEqual(live["model"], "base-model")

        # 2. 3-slot backup rotation (using 5 consecutive forced re-hardens)
        for idx in range(5):
            cur = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
            cur["marker"] = f"run-{idx}"
            (self.claude_dir / "settings.json").write_text(json.dumps(cur, indent=2), encoding="utf-8")
            with mock.patch("time.strftime", return_value=f"20260101-00000{idx}"):
                rc, _ = harden_mod.cmd_harden(
                    harden_mod.build_parser().parse_args(
                        ["harden", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT), "--base", str(base_file)]
                    )
                )
            self.assertEqual(rc, 0)
        baks = sorted(self.claude_dir.glob("settings.json.bak.*-harness"))
        self.assertEqual(len(baks), 3)

        # 3. TOCTOU concurrent modification -> RefusalError and concurrent edit preserved
        def _concurrent_edit() -> None:
            p = self.claude_dir / "settings.json"
            d = json.loads(p.read_text(encoding="utf-8"))
            d["concurrentEdit"] = "preserved"
            p.write_text(json.dumps(d, indent=2), encoding="utf-8")

        args = harden_mod.build_parser().parse_args(
            ["harden", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT), "--base", str(base_file)]
        )
        with self.assertRaises(harden_mod.RefusalError) as ctx:
            harden_mod.cmd_harden(args, _pre_swap_hook=_concurrent_edit)
        self.assertIn("changed", str(ctx.exception).lower())
        after_toctou = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(after_toctou["concurrentEdit"], "preserved")

    def test_unharden_removes_only_managed_entries_and_respects_purge_state(self) -> None:
        base_file = self.tmp / "base.json"
        base_file.write_text(
            json.dumps(
                {
                    "model": "base-model",
                    "sandbox": {"enabled": False},
                    "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "0"},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli("harden", *(("--allow-uncontained-windows",) if sys.platform == "win32" else ()), "--base", str(base_file)).returncode, 0)

        # User adds an extra custom permission after hardening
        s = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        s["userTheme"] = "nord"
        s["permissions"]["deny"].append("Edit(custom/keep.txt)")
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        # Seed plan-state
        (self.claude_dir / "plan-state" / "projects" / "p1").mkdir(parents=True)
        (self.claude_dir / "plan-state" / "projects" / "p1" / "plan-ledger.json").write_text("{}", encoding="utf-8")

        # Dry-run unharden leaves everything intact
        dry = self._run_cli("unharden", "--dry-run", "--json")
        self.assertEqual(dry.returncode, 0)
        self.assertTrue((self.claude_dir / ".claude-harness-hardening.json").is_file())

        # Unharden without --purge-state restores base, keeps userTheme & custom deny, preserves state dirs
        unh = self._run_cli("unharden", "--json")
        self.assertEqual(unh.returncode, 0, unh.stdout + unh.stderr)
        self.assertFalse((self.claude_dir / ".claude-harness-hardening.json").exists())
        after = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(after["userTheme"], "nord")
        self.assertEqual(after["model"], "base-model")
        self.assertIs(after["sandbox"]["enabled"], False)
        self.assertEqual(after["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "0")
        self.assertIn("Edit(custom/keep.txt)", after["permissions"]["deny"])
        self.assertNotIn("Edit(~/.claude/plugins/cache/**)", after["permissions"]["deny"])
        if sys.platform != "win32":
            self.assertTrue((self.claude_dir / "verify-state" / "hmac.key").is_file())
        self.assertTrue((self.claude_dir / "plan-state" / "projects" / "p1" / "plan-ledger.json").is_file())

        # Unharden with --purge-state removes verify-state and plan-state
        unh_purge = self._run_cli("unharden", "--purge-state", "--json")
        self.assertEqual(unh_purge.returncode, 0)
        self.assertFalse((self.claude_dir / "verify-state").exists())
        self.assertFalse((self.claude_dir / "plan-state").exists())

    def test_status_reports_hardening_state_hmac_plugins_legacy_and_unresealed_plans(self) -> None:
        # Unhardened initially
        st0 = self._run_cli("status", "--json")
        self.assertEqual(st0.returncode, 0)
        d0 = json.loads(st0.stdout)
        self.assertEqual(d0["hardening_state"], "unhardened")
        self.assertFalse(d0["hmac_key"]["present"])
        self.assertGreater(len(d0["missing_controls"]), 0)

        # Seed installed_plugins.json
        (self.claude_dir / "plugins").mkdir(parents=True)
        (self.claude_dir / "plugins" / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "verification@claude-harness": [{"version": "0.3.0", "installPath": "/tmp/p1"}],
                        "plan-engine@claude-harness": [{"version": "0.3.0", "installPath": "/tmp/p2"}],
                        "other-plugin@other": [{"version": "1.0.0", "installPath": "/tmp/other"}],
                    },
                }
            ),
            encoding="utf-8",
        )

        self.assertEqual(self._run_cli("harden", *(("--allow-uncontained-windows",) if sys.platform == "win32" else ())).returncode, 0)
        st1 = self._run_cli("status", "--json")
        self.assertEqual(st1.returncode, 0)
        d1 = json.loads(st1.stdout)
        if sys.platform == "win32":
            self.assertEqual(d1["hardening_state"], "hardened_no_sandbox")
            self.assertFalse(d1["hmac_key"]["present"])
            self.assertEqual(d1["hmac_key"]["mode"], "ntfs-default")
        else:
            self.assertEqual(d1["hardening_state"], "hardened")
            self.assertTrue(d1["hmac_key"]["present"])
            self.assertEqual(d1["hmac_key"]["mode"], "0600")
        self.assertEqual(d1["legacy_findings"], [])
        self.assertEqual(d1["unresealed_plans"], [])
        self.assertEqual(
            {p["name"]: p["version"] for p in d1["plugins"]},
            {"verification@claude-harness": "0.3.0", "plan-engine@claude-harness": "0.3.0"},
        )

    def test_cmd_harden_win32_requires_opt_in_and_skips_hmac_key(self) -> None:
        harden_mod = _import_harden()
        parser = harden_mod.build_parser()

        with mock.patch.object(sys, "platform", "win32"):
            # Plain harden without --allow-uncontained-windows refuses
            args_plain = parser.parse_args(
                ["harden", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            )
            with self.assertRaises(harden_mod.RefusalError) as ctx:
                harden_mod.cmd_harden(args_plain)
            self.assertIn("--allow-uncontained-windows", str(ctx.exception))
            self.assertFalse((self.claude_dir / "settings.json").exists())
            self.assertFalse((self.claude_dir / "verify-state" / "hmac.key").exists())

            # --dry-run without opt-in must refuse identically to a live run
            args_dry_no_opt = parser.parse_args(
                ["harden", "--dry-run", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            )
            with self.assertRaises(harden_mod.RefusalError) as ctx_dry:
                harden_mod.cmd_harden(args_dry_no_opt)
            self.assertIn("--allow-uncontained-windows", str(ctx_dry.exception))

            # --dry-run with --allow-uncontained-windows succeeds without writing files
            args_dry_opt = parser.parse_args(
                [
                    "harden",
                    "--allow-uncontained-windows",
                    "--dry-run",
                    "--claude-dir",
                    str(self.claude_dir),
                    "--harness-dir",
                    str(REPO_ROOT),
                ]
            )
            rc_dry, dry_payload = harden_mod.cmd_harden(args_dry_opt)
            self.assertEqual(rc_dry, 0)
            self.assertTrue(dry_payload["dry_run"])
            self.assertFalse((self.claude_dir / "settings.json").exists())

            # Live harden with --allow-uncontained-windows enters hardened_no_sandbox without hmac.key
            args_opt = parser.parse_args(
                [
                    "harden",
                    "--allow-uncontained-windows",
                    "--claude-dir",
                    str(self.claude_dir),
                    "--harness-dir",
                    str(REPO_ROOT),
                ]
            )
            rc, payload = harden_mod.cmd_harden(args_opt)
            self.assertEqual(rc, 0)
            self.assertEqual(payload["hardening_state"], "hardened_no_sandbox")
            self.assertFalse((self.claude_dir / "verify-state" / "hmac.key").exists())

            hdata = json.loads((self.claude_dir / ".claude-harness-hardening.json").read_text(encoding="utf-8"))
            self.assertEqual(hdata["schema"], 3)
            self.assertIs(hdata.get("allow_uncontained_windows"), True)

            live = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
            self.assertIn("Read(~/_netrc)", live["permissions"]["deny"])
            self.assertIn("~/AppData/Local/uv/cache", live["sandbox"]["filesystem"]["allowWrite"])

            # Drift in an owned setting is repaired cleanly on re-harden without re-specifying the flag
            live["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"] = "0"
            (self.claude_dir / "settings.json").write_text(json.dumps(live, indent=2), encoding="utf-8")
            rc2, payload2 = harden_mod.cmd_harden(args_plain)
            self.assertEqual(rc2, 0)
            self.assertEqual(payload2["hardening_state"], "hardened_no_sandbox")
            repaired = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(repaired["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "1")
            hdata2 = json.loads((self.claude_dir / ".claude-harness-hardening.json").read_text(encoding="utf-8"))
            self.assertIs(hdata2.get("allow_uncontained_windows"), True)

    def test_cmd_check_and_status_win32_clean_in_hardened_no_sandbox(self) -> None:
        harden_mod = _import_harden()
        parser = harden_mod.build_parser()

        with mock.patch.object(sys, "platform", "win32"):
            rc_h, _ = harden_mod.cmd_harden(
                parser.parse_args(
                    [
                        "harden",
                        "--allow-uncontained-windows",
                        "--claude-dir",
                        str(self.claude_dir),
                        "--harness-dir",
                        str(REPO_ROOT),
                    ]
                )
            )
            self.assertEqual(rc_h, 0)

            rc_chk, chk_payload = harden_mod.cmd_check(
                parser.parse_args(["check", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)])
            )
            self.assertEqual(rc_chk, 0, chk_payload)
            self.assertEqual(chk_payload["status"], "clean")
            self.assertFalse(chk_payload["drift"])
            self.assertEqual(chk_payload["hardening_state"], "hardened_no_sandbox")

            rc_st, st_payload = harden_mod.cmd_status(
                parser.parse_args(["status", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)])
            )
            self.assertEqual(rc_st, 0)
            self.assertEqual(st_payload["hardening_state"], "hardened_no_sandbox")
            self.assertIs(st_payload["os_sandbox"], False)
            self.assertIs(st_payload["hmac_key"]["expected"], False)
            self.assertIs(st_payload["hmac_key"]["present"], False)

    def test_cmd_harden_win32_stray_hmac_key_refuses_and_rotate_purges(self) -> None:
        hs = _import_runtime_state()
        harden_mod = _import_harden()
        parser = harden_mod.build_parser()

        with mock.patch.object(sys, "platform", "win32"):
            rc_h, _ = harden_mod.cmd_harden(
                parser.parse_args(
                    [
                        "harden",
                        "--allow-uncontained-windows",
                        "--claude-dir",
                        str(self.claude_dir),
                        "--harness-dir",
                        str(REPO_ROOT),
                    ]
                )
            )
            self.assertEqual(rc_h, 0)

            # Seed stray hmac.key + sealed plan + check cache + stop state
            vdir = self.claude_dir / "verify-state"
            vdir.mkdir(parents=True, exist_ok=True)
            kpath = vdir / "hmac.key"
            kpath.write_bytes(b"k" * 32)

            ledger_obj = {"plan_id": "demo-win", "active_phase_id": "P1", "project_root": str(self.repo)}
            ledger_bytes = (json.dumps(ledger_obj, indent=2) + "\n").encode("utf-8")
            (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)
            ppath = hs._plan_state_path(str(self.home), str(self.state_dir), claude_dir=self.claude_dir)
            hs._atomic_write_json(
                ppath,
                {
                    "version": 1,
                    "state_dir": hs._canonical_path(str(self.state_dir)),
                    "project_root": hs._canonical_path(str(self.repo)),
                    "sealed": True,
                    "needs_reseal": False,
                    "ledger_hmac": "deadbeef" * 8,
                },
            )
            cpath = hs._checks_state_path(str(self.home), str(self.repo), claude_dir=self.claude_dir)
            hs._atomic_write_json(cpath, {"version": 1, "checks": {"k": {"cmd": "ruff"}}})

            # status and check report degraded_drift and ntfs-default mode
            _, st_drift = harden_mod.cmd_status(
                parser.parse_args(["status", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)])
            )
            self.assertEqual(st_drift["hardening_state"], "degraded_drift")
            self.assertIs(st_drift["hmac_key"]["expected"], False)
            self.assertIs(st_drift["hmac_key"]["present"], True)
            self.assertEqual(st_drift["hmac_key"]["mode"], "ntfs-default")
            self.assertIs(st_drift["hmac_key"]["valid_length"], True)

            rc_chk, chk_drift = harden_mod.cmd_check(
                parser.parse_args(["check", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)])
            )
            self.assertEqual(rc_chk, 1)
            self.assertTrue(chk_drift["drift"])

            # Plain harden refuses in degraded_drift
            with self.assertRaises(harden_mod.RefusalError) as ctx:
                harden_mod.cmd_harden(
                    parser.parse_args(
                        [
                            "harden",
                            "--allow-uncontained-windows",
                            "--claude-dir",
                            str(self.claude_dir),
                            "--harness-dir",
                            str(REPO_ROOT),
                        ]
                    )
                )
            self.assertIn("--rotate-key", str(ctx.exception))

            # --rotate-key unlinks stray hmac.key, purges caches, does NOT mint a new key
            rc_rot, rot_payload = harden_mod.cmd_harden(
                parser.parse_args(
                    [
                        "harden",
                        "--rotate-key",
                        "--claude-dir",
                        str(self.claude_dir),
                        "--harness-dir",
                        str(REPO_ROOT),
                    ]
                )
            )
            self.assertEqual(rc_rot, 0)
            self.assertEqual(rot_payload["hardening_state"], "hardened_no_sandbox")
            self.assertFalse(kpath.exists())
            self.assertEqual(list(vdir.glob("checks-*.json")), [])
            self.assertEqual(len(rot_payload["unresealed_plans"]), 1)
            self.assertTrue(hs.is_needs_reseal(str(self.home), str(self.state_dir), claude_dir=self.claude_dir))

            # --reseal-plans writes .ledger-digest unkeyed and clears needs_reseal without minting hmac.key
            rc_res, res_payload = harden_mod.cmd_harden(
                parser.parse_args(
                    [
                        "harden",
                        "--reseal-plans",
                        "--claude-dir",
                        str(self.claude_dir),
                        "--harness-dir",
                        str(REPO_ROOT),
                    ]
                )
            )
            self.assertEqual(rc_res, 0)
            self.assertEqual(res_payload["hardening_state"], "hardened_no_sandbox")
            self.assertFalse(kpath.exists())
            self.assertEqual(len(res_payload["resealed_plans"]), 1)
            self.assertEqual(res_payload["resealed_plans"][0]["status"], "resealed")
            self.assertFalse(hs.is_needs_reseal(str(self.home), str(self.state_dir), claude_dir=self.claude_dir))
            self.assertTrue((self.state_dir / ".ledger-digest").is_file())
            self.assertTrue(
                hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes, claude_dir=self.claude_dir)
            )


if __name__ == "__main__":
    unittest.main()
