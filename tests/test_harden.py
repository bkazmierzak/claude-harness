"""Tests for core/hardening-profile.json and core/harden.py (harden, unharden, check, status, RM-5, RM-6, RM-7)."""

from __future__ import annotations

import errno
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
TESTS_DIR = Path(__file__).resolve().parent
HARDENING_PROFILE_PATH = REPO_ROOT / "core" / "hardening-profile.json"
PROTECTED_PATHS_PATH = REPO_ROOT / "core" / "protected-paths.json"
HARDEN_PY = REPO_ROOT / "core" / "harden.py"
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"

for _p in (TESTS_DIR, CORE_RUNTIME_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import _harness_platform  # noqa: E402
from _reliability_helpers import fail_once_on_path, run_harden_main, snapshot_tree  # noqa: E402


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

        # 2. 3-slot backup rotation (mutating a --base key across 5 consecutive re-hardens)
        for idx in range(5):
            base_obj = json.loads(base_file.read_text(encoding="utf-8"))
            base_obj["model"] = f"base-model-{idx}"
            base_file.write_text(json.dumps(base_obj), encoding="utf-8")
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
        base_obj = json.loads(base_file.read_text(encoding="utf-8"))
        base_obj["model"] = "base-model-toctou"
        base_file.write_text(json.dumps(base_obj), encoding="utf-8")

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
            self.assertFalse(d1["hmac_key"]["expected"])
            self.assertIsNone(d1["hmac_key"]["mode"])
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

    def _win_opt(self) -> tuple[str, ...]:
        return ("--allow-uncontained-windows",) if sys.platform == "win32" else ()

    def test_harden_interrupted_on_hardening_metadata_write_recovers_and_unharden_works(self) -> None:
        # Subtest A: fresh harden crashes writing .claude-harness-hardening.json after settings.json succeeds
        cdir_a = self.tmp / "cdir-meta-a"
        cdir_a.mkdir(parents=True)
        (cdir_a / "settings.json").write_text(
            json.dumps({"theme": "solarized", "model": "user-orig"}), encoding="utf-8"
        )
        real_replace = _harness_platform.atomic_replace
        with mock.patch.object(
            _harness_platform,
            "atomic_replace",
            side_effect=fail_once_on_path(
                real_replace,
                lambda _s, d, *_a, **_k: os.path.basename(str(d)) == ".claude-harness-hardening.json",
            ),
        ):
            rc_fail, out_fail, err_fail, _ = run_harden_main(
                "harden", *self._win_opt(), "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT)
            )
        self.assertEqual(rc_fail, 1, out_fail + err_fail)
        self.assertTrue((cdir_a / ".claude-harness-hardening.pending.json").is_file())
        self.assertFalse((cdir_a / ".claude-harness-hardening.json").exists())

        rc_ok, out_ok, err_ok, _ = run_harden_main(
            "harden", *self._win_opt(), "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_ok, 0, out_ok + err_ok)
        self.assertFalse((cdir_a / ".claude-harness-hardening.pending.json").exists())
        self.assertTrue((cdir_a / ".claude-harness-hardening.json").is_file())

        rc_unh, out_unh, err_unh, _ = run_harden_main(
            "unharden", "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_unh, 0, out_unh + err_unh)
        self.assertEqual(
            json.loads((cdir_a / "settings.json").read_text(encoding="utf-8")),
            {"theme": "solarized", "model": "user-orig"},
        )

        # Subtest B: --base base1.json -> --base base2.json swap crash recovers pending metadata cleanly
        for mode in ("direct_unharden", "rerun_then_unharden"):
            with self.subTest(base_swap_recovery=mode):
                cdir_b = self.tmp / f"cdir-meta-b-{mode}"
                cdir_b.mkdir(parents=True)
                (cdir_b / "settings.json").write_text(json.dumps({"theme": "nord"}), encoding="utf-8")
                base1 = self.tmp / f"base1-{mode}.json"
                base2 = self.tmp / f"base2-{mode}.json"
                base1.write_text(json.dumps({"model": "base1", "env": {"BASE_VAR": "one"}}), encoding="utf-8")
                base2.write_text(json.dumps({"theme": "base2", "env": {"BASE_VAR": "two"}}), encoding="utf-8")

                rc1, o1, e1, _ = run_harden_main(
                    "harden", *self._win_opt(), "--base", str(base1), "--json",
                    "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT),
                )
                self.assertEqual(rc1, 0, o1 + e1)

                with mock.patch.object(
                    _harness_platform,
                    "atomic_replace",
                    side_effect=fail_once_on_path(
                        real_replace,
                        lambda _s, d, *_a, **_k: os.path.basename(str(d)) == ".claude-harness-hardening.json",
                    ),
                ):
                    rc_swap, o_swap, e_swap, _ = run_harden_main(
                        "harden", *self._win_opt(), "--base", str(base2), "--force", "--json",
                        "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT),
                    )
                self.assertEqual(rc_swap, 1, o_swap + e_swap)
                self.assertTrue((cdir_b / ".claude-harness-hardening.pending.json").is_file())
                pending_obj = json.loads(
                    (cdir_b / ".claude-harness-hardening.pending.json").read_text(encoding="utf-8")
                )
                self.assertEqual(
                    pending_obj["record"]["owned_base"]["scalars"]["theme"]["previous"],
                    "nord",
                )

                # Read-only check reconciles pending metadata without mutating files
                chk_rc, chk_o, chk_e, chk_d = run_harden_main(
                    "check", "--base", str(base2), "--json",
                    "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT),
                )
                self.assertEqual(chk_rc, 0, chk_o + chk_e)
                assert chk_d is not None
                self.assertEqual(chk_d["status"], "clean")
                self.assertTrue((cdir_b / ".claude-harness-hardening.pending.json").is_file())

                if mode == "rerun_then_unharden":
                    rc_rerun, o_re, e_re, _ = run_harden_main(
                        "harden", *self._win_opt(), "--base", str(base2), "--json",
                        "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT),
                    )
                    self.assertEqual(rc_rerun, 0, o_re + e_re)
                    self.assertFalse((cdir_b / ".claude-harness-hardening.pending.json").exists())
                    hdata_b = json.loads(
                        (cdir_b / ".claude-harness-hardening.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(
                        hdata_b["owned_base"]["scalars"]["theme"]["previous"],
                        "nord",
                    )

                rc_u, o_u, e_u, _ = run_harden_main(
                    "unharden", "--json", "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT)
                )
                self.assertEqual(rc_u, 0, o_u + e_u)
                self.assertFalse((cdir_b / ".claude-harness-hardening.pending.json").exists())
                self.assertFalse((cdir_b / ".claude-harness-hardening.json").exists())
                restored = json.loads((cdir_b / "settings.json").read_text(encoding="utf-8"))
                self.assertEqual(restored, {"theme": "base2", "env": {"BASE_VAR": "two"}})

                if mode == "rerun_then_unharden":
                    # Re-harden with base2 (preserving previous="nord" via re-seed) is already tested above;
                    # verify swapping base2 -> empty base after rerun restores user's original {"theme": "nord"}
                    cdir_b2 = self.tmp / "cdir-meta-b-empty-swap"
                    cdir_b2.mkdir(parents=True)
                    (cdir_b2 / "settings.json").write_text(json.dumps({"theme": "nord"}), encoding="utf-8")
                    base_empty = self.tmp / "base-empty.json"
                    base_empty.write_text(json.dumps({}), encoding="utf-8")
                    self.assertEqual(
                        run_harden_main(
                            "harden", *self._win_opt(), "--base", str(base1), "--json",
                            "--claude-dir", str(cdir_b2), "--harness-dir", str(REPO_ROOT),
                        )[0],
                        0,
                    )
                    with mock.patch.object(
                        _harness_platform,
                        "atomic_replace",
                        side_effect=fail_once_on_path(
                            real_replace,
                            lambda _s, d, *_a, **_k: os.path.basename(str(d)) == ".claude-harness-hardening.json",
                        ),
                    ):
                        self.assertEqual(
                            run_harden_main(
                                "harden", *self._win_opt(), "--base", str(base2), "--force", "--json",
                                "--claude-dir", str(cdir_b2), "--harness-dir", str(REPO_ROOT),
                            )[0],
                            1,
                        )
                    self.assertEqual(
                        run_harden_main(
                            "harden", *self._win_opt(), "--base", str(base_empty), "--json",
                            "--claude-dir", str(cdir_b2), "--harness-dir", str(REPO_ROOT),
                        )[0],
                        0,
                    )
                    self.assertEqual(
                        run_harden_main(
                            "unharden", "--json", "--claude-dir", str(cdir_b2), "--harness-dir", str(REPO_ROOT)
                        )[0],
                        0,
                    )
                    self.assertEqual(
                        json.loads((cdir_b2 / "settings.json").read_text(encoding="utf-8")),
                        {"theme": "nord"},
                    )

        # Subtest C: EIO before settings.json swap cleans up stale pending & does not persist win32 opt-in
        cdir_c = self.tmp / "cdir-pre-swap-win32"
        cdir_c.mkdir(parents=True)
        (cdir_c / "settings.json").write_text(json.dumps({"theme": "keep"}), encoding="utf-8")
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(
                _harness_platform,
                "atomic_replace",
                side_effect=fail_once_on_path(
                    real_replace,
                    lambda _s, d, *_a, **_k: os.path.basename(str(d)) == "settings.json",
                ),
            ),
        ):
            rc_pre, o_pre, e_pre, _ = run_harden_main(
                "harden", "--allow-uncontained-windows", "--json",
                "--claude-dir", str(cdir_c), "--harness-dir", str(REPO_ROOT),
            )
        self.assertEqual(rc_pre, 1, o_pre + e_pre)
        self.assertEqual(json.loads((cdir_c / "settings.json").read_text(encoding="utf-8")), {"theme": "keep"})
        self.assertFalse((cdir_c / ".claude-harness-hardening.json").exists())

        with mock.patch.object(sys, "platform", "win32"):
            # Plain harden without --allow-uncontained-windows MUST still refuse (opt-in not persisted)
            rc_no_opt, _, _, _ = run_harden_main(
                "harden", "--json", "--claude-dir", str(cdir_c), "--harness-dir", str(REPO_ROOT)
            )
            self.assertEqual(rc_no_opt, 1)
            rc_fin, o_fin, e_fin, _ = run_harden_main(
                "harden", "--allow-uncontained-windows", "--json",
                "--claude-dir", str(cdir_c), "--harness-dir", str(REPO_ROOT),
            )
            self.assertEqual(rc_fin, 0, o_fin + e_fin)
            self.assertFalse((cdir_c / ".claude-harness-hardening.pending.json").exists())

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key minting lifecycle")
    def test_harden_interrupted_during_mint_hmac_key_recovers_without_rotating_or_losing_backups(self) -> None:
        hs = _import_runtime_state()
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")

        real_mint = hs.mint_hmac_key
        with mock.patch.object(
            hs,
            "mint_hmac_key",
            side_effect=fail_once_on_path(real_mint, lambda *_a, **_k: True),
        ):
            rc1, o1, e1, _ = run_harden_main(
                "harden", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
            )
        self.assertEqual(rc1, 1, o1 + e1)
        baks_after_fail = sorted(self.claude_dir.glob("settings.json.bak.*-harness"))
        self.assertEqual(len(baks_after_fail), 1)
        self.assertEqual(json.loads(baks_after_fail[0].read_text(encoding="utf-8")), {"theme": "dark"})

        rc2, o2, e2, _ = run_harden_main(
            "harden", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc2, 0, o2 + e2)
        kpath = self.claude_dir / "verify-state" / "hmac.key"
        self.assertTrue(kpath.is_file())
        orig_key = kpath.read_bytes()
        self.assertEqual(len(orig_key), 32)
        self.assertEqual(sorted(self.claude_dir.glob("settings.json.bak.*-harness")), baks_after_fail)

        # Existing-key harden interrupted during mint_hmac_key does not rotate valid key on recovery
        base_file = self.tmp / "base-mint.json"
        base_file.write_text(json.dumps({"model": "m-next"}), encoding="utf-8")
        with mock.patch.object(
            hs,
            "mint_hmac_key",
            side_effect=fail_once_on_path(real_mint, lambda *_a, **_k: True),
        ):
            rc3, o3, e3, _ = run_harden_main(
                "harden", "--base", str(base_file), "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )
        self.assertEqual(rc3, 1, o3 + e3)
        rc4, o4, e4, _ = run_harden_main(
            "harden", "--base", str(base_file), "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc4, 0, o4 + e4)
        self.assertEqual(kpath.read_bytes(), orig_key)
        self.assertGreaterEqual(len(list(self.claude_dir.glob("settings.json.bak.*-harness"))), 1)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key degraded_drift rotation")
    def test_harden_rotate_key_from_degraded_drift_interrupted_never_retrusts_exposed_key(self) -> None:
        hs = _import_runtime_state()

        def _seed_drift_host(tag: str) -> tuple[Path, Path, Path, Path, bytes]:
            root_tmp = self.tmp / f"drift-{tag}"
            home_d = root_tmp / "home"
            cdir = home_d / ".claude"
            repo_d = root_tmp / "repo"
            sdir = root_tmp / "plan-state" / "projects" / "demo"
            cdir.mkdir(parents=True)
            repo_d.mkdir(parents=True)
            sdir.mkdir(parents=True)

            rc, o, e, _ = run_harden_main("harden", "--json", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT))
            self.assertEqual(rc, 0, o + e)
            kpath = cdir / "verify-state" / "hmac.key"
            old_key = kpath.read_bytes()

            ledger_obj = {"plan_id": "demo", "active_phase_id": "P1", "project_root": str(repo_d)}
            ledger_bytes = (json.dumps(ledger_obj, indent=2) + "\n").encode("utf-8")
            (sdir / "plan-ledger.json").write_bytes(ledger_bytes)
            hs.sign_ledger_host(str(home_d), str(sdir), ledger_bytes, claude_dir=cdir)
            hs.record_check_pass(str(home_d), str(repo_d), "pytest", "fp1", "cf1", "out1", claude_dir=cdir)
            repo_key = hashlib.sha256(os.path.realpath(str(repo_d)).encode("utf-8")).hexdigest()[:16]
            stop_file = cdir / "verify-state" / f"stop-{repo_key}.json"
            stop_file.write_text(json.dumps({"verified": ["poisoned"], "retries": {"s1": 1}}), encoding="utf-8")

            s = json.loads((cdir / "settings.json").read_text(encoding="utf-8"))
            s["sandbox"]["allowUnsandboxedCommands"] = True
            (cdir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")
            return home_d, cdir, sdir, stop_file, old_key

        # (a) EIO on settings.json atomic_replace: old exposed key & caches already revoked
        home_a, cdir_a, sdir_a, stop_a, old_key_a = _seed_drift_host("a")
        real_replace = _harness_platform.atomic_replace
        with mock.patch.object(
            _harness_platform,
            "atomic_replace",
            side_effect=fail_once_on_path(
                real_replace,
                lambda _s, d, *_a, **_k: os.path.basename(str(d)) == "settings.json",
            ),
        ):
            rc_a, o_a, e_a, _ = run_harden_main(
                "harden", "--rotate-key", "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT)
            )
        self.assertEqual(rc_a, 1, o_a + e_a)
        self.assertFalse((cdir_a / "verify-state" / "hmac.key").exists())
        self.assertEqual(list((cdir_a / "verify-state").glob("checks-*.json")), [])
        self.assertEqual(json.loads(stop_a.read_text(encoding="utf-8"))["verified"], [])
        self.assertTrue(hs.is_needs_reseal(str(home_a), str(sdir_a), claude_dir=cdir_a))
        self.assertNotEqual(hs.host_hardening_status(cdir_a)[0], "hardened")

        rc_a2, o_a2, e_a2, _ = run_harden_main(
            "harden", "--rotate-key", "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_a2, 0, o_a2 + e_a2)
        self.assertNotEqual((cdir_a / "verify-state" / "hmac.key").read_bytes(), old_key_a)
        self.assertEqual(hs.host_hardening_status(cdir_a)[0], "hardened")

        # (b) EIO mid-purge on checks-*.json unlink: error NOT swallowed, old key stays -> host stays degraded_drift
        home_b, cdir_b, _sdir_b, _stop_b, old_key_b = _seed_drift_host("b")
        real_path_unlink = Path.unlink
        with mock.patch.object(
            Path,
            "unlink",
            autospec=True,
            side_effect=fail_once_on_path(
                real_path_unlink,
                lambda self_p, *_a, **_k: os.path.basename(str(self_p)).startswith("checks-"),
            ),
        ):
            rc_b, o_b, e_b, _ = run_harden_main(
                "harden", "--rotate-key", "--json", "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT)
            )
        self.assertEqual(rc_b, 1, o_b + e_b)
        self.assertEqual((cdir_b / "verify-state" / "hmac.key").read_bytes(), old_key_b)
        self.assertEqual(hs.host_hardening_status(cdir_b)[0], "degraded_drift")
        self.assertIsNone(hs._read_trusted_hmac_key(str(home_b), claude_dir=cdir_b))

        rc_b2, o_b2, e_b2, _ = run_harden_main(
            "harden", "--rotate-key", "--json", "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_b2, 0, o_b2 + e_b2)
        self.assertEqual(list((cdir_b / "verify-state").glob("checks-*.json")), [])
        self.assertNotEqual((cdir_b / "verify-state" / "hmac.key").read_bytes(), old_key_b)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key reseal failure handling")
    def test_harden_rotate_key_with_reseal_failure_keeps_new_key_exits_1_and_reports_recovery(self) -> None:
        hs = _import_runtime_state()
        harden_mod = _import_harden()

        # (a) 2 plans where 1 has a corrupt ledger (skipped_corrupt_ledger)
        cdir_a = self.tmp / "reseal-a" / "home" / ".claude"
        home_a = cdir_a.parent
        repo1 = self.tmp / "reseal-a" / "repo1"
        repo2 = self.tmp / "reseal-a" / "repo2"
        sdir1 = self.tmp / "reseal-a" / "state" / "p1"
        sdir2 = self.tmp / "reseal-a" / "state" / "p2"
        for d in (cdir_a, repo1, repo2, sdir1, sdir2):
            d.mkdir(parents=True)

        self.assertEqual(
            run_harden_main("harden", "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT))[0],
            0,
        )
        old_key_a = (cdir_a / "verify-state" / "hmac.key").read_bytes()
        lb1 = (json.dumps({"plan_id": "p1", "active_phase_id": "P1", "project_root": str(repo1)}) + "\n").encode("utf-8")
        lb2 = (json.dumps({"plan_id": "p2", "active_phase_id": "P1", "project_root": str(repo2)}) + "\n").encode("utf-8")
        (sdir1 / "plan-ledger.json").write_bytes(lb1)
        (sdir2 / "plan-ledger.json").write_bytes(lb2)
        hs.sign_ledger_host(str(home_a), str(sdir1), lb1, claude_dir=cdir_a)
        hs.sign_ledger_host(str(home_a), str(sdir2), lb2, claude_dir=cdir_a)

        # Induce degraded_drift and corrupt p2's ledger
        s_a = json.loads((cdir_a / "settings.json").read_text(encoding="utf-8"))
        s_a["sandbox"]["allowUnsandboxedCommands"] = True
        (cdir_a / "settings.json").write_text(json.dumps(s_a, indent=2), encoding="utf-8")
        (sdir2 / "plan-ledger.json").write_text("{corrupt", encoding="utf-8")

        rc_a, out_a, err_a, data_a = run_harden_main(
            "harden", "--rotate-key", "--reseal-plans", "--json",
            "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_a, 1, out_a + err_a)
        assert data_a is not None
        new_key_a = (cdir_a / "verify-state" / "hmac.key").read_bytes()
        self.assertEqual(len(new_key_a), 32)
        self.assertNotEqual(new_key_a, old_key_a)
        self.assertEqual(data_a["status"], "partial_reseal_failure")
        self.assertIs(data_a["rotated_key"], True)
        self.assertEqual(data_a["resealed_count"], 1)
        self.assertEqual(len(data_a["failed_reseal_plans"]), 1)
        self.assertGreaterEqual(len(data_a["unresealed_plans"]), 1)
        self.assertEqual(data_a["recovery_action"], "claude-harness harden --reseal-plans")
        human_a = harden_mod._format_human(data_a)
        self.assertIn("resealed plans: 1", human_a)
        self.assertIn("claude-harness harden --reseal-plans", human_a)

        # Fix p2's ledger and recover with harden --reseal-plans without re-rotating key
        (sdir2 / "plan-ledger.json").write_bytes(lb2)
        rc_a_rec, out_a_rec, err_a_rec, data_a_rec = run_harden_main(
            "harden", "--reseal-plans", "--json", "--claude-dir", str(cdir_a), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_a_rec, 0, out_a_rec + err_a_rec)
        assert data_a_rec is not None
        self.assertEqual((cdir_a / "verify-state" / "hmac.key").read_bytes(), new_key_a)
        self.assertEqual(data_a_rec["unresealed_plans"], [])

        # (b) Injected EIO inside reseal_plans after rotation succeeded
        cdir_b = self.tmp / "reseal-b" / "home" / ".claude"
        home_b = cdir_b.parent
        repo_b = self.tmp / "reseal-b" / "repo"
        sdir_b = self.tmp / "reseal-b" / "state" / "p1"
        for d in (cdir_b, repo_b, sdir_b):
            d.mkdir(parents=True)
        self.assertEqual(
            run_harden_main("harden", "--json", "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT))[0],
            0,
        )
        old_key_b = (cdir_b / "verify-state" / "hmac.key").read_bytes()
        lb_b = (json.dumps({"plan_id": "pb", "active_phase_id": "P1", "project_root": str(repo_b)}) + "\n").encode("utf-8")
        (sdir_b / "plan-ledger.json").write_bytes(lb_b)
        hs.sign_ledger_host(str(home_b), str(sdir_b), lb_b, claude_dir=cdir_b)

        s_b = json.loads((cdir_b / "settings.json").read_text(encoding="utf-8"))
        s_b["sandbox"]["allowUnsandboxedCommands"] = True
        (cdir_b / "settings.json").write_text(json.dumps(s_b, indent=2), encoding="utf-8")

        with mock.patch.object(
            hs,
            "reseal_plans",
            side_effect=OSError(errno.EIO, "disk I/O failure during reseal"),
        ):
            rc_b, out_b, err_b, data_b = run_harden_main(
                "harden", "--rotate-key", "--reseal-plans", "--json",
                "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT),
            )
        self.assertEqual(rc_b, 1, out_b + err_b)
        assert data_b is not None
        new_key_b = (cdir_b / "verify-state" / "hmac.key").read_bytes()
        self.assertEqual(len(new_key_b), 32)
        self.assertNotEqual(new_key_b, old_key_b)
        self.assertIs(data_b["rotated_key"], True)
        self.assertEqual(data_b["status"], "partial_reseal_failure")
        self.assertEqual(len(data_b["unresealed_plans"]), 1)
        self.assertTrue(data_b.get("error"))
        self.assertEqual(data_b["recovery_action"], "claude-harness harden --reseal-plans")

        rc_b_rec, out_b_rec, err_b_rec, _ = run_harden_main(
            "harden", "--reseal-plans", "--json", "--claude-dir", str(cdir_b), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_b_rec, 0, out_b_rec + err_b_rec)
        self.assertEqual((cdir_b / "verify-state" / "hmac.key").read_bytes(), new_key_b)

    def test_harden_corrupt_hardening_metadata_refuses_unless_force_in_harden_and_unharden(self) -> None:
        self.claude_dir.mkdir(parents=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
        self.assertEqual(
            run_harden_main(
                "harden", *self._win_opt(), "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
            )[0],
            0,
        )
        hpath = self.claude_dir / ".claude-harness-hardening.json"
        hpath.write_text("{corrupt metadata", encoding="utf-8")
        before = snapshot_tree(self.claude_dir)

        for cmd in ("harden", "unharden"):
            rc, out, err, data = run_harden_main(
                cmd,
                *(self._win_opt() if cmd == "harden" else ()),
                "--json",
                "--claude-dir",
                str(self.claude_dir),
                "--harness-dir",
                str(REPO_ROOT),
            )
            self.assertEqual(rc, 1, out + err)
            assert data is not None
            self.assertEqual(data["status"], "refused")
            self.assertEqual(snapshot_tree(self.claude_dir), before)

        rc_hf, out_hf, err_hf, _ = run_harden_main(
            "harden", *self._win_opt(), "--force", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_hf, 0, out_hf + err_hf)
        self.assertEqual(json.loads(hpath.read_text(encoding="utf-8"))["schema"], 3)

        hpath.write_text("{corrupt metadata", encoding="utf-8")
        rc_uf, out_uf, err_uf, _ = run_harden_main(
            "unharden", "--force", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_uf, 0, out_uf + err_uf)
        self.assertFalse(hpath.exists())

    def test_harden_and_unharden_dry_run_strict_tree_non_mutation(self) -> None:
        self.claude_dir.mkdir(parents=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")

        before_unhardened = snapshot_tree(self.claude_dir)
        rc0, o0, e0, _ = run_harden_main(
            "harden", *self._win_opt(), "--dry-run", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc0, 0, o0 + e0)
        self.assertEqual(snapshot_tree(self.claude_dir), before_unhardened)

        self.assertEqual(
            run_harden_main(
                "harden", *self._win_opt(), "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )[0],
            0,
        )
        # Seed plan-state + verify-state artifacts
        (self.claude_dir / "plan-state" / "projects" / "d1").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "plan-state" / "projects" / "d1" / "plan-ledger.json").write_text("{}", encoding="utf-8")
        (self.claude_dir / "verify-state").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "verify-state" / "checks-abc.json").write_text("{}", encoding="utf-8")

        before_unh = snapshot_tree(self.claude_dir)
        rc_u, ou, eu, _ = run_harden_main(
            "unharden", "--purge-state", "--dry-run", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_u, 0, ou + eu)
        self.assertEqual(snapshot_tree(self.claude_dir), before_unh)

        # Induce degraded_drift and test harden --rotate-key --reseal-plans --dry-run
        s = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
        s["sandbox"]["allowUnsandboxedCommands"] = True
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")
        before_rot = snapshot_tree(self.claude_dir)
        rc_r, orot, erot, _ = run_harden_main(
            "harden", "--rotate-key", "--reseal-plans", "--dry-run", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_r, 0, orot + erot)
        self.assertEqual(snapshot_tree(self.claude_dir), before_rot)

    def test_harden_noop_reruns_and_toctou_retain_original_backup(self) -> None:
        harden_mod = _import_harden()
        self.claude_dir.mkdir(parents=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "user-original"}), encoding="utf-8")
        base_file = self.tmp / "base-noop.json"
        base_file.write_text(json.dumps({"model": "m0"}), encoding="utf-8")

        with mock.patch("time.strftime", return_value="20260101-000000"):
            rc0, o0, e0, _ = run_harden_main(
                "harden", *self._win_opt(), "--base", str(base_file), "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )
        self.assertEqual(rc0, 0, o0 + e0)
        orig_baks = sorted(self.claude_dir.glob("settings.json.bak.*-harness"))
        self.assertEqual(len(orig_baks), 1)
        orig_bak_content = orig_baks[0].read_text(encoding="utf-8")

        for idx in range(1, 5):
            with mock.patch("time.strftime", return_value=f"20260101-00000{idx}"):
                rc_n, o_n, e_n, d_n = run_harden_main(
                    "harden", *self._win_opt(), "--base", str(base_file), "--reseal-plans", "--json",
                    "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
                )
            self.assertEqual(rc_n, 0, o_n + e_n)
            assert d_n is not None
            self.assertIsNone(d_n["backup_path"])

        # Trigger a TOCTOU refusal on a real --base change: backup must NOT occur before TOCTOU check
        base_file.write_text(json.dumps({"model": "m1"}), encoding="utf-8")

        def _concurrent_edit() -> None:
            p = self.claude_dir / "settings.json"
            d = json.loads(p.read_text(encoding="utf-8"))
            d["concurrent"] = True
            p.write_text(json.dumps(d, indent=2), encoding="utf-8")

        args = harden_mod.build_parser().parse_args(
            [
                "harden",
                *self._win_opt(),
                "--base",
                str(base_file),
                "--claude-dir",
                str(self.claude_dir),
                "--harness-dir",
                str(REPO_ROOT),
            ]
        )
        with (
            mock.patch("time.strftime", return_value="20260101-000009"),
            self.assertRaises(harden_mod.RefusalError),
        ):
            harden_mod.cmd_harden(args, _pre_swap_hook=_concurrent_edit)

        self.assertEqual(sorted(self.claude_dir.glob("settings.json.bak.*-harness")), orig_baks)
        self.assertEqual(orig_baks[0].read_text(encoding="utf-8"), orig_bak_content)


if __name__ == "__main__":
    unittest.main()
