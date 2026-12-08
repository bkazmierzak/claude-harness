"""Tests for core/hardening-profile.json and core/harden.py (harden, unharden, check, status, RM-5, RM-6, RM-7)."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import shutil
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
            stdin=subprocess.DEVNULL,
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

        # Unharden with --purge-state removes verify-state ONLY and preserves plan-state
        unh_purge = self._run_cli("unharden", "--purge-state", "--json")
        self.assertEqual(unh_purge.returncode, 0, unh_purge.stdout + unh_purge.stderr)
        purge_data = json.loads(unh_purge.stdout)
        # harden --allow-uncontained-windows creates no verify-state on Windows
        # (see the hmac.key check above), so there is nothing to purge there.
        self.assertEqual(purge_data["purged_paths"], [] if sys.platform == "win32" else ["verify-state"])
        self.assertFalse(purge_data["purged_plan_state"])
        self.assertFalse((self.claude_dir / "verify-state").exists())
        self.assertTrue((self.claude_dir / "plan-state" / "projects" / "p1" / "plan-ledger.json").is_file())

        # Unharden with --purge-plan-state on non-TTY without --yes/--force refuses and preserves plan-state
        unh_plan_refuse = self._run_cli("unharden", "--purge-plan-state", "--json")
        self.assertEqual(unh_plan_refuse.returncode, 1, unh_plan_refuse.stdout + unh_plan_refuse.stderr)
        self.assertEqual(json.loads(unh_plan_refuse.stdout)["status"], "refused")
        self.assertTrue((self.claude_dir / "plan-state" / "projects" / "p1" / "plan-ledger.json").is_file())

        # Unharden with --purge-plan-state --yes deletes plan-state and lists discovered plans
        unh_plan_yes = self._run_cli("unharden", "--purge-plan-state", "--yes", "--json")
        self.assertEqual(unh_plan_yes.returncode, 0, unh_plan_yes.stdout + unh_plan_yes.stderr)
        plan_yes_data = json.loads(unh_plan_yes.stdout)
        self.assertTrue(plan_yes_data["purged_plan_state"])
        self.assertEqual(len(plan_yes_data["plan_state_entries"]), 1)
        self.assertEqual(plan_yes_data["plan_state_entries"][0]["key"], "p1")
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
        rc_u, ou, eu, du = run_harden_main(
            "unharden", "--purge-state", "--dry-run", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_u, 0, ou + eu)
        assert du is not None
        self.assertEqual(du["purged_paths"], ["verify-state"])
        self.assertIs(du["purged_plan_state"], False)
        self.assertEqual(snapshot_tree(self.claude_dir), before_unh)

        rc_up, oup, eup, dup = run_harden_main(
            "unharden", "--purge-plan-state", "--dry-run", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_up, 0, oup + eup)
        assert dup is not None
        self.assertIs(dup["purged_plan_state"], True)
        self.assertEqual(len(dup["plan_state_entries"]), 1)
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

    def _run_bash_cli(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        cli_path: Path | None = None,
        env_extra: dict[str, str] | None = None,
        stdin_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["USERPROFILE"] = str(self.home)
        env["CLAUDE_DIR"] = str(self.claude_dir)
        env.pop("CLAUDE_CONFIG_DIR", None)
        if env_extra:
            env.update(env_extra)
        target_cli = cli_path or (REPO_ROOT / "bin" / "claude-harness")
        bash_exe = "bash"
        if sys.platform == "win32":
            for cand in (
                os.environ.get("CLAUDE_CODE_GIT_BASH_PATH", ""),
                r"C:\Program Files\Git\bin\bash.exe",
                r"C:\Program Files\Git\usr\bin\bash.exe",
            ):
                if cand and os.path.isfile(cand):
                    bash_exe = cand
                    break
        if stdin_text is not None:
            return subprocess.run(
                [bash_exe, str(target_cli), *args],
                cwd=str(cwd or REPO_ROOT),
                env=env,
                input=stdin_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        return subprocess.run(
            [bash_exe, str(target_cli), *args],
            cwd=str(cwd or REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    def _project_state_dir(self, root: Path) -> Path:
        canon = _harness_platform.canonical_path(str(root))
        key_str = _harness_platform.path_key_str(canon)
        base_src = canon.replace("\\", "/").rstrip("/")
        import re

        base = re.sub(r"[^A-Za-z0-9._-]", "-", os.path.basename(base_src) or "root")[:40]
        key = f"{base}-{hashlib.sha256(key_str.encode('utf-8')).hexdigest()[:10]}"
        return self.claude_dir / "plan-state" / "projects" / key

    def test_unharden_purge_alias_and_interactive_tty_purge_plan_state_confirmation(self) -> None:
        harden_mod = _import_harden()
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
        self.assertEqual(
            run_harden_main(
                "harden", *self._win_opt(), "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
            )[0],
            0,
        )
        pdir = self.claude_dir / "plan-state" / "projects" / "demo-proj"
        pdir.mkdir(parents=True)
        (pdir / "plan-ledger.json").write_text(json.dumps({"plan_id": "demo-plan"}), encoding="utf-8")
        (pdir / "archive" / "old-1").mkdir(parents=True)
        (self.claude_dir / "verify-state").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "verify-state" / "checks-abc.json").write_text("{}", encoding="utf-8")

        # --purge (legacy alias for --purge-state) deletes verify-state/ and preserves plan-state/
        rc_alias, oa, ea, da = run_harden_main(
            "unharden", "--purge", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_alias, 0, oa + ea)
        assert da is not None
        self.assertEqual(da["purged_paths"], ["verify-state"])
        self.assertIs(da["purged_plan_state"], False)
        self.assertFalse((self.claude_dir / "verify-state").exists())
        self.assertTrue((pdir / "plan-ledger.json").is_file())

        # Re-harden, then test TTY confirmation abort (n) -> refuses without deleting anything
        self.assertEqual(
            run_harden_main(
                "harden", *self._win_opt(), "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
            )[0],
            0,
        )

        class _FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        fake_in_no = _FakeTTY("n\n")
        out_no = io.StringIO()
        err_no = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", fake_in_no),
            mock.patch.object(sys, "stdout", out_no),
            mock.patch.object(sys, "stderr", err_no),
        ):
            rc_no = harden_mod.main(
                ["unharden", "--purge-plan-state", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            )
        self.assertEqual(rc_no, 1)
        self.assertIn("demo-plan", err_no.getvalue())
        self.assertIn("Delete plan-state/ permanently? [y/N]", err_no.getvalue())
        self.assertEqual(json.loads(out_no.getvalue())["status"], "refused")
        self.assertTrue((self.claude_dir / ".claude-harness-hardening.json").is_file())
        self.assertTrue((pdir / "plan-ledger.json").is_file())

        # TTY confirmation accept (y) -> deletes plan-state/ and unhardens; stdout stays pure JSON
        fake_in_yes = _FakeTTY("y\n")
        out_yes = io.StringIO()
        err_yes = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", fake_in_yes),
            mock.patch.object(sys, "stdout", out_yes),
            mock.patch.object(sys, "stderr", err_yes),
        ):
            rc_yes = harden_mod.main(
                ["unharden", "--purge-plan-state", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            )
        self.assertEqual(rc_yes, 0, err_yes.getvalue())
        self.assertIn("demo-plan", err_yes.getvalue())
        self.assertIn("Delete plan-state/ permanently? [y/N]", err_yes.getvalue())
        yes_data = json.loads(out_yes.getvalue())
        self.assertIs(yes_data["purged_plan_state"], True)
        self.assertFalse((self.claude_dir / "plan-state").exists())
        self.assertFalse((self.claude_dir / ".claude-harness-hardening.json").exists())

        # --purge-plan-state --force also bypasses TTY check
        (self.claude_dir / "plan-state" / "projects" / "p2").mkdir(parents=True)
        (self.claude_dir / "plan-state" / "projects" / "p2" / "plan-ledger.json").write_text("{}", encoding="utf-8")
        rc_f, of, ef, df = run_harden_main(
            "unharden", "--purge-plan-state", "--force", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_f, 0, of + ef)
        assert df is not None
        self.assertIs(df["purged_plan_state"], True)
        self.assertFalse((self.claude_dir / "plan-state").exists())

    def test_cli_uninstall_purge_state_vs_purge_plan_state(self) -> None:
        bin_dir = self.tmp / "bin"
        share_dir = self.tmp / "share"
        bin_dir.mkdir(parents=True)
        share_dir.mkdir(parents=True)
        shutil.copytree(REPO_ROOT / "core", share_dir / "core")
        shutil.copytree(REPO_ROOT / "bin", share_dir / "bin")
        shutil.copy2(REPO_ROOT / "VERSION", share_dir / "VERSION")
        cli = bin_dir / "claude-harness"
        shutil.copy2(REPO_ROOT / "bin" / "claude-harness", cli)
        if sys.platform != "win32":
            os.chmod(cli, 0o755)

        env_extra = {
            "CLAUDE_HARNESS_BIN_DIR": str(bin_dir),
            "CLAUDE_HARNESS_SHARE_DIR": str(share_dir),
        }
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "nord"}), encoding="utf-8")
        h_res = self._run_bash_cli(["harden", *self._win_opt()], cli_path=cli, env_extra=env_extra)
        self.assertEqual(h_res.returncode, 0, h_res.stdout + h_res.stderr)

        pdir = self.claude_dir / "plan-state" / "projects" / "keep-me"
        pdir.mkdir(parents=True)
        (pdir / "plan-ledger.json").write_text(json.dumps({"plan_id": "keep-plan"}), encoding="utf-8")
        (self.claude_dir / "verify-state").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "verify-state" / "checks-1.json").write_text("{}", encoding="utf-8")

        # Non-TTY uninstall --purge-plan-state without --yes refuses and removes nothing
        ref_res = self._run_bash_cli(["uninstall", "--purge-plan-state"], cli_path=cli, env_extra=env_extra)
        self.assertEqual(ref_res.returncode, 1, ref_res.stdout + ref_res.stderr)
        self.assertTrue(cli.is_file())
        self.assertTrue(share_dir.is_dir())
        self.assertTrue((pdir / "plan-ledger.json").is_file())
        self.assertTrue((self.claude_dir / ".claude-harness-hardening.json").is_file())

        # Dry-run uninstall --purge-plan-state previews without removing anything
        dry_res = self._run_bash_cli(["uninstall", "--purge-plan-state", "--dry-run", "--json"], cli_path=cli, env_extra=env_extra)
        self.assertEqual(dry_res.returncode, 0, dry_res.stdout + dry_res.stderr)
        dry_data = json.loads(dry_res.stdout)
        self.assertIs(dry_data["unharden"]["purged_plan_state"], True)
        self.assertEqual(dry_data["unharden"]["plan_state_entries"][0]["plan_id"], "keep-plan")
        self.assertTrue((pdir / "plan-ledger.json").is_file())

        # Uninstall --purge-state removes verify-state/ + CLI/share, while preserving plan-state/
        u_state = self._run_bash_cli(["uninstall", "--purge-state", "--json"], cli_path=cli, env_extra=env_extra)
        self.assertEqual(u_state.returncode, 0, u_state.stdout + u_state.stderr)
        u_state_data = json.loads(u_state.stdout)
        self.assertEqual(u_state_data["unharden"]["purged_paths"], ["verify-state"])
        self.assertIs(u_state_data["unharden"]["purged_plan_state"], False)
        self.assertFalse((self.claude_dir / "verify-state").exists())
        self.assertTrue((pdir / "plan-ledger.json").is_file())
        self.assertFalse(cli.exists())
        self.assertFalse(share_dir.exists())

        # Re-stage CLI/share & harden, then test uninstall --purge-plan-state --yes
        share_dir.mkdir(parents=True)
        shutil.copytree(REPO_ROOT / "core", share_dir / "core")
        shutil.copytree(REPO_ROOT / "bin", share_dir / "bin")
        shutil.copy2(REPO_ROOT / "VERSION", share_dir / "VERSION")
        shutil.copy2(REPO_ROOT / "bin" / "claude-harness", cli)
        if sys.platform != "win32":
            os.chmod(cli, 0o755)
        self.assertEqual(self._run_bash_cli(["harden", *self._win_opt()], cli_path=cli, env_extra=env_extra).returncode, 0)
        u_plan = self._run_bash_cli(["uninstall", "--purge-plan-state", "--yes", "--json"], cli_path=cli, env_extra=env_extra)
        self.assertEqual(u_plan.returncode, 0, u_plan.stdout + u_plan.stderr)
        u_plan_data = json.loads(u_plan.stdout)
        self.assertIs(u_plan_data["unharden"]["purged_plan_state"], True)
        self.assertFalse((self.claude_dir / "plan-state").exists())
        self.assertFalse(cli.exists())
        self.assertFalse(share_dir.exists())

    @unittest.skipIf(sys.platform == "win32", "POSIX reseal-plan flow")
    def test_reseal_plan_target_resolution_diff_summary_prompts_verdicts_and_checkpoint(self) -> None:
        hs = _import_runtime_state()
        harden_mod = _import_harden()
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
        self.assertEqual(
            run_harden_main("harden", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT))[0],
            0,
        )

        # Create real git repo + subdir + sibling untouched plan
        git_repo = self.tmp / "git-proj"
        subdir = git_repo / "pkg" / "sub"
        subdir.mkdir(parents=True)
        subprocess.run(["git", "init"], cwd=str(git_repo), capture_output=True, check=True)
        sdir = self._project_state_dir(git_repo)
        sdir.mkdir(parents=True)

        sibling_sdir = self.claude_dir / "plan-state" / "projects" / "sibling-plan"
        sibling_sdir.mkdir(parents=True)
        sib_bytes = (json.dumps({"plan_id": "sib", "active_phase_id": "P1", "phases": []}) + "\n").encode("utf-8")
        (sibling_sdir / "plan-ledger.json").write_bytes(sib_bytes)
        sib_sig = hs.sign_ledger_host(str(self.home), str(sibling_sdir), sib_bytes, claude_dir=self.claude_dir)
        assert sib_sig is not None

        orig_obj = {
            "plan_id": "git-demo",
            "project_root": str(git_repo),
            "active_phase_id": "P1",
            "phases": [
                {
                    "id": "P1",
                    "title": "Phase one",
                    "status": "in_progress",
                    "allowed_paths": ["pkg/**"],
                    "acceptance_criteria": [
                        {"id": "P1-AC1", "description": "First", "passes": False},
                    ],
                }
            ],
        }
        orig_bytes = (json.dumps(orig_obj, indent=2) + "\n").encode("utf-8")
        ledger_path = sdir / "plan-ledger.json"
        ledger_path.write_bytes(orig_bytes)
        hs.sign_ledger_host(str(self.home), str(sdir), orig_bytes, claude_dir=self.claude_dir)
        (sdir / ".ledger-digest").write_text(
            hs._sha256_bytes(hs._canonical_json_bytes(orig_obj)) + "\n", encoding="utf-8"
        )
        verdict = {"phase_id": "P1", "verdict": "PASS", "tree_fingerprint": "fp-1"}
        hs.issue_cli_ticket(
            str(self.home), str(sdir), "t-v", "record-verdict",
            hashlib.sha256(orig_bytes).hexdigest(),
            agent_type="plan-engine:phase-verifier",
            claude_dir=self.claude_dir,
        )
        self.assertTrue(
            hs.consume_cli_ticket_and_sign(
                str(self.home), str(sdir), "t-v", orig_bytes, verdict_record=verdict, claude_dir=self.claude_dir
            )
        )
        hs.record_gate_pass(str(self.home), str(sdir), "P1", "fp-1", "dig-1", claude_dir=self.claude_dir)
        (sdir / "decisions-adr.jsonl").write_text('{"id":"ADR-1"}\n', encoding="utf-8")

        # 1. Target resolution across: project_root, subdir, state_dir, plan-ledger.json, default cwd (.)
        for tgt in (str(git_repo), str(subdir), str(sdir), str(ledger_path)):
            rc_alr, o_alr, e_alr, d_alr = run_harden_main(
                "reseal-plan", tgt, "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
            )
            self.assertEqual(rc_alr, 0, o_alr + e_alr)
            assert d_alr is not None
            self.assertEqual(d_alr["status"], "already_sealed")

        # Default '.' from subdir
        old_cwd = os.getcwd()
        try:
            os.chdir(str(subdir))
            rc_dot, o_dot, e_dot, d_dot = run_harden_main(
                "reseal-plan", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
            )
            self.assertEqual(rc_dot, 0, o_dot + e_dot)
            assert d_dot is not None
            self.assertEqual(d_dot["status"], "already_sealed")
        finally:
            os.chdir(old_cwd)

        # Missing target -> UsageError (exit 2)
        rc_miss, o_miss, e_miss, _ = run_harden_main(
            "reseal-plan", str(self.tmp / "no-such-project"), "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_miss, 2, o_miss + e_miss)

        # 2. Tamper ledger with 4-space indent + seed stale checkpoint + reminder state
        edited_obj = json.loads(orig_bytes.decode("utf-8"))
        edited_obj["phases"][0]["acceptance_criteria"][0]["passes"] = True
        edited_raw = (json.dumps(edited_obj, indent=4) + "\n").encode("utf-8")
        ledger_path.write_bytes(edited_raw)
        (sdir / ".last-reminder-state.json").write_text('{"tampered":true}\n', encoding="utf-8")
        cp_path = sdir / "reconcile-checkpoint.md"
        cp_path.write_text(
            "# PLAN CHECKPOINT — git-demo\n"
            "!! LEDGER TAMPER DETECTED — plan-ledger.json changed outside ledger-cli.py !!\n"
            "## Next step\n"
            "plan-ledger.json was modified outside ledger-cli.py.\n",
            encoding="utf-8",
        )

        # Dry-run shows unified diff and does not mutate disk
        rc_dry, o_dry, e_dry, d_dry = run_harden_main(
            "reseal-plan", str(git_repo), "--dry-run", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_dry, 0, o_dry + e_dry)
        assert d_dry is not None
        self.assertEqual(d_dry["status"], "would_reseal")
        self.assertIs(d_dry["has_previous_snapshot"], True)
        self.assertIn("--- sealed/plan-ledger.json", d_dry["diff"])
        self.assertIn('"passes": true', d_dry["diff"])
        self.assertIn("!! LEDGER TAMPER DETECTED", cp_path.read_text(encoding="utf-8"))
        self.assertTrue((sdir / ".last-reminder-state.json").exists())

        # Non-TTY without --yes refuses (exit 1)
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            rc_nontty, o_nt, e_nt, d_nt = run_harden_main(
                "reseal-plan", str(git_repo), "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )
        self.assertEqual(rc_nontty, 1, o_nt + e_nt)
        assert d_nt is not None
        self.assertEqual(d_nt["status"], "refused")

        # Interactive TTY prompt: 'n' aborts without resealing
        class _FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        out_n = io.StringIO()
        err_n = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", _FakeTTY("n\n")),
            mock.patch.object(sys, "stdout", out_n),
            mock.patch.object(sys, "stderr", err_n),
        ):
            rc_abort = harden_mod.main(
                ["reseal-plan", str(git_repo), "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            )
        self.assertEqual(rc_abort, 1)
        self.assertIn("--- sealed/plan-ledger.json", err_n.getvalue())
        self.assertIn("Reseal this plan? [y/N]", err_n.getvalue())
        self.assertFalse(hs.verify_ledger_hmac(str(self.home), str(sdir), edited_raw, claude_dir=self.claude_dir))

        # Interactive TTY prompt: 'y' reseals, preserves verdicts/gate_passes, cleans reminder & checkpoint
        out_y = io.StringIO()
        err_y = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", _FakeTTY("y\n")),
            mock.patch.object(sys, "stdout", out_y),
            mock.patch.object(sys, "stderr", err_y),
        ):
            rc_acc = harden_mod.main(
                ["reseal-plan", str(git_repo), "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
            )
        self.assertEqual(rc_acc, 0, err_y.getvalue())
        acc_data = json.loads(out_y.getvalue())
        self.assertEqual(acc_data["status"], "resealed")
        self.assertEqual(acc_data["preserved_verdicts"], 1)
        self.assertEqual(acc_data["preserved_gate_passes"], 1)
        self.assertIs(acc_data["checkpoint_refreshed"], True)
        self.assertEqual(ledger_path.read_bytes(), edited_raw)
        self.assertTrue(hs.verify_ledger_hmac(str(self.home), str(sdir), edited_raw, claude_dir=self.claude_dir))
        self.assertTrue(hs.verify_verdict_hmac(str(self.home), str(sdir), verdict, claude_dir=self.claude_dir))
        self.assertTrue(hs.lookup_gate_pass(str(self.home), str(sdir), "P1", "fp-1", "dig-1", claude_dir=self.claude_dir))
        self.assertFalse((sdir / ".last-reminder-state.json").exists())
        self.assertNotIn("!! LEDGER TAMPER DETECTED", cp_path.read_text(encoding="utf-8"))
        # Sibling plan still valid
        self.assertTrue(hs.verify_ledger_hmac(str(self.home), str(sibling_sdir), sib_bytes, claude_dir=self.claude_dir))

        # 3. Missing host snapshot fallback -> structured summary shown, then --yes reseals
        hs._plan_sealed_snapshot_path(str(self.home), str(sdir), claude_dir=self.claude_dir).unlink()
        (sdir / ".ledger-digest").unlink()
        rc_sum, o_sum, e_sum, _ = run_harden_main(
            "reseal-plan", str(sdir), "--dry-run",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_sum, 0, o_sum + e_sum)
        self.assertIn("git-demo", o_sum)
        self.assertIn("ADRs: 1", o_sum)
        self.assertIn("P1", o_sum)
        rc_yes, o_yes, e_yes, d_yes = run_harden_main(
            "reseal-plan", str(sdir), "--yes", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_yes, 0, o_yes + e_yes)
        assert d_yes is not None
        self.assertEqual(d_yes["status"], "resealed")

        # 4. Corrupt plan-ledger.json -> RefusalError (exit 1)
        ledger_path.write_text("{corrupt", encoding="utf-8")
        rc_cor, o_cor, e_cor, d_cor = run_harden_main(
            "reseal-plan", str(sdir), "--yes", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_cor, 1, o_cor + e_cor)
        assert d_cor is not None
        self.assertEqual(d_cor["status"], "refused")

    def test_reseal_plan_refuses_unhardened_and_degraded_drift(self) -> None:
        sdir = self.state_dir
        raw = (json.dumps({"plan_id": "demo", "active_phase_id": "P1", "phases": []}) + "\n").encode("utf-8")
        (sdir / "plan-ledger.json").write_bytes(raw)

        # Unhardened -> exit 1
        rc_unh, o_unh, e_unh, d_unh = run_harden_main(
            "reseal-plan", str(sdir), "--yes", "--json",
            "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
        )
        self.assertEqual(rc_unh, 1, o_unh + e_unh)
        assert d_unh is not None
        self.assertEqual(d_unh["status"], "refused")

        if sys.platform != "win32":
            self.assertEqual(
                run_harden_main("harden", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT))[0],
                0,
            )
            # Induce degraded_drift
            s = json.loads((self.claude_dir / "settings.json").read_text(encoding="utf-8"))
            s["sandbox"]["allowUnsandboxedCommands"] = True
            (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

            rc_dr, o_dr, e_dr, d_dr = run_harden_main(
                "reseal-plan", str(sdir), "--yes", "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )
            self.assertEqual(rc_dr, 1, o_dr + e_dr)
            assert d_dr is not None
            self.assertEqual(d_dr["status"], "refused")

    def test_reseal_plan_win32_hardened_no_sandbox(self) -> None:
        sdir = self.state_dir
        raw = b'{\n  "plan_id": "win-demo",\n  "active_phase_id": "P1",\n  "phases": []\n}\n'
        (sdir / "plan-ledger.json").write_bytes(raw)
        with mock.patch.object(sys, "platform", "win32"):
            self.assertEqual(
                run_harden_main(
                    "harden", "--allow-uncontained-windows", "--json",
                    "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
                )[0],
                0,
            )
            rc_res, o_res, e_res, d_res = run_harden_main(
                "reseal-plan", str(sdir), "--yes", "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )
            self.assertEqual(rc_res, 0, o_res + e_res)
            assert d_res is not None
            self.assertEqual(d_res["status"], "resealed")
            self.assertFalse((self.claude_dir / "verify-state" / "hmac.key").exists())
            self.assertTrue((sdir / ".ledger-digest").is_file())
            self.assertEqual((sdir / ".ledger.last-good.json").read_bytes(), raw)

            rc_alr, _, _, d_alr = run_harden_main(
                "reseal-plan", str(sdir), "--json",
                "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT),
            )
            self.assertEqual(rc_alr, 0)
            assert d_alr is not None
            self.assertEqual(d_alr["status"], "already_sealed")

    @unittest.skipIf(sys.platform == "win32", "POSIX status tampered_plans flow")
    def test_status_reports_tampered_plans_and_recovery_commands(self) -> None:
        hs = _import_runtime_state()
        self.assertEqual(
            run_harden_main("harden", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT))[0],
            0,
        )

        # 1. Clean sealed plan
        s_ok = self.tmp / "plans" / "ok"
        r_ok = self.tmp / "repos" / "ok"
        s_ok.mkdir(parents=True)
        r_ok.mkdir(parents=True)
        d_ok = {"plan_id": "ok", "project_root": str(r_ok), "phases": []}
        b_ok = (json.dumps(d_ok) + "\n").encode("utf-8")
        (s_ok / "plan-ledger.json").write_bytes(b_ok)
        (s_ok / ".ledger-digest").write_text(
            hs._sha256_bytes(hs._canonical_json_bytes(d_ok)) + "\n",
            encoding="utf-8",
        )
        hs.sign_ledger_host(str(self.home), str(s_ok), b_ok, claude_dir=self.claude_dir)

        # 1b. Digest mismatch (valid HMAC, mismatched .ledger-digest)
        s_dig = self.tmp / "plans" / "dig"
        r_dig = self.tmp / "repos" / "dig"
        s_dig.mkdir(parents=True)
        r_dig.mkdir(parents=True)
        b_dig = (json.dumps({"plan_id": "dig", "project_root": str(r_dig), "phases": []}) + "\n").encode("utf-8")
        (s_dig / "plan-ledger.json").write_bytes(b_dig)
        (s_dig / ".ledger-digest").write_text("0" * 64 + "\n", encoding="utf-8")
        hs.sign_ledger_host(str(self.home), str(s_dig), b_dig, claude_dir=self.claude_dir)

        # 2. HMAC mismatch
        s_hmac = self.tmp / "plans" / "hmac"
        r_hmac = self.tmp / "repos" / "hmac"
        s_hmac.mkdir(parents=True)
        r_hmac.mkdir(parents=True)
        b_hmac = (json.dumps({"plan_id": "hmac", "project_root": str(r_hmac), "phases": []}) + "\n").encode("utf-8")
        (s_hmac / "plan-ledger.json").write_bytes(b_hmac)
        hs.sign_ledger_host(str(self.home), str(s_hmac), b_hmac, claude_dir=self.claude_dir)
        (s_hmac / "plan-ledger.json").write_text('{"plan_id":"hmac","tampered":true,"phases":[]}\n', encoding="utf-8")

        # 3. Missing ledger
        s_miss = self.tmp / "plans" / "miss"
        r_miss = self.tmp / "repos" / "miss"
        s_miss.mkdir(parents=True)
        r_miss.mkdir(parents=True)
        b_miss = (json.dumps({"plan_id": "miss", "project_root": str(r_miss), "phases": []}) + "\n").encode("utf-8")
        (s_miss / "plan-ledger.json").write_bytes(b_miss)
        hs.sign_ledger_host(str(self.home), str(s_miss), b_miss, claude_dir=self.claude_dir)
        (s_miss / "plan-ledger.json").unlink()

        # 4. Corrupt ledger
        s_cor = self.tmp / "plans" / "cor"
        r_cor = self.tmp / "repos" / "cor"
        s_cor.mkdir(parents=True)
        r_cor.mkdir(parents=True)
        b_cor = (json.dumps({"plan_id": "cor", "project_root": str(r_cor), "phases": []}) + "\n").encode("utf-8")
        (s_cor / "plan-ledger.json").write_bytes(b_cor)
        hs.sign_ledger_host(str(self.home), str(s_cor), b_cor, claude_dir=self.claude_dir)
        (s_cor / "plan-ledger.json").write_text("{not json", encoding="utf-8")

        # 4b. Corrupt state file (plan-<key>.json with invalid JSON)
        vdir = hs.verify_state_dir(str(self.home), claude_dir=self.claude_dir)
        corrupt_state_path = vdir / "plan-deadbeef00000000.json"
        corrupt_state_path.write_text("{corrupt state json", encoding="utf-8")

        # 5. Needs reseal
        s_res = self.tmp / "plans" / "res"
        r_res = self.tmp / "repos" / "res"
        s_res.mkdir(parents=True)
        r_res.mkdir(parents=True)
        b_res = (json.dumps({"plan_id": "res", "project_root": str(r_res), "phases": []}) + "\n").encode("utf-8")
        (s_res / "plan-ledger.json").write_bytes(b_res)
        p_res = hs._plan_state_path(str(self.home), str(s_res), claude_dir=self.claude_dir)
        hs._atomic_write_json(
            p_res,
            {
                "version": 1,
                "state_dir": hs._canonical_path(str(s_res)),
                "project_root": hs._canonical_path(str(r_res)),
                "sealed": False,
                "needs_reseal": True,
            },
        )

        rc_st, o_st, e_st, d_st = run_harden_main(
            "status", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_st, 0, o_st + e_st)
        assert d_st is not None
        self.assertEqual(len(d_st["unresealed_plans"]), 1)
        self.assertEqual(d_st["unresealed_plans"][0]["state_dir"], hs._canonical_path(str(s_res)))
        tampered_issues = {item["issue"]: item for item in d_st["tampered_plans"]}
        self.assertEqual(
            set(tampered_issues.keys()),
            {"hmac_mismatch", "digest_mismatch", "missing_ledger", "corrupt_ledger", "corrupt_state"},
        )
        self.assertEqual(tampered_issues["corrupt_state"]["plan_state"], str(corrupt_state_path))

        rc_hum, o_hum, e_hum, _ = run_harden_main(
            "status", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_hum, 0, o_hum + e_hum)
        self.assertIn("tampered_plans:", o_hum)
        self.assertIn("hmac_mismatch", o_hum)
        self.assertIn("digest_mismatch", o_hum)
        self.assertIn(f"[corrupt_state] {corrupt_state_path}", o_hum)
        self.assertIn(f'claude-harness reseal-plan "{hs._canonical_path(str(r_hmac))}"', o_hum)

    def test_cli_bash_reseal_plan_and_usage_help(self) -> None:
        help_res = self._run_bash_cli(["--help"])
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("reseal-plan [target] [options]", help_res.stdout)
        self.assertIn("Also remove disposable verify-state/ (preserves plan-state/)", help_res.stdout)
        self.assertIn("--purge-plan-state", help_res.stdout)
        self.assertIn("--yes", help_res.stdout)

        bad_arg = self._run_bash_cli(["reseal-plan", "--unknown-flag"])
        self.assertEqual(bad_arg.returncode, 2)
        too_many = self._run_bash_cli(["reseal-plan", "a", "b"])
        self.assertEqual(too_many.returncode, 2)

        if sys.platform != "win32":
            hs = _import_runtime_state()
            self.claude_dir.mkdir(parents=True, exist_ok=True)
            (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
            self.assertEqual(self._run_bash_cli(["harden"]).returncode, 0)

            git_repo = self.tmp / "bash-reseal-repo"
            git_repo.mkdir(parents=True)
            subprocess.run(["git", "init"], cwd=str(git_repo), capture_output=True, check=True)
            sdir = self._project_state_dir(git_repo)
            sdir.mkdir(parents=True)
            raw1 = (json.dumps({"plan_id": "bash-p", "project_root": str(git_repo), "active_phase_id": "P1", "phases": []}) + "\n").encode("utf-8")
            (sdir / "plan-ledger.json").write_bytes(raw1)
            hs.sign_ledger_host(str(self.home), str(sdir), raw1, claude_dir=self.claude_dir)
            raw2 = (json.dumps({"plan_id": "bash-p", "project_root": str(git_repo), "active_phase_id": "P2", "phases": []}) + "\n").encode("utf-8")
            (sdir / "plan-ledger.json").write_bytes(raw2)

            dry = self._run_bash_cli(["reseal-plan", "--dry-run", "--json"], cwd=git_repo)
            self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
            self.assertEqual(json.loads(dry.stdout)["status"], "would_reseal")

            res = self._run_bash_cli(["reseal-plan", ".", "--yes", "--json"], cwd=git_repo)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(json.loads(res.stdout)["status"], "resealed")
            self.assertTrue(hs.verify_ledger_hmac(str(self.home), str(sdir), raw2, claude_dir=self.claude_dir))

            d7_refuse = self._run_bash_cli(
                ["reseal-plan", "--yes", "--json"],
                cwd=git_repo,
                env_extra={"CLAUDE_CONFIG_DIR": str(self.tmp / "other-claude")},
            )
            self.assertEqual(d7_refuse.returncode, 1, d7_refuse.stdout + d7_refuse.stderr)
            self.assertIn("CLAUDE_CONFIG_DIR", d7_refuse.stderr)

            unh_refuse = self._run_bash_cli(["unharden", "--purge-plan-state", "--json"])
            self.assertEqual(unh_refuse.returncode, 1, unh_refuse.stdout + unh_refuse.stderr)
            self.assertEqual(json.loads(unh_refuse.stdout)["status"], "refused")
            self.assertTrue((sdir / "plan-ledger.json").is_file())

            unh_yes = self._run_bash_cli(["unharden", "--purge-plan-state", "--yes", "--json"])
            self.assertEqual(unh_yes.returncode, 0, unh_yes.stdout + unh_yes.stderr)
            self.assertIs(json.loads(unh_yes.stdout)["purged_plan_state"], True)
            self.assertFalse((self.claude_dir / "plan-state").exists())

    @unittest.skipIf(sys.platform == "win32", "POSIX cross-layer reseal-plan -> tamper -> restore-ledger round-trip")
    def test_cross_layer_4space_reseal_plan_tamper_and_plan_engine_restore_roundtrip(self) -> None:
        import contextlib

        plan_engine_parent = str(REPO_ROOT / "plugins" / "plan-engine" / "hooks")
        if plan_engine_parent not in sys.path:
            sys.path.insert(0, plan_engine_parent)
        from plan_engine import cli as pe_cli  # type: ignore[import-not-found]
        from plan_engine import core as pe_core  # type: ignore[import-not-found]
        from plan_engine import hooks as pe_hooks  # type: ignore[import-not-found]

        hs = _import_runtime_state()
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
        harden_res = self._run_bash_cli(["harden"])
        self.assertEqual(harden_res.returncode, 0, harden_res.stdout + harden_res.stderr)

        empty_gc = self.tmp / "empty-gitconfig"
        empty_gc.write_text("", encoding="utf-8")
        git_repo = self.tmp / "e2e-4space-repo"
        git_repo.mkdir(parents=True)
        git_env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(empty_gc))
        for git_args in (
            ["init", "-q", "-b", "main"],
            ["config", "user.name", "Tester"],
            ["config", "user.email", "tester@example.invalid"],
            ["config", "commit.gpgsign", "false"],
        ):
            subprocess.run(["git", "-C", str(git_repo), *git_args], env=git_env, check=True, capture_output=True)
        (git_repo / "src").mkdir(parents=True)
        (git_repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(git_repo), "add", "-A"], env=git_env, check=True, capture_output=True)
        subprocess.run(["git", "-C", str(git_repo), "commit", "-qm", "init"], env=git_env, check=True, capture_output=True)

        spec = {
            "plan_id": "e2e-4space",
            "title": "Initial 2-Space Title",
            "global_invariants": [{"id": "INV-01", "rule": "ok", "check_cmd": "true"}],
            "baseline_regression_commands": ["true"],
            "phases": [
                {
                    "id": "P1",
                    "title": "Impl",
                    "allowed_paths": ["src/"],
                    "acceptance_criteria": [{"id": "P1-AC1", "description": "d", "verify_cmd": "true"}],
                }
            ],
        }
        spec_path = self.tmp / "spec.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        plan_home = self.claude_dir / "plan-state"
        repo_canon = str(Path(os.path.realpath(str(git_repo))))

        env_patch = {
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "CLAUDE_PLAN_STATE_HOME": str(plan_home),
            "PLAN_ENGINE_CLI": pe_core.CLI_PATH,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(empty_gc),
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(pe_cli.main(["init", "--spec", str(spec_path), "--cwd", repo_canon]), 0)
            proj = pe_core.Project(repo_canon)
            hs.sign_ledger_host(str(self.home), proj.state_dir, pe_core.read_ledger_bytes(proj), claude_dir=self.claude_dir)

            start_cmd = 'python3 "$PLAN_ENGINE_CLI" transition-phase P1 --status in_progress'
            self.assertEqual(
                pe_hooks.on_pre_tool({
                    "cwd": repo_canon, "tool_name": "Bash", "tool_use_id": "tu-e2e-start",
                    "tool_input": {"command": start_cmd},
                }),
                0,
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(pe_cli.main(["transition-phase", "P1", "--status", "in_progress", "--cwd", repo_canon]), 0)
            self.assertEqual(
                pe_hooks.on_post_bash({
                    "cwd": repo_canon, "tool_name": "Bash", "tool_use_id": "tu-e2e-start",
                    "tool_input": {"command": start_cmd}, "tool_response": {"exitCode": 0},
                }),
                0,
            )

            # Hand-edit plan-ledger.json with non-canonical 4-space indentation
            led_4, _ = pe_core.load_ledger(proj)
            assert led_4 is not None
            led_4["title"] = "Resealed 4-Space Title"
            led_4["phases"][0]["acceptance_criteria"][0]["passes"] = True
            raw_4 = (json.dumps(led_4, indent=4, ensure_ascii=False) + "\n").encode("utf-8")
            self.assertIn(b'\n    "plan_id"', raw_4)
            ledger_file = Path(proj.path(pe_core.LEDGER))
            ledger_file.write_bytes(raw_4)
            self.assertFalse(hs.verify_ledger_hmac(str(self.home), proj.state_dir, raw_4, claude_dir=self.claude_dir))

            # Reseal via real bin/claude-harness reseal-plan
            reseal_res = self._run_bash_cli(["reseal-plan", repo_canon, "--yes", "--json"])
            self.assertEqual(reseal_res.returncode, 0, reseal_res.stdout + reseal_res.stderr)
            self.assertEqual(json.loads(reseal_res.stdout)["status"], "resealed")

            snap_path = hs._plan_sealed_snapshot_path(str(self.home), proj.state_dir, claude_dir=self.claude_dir)
            last_sealed = Path(proj.path(pe_core.LAST_SEALED))
            last_good = Path(proj.path(pe_core.LAST_GOOD))
            for artifact in (ledger_file, snap_path, last_sealed, last_good):
                self.assertEqual(artifact.read_bytes(), raw_4, str(artifact))
            self.assertTrue(hs.verify_ledger_hmac(str(self.home), proj.state_dir, raw_4, claude_dir=self.claude_dir))

            # Tamper plan-ledger.json AND forge local .ledger.last-sealed.json / .ledger.last-good.json (2-space)
            forged = dict(led_4)
            forged["phases"] = [dict(led_4["phases"][0], status="completed")]
            forged["active_phase_id"] = None
            with pe_core.Lock(proj.state_dir):
                pe_core.save_ledger(proj, forged)
            forged_raw = ledger_file.read_bytes()
            self.assertNotEqual(forged_raw, raw_4)
            last_sealed.write_bytes(forged_raw)
            self.assertEqual(snap_path.read_bytes(), raw_4)
            self.assertFalse(hs.verify_ledger_hmac(str(self.home), proj.state_dir, forged_raw, claude_dir=self.claude_dir))

            # PreToolUse -> cli.main(["restore-ledger"]) -> PostToolUse restores exact 4-space raw bytes
            rest_cmd = 'python3 "$PLAN_ENGINE_CLI" restore-ledger'
            err_pre = io.StringIO()
            with mock.patch.object(sys, "stderr", err_pre):
                rc_pre = pe_hooks.on_pre_tool({
                    "cwd": repo_canon, "tool_name": "Bash", "tool_use_id": "tu-e2e-rest",
                    "tool_input": {"command": rest_cmd},
                })
            self.assertEqual(rc_pre, 0, err_pre.getvalue())
            self.assertEqual(last_sealed.read_bytes(), raw_4)

            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(pe_cli.main(["restore-ledger", "--cwd", repo_canon]), 0)
            self.assertEqual(
                pe_hooks.on_post_bash({
                    "cwd": repo_canon, "tool_name": "Bash", "tool_use_id": "tu-e2e-rest",
                    "tool_input": {"command": rest_cmd}, "tool_response": {"exitCode": 0},
                }),
                0,
            )

            for artifact in (ledger_file, snap_path, last_sealed, last_good):
                self.assertEqual(artifact.read_bytes(), raw_4, str(artifact))
            self.assertFalse(Path(proj.path(pe_core.PENDING_CLI_TICKETS)).exists())
            restored_obj, dig_tampered = pe_core.load_ledger(proj)
            self.assertFalse(dig_tampered)
            assert restored_obj is not None
            self.assertEqual(restored_obj["title"], "Resealed 4-Space Title")
            self.assertTrue(restored_obj["phases"][0]["acceptance_criteria"][0]["passes"])
            self.assertEqual(restored_obj["phases"][0]["status"], "in_progress")
            self.assertTrue(hs.verify_ledger_hmac(str(self.home), proj.state_dir, raw_4, claude_dir=self.claude_dir))


ESCAPE_ASK_RULE = "Bash(dangerouslyDisableSandbox:true)"

ESCAPE_MISSING_ASK = f"permissions.ask({ESCAPE_ASK_RULE})"
STRICT_EXCLUDED_COMMANDS = [
    "gh pr view *",
    "gh pr list *",
    "gh pr diff *",
    "gh pr checks *",
    "gh pr create *",
    "gh pr comment *",
    "gh run view *",
    "gh run list *",
    "gh run watch *",
    "gh issue view *",
    "gh issue list *",
    "gh auth status",
    "git push *",
]


@unittest.skipIf(sys.platform == "win32", "sandbox escape needs an OS sandbox; win32 refusal covered by mocking sys.platform")
class TestSandboxEscape(unittest.TestCase):
    """v0.3.3 opt-in, prompt-gated sandbox escape (`harden --escape=prompt|off`)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.claude_dir = self.home / ".claude"
        self.claude_dir.mkdir(parents=True)
        self.settings_path = self.claude_dir / "settings.json"
        self.record_path = self.claude_dir / ".claude-harness-hardening.json"
        self.harden_mod = _import_harden()
        self.hs = _import_runtime_state()
        self.parser = self.harden_mod.build_parser()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _args(self, *argv: str):
        return self.parser.parse_args(
            [*argv, "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)]
        )

    def _harden(self, *flags: str) -> dict:
        rc, payload = self.harden_mod.cmd_harden(self._args("harden", *flags))
        self.assertEqual(rc, 0, payload)
        return payload

    def _check(self) -> tuple[int, dict]:
        return self.harden_mod.cmd_check(self._args("check"))

    def _status(self) -> dict:
        rc, payload = self.harden_mod.cmd_status(self._args("status"))
        self.assertEqual(rc, 0)
        return payload

    def _settings(self) -> dict:
        return json.loads(self.settings_path.read_text(encoding="utf-8"))

    def _write_settings(self, data: dict) -> None:
        self.settings_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _record(self) -> dict:
        return json.loads(self.record_path.read_text(encoding="utf-8"))

    def _seed_user_settings(self) -> dict:
        user = {
            "theme": "dark",
            "permissions": {"ask": ["Bash(rm *)"]},
            "sandbox": {"excludedCommands": ["docker *"]},
        }
        self._write_settings(user)
        return user

    def test_default_harden_is_strict_and_unchanged(self) -> None:
        canonical = json.loads(HARDENING_PROFILE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(self.harden_mod.build_hardening_profile(str(REPO_ROOT), platform_name="linux"), canonical)
        self.assertEqual(
            self.harden_mod.build_hardening_profile(str(REPO_ROOT), platform_name="linux", sandbox_escape="off"),
            canonical,
        )
        with self.assertRaises(self.harden_mod.UsageError):
            self.harden_mod.build_hardening_profile(str(REPO_ROOT), sandbox_escape="always")

        self._seed_user_settings()
        payload = self._harden()
        self.assertEqual(payload["hardening_state"], "hardened")
        self.assertEqual(payload["sandbox_escape"], "off")
        live = self._settings()
        self.assertIs(live["sandbox"]["allowUnsandboxedCommands"], False)
        self.assertNotIn(ESCAPE_ASK_RULE, live["permissions"]["ask"])
        self.assertEqual(self._record()["sandbox_escape"], "off")

        # The default settings.json is byte-identical to an explicit --escape=off run.
        default_bytes = self.settings_path.read_bytes()
        self._harden("--escape=off")
        self.assertEqual(self.settings_path.read_bytes(), default_bytes)

    def test_prompt_mode_writes_both_pieces_and_records_choice(self) -> None:
        self._seed_user_settings()
        self._harden()
        strict = self._settings()
        self._harden("--escape=prompt")
        # Prompt mode changes exactly two things relative to the strict profile.
        expected = json.loads(json.dumps(strict))
        expected["sandbox"]["allowUnsandboxedCommands"] = True
        expected["permissions"]["ask"].append(ESCAPE_ASK_RULE)
        self.assertEqual(self._settings(), expected)
        payload = self._harden("--escape=prompt")
        self.assertEqual(payload["hardening_state"], "hardened")
        self.assertEqual(payload["sandbox_escape"], "prompt")
        live = self._settings()
        self.assertIs(live["sandbox"]["allowUnsandboxedCommands"], True)
        self.assertIn(ESCAPE_ASK_RULE, live["permissions"]["ask"])
        # User entries and the strict profile's own entries stay; excludedCommands is untouched.
        self.assertIn("Bash(rm *)", live["permissions"]["ask"])
        self.assertIn("Bash(gh *)", live["permissions"]["ask"])
        self.assertEqual(live["sandbox"]["excludedCommands"], strict["sandbox"]["excludedCommands"])
        self.assertEqual(self._record()["sandbox_escape"], "prompt")
        # Keyed mode stays on: hmac.key is minted as in strict mode.
        self.assertTrue((self.claude_dir / "verify-state" / "hmac.key").is_file())

        # --escape omitted keeps the recorded mode.
        self.assertEqual(self._harden()["sandbox_escape"], "prompt")
        self.assertIs(self._settings()["sandbox"]["allowUnsandboxedCommands"], True)

        dry = self._harden("--escape=off", "--dry-run")
        self.assertEqual(dry["sandbox_escape"], "off")
        self.assertEqual(self._record()["sandbox_escape"], "prompt")

    def test_status_and_check_report_prompt_mode_as_hardened(self) -> None:
        self._harden("--escape=prompt")
        self.assertEqual(self.hs.host_hardening_status(self.claude_dir), ("hardened", []))

        status = self._status()
        self.assertIs(status["hardened"], True)
        self.assertEqual(status["hardening_state"], "hardened")
        self.assertEqual(status["sandbox_escape"], "prompt")
        self.assertIn("sandbox_escape: prompt", self.harden_mod._format_human(status))

        rc, chk = self._check()
        self.assertEqual(rc, 0, chk)
        self.assertEqual(chk["status"], "clean")
        self.assertEqual(chk["sandbox_escape"], "prompt")
        self.assertIn("sandbox_escape=prompt", self.harden_mod._format_human(chk))

        rc_main, stdout, _, parsed = run_harden_main(
            "status", "--json", "--claude-dir", str(self.claude_dir), "--harness-dir", str(REPO_ROOT)
        )
        self.assertEqual(rc_main, 0, stdout)
        assert parsed is not None
        self.assertEqual(parsed["sandbox_escape"], "prompt")

        # A strict host reports off; so does a pre-0.3.3 record without the field.
        self._harden("--escape=off")
        self.assertEqual(self._status()["sandbox_escape"], "off")
        rec = self._record()
        del rec["sandbox_escape"]
        self.record_path.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        self.assertEqual(self._status()["sandbox_escape"], "off")
        rc_old, chk_old = self._check()
        self.assertEqual(rc_old, 0, chk_old)

    def test_unsandboxed_true_without_prompt_record_is_drift(self) -> None:
        self._harden()
        s = self._settings()
        s["sandbox"]["allowUnsandboxedCommands"] = True
        s["permissions"]["ask"].append(ESCAPE_ASK_RULE)
        self._write_settings(s)

        state, missing = self.hs.host_hardening_status(self.claude_dir)
        self.assertEqual(state, "degraded_drift")
        self.assertIn("sandbox.allowUnsandboxedCommands=false", missing)
        rc, chk = self._check()
        self.assertEqual(rc, 1)
        self.assertIn("missing control: sandbox.allowUnsandboxedCommands=false", chk["drift_items"])
        self.assertIn("differs: settings.json", chk["drift_items"])

        # A prompt-mode host whose record disappears drops out of hardened too.
        self._harden("--escape=prompt", "--rotate-key")
        self.assertEqual(self.hs.host_hardening_status(self.claude_dir)[0], "hardened")
        self.record_path.unlink()
        state2, missing2 = self.hs.host_hardening_status(self.claude_dir)
        self.assertEqual(state2, "degraded_drift")
        self.assertIn("sandbox.allowUnsandboxedCommands=false", missing2)

    def test_prompt_record_without_ask_rule_is_drift(self) -> None:
        self._harden("--escape=prompt")
        s = self._settings()
        s["permissions"]["ask"].remove(ESCAPE_ASK_RULE)
        self._write_settings(s)

        state, missing = self.hs.host_hardening_status(self.claude_dir)
        self.assertEqual(state, "degraded_drift")
        self.assertEqual(missing, [ESCAPE_MISSING_ASK])
        rc, chk = self._check()
        self.assertEqual(rc, 1)
        self.assertIn(f"missing control: {ESCAPE_MISSING_ASK}", chk["drift_items"])
        self.assertEqual(self._status()["hardening_state"], "degraded_drift")

        # Plain harden refuses in degraded_drift; --rotate-key restores the rule.
        with self.assertRaises(self.harden_mod.RefusalError):
            self.harden_mod.cmd_harden(self._args("harden"))
        self._harden("--rotate-key")
        self.assertIn(ESCAPE_ASK_RULE, self._settings()["permissions"]["ask"])
        self.assertEqual(self.hs.host_hardening_status(self.claude_dir), ("hardened", []))

    def test_check_flags_strict_settings_under_prompt_record(self) -> None:
        self._harden()
        strict = self._settings()
        self._harden("--escape=prompt")
        # Settings put back to strict by hand while the record still says prompt.
        self._write_settings(strict)
        self.assertEqual(self.hs.host_hardening_status(self.claude_dir)[0], "hardened")
        rc, chk = self._check()
        self.assertEqual(rc, 1)
        self.assertEqual(chk["sandbox_escape"], "prompt")
        self.assertIn("differs: settings.json", chk["drift_items"])
        self.assertTrue(any(ESCAPE_ASK_RULE in line for line in chk["diffs"]))

    def test_escape_off_round_trips_to_exact_strict_profile(self) -> None:
        self._seed_user_settings()
        self._harden()
        strict_bytes = self.settings_path.read_bytes()
        self._harden("--escape=prompt")
        self.assertNotEqual(self.settings_path.read_bytes(), strict_bytes)
        payload = self._harden("--escape=off")
        self.assertEqual(payload["sandbox_escape"], "off")
        self.assertEqual(self.settings_path.read_bytes(), strict_bytes)
        self.assertEqual(self._record()["sandbox_escape"], "off")
        rc, chk = self._check()
        self.assertEqual(rc, 0, chk)

    def test_escape_off_preserves_user_entries(self) -> None:
        user = {
            "permissions": {"ask": ["Bash(rm *)", ESCAPE_ASK_RULE]},
            "sandbox": {"excludedCommands": ["docker *"]},
        }
        self._write_settings(user)
        self._harden("--escape=prompt")
        # The user adds entries of their own while prompt mode is on.
        s = self._settings()
        s["permissions"]["ask"].append("Bash(curl *)")
        s["sandbox"]["excludedCommands"].append("podman *")
        self._write_settings(s)

        self._harden("--escape=off")
        live = self._settings()
        self.assertIs(live["sandbox"]["allowUnsandboxedCommands"], False)
        # Entries the user had before prompt mode, or added during it, survive.
        self.assertEqual(live["permissions"]["ask"].count(ESCAPE_ASK_RULE), 1)
        self.assertIn("Bash(rm *)", live["permissions"]["ask"])
        self.assertIn("Bash(curl *)", live["permissions"]["ask"])
        self.assertIn("docker *", live["sandbox"]["excludedCommands"])
        self.assertIn("podman *", live["sandbox"]["excludedCommands"])
        self.assertEqual(self.hs.host_hardening_status(self.claude_dir), ("hardened", []))

        # Unharden from prompt mode also leaves only the user's own settings.
        self._harden("--escape=prompt")
        rc, _ = self.harden_mod.cmd_unharden(self._args("unharden"))
        self.assertEqual(rc, 0)
        after = self._settings()
        self.assertNotIn("allowUnsandboxedCommands", after.get("sandbox", {}))
        self.assertEqual(after["permissions"]["ask"], ["Bash(rm *)", ESCAPE_ASK_RULE, "Bash(curl *)"])
        self.assertEqual(after["sandbox"]["excludedCommands"], ["docker *", "podman *"])

    def test_prompt_mode_flips_users_own_false_without_force_and_off_restores_it(self) -> None:
        self._write_settings({"sandbox": {"allowUnsandboxedCommands": False}})
        self._harden()
        self._harden("--escape=prompt")
        self.assertIs(self._settings()["sandbox"]["allowUnsandboxedCommands"], True)
        self._harden("--escape=off")
        self.assertIs(self._settings()["sandbox"]["allowUnsandboxedCommands"], False)
        rc, _ = self.harden_mod.cmd_unharden(self._args("unharden"))
        self.assertEqual(rc, 0)
        self.assertIs(self._settings()["sandbox"]["allowUnsandboxedCommands"], False)

    def test_interrupted_switch_to_prompt_fails_closed_until_harden_reruns(self) -> None:
        # Simulate a crash between the settings.json swap and the record write: settings are in
        # prompt mode, the committed record still says off, and the pending record says prompt.
        self._harden()
        off_record = self._record()
        self._harden("--escape=prompt")
        prompt_record = self._record()
        self.record_path.write_text(json.dumps(off_record, indent=2), encoding="utf-8")
        pending = self.claude_dir / ".claude-harness-hardening.pending.json"
        pending.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "target_settings_sha256": hashlib.sha256(self.settings_path.read_bytes()).hexdigest(),
                    "record": prompt_record,
                }
            ),
            encoding="utf-8",
        )
        # The unprotected pending file never vouches for allowUnsandboxedCommands=true.
        self.assertEqual(self.hs.recorded_sandbox_escape(self.claude_dir), "off")
        state, missing = self.hs.host_hardening_status(self.claude_dir)
        self.assertEqual(state, "degraded_drift")
        self.assertIn("sandbox.allowUnsandboxedCommands=false", missing)

        # Plain harden promotes the pending record first, so it recovers without --rotate-key.
        payload = self._harden()
        self.assertEqual(payload["sandbox_escape"], "prompt")
        self.assertFalse(pending.exists())
        self.assertEqual(self._record()["sandbox_escape"], "prompt")
        self.assertEqual(self.hs.host_hardening_status(self.claude_dir), ("hardened", []))

    def test_win32_refuses_escape_prompt(self) -> None:
        with mock.patch.object(sys, "platform", "win32"):
            with self.assertRaises(self.harden_mod.UsageError) as ctx:
                self.harden_mod.cmd_harden(
                    self._args("harden", "--allow-uncontained-windows", "--escape=prompt")
                )
            self.assertIn("native Windows", str(ctx.exception))
            self.assertIn("--escape=prompt", str(ctx.exception))
            rc, _, err, _ = run_harden_main(
                "harden",
                "--allow-uncontained-windows",
                "--escape",
                "prompt",
                "--claude-dir",
                str(self.claude_dir),
                "--harness-dir",
                str(REPO_ROOT),
            )
            self.assertEqual(rc, 2)
            self.assertIn("--escape=prompt", err)
        self.assertFalse(self.settings_path.exists())
        self.assertFalse(self.record_path.exists())

    def test_bash_cli_passes_escape_through(self) -> None:
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["CLAUDE_DIR"] = str(self.claude_dir)
        env.pop("CLAUDE_CONFIG_DIR", None)
        cli = [shutil.which("bash") or "bash", str(REPO_ROOT / "bin" / "claude-harness")]

        def run(*argv: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [*cli, *argv], cwd=str(self.tmp), env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, check=False,
            )

        bad = run("harden", "--escape=always", "--json")
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
        self.assertFalse(self.settings_path.exists())

        res = run("harden", "--escape=prompt", "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(json.loads(res.stdout)["sandbox_escape"], "prompt")
        self.assertIn(ESCAPE_ASK_RULE, self._settings()["permissions"]["ask"])

        res_off = run("harden", "--escape", "off", "--json")
        self.assertEqual(res_off.returncode, 0, res_off.stdout + res_off.stderr)
        self.assertEqual(json.loads(res_off.stdout)["sandbox_escape"], "off")

        status = run("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("sandbox_escape: off", status.stdout)


@unittest.skipIf(sys.platform == "win32", "POSIX hmac.key flow; the profile list itself is platform-independent")
class TestGhExclusions(unittest.TestCase):
    """v0.3.3: the strict profile excludes only read-only and PR-creation gh subcommands."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.claude_dir = self.tmp / "home" / ".claude"
        self.claude_dir.mkdir(parents=True)
        self.settings_path = self.claude_dir / "settings.json"
        self.harden_mod = _import_harden()
        self.parser = self.harden_mod.build_parser()
        # A harness checkout carrying the <= 0.3.2 profile with the blanket "gh *" exclusion.
        self.old_harness = self.tmp / "old-harness"
        shutil.copytree(REPO_ROOT / "core", self.old_harness / "core")
        (self.old_harness / "VERSION").write_text("0.3.2\n", encoding="utf-8")
        old_profile_path = self.old_harness / "core" / "hardening-profile.json"
        old_profile = json.loads(old_profile_path.read_text(encoding="utf-8"))
        old_profile["sandbox"]["excludedCommands"] = ["gh *", "git push *"]
        old_profile_path.write_text(json.dumps(old_profile, indent=2), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, cmd: str, *flags: str, harness: Path = REPO_ROOT):
        args = self.parser.parse_args(
            [cmd, *flags, "--claude-dir", str(self.claude_dir), "--harness-dir", str(harness)]
        )
        return getattr(self.harden_mod, f"cmd_{cmd}")(args)

    def _excluded(self) -> list:
        return json.loads(self.settings_path.read_text(encoding="utf-8"))["sandbox"]["excludedCommands"]

    def test_profile_excludes_only_read_only_and_pr_creation_gh(self) -> None:
        profile = json.loads(HARDENING_PROFILE_PATH.read_text(encoding="utf-8"))
        excluded = profile["sandbox"]["excludedCommands"]
        self.assertEqual(excluded, STRICT_EXCLUDED_COMMANDS)
        self.assertNotIn("gh *", excluded)
        forbidden = ("api", "merge", "close", "delete", "edit", "release", "repo", "secret", "workflow", "extension")
        for entry in excluded:
            for word in forbidden:
                self.assertNotIn(f" {word}", entry, entry)
        # Prompt mode leaves the list alone.
        prompt = self.harden_mod.build_hardening_profile(str(REPO_ROOT), sandbox_escape="prompt")
        self.assertEqual(prompt["sandbox"]["excludedCommands"], STRICT_EXCLUDED_COMMANDS)

    def test_harden_replaces_harness_owned_blanket_gh_and_check_flags_it(self) -> None:
        self.settings_path.write_text(json.dumps({"sandbox": {"excludedCommands": ["docker *"]}}), encoding="utf-8")
        rc_old, _ = self._run("harden", harness=self.old_harness)
        self.assertEqual(rc_old, 0)
        self.assertEqual(self._excluded(), ["docker *", "gh *", "git push *"])

        rc_chk, chk = self._run("check")
        self.assertEqual(rc_chk, 1)
        hint = [item for item in chk["drift_items"] if item.startswith("outdated:")]
        self.assertEqual(len(hint), 1, chk["drift_items"])
        self.assertIn("'gh *'", hint[0])
        self.assertIn("claude-harness harden", hint[0])
        self.assertIn("differs: settings.json", chk["drift_items"])

        rc, payload = self._run("harden")
        self.assertEqual(rc, 0, payload)
        self.assertTrue(any("'gh *'" in w for w in payload["warnings"]), payload["warnings"])
        self.assertEqual(self._excluded(), ["docker *", *STRICT_EXCLUDED_COMMANDS])
        rc_clean, chk_clean = self._run("check")
        self.assertEqual(rc_clean, 0, chk_clean)

        # Upgrading a prompt-mode host works the same way.
        self._run("harden", "--escape=prompt", harness=self.old_harness)
        self.assertIn("gh *", self._excluded())
        self._run("harden")
        self.assertNotIn("gh *", self._excluded())
        self.assertEqual(self.harden_mod._record_sandbox_escape(
            json.loads((self.claude_dir / ".claude-harness-hardening.json").read_text(encoding="utf-8"))
        ), "prompt")

    def test_users_own_blanket_gh_entry_is_kept_and_not_flagged(self) -> None:
        self.settings_path.write_text(json.dumps({"sandbox": {"excludedCommands": ["gh *"]}}), encoding="utf-8")
        self._run("harden", harness=self.old_harness)
        rc, payload = self._run("harden")
        self.assertEqual(rc, 0, payload)
        self.assertEqual(payload["warnings"], [])
        self.assertEqual(self._excluded(), ["gh *", *STRICT_EXCLUDED_COMMANDS])
        rc_chk, chk = self._run("check")
        self.assertEqual(rc_chk, 0, chk)
        # unharden leaves the user's entry behind.
        self._run("unharden")
        self.assertEqual(self._excluded(), ["gh *"])


if __name__ == "__main__":
    unittest.main()
