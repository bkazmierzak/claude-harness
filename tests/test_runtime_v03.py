"""Tests for v0.3.0 Schema 3 protected-paths and canonical core/runtime modules."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
PROTECTED_PATHS_FILE = REPO_ROOT / "core" / "protected-paths.json"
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


def _hardened_settings_dict(prefix: str = "~/.claude") -> dict[str, object]:
    return {
        "permissions": {
            "deny": [
                f"Read({prefix}/verify-state)",
                f"Read({prefix}/verify-state/**)",
                f"Edit({prefix}/plugins/cache/**)",
                f"Edit({prefix}/plugins/installed_plugins.json)",
                f"Edit({prefix}/plugins/known_marketplaces.json)",
                f"Edit({prefix}/.claude-harness-hardening.json)",
            ],
            "ask": ["Bash(git push *)"],
        },
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "filesystem": {
                "denyRead": [f"{prefix}/verify-state"],
                "denyWrite": [
                    f"{prefix}/verify-state",
                    f"{prefix}/plugins/cache",
                    f"{prefix}/plugins/installed_plugins.json",
                    f"{prefix}/plugins/known_marketplaces.json",
                    f"{prefix}/.claude-harness-hardening.json",
                ],
                "allowWrite": [f"{prefix}/plan-state"],
            },
        },
        "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
    }


def _write_hardened_settings(claude_dir: Path, prefix: str = "~/.claude") -> None:
    claude_dir.mkdir(parents=True, exist_ok=True)
    (claude_dir / "settings.json").write_text(
        json.dumps(_hardened_settings_dict(prefix), indent=2),
        encoding="utf-8",
    )


def _import_canonical(name: str):
    if str(CORE_RUNTIME_DIR) not in sys.path:
        sys.path.insert(0, str(CORE_RUNTIME_DIR))
    # Ensure we load from core/runtime/ rather than legacy core/runtime/hooks/
    mod = sys.modules.get(name)
    if mod is not None:
        mod_file = getattr(mod, "__file__", "") or ""
        if str(CORE_RUNTIME_DIR) not in str(Path(mod_file).resolve().parent):
            del sys.modules[name]
    return __import__(name)


class TestProtectedPathsSchema3(unittest.TestCase):
    def test_schema_3_structure_and_invariants(self) -> None:
        data = json.loads(PROTECTED_PATHS_FILE.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema"), 3)
        for key in (
            "read_deny",
            "edit_write_deny",
            "sandbox_deny_read",
            "sandbox_deny_write",
            "sandbox_allow_write",
        ):
            val = data.get(key)
            self.assertIsInstance(val, list, f"{key} must be a list")
            self.assertTrue(all(isinstance(x, str) and x for x in val), f"{key} items must be non-empty strings")

        read_deny = data["read_deny"]
        edit_write_deny = data["edit_write_deny"]
        sandbox_deny_read = data["sandbox_deny_read"]
        sandbox_deny_write = data["sandbox_deny_write"]
        sandbox_allow_write = data["sandbox_allow_write"]

        self.assertIn("~/.claude/verify-state", read_deny)
        self.assertIn("~/.claude/verify-state/**", read_deny)
        self.assertIn("~/.claude/verify-state/**", edit_write_deny)
        self.assertIn("~/.claude/verify-state", sandbox_deny_read)
        self.assertIn("~/.claude/verify-state", sandbox_deny_write)

        self.assertIn("~/.claude/plugins/cache/**", edit_write_deny)
        self.assertIn("~/.claude/plugins/installed_plugins.json", edit_write_deny)
        self.assertIn("~/.claude/plugins/known_marketplaces.json", edit_write_deny)
        self.assertIn("~/.claude/.claude-harness-hardening.json", edit_write_deny)

        self.assertIn("~/.claude/plugins/cache", sandbox_deny_write)
        self.assertIn("~/.claude/plugins/installed_plugins.json", sandbox_deny_write)
        self.assertIn("~/.claude/plugins/known_marketplaces.json", sandbox_deny_write)
        self.assertIn("~/.claude/.claude-harness-hardening.json", sandbox_deny_write)

        self.assertIn("~/.claude/plan-state", sandbox_allow_write)
        for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
            for entry in data[deny_key]:
                self.assertNotIn("plan-state", entry, f"plan-state must not appear in {deny_key}")

        for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
            for entry in data[deny_key]:
                self.assertNotIn("plugins/data", entry, f"plugins/data must not appear in {deny_key}")


class TestCanonicalHarnessContain(unittest.TestCase):
    def setUp(self) -> None:
        self.hc = _import_canonical("_harness_contain")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_plugin_and_home_protected_rel_schema3(self) -> None:
        self.assertEqual(
            self.hc.PLUGIN_PROTECTED_REL,
            (
                ".claude/plugins/cache",
                ".claude/plugins/installed_plugins.json",
                ".claude/plugins/known_marketplaces.json",
                ".claude/.claude-harness-hardening.json",
            ),
        )
        for rel in (
            ".claude/CLAUDE.md",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude/plugins/cache",
            ".claude/plugins/installed_plugins.json",
            ".claude/plugins/known_marketplaces.json",
            ".claude/verify-state",
            ".claude/.claude-harness-hardening.json",
            ".local/share/claude-harness",
            ".local/bin/claude-harness",
        ):
            self.assertIn(rel, self.hc.HOME_PROTECTED_REL)
        self.assertNotIn(".claude", self.hc.HOME_PROTECTED_REL)
        self.assertNotIn(".claude/plan-state", self.hc.HOME_PROTECTED_REL)
        self.assertNotIn(".claude/plugins/data", self.hc.HOME_PROTECTED_REL)

    def test_plugin_root_paths_collects_roots_and_excludes_data(self) -> None:
        home = self.tmp / "home"
        cdir = home / ".claude"
        cdir.mkdir(parents=True)
        dev_plugin = self.tmp / "dev-plugin"
        (dev_plugin / ".claude-plugin").mkdir(parents=True)
        (dev_plugin / ".claude-plugin" / "plugin.json").write_text('{"name":"dev"}', encoding="utf-8")
        hook_file = dev_plugin / "hooks" / "guard_files.py"
        hook_file.parent.mkdir(parents=True)
        hook_file.write_text("# stub\n", encoding="utf-8")

        env_plugin = self.tmp / "env-plugin"
        env_plugin.mkdir(parents=True)

        installed_path = self.tmp / "installed-plugin"
        installed_path.mkdir(parents=True)
        data_plugin = cdir / "plugins" / "data" / "third-party"
        data_plugin.mkdir(parents=True)
        (cdir / "plugins" / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "p1@local": [{"installPath": str(installed_path)}],
                        "data-sneak@local": [{"installPath": str(data_plugin)}],
                    },
                }
            ),
            encoding="utf-8",
        )

        with mock.patch.dict(
            os.environ,
            {"HOME": str(home), "USERPROFILE": str(home), "CLAUDE_PLUGIN_ROOT": str(env_plugin)},
            clear=False,
        ):
            roots = self.hc.plugin_root_paths(str(hook_file))

        resolved_roots = {os.path.realpath(r) for r in roots}
        self.assertIn(os.path.realpath(str(dev_plugin)), resolved_roots)
        self.assertIn(os.path.realpath(str(env_plugin)), resolved_roots)
        self.assertIn(os.path.realpath(str(installed_path)), resolved_roots)
        self.assertIn(os.path.realpath(str(cdir / "plugins" / "cache")), resolved_roots)

        data_real = os.path.realpath(str(cdir / "plugins" / "data"))
        for r in resolved_roots:
            self.assertFalse(
                r == data_real or r.startswith(data_real + "/"),
                f"plugins/data must be excluded, got {r}",
            )


class TestCanonicalHarnessState(unittest.TestCase):
    def setUp(self) -> None:
        self.hs = _import_canonical("_harness_state")
        self.vs = _import_canonical("_verify_state")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True)
        self.cdir = self.home / ".claude"
        self.state_dir = self.tmp / "plan-state" / "projects" / "demo-123"
        self.state_dir.mkdir(parents=True)
        self.repo = self.tmp / "repo"
        self.repo.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolve_claude_dir_precedence(self) -> None:
        explicit_cdir = self.tmp / "explicit-cdir"
        with mock.patch.dict(
            os.environ,
            {"CLAUDE_DIR": str(self.tmp / "env-cdir"), "CLAUDE_CONFIG_DIR": str(self.tmp / "cfg-cdir")},
            clear=False,
        ):
            self.assertEqual(self.hs.resolve_claude_dir(str(self.home), explicit_cdir), explicit_cdir)
            # Explicit non-default home is not hijacked by CLAUDE_DIR
            self.assertEqual(self.hs.resolve_claude_dir(str(self.home)), self.home / ".claude")
            # Default home uses CLAUDE_DIR over CLAUDE_CONFIG_DIR
            self.assertEqual(self.hs.resolve_claude_dir(""), self.tmp / "env-cdir")

        with mock.patch.dict(
            os.environ,
            {"CLAUDE_CONFIG_DIR": str(self.tmp / "cfg-cdir")},
            clear=False,
        ):
            os.environ.pop("CLAUDE_DIR", None)
            self.assertEqual(self.hs.resolve_claude_dir(""), self.tmp / "cfg-cdir")

    def test_is_host_hardened_and_status_all_3_states_and_5_controls(self) -> None:
        with mock.patch.object(self.hs._harness_platform, "is_windows", return_value=False):
            # Unhardened: missing settings.json, no hmac.key
            hardened, missing = self.hs.is_host_hardened(self.cdir)
            self.assertFalse(hardened)
            self.assertGreater(len(missing), 0)
            status, st_missing = self.hs.host_hardening_status(self.cdir)
            self.assertEqual(status, "unhardened")
            self.assertGreater(len(st_missing), 0)
            self.assertFalse(self.hs.has_hmac_key(str(self.home)))

            # Hardened with tilde paths
            _write_hardened_settings(self.cdir, "~/.claude")
            self.assertEqual(self.hs.is_host_hardened(self.cdir), (True, []))
            self.assertEqual(self.hs.host_hardening_status(self.cdir), ("hardened", []))

            # Hardened with $HOME and resolved paths
            _write_hardened_settings(self.cdir, "$HOME/.claude")
            self.assertEqual(self.hs.is_host_hardened(self.cdir), (True, []))
            _write_hardened_settings(self.cdir, str(self.cdir))
            self.assertEqual(self.hs.is_host_hardened(self.cdir), (True, []))

            # Mint key while hardened
            _write_hardened_settings(self.cdir, "~/.claude")
            key = self.hs.mint_hmac_key(str(self.home))
            self.assertEqual(len(key), 32)
            self.assertTrue(self.hs.has_hmac_key(str(self.home)))

            # Drop each of the 5 controls individually -> must report degraded_drift (since hmac.key exists)
            def check_dropped(mutator) -> None:
                cfg = _hardened_settings_dict("~/.claude")
                mutator(cfg)
                (self.cdir / "settings.json").write_text(json.dumps(cfg), encoding="utf-8")
                ok, m = self.hs.is_host_hardened(self.cdir)
                self.assertFalse(ok)
                self.assertGreater(len(m), 0)
                st, sm = self.hs.host_hardening_status(self.cdir)
                self.assertEqual(st, "degraded_drift")
                self.assertEqual(sm, m)

            # Control 1a: sandbox.enabled
            check_dropped(lambda c: c["sandbox"].__setitem__("enabled", False))
            # Control 1b: allowUnsandboxedCommands
            check_dropped(lambda c: c["sandbox"].__setitem__("allowUnsandboxedCommands", True))
            # Control 2: verify-state in denyRead
            check_dropped(lambda c: c["sandbox"]["filesystem"].__setitem__("denyRead", []))
            # Control 3: verify-state in denyWrite
            check_dropped(
                lambda c: c["sandbox"]["filesystem"].__setitem__(
                    "denyWrite", ["~/.claude/plugins/cache"]
                )
            )
            # Control 4a: Read(verify-state) missing
            check_dropped(
                lambda c: c["permissions"]["deny"].remove("Read(~/.claude/verify-state)")
            )
            # Control 4b: Read(verify-state/**) missing
            check_dropped(
                lambda c: c["permissions"]["deny"].remove("Read(~/.claude/verify-state/**)")
            )
            # Control 5a: plugins/cache missing from denyWrite
            check_dropped(
                lambda c: c["sandbox"]["filesystem"].__setitem__(
                    "denyWrite", ["~/.claude/verify-state"]
                )
            )
            # Control 5b: Edit(plugins/cache/**) missing from permissions.deny
            check_dropped(
                lambda c: c["permissions"]["deny"].remove("Edit(~/.claude/plugins/cache/**)")
            )

            # Truncated/corrupt hmac.key while unhardened still counts as degraded_drift
            (self.cdir / "verify-state" / "hmac.key").write_bytes(b"short")
            self.assertTrue(self.hs.has_hmac_key(str(self.home)))
            st, _ = self.hs.host_hardening_status(self.cdir)
            self.assertEqual(st, "degraded_drift")

    def test_runtime_functions_never_mint_hmac_key_when_unhardened_or_drifted(self) -> None:
        self.assertFalse(hasattr(self.hs, "ensure_hmac_key"))
        ledger_bytes = b'{"plan_id":"p1"}\n'

        # Unhardened: none of the runtime calls mint hmac.key or verify-state
        self.assertIsNone(self.hs._read_trusted_hmac_key(str(self.home)))
        self.assertIsNone(self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes))
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t1", "status", "abc")
        self.hs.record_check_pass(str(self.home), str(self.repo), "pytest", "fp1", "cf1", "out1")
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1")
        self.assertIsNone(self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest", "fp1", "cf1"))
        self.assertFalse(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1"))
        self.assertFalse((self.cdir / "verify-state" / "hmac.key").exists())
        self.assertFalse((self.cdir / "verify-state").exists())

        # Genuine unhardened verify_ledger_hmac returns True (unkeyed .ledger-digest mode) without sealing
        self.assertTrue(
            self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes, seal_if_missing=True)
        )
        self.assertFalse(self.hs.has_hmac_key(str(self.home)))
        self.assertFalse(self.hs.is_sealed(str(self.home), str(self.state_dir)))

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key minting & 0600 mode checks")
    def test_mint_hmac_key_refuses_when_unhardened_and_creates_0600_when_hardened(self) -> None:
        with self.assertRaises(PermissionError):
            self.hs.mint_hmac_key(str(self.home))
        self.assertFalse(self.hs.has_hmac_key(str(self.home)))

        _write_hardened_settings(self.cdir)
        key1 = self.hs.mint_hmac_key(str(self.home))
        self.assertEqual(len(key1), 32)
        vdir = self.cdir / "verify-state"
        kpath = vdir / "hmac.key"
        self.assertEqual(stat.S_IMODE(vdir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(kpath.stat().st_mode), 0o600)
        # Idempotent without rotate=True
        self.assertEqual(self.hs.mint_hmac_key(str(self.home)), key1)
        # Rotates with rotate=True
        key2 = self.hs.mint_hmac_key(str(self.home), rotate=True)
        self.assertEqual(len(key2), 32)
        self.assertNotEqual(key1, key2)
        self.assertEqual(self.hs._read_trusted_hmac_key(str(self.home)), key2)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key degraded_drift flow")
    def test_degraded_drift_distrusts_caches_verdicts_and_sealed_ledgers(self) -> None:
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        ledger_bytes = b'{"plan_id":"p1","active_phase_id":"P1"}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)
        sig = self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        self.assertIsNotNone(sig)
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes))

        self.hs.record_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1", "out1")
        self.assertIsNotNone(
            self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1")
        )
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1")
        self.assertTrue(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1"))

        verdict = {"phase_id": "P1", "verdict": "PASS", "tree_fingerprint": "fp1"}
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "t-verdict",
            "record-verdict",
            pre_sha,
            agent_type="plan-engine:phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home),
                str(self.state_dir),
                "t-verdict",
                ledger_bytes,
                verdict_record=verdict,
            )
        )
        self.assertTrue(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))

        # Trigger degraded_drift by removing verify-state from denyRead
        cfg = _hardened_settings_dict()
        cfg["sandbox"]["filesystem"]["denyRead"] = []
        (self.cdir / "settings.json").write_text(json.dumps(cfg), encoding="utf-8")

        self.assertEqual(self.hs.host_hardening_status(self.cdir)[0], "degraded_drift")
        self.assertIsNone(self.hs._read_trusted_hmac_key(str(self.home)))
        self.assertIsNone(
            self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1")
        )
        self.assertFalse(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1"))
        self.assertFalse(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        self.assertFalse(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes))

        # Unsealed second plan with seal_if_missing=True also fails during degraded_drift
        sdir2 = self.tmp / "plan-state" / "projects" / "unsealed-2"
        sdir2.mkdir(parents=True)
        self.assertFalse(
            self.hs.verify_ledger_hmac(str(self.home), str(sdir2), ledger_bytes, seal_if_missing=True)
        )

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key rotation & needs_reseal flow")
    def test_purge_and_rotate_key_clears_state_and_enforces_needs_reseal_lock(self) -> None:
        _write_hardened_settings(self.cdir)
        old_key = self.hs.mint_hmac_key(str(self.home))

        ledger_obj = {"plan_id": "p1", "active_phase_id": "P1", "project_root": str(self.repo)}
        ledger_bytes = (json.dumps(ledger_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        self.hs.record_check_pass(str(self.home), str(self.repo), "ruff", "fp1", "cf1", "out1")
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1")
        self.vs.write_state(str(self.repo), str(self.home), {"verified": ["k1"], "retries": {"s1": 1}})

        # Pre-seed a ticket before rotation
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-pre", "status", pre_sha)

        result = self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
        self.assertEqual(len(result["deleted_checks"]), 1)
        self.assertEqual(len(result["cleared_stops"]), 1)
        self.assertEqual(len(result["unresealed_plans"]), 1)
        self.assertEqual(result["unresealed_plans"][0]["state_dir"], os.path.realpath(str(self.state_dir)))
        self.assertEqual(
            result["unresealed_plans"][0]["ledger_path"],
            str(Path(os.path.realpath(str(self.state_dir))) / "plan-ledger.json"),
        )

        # checks-*.json deleted
        self.assertEqual(list((self.cdir / "verify-state").glob("checks-*.json")), [])
        # stop-*.json verified cleared
        stop_data = self.vs.read_state(str(self.repo), str(self.home))
        self.assertIsNotNone(stop_data)
        assert stop_data is not None
        self.assertEqual(stop_data.get("verified"), [])
        self.assertEqual(stop_data.get("retries"), {"s1": 1})

        # Key rotated with 0600
        new_key = self.hs._read_trusted_hmac_key(str(self.home))
        self.assertIsNotNone(new_key)
        self.assertNotEqual(new_key, old_key)
        self.assertEqual(stat.S_IMODE((self.cdir / "verify-state" / "hmac.key").stat().st_mode), 0o600)

        # Anti-laundering needs_reseal lock enforced in is_sealed, is_needs_reseal, verify_ledger_hmac, consume_cli_ticket_and_sign
        self.assertTrue(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
        self.assertTrue(self.hs.is_sealed(str(self.home), str(self.state_dir)))
        self.assertFalse(
            self.hs.verify_ledger_hmac(
                str(self.home), str(self.state_dir), ledger_bytes, seal_if_missing=True
            )
        )
        # Even if a ticket is issued for status or restore-ledger, consume_cli_ticket_and_sign MUST refuse
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-status", "status", pre_sha)
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "t-status", ledger_bytes)
        )
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-restore", "restore-ledger", pre_sha)
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-restore", ledger_bytes
            )
        )
        # Deactivate is still permitted when needs_reseal=True
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-deact", "deactivate", pre_sha)
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-deact", None, deactivate=True
            )
        )

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key reseal flow")
    def test_reseal_plans_refuses_unhardened_skips_corrupt_and_resigns_valid(self) -> None:
        # Refuses when unhardened
        with self.assertRaises(PermissionError):
            self.hs.reseal_plans(str(self.home))

        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        # Valid plan
        valid_obj = {"plan_id": "p-valid", "active_phase_id": "P1", "project_root": str(self.repo)}
        valid_bytes = (json.dumps(valid_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(valid_bytes)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), valid_bytes)

        # Missing ledger plan
        sdir_missing = self.tmp / "plan-state" / "projects" / "missing-led"
        sdir_missing.mkdir(parents=True)
        self.hs.sign_ledger_host(str(self.home), str(sdir_missing), b"{}")

        # Corrupt JSON ledger plan
        sdir_corrupt = self.tmp / "plan-state" / "projects" / "corrupt-led"
        sdir_corrupt.mkdir(parents=True)
        (sdir_corrupt / "plan-ledger.json").write_bytes(b"{not-json")
        self.hs.sign_ledger_host(str(self.home), str(sdir_corrupt), b"{}")

        self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
        new_key = self.hs._read_trusted_hmac_key(str(self.home))
        assert new_key is not None

        res = self.hs.reseal_plans(str(self.home))
        by_sdir = {r["state_dir"]: r for r in res}
        self.assertEqual(by_sdir[os.path.realpath(str(self.state_dir))]["status"], "resealed")
        self.assertEqual(by_sdir[os.path.realpath(str(sdir_missing))]["status"], "skipped_missing_ledger")
        self.assertEqual(by_sdir[os.path.realpath(str(sdir_corrupt))]["status"], "skipped_corrupt_ledger")

        self.assertFalse(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), valid_bytes))
        expected_dig = hashlib.sha256(
            json.dumps(valid_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.assertEqual((self.state_dir / ".ledger-digest").read_text(encoding="utf-8").strip(), expected_dig)

        # Corrupt one stays locked with needs_reseal=True
        self.assertTrue(self.hs.is_needs_reseal(str(self.home), str(sdir_corrupt)))

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key verdict flow")
    def test_matches_agent_type_and_consume_ticket_namespaced_verifier(self) -> None:
        self.assertTrue(self.hs.matches_agent_type("phase-verifier", "phase-verifier"))
        self.assertTrue(self.hs.matches_agent_type("plan-engine:phase-verifier", "phase-verifier"))
        self.assertTrue(self.hs.matches_agent_type("verification:blind-reviewer", "blind-reviewer"))
        self.assertFalse(self.hs.matches_agent_type("", "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type(None, "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type(123, "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type(":phase-verifier", "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type("evil-phase-verifier", "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type("phase-verifier-spoof", "phase-verifier"))

        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))
        ledger_bytes = b'{"plan_id":"p1"}\n'
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        verdict = {"phase_id": "P1", "verdict": "PASS"}

        # Spoof rejected
        self.hs.issue_cli_ticket(
            str(self.home), str(self.state_dir), "t-spoof", "record-verdict", pre_sha, agent_type="evil-phase-verifier"
        )
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-spoof", ledger_bytes, verdict_record=verdict
            )
        )

        # Plugin-namespaced accepted
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "t-ns",
            "record-verdict",
            pre_sha,
            agent_type="plan-engine:phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-ns", ledger_bytes, verdict_record=verdict
            )
        )
        self.assertTrue(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        _ = hmac  # keep import used if needed

    def test_detect_legacy_v2_all_4_signals(self) -> None:
        self.cdir.mkdir(parents=True, exist_ok=True)
        # Clean host -> empty
        self.assertEqual(self.hs.detect_legacy_v2(self.cdir), [])

        # Signal 1: manifest
        manifest = self.cdir / ".claude-harness-manifest.json"
        manifest.write_text('{"version":"0.2.0"}\n', encoding="utf-8")
        findings = self.hs.detect_legacy_v2(self.cdir)
        self.assertGreater(len(findings), 0)
        manifest.unlink()

        # Signal 2: all 19 legacy scripts in settings.json (with ~/.claude/hooks/, $HOME/.claude/hooks/, resolved)
        for idx, script in enumerate(LEGACY_19_SCRIPTS):
            prefix = ("~/.claude/hooks/", "$HOME/.claude/hooks/", f"{self.cdir}/hooks/")[idx % 3]
            (self.cdir / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {"matcher": "Bash", "hooks": [{"type": "command", "command": f'bash "{prefix}{script}"'}]}
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            with self.subTest(script=script):
                self.assertGreater(len(self.hs.detect_legacy_v2(self.cdir)), 0, script)
        (self.cdir / "settings.json").unlink()

        # Signal 3: residual env.PLAN_ENGINE_CLI
        (self.cdir / "settings.json").write_text(
            json.dumps({"env": {"PLAN_ENGINE_CLI": "$HOME/.claude/hooks/ledger-cli.py"}}),
            encoding="utf-8",
        )
        self.assertGreater(len(self.hs.detect_legacy_v2(self.cdir)), 0)
        (self.cdir / "settings.json").unlink()

        # Signal 4: legacy agent frontmatter hooks
        agents_dir = self.cdir / "agents"
        agents_dir.mkdir(parents=True)
        for agent_md in ("blind-reviewer.md", "phase-verifier.md"):
            p = agents_dir / agent_md
            p.write_text(
                "---\nname: test\nhooks:\n  PreToolUse:\n    - command: \"$HOME/.claude/hooks/x.py\"\n---\nBody\n",
                encoding="utf-8",
            )
            with self.subTest(agent=agent_md):
                self.assertGreater(len(self.hs.detect_legacy_v2(self.cdir)), 0)
            p.unlink()

    def test_verify_state_uses_stop_prefix_filename_and_resolve_claude_dir(self) -> None:
        sp = self.vs.state_path(str(self.repo), str(self.home))
        self.assertEqual(sp.parent, self.home / ".claude" / "verify-state")
        self.assertTrue(sp.name.startswith("stop-"), f"Expected stop- prefix, got {sp.name}")
        self.assertTrue(sp.name.endswith(".json"))

        # Single-arg call uses CLAUDE_DIR
        custom_cdir = self.tmp / "custom-cdir"
        with mock.patch.dict(os.environ, {"CLAUDE_DIR": str(custom_cdir)}, clear=False):
            sp1 = self.vs.state_path(str(self.repo))
            self.assertEqual(sp1.parent, custom_cdir / "verify-state")
            self.assertTrue(sp1.name.startswith("stop-"))

    def test_win32_path_key_and_host_hardening_status(self) -> None:
        with mock.patch.object(sys, "platform", "win32"):
            k1 = self.hs._path_key("c:\\Repo\\Foo")
            k2 = self.hs._path_key("C:/repo/foo")
            k3 = self.hs._path_key("/c/Repo/Foo")
            self.assertEqual(k1, k2)
            self.assertEqual(k2, k3)

            _write_hardened_settings(self.cdir, "~/.claude")
            st_no_opt, missing_no_opt = self.hs.host_hardening_status(self.cdir)
            self.assertEqual(st_no_opt, "unhardened")
            self.assertEqual(missing_no_opt, ["allow_uncontained_windows"])

            (self.cdir / ".claude-harness-hardening.json").write_text(
                json.dumps({"schema": 3, "allow_uncontained_windows": True}),
                encoding="utf-8",
            )
            self.assertEqual(self.hs.host_hardening_status(self.cdir), ("hardened_no_sandbox", []))

            with self.assertRaises(PermissionError):
                self.hs.mint_hmac_key(str(self.home))


if __name__ == "__main__":
    unittest.main()
