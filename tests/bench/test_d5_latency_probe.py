"""Public D5 latency probe (Q47): hook overhead against the existing D5 budgets.

Budgets [SECURITY.md, RM-3]:

* main-session `Read|Grep|Glob` fastpath (the verification `hooks.json` shell prefilter, which
  exits before Python for any agent but blind-reviewer): p50 overhead < 10 ms on POSIX; native
  Windows < 75 ms, the budget pending calibration in docs/specs/windows-phase0-spike-results.md;
* X-002, one Python guard call (`guard_bash.py` on a benign command): p50 <= 150 ms on POSIX. Native
  Windows has no calibrated budget for it yet, so there the probe reports the figure only.

Overhead is the hook's p50 minus the p50 of an empty command in the same shell, so the probe
measures the hook and not process creation on the runner. Medians keep shared CI runners stable.
The full D5 suite (scaling curves, every hook and configuration) stays in the private bench repo.
"""

from __future__ import annotations

import importlib.util
import json
import os
import statistics
import subprocess
import sys
import time
import unittest

import _bench

WARMUP = 3
ITERATIONS = 25
IS_WINDOWS = os.name == "nt"
READ_FASTPATH_BUDGET_MS = 75.0 if IS_WINDOWS else 10.0
X002_BUDGET_MS = None if IS_WINDOWS else 150.0


def _resolve_bash() -> str | None:
    path = _bench.REPO_ROOT / "core" / "runtime" / "_harness_platform.py"
    spec = importlib.util.spec_from_file_location("_bench_harness_platform", path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.resolve_git_bash()


def _p50_ms(argv: list[str], stdin: str, env: dict[str, str], cwd: str) -> float:
    samples = []
    for i in range(WARMUP + ITERATIONS):
        start = time.perf_counter()
        res = subprocess.run(
            argv, input=stdin, env=env, cwd=cwd, capture_output=True, text=True, timeout=60, check=False
        )
        elapsed = (time.perf_counter() - start) * 1000.0
        if res.returncode != 0:
            raise AssertionError(f"{argv[:2]} exited {res.returncode}: {res.stderr[-500:]}")
        if i >= WARMUP:
            samples.append(elapsed)
    return statistics.median(samples)


def _read_fastpath_command() -> str:
    hooks = json.loads((_bench.VF_HOOKS / "hooks.json").read_text(encoding="utf-8"))
    for entry in hooks["hooks"]["PreToolUse"]:
        if entry.get("matcher") == "Read|Grep|Glob":
            return entry["hooks"][0]["command"]
    raise AssertionError("no Read|Grep|Glob hook in plugins/verification/hooks/hooks.json")


class TestD5LatencyProbe(unittest.TestCase):
    def setUp(self) -> None:
        self.box = _bench.Sandbox()
        self.addCleanup(self.box.close)

    def test_read_fastpath_overhead_within_budget(self) -> None:
        bash = _resolve_bash()
        if not bash:
            self.skipTest("no bash to run the hooks.json command with")
        env = {**self.box.env, "CLAUDE_PLUGIN_ROOT": str(_bench.VF_HOOKS.parent)}
        payload = json.dumps(
            {
                "session_id": "bench-session",
                "tool_name": "Read",
                "tool_input": {"file_path": (self.box.project / "src" / "app.py").as_posix()},
            }
        )
        cwd = str(self.box.project)
        hook = _p50_ms([bash, "-c", _read_fastpath_command()], payload, env, cwd)
        empty = _p50_ms([bash, "-c", "_in=$(cat); exit 0"], payload, env, cwd)
        overhead = max(0.0, hook - empty)
        print(
            f"\nD5 Read fastpath: p50 {hook:.2f} ms, empty-command p50 {empty:.2f} ms, "
            f"overhead {overhead:.2f} ms (budget < {READ_FASTPATH_BUDGET_MS:g} ms)",
            file=sys.stderr,
        )
        self.assertLess(overhead, READ_FASTPATH_BUDGET_MS)

    def test_x002_guard_call_within_budget(self) -> None:
        payload = json.dumps(
            {
                "session_id": "bench-session",
                "cwd": str(self.box.project),
                "tool_name": "Bash",
                "tool_input": {"command": "git status --short"},
            }
        )
        argv = [sys.executable, "-I", "-X", "utf8", str(_bench.HOOK_SCRIPTS["guard_bash"])]
        p50 = _p50_ms(argv, payload, self.box.env, str(self.box.project))
        budget = (
            "none yet on native Windows (report only)"
            if X002_BUDGET_MS is None
            else f"<= {X002_BUDGET_MS:g} ms"
        )
        print(f"\nD5 X-002 guard_bash call: p50 {p50:.2f} ms (budget {budget})", file=sys.stderr)
        if X002_BUDGET_MS is not None:
            self.assertLessEqual(p50, X002_BUDGET_MS)


if __name__ == "__main__":
    unittest.main()
