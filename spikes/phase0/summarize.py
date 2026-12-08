"""Summarize Phase 0 probe logs (stdlib only; Python 3.9+).

Usage:
  python3 -I summarize.py [LOG_DIR]                              human-readable report
  python3 -I summarize.py [LOG_DIR] --redact --platform <p>      FLAG=value lines only

LOG_DIR defaults to $PHASE0_LOG_DIR, then to logs/ next to this script.

With --redact, stdout carries only FLAG=value lines for the flags the logs can settle and the platform
requires (platforms: mac, wsl, windows, cloud-browser, or any for every derivable flag). A flag the logs
cannot settle is left out, so check_results.py reports it missing; notes go to stderr. No value
contains a path, a session ID or a space.

How each flag is derived:
  P0_1_TIMEOUT_SIGNAL    first signal in the latest "phase0-slow" PreToolUse run, without "SIG";
                         KILL when the probe died with no signal logged; none when it was never killed.
  P0_1_TIMEOUT_GRACE_MS  last heartbeat minus first signal, in ms (0 for KILL; NA when not killed).
  P0_1_TREE_KILLED       whether that run's grandchild (own session/process group) died early.
  P0_1_EXIT_SIGNAL       as TIMEOUT_SIGNAL, for the latest SessionEnd run with reason prompt_input_exit.
  P0_3_VERSION_SOURCE    execpath if CLAUDE_CODE_EXECPATH gave a version in every hook record;
                         transcript if the transcript tail was needed for some; unknown otherwise.
  P0_3_VERSION_MS        worst-case cost in ms of the chosen source (both sources for transcript).
  P0_3_INSTALL           npm when the resolved executable path has node_modules in it, else native.
  P0_4_*_ENV             PHASE0_SENTINEL_LAUNCH=launch, _SETTINGS=settings, _MANAGED=managed reached a
                         hook; printed only when some hook saw one of those three variables.
  P0_11_STOP_CAP         none if a session hit the probe's own PHASE0_STOP_MAX; else the most Stop blocks
                         in one session. If Claude Code calls the hook once more and ignores the block
                         instead of not calling it, the true cap is one less: check the transcript.
  P0_13_HOOK_WRITE       ok or denied, from the latest PreToolUse record made with PHASE0_P13=1.
  P0_16_REMOTE_IN_HOOKS  CLAUDE_CODE_REMOTE present in any hook record.
  P0_18_CLOUD_ENV        PHASE0_SENTINEL_CLOUDENV=cloudenv reached a hook.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parent
P0_1 = ["P0_1_TIMEOUT_SIGNAL", "P0_1_TIMEOUT_GRACE_MS", "P0_1_TREE_KILLED", "P0_1_EXIT_SIGNAL"]
P0_3 = ["P0_3_VERSION_SOURCE", "P0_3_VERSION_MS", "P0_3_INSTALL"]
P0_4 = ["P0_4_LAUNCH_ENV", "P0_4_SETTINGS_ENV", "P0_4_MANAGED_ENV"]
PLATFORM_FLAGS = {
    "mac": P0_1 + P0_3 + P0_4 + ["P0_11_STOP_CAP", "P0_13_HOOK_WRITE"],
    "wsl": P0_1 + P0_3 + ["P0_13_HOOK_WRITE"],
    "windows": P0_1 + P0_3 + ["P0_13_HOOK_WRITE"],
    "cloud-browser": ["P0_16_REMOTE_IN_HOOKS", "P0_18_CLOUD_ENV"],
}
PLATFORM_FLAGS["any"] = list(dict.fromkeys(f for flags in PLATFORM_FLAGS.values() for f in flags))
SENTINELS = {
    "P0_4_LAUNCH_ENV": ("PHASE0_SENTINEL_LAUNCH", "launch"),
    "P0_4_SETTINGS_ENV": ("PHASE0_SENTINEL_SETTINGS", "settings"),
    "P0_4_MANAGED_ENV": ("PHASE0_SENTINEL_MANAGED", "managed"),
}
CLOUD_SENTINEL = ("PHASE0_SENTINEL_CLOUDENV", "cloudenv")
HOOK_LOGS = ("session-start", "pre-tool", "slow", "stop", "session-end")
HOOK_EVENTS = {"notice", "input", "call", "block", "pass", "released"}
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+")
VALUE_RE = re.compile(r"^[A-Za-z0-9_.:+-]+$")
GRANDCHILD_SETTLE_S = 3.0


def redact_path(path: str) -> str:
    """Return <home>/.../<basename> for a path under home, else <8-hex hash>/<basename>."""
    home = os.path.expanduser("~")
    base = os.path.basename(path.rstrip("/\\")) or "-"
    if home and os.path.normcase(path).startswith(os.path.normcase(home)):
        return f"<home>/.../{base}"
    return f"{hashlib.sha256(path.encode()).hexdigest()[:8]}/{base}"


class Logs:
    def __init__(self, log_dir: Path) -> None:
        self.dir = log_dir
        self._cache: dict[str, list[dict]] = {}

    def load(self, name: str) -> list[dict]:
        if name not in self._cache:
            out: list[dict] = []
            path = self.dir / f"{name}.jsonl"
            if path.exists():
                with open(path, encoding="utf-8") as fh:
                    for line in fh:
                        with contextlib.suppress(ValueError):
                            rec = json.loads(line)
                            if isinstance(rec, dict):
                                out.append(rec)
            self._cache[name] = out
        return self._cache[name]

    def runs(self, name: str) -> dict[str, list[dict]]:
        runs: dict[str, list[dict]] = collections.defaultdict(list)
        for rec in self.load(name):
            runs[str(rec.get("run"))].append(rec)
        for recs in runs.values():
            recs.sort(key=lambda r: r.get("wall", 0))
        return runs

    def hook_records(self) -> list[dict]:
        return [r for name in HOOK_LOGS for r in self.load(name) if r.get("event") in HOOK_EVENTS]


def outcome(recs: list[dict]) -> dict | None:
    """Signal, grace and survival for one outlive() run."""
    start = next((r for r in recs if r.get("event") == "start"), None)
    if not start:
        return None
    sigs = [r for r in recs if r.get("event") == "signal"]
    alive = [r["wall"] for r in recs if r.get("event") in ("start", "beat", "signal")]
    survived = any(r.get("event") == "survived" for r in recs)
    first = sigs[0] if sigs else None
    if first:
        signal_name = str(first.get("signal", "")).upper()
        signal_name = signal_name.removeprefix("SIG")
    else:
        signal_name = "none" if survived else "KILL"
    if survived:
        grace = "NA:not_killed"
    elif first:
        grace = str(max(0, round((max(alive) - first["wall"]) * 1000)))
    else:
        grace = "0"
    return {
        "run": recs[0].get("run"),
        "start": start["wall"],
        "signal": signal_name,
        "signals": [f"{r.get('signal')}@{round((r['wall'] - start['wall']) * 1000)}ms" for r in sigs],
        "last_beat_ms": round((max(alive) - start["wall"]) * 1000),
        "grace": grace,
        "survived": survived,
        "input": next((r for r in recs if r.get("event") == "input"), {}),
    }


def grandchild_killed(logs: Logs, mode: str, run: str) -> bool | None:
    kid = logs.runs(f"{mode}-grandchild").get(run, [])
    if not kid:
        return None
    if any(r.get("event") == "survived" for r in kid):
        return False
    if time.time() - kid[-1].get("wall", 0) < GRANDCHILD_SETTLE_S:
        print(f"note: {mode} grandchild may still be running; wait 15 s and rerun", file=sys.stderr)
        return None
    return True


def latest_outcome(logs: Logs, mode: str, reason: str | None = None) -> dict | None:
    found = []
    for recs in logs.runs(mode).values():
        res = outcome(recs)
        if res and (reason is None or res["input"].get("reason") == reason):
            found.append(res)
    return max(found, key=lambda r: r["start"]) if found else None


def derive(logs: Logs) -> dict[str, str]:
    flags: dict[str, str] = {}
    hooks = logs.hook_records()

    # P0-1
    slow = latest_outcome(logs, "slow")
    if slow:
        flags["P0_1_TIMEOUT_SIGNAL"] = slow["signal"]
        flags["P0_1_TIMEOUT_GRACE_MS"] = slow["grace"]
        killed = grandchild_killed(logs, "slow", str(slow["run"]))
        if killed is not None:
            flags["P0_1_TREE_KILLED"] = str(killed).lower()
    exit_run = latest_outcome(logs, "session-end", reason="prompt_input_exit")
    if exit_run:
        flags["P0_1_EXIT_SIGNAL"] = exit_run["signal"]

    # P0-3
    vrecs = [r for r in hooks if "execpath_ms" in r]
    if vrecs:

        def ok(v: object) -> bool:
            return isinstance(v, str) and bool(VERSION_RE.match(v))

        both = [float(r.get("execpath_ms") or 0) + float(r.get("transcript_ms") or 0) for r in vrecs]
        if all(ok(r.get("execpath_version")) for r in vrecs):
            source, cost = "execpath", max(float(r.get("execpath_ms") or 0) for r in vrecs)
        elif all(ok(r.get("execpath_version")) or ok(r.get("transcript_version")) for r in vrecs):
            source, cost = "transcript", max(both)
        else:
            source, cost = "unknown", max(both)
        flags["P0_3_VERSION_SOURCE"] = source
        flags["P0_3_VERSION_MS"] = f"{cost:.3f}"
        shapes = [r["execpath_shape"] for r in vrecs if isinstance(r.get("execpath_shape"), str)]
        if shapes:
            flags["P0_3_INSTALL"] = "npm" if "node_modules" in shapes[-1].replace("\\", "/") else "native"

    # P0-4 and P0-18
    def seen(name: str, value: str) -> bool:
        return any((r.get("sentinels") or {}).get(name) == value for r in hooks)

    names = {n for r in hooks for n in (r.get("sentinels") or {})}
    if names & {name for name, _ in SENTINELS.values()}:
        for flag, (name, value) in SENTINELS.items():
            flags[flag] = str(seen(name, value)).lower()
    with_env = [r for r in hooks if isinstance(r.get("env_present"), dict)]
    if with_env:
        remote = any(r["env_present"].get("CLAUDE_CODE_REMOTE") for r in with_env)
        flags["P0_16_REMOTE_IN_HOOKS"] = str(remote).lower()
        flags["P0_18_CLOUD_ENV"] = str(seen(*CLOUD_SENTINEL)).lower()

    # P0-11
    per_session: dict[str, int] = collections.defaultdict(int)
    released = False
    for r in logs.load("stop"):
        if r.get("event") == "block":
            sid = str(r.get("session_id"))
            per_session[sid] = max(per_session[sid], int(r.get("attempt") or 0))
        elif r.get("event") == "released":
            released = True
    if released:
        flags["P0_11_STOP_CAP"] = "none"
    elif per_session:
        flags["P0_11_STOP_CAP"] = str(max(per_session.values()))

    # P0-13 (hook side)
    p13 = [r["p13"] for r in logs.load("pre-tool") if isinstance(r.get("p13"), dict)]
    if p13:
        flags["P0_13_HOOK_WRITE"] = "ok" if p13[-1].get("write") == "ok" else "denied"
    return flags


def clean(value: str) -> str:
    home = os.path.expanduser("~")
    if not VALUE_RE.match(value) or (home and home in value):
        return "NA:unredactable"
    return value


def print_flags(flags: dict[str, str], platform: str) -> None:
    for name in PLATFORM_FLAGS[platform]:
        if name in flags:
            print(f"{name}={clean(flags[name])}")
    missing = [n for n in PLATFORM_FLAGS[platform] if n not in flags]
    if missing:
        print(f"note: not derivable from these logs: {', '.join(missing)}", file=sys.stderr)


def print_report(logs: Logs, flags: dict[str, str]) -> None:
    print(f"logs: {redact_path(str(logs.dir))}\n")
    print("== P0-1: what a hook gets on timeout and at exit")
    for mode in ("slow", "session-end"):
        for run, recs in sorted(logs.runs(mode).items()):
            res = outcome(recs)
            if not res:
                continue
            killed = grandchild_killed(logs, mode, run)
            print(
                f"  {mode:11} run={run} reason={res['input'].get('reason')} signals={res['signals'] or 'none'} "
                f"last_beat={res['last_beat_ms']}ms grace={res['grace']} survived={res['survived']} "
                f"grandchild_killed={killed}"
            )
    print("\n== P0-2: canaries shown (look each one up in the transcript and ask the model)")
    for rec in logs.load("session-start"):
        if rec.get("event") == "notice":
            print(
                f"  session={rec.get('session_id')} source={rec.get('source')} channel={rec.get('channel')} "
                f"canary={rec.get('canary')}"
            )
    print("\n== P0-3: Claude Code version without a spawn")
    for rec in logs.hook_records():
        if "execpath_ms" in rec:
            print(
                f"  {rec.get('mode'):13} event={rec.get('hook_event')} execpath={rec.get('execpath_version')} "
                f"({rec.get('execpath_ms')}ms) transcript={rec.get('transcript_version')} "
                f"({rec.get('transcript_ms')}ms, exists={rec.get('transcript_exists')})"
            )
    print("\n== Environment seen by hooks (P0-4, P0-16, P0-18)")
    presence: dict[str, set] = collections.defaultdict(set)
    sentinels: dict[str, set] = collections.defaultdict(set)
    for rec in logs.hook_records():
        for k, v in (rec.get("env_present") or {}).items():
            presence[k].add(bool(v))
        for k, v in (rec.get("sentinels") or {}).items():
            sentinels[k].add(str(v))
    for k in sorted(presence):
        print(f"  {k}: present={sorted(presence[k])}")
    for k in sorted(sentinels):
        print(f"  {k} values: {sorted(sentinels[k])}")
    print("\n== P0-11: Stop blocks per session")
    stops: dict[str, list] = collections.defaultdict(list)
    for rec in logs.load("stop"):
        stops[str(rec.get("session_id"))].append(f"{rec.get('event')}:{rec.get('attempt', '-')}")
    for sid, events in stops.items():
        print(f"  session={sid} {' '.join(events)}")
    print("\n== P0-13: hook-side write")
    for rec in logs.load("pre-tool"):
        if isinstance(rec.get("p13"), dict):
            print(f"  session={rec.get('session_id')} {json.dumps(rec['p13'], sort_keys=True)}")
    print("\n== Flags (all derivable)")
    for name in PLATFORM_FLAGS["any"]:
        if name in flags:
            print(f"  {name}={clean(flags[name])}")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Summarize Phase 0 probe logs.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("log_dir", nargs="?", help="log directory (default: $PHASE0_LOG_DIR, then <kit>/logs)")
    ap.add_argument("--redact", action="store_true", help="print only FLAG=value lines")
    ap.add_argument(
        "--platform",
        choices=sorted(PLATFORM_FLAGS),
        default="any",
        help="restrict --redact output to this platform's required flags (default: any)",
    )
    args = ap.parse_args()
    log_dir = Path(args.log_dir or os.environ.get("PHASE0_LOG_DIR") or KIT / "logs")
    if not log_dir.is_dir():
        print(f"error: no log directory at {redact_path(str(log_dir))}", file=sys.stderr)
        return 2
    logs = Logs(log_dir)
    flags = derive(logs)
    if args.redact:
        print_flags(flags, args.platform)
    else:
        print_report(logs, flags)
    return 0


if __name__ == "__main__":
    sys.exit(main())
