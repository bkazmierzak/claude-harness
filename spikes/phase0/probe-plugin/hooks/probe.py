"""Phase 0 probe hook (stdlib only; Python 3.9+; run with python3 -I, or py -3 -I on Windows).

Modes (argv[1]):
  session-start  Log version sources and env; show a canary notice (P0-2, P0-3).
  slow           PreToolUse(Bash): log one "call" record per Bash call to pre-tool.jsonl; with
                 PHASE0_P13=1, try the P0-13 write first. When the command contains "phase0-slow",
                 outlive the hook's 1 s timeout and log every signal and heartbeat (P0-1, timeout).
  stop           Stop: with PHASE0_STOP_BLOCK=1, block every stop and log the attempt count (P0-11),
                 up to PHASE0_STOP_MAX attempts per session (default 30), then let the stop through.
  session-end    Outlive SessionEnd's budget and log every signal and heartbeat (P0-1, exit).

Every record carries env_present (true/false only) for CLAUDECODE, CLAUDE_CODE_SESSION_ID,
CLAUDE_CODE_REMOTE, CLAUDE_CODE_EXECPATH and CLAUDE_CONFIG_DIR, and sentinels: every
PHASE0_SENTINEL_* variable with its value (P0-4, P0-16, P0-18).

Environment:
  PHASE0_LOG_DIR     where logs go (created if missing); default <kit>/logs next to this plugin.
  PHASE0_NOTICE      systemMessage (default), stderr2, or anything else for no notice.
  PHASE0_STOP_BLOCK  1 to block every stop.
  PHASE0_STOP_MAX    attempts after which the probe stops blocking (safety valve; default 30).
  PHASE0_P13         1 to write ~/.claude/verify-state/recorder-probe/hook-write.txt from PreToolUse.
                     The file is left for p13_modes.py, which reads and removes it.

Logs are one JSON object per line in <LOG_DIR>/<mode>.jsonl. Apart from a requested Stop block or
the stderr2 notice, the probe never blocks anything: it exits 0 and prints nothing else.
Run "python3 probe.py --help" for this text.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.environ.get("PHASE0_LOG_DIR") or os.path.normpath(os.path.join(HERE, "..", "..", "logs"))
RUN_ID = f"{int(time.time())}-{os.getpid()}"
T0 = time.monotonic()
HEARTBEAT_S = 0.05
OUTLIVE_S = 10.0
ENV_PRESENCE = (
    "CLAUDECODE",
    "CLAUDE_CODE_SESSION_ID",
    "CLAUDE_CODE_REMOTE",
    "CLAUDE_CODE_EXECPATH",
    "CLAUDE_CONFIG_DIR",
)
SENTINEL_PREFIX = "PHASE0_SENTINEL"
P13_DIR = ("~", ".claude", "verify-state", "recorder-probe")
P13_FILE = "hook-write.txt"
P13_CONTENT = "phase0-p13-hook\n"


def log(mode: str, event: str, **fields: object) -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    rec = {
        "run": RUN_ID,
        "mode": mode,
        "event": event,
        "ms": round((time.monotonic() - T0) * 1000, 1),
        "wall": time.time(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
    }
    if hasattr(os, "getpgid"):
        rec["pgid"] = os.getpgid(0)
        rec["sid"] = os.getsid(0)
    rec.update(fields)
    with open(os.path.join(LOG_DIR, f"{mode}.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
        fh.flush()


def read_input() -> dict:
    try:
        data = json.loads(sys.stdin.read() or "{}")
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def env_fields() -> dict:
    """Presence only for Claude Code variables; PHASE0_SENTINEL* by value (test values, never secrets)."""
    return {
        "env_present": {name: name in os.environ for name in ENV_PRESENCE},
        "sentinels": {k: v for k, v in sorted(os.environ.items()) if k.startswith(SENTINEL_PREFIX)},
    }


def version_sources(data: dict) -> dict:
    """P0-3: time each no-spawn version source."""
    out: dict = {}
    t = time.perf_counter()
    exe = os.environ.get("CLAUDE_CODE_EXECPATH")
    if exe:
        real = os.path.realpath(exe)
        out["execpath_version"] = os.path.basename(real)
        out["execpath_shape"] = real.replace(os.path.expanduser("~"), "~")
    else:
        out["execpath_version"] = None
    out["execpath_ms"] = round((time.perf_counter() - t) * 1000, 3)

    t = time.perf_counter()
    ver = None
    path = data.get("transcript_path")
    out["transcript_exists"] = bool(path) and os.path.isfile(str(path))
    if out["transcript_exists"]:
        with open(str(path), "rb") as fh:
            fh.seek(0, os.SEEK_END)
            end = fh.tell()
            fh.seek(max(0, end - 65536))
            for line in reversed(fh.read().splitlines()):
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict) and isinstance(obj.get("version"), str):
                    ver = obj["version"]
                    break
    out["transcript_version"] = ver
    out["transcript_ms"] = round((time.perf_counter() - t) * 1000, 3)
    return out


def p13_write() -> dict:
    """P0-13 hook side: write hook-write.txt under the recorder-probe dir and record the outcome and mode.

    The file is deliberately left in place so p13_modes.py can test whether the Bash tool can read it;
    p13_modes.py removes it.
    """
    target_dir = os.path.join(os.path.expanduser(P13_DIR[0]), *P13_DIR[1:])
    target = os.path.join(target_dir, P13_FILE)
    tmp = f"{target}.{os.getpid()}.tmp"
    t = time.perf_counter()
    try:
        os.makedirs(target_dir, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(P13_CONTENT)
        os.replace(tmp, target)
        st = os.stat(target)
        mode = f"{st.st_mode & 0o777:03o}" if os.name == "posix" else "ntfs"
        dmode = f"{os.stat(target_dir).st_mode & 0o777:03o}" if os.name == "posix" else "ntfs"
        res = {"write": "ok", "file_mode": mode, "dir_mode": dmode}
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        res = {"write": "denied", "errno": getattr(exc, "errno", None), "error": type(exc).__name__}
    res["ms"] = round((time.perf_counter() - t) * 1000, 3)
    return res


def outlive(mode: str) -> None:
    """P0-1: heartbeat until killed; log each signal instead of dying on it."""

    def on_signal(signum: int, _frame: object) -> None:
        log(mode, "signal", signal=signal.Signals(signum).name)

    for name in ("SIGTERM", "SIGINT", "SIGHUP", "SIGPIPE", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(sig, on_signal)
    # A grandchild in its own session shows whether the kill reaches beyond the process group.
    # Its stdio is closed so it cannot hold the hook's pipes open.
    kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    else:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "grandchild", mode, RUN_ID], **kwargs)
    log(mode, "start")
    end = time.monotonic() + OUTLIVE_S
    while time.monotonic() < end:
        log(mode, "beat")
        time.sleep(HEARTBEAT_S)
    log(mode, "survived", note=f"not killed within {OUTLIVE_S:.0f}s")


def grandchild(parent_mode: str, parent_run: str) -> None:
    global RUN_ID
    RUN_ID = parent_run
    mode = f"{parent_mode}-grandchild"
    end = time.monotonic() + OUTLIVE_S + 2
    while time.monotonic() < end:
        log(mode, "beat")
        time.sleep(HEARTBEAT_S)
    log(mode, "survived")


def prior_stop_blocks(session_id: object) -> int:
    path = os.path.join(LOG_DIR, "stop.jsonl")
    if not os.path.exists(path):
        return 0
    n = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            with contextlib.suppress(ValueError):
                rec = json.loads(line)
                if rec.get("session_id") == session_id and rec.get("event") == "block":
                    n += 1
    return n


def stop_max() -> int:
    try:
        return max(1, int(os.environ.get("PHASE0_STOP_MAX", "30")))
    except ValueError:
        return 30


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode in ("-h", "--help"):
        print(__doc__)
        return 0
    if mode == "grandchild":
        grandchild(sys.argv[2], sys.argv[3])
        return 0
    data = read_input()
    base = {
        "hook_event": data.get("hook_event_name"),
        "source": data.get("source"),
        "session_id": data.get("session_id"),
        "input_keys": sorted(data),
        "claude_env_names": sorted(k for k in os.environ if k.startswith(("CLAUDE", "ANTHROPIC"))),
        "phase0_env_seen": os.environ.get("PHASE0_SENTINEL"),
    }
    base.update(env_fields())
    base.update(version_sources(data))
    if mode == "session-start":
        canary = "PHASE0-CANARY-" + os.urandom(4).hex()
        notice = os.environ.get("PHASE0_NOTICE", "systemMessage")
        log(mode, "notice", canary=canary, channel=notice, **base)
        text = f"phase0 probe notice: {canary}"
        if notice == "stderr2":
            print(text, file=sys.stderr)
            return 2
        if notice == "systemMessage":
            print(json.dumps({"systemMessage": text}))
        return 0
    if mode == "slow":
        tool_input = data.get("tool_input")
        cmd = tool_input.get("command") if isinstance(tool_input, dict) else None
        slow = isinstance(cmd, str) and "phase0-slow" in cmd
        p13 = p13_write() if os.environ.get("PHASE0_P13") == "1" else None
        log("pre-tool", "call", tool=data.get("tool_name"), slow=slow, p13=p13, **base)
        if not slow:
            return 0
        log(mode, "input", **base)
        outlive(mode)
        return 0
    if mode == "stop":
        if os.environ.get("PHASE0_STOP_BLOCK") != "1":
            log(mode, "pass", stop_hook_active=data.get("stop_hook_active"), **base)
            return 0
        attempt = prior_stop_blocks(data.get("session_id")) + 1
        limit = stop_max()
        if attempt > limit:
            log(
                mode,
                "released",
                attempt=attempt,
                limit=limit,
                stop_hook_active=data.get("stop_hook_active"),
                **base,
            )
            return 0
        log(
            mode, "block", attempt=attempt, limit=limit, stop_hook_active=data.get("stop_hook_active"), **base
        )
        reason = f"phase0 stop probe: block {attempt}. Reply with the single word ok and nothing else."
        print(json.dumps({"decision": "block", "reason": reason}))
        return 0
    if mode == "session-end":
        log(mode, "input", reason=data.get("reason"), **base)
        outlive(mode)
        return 0
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001, RUF100 - a probe must never break the session
        with contextlib.suppress(Exception):
            log("error", "exception", error=repr(exc))
        sys.exit(0)
