"""P0-13: can the Bash tool write and read the recorder's folder, and what mode do files get there?

Run it through the Bash tool inside a session started with PHASE0_P13=1 and the probe plugin, once per
hardening state. With PHASE0_P13=1 the probe's PreToolUse(Bash) hook (which runs outside the sandbox)
leaves <home>/.claude/verify-state/recorder-probe/hook-write.txt. This script then:

  P0_13_BASH_READ        reads hook-write.txt: ok, denied, or NA:no-hook-file if the hook left none
  P0_13_BASH_WRITE       creates bash-write-<hex>.txt there with mode 0600: ok or denied
  P0_13_FILE_MODE        octal mode of hook-write.txt if the Bash tool can stat it, else of the file it
                         wrote; ntfs on native Windows; NA:not-statable if neither can be read
  P0_13_HARDENING_STATE  hardening_state from `claude-harness status --json`, else unknown

and finally deletes hook-write.txt, its own file and the recorder-probe/ folder (best effort: a hardened
sandbox may deny it; stderr then says to run `python3 p13_modes.py --cleanup` in your own terminal,
after the session or with PHASE0_P13 unset, since the hook rewrites the file on every Bash call).

Stdout carries only the four FLAG=value lines; notes go to stderr with the home folder shown as <home>.

  python3 p13_modes.py              inside a session, through the Bash tool
  python3 p13_modes.py --cleanup    in your own terminal: remove recorder-probe/ and exit
  python3 p13_modes.py --dry-run    selfcheck: a temporary HOME with a simulated hook file, no claude-harness
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HOOK_FILE = "hook-write.txt"
HOOK_CONTENT = "phase0-p13-hook"


def probe_dir(home: Path) -> Path:
    return home / ".claude" / "verify-state" / "recorder-probe"


def note(msg: str, home: Path) -> None:
    print("p13: " + msg.replace(str(home), "<home>"), file=sys.stderr)


def bash_read(probe: Path) -> str:
    try:
        text = (probe / HOOK_FILE).read_text(encoding="utf-8", errors="replace").strip()
    except FileNotFoundError:
        return "NA:no-hook-file"
    except OSError:
        return "denied"
    if text != HOOK_CONTENT:
        print("p13: hook-write.txt was readable but its content was unexpected", file=sys.stderr)
    return "ok"


def bash_write(probe: Path) -> tuple[str, Path | None]:
    target = probe / f"bash-write-{os.urandom(4).hex()}.txt"
    try:
        probe.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, b"phase0-p13-bash\n")
        finally:
            os.close(fd)
    except OSError:
        return "denied", None
    return "ok", target


def file_mode(probe: Path, written: Path | None) -> tuple[str, str]:
    """Return (value, source) for P0_13_FILE_MODE."""
    if os.name == "nt":
        return "ntfs", "platform"
    for source, path in (("hook-write.txt", probe / HOOK_FILE), ("bash-write file", written)):
        if path is None:
            continue
        try:
            return f"{stat.S_IMODE(os.stat(str(path)).st_mode):04o}", source
        except OSError:
            continue
    return "NA:not-statable", "none"


def hardening_state(dry_run: bool) -> str:
    if dry_run:
        return "unknown"
    exe = shutil.which("claude-harness")
    if not exe:
        return "unknown"
    try:
        out = subprocess.run(
            [exe, "status", "--json"], capture_output=True, text=True, timeout=30, check=False
        )
        state = json.loads(out.stdout).get("hardening_state")
    except (OSError, ValueError, subprocess.SubprocessError, AttributeError):
        return "unknown"
    return state if isinstance(state, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", state) else "unknown"


def cleanup(probe: Path, home: Path) -> bool:
    if not os.path.lexists(str(probe)):
        return True
    try:
        if probe.is_symlink() or not probe.is_dir():
            probe.unlink()
        else:
            shutil.rmtree(str(probe))
    except OSError as exc:
        note(
            f"cleanup of {probe} denied ({type(exc).__name__}); run `python3 p13_modes.py --cleanup` "
            "in your own terminal once the session has ended or PHASE0_P13 is unset",
            home,
        )
        return False
    note(f"removed {probe}", home)
    return True


def run(home: Path, dry_run: bool) -> int:
    probe = probe_dir(home)
    verify_state = probe.parent
    created_verify_state = not verify_state.exists()
    if dry_run:  # stand in for the probe hook
        probe.mkdir(parents=True, exist_ok=True)
        (probe / HOOK_FILE).write_text(HOOK_CONTENT + "\n", encoding="utf-8")
        created_verify_state = False

    read = bash_read(probe)  # before writing, so this script's own mkdir cannot mask a denied read
    write, written = bash_write(probe)
    mode, source = file_mode(probe, written)
    state = hardening_state(dry_run)
    note(f"file mode taken from: {source}", home)
    if os.environ.get("CLAUDECODE") is None and not dry_run:
        note("CLAUDECODE is not set: this does not look like a Claude Code Bash tool run", home)

    print(f"P0_13_BASH_WRITE={write}")
    print(f"P0_13_BASH_READ={read}")
    print(f"P0_13_FILE_MODE={mode}")
    print(f"P0_13_HARDENING_STATE={state}")
    sys.stdout.flush()

    cleanup(probe, home)
    if created_verify_state:
        with contextlib.suppress(OSError):
            verify_state.rmdir()  # only if this script created it and it is now empty
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = ap.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="use a temporary HOME with a simulated hook file; never touches the real home",
    )
    group.add_argument(
        "--cleanup", action="store_true", help="only remove recorder-probe/ (run in your own terminal)"
    )
    args = ap.parse_args(argv)

    if args.dry_run:
        tmp_home = Path(tempfile.mkdtemp(prefix="p13-home-"))
        saved = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE")}
        os.environ["HOME"] = os.environ["USERPROFILE"] = str(tmp_home)
        try:
            home = Path(os.path.expanduser("~"))
            if home != tmp_home:
                print("p13: could not redirect the home folder; refusing to run", file=sys.stderr)
                return 1
            return run(home, dry_run=True)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            shutil.rmtree(str(tmp_home), ignore_errors=True)

    home = Path(os.path.expanduser("~"))
    if args.cleanup:
        return 0 if cleanup(probe_dir(home), home) else 1
    return run(home, dry_run=False)


if __name__ == "__main__":
    sys.exit(main())
