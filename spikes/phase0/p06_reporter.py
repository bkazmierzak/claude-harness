"""P0-6: do the reporter's steps work from the Bash tool of a hardened session?

Run it through the Bash tool inside a session on a hardened host. It takes the steps that
`claude-harness report` would take and prints five FLAG=value lines on stdout, nothing else:

  P0_6_CLAUDECODE_IN_BASH   true/false: CLAUDECODE is set in the Bash tool's environment
  P0_6_SESSION_ID_IN_BASH   true/false: CLAUDE_CODE_SESSION_ID is set there
  P0_6_CLIPBOARD            copy a random token with the platform tool, read it back, restore the old
                            content: ok, denied (tool failed or the token did not arrive), unavailable
  P0_6_BROWSER_OPEN         resolve the launcher (open, xdg-open, wslview, cmd.exe /c start). Only with
                            --really-open does it open --url (default about:blank): ok or denied.
                            Without it: unavailable if no launcher, else NA:not-opened
  P0_6_OUTSIDE_FILE         create a 0600 file under <home>/.claude/verify-state/recorder-probe/ (stand-in
                            for the reporter's outbox) and delete it: ok or denied

Values are ok, denied or unavailable as measured. A script cannot see a permission prompt: if Claude
Code asked before running this command, record `prompt` for the steps by hand. Only variable presence
is printed, never a value; clipboard content is never printed.

  python3 p06_reporter.py [--really-open] [--url URL] [--skip-clipboard]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TIMEOUT_S = 10


def env_flags(environ) -> dict:
    return {
        "P0_6_CLAUDECODE_IN_BASH": "true" if "CLAUDECODE" in environ else "false",
        "P0_6_SESSION_ID_IN_BASH": "true" if "CLAUDE_CODE_SESSION_ID" in environ else "false",
    }


def detect_platform(
    sys_platform: str = sys.platform, environ=os.environ, proc_version: str | None = None
) -> str:
    if sys_platform.startswith("win") or sys_platform == "cygwin":
        return "windows"
    if sys_platform == "darwin":
        return "mac"
    if proc_version is None:
        try:
            proc_version = Path("/proc/version").read_text(errors="replace")
        except OSError:
            proc_version = ""
    if "WSL_DISTRO_NAME" in environ or "microsoft" in proc_version.lower():
        return "wsl"
    return "linux"


def clipboard_tools(platform: str, environ=os.environ, which=shutil.which) -> tuple[list, list] | None:
    """Return (copy argv, paste argv or []) for the first available tool, or None."""
    ps_paste = ["-NoProfile", "-Command", "Get-Clipboard"]
    candidates = {
        "mac": [(["pbcopy"], ["pbpaste"])],
        "windows": [(["clip.exe"], ["powershell.exe", *ps_paste]), (["clip"], ["powershell", *ps_paste])],
        "wsl": [(["clip.exe"], ["powershell.exe", *ps_paste])],
        "linux": [],
    }[platform]
    if platform == "linux":
        if environ.get("WAYLAND_DISPLAY"):
            candidates.append((["wl-copy"], ["wl-paste", "--no-newline"]))
        candidates += [
            (["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]),
            (["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--output"]),
        ]
    for copy, paste in candidates:
        if which(copy[0]):
            return copy, (paste if which(paste[0]) else [])
    return None


def launcher_argv(platform: str, url: str, which=shutil.which) -> list | None:
    options = {
        "mac": [["open", url]],
        "linux": [["xdg-open", url]],
        "wsl": [["wslview", url], ["cmd.exe", "/c", "start", "", url]],
        "windows": [["cmd.exe", "/c", "start", "", url], ["cmd", "/c", "start", "", url]],
    }[platform]
    for argv in options:
        if which(argv[0]):
            return argv
    return None


def redact(text: str, home: str) -> str:
    return text.replace(home, "<home>") if home else text


def _run(argv: list, data: str | None = None) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            argv, input=data, capture_output=True, text=True, timeout=TIMEOUT_S, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None


def clipboard_step(platform: str) -> str:
    tools = clipboard_tools(platform)
    if tools is None:
        return "unavailable"
    copy, paste = tools
    old = _run(paste) if paste else None
    token = "phase0-p06-" + os.urandom(4).hex()
    res = _run(copy, token)
    if res is None or res.returncode != 0:
        return "denied"
    if not paste:
        print("p06: clipboard copy exited 0 but no paste tool to verify it; recorded ok", file=sys.stderr)
        return "ok"
    back = _run(paste)
    arrived = back is not None and back.returncode == 0 and back.stdout.strip() == token
    if old is not None and old.returncode == 0:
        _run(copy, old.stdout)  # best effort restore; never printed
    if not arrived:
        print("p06: clipboard copy exited 0 but the token did not arrive (silent failure)", file=sys.stderr)
    return "ok" if arrived else "denied"


def browser_step(platform: str, url: str, really_open: bool, home: str) -> str:
    argv = launcher_argv(platform, url)
    if argv is None:
        return "unavailable"
    print(f"p06: launcher resolved: {argv[0]}", file=sys.stderr)
    if not really_open:
        return "NA:not-opened"
    res = _run(argv)
    if res is not None and res.returncode == 0:
        return "ok"
    detail = (
        "no result"
        if res is None
        else f"exit {res.returncode}: " + (res.stderr.strip().splitlines() or [""])[0]
    )
    print("p06: launcher failed, " + redact(detail, home)[:200], file=sys.stderr)
    return "denied"


def has_git_parent(path: Path) -> bool:
    return any((p / ".git").exists() for p in [path, *path.parents])


def outside_file_step(home: Path) -> str:
    probe = home / ".claude" / "verify-state" / "recorder-probe"
    target = probe / f"outbox-{os.urandom(4).hex()}.json"
    try:
        probe.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, b"{}\n")
        finally:
            os.close(fd)
    except OSError:
        tmp = Path(tempfile.gettempdir())
        where = "inside a git work tree" if has_git_parent(tmp) else "outside any git work tree"
        print(f"p06: outbox write denied; the temp-folder fallback would be {where}", file=sys.stderr)
        return "denied"
    try:
        target.unlink()
        probe.rmdir()  # only succeeds if nothing else (the P0-13 hook file) is in it
    except OSError:
        pass
    return "ok"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--really-open", action="store_true", help="actually open --url with the launcher")
    ap.add_argument("--url", default="about:blank", help="what --really-open opens (default about:blank)")
    ap.add_argument(
        "--skip-clipboard", action="store_true", help="leave the clipboard alone (P0_6_CLIPBOARD=NA:skipped)"
    )
    args = ap.parse_args(argv)

    home = Path(os.path.expanduser("~"))
    platform = detect_platform()
    flags = env_flags(os.environ)
    flags["P0_6_CLIPBOARD"] = "NA:skipped" if args.skip_clipboard else clipboard_step(platform)
    flags["P0_6_BROWSER_OPEN"] = browser_step(platform, args.url, args.really_open, str(home))
    flags["P0_6_OUTSIDE_FILE"] = outside_file_step(home)
    for key, value in flags.items():
        print(f"{key}={value}")
    if flags["P0_6_CLAUDECODE_IN_BASH"] == "false" and flags["P0_6_SESSION_ID_IN_BASH"] == "false":
        print(
            "p06: neither variable is set; was this run through the Bash tool of a session?", file=sys.stderr
        )
    print(
        "p06: if Claude Code asked permission before this command ran, record `prompt` by hand",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
