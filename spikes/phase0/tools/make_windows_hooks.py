"""Write probe-plugin/hooks/hooks.windows.json: hooks.json with every "python3" launcher replaced by "py -3".

Native Windows has no python3 on PATH by default; the Windows runbook copies the generated file over
hooks.json before starting Claude Code. Stdlib only, Python 3.9+.

Usage:
  python3 tools/make_windows_hooks.py [--src FILE] [--out FILE] [--check]

--check exits 1 when the output file is missing or out of date, and writes nothing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = KIT / "probe-plugin" / "hooks" / "hooks.json"
DEFAULT_OUT = KIT / "probe-plugin" / "hooks" / "hooks.windows.json"
LAUNCHER = re.compile(r"^python3(?=\s)")


def convert(hooks: dict) -> tuple[dict, int]:
    """Return a converted copy and the number of commands rewritten; fail on a command it cannot convert."""
    out = json.loads(json.dumps(hooks))
    n = 0
    for event, groups in out.get("hooks", {}).items():
        for group in groups:
            for hook in group.get("hooks", []):
                if hook.get("type") != "command":
                    continue
                cmd = hook.get("command", "")
                new, k = LAUNCHER.subn("py -3", cmd)
                if k != 1:
                    raise SystemExit(f"error: {event} command does not start with python3: {cmd!r}")
                hook["command"] = new
                n += 1
    return out, n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--src", type=Path, default=DEFAULT_SRC, help="source hooks.json (default: the probe plugin's)"
    )
    ap.add_argument(
        "--out", type=Path, default=DEFAULT_OUT, help="output file (default: hooks.windows.json beside it)"
    )
    ap.add_argument(
        "--check", action="store_true", help="exit 1 if the output is missing or stale; write nothing"
    )
    args = ap.parse_args()

    converted, n = convert(json.loads(args.src.read_text(encoding="utf-8")))
    text = json.dumps(converted, indent=2) + "\n"
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.exists() else None
        if current != text:
            print(
                f"stale: {args.out.name} differs from {args.src.name}; rerun without --check", file=sys.stderr
            )
            return 1
        print(f"ok: {args.out.name} is up to date ({n} commands)")
        return 0
    # newline="\n" keeps the file byte-identical on every OS.
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {args.out.name} ({n} commands use py -3)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
