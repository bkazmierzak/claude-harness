"""Look for a hook-timeout line in a Claude Code --debug log (P0-1, open item O-13). Stdlib only; Python 3.9+.

Usage:
  python3 -I debuglog.py <debug-log-file>

The documented form (2.1.296 and later) is one "Hooks:" line per command hook, for example
  Hooks: PreToolUse:Bash [<command>] timed out after <N>ms
The default log path is ~/.claude/debug/<session-id>.txt.

stdout:
  P0_1_DEBUG_TIMEOUT_LINE=present|absent
  # shape: <the matched line with timestamps, paths and numbers abstracted>
When no timeout line matches, up to three "Hooks:" lines that mention a timeout or the probe are shown
as "# near-miss shape:" so the grammar can be corrected. Paths print as <home>/.../<basename> or
<8-hex hash>/<basename>; nothing else from the log is printed. Lines naming the probe (probe.py or
phase0) are preferred over other plugins' timeouts.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path

TIMEOUT_RE = re.compile(
    r"Hooks:\s*(?P<event>[A-Za-z]+)(?::(?P<matcher>\S*?))?\s+(?:\[(?P<cmd>.*)\]\s+)?.*?"
    r"timed\s+out\s+after\s+(?P<ms>\d+)\s*ms",
    re.IGNORECASE,
)
NEAR_RE = re.compile(r"Hooks:.*(time|cancel|kill|probe\.py|phase0)", re.IGNORECASE)
PROBE_RE = re.compile(r"probe\.py|phase0", re.IGNORECASE)
TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
PATH_RE = re.compile(r"""(?:[A-Za-z]:[\\/]|~[\\/]|/)[^\s"'\[\]]+""")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)


def redact_path(path: str) -> str:
    home = os.path.expanduser("~")
    base = re.split(r"[\\/]", path.rstrip("/\\"))[-1] or "-"
    norm = os.path.normcase(path)
    if path.startswith("~") or (home and norm.startswith(os.path.normcase(home))):
        return f"<home>/.../{base}"
    return f"{hashlib.sha256(path.encode()).hexdigest()[:8]}/{base}"


def shape(line: str) -> str:
    """Abstract a log line: timestamps, session IDs, paths and the duration are replaced."""
    s = TS_RE.sub("<ts>", line.strip())
    s = UUID_RE.sub("<uuid>", s)
    s = PATH_RE.sub(lambda m: redact_path(m.group(0)), s)
    s = re.sub(r"(timed\s+out\s+after\s+)\d+(\s*ms)", r"\1<N>\2", s, flags=re.IGNORECASE)
    return s[:300]


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Find a hook-timeout line in a Claude Code debug log.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("debug_log", type=Path, help="debug log file, e.g. ~/.claude/debug/<session-id>.txt")
    args = ap.parse_args()
    path = Path(os.path.expanduser(str(args.debug_log)))
    if not path.is_file():
        print(f"error: no such file: {redact_path(str(path))}", file=sys.stderr)
        return 2

    hits: list[str] = []
    near: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if TIMEOUT_RE.search(line):
                hits.append(line)
            elif NEAR_RE.search(line):
                near.append(line)
    probe_hits = [h for h in hits if PROBE_RE.search(h)]
    chosen = (probe_hits or hits)[:1]
    print(f"P0_1_DEBUG_TIMEOUT_LINE={'present' if chosen else 'absent'}")
    for line in chosen:
        print(f"# shape: {shape(line)}")
    if not chosen:
        for line in near[:3]:
            print(f"# near-miss shape: {shape(line)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
