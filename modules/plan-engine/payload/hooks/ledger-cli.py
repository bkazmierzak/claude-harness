#!/usr/bin/env python3
"""Plan-engine state CLI (stdlib only, Python 3.9+). Run `ledger-cli.py --help`.

Invoked as `python3 -I -S ~/.claude/hooks/ledger-cli.py …`; -I drops the script dir from
sys.path, so it is added back explicitly to import the sibling plan_engine package.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

if len(sys.argv) == 3 and sys.argv[1] == "hook":
    from plan_engine.hooks import main as hook_main  # noqa: E402

    if __name__ == "__main__":
        sys.exit(hook_main(sys.argv[2]))

from plan_engine.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
