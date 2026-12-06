#!/usr/bin/env python3
"""Plan-engine state CLI (stdlib only, Python 3.9+). Run `ledger-cli.py --help`.

Invoked as `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/hooks/ledger-cli.py" ...`; -I drops the
script dir from sys.path, so hooks dir and _shared dir are added back explicitly.
"""

import os
import sys

_HOOKS_DIR = os.path.dirname(os.path.realpath(__file__))
_SHARED_DIR = os.path.join(_HOOKS_DIR, "_shared")
if os.path.isdir(_SHARED_DIR):
    sys.path.insert(0, _SHARED_DIR)
sys.path.insert(0, _HOOKS_DIR)

try:
    import _harness_platform  # noqa: E402

    _harness_platform.configure_stdio()
except ImportError:
    pass

if sys.argv[1:3] in (["hook", "pre-tool"], ["hook", "verifier-bash"]):
    try:
        from plan_engine.hooks import main as hook_main  # noqa: E402

        if __name__ == "__main__":
            rc = hook_main(sys.argv[2])
            sys.exit(0 if rc == 0 else 2)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) and not isinstance(exc.code, bool) else 2
        sys.exit(0 if code == 0 else 2)
    except BaseException as exc:  # noqa: BLE001 - fail-closed RM-1 Layer 2 trap
        print(f"BLOCKED: internal guard error ({type(exc).__name__}: {exc})", file=sys.stderr)
        sys.exit(2)

if len(sys.argv) == 3 and sys.argv[1] == "hook":
    from plan_engine.hooks import main as hook_main  # noqa: E402

    if __name__ == "__main__":
        sys.exit(hook_main(sys.argv[2]))

from plan_engine.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
