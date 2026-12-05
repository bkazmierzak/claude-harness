#!/usr/bin/env bash
set -euo pipefail

if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  printf 'export PIP_REQUIRE_VIRTUALENV=1\n' >> "$CLAUDE_ENV_FILE"
fi
exit 0
