#!/usr/bin/env bash
set -euo pipefail

d=${0//\\//}; d=${d%/*}
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  _env_file=${CLAUDE_ENV_FILE//\\//}
  printf 'export PIP_REQUIRE_VIRTUALENV=1\n' >> "$_env_file"
fi
exit 0
