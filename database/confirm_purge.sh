#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Confirm, on the server, the quarterly purge of the report rows dated before a quarter's cutoff. Settings ->
# Quarterly in Looking Glass turns the purge on; this confirms each quarter here, on the pipeline's own account:
#   ./confirm_purge.sh             the quarter due (and the next one) and whether it waits
#   ./confirm_purge.sh <quarter>   show it and confirm it (for example 2026Q4)
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
# the folder for compiled Python of a python -I run: this account's own, else nothing compiled is read or written
LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"
[[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1   # no compiled Python beside the code
PY=.venv/bin/python
[[ -x "$PY" ]] || PY=python3
# isolated (-I: no environment variables, no user site, not the current folder on the path); only this folder is added
exec "$PY" -I -X "$LG_PYX" -c 'import sys; sys.path.insert(0, sys.argv.pop(1)); import quarterly_purge as q; sys.exit(q.cli(sys.argv[1:]))' "$(pwd)" "$@"
