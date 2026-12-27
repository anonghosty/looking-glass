#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Confirm, on the server, a Looking Glass Settings -> Workers request that makes the pipeline less strict
# (sender check lowered or another signer, a new API key, a held-back report released).
# Run it on the pipeline's own account:
#   ./confirm_request.sh          list what waits
#   ./confirm_request.sh <id>     show one and confirm it
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
# the folder for compiled Python of a python -I run: this account's own, else nothing compiled is read or written
LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"
[[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1   # no compiled Python beside the code
PY=.venv/bin/python
[[ -x "$PY" ]] || PY=python3
exec "$PY" -I -X "$LG_PYX" worker_settings.py "$@"
