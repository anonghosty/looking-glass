#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Every check, the maintainer's included (tests/maintainer_rows.txt): what the release checklist and the GitHub checks
# run. An installation runs tests/run_all_checks.sh, its own checks only. Some of these need tools an installation does
# not have (Node, Playwright with Chromium, pypdfium2), a test system or a throwaway database (docs/TESTING.md).
# Usage: bash tests/maintainer_checks.sh
cd "$(dirname "$0")/.." || exit 1
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "deploy/pycache.sh" ]]; then . "deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
LG_SUITE=all exec bash tests/run_all_checks.sh "$@"
