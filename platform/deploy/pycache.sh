# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# shellcheck shell=bash
# Sourced by the shell scripts that start Python with -I. python -I ignores the environment, so each such run gets the
# folder for compiled Python with -X: python3 -I -X "$LG_PYX" script.py
#   LG_PYX        the caller's own folder (PYTHONPYCACHEPREFIX, as each unit and the pipeline's run set it), else
#                 LG_NO_PYCACHE: a path under /dev/null that no account can create, so nothing compiled is read or
#                 written at all. Never the __pycache__ beside the code.
#   LG_PYX_OTHER  for a run as another account (sudo): always LG_NO_PYCACHE, never a folder this account can write.
# The same rule as deploy/stale_files.py isolated() (NO_PYCACHE) for the Python code.
# Every other Python run of the sourcing script: no compiled file is written beside the code. With a folder of its own
# (PYTHONPYCACHEPREFIX) Python writes there; else nothing is written (PYTHONDONTWRITEBYTECODE=1). The Python entry
# points do the same with -B on their first line (tests/check_isolated_python.py holds all of them to it).
[ -n "${PYTHONPYCACHEPREFIX:-}" ] || export PYTHONDONTWRITEBYTECODE=1
LG_NO_PYCACHE=/dev/null/looking-glass-no-pycache
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are read by the scripts that source this file
LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-$LG_NO_PYCACHE}"
# shellcheck disable=SC2034  # read by the scripts that source this file
LG_PYX_OTHER="pycache_prefix=$LG_NO_PYCACHE"
