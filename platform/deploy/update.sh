#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Update Looking Glass by hand: the same update as Settings -> Update, then every unit it ships. Run it in the platform
# folder as the installation's user (never root); the unit step asks for your sudo password once.
#
#   deploy/update.sh                  to the newest release (deploy/update_run.py --check names it)
#   deploy/update.sh vYYYY.MM.DD[.N]  to that release
#   deploy/update.sh --units-only     only the units: add what is missing, replace what is out of date, then health
#   --skip-web --skip-unusual --skip-hostpat --skip-update-helper --skip-units   leave that unit out (this run; keep
#                                     it for every run with LG_SKIP_UNITS in .env, as deploy/install.sh writes it)
#
# The code step is deploy/update_run.py --update TAG, the code Settings -> Update runs: only a release on GitHub that
# is newer than the installed one and whose tag is signed with the maintainer's key (deploy/verify_install.py) is
# installed; a backup first (manage/backup.sh), then the code, the libraries (deploy/update_libraries.sh), a reload and
# a health check; a failing step puts the previous release back, or says what to run. Never a git pull. A folder that is not a git checkout
# (installed from a release file) is refused before anything changes.
set -euo pipefail
project="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
cd "$project"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
[[ "$(id -u)" != 0 ]] || { echo "Run this as the installation's user, not as root: it asks for sudo once, for the unit files."; exit 1; }
tag=""; units_only=0; skips=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --units-only) units_only=1; shift ;;
    --skip-web|--skip-unusual|--skip-hostpat|--skip-update-helper|--skip-units) skips+=("$1"); shift ;;
    -h|--help) sed -n '4,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    v*) tag="$1"; shift ;;
    *) echo "unknown option $1 (deploy/update.sh --help)"; exit 1 ;;
  esac
done
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

if [[ "$units_only" = 0 ]]; then
  step "1. The code: the same update as Settings -> Update"
  # a folder installed from a release file has no git: refused here, before anything changes (never a pull)
  if ! git -C "$project" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "Not updated: this folder is not a git working copy (installed from a release file). Nothing was changed."
    echo "Install the new release file the way you installed this one (docs/INSTALLATION.md, Updating), then run"
    echo "deploy/update.sh --units-only."
    exit 1
  fi
  if [[ ! -f "$project/.release_fingerprints" ]]; then
    echo "Not updated: this folder was not installed from a release (no .release_fingerprints), for example a"
    echo "developer's working copy. Nothing was changed."
    exit 1
  fi
  if [[ -z "$tag" ]]; then
    python3 -X "$LG_PYX" deploy/update_run.py --check || { echo "Not updated: the check for a newer release failed (above)."; exit 1; }
    tag="$(python3 -I -X "$LG_PYX" -c 'import json, sys
d = json.load(open(sys.argv[1]))
n = d.get("newer") or []
print(n[-1] if d.get("state") == "checked" and n else "")' data/update/status.json)"
    if [[ -z "$tag" ]]; then echo "This is the newest release: no code to update."; fi
  fi
  if [[ -n "$tag" ]]; then
    rc=0; python3 -X "$LG_PYX" deploy/update_run.py --update "$tag" || rc=$?
    python3 -I -X "$LG_PYX" -c 'import json, sys
d = json.load(open(sys.argv[1]))
print("update:", d.get("state"), "-", d.get("result"))' data/update/status.json || true
    if [[ "$rc" != 0 ]]; then echo "Not updated (exit $rc): the units are left as they are."; exit "$rc"; fi
  fi
fi

step "2. The units (one sudo): added when missing, replaced when out of date"
rc=0; python3 -X "$LG_PYX" deploy/service_unit.py install --all "${skips[@]}" || rc=$?
case "$rc" in
  0) ;;
  6) echo "WARNING: a timer is not running (named above, with its fix)." ;;
  *) echo "The units were not changed (exit $rc). When ready: deploy/update.sh --units-only"; exit "$rc" ;;
esac

step "3. Health"
hrc=0; python3 -X "$LG_PYX" deploy/service_unit.py health || hrc=$?
manage/manage_users.py first --quiet || true        # is a first administrator marked, or how to choose one: no names, writes nothing
[[ "$rc" = 0 ]] || exit "$rc"
exit "$hrc"
