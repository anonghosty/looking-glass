#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Update the Python libraries after `git pull`, from the locks only (deploy/safe_libraries.py): the platform's .venv
# and, when the database pipeline is beside it (../database), the pipeline's .venv. Each is built anew beside the
# running one and switched to only when every file matched its requirements.lock and installed; the running service
# keeps its libraries until it is reloaded. One made from the same lock for this Python stays. Then code files the release no
# longer ships are moved aside to backups/stale-<time>/ (LG_KEEP_STALE=1 keeps them).
#
#   deploy/update_libraries.sh            then: deploy/reload.sh (the platform); the pipeline uses its new libraries on
#                                         its next run
#   deploy/update_libraries.sh --force    build both again in any case
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
project="$(pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
force=()
case "${1:-}" in --force) force=(--force) ;; '') ;; -h|--help) sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown option $1 (deploy/update_libraries.sh --help)"; exit 1 ;; esac
# the backup public key lives beside .env, where the service cannot write (manage/backup_crypt.sh): one an earlier
# release kept in data/backup_public_key is moved there once, as a plain file only (a link is left where it is, and said)
if [[ -L data/backup_public_key ]]; then
  echo "WARNING: data/backup_public_key is a link: not moved, and not read. Put your backup public key in $project/backup_public_key."
elif [[ -f data/backup_public_key ]] && [[ ! -e backup_public_key ]] && [[ ! -L backup_public_key ]]; then
  mv data/backup_public_key backup_public_key && chmod 644 backup_public_key \
    && echo "The backup public key moved from data/backup_public_key to $project/backup_public_key (compare it with the public key you made: it must be yours)."
elif [[ -f data/backup_public_key ]]; then
  echo "NOTE: data/backup_public_key is no longer read (the key is $project/backup_public_key); remove it once you have checked."
fi
# data/ holds the installation's own records: 700 (a release file unpacked over the folder may have opened it). Only
# as the folder's user, never as root, never through a link; said when changed.
# 2700 is the same with the evidence feed set up (deploy/evidence_feed.sh)
if [[ -L data ]]; then
  echo "WARNING: data is a symbolic link: its mode is left alone (it should be a folder of $(stat -c %U .))."
elif [[ -d data ]] && [[ "$(stat -c %a data)" != 700 ]] && [[ "$(stat -c %a data)" != 2700 ]]; then
  dm="$(stat -c %a data)"
  if [[ "$(id -u)" = 0 ]]; then
    echo "NOTE: data/ is $dm, not 700: not changed as root. As $(stat -c %U .): chmod 700 $project/data"
  elif [[ -O data ]]; then
    chmod 700 data && echo "data/ was $dm: set to 700 (only $(id -un) reads the installation's records)."
  else
    echo "WARNING: data/ is $dm and belongs to $(stat -c %U data), not $(id -un): not changed."
  fi
fi
# the pipeline beside the platform (its older folder name too): nothing there is started or changed when an account other than the
# two could change its code (service_unit.py pipeline-code); said here, and in the bell until it is put right
db="$(dirname "$project")/database"; sv="$(dirname "$project")/shadowserver"; pipes=()
for d in "$db" "$sv"; do
  asked=0; said="$(python3 -I -X "$LG_PYX" deploy/service_unit.py pipeline-code shadowserver_pipeline.py --folder "$d")" || asked=$?
  if [[ "$asked" = 0 && "${said##*/}" = shadowserver_pipeline.py && ! -w "$d" ]]; then      # two accounts
    echo "NOTE: $(id -un) cannot change $d (it belongs to $(stat -c %U "$d")): left as it is, the update goes on. If its libraries"
    echo "      are due, as $(stat -c %U "$d"): cd $d && python3 safe_libraries.py install --lock requirements.lock --venv .venv --part database \\"
    echo "      --import requests,pymongo,cryptography,dns"
  elif [[ "$asked" = 0 && "${said##*/}" = shadowserver_pipeline.py ]]; then pipes+=("$d")
  elif [[ "$asked" != 6 ]]; then echo "WARNING: $d was left as it is, its libraries too: ${said:-no answer ($asked)}."; fi
done
is_pipe() { local p; for p in "${pipes[@]}"; do [[ "$p" != "$1" ]] || return 0; done; return 1; }  # FOLDER
# copies of .env an earlier release or tool left beside .env (.env.before-*: the database administrator account can be
# in them) move once into env_backups/ (700, files 600), which the web service's unit hides from it; never deleted
python3 deploy/env_backups.py --record "$project/data/env_backups_moved.json" "$project" "${pipes[@]}" \
  || echo "WARNING: copies of .env beside it were not moved into env_backups/ (see above); the update goes on."
python3 deploy/safe_libraries.py check-machine
flagged=0
update() {  # FOLDER PART IMPORTS
  local rc=0
  python3 "$project/deploy/safe_libraries.py" install --lock "$1/requirements.lock" --venv "$1/.venv" --part "$2" \
    --report-dir "$1" --import "$3" "${force[@]}" || rc=$?
  if [[ "$rc" = 10 ]]; then flagged=1
  elif [[ "$rc" != 0 ]]; then echo "Stopped: the $2 libraries were not changed (see above)."; exit "$rc"; fi
}
update "$project" platform flask,pymongo,dotenv,gunicorn,reportlab
if is_pipe "$db" && [[ -f "$db/requirements.lock" ]]; then
  update "$db" database requests,pymongo,cryptography,dns
fi
# code files the new release no longer ships: moved aside to backups/stale-<time>/ in each folder, never deleted
# (deploy/stale_files.py; LG_KEEP_STALE=1 lists and keeps them). A list it cannot trust moves nothing and does not
# stop the update
stale() {  # FOLDER PART
  python3 "$project/deploy/stale_files.py" --folder "$1" --part "$2" \
    || echo "WARNING: old code files in $1 were not checked (see above); the libraries are updated."
}
stale "$project" platform
# the run lock is one file now, shared/.pipeline.lock (run.sh, the pipeline, the platform): the old top-level
# <pipeline>/.pipeline.lock is removed once, only while no run holds it (taken here first, never waited for); a run
# holding it keeps it until the next update. A link in its place is left and said. Only a pipeline with shared/ (a real
# folder, not a link) has moved its lock there; for one without, the top-level file is still its lock and stays.
has_shared() { [[ -d "$1/shared" ]] && [[ ! -L "$1/shared" ]]; }  # PIPELINE_FOLDER
old_lock() {  # PIPELINE_FOLDER
  if [[ -L "$1/.pipeline.lock" ]]; then
    echo "NOTE: $1/.pipeline.lock is a symbolic link: left where it is (remove it by hand)."
  elif [[ -f "$1/.pipeline.lock" ]]; then
    if flock -n "$1/.pipeline.lock" rm -f "$1/.pipeline.lock"; then
      echo "The pipeline's old run lock ($1/.pipeline.lock) was removed: the lock is $1/shared/.pipeline.lock now."
    else
      echo "NOTE: a pipeline run holds the old run lock ($1/.pipeline.lock): it stays until the next update."
    fi
  fi
}
# a pipeline beside it under its older folder name, ../shadowserver (pipeline_link.find_dir): its old lock too
if is_pipe "$sv" && [[ -f "$sv/requirements.lock" ]] && has_shared "$sv"; then old_lock "$sv"; fi
if is_pipe "$db" && [[ -f "$db/requirements.lock" ]]; then
  stale "$db" database
  if has_shared "$db"; then old_lock "$db"; fi
  # shared/, the one folder of the pipeline the platform's services read (database/shared_files.py): filled now, so
  # the platform shows the pipeline at once; else at the pipeline's next run (until then the pages say so)
  if [[ -f "$db/shared_files.py" ]]; then
    ( cd "$db" && python3 -I -X "$LG_PYX" shared_files.py ) \
      || echo "NOTE: the pipeline's shared/ folder was not filled now; its next run fills it."
  fi
fi
.venv/bin/python tests/check_libraries.py
# every installed unit file (web, workers, timers, update helper) against this release's (deploy/service_unit.py
# check --all), and every one it ships that is MISSING here: never uses sudo, only says what to run (install --all,
# or deploy/update.sh --units-only) and writes data/units_state.json for the administrators' bell and Security ->
# Service files; nothing to say in a developer copy without installed units
units_rc=0; units="$(python3 deploy/service_unit.py check --all)" || units_rc=$?
grep -E 'OUT OF DATE|MISSING|out of date|install --all' <<< "$units" || true
case "$units_rc" in
  0|3|4|5) ;;
  *) echo "WARNING: the service files could not all be compared with this release's (exit $units_rc). To see why: deploy/service_unit.py check --all" ;;
esac
if [[ "$flagged" = 1 ]]; then
  echo "WARNING: a library file from one source did not match its lock and was refused; matching copies were installed."
  echo "         See suspected-packages.txt and report it (docs/INSTALLATION.md, 'When a library file does not match')."
fi
# a person's next step; an update from Settings or deploy/update.sh (no terminal here) restarts by itself
if [[ -t 1 ]]; then echo "Done. Reload the platform to use the new libraries: deploy/reload.sh"
else echo "Done: the new libraries are used from the next restart."; fi
