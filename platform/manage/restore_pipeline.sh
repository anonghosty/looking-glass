#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Put the pipeline's settings back from its own archive (manage/backup.sh --with-pipeline): its .env, its key files and its
# mail record. The signature and the checksum are checked first; the archive is opened with your private key and never written
# to a disk readable. A file that is there already is kept, unless --replace is given: then a copy of it goes into the
# pipeline's env_backups/ first. The MONGO_ lines of a .env that is there stay, for they belong to this computer's database.
# Run it as the account that owns the pipeline's folder, while no pipeline run is on.
# Usage: manage/restore_pipeline.sh [--replace] [--allow-unsigned] --identity YOUR-PRIVATE-KEY ARCHIVE [PIPELINE FOLDER]
#        exit 0: everything is in place. 3: a file was kept or not put back (each is named). Another: it stopped, and says why
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
. "$project/manage/backup_crypt.sh"
stop() { echo "NOT RESTORED: $1" >&2; exit 2; }
[[ "$(id -u)" != 0 ]] || stop "run this as the account that owns the pipeline's folder, not as root"
replace=(); unsigned=(); identity=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --replace) replace=(--replace); shift ;;
    --allow-unsigned) unsigned=(--allow-unsigned); shift ;;
    --identity) [[ $# -gt 1 ]] || stop "--identity needs your private key's file"; identity="$2"; shift 2 ;;
    *) break ;;
  esac
done
archive="${1:-}"; pdir="${2:-}"
case "$archive" in *-pipeline-*.tar.gz.age|*-pipeline-*.tar.gz.gpg) ;; *) stop "give the pipeline's archive (NAME-pipeline-DATE.tar.gz.age or .gpg)" ;; esac
[[ -f "$archive" ]] || stop "there is no $archive"
[[ -n "$identity" ]] && [[ -f "$identity" ]] || stop "give your private key with --identity"
if [[ -z "$pdir" ]]; then
  found="$(python3 -I -X "$LG_PYX" "$project/deploy/service_unit.py" pipeline-code shadowserver_pipeline.py)" || stop "$found"
  pdir="$(dirname "$found")"
fi
[[ -f "$pdir/shadowserver_pipeline.py" ]] || stop "$pdir is not the pipeline's folder"
bash "$project/manage/verify_backup.sh" "${unsigned[@]}" "$archive" || stop "the archive's signature or checksum is not good (above)"
lock="$pdir/shared/.pipeline.lock"                    # the run lock (run.sh); none before the pipeline's first run
[[ ! -L "$lock" ]] || stop "$lock is a link"
if [[ -e "$lock" ]]; then
  exec 9<"$lock"
  flock -n 9 || stop "a pipeline run is on; try again when it has finished"
fi
rc=0
bc_decrypt "$archive" "$identity" | python3 -I -X "$LG_PYX" "$project/backup_pipeline.py" restore "$pdir" "${replace[@]}" || rc=$?
case "$rc" in
  0) echo "The pipeline's settings are in place in $pdir." ;;
  3) echo "NOT EVERYTHING was put back: see the files named above." >&2 ;;
  *) echo "STOPPED: see above. Only a file named \"put back\" is in place." >&2 ;;
esac
exit "$rc"
