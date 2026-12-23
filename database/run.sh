#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Run the Shadowserver pipeline. ./run.sh --help for options, ./run.sh --man for the manual.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

show_help() {
  cat <<'EOF'
Usage: shadowserver run [OPTIONS]      (or ./run.sh [OPTIONS] in the project folder)

Pull Shadowserver report e-mails, unzip and sort them by service, and load
them into MongoDB (database "shadowserver"). With no options it does all of it.

Stages:
  --stage all            e-mail + unzip/sort + load into MongoDB (default)
  --stage email          only pull e-mails/links, unzip and sort into sorting_backup/
  --stage load           only load sorting_backup/ into MongoDB (no e-mail)

E-mail:
  --days N               pull e-mails received in the last N days
                         (default: EMAIL_DAYS in .env; 7 when it is not set)

Performance:
  --workers N            parallel loader processes (default: WORKERS in .env; 6, or
                         fewer on a computer with fewer processor cores)
                         each uses ~100-200 MB RAM

Output:
  (default)              one line per e-mail, attachment, link, zip, sorted file
                         and loaded file, plus progress lines
  -q, --quiet            summary lines only (used by the daily cron job)
  -v, --verbose          also show already-saved attachments and debug info

Other:
  --check                verify setup (MongoDB, indexes, data structure, IMAP) and exit
  --env-file PATH        use another config file instead of ./.env
  -h, --help             show this help
  --man                  open the full manual (also: man shadowserver)

Examples:
  shadowserver run                          daily run
  shadowserver run --days 8                 catch up on the last 8 days
  shadowserver run --stage load             (re)load files already on disk
  shadowserver run --stage email --days 3   only download and sort, no database
  shadowserver run --quiet                  summary only

Daily automatic run:
  shadowserver schedule 06:30       run every day at 06:30 (quiet mode, cron)
  shadowserver schedule             show the schedule
  shadowserver schedule off         remove it
  (only fires while WSL is running - see: shadowserver schedule --help)

Logs:     logs/pipeline-YYYY-MM-DD.log (appended) - shadowserver logs [-f]
Related:  shadowserver check | status | schedule | deploy --help | help | man
Only one run at a time: a second run exits while another is in progress.
EOF
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) show_help; exit 0 ;;
    --man)
      if command -v man >/dev/null; then exec man -l docs/shadowserver.1; fi
      echo "'man' is not installed (sudo apt-get install man-db). Showing --help instead:"; show_help; exit 0 ;;
  esac
done

mkdir -p logs
# the run lock, opened read-only (flock needs no write access) and 0644 here: a platform of another account opens it to
# see that a run is busy, and one left by a run as root (sudo ./run.sh) does not stop the next runs. With one account the
# pipeline closes it (shared_files.settle). It uses this descriptor (LG_RUN_LOCK_FD) instead of taking the lock again.
# The lock is shared/.pipeline.lock: shared/ is the one folder of the pipeline the platform's units see (shared_files.py)
[[ -L shared ]] && { echo "shared is a symbolic link: refused (remove it; the next run makes the folder again)."; exit 1; }
(umask 022; mkdir -p shared)
[[ -L shared/.pipeline.lock ]] && { echo "shared/.pipeline.lock is a symbolic link: refused (remove it; the next run makes it again)."; exit 1; }
[[ -e shared/.pipeline.lock ]] || (umask 022; : > shared/.pipeline.lock)
if [[ -O shared/.pipeline.lock ]]; then chmod 644 shared/.pipeline.lock; fi
exec 9<shared/.pipeline.lock
flock -n 9 || { echo "Another pipeline run is in progress - exiting."; exit 1; }
export LG_RUN_LOCK_FD=9
# compiled Python: kept in this run's own folder (logs/.pycache, mode 700), made empty at the start of every run (under
# the run lock); Python never reads a compiled file beside the code (the platform's deploy/stale_files.py COMPILED_WHY).
# python -I ignores the environment, so those commands are given the same folder with -X pycache_prefix.
pycache="$(pwd -P)/logs/.pycache"
[[ -L "$pycache" ]] && { echo "logs/.pycache is a symbolic link: refused (remove it; the next run makes it again)."; exit 1; }
rm -rf -- "$pycache"
(umask 077; mkdir -p -- "$pycache")
export PYTHONPYCACHEPREFIX="$pycache"
# before anything of the folder is run: a symbolic link, or a code file with a second name, in this folder stops the run
# (the platform's deploy/verify_install.py --links-only, run with python -I, which trusts no link of its own either).
# Nothing is loaded then: the reason goes to the run's status in shared/ (the platform's pipeline card and bell show
# "pipeline stopped: a code link") and to the log, and the run exits 4. A pipeline without the platform beside it
# (PLATFORM_DIR in .env, else ../platform or ../threatmap) has no checker: said in the log, and the run goes on.
plat=""
named=""
if [[ -f .env ]]; then named="$(sed -n 's/^PLATFORM_DIR=//p' .env | tail -1 | tr -d '\r' | sed -E "s/^[[:space:]\"']+//; s/[[:space:]\"']+\$//")"; fi   # its ends only: a folder's name may hold a space
for c in "$named" ../platform ../threatmap; do
  if [[ -n "$c" ]] && [[ -f "$c/deploy/verify_install.py" ]]; then plat="$(cd "$c" && pwd -P)"; break; fi
done
if [[ -n "$plat" ]]; then
  rc=0
  why="$(/usr/bin/env python3 -I -X pycache_prefix="$pycache" "$plat/deploy/verify_install.py" --links-only --folder "$(pwd -P)" --part database 2>&1)" || rc=$?
  if [[ "$rc" = 4 ]]; then
    printf '%s\n' "$(date '+%F %T') ERROR   [RUN] pipeline stopped: a code link. $why" | tee -a "logs/pipeline-$(date +%F).log"
    # the status, written here without running any file of this folder (python -I, no folder on its path)
    LG_STOP_WHY="$why" /usr/bin/env python3 -I -X pycache_prefix="$pycache" -c '
import json, os, sys, time
why = os.environ.get("LG_STOP_WHY", "")[:1500]
d = "shared"
if os.path.islink(d) or (os.path.exists(d) and not os.path.isdir(d)):
    sys.exit(0)
os.umask(0o022)
os.makedirs(d, mode=0o755, exist_ok=True)
st = {"finished": round(time.time()), "ok": False, "stopped": "code_link",
      "errors": [{"key": "code_link", "count": 1, "text": "pipeline stopped: a code link (nothing was loaded). " + why}],
      "warnings": []}
tmp = os.path.join(d, ".pipeline_status.json.%d.tmp" % os.getpid())
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(st, fh)
os.replace(tmp, os.path.join(d, "pipeline_status.json"))
' || echo "the stopped run's status could not be written into shared/"
    exit 4
  fi
else
  echo "$(date '+%F %T') WARNING [RUN] no Looking Glass platform beside the pipeline: its code links were not checked before the run" >> "logs/pipeline-$(date +%F).log"
fi
.venv/bin/python -u shadowserver_pipeline.py "$@" 2>&1 | tee -a "logs/pipeline-$(date +%F).log"
