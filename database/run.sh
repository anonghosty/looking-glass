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

# Started as root in another account's folder (root's crontab, sudo): what comes by e-mail is not opened with root's rights.
# At a terminal: refused, with the command (a program that gives up root's rights could still type into root's terminal).
# Without one the run goes on as that account, once what earlier runs as root left is its own again (shared_files.py
# --give-back). Where that cannot be, it goes on as root, as before: no scheduled run stops, and the bell warns with the reason.
stay_root() {
  export LG_ROOT_WHY="$1"
}
# as ACCOUNT COMMAND...: with that account's HOME, and of root's environment only what a run needs of it. It ends the shell it is
# called in. No value stands in a command line: a proxy's address may hold a password, and every account can list those.
as() {
  local account="$1" v
  shift
  for v in $(compgen -e); do
    case "$v" in LANG|LC_ALL|TZ|http_proxy|https_proxy|no_proxy|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|SSL_CERT_FILE|SSL_CERT_DIR) ;;
      SHELLOPTS|BASHOPTS) export -n "${v?}" ;;    # bash's own, read-only
      *) unset "$v" ;; esac
  done
  while read -r _ _ v; do unset -f "$v"; done < <(declare -Fx)
  export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin USER="$account" LOGNAME="$account" LG_FROM_ROOT=1
  HOME="$(getent passwd "$account" | cut -d: -f6)"
  export HOME
  exec runuser -u "$account" -- "$@" </dev/null
}
change_account() {
  local account why v next="" env_file=.env reads
  account="$(getent passwd "$(stat -c %u .)" | cut -d: -f1)" || account=""
  if [[ -t 0 || -t 1 || -t 2 ]] || { : < /dev/tty; } 2>/dev/null; then
    echo "This folder belongs to another account: nothing was run as root. Run it as that account:"
    printf 'sudo -u %q %q\n' "${account:-#$(stat -c %u .)}" "$(pwd -P)/run.sh"
    exit 1
  fi
  [[ -n "$account" ]] || { stay_root "the account the folder belongs to has no name on this computer"; return; }
  [[ -L shared_files.py || -L trusted_place.py || -L web_settings.py ]] && return      # the look at the links, below, stops the run
  for v in "$@"; do
    [[ "$next" ]] && env_file="$v"
    next=""
    case "$v" in --env-file) next=1 ;; --env-file=*) env_file="${v#*=}" ;; esac
  done
  # what that account needs to read, asked as that account
  reads="$(cat <<'EOS'
cd -- "$1" && [[ -r run.sh && -x .venv/bin/python && ( ! -e "$2" || -r "$2" ) ]] || exit 1
[[ -d secrets ]] || exit 0
[[ -r secrets && -x secrets ]] || exit 1
for f in secrets/*; do [[ ! -e "$f" || -r "$f" ]] || exit 1; done
EOS
)"
  if ! (as "$account" bash -c "$reads" _ "$(pwd -P)" "$env_file") >/dev/null 2>&1; then
    stay_root "that account cannot read the folder, its .env or secrets/, or cannot be used on this computer"
    return
  fi
  if ! why="$(/usr/bin/env python3 -I -X pycache_prefix=/dev/null/looking-glass-no-pycache shared_files.py --give-back 2>&1)"; then
    stay_root "${why##*$'\n'}"
    return
  fi
  as "$account" bash "$(pwd -P)/run.sh" "$@"
}
if [[ $EUID = 0 && "$(stat -c %u .)" != 0 ]]; then
  change_account "$@"
fi

mkdir -p logs
# the run lock, opened read-only (flock needs no write access) and made 600; a platform of another account is let in by
# shared_files.py. One made by root (sudo ./run.sh) goes to the owner of shared/, so it does not stop the next runs. The
# pipeline uses this run's descriptor (LG_RUN_LOCK_FD) instead of taking the lock again.
# The lock is shared/.pipeline.lock: shared/ is the one folder of the pipeline the platform's units see (shared_files.py)
# (made 700; the pipeline opens it when the platform has another account; made by root, it goes to this folder's owner)
[[ -L shared ]] && { echo "shared is a symbolic link: refused (remove it; the next run makes the folder again)."; exit 1; }
if [[ ! -d shared ]]; then
  (umask 077; mkdir -p shared)
  if [[ $EUID = 0 ]] && ! chown -h --reference=. shared; then
    echo "shared/ cannot be given to the account this folder belongs to: the run stops. Run it as that account, not as root."
    rmdir shared
    exit 1
  fi
fi
refuse_link() {
  echo "shared/.pipeline.lock is a symbolic link: refused (remove it; the next run makes it again)."
  exit 1
}
[[ -L shared/.pipeline.lock ]] && refuse_link
# made in the real shared/ and never through a link (set -C); there already, by another run just now: that one is used
here="$(readlink /proc/self/cwd)"
[[ -e shared/.pipeline.lock ]] || (cd shared && [[ "$(readlink /proc/self/cwd)" = "$here/shared" ]] && umask 077 && set -C && : > .pipeline.lock) || true
exec 9<shared/.pipeline.lock
# a lock is held only while the file at its place is the one that was locked: an earlier run may have put a new one there
if ! flock -n 9 || [[ ! shared/.pipeline.lock -ef /dev/fd/9 ]]; then
  echo "Another pipeline run is in progress - exiting."
  if (( 8#$(stat -Lc %a /dev/fd/9) & 4 )); then
    echo "If no run is on, another account's program holds the lock file. sudo fuser -v $(pwd -P)/shared/.pipeline.lock names it;"
    echo "end that program, or restart the computer. The next run then closes the file to other accounts."
  fi
  exit 1
fi
# the kernel says where the open file itself lies: nowhere but in this folder's own shared/. From here on only the open file
# is used, never its name, and root gives away nothing but an empty file
[[ "$(readlink /proc/self/fd/9)" = "$here/shared/.pipeline.lock" ]] || refuse_link
if [[ $EUID = 0 && "$(LC_ALL=C stat -Lc '%u %h %F' /dev/fd/9)" = "0 1 regular empty file" ]] && ! chown --reference=shared /dev/fd/9; then
  chmod 644 /dev/fd/9       # else that account's next run could not open it
  echo "shared/.pipeline.lock stays root's and open to every account: the next run of the pipeline's own account replaces it."
fi
export LG_RUN_LOCK_FD=9
# compiled Python: kept in this run's own folder (logs/.pycache, mode 700), made empty at the start of every run (under
# the run lock); Python never reads a compiled file beside the code (the platform's deploy/stale_files.py COMPILED_WHY).
# python -I ignores the environment, so those commands are given the same folder with -X pycache_prefix.
pycache="$(pwd -P)/logs/.pycache"
[[ -L "$pycache" ]] && { echo "logs/.pycache is a symbolic link: refused (remove it; the next run makes it again)."; exit 1; }
if ! rm -rf -- "$pycache" || ! (umask 077; mkdir -p -- "$pycache"); then
  echo "logs/ or a folder in it belongs to another account (a run with sudo?): the run stops. Give it back, then run again:"
  echo "sudo chown -hR --reference='$(pwd -P)' '$(pwd -P)/logs'"
  exit 1
fi
(( EUID )) || trap 'rm -rf -- "$pycache"' EXIT      # root's own compiled files would stop the account's next runs
export PYTHONPYCACHEPREFIX="$pycache"
# the day's log; one this account may not write (made by a run with sudo) never stops a run: its lines are only shown
log="logs/pipeline-$(date +%F).log"
if ! (: >> "$log") 2>/dev/null; then
  echo "$log cannot be written by this account (made by a run with sudo?): this run's lines are missing from it. To give it back:"
  echo "sudo chown -hR --reference='$(pwd -P)' '$(pwd -P)/logs'"
  log=/dev/null
fi
[[ -z "${LG_FROM_ROOT:-}" ]] || echo "$(date '+%F %T') INFO    [RUN] started as root: goes on as the account this folder belongs to" >> "$log"
# before anything of the folder is run: a symbolic link, or a code file with a second name, in this folder stops the run
# (the platform's deploy/verify_install.py --links-only, run with python -I, which trusts no link of its own either).
# Nothing is loaded then: the reason goes to the run's status in shared/ (the platform's pipeline card and bell show
# "pipeline stopped: a code link") and to the log, and the run exits 4. Whether the platform's code may be started is asked of
# shared_files.py (platform_code), the one place that says so; what that loads of this folder is looked at here first. With
# no platform, or one a further account can change, nothing is checked: said in the log (and in the bell), and the run goes on.
asks=(shared_files.py trusted_place.py web_settings.py)
rc=0
why=""
while IFS='|' read -r kind names file; do
  [[ -z "$kind" || ( "$kind" = regular* && "$names" = 1 ) ]] || { rc=4; why+="database/$file is a link or has a second name: put the release's file back. "; }
done <<< "$(LC_ALL=C stat -c '%F|%h|%n' -- "${asks[@]}" 2>/dev/null)"
if [[ "$rc" = 0 ]]; then
  no=""
  said=0
  tool="$(/usr/bin/env python3 -I -X pycache_prefix="$pycache" shared_files.py --platform deploy/verify_install.py 2>&1)" || said=$?
  if [[ "$said" = 0 && "$tool" = /* && "$tool" != *$'\n'* && -f "$tool" ]]; then
    why="$(/usr/bin/env python3 -I -X pycache_prefix="$pycache" "$tool" --links-only --folder "$(pwd -P)" --part database 2>&1)" || rc=$?
    [[ "$rc" = 0 || "$rc" = 4 ]] || no="the check ended with an error ($rc): ${why##*$'\n'}"
  elif [[ "$said" = 5 ]]; then
    no="the platform's code was not started: ${tool##*$'\n'}"
  elif [[ "$said" != 6 ]]; then
    no="shared_files.py gave no answer about the platform ($said): ${tool##*$'\n'}"
  else
    echo "$(date '+%F %T') WARNING [RUN] no Looking Glass platform beside the pipeline: its code links were not checked before the run" >> "$log"
  fi
  if [[ -n "$no" ]]; then
    export LG_LINKS_WHY="$no"       # the pipeline puts it into the run's status, for the bell
    printf '%s\n' "$(date '+%F %T') WARNING [RUN] the pipeline's code links were not checked before the run: $no" | tee -a "$log"
  fi
fi
if [[ "$rc" = 4 ]]; then
  printf '%s\n' "$(date '+%F %T') ERROR   [RUN] pipeline stopped: a code link. $why" | tee -a "$log"
  # the status, written here without running any file of this folder (python -I, no folder on its path)
  LG_STOP_WHY="$why" /usr/bin/env python3 -I -X pycache_prefix="$pycache" -c '
import json, os, sys, time
why = os.environ.get("LG_STOP_WHY", "")[:1500]
d = "shared"
if os.path.islink(d) or (os.path.exists(d) and not os.path.isdir(d)):
    sys.exit(0)
os.umask(0o022)
os.makedirs(d, mode=0o700, exist_ok=True)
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
# with two accounts, a lock file that others may open, or could, is replaced by one only the two can (shared_files.py
# --lock makes it; exit 3: it is there). This shell holds both files to the end, and tee with it, so the lock lasts as long
# as the last loader. With one account shared/ is 700, and nothing is asked. If a step fails, the old file stays the lock.
if [[ "$(stat -c %a shared)" != 700 ]]; then
  rc=0
  /usr/bin/env python3 -I -X pycache_prefix="$pycache" shared_files.py --lock 2>&1 | tee -a "$log" || rc=$?
  if [[ "$rc" = 3 ]]; then
    if exec 8<shared/.pipeline.lock.tmp && flock -n 8 && mv -fT -- shared/.pipeline.lock.tmp shared/.pipeline.lock; then
      LG_RUN_LOCK_FD=8
    else
      rm -f -- shared/.pipeline.lock.tmp
      echo "$(date '+%F %T') WARNING [SHARED] the new run lock could not be put in place: the old one stays, the next run tries again" | tee -a "$log"
    fi
  fi
fi
.venv/bin/python -u shadowserver_pipeline.py "$@" 2>&1 | tee -a "$log"
