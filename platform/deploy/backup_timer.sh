#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# The daily backup (manage/backup.sh --with-db: the platform folder and the report database, encrypted) as its own
# sandboxed service, started by a timer at 04:40 UTC (plus up to 20 minutes). Opt-in: the installer adds it.
#
#   deploy/backup_timer.sh install      make the backup folder, write the two unit files, start the timer (sudo)
#   deploy/backup_timer.sh status       whether the timer is installed and when it runs next
#   deploy/backup_timer.sh remove       stop and remove the timer and its service (sudo); the backups stay
#   deploy/backup_timer.sh run          back up now through its service, as the timer would (sudo; --no-wait)
#   deploy/backup_timer.sh db-account   the report database's read-only backup account (sudo; deploy/create_backup_db_user.py)
set -euo pipefail
project="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
name="$(sed -n 's/^LG_SERVICE=//p' "$project/.env" 2>/dev/null | tail -1 | tr -d '"'"'"' \r')"; name="${name:-looking-glass}-backup"
base="${name%-backup}"
unit_dir=/etc/systemd/system
user="$(stat -c %U "$project")"
as_user=(); pyx="$LG_PYX"
if [[ "$(id -u)" = 0 ]]; then as_user=(sudo -u "$user"); pyx="$LG_PYX_OTHER"; fi
# before $name is used (it goes into sudo install, rm and systemctl): service_unit.py name-check, as the folder's
# owner, holds the one name rule and refuses another service's units (LG_SERVICE=mysql and an administrator's
# mysql-backup.service)
name_check() {
  [[ "$user" != root ]] || { echo "The platform folder belongs to root: install Looking Glass as its own user first."; exit 1; }
  "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" name-check --name "$base" || exit 2
}
case "${1:-}" in install|status|remove|run) name_check ;; esac
case "${1:-}" in
  install)
    # the backup folder (BACKUP_DIR, else ~/backups), made by the installation's user, 700: the unit binds it in
    # a refusal is one line (sys.exit with its reason), never a traceback
    dir="$("${as_user[@]}" python3 -I -X "$pyx" -c 'import sys; sys.path.insert(0, sys.argv[1] + "/deploy"); import service_unit as s
try: print(s.backup_dir(sys.argv[1], sys.argv[2]))
except ValueError as e: sys.exit(f"refused: {e}")' "$project" "$user")" \
      || { echo "BACKUP_DIR in .env is refused (above): fix it, then run this again."; exit 1; }
    "${as_user[@]}" mkdir -p "$dir"; "${as_user[@]}" chmod 700 "$dir"
    # data/update/: the unit's only writable place in data/ (status files, the audit queue); it cannot make it itself
    "${as_user[@]}" mkdir -p -m 700 "$project/data/update"
    for x in service timer; do
      "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" render-unit --kind backup --part "$x" --user "$user" \
        --project "$project" --name "$name" --out "$project/deploy/$name.$x"
    done
    sudo install -m 644 "$project/deploy/$name.service" "$unit_dir/$name.service"
    sudo install -m 644 "$project/deploy/$name.timer" "$unit_dir/$name.timer"
    sudo systemctl daemon-reload
    sudo systemctl enable --now "$name.timer"
    if ! "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" started "$name.timer"; then
      echo "WARNING: $name.timer is not running: sudo systemctl enable --now $name.timer, then deploy/backup_timer.sh status"; exit 6
    fi
    echo "Installed: $name.timer backs up to $dir every day at 04:40 UTC. Status: deploy/backup_timer.sh status"
    echo "A backup on this same disk is not a real backup: copy it off the server, or set BACKUP_DIR to another disk."
    ;;
  status)
    if [[ -f "$unit_dir/$name.timer" ]]; then
      systemctl list-timers "$name.timer" --no-pager 2>/dev/null | head -3 || true
      systemctl status "$name.service" --no-pager -n 5 2>/dev/null | tail -6 || true
    else
      echo "Not installed: sudo deploy/backup_timer.sh install"
    fi
    ;;
  remove)
    sudo systemctl disable --now "$name.timer" 2>/dev/null || true
    sudo rm -f "$unit_dir/$name.timer" "$unit_dir/$name.service"
    sudo systemctl daemon-reload
    echo "Removed. The backups in the backup folder stay."
    ;;
  run)
    sc=(sudo systemctl); [[ "$(id -u)" != 0 ]] || sc=(systemctl)
    wait=(--wait); [[ "${2:-}" != --no-wait ]] || wait=()
    rc=0; "${sc[@]}" start "${wait[@]}" "$name.service" || rc=$?
    [[ "$rc" = 0 ]] || echo "Not started or not backed up (exit $rc): deploy/backup_timer.sh status"
    journalctl -u "$name.service" -n 20 --no-pager 2>/dev/null || true
    exit "$rc"
    ;;
  db-account)
    # the MongoDB administrator account the installer keeps for root only, read here and handed on stdin, never shown
    admin=/etc/looking-glass/mongo-admin.env
    if ! sudo test -s "$admin"; then
      echo "No $admin: ask the database's administrator to run what this prints, then add the two lines to .env:"
      # print only, as the installation's user: no project file ever runs as root here
      "${as_user[@]}" "$project/.venv/bin/python" -I -X "$pyx" "$project/deploy/create_backup_db_user.py" --print; exit 3
    fi
    sudo cat "$admin" | "${as_user[@]}" "$project/.venv/bin/python" -I -X "$pyx" "$project/deploy/create_backup_db_user.py"
    ;;
  *) sed -n '4,11p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
