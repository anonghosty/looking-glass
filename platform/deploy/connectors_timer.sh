#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# The connectors' sender (connectors_worker.py) as its own sandboxed service, started every 15 minutes by a timer.
# Only for installations that send to their own OpenCTI or MISP (Settings -> Connectors); nothing runs until then.
#
#   deploy/connectors_timer.sh install    write the two unit files for this folder and user, start the timer (sudo)
#   deploy/connectors_timer.sh status     whether the timer is installed and when it runs next
#   deploy/connectors_timer.sh remove     stop and remove the timer and its service (sudo); targets stay in Settings
#   deploy/connectors_timer.sh run        send now through its service, as the timer would (sudo; --no-wait returns at once)
set -euo pipefail
project="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
# (quotes and spaces taken off, as deploy/reload.sh and update_helper.sh read it: LG_SERVICE='lg' is the service lg)
name="$(sed -n 's/^LG_SERVICE=//p' "$project/.env" 2>/dev/null | tail -1 | tr -d '"'"'"' \r')"; name="${name:-looking-glass}-connectors"
# before $name is used (sudo install, rm, systemctl): service_unit.py name-check, as the folder's owner, holds the
# one name rule and refuses another service's units
base="${name%-connectors}"
name_check() {
  local u; u="$(stat -c %U "$project")"
  [[ "$u" != root ]] || { echo "The platform folder belongs to root: install Looking Glass as its own user first."; exit 1; }
  if [[ "$(id -u)" = 0 ]]; then sudo -u "$u" python3 -I -X "$LG_PYX_OTHER" "$project/deploy/service_unit.py" name-check --name "$base" || exit 2
  else python3 -I -X "$LG_PYX" "$project/deploy/service_unit.py" name-check --name "$base" || exit 2; fi
}
unit_dir=/etc/systemd/system
case "${1:-}" in install|status|remove|run) name_check ;; esac
case "${1:-}" in
  install)
    # the installation's user: the folder's owner, also when this runs with sudo (never root: 2026-11-25)
    user="$(stat -c %U "$project")"
    [[ "$user" != root ]] || { echo "The platform folder belongs to root: install Looking Glass as its own user first."; exit 1; }
    # the unit files from their templates (deploy/service_unit.py render-unit: the home hidden but this folder, the
    # pipeline's folder hidden but its shared/), always as the installation's user: service_unit.py refuses root, and
    # this script may run with sudo (P02-1; as library_copy.py in update_helper.sh)
    as_user=(); pyx="$LG_PYX"
    if [[ "$(id -u)" = 0 ]]; then as_user=(sudo -u "$user"); pyx="$LG_PYX_OTHER"; fi
    for x in service timer; do
      "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" render-unit --kind connectors --part "$x" --user "$user" \
        --project "$project" --name "$name" --out "$project/deploy/$name.$x"
    done
    # the two files belong to the installation's user, so its updates can replace them (audit 2026-11-27): rendered
    # as that user (P02-1); never a chown as root here (it would follow a link planted in deploy/)
    grep -q '^CONNECTOR_KEY_SECRET=.\{64\}' "$project/.env" || echo "Note: CONNECTOR_KEY_SECRET is not set in .env: keys cannot be stored until it is (openssl rand -hex 32)."
    sudo install -m 644 "$project/deploy/$name.service" "$unit_dir/$name.service"
    sudo install -m 644 "$project/deploy/$name.timer" "$unit_dir/$name.timer"
    sudo systemctl daemon-reload
    sudo systemctl enable --now "$name.timer"
    # "Installed" only when the timer is enabled, active and has a next run (deploy/service_unit.py started); else exit 6
    if ! "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" started "$name.timer"; then
      echo "WARNING: $name.timer is not running: sudo systemctl enable --now $name.timer, then deploy/connectors_timer.sh status"; exit 6
    fi
    systemctl list-timers "$name.timer" --no-pager 2>/dev/null | head -2 || true
    echo "Installed: $name.timer runs $name.service every 15 minutes. Status: deploy/connectors_timer.sh status"
    ;;
  status)
    if [[ -f "$unit_dir/$name.timer" ]]; then
      systemctl list-timers "$name.timer" --no-pager 2>/dev/null | head -3 || true
      systemctl status "$name.service" --no-pager -n 5 2>/dev/null | tail -6 || true
      python3 -I -X "$LG_PYX" "$project/deploy/service_unit.py" health | grep -F "$name.service" || true   # a skipped run is an ERROR
    else
      echo "Not installed: deploy/connectors_timer.sh install"
    fi
    ;;
  remove)
    sudo systemctl disable --now "$name.timer" 2>/dev/null || true
    sudo rm -f "$unit_dir/$name.timer" "$unit_dir/$name.service"
    sudo systemctl daemon-reload
    echo "Removed. The targets and their stored keys stay in Settings -> Connectors (delete them there)."
    ;;
  run)
    # through its service, never in this shell: the worker runs as the unit's User=, in its sandbox (2026-12-09: a run
    # here under sudo wrote the worker's data as root:root 0600 and the web service could no longer read it)
    sc=(sudo systemctl); [[ "$(id -u)" != 0 ]] || sc=(systemctl)
    wait=(--wait); [[ "${2:-}" != --no-wait ]] || wait=()
    rc=0; "${sc[@]}" start "${wait[@]}" "$name.service" || rc=$?
    [[ "$rc" = 0 ]] || echo "Not started (exit $rc): is it installed? deploy/connectors_timer.sh status"
    systemctl show -p Result,ExecMainStatus "$name.service" 2>/dev/null || true
    journalctl -u "$name.service" -n 20 --no-pager 2>/dev/null || true
    exit "$rc"
    ;;
  *) sed -n '4,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
