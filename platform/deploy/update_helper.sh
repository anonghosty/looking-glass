#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Settings -> Update's helper: a service that runs deploy/update_run.py as this installation's user when Settings asks
# (a path unit watches data/update/request.json). Installed once; after that, updates are a button in Settings.
#
#   deploy/update_helper.sh install    write the two unit files for this folder and user, start watching (sudo)
#   deploy/update_helper.sh status     whether it is installed, and the last run
#   deploy/update_helper.sh remove     stop and remove it (sudo); updates are then done by hand (docs/INSTALLATION.md)
#   deploy/update_helper.sh check      look for a newer release now, as Settings' Check button does
set -euo pipefail
project="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
name="$(sed -n 's/^LG_SERVICE=//p' "$project/.env" 2>/dev/null | tail -1 | tr -d '"'"'"' \r')"; name="${name:-looking-glass}-update"
# before $name is used (sudo install, rm, systemctl): service_unit.py name-check, as the folder's owner, holds the
# one name rule and refuses another service's units
base="${name%-update}"
name_check() {
  local u; u="$(stat -c %U "$project")"
  [[ "$u" != root ]] || { echo "The platform folder belongs to root: install Looking Glass as its own user first."; exit 1; }
  if [[ "$(id -u)" = 0 ]]; then sudo -u "$u" python3 -I -X "$LG_PYX_OTHER" "$project/deploy/service_unit.py" name-check --name "$base" || exit 2
  else python3 -I -X "$LG_PYX" "$project/deploy/service_unit.py" name-check --name "$base" || exit 2; fi
}
unit_dir=/etc/systemd/system
root="$project"
if [[ -f "$(dirname "$project")/database/shadowserver_pipeline.py" ]]; then root="$(dirname "$project")"; fi
case "${1:-}" in install|status|remove) name_check ;; esac
case "${1:-}" in
  install)
    # the installation's user: the folder's owner, also when this runs with sudo (the run is never root)
    user="$(stat -c %U "$project")"
    [[ "$user" != root ]] || { echo "The platform folder belongs to root: install Looking Glass as its own user first."; exit 1; }
    home="$(getent passwd "$user" | cut -d: -f6)"; home="${home:-/home/$user}"
    case "$home" in /*) ;; *) echo "The home folder of $user could not be read."; exit 1 ;; esac
    # the unit files from their templates (deploy/service_unit.py render-unit: the home hidden but the Looking Glass
    # folder, git with a home of its own and no login), always as the installation's user: service_unit.py refuses root,
    # and the installer runs this script with sudo (P02-1; as library_copy.py below)
    as_user=(); pyx="$LG_PYX"
    if [[ "$(id -u)" = 0 ]]; then as_user=(sudo -u "$user"); pyx="$LG_PYX_OTHER"; fi
    for x in service path; do
      "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" render-unit --kind update --part "$x" --user "$user" --project "$project" \
        --root "$root" --name "$name" --out "$project/deploy/$name.$x"
    done
    # the local copy of the library files moves once from the home folder into the update helper's own folder, which
    # it can write (/var/lib/<name>; it sees nothing of the home): deploy/library_copy.py, said here and in
    # data/update/library_copy.log, a note left behind; an update works with either one empty
    state="/var/lib/$name"
    sudo install -d -m 700 -o "$user" -g "$(id -gn "$user")" "$state" \
      && "${as_user[@]}" mkdir -p "$project/data/update" \
      && { if [[ "$(id -u)" = 0 ]]; then sudo -u "$user" python3 -I -X "$LG_PYX_OTHER" "$project/deploy/library_copy.py" --from "$home/looking-glass/libraries" --to "$state/libraries" --log "$project/data/update/library_copy.log"
           else python3 -I -X "$LG_PYX" "$project/deploy/library_copy.py" --from "$home/looking-glass/libraries" --to "$state/libraries" --log "$project/data/update/library_copy.log"; fi; } \
      || echo "NOTE: the local copy of the library files was not moved (see above); updates take the libraries from their sources."
    # data/update as the installation's user, never root: a link planted there never becomes root's chmod or chown
    # (the unit files above are the user's already: render-unit ran as the user)
    { "${as_user[@]}" mkdir -p "$project/data/update" && "${as_user[@]}" chmod 700 "$project/data/update"; } 2>/dev/null || true
    sudo install -m 644 "$project/deploy/$name.service" "$unit_dir/$name.service"
    sudo install -m 644 "$project/deploy/$name.path" "$unit_dir/$name.path"
    sudo systemctl daemon-reload
    sudo systemctl enable --now "$name.path"
    # "Installed" only when the path unit is enabled and active (deploy/service_unit.py started); else exit 6
    if ! "${as_user[@]}" python3 -I -X "$pyx" "$project/deploy/service_unit.py" started "$name.path"; then
      echo "WARNING: $name.path is not watching: sudo systemctl enable --now $name.path, then deploy/update_helper.sh status"; exit 6
    fi
    echo "Installed: $name.path starts $name.service (as $user) when Settings -> Update asks. Status: deploy/update_helper.sh status"
    ;;
  status)
    if [[ -f "$unit_dir/$name.path" ]]; then
      systemctl status "$name.path" --no-pager -n 0 2>/dev/null | head -3 || true
      systemctl status "$name.service" --no-pager -n 8 2>/dev/null | tail -9 || true
      python3 -I -X "$LG_PYX" "$project/deploy/service_unit.py" health | grep -F "$name.service" || true   # a skipped run is an ERROR
    else
      echo "Not installed: deploy/update_helper.sh install"
    fi
    ;;
  remove)
    sudo systemctl disable --now "$name.path" 2>/dev/null || true
    sudo rm -f "$unit_dir/$name.path" "$unit_dir/$name.service"
    sudo systemctl daemon-reload
    echo "Removed. Updates are done by hand now (docs/INSTALLATION.md, Updating)."
    ;;
  check)
    # as the folder's owner, also under sudo: never root, so nothing it writes under data/ ends up root's (2026-12-09)
    if [[ "$(id -u)" = 0 ]]; then
      user="$(stat -c %U "$project")"
      [[ "$user" != root ]] || { echo "The platform folder belongs to root: install Looking Glass as its own user first."; exit 1; }
      sudo -u "$user" python3 -X "$LG_PYX_OTHER" "$project/deploy/update_run.py" --check
    else
      python3 "$project/deploy/update_run.py" --check
    fi
    ;;
  *) sed -n '4,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
