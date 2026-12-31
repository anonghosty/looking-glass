#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Looking Glass uninstaller: undoes what ./install.sh set up on this computer.
#
#   ./uninstall.sh                     stop and remove the services, the schedule and the global command;
#                                      the reports database and this folder are KEPT (a later ./install.sh picks them up)
#   ./uninstall.sh --remove-database   also delete the reports database and the Looking Glass database accounts
#   ./uninstall.sh --remove-mongodb    also remove MongoDB itself, with all its data (only a MongoDB that
#                                      Looking Glass installed; never one that was there before)
#   ./uninstall.sh --remove-files      also delete this folder (settings, sign-in accounts, findings, audit log)
#   ./uninstall.sh --all               all of the above
#   ./uninstall.sh --dry-run           show what would be done, change nothing
#   ./uninstall.sh --yes               do not ask (the typed confirmations for deleting data are still needed,
#                                      unless --i-understand-data-loss is given too)
#
# Run it as the ordinary user who installed Looking Glass (not root). It asks for your sudo password once.
# Deleting data cannot be undone: make a copy first (platform/tools, mongodump) if you may need it again.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
DB_DIR="$ROOT/database"
PF_DIR="$ROOT/platform"
# LG_PYX / LG_PYX_OTHER: the folder for compiled Python of a python -I run (platform/deploy/pycache.sh)
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$PF_DIR/deploy/pycache.sh" ]]; then . "$PF_DIR/deploy/pycache.sh"
else LG_PYX=pycache_prefix=/dev/null/looking-glass-no-pycache; LG_PYX_OTHER=$LG_PYX; fi
# where the installer puts things (overridable only so the test can point at a scratch folder)
SYSTEMD_DIR="${LG_UNINSTALL_SYSTEMD_DIR:-/etc/systemd/system}"
ETC_LG="${LG_UNINSTALL_ETC_DIR:-/etc/looking-glass}"
ETC_CA="${LG_UNINSTALL_CA_COPY_DIR:-/etc/looking-glass-ca}"   # the certificates-only copy (deploy/service_unit.py ca-copy)
BIN_LINK="${LG_UNINSTALL_BIN:-/usr/local/bin/shadowserver}"
MAN_PAGE="${LG_UNINSTALL_MAN:-/usr/local/share/man/man1/shadowserver.1}"
COMPLETION="${LG_UNINSTALL_COMPLETION:-/etc/bash_completion.d/shadowserver}"
MONGOD_CONF="${LG_UNINSTALL_MONGOD_CONF:-/etc/mongod.conf}"
CADDYFILE="${LG_UNINSTALL_CADDYFILE:-/etc/caddy/Caddyfile}"
DOOR="${LG_UNINSTALL_DOOR:-/usr/local/sbin/lg-door}"
ETC_EVIDENCE="${LG_UNINSTALL_EVIDENCE_DIR:-/etc/looking-glass-evidence}"   # deploy/evidence_feed.sh: the key, the salt and whose they are
CRON_MARK="# shadowserver-pipeline"

RM_DB=0; RM_MONGO=0; RM_FILES=0; DRY=0; YES=0; FORCE_DATA=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --remove-database) RM_DB=1 ;;
    --remove-mongodb) RM_MONGO=1 ;;
    --remove-files) RM_FILES=1 ;;
    --all) RM_DB=1; RM_MONGO=1; RM_FILES=1 ;;
    --dry-run|-n) DRY=1 ;;
    --yes|-y) YES=1 ;;
    --i-understand-data-loss) FORCE_DATA=1 ;;
    -h|--help) sed -n '4,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $1 (./uninstall.sh --help)"; exit 1 ;;
  esac
  shift
done

if [[ -t 1 ]]; then B=$'\e[1m'; R=$'\e[0m'; RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; else B=; R=; RED=; GRN=; YEL=; fi
say()  { printf '%s\n' "$*"; }
done_() { if [[ "${DRY:-0}" = 1 ]]; then printf '  (would be) %s\n' "$*"; else printf '  %s✔%s %s\n' "$GRN" "$R" "$*"; fi; }
skip() { printf '  %s-%s %s\n' "$YEL" "$R" "$*"; }
die()  { printf '%sStopped:%s %s\n' "$RED$B" "$R" "$*" >&2; exit 1; }
# run a command, or only show it with --dry-run
do_() { if [[ $DRY = 1 ]]; then printf '  would run: %s\n' "$*"; else "$@"; fi; }

# ------------------------------------------------------------------------------------------------ dialogs (item 10)
# The questions in whiptail windows, as ./install.sh asks them (the same colours, title line and window sizes), when
# whiptail is here and this runs in a terminal; else as text, exactly as before. A dry run asks nothing, so it is text.
# --yes skips the "Go ahead" question either way; deleting data always needs the word typed (in a window or at the
# prompt) unless --i-understand-data-loss is given too.
TITLE="Looking Glass uninstaller"
UI=text
if [[ $DRY = 0 ]] && command -v whiptail >/dev/null 2>&1 && [[ -t 0 ]] && [[ -t 1 ]] && [[ "${TERM:-dumb}" != dumb ]]; then UI=dialog; fi
# whiptail colours: install.sh's (dark, with the platform's violet accent)
export NEWT_COLORS='
root=white,black
window=white,black
border=magenta,black
shadow=black,black
title=brightmagenta,black
textbox=white,black
button=black,magenta
actbutton=black,brightmagenta
compactbutton=white,black
checkbox=white,black
actcheckbox=black,magenta
listbox=white,black
actlistbox=black,magenta
sellistbox=black,magenta
actsellistbox=black,brightmagenta
entry=white,black
disentry=gray,black
label=white,black
emptyscale=,black
fullscale=,magenta
helpline=white,black
roottext=brightmagenta,black
'
H=20; W=76
fit_windows() {  # as install.sh: wider windows on wide terminals, never wider than the terminal
  local cols; cols=$(tput cols 2>/dev/null || echo 80)
  W=$(( cols >= 104 ? 96 : cols - 6 )); [[ "$W" -lt 60 ]] && W=60
  local rows; rows=$(tput lines 2>/dev/null || echo 24)
  H=$(( rows >= 30 ? 24 : rows - 4 )); [[ "$H" -lt 16 ]] && H=16
  return 0
}

[[ "$(id -u)" != 0 ]] || die "run ./uninstall.sh as the user who installed Looking Glass (not root, not with sudo)."
[[ -d "$DB_DIR" ]] || [[ -d "$PF_DIR" ]] || die "run it from the Looking Glass folder (database/ or platform/ next to it)."

env_get() {  # FILE KEY [DEFAULT]: the value as written (never executed)
  local v; v=$(grep -E "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null | head -n1 | cut -d= -f2- || true)
  v="${v%$'\r'}"; v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
  if [[ ${#v} -ge 2 && ( ( $v == \'*\' ) || ( $v == \"*\" ) ) ]]; then v="${v:1:${#v}-2}"; fi
  printf '%s' "${v:-${3-}}"
}

# ------------------------------------------------------------------------------------------------ what is here
# platform services: unit files whose WorkingDirectory is this platform folder (whatever name was chosen)
UNITS=(); TRIGGERS=()
if [[ -d "$SYSTEMD_DIR" ]]; then
  # compared as real paths: a unit installed through a symlink or with a trailing slash is this folder's too (review
  # 2026-11-13: it was missed, and kept restarting against a deleted folder)
  PF_REAL=$(readlink -f "$PF_DIR" 2>/dev/null || printf '%s' "$PF_DIR")
  for f in "$SYSTEMD_DIR"/*.service; do
    [[ -f "$f" ]] || continue
    wd=$(sed -n 's/^WorkingDirectory=//p' "$f" 2>/dev/null | head -n1)
    [[ -n "$wd" ]] || continue
    [[ "$(readlink -f "$wd" 2>/dev/null || printf '%s' "${wd%/}")" = "$PF_REAL" ]] && UNITS+=("$(basename "$f")")
  done
  # what starts those services: the hourly and 15-minute timers (deploy/unusual_timer.sh, connectors_timer.sh) and the
  # path unit of Settings -> Update (deploy/update_helper.sh) have the service's own name. They are stopped and removed
  # first, or they stay enabled after the uninstall, starting a service that is gone (audit 2026-11-27)
  for u in "${UNITS[@]}"; do
    for x in timer path; do [[ -f "$SYSTEMD_DIR/${u%.service}.$x" ]] && TRIGGERS+=("${u%.service}.$x"); done
  done
fi
# the door (platform/deploy/door.py setup): this folder's only when its unit names this folder
DOOR_OURS=0
if [[ -x "$DOOR" ]] && [[ "$(sed -n '1s/^# Looking Glass: //p' "$SYSTEMD_DIR/lg-door.service" 2>/dev/null)" = "$(readlink -f "$PF_DIR" 2>/dev/null)" ]]; then DOOR_OURS=1; fi
# the copy to a second computer (platform/deploy/evidence_feed.sh): its unit names this folder like the others. Without a unit its key
# and account can be there all the same (only "key" was run, or a removal stopped); whose they are, only root can read (step 1)
EVIDENCE=0; case " ${UNITS[*]} " in *"-evidence.service "*) EVIDENCE=1 ;; esac
EVIDENCE_KEY=0; [[ -d "$ETC_EVIDENCE" ]] && EVIDENCE_KEY=1
# the firewall rules the installer opened for Caddy's port (ufw comment "Looking Glass HTTPS"): only
# that port's rules, only when Caddy in front is Looking Glass's (the port read from its Caddyfile before it goes) AND
# this folder's: Caddy hands visitors to https://127.0.0.1:<this platform's LG_PORT> (review 2026-11-28: another
# installation's Caddy and its firewall rule were removed too). Caddy's configuration is removed only then, too.
UFW_PORT=""; CADDY_OURS=0; CADDY_NOTE=""
if head -1 "$CADDYFILE" 2>/dev/null | grep -q 'Managed by Looking Glass'; then
  CADDY_BACK="$(sed -n 's#.*reverse_proxy https://127\.0\.0\.1:\([0-9][0-9]*\) {.*#\1#p' "$CADDYFILE" 2>/dev/null | head -1)"
  CADDY_MINE="$(env_get "$PF_DIR/.env" LG_PORT)"
  if [[ -n "$CADDY_BACK" ]] && [[ "$CADDY_BACK" = "$CADDY_MINE" ]]; then
    CADDY_OURS=1
    UFW_PORT="$(sed -n 's#^https://[^ ]*:\([0-9][0-9]*\) {$#\1#p' "$CADDYFILE" 2>/dev/null | head -1)"
  elif [[ -z "$CADDY_MINE" ]] || [[ -z "$CADDY_BACK" ]]; then
    # nothing to compare: kept (the safe choice), and said how to remove it when it is this installation's
    CADDY_NOTE="Caddy in front ($CADDYFILE): cannot tell whose Caddy it is ($([[ -z "$CADDY_MINE" ]] && echo "no LG_PORT in platform/.env" || echo "no reverse_proxy port in it")), so its configuration and its firewall rule are left as they are: run sudo platform/deploy/caddy_front.sh remove if it belongs to this installation"
  else
    CADDY_NOTE="Caddy in front ($CADDYFILE) hands visitors to port $CADDY_BACK, this folder's platform listens on $CADDY_MINE: it is another installation's, so its configuration and its firewall rule are left as they are"
  fi
elif [[ -e "$CADDYFILE" && ! -r "$CADDYFILE" ]] || [[ -d "${CADDYFILE%/*}" && ! -x "${CADDYFILE%/*}" ]]; then
  CADDY_NOTE="Caddy in front ($CADDYFILE): cannot be read, so it and its firewall rule are left as they are: sudo platform/deploy/caddy_front.sh status shows where it points, and sudo platform/deploy/caddy_front.sh remove takes it away if it belongs to this installation"
fi
# the schedule: only this folder's cron line (another installation's line stays)
# the schedule writes the folder shell-quoted (printf %q: "my lg" becomes my\ lg): both spellings are this folder's
# (review 2026-11-13: a folder with a space kept its schedule after the uninstall)
CRON_HERE=$(crontab -l 2>/dev/null | grep -F -- "$CRON_MARK" | grep -F -e "$DB_DIR/" -e "$(printf '%q' "$DB_DIR")/" || true)
# the platform's weekly refresh of MISP Galaxy and MITRE ATT&CK (manage/fetch_offline_names.py --schedule), this folder's only
NAMES_CRON=$(crontab -l 2>/dev/null | grep -F -- "# looking-glass-name-sources" | grep -F -e "$PF_DIR/" -e "$(printf '%q' "$PF_DIR")/" || true)
# the global command: only when it runs this folder's pipeline
CMD_HERE=0
if [[ -e "$BIN_LINK" ]] || [[ -L "$BIN_LINK" ]]; then
  if [[ "$(readlink -f "$BIN_LINK" 2>/dev/null)" = "$DB_DIR/bin/shadowserver" ]] || grep -qF "\"$DB_DIR/bin/shadowserver\"" "$BIN_LINK" 2>/dev/null; then CMD_HERE=1; fi
fi
# MongoDB: installed by this folder's deploy.sh?
MONGO_OURS=0
grep -qF "Managed by $DB_DIR/deploy.sh" "$MONGOD_CONF" 2>/dev/null && MONGO_OURS=1
# …but not a MongoDB that was there before and was taken over (MONGO_TAKE_OVER): deploy.sh says so in the file, and
# an older one kept the original configuration, not written by it, as mongod.conf.orig (review 2026-11-13: --remove-mongodb
# would have purged it, every database in it)
MONGO_TAKEN=0
# deploy.sh marks a MongoDB it installed itself (2026-11-26): then it is ours, whatever mongod.conf.orig holds (that file is
# the package's own default when deploy.sh installed it). Without the mark, the older rules below decide, and keep it
# whenever they cannot tell.
if [[ $MONGO_OURS = 1 ]] && grep -q '^# Installed by deploy.sh' "$MONGOD_CONF" 2>/dev/null && ! grep -q '^# Taken over by' "$MONGOD_CONF" 2>/dev/null; then
  :
elif [[ $MONGO_OURS = 1 ]]; then
  if grep -q '^# Taken over by' "$MONGOD_CONF" 2>/dev/null \
     || { [[ -f "$MONGOD_CONF.orig" ]] && ! grep -q 'Managed by .*deploy.sh' "$MONGOD_CONF.orig" 2>/dev/null; }; then
    MONGO_OURS=0; MONGO_TAKEN=1
  fi
fi
MONGO_OTHER=0
[[ $MONGO_OURS = 0 ]] && command -v mongod >/dev/null 2>&1 && MONGO_OTHER=1
ENVF="$DB_DIR/.env"; [[ -f "$ENVF" ]] || ENVF="$PF_DIR/.env"
MONGO_DB=$(env_get "$ENVF" MONGO_DB shadowserver)
MONGO_HOST=$(env_get "$ENVF" MONGO_HOST 127.0.0.1)
MONGO_PORT=$(env_get "$ENVF" MONGO_PORT 27017)
MONGO_LOCAL=$(env_get "$DB_DIR/.env" MONGO_LOCAL false); MONGO_LOCAL=${MONGO_LOCAL,,}
[[ $MONGO_DB =~ ^[A-Za-z0-9_-]{1,63}$ ]] || die "MONGO_DB in $ENVF is not a plain database name: refusing to go on."
# MongoDB's own databases are never "the reports database" (review 2026-11-13: MONGO_DB=admin would have dropped
# every MongoDB account with --remove-database)
[[ ${MONGO_DB,,} =~ ^(admin|local|config)$ ]] && die "MONGO_DB in $ENVF is '$MONGO_DB', one of MongoDB's own databases: refusing to go on."

# ------------------------------------------------------------------------------------------------ the plan
# MongoDB: what --remove-mongodb will do here, settled before the plan is shown (the plan only prints)
MONGO_LINE=""
if [[ $RM_MONGO = 1 ]]; then
  if [[ $MONGO_OURS = 1 ]]; then MONGO_LINE="RED"
  elif [[ $MONGO_TAKEN = 1 ]]; then MONGO_LINE="  • MongoDB: NOT removed. It was on this computer before Looking Glass (taken over with MONGO_TAKE_OVER); its original configuration is $MONGOD_CONF.orig."; RM_MONGO=0
  elif [[ $MONGO_OTHER = 1 ]]; then MONGO_LINE="  • MongoDB: NOT removed. It was not installed by Looking Glass (another program may use it)."; RM_MONGO=0
  else MONGO_LINE="  • MongoDB: not installed on this computer"; RM_MONGO=0; fi
fi
# the MongoDB administrator account stays as long as a MongoDB that a Looking Glass folder's deploy.sh manages stays (this
# folder's or another's, install.sh's rule; also when the file cannot be read): that is the only copy of its password, and
# the next ./install.sh asks for it
KEEP_ADMIN=0
if [[ $RM_DB = 1 && $RM_MONGO = 0 && -d "$ETC_LG" ]] \
   && { grep -q 'Managed by .*deploy.sh' "$MONGOD_CONF" 2>/dev/null || [[ -e "$MONGOD_CONF" && ! -r "$MONGOD_CONF" ]]; }; then KEEP_ADMIN=1; fi
# the audit signing key the installer moved out of data/ (audit_key_place.py, which says whose it is): never deleted here,
# only said, as older audit logs and backups are checked with it
AUDIT_DIR="${LG_AUDIT_KEY_DIR:-/etc/looking-glass-audit}"; AUDIT_NOTE=""
if [[ -d "$AUDIT_DIR" ]]; then
  case "$(python3 -I -X "$LG_PYX" "$PF_DIR/audit_key_place.py" status "$PF_DIR/data" 2>/dev/null || true)" in
    system*) AUDIT_NOTE="$AUDIT_DIR (this installation's audit signing key: the audit logs and backups you still have are checked with it$([[ $RM_FILES = 0 ]] || echo "; once you need none of them: sudo rm -r $(printf '%q' "$AUDIT_DIR")"))" ;;
    *) AUDIT_NOTE="$AUDIT_DIR (an audit signing key; cannot tell that it is this folder's)" ;;
  esac
fi
plan() {  # what will be removed and what is kept (printed, and shown in the "Go ahead" window without colours)
say "${B}Will be removed${R}"
if [[ ${#UNITS[@]} -gt 0 ]]; then say "  • platform service(s): ${UNITS[*]} (stopped, disabled, unit file deleted)"; else say "  • platform service: none found for this folder"; fi
[[ $DOOR_OURS = 1 ]] && say "  • the door: taken away (the website opens to the locked visitors again)"
[[ $EVIDENCE = 1 ]] && say "  • the copy to the second computer: stopped; its key and account deleted, if they are this folder's (what the second computer holds stays there)"
[[ $EVIDENCE = 0 && $EVIDENCE_KEY = 1 ]] && say "  • the key and account for a copy to a second computer ($ETC_EVIDENCE): only if they are this folder's; another installation's stay"
[[ ${#TRIGGERS[@]} -gt 0 ]] && say "  • what starts them: ${TRIGGERS[*]} (stopped, disabled, unit file deleted)"
[[ -n "$UFW_PORT" ]] && say "  • the firewall rule the installer opened for port $UFW_PORT/tcp (\"Looking Glass HTTPS\"), if it is there"
if [[ -n "$CRON_HERE" ]]; then say "  • the pipeline schedule (cron line of this folder)"; else say "  • pipeline schedule: none found for this folder"; fi
if [[ -n "$NAMES_CRON" ]]; then say "  • the weekly refresh of MISP Galaxy and MITRE ATT&CK (cron line of this folder)"; fi
if [[ $CMD_HERE = 1 ]]; then say "  • the global 'shadowserver' command, its man page and tab completion"; else say "  • global 'shadowserver' command: not this folder's (left alone)"; fi
[[ $RM_DB = 1 ]] && say "  • ${RED}the reports database '$MONGO_DB' on $MONGO_HOST:$MONGO_PORT, the accounts lookingglass_pipeline, lookingglass_ro, lookingglass_backup and the role lookingglass_pipeline_on_$MONGO_DB${R}"
if [[ $RM_DB = 1 && $MONGO_OURS = 0 && $MONGO_TAKEN = 0 ]] && grep -q 'Managed by .*deploy.sh' "$MONGOD_CONF" 2>/dev/null; then
  say "    ${RED}another Looking Glass folder on this computer may use this database${R}"; fi
[[ $RM_DB = 1 && $KEEP_ADMIN = 0 && -d "$ETC_LG" ]] && say "  • $ETC_LG (the MongoDB administrator account kept by the installer)"
if [[ "$MONGO_LINE" = RED ]]; then say "  • ${RED}MongoDB itself (packages, /etc/mongod.conf, /var/lib/mongodb: ALL its databases)${R}"
elif [[ -n "$MONGO_LINE" ]]; then say "$MONGO_LINE"; fi
[[ $RM_FILES = 1 ]] && say "  • ${RED}this folder: $ROOT (settings, sign-in accounts, findings, advisories, audit log, report files)${R}"
say ""
say "${B}Kept${R}"
[[ $RM_DB = 0 ]] && say "  • the reports database '$MONGO_DB' (add --remove-database to delete it)"
[[ $RM_MONGO = 0 ]] && [[ $MONGO_OURS = 1 ]] && say "  • MongoDB (add --remove-mongodb to remove it)"
[[ $KEEP_ADMIN = 1 ]] && say "  • $ETC_LG (the administrator account of the MongoDB that stays: a later ./install.sh needs it)"
[[ $RM_FILES = 0 ]] && say "  • this folder with its settings and data (add --remove-files to delete it)"
[[ -n "$AUDIT_NOTE" ]] && say "  • $AUDIT_NOTE"
say "  • system packages (python3, cron, curl...): other programs may use them"
say "  • firewall rules you added yourself for the platform's port: remove them yourself if you made any"
[[ -n "$CADDY_NOTE" ]] && say "  • $CADDY_NOTE"
return 0
}
show_plan() {
  say ""
  say "${B}Looking Glass uninstaller$([[ $DRY = 1 ]] && echo ' (dry run: nothing is changed)')${R}"
  say "Folder: $ROOT"
  say ""
  plan
  say ""
}

if [[ $DRY = 0 ]] && [[ $YES = 0 ]] && [[ $UI = dialog ]]; then
  # the plan in a window (no colours there), "Go ahead" or Cancel; Cancel and Esc change nothing
  fit_windows
  if ! whiptail --title " Uninstall Looking Glass " --backtitle "$TITLE" --scrolltext --defaultno \
       --yes-button "Go ahead" --no-button "Cancel" \
       --yesno "Folder: $ROOT

$(B='' R='' RED='' plan)
Go ahead?" $H $W; then
    say "Nothing was changed."; exit 0
  fi
  show_plan                                   # the plan stays on the screen and in a copied log too
else
  show_plan
  if [[ $DRY = 0 ]] && [[ $YES = 0 ]]; then
    [[ -t 0 ]] || die "no terminal to ask in: run with --yes (and see --help)."
    read -rp "Go ahead? [no] yes/no: " a; [[ ${a,,} == y* ]] || { say "Nothing was changed."; exit 0; }
  fi
fi
# deleting data: type it, unless explicitly waived (in a window, never a yes/no button; else at the prompt)
confirm_typed() {  # WORD WHAT
  [[ $DRY = 1 ]] && return 0
  [[ $FORCE_DATA = 1 ]] && return 0
  local a=""
  if [[ $UI = dialog ]]; then
    fit_windows
    a=$(whiptail --title " Delete for good " --backtitle "$TITLE" --ok-button "Delete" --cancel-button "Keep it" \
          --inputbox "This deletes $2 for good. It cannot be undone.\n\nType  $1  to confirm. Anything else, or Keep it, keeps it and stops here." \
          $H $W "" 3>&1 1>&2 2>&3) || a=""
  else
    [[ -t 0 ]] || die "deleting $2 needs a typed confirmation (or --i-understand-data-loss)."
    read -rp "  This deletes $2 for good. Type ${B}$1${R} to confirm: " a
  fi
  [[ "$a" = "$1" ]] || die "not confirmed: $2 kept. Nothing after this point was changed."
}
[[ $RM_DB = 1 ]] && confirm_typed "$MONGO_DB" "the reports database '$MONGO_DB'"
[[ $RM_MONGO = 1 ]] && confirm_typed "remove-mongodb" "MongoDB and all its databases"
[[ $RM_FILES = 1 ]] && confirm_typed "$(basename "$ROOT")" "the folder $ROOT"

if [[ $DRY = 0 ]]; then
  sudo -n true 2>/dev/null || { say "Your sudo password is needed for the services and system files."; sudo -v || die "sudo is required."; }
fi

# ------------------------------------------------------------------------------------------------ 1. services
say "${B}1. Platform service${R}"
# the timers and the path unit first: stopped, they cannot start a service while it is being removed
LEFT=()   # what its own tool did not remove (its exit code): said, this folder is kept, and the end is exit 1
if [[ $DOOR_OURS = 1 ]]; then
  if do_ sudo "$DOOR" remove; then done_ "the door removed: the website opens to the locked visitors again"
  else
    LEFT+=("the door")
    skip "the door: NOT removed, or not all of it (the reason is above). Locked visitors may still be shut out. Once the reason is dealt with, run: sudo $(printf '%q' "$DOOR") remove"
  fi
fi
if [[ $EVIDENCE_KEY = 1 && $DRY = 1 && $EVIDENCE = 0 ]]; then say "  would look whose $ETC_EVIDENCE is, and remove it only if it is this folder's"
elif [[ $EVIDENCE_KEY = 1 && $DRY = 0 ]]; then
  whose="$(sudo cat "$ETC_EVIDENCE/folder" 2>/dev/null || true)"
  if [[ "$whose" = "$(readlink -f "$PF_DIR")" ]]; then EVIDENCE=1
  elif [[ -n "$whose" ]]; then EVIDENCE=0; skip "$ETC_EVIDENCE (a copy to a second computer) belongs to the installation in $whose: left as it is"
  elif [[ $EVIDENCE = 0 ]]; then skip "$ETC_EVIDENCE (a copy to a second computer): cannot tell whose it is, so it is left as it is. If it belongs to this installation: sudo $(printf '%q' "$PF_DIR/deploy/evidence_feed.sh") remove"; fi
fi
if [[ $EVIDENCE = 1 ]]; then
  if do_ sudo "$PF_DIR/deploy/evidence_feed.sh" remove; then done_ "the copy to the second computer: stopped, its key and account removed"
  else
    LEFT+=("the copy to the second computer")
    skip "the copy to the second computer: NOT removed, or not all of it (the reason is above). Its key and salt in $ETC_EVIDENCE and its account lg-evidence may still be there. Once the reason is dealt with, run: sudo $(printf '%q' "$PF_DIR/deploy/evidence_feed.sh") remove"
  fi
fi
for u in "${TRIGGERS[@]}"; do
  do_ sudo systemctl disable --now "$u" || true
  do_ sudo rm -f "$SYSTEMD_DIR/$u"
  done_ "$u stopped, disabled and removed"
done
for u in "${UNITS[@]}"; do
  do_ sudo systemctl disable --now "$u" || true
  do_ sudo rm -f "$SYSTEMD_DIR/$u"
  done_ "$u stopped, disabled and removed"
done
[[ ${#UNITS[@]} -gt 0 ]] && { do_ sudo systemctl daemon-reload || true; } || skip "none for this folder"
# this installation's certificates-only copy of MONGO_TLS_CA_FILE (its own folder: the first 16 hex digits of the
# SHA-256 of the platform folder's real path, deploy/service_unit.py ca_copy_dir); another installation's is left
CA_OWN="$ETC_CA/$(printf '%s' "$(readlink -f "$PF_DIR")" | sha256sum | cut -c1-16)"
if [[ -d "$CA_OWN" ]]; then
  do_ sudo rm -f "$CA_OWN/mongo_ca.pem" "$CA_OWN/mongo_ca.json"
  do_ sudo rmdir "$CA_OWN" 2>/dev/null || true
  do_ sudo rmdir "$ETC_CA" 2>/dev/null || true
  done_ "$CA_OWN (the certificates-only copy of the MongoDB CA file) removed"
fi
# Caddy in front (deploy/caddy_front.sh): only the configuration and certificate copy Looking Glass wrote
if [[ $CADDY_OURS = 1 ]] && [[ -f "$ROOT/platform/deploy/caddy_front.sh" ]]; then
  # said to be removed only when the tool did it (its exit code); it stops, changing nothing, when another installation
  # holds the firewall table
  if do_ sudo bash "$ROOT/platform/deploy/caddy_front.sh" remove; then
    done_ "Caddy in front: its Looking Glass configuration and certificate copy removed (the caddy package stays, and its log of visitors in /var/log/looking-glass-caddy)"
  else
    LEFT+=("Caddy in front")
    skip "Caddy in front: NOT removed (the reason is above). It may still answer visitors, and $CADDYFILE and ${CADDYFILE%/*}/looking-glass/ (with a copy of the site's private key) may still be there. Once the reason is dealt with, run: sudo $(printf '%q' "$ROOT/platform/deploy/caddy_front.sh") remove"
  fi
elif [[ -n "$CADDY_NOTE" ]]; then skip "$CADDY_NOTE"; fi
# the installer's own firewall rule for Caddy's port (audit 2026-11-27: it was left open); ufw matches the rule itself
if [[ -n "$UFW_PORT" ]] && command -v ufw >/dev/null 2>&1; then
  if [[ $DRY = 1 ]]; then say "  would remove the firewall rule for port $UFW_PORT/tcp (\"Looking Glass HTTPS\"), if it is there"
  elif ! fw_rules="$(LANGUAGE=C LC_ALL=C sudo ufw status 2>/dev/null)"; then   # in English whatever the server's language (install.sh fw_status)
    skip "firewall: ufw's rules could not be read, so one for port $UFW_PORT/tcp (\"Looking Glass HTTPS\") may be left: look with sudo ufw status"
  elif [[ "$fw_rules" = *"Status: inactive"* ]]; then
    skip "firewall: ufw is off and does not list its rules, so one for port $UFW_PORT/tcp (\"Looking Glass HTTPS\") may be left: look with sudo ufw show added"
  elif grep -E "^$UFW_PORT/tcp( \(v6\))? .*# Looking Glass HTTPS *\$" <<< "$fw_rules" >/dev/null; then
    # from anywhere (a public site, or an installation before 2026-12-21), or one rule per allowed network; said to be
    # removed only when ufw did it (its exit code), otherwise the command that is still to be run
    fw_gone=0; fw_left=()
    while IFS= read -r src; do
      [[ -n "$src" ]] || continue
      fw_rule=(allow from "$src" to any port "$UFW_PORT" proto tcp)
      [[ "$src" = Anywhere ]] && fw_rule=(allow "$UFW_PORT/tcp")
      if do_ sudo ufw delete "${fw_rule[@]}" < /dev/null; then fw_gone=$((fw_gone+1)); else fw_left+=("sudo ufw delete ${fw_rule[*]}"); fi
    done < <(sed -nE "s@^$UFW_PORT/tcp( \(v6\))? +ALLOW( IN)? +([^ ]+)( \(v6\))? +# Looking Glass HTTPS *\$@\3@p" <<< "$fw_rules" | sort -u)
    if [[ ${#fw_left[@]} -gt 0 ]]; then
      skip "firewall: NOT removed for port $UFW_PORT/tcp (\"Looking Glass HTTPS\"); run yourself:"
      for src in "${fw_left[@]}"; do say "      $src"; done
    elif [[ "$fw_gone" -gt 0 ]]; then done_ "firewall: the rules for port $UFW_PORT/tcp (\"Looking Glass HTTPS\") removed"
    else skip "firewall: a \"Looking Glass HTTPS\" rule for port $UFW_PORT/tcp is left: look with sudo ufw status"; fi
  else skip "firewall: no \"Looking Glass HTTPS\" rule for port $UFW_PORT/tcp"; fi
fi

# ------------------------------------------------------------------------------------------------ 2. schedule
say "${B}2. Pipeline schedule${R}"
if [[ -n "$CRON_HERE" ]]; then
  if [[ $DRY = 1 ]]; then say "  would remove the cron line: $CRON_HERE"
  else
    others=$(crontab -l 2>/dev/null | grep -vxF -- "$CRON_HERE" || true)
    if [[ -z "$(printf '%s' "$others" | tr -d '[:space:]')" ]]; then crontab -r 2>/dev/null || true
    else printf '%s\n' "$others" | crontab -; fi
  fi
  done_ "schedule removed (other cron jobs kept)"
else skip "none for this folder"; fi
if [[ -n "$NAMES_CRON" ]]; then
  if [[ $DRY = 1 ]]; then say "  would remove the cron line: $NAMES_CRON"
  else
    others=$(crontab -l 2>/dev/null | grep -vxF -- "$NAMES_CRON" || true)
    if [[ -z "$(printf '%s' "$others" | tr -d '[:space:]')" ]]; then crontab -r 2>/dev/null || true
    else printf '%s\n' "$others" | crontab -; fi
  fi
  done_ "weekly refresh of the name sources removed (other cron jobs kept)"
fi
# a pipeline run that is going on right now: let it finish rather than cut it off mid-load. A run holds the lock
# run.sh takes (.pipeline.lock): its command line names the script by a relative path, so matching the full path never
# found it (review 2026-11-13). Its processes are this folder's when their working folder is this folder.
# (shared/.pipeline.lock since the pipeline's shared/ folder; .pipeline.lock in the folder itself before)
pipeline_running() { local l; for l in "$DB_DIR/shared/.pipeline.lock" "$DB_DIR/.pipeline.lock"; do
  [[ -f "$l" ]] && ! flock -n "$l" true 2>/dev/null && return 0; done; return 1; }
pipeline_pids() {
  local p
  for p in $(pgrep -f "shadowserver_pipeline.py" 2>/dev/null); do
    [[ "$(readlink -f "/proc/$p/cwd" 2>/dev/null)" = "$(readlink -f "$DB_DIR")" ]] && echo "$p"
  done
}
# a lock this account cannot read, or a link in its place, does not say that no run is on: nothing below is touched then
lock_unreadable() {
  local d
  for d in "$DB_DIR/shared" "$DB_DIR"; do
    if [[ -d "$d" && ! -x "$d" ]] || [[ -L "$DB_DIR/shared" || -L "$d/.pipeline.lock" ]] \
        || [[ -e "$d/.pipeline.lock" && ! -r "$d/.pipeline.lock" ]]; then
      echo "$d/.pipeline.lock"; return 0
    fi
  done
  return 1
}
if [[ $DRY = 0 ]] && unread="$(lock_unreadable)"; then
  die "whether a pipeline run is on cannot be told: $unread cannot be read by this account, or a symbolic link is in the way. The database and files were NOT touched. Put that right (its owner can; a link can be removed), then run this again."
fi
if [[ $DRY = 0 ]] && { pipeline_running || [[ -n "$(pipeline_pids)" ]]; }; then
  say "  a pipeline run is in progress: waiting up to 5 minutes for it to finish..."
  for _ in $(seq 1 60); do { pipeline_running || [[ -n "$(pipeline_pids)" ]]; } || break; sleep 5; done
  if pipeline_running || [[ -n "$(pipeline_pids)" ]]; then
    for p in $(pipeline_pids); do kill "$p" 2>/dev/null || true; done
    sleep 5
    # the run's wrapper (run.sh) holds the lock: while anything still holds it, nothing below is touched (review
    # 2026-11-13: the database and the folder could be deleted under a run that was still going)
    pipeline_running && die "a pipeline run still holds the run lock in $DB_DIR: the database and files were NOT touched. Stop it (or wait), then run this again."
    skip "it did not finish: stopped"
  fi
fi

# ------------------------------------------------------------------------------------------------ 3. command
say "${B}3. Global command${R}"
if [[ $CMD_HERE = 1 ]]; then
  do_ sudo rm -f "$BIN_LINK" "$MAN_PAGE" "$COMPLETION"
  [[ $DRY = 1 ]] || sudo mandb -q >/dev/null 2>&1 || true
  done_ "'shadowserver' command, man page and completion removed"
else skip "not this folder's"; fi

# ------------------------------------------------------------------------------------------------ 4. database
say "${B}4. Reports database${R}"
if [[ $RM_DB = 1 ]]; then
  PY=""; for p in "$DB_DIR/.venv/bin/python" "$PF_DIR/.venv/bin/python" "$ROOT/.installer-venv/bin/python"; do [[ -x "$p" ]] && { PY="$p"; break; }; done
  [[ -n "$PY" ]] || [[ $DRY = 1 ]] || die "no Python environment with pymongo here (database/.venv, platform/.venv): the database was NOT deleted."
  # how the database is reached (TLS, and never unencrypted to another computer unless allowed): the pipeline's own rules
  CODE="$DB_DIR"; [[ -f "$CODE/db_connect.py" ]] || CODE="$PF_DIR"
  [[ -f "$CODE/db_connect.py" ]] || [[ $DRY = 1 ]] || die "no db_connect.py here (database/, platform/): the database was NOT deleted."
  # the administrator account: where the installer keeps it (root only), else database/.env when it is not one of ours
  ADMIN_ENV=$(mktemp); chmod 600 "$ADMIN_ENV"; trap 'rm -f "$ADMIN_ENV"' EXIT
  # shellcheck disable=SC2024  # only reading needs root; the copy goes to this user's own temporary file
  if [[ $DRY = 0 ]] && sudo -n test -f "$ETC_LG/mongo-admin.env" 2>/dev/null; then sudo -n cat "$ETC_LG/mongo-admin.env" > "$ADMIN_ENV"
  elif [[ -f "$DB_DIR/.env" ]] && ! [[ $(env_get "$DB_DIR/.env" MONGO_USER) =~ ^(lookingglass_pipeline|lookingglass_ro)?$ ]]; then cp "$DB_DIR/.env" "$ADMIN_ENV"
  fi
  if [[ $DRY = 1 ]]; then say "  would delete the database '$MONGO_DB', the accounts lookingglass_pipeline (admin), lookingglass_ro and lookingglass_backup ($MONGO_DB) and the role lookingglass_pipeline_on_$MONGO_DB (admin)"
  else
    [[ -s "$ADMIN_ENV" ]] || die "no MongoDB administrator account found ($ETC_LG/mongo-admin.env or database/.env): the database was NOT deleted."
    LGU_ENV="$ADMIN_ENV" LGU_SET="$ENVF" LGU_CODE="$CODE" LGU_DB="$MONGO_DB" LGU_HOST="$MONGO_HOST" LGU_PORT="$MONGO_PORT" "$PY" -I -X "${LG_PYX:-pycache_prefix=/dev/null/looking-glass-no-pycache}" - <<'EOF' || die "deleting the database failed (see above); nothing else was removed after this point."
import os
import sys
from pymongo import MongoClient
from pymongo.errors import OperationFailure
sys.path.append(os.environ["LGU_CODE"])
import db_connect
def read_env(path):
    env = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                env[k.strip()] = v
    return env
env = read_env(os.environ["LGU_ENV"])
for k in ("HOST", "PORT"):
    env[f"MONGO_{k}"] = env.get(f"MONGO_{k}") or os.environ[f"LGU_{k}"]
# an account stored before its TLS settings were kept with it: this installation's, only when they are for the same server
if os.path.isfile(os.environ["LGU_SET"]) and all(env[f"MONGO_{k}"] == os.environ[f"LGU_{k}"] for k in ("HOST", "PORT")):
    here = read_env(os.environ["LGU_SET"])
    for k in ("MONGO_TLS", "MONGO_TLS_CA_FILE", "MONGO_TLS_CERT_KEY_FILE", "MONGO_ALLOW_PLAINTEXT"):
        env[k] = env.get(k) or here.get(k, "")
db = os.environ["LGU_DB"]
try:
    where = db_connect.kwargs(env.get)
except db_connect.Refused as why:
    sys.exit(f"  not signed in: {why}")
c = MongoClient(**where, username=env.get("MONGO_USER") or None, password=env.get("MONGO_PASSWORD") or None,
                authSource=env.get("MONGO_AUTH_SOURCE") or "admin", serverSelectionTimeoutMS=8000)
c.admin.command("ping")
# dropping a database does not drop its accounts: each by name (lookingglass_backup: deploy/create_backup_db_user.py)
for where, user in (("admin", "lookingglass_pipeline"), (db, "lookingglass_ro"), ("admin", "lookingglass_ro"), (db, "lookingglass_backup")):
    try:
        c[where].command("dropUser", user)
        print(f"  account {user} removed")
    except OperationFailure as e:
        if e.code != 11:          # 11 = no such user
            raise
# the pipeline's own role on the database (create_pipeline_db_user.py: lookingglass_pipeline_on_<db>, in admin)
try:
    c["admin"].command("dropRole", f"lookingglass_pipeline_on_{db}")
    print(f"  role lookingglass_pipeline_on_{db} removed")
except OperationFailure as e:
    if e.code != 31:              # 31 = no such role (an installation made before the role, or made without it)
        raise
existed = db in c.list_database_names()
c.drop_database(db)
print(f"  database '{db}' {'deleted' if existed else 'was not there'}")
EOF
    if [[ $KEEP_ADMIN = 1 ]]; then
      done_ "reports database, Looking Glass accounts and role deleted"
      skip "$ETC_LG kept: the administrator account of the MongoDB that stays"
    elif [[ $RM_MONGO = 1 ]]; then             # its administrator account goes in step 5, once MongoDB itself is gone
      done_ "reports database, Looking Glass accounts and role deleted"
    else
      do_ sudo rm -rf "$ETC_LG"
      done_ "reports database, Looking Glass accounts and role deleted; $ETC_LG removed"
    fi
  fi
else skip "kept ('$MONGO_DB')"; fi

# ------------------------------------------------------------------------------------------------ 5. MongoDB
say "${B}5. MongoDB${R}"
if [[ $RM_MONGO = 1 ]]; then
  do_ sudo systemctl disable --now mongod || true
  do_ sudo env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq 'mongodb-org*' 'mongodb-mongosh*' 'mongodb-database-tools' \
    || die "MongoDB's packages were NOT removed, or not all (see above). MongoDB is stopped; its administrator account ($ETC_LG) is kept. Once the reason is dealt with: ./uninstall.sh --remove-mongodb$([[ $RM_FILES = 0 ]] || echo " --remove-files")"
  do_ sudo rm -rf /etc/systemd/system/mongod.service.d/shadowserver.conf /var/lib/mongodb /var/log/mongodb \
    /etc/logrotate.d/looking-glass-mongod "$MONGOD_CONF" "$MONGOD_CONF.orig"
  if [[ $DRY = 1 ]]; then say "  would remove /etc/apt/sources.list.d/mongodb-org-*.list and /usr/share/keyrings/mongodb-server-*.gpg"
  else sudo bash -c 'rm -f /etc/apt/sources.list.d/mongodb-org-*.list /usr/share/keyrings/mongodb-server-*.gpg'; fi
  do_ sudo systemctl daemon-reload || true
  done_ "MongoDB removed"
  if [[ $RM_DB = 1 ]]; then
    do_ sudo rm -rf "$ETC_LG"
    done_ "$ETC_LG (its administrator account) removed"
  elif [[ -d "$ETC_LG" ]]; then skip "$ETC_LG kept (the MongoDB administrator account): sudo rm -r $(printf '%q' "$ETC_LG") removes it"; fi
else skip "kept"; fi

# ------------------------------------------------------------------------------------------------ 6. files
say "${B}6. Folder${R}"
left=""; if [[ ${#LEFT[@]} -gt 0 ]]; then printf -v left ' and %s' "${LEFT[@]}"; left="${left# and }"; fi
if [[ $RM_FILES = 1 && -n "$left" ]]; then
  skip "NOT deleted: $ROOT is kept while $left may still be there (step 1). Once that is removed: ./uninstall.sh --remove-files"
elif [[ $RM_FILES = 1 ]]; then
  case "$ROOT" in /|/home|/root|/usr|/etc|/var|/opt|"$HOME") die "refusing to delete $ROOT." ;; esac
  [[ -f "$ROOT/install.sh" ]] || die "$ROOT has no install.sh: it does not look like a Looking Glass folder, not deleted."
  cd /
  # files the hardened service or a root-run step may have left owned by root are removed with sudo
  do_ sudo rm -rf --one-file-system -- "$ROOT"
  done_ "$ROOT deleted"
else
  # what stays is open to no other account: a platform of its own account was let into the shared folder by an ACL
  if [[ $DRY = 0 && -d "$DB_DIR/shared" && -f "$DB_DIR/shared_files.py" ]]; then
    python3 -I -X "${LG_PYX:-pycache_prefix=/dev/null/looking-glass-no-pycache}" "$DB_DIR/shared_files.py" --close \
      || say "  $DB_DIR/shared stays as open as it was (see above)"
  fi
  skip "kept: $ROOT"
fi

say ""
if [[ $DRY = 1 ]]; then say "${B}Dry run finished:${R} nothing was changed."
elif [[ -n "$left" ]]; then
  say "${YEL}${B}Looking Glass is uninstalled, except $left$([[ $RM_FILES = 0 ]] || echo " and this folder") (see above).${R}"
  exit 1
else
  say "${GRN}${B}Looking Glass is uninstalled.${R}"
  if [[ $RM_FILES = 0 ]]; then say "To install again later: ./install.sh in $ROOT (it finds the kept settings and data)."; fi
fi
exit 0
