#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Evidence after a break-in: a second computer keeps a copy of what happens here, and the encrypted backups
# (evidence_send.py; docs/OPERATIONS.md, "A second computer"). Off until you set it up; the second computer runs deploy/lg_keep.py.
#
#   sudo deploy/evidence_feed.sh key        make the key; prints the line for the second computer
#   sudo deploy/evidence_feed.sh install    asks for the second computer's line, opens the logs to the sender's account, starts it
#   deploy/evidence_feed.sh status          is it running, and what the second computer last said (without sudo)
#   sudo deploy/evidence_feed.sh remove     stop it, close the logs again, delete the key and the account
set -euo pipefail
project="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
base="$(sed -n 's/^LG_SERVICE=//p' "$project/.env" 2>/dev/null | tail -1 | tr -d '"'"'"' \r' || true)"; base="${base:-looking-glass}"; name="$base-evidence"
unit_dir=/etc/systemd/system run=/run etc=/etc/looking-glass-evidence who=lg-evidence caddy=/var/log/looking-glass-caddy
user="$(stat -c %U "$project")"
as_user=(sudo -u "$user")
die() { echo "STOP: $*" >&2; exit 1; }

# what the sender left in its folder, in words of this script. Both files are the sender's account's, and whoever asks may be root: no link is
# followed, little is read, and only what is known is shown. With "ok_at": the time of the last answer alone
last_said() {  # FOLDER WHO-ASKS [ok_at]
  python3 -I -X pycache_prefix=/dev/null/looking-glass-no-pycache - "$@" <<'SAID'
import json, os, re, sys
folder, me = sys.argv[1:3]
REASONS = {"walls": "the sender's unit can open what must be closed to it", "log": "the audit log became shorter while it was read",
           "seal": "entries could not be encrypted to the backup key", "newkey": "this system's age cannot seal to the backup key, a post-quantum key of age. Looking Glass does not support these yet: make one of the older kind",
           "salt": "the salt for the account codes is not whole: set up again",
           "broke": "the connection broke off", "silent": "the second computer does not answer", "closed": "the second computer closed the connection or cannot be reached",
           "speaks": "the second computer does not speak as expected, or has another version", "refuses": "the second computer refuses what is sent",
           "system": "a file or a program on this server could not be used"}
REFUSED = {"link": "a symbolic link in the code", "second name": "a code file with a second name", "special file": "an entry that is neither a file nor a folder",
           "foreign module": "a module that the release does not ship", "closed folder": "a folder that the sender's account cannot look into",
           "closed list": "a list of the release that the sender's account cannot read", "closed file": "a file that the sender's account cannot read",
           "not finished": "the check could not finish"}


def small(name):
    path = os.path.join(folder, name)
    try:
        when = os.lstat(path).st_mtime
    except OSError:
        return 0, None
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), encoding="utf-8") as f:
            what = json.loads(f.read(4096))
    except (OSError, ValueError, RecursionError):
        what = {}
    return when, what if isinstance(what, dict) else {}


when, said = small("status.json")
known = {k: v for k, v in (said or {}).items() if k in ("at", "ok_at", "agrees", "full") and (v is None or isinstance(v, (int, float)) and 0 <= v < 1e12)}
if sys.argv[3:]:
    print(int(known.get("ok_at") or 0))
    sys.exit()
if said is None:
    print("The second computer has not said anything yet.")
elif not known:
    print(f"What the second computer last said cannot be read by {me}: {folder}/status.json")
else:
    print("What the second computer last said:", json.dumps(known))
why = (said or {}).get("why")
if isinstance(why, str) and why:
    print("Nothing is sent now: " + (f"{REASONS[why]}." if why in REASONS else "for a reason that is not known here."), "The journal has it in full.")
then, no = small("start_check.json")
if no is not None and then > when:
    kind, place = (x if isinstance(x, str) else "" for x in (no.get("kind"), no.get("path")))
    short = place[:80] + ("..." if place[80:] else "")
    where = f" ({short})" if re.fullmatch(r"(?!.*\.\.)[A-Za-z0-9_.][A-Za-z0-9_./-]{0,199}", place) else ""
    print("The check of the code folder refused its last start" + (f": {REFUSED[kind]}{where}." if kind in REFUSED else "."), "The journal says why.")
SAID
}

case "${1:-}" in
  key|install|status|remove) ;;
  *) sed -n '7,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
if [[ "$1" = status ]]; then      # reads only, as whoever asks: after a break-in nobody should start a file of this folder as root
  [[ "$name" =~ ^[A-Za-z0-9_.@-]+$ ]] || die "LG_SERVICE in .env is no name of a service."
  [[ -r "$project/.env" ]] || echo "note: .env cannot be read by $(id -un), so the usual name is taken: $name"
  if [[ ! -f "$unit_dir/$name.service" ]]; then echo "$name.service is not installed: docs/OPERATIONS.md, 'A second computer'"; exit 0; fi
  echo "The sender: $(systemctl is-active "$name.service" 2>/dev/null || true)"
  last_said "$run/$name" "$(id -un)"
  echo "Its own words: sudo journalctl -u $name.service -n 20"
  exit 0
fi
[[ "$(id -u)" = 0 ]] || die "start it with sudo"
# shellcheck source=/dev/null
. "$project/deploy/pycache.sh"
[[ "$user" != root ]] || die "the platform folder belongs to root: install Looking Glass as its own user first."
"${as_user[@]}" python3 -I -X "$LG_PYX_OTHER" "$project/deploy/service_unit.py" name-check --name "$base" || exit 2
# one feed on a server: another installation's is left alone
if [[ -e "$etc/folder" ]] && [[ "$(cat "$etc/folder")" != "$project" ]]; then die "$etc belongs to the installation in $(cat "$etc/folder")."; fi

backup_folder() {
  "${as_user[@]}" python3 -I -X "$LG_PYX_OTHER" -c 'import sys; sys.path.insert(0, sys.argv[1] + "/deploy"); import service_unit as s
try: print(s.backup_dir(sys.argv[1], sys.argv[2]))
except ValueError as e: sys.exit(f"refused: {e}")' "$project" "$user"
}
# open|close: the audit log, its archives and the backups for the sender's group, or for their owner alone again. Group and mode go
# through the opened file: a link or a second name put there by the web service's account is never followed
rights() {  # open|close BACKUP-FOLDER (empty: none yet)
  python3 -I -X "$LG_PYX_OTHER" - "$1" "$project" "$2" "$user" "$who" <<'PY'
import grp, os, pwd, re, stat, sys
do, project, backups, user, who = sys.argv[1:]
owner, opening = pwd.getpwnam(user), do == "open"
gid = grp.getgrnam(who).gr_gid if opening else owner.pw_gid


def give(name, mode, folder=False, at=None):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if folder else 0), dir_fd=at)
    except FileNotFoundError:
        return None
    st = os.fstat(fd)
    if st.st_uid != owner.pw_uid or not (folder or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1)):
        sys.exit(f"STOP: {name} is not a plain file or folder of {user}")
    os.fchown(fd, -1, gid)
    os.fchmod(fd, mode)
    return fd


def inside(fd, shape):
    for name in os.listdir(fd) if fd is not None else ():
        if re.fullmatch(shape, name) and (one := give(name, 0o640 if opening else 0o600, at=fd)) is not None:
            os.close(one)


top = give(os.path.join(project, "data"), 0o2700 if opening else 0o700, True)      # still its owner's alone; what is made in it takes the group
if top is None:
    sys.exit("STOP: there is no data folder")
inside(top, r"audit\.log")
inside(give("audit_archive", 0o2750 if opening else 0o700, True, top), r"audit-.*\.log\.gz")
if backups:
    inside(give(backups, 0o2750 if opening else 0o700, True), r".*\.(age|gpg)(\.sha256)?")
PY
}
web_log() {  # open|close: Caddy's log. Its group is the web service's, so the sender gets a line of its own in the access list
  [[ -d "$caddy" ]] && [[ ! -L "$caddy" ]] || return 0
  if [[ "$1" = open ]]; then
    setfacl -m "g:$who:rx,d:u::rw,d:g::r,d:g:$who:r,d:o::-" "$caddy"
    find "$caddy" -maxdepth 1 -type f -links 1 -name '*.log' -exec setfacl -m "g:$who:r" -- {} +
  elif command -v setfacl >/dev/null && getent group "$who" >/dev/null; then
    setfacl -x "g:$who" "$caddy"
    setfacl -k "$caddy"
    find "$caddy" -maxdepth 1 -type f -links 1 -name '*.log' -exec setfacl -x "g:$who" -- {} +
  fi
}
note() {
  "${as_user[@]}" "$project/.venv/bin/python" -I -X "$LG_PYX_OTHER" "$project/evidence_send.py" note "$@" \
    || echo "note: this is not in the audit log (its queue could not be written)"
}
settings() {  # NAME PORT HOST-KEY: root's files, the one place that says where the copy goes
  cat > "$etc/ssh_config" <<EOF
Host keeper
  HostName $1
  Port $2
  User lg-keep
  HostKeyAlias lg-keeper
  UserKnownHostsFile $etc/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  HostKeyAlgorithms ssh-ed25519
  UpdateHostKeys no
  BatchMode yes
  IdentitiesOnly yes
  IdentityAgent none
  PreferredAuthentications publickey
  ClearAllForwardings yes
  ControlPath none
  RequestTTY no
  ConnectTimeout 20
  ServerAliveInterval 30
  ServerAliveCountMax 4
  LogLevel ERROR
EOF
  printf 'lg-keeper %s\n' "$3" > "$etc/known_hosts"
}

case "$1" in
  key)
    command -v ssh-keygen >/dev/null || die "ssh-keygen is missing: sudo apt install openssh-client"
    if ! getent passwd "$who" >/dev/null; then
      useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$who"
    fi
    install -d -m 750 -o root -g "$who" "$etc"
    printf '%s\n' "$project" > "$etc/folder"
    [[ -s "$etc/key" ]] || (umask 077; ssh-keygen -q -t ed25519 -N '' -C '' -f "$etc/key")
    [[ -s "$etc/salt" ]] || (umask 077; head -c 32 /dev/urandom > "$etc/salt")
    chown "root:$who" "$etc/salt"; chmod 640 "$etc/salt"
    echo "The line for the second computer (sudo python3 -B lg_keep.py setup asks for it):"
    echo; echo "lg-evidence v1 $(cut -d' ' -f1,2 "$etc/key.pub")"; echo
    ;;
  install)
    [[ -s "$etc/key" ]] || die "first: sudo deploy/evidence_feed.sh key"
    command -v setfacl >/dev/null || [[ ! -d "$caddy" ]] || die "setfacl is missing: sudo apt install acl"
    [[ -f "$project/data/audit.log" ]] || die "there is no audit log yet: start Looking Glass and sign in once."
    # shellcheck disable=SC2016  # expanded by the inner bash, as the installation's user
    pub="$("${as_user[@]}" bash -c '. "$1/manage/backup_crypt.sh"; bc_pubkey "$1"' _ "$project" || true)"
    [[ -n "$pub" ]] || die "no public backup key: entries and backups go to the second computer only encrypted. docs/OPERATIONS.md, 'Making the backup key'."
    # shellcheck disable=SC2016  # expanded by the inner bash, as the installation's user
    why="$("${as_user[@]}" bash -c '. "$1/manage/backup_crypt.sh"; bc_refused "$2" new' _ "$project" "$pub")" || die "the backup key could not be looked at: $pub"
    [[ -z "$why" ]] || die "$why. docs/OPERATIONS.md, 'Making the backup key'."
    dir="$(backup_folder)" || die "BACKUP_DIR in .env is refused (above)."
    [[ -d "$dir" ]] || dir=""
    # the sender's account must be able to read the code
    shut="$(find "$project"/*.py "$project"/deploy/*.py "$project/manage/backup_crypt.sh" "$project/.venv/" ! -type l ! -perm -o=r -print -quit)"
    [[ -z "$shut" ]] || die "the sender's account cannot read $shut. As $user: chmod o+r (a folder: o+rx) that one and others like it, then again."
    if [[ -s "$etc/known_hosts" ]]; then echo "Set up before: press only Enter to keep the same second computer."; fi
    read -r -p "The second computer's line (lg-keep v1 ...): " line || true
    if [[ -n "$line" ]] || [[ ! -s "$etc/known_hosts" ]]; then
      [[ "$line" =~ ^lg-keep\ v1\ ([A-Za-z0-9][A-Za-z0-9.:-]{0,252})\ ([0-9]{1,5})\ (ssh-ed25519\ [A-Za-z0-9+/]{60,100}={0,2})$ ]] \
        || die "that is not the line that lg_keep.py setup prints."
      settings "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    fi
    "${as_user[@]}" cat "$pub" > "$etc/backup_public_key"
    chown "root:$who" "$etc"/{ssh_config,known_hosts,backup_public_key}; chmod 640 "$etc"/{ssh_config,known_hosts,backup_public_key}
    systemctl stop "$name.service" 2>/dev/null || true
    "${as_user[@]}" mkdir -p "$project/data/audit_archive"
    rights open "$dir"
    web_log open
    "${as_user[@]}" python3 -I -X "$LG_PYX_OTHER" "$project/deploy/service_unit.py" render-unit --kind evidence --part service --user "$user" \
      --project "$project" --name "$name" --out "$project/deploy/$name.service"
    install -m 644 "$project/deploy/$name.service" "$unit_dir/$name.service"
    systemctl daemon-reload
    started="$(date +%s)"
    systemctl enable --now "$name.service"
    note set "$(sed -n 's/^  HostName //p' "$etc/ssh_config")"
    for _ in $(seq 60); do
      ok_at="$(last_said "$run/$name" root ok_at)"
      if [ "${ok_at:-0}" -ge "$started" ]; then
        echo "The second computer has it: the audit log is copied, and from now on what is new, a few seconds later."
        [[ -n "$dir" ]] || echo "There are no backups here yet: set up the daily backup (sudo deploy/backup_timer.sh install), then run this again."
        exit 0
      fi
      sleep 2
    done
    echo "Installed, but the second computer has not answered within two minutes."
    last_said "$run/$name" root
    echo "Its own words: journalctl -u $name.service -n 20"
    exit 6
    ;;
  remove)
    systemctl disable --now "$name.service" 2>/dev/null || true
    rm -f -- "${unit_dir:?}/${name:?}.service"
    systemctl daemon-reload
    dir="$(backup_folder)" || dir=""
    [[ -d "$dir" ]] || dir=""
    rights close "$dir"
    web_log close
    for f in key key.pub salt ssh_config known_hosts backup_public_key folder; do rm -f -- "${etc:?}/${f:?}"; done
    [[ ! -d "$etc" ]] || rmdir -- "$etc"
    if getent passwd "$who" >/dev/null; then userdel "$who"; fi
    note removed
    echo "Removed. What the second computer holds stays there. It reports the silence until you stop it: sudo systemctl disable --now lg-keep-watch.timer"
    ;;
esac
