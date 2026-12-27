#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Keep the MongoDB administrator (root) account where neither the pipeline nor the platform can read it.
#
# The pipeline and the platform each sign in with their own limited account (create_pipeline_db_user.py,
# platform/deploy/create_readonly_db_user.py). The administrator account is only needed for administration:
# re-installs, backups and restores, new accounts. Kept in the project folder, it would be readable by the same Linux
# user the pipeline runs as, so code run through a hostile e-mail could take it. This script moves it to
#   /etc/looking-glass/mongo-admin.env    owner root, mode 600: readable only with sudo
# checks that sudo can read it back and that it signs in, then overwrites and removes the copy it came from.
#
#   ./store_mongo_admin.sh [FILE]     FILE: an .env holding the administrator account
#                                     (default env_backups/.env.before-pipeline-account, left by
#                                     create_pipeline_db_user.py)
#   ./store_mongo_admin.sh --check    does the stored account still sign in?
#   Show it again (the way back):     sudo cat /etc/looking-glass/mongo-admin.env
#
# Only the MONGO_ lines are stored (the account, where the database is, and its TLS settings); the password never
# appears on a command line. The sign-in check goes through db_connect.py: TLS when MONGO_TLS=1, and a MongoDB on another
# computer without TLS is refused unless MONGO_ALLOW_PLAINTEXT=1, as for the pipeline itself. It protects against a break-in to
# the programs, not against root: if the user running Looking Glass has passwordless sudo, it can read the file too.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
# the folder for compiled Python of a python -I run: this account's own, else nothing compiled is read or written
LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"
[[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1   # no compiled Python beside the code
DEST_DIR=/etc/looking-glass
DEST=$DEST_DIR/mongo-admin.env
PY=.venv/bin/python; [[ -x "$PY" ]] || PY=python3
SUDO=(sudo); [[ -t 0 ]] || SUDO=(sudo -n)          # never wait for a password when no one can type it

login_check() {   # reads KEY=VALUE lines on stdin; signs in with them and says which roles it has
  # through db_connect.py, like the pipeline and the platform (audit 2026-11-27: it signed in without TLS, so the
  # administrator password could cross the network unencrypted to a MongoDB on another computer)
  "$PY" -c '
import os, sys
sys.path.insert(0, ".")
import db_connect
from pymongo import MongoClient
e = {}
# Ponytail review, 2026-11-30: split at \n only, as the pipeline reads .env (was: splitlines(), which also split at
# U+2028, \x85 and others)
for raw in sys.stdin.read().split("\n"):
    if "=" in raw and not raw.lstrip().startswith("#"):
        k, v = raw.split("=", 1); v = v.strip()
        e[k.strip()] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "\x27\"" else v
try:
    where = db_connect.kwargs(lambda k: e.get(k) or None)
except db_connect.Refused as why:
    hint = ""
    if os.environ.get("LG_ADMIN_CHECK") == "1":         # --check: the stored account
        # an account stored before its TLS lines were kept with it (MONGO_TLS ...): stored again from a current .env
        # (the .env it was stored from was removed then: how to make one again from the stored file)
        hint = ("\nThe stored account may date from before the TLS settings (MONGO_TLS ...) were stored with it. To "
                "store it again with them, in this folder:\n"
                "  (umask 077; sudo cat /etc/looking-glass/mongo-admin.env > admin.env)\n"
                "  grep -E ^MONGO_TLS .env >> admin.env      (the current TLS lines; MONGO_ALLOW_PLAINTEXT too if "
                "you use it)\n"
                "  ./store_mongo_admin.sh admin.env           (checks the sign-in, stores it, then removes admin.env)")
    sys.exit(f"Not signed in: {why}{hint}")
c = MongoClient(**where, username=e["MONGO_USER"], password=e["MONGO_PASSWORD"],
                authSource=e.get("MONGO_AUTH_SOURCE") or "admin", serverSelectionTimeoutMS=8000)
roles = sorted(r["role"] + "@" + r["db"] for r in c.admin.command("connectionStatus")["authInfo"]["authenticatedUserRoles"])
print(e["MONGO_USER"], "signs in:", ", ".join(roles) or "no roles")
'
}

if [[ "${1:-}" = --check ]]; then
  "${SUDO[@]}" cat "$DEST" | LG_ADMIN_CHECK=1 login_check
  exit
fi

# copies of .env (they can hold the administrator account) live in env_backups/ (folder 700, files 600), which the web
# service's unit hides from it; one an earlier release left beside .env is moved there first, never deleted
# (env_backups.py beside this script: the one writer of a copy of a secret, shared with the platform's deploy/)
# in the platform's folder too, once shared_files.py says that nobody but root and this account can change it: nothing is written in
# another (the end of this script names the command that its own account runs there)
folders=(.); left=""; said=0
plat=$(python3 -I -X "$LG_PYX" shared_files.py --copies 2>&1) || said=$?
if [[ ( "$said" = 0 || "$said" = 7 ) && "$plat" = /*/app.py && "$plat" != *$'\n'* && -f "$plat" ]]; then
  if [[ "$said" = 0 ]]; then folders+=("${plat%/app.py}"); else left="${plat%/app.py}"; fi
  plat="it is not the platform of this pipeline"
fi
for d in ../platform ../threatmap; do
  [[ ! -d "$d" || "$d" -ef "${left:-${folders[-1]}}" ]] || echo "WARNING: $d is left as it is (${plat##*$'\n'}): a copy of .env there may hold the administrator password."
done
[[ -z "$left" ]] || echo "WARNING: $left is left as it is (another account can change it): a copy of .env there may hold the administrator password."
python3 -I -X "$LG_PYX" ./env_backups.py "${folders[@]}" || echo "WARNING: copies of .env beside it were not moved into env_backups/."
SRC=${1:-env_backups/.env.before-pipeline-account}
[[ -f "$SRC" ]] || { echo "No $SRC here: nothing to store."; exit 1; }
# a MONGO_ line as a .env holds it: KEY=value, with spaces around "=" and an "export " in front allowed (as
# python-dotenv reads it); MX: the start of such a line, for grep -E and sed -E
MX='^[[:space:]]*(export[[:space:]]+)?'
user=$(grep -E "${MX}MONGO_USER[[:space:]]*=" "$SRC" | tail -n1 | cut -d= -f2- | tr -d '[:space:]"'"'" || true)
case "$user" in
  ""|lookingglass_pipeline|lookingglass_ro) echo "$SRC does not hold an administrator account (MONGO_USER=${user:-empty}): nothing stored."; exit 1 ;;
esac
"${SUDO[@]}" true 2>/dev/null || { echo "sudo is not available here: $SRC is kept as it is (mode 600)."; exit 1; }

tmp=$(umask 077; mktemp)
trap 'shred -u "$tmp" 2>/dev/null || rm -f "$tmp"' EXIT
{ echo "# MongoDB administrator account of Looking Glass ($(date -u +%F)). Keep it here or in a password manager."
  # where the database is and how it is reached (TLS and its files) are kept with the account, so --check signs in the
  # same way later
  grep -E "${MX}MONGO_(HOST|PORT|USER|PASSWORD|AUTH_SOURCE|TLS|TLS_CA_FILE|TLS_CERT_KEY_FILE|ALLOW_PLAINTEXT)[[:space:]]*=" "$SRC" | sed -E 's/^[[:space:]]*export[[:space:]]+//'; } > "$tmp"
login_check < "$tmp" >/dev/null || { echo "The account in $SRC does not sign in: nothing stored, $SRC kept."; exit 1; }

"${SUDO[@]}" install -d -m 700 -o root -g root "$DEST_DIR"
"${SUDO[@]}" install -m 600 -o root -g root "$tmp" "$DEST"
if ! "${SUDO[@]}" cat "$DEST" | cmp -s - "$tmp"; then echo "PROBLEM: $DEST does not read back as written: $SRC kept."; exit 1; fi
echo "Stored in $DEST (root, mode 600): $("${SUDO[@]}" cat "$DEST" | login_check)"
shred -u "$SRC" 2>/dev/null || rm -f "$SRC"
echo "Removed $SRC. To see the administrator account again: sudo cat $DEST"
# Older backups of .env made by the installer and the scripts (env_backups/.env.before-*) can hold the same password: it is
# blanked there (the rest of each backup stays), and in an old copy the move above had to leave in data/ (.env.before-*), in the
# folders looked at above; only that name, nowhere wider, never through a link (env_backups.py)
python3 -I -X "$LG_PYX" ./env_backups.py --blank "$user" "${folders[@]}" --moved || echo "WARNING: the copies of .env here were not looked at: they may hold the administrator password."
if [[ -n "$left" ]]; then
  echo "WARNING: old copies of .env in $left may still hold the administrator password until you run, as that folder's account:"
  printf '  sudo -u %q python3 -I -X pycache_prefix=/dev/null/looking-glass-no-pycache %q --blank %q %q\n' "$(stat -c %U "$left")" "$left/deploy/env_backups.py" "$user" "$left"
fi
