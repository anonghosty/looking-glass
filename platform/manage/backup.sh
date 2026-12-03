#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Back up Looking Glass, INCLUDING .env (credentials), accounts, sessions, settings and certificates in data/.
# The backup is ENCRYPTED to your public key (manage/backup_crypt.sh: an age recipient or a GnuPG public key, in
# backup_public_key beside .env or BACKUP_PUBLIC_KEY in .env); the private key stays with you, off this server. The archive is
# encrypted as it is written: no readable copy is ever on disk. Without a public key the backup is refused, unless you
# ask for an unencrypted one on purpose with --unencrypted (review of d82a436).
# The Python environments (.venv, .venvs/) are left out: recreate them with deploy/update_libraries.sh (only files that
# match requirements.lock). The local copy of the library files (~/looking-glass/libraries) is not backed up either.
# The checksum of the (encrypted) archive is signed with this installation's key (audit_checkpoint.py, namespace
# looking-glass-backup) and the backup is recorded in the audit log. The private signing key itself is left out: a
# restored installation makes a new one (recorded in the audit log); the public key stays in the archive and in the log.
# Run it as the service's own user (the owner of data/). Run manage/restore_check.sh on the archive to rehearse a restore.
# Usage: manage/backup.sh [--unencrypted] [destination folder]     (default: ~/backups)
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [ -f "$project/deploy/pycache.sh" ]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [ -n "${PYTHONPYCACHEPREFIX:-}" ] || export PYTHONDONTWRITEBYTECODE=1; fi
name="$(basename "$project")"
. "$project/manage/backup_crypt.sh"
plain=0
[ "${1:-}" = "--unencrypted" ] && { plain=1; shift; }
dest="${1:-$HOME/backups}"
# what the Task monitor shows of the backups (its web service cannot look at the backup folder: it sees nothing of the
# home): data/backup_status.json, written at the end of every backup, also one that did not finish: when, whether it
# went well, the archive and its size, where, and whether that place is on an encrypted volume (at_rest.py)
write_status() {  # OK|FAIL [ARCHIVE] [WHY]
  LG_ST_OK="$1" LG_ST_OUT="${2:-}" LG_ST_WHY="${3:-}" LG_ST_DEST="$dest" python3 -I -X "$LG_PYX" -c '
import json, os, sys, time
p = sys.argv[1]
sys.path.insert(0, p)
out, dest = os.environ.get("LG_ST_OUT", ""), os.environ.get("LG_ST_DEST", "")
try:
    import at_rest
    state, detail = at_rest.one(dest)
except Exception as e:
    state, detail = "unknown", f"not looked at ({type(e).__name__})"
st = {"at": int(time.time()), "ok": os.environ.get("LG_ST_OK") == "OK", "where": dest, "file": os.path.basename(out),
      "bytes": os.path.getsize(out) if out and os.path.isfile(out) else 0, "why": os.environ.get("LG_ST_WHY", "")[:300],
      "at_rest": {"state": state, "detail": detail}}
d = os.path.join(p, "data")
if not os.path.isdir(d) or os.path.islink(d):
    sys.exit(0)
# data/update/ (the update helper, which makes the backup before an update, may write only there); the Task monitor
# reads it and an older data/backup_status.json, the newer of the two
d = os.path.join(d, "update")
if not os.path.lexists(d):
    os.mkdir(d, 0o700)
if not os.path.isdir(d) or os.path.islink(d):
    sys.exit(0)
tmp = os.path.join(d, ".backup_status.json.%d.tmp" % os.getpid())
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(st, fh)
os.replace(tmp, os.path.join(d, "backup_status.json"))
' "$project" 2>/dev/null || echo "note: data/update/backup_status.json not written (the Task monitor shows the last one)" >&2
}
key="$(bc_pubkey "$project" || true)"
if [ "$plain" = 0 ] && [ -z "$key" ]; then
  cat >&2 <<EOF
NOT BACKED UP: no public key to encrypt the backup to.
A backup holds .env (the database passwords and API keys), the accounts, the sessions, the audit log and the TLS key,
so it is encrypted to a key whose private half you keep OFF this server. On your own computer:
  age:    age-keygen -o looking-glass-backup-key.txt       (keep this file safe: it opens the backups)
          age-keygen -y looking-glass-backup-key.txt  >  backup_public_key
  GnuPG:  gpg --export --armor you@example.org  >  backup_public_key
then copy backup_public_key to $project/backup_public_key (or set BACKUP_PUBLIC_KEY in .env) and run this again.
For an unencrypted backup anyway (not recommended): manage/backup.sh --unencrypted
EOF
  if old="$(bc_old_key "$project")"; then
    cat >&2 <<EOF
A key is in $old, a place backups no longer read their key from (the service can write data/).
Check it is your key, then move it: mv "$old" "$project/backup_public_key"
EOF
  fi
  write_status FAIL "" "no public key to encrypt the backup to"
  exit 3
fi
mkdir -p "$dest"
chmod 700 "$dest"
dest="$(cd "$dest" && pwd)"
stamp="$(date -u +%Y%m%d-%H%M%S)UTC"
# two backups in the same second: the second gets its own name (-2, -3...), never the first one's archive and checksum
# written over (2026-11-17: a check making two backups at once caught it)
n=1; base="$stamp"
while ls "$dest/$name-$stamp".tar.gz* >/dev/null 2>&1; do n=$((n + 1)); stamp="$base-$n"; done
py="$project/.venv/bin/python"; [ -x "$py" ] || py=python3
umask 077
# the archive, to FILE (or - for stdout). GNU tar's exit code 1 means "a file changed while it was read" (the running
# service appends to its audit log and sessions): the archive is complete, that file as it was at that moment. Said, and
# the backup goes on to its checksum and signature; any other failure stops it (audit 2026-11-27: exit 1 deleted the
# encrypted archive, and left the unencrypted one without its checksum and signature)
make_tar() {
  local rc=0 out="$1" errf changed
  # tar's messages are kept (only its messages, never file contents) to name the files it reported, then shown as they were
  errf="$(mktemp)"
  tar -C "$(dirname "$project")" --exclude="$name/.venv" --exclude="$name/.venvs" --exclude='__pycache__' \
      --exclude="$name/data/audit_signing/signing_key" --exclude="$name/data/audit_signing/.lock" -czf "$out" "$name" 2> "$errf" || rc=$?
  cat "$errf" >&2
  if [ "$rc" = 1 ]; then
    # GNU tar: "tar: FILE: file changed as we read it", "...: File shrank by N bytes; padding with zeros",
    # "...: File removed before we read it" (review 2026-11-28: name them, never only "a file")
    changed="$(sed -n -e 's/^tar: \(.*\): file changed as we read it$/\1/p' -e 's/^tar: \(.*\): File shrank by .*$/\1/p' \
                      -e 's/^tar: \(.*\): File removed before we read it$/\1/p' "$errf" | sort -u | paste -sd, - | sed 's/,/, /g')"
    rm -f "$errf"
    echo "note: a file changed while it was being read (the service was writing it): the backup may be incomplete for these files: ${changed:-(tar did not name them; see its messages above)}. The backup is kept." >&2
    return 0
  fi
  rm -f "$errf"
  return "$rc"
}
if [ "$plain" = 1 ]; then
  out="$dest/$name-$stamp.tar.gz"
  echo "WARNING: an UNENCRYPTED backup (--unencrypted): anyone who gets this file can read .env and the accounts." >&2
  make_tar "$out" || { rm -f "$out"; echo "NOT BACKED UP: the archive could not be made (see above)" >&2; write_status FAIL "" "the archive could not be made"; exit 3; }
else
  kind="$(bc_kind "$key")"
  out="$dest/$name-$stamp.tar.gz$(bc_ext "$kind")"
  make_tar - | bc_encrypt "$key" > "$out" || { rm -f "$out"; echo "NOT BACKED UP: the archive or its encryption failed (see above)" >&2; write_status FAIL "" "the archive or its encryption failed"; exit 3; }
  echo "encrypted ($kind) to the public key in $key"
fi
chmod 600 "$out"
(cd "$dest" && sha256sum "$(basename "$out")") > "$out.sha256"   # by name, so it checks wherever the two files are copied
chmod 600 "$out.sha256"
if sig="$("$py" "$project/audit_checkpoint.py" sign-file "$out.sha256" looking-glass-backup)"; then
  echo "checksum signed: $sig"
else
  echo "WARNING: the checksum is NOT signed (is openssh-client installed?); the backup itself is complete." >&2
fi
ls -l "$out" "$out.sha256" ${sig:+"$sig"}
write_status OK "$out"
if [ "$plain" = 1 ]; then
  echo "--- contents ---"
  tar -tzvf "$out"
else
  echo "contents: encrypted (manage/restore_check.sh --identity YOUR-PRIVATE-KEY $out lists and checks them)"
fi
