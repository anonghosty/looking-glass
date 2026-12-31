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
# Of LG Activity three files are left out: the attack stories with their cases (activity_cases.json), the traces of linked hosts
# (activity_groups.json: a backup would keep them past their 180 days), and what external sources were asked and answered
# (outside_sources.json); the switches of those sources are in the archive.
# Run it as the service's own user (the owner of data/); root is refused. Run manage/restore_check.sh to rehearse a restore.
# --with-db (the daily timer, deploy/backup_timer.sh): also the report database, streamed from mongodump into the same
# encryption (backup_db.py; never a plain dump on disk), with its own status. --with-pipeline (the daily timer): also
# the pipeline's settings, keys and mail record (backup_pipeline.py), as an archive of its own. --prune (the daily timer
# only): after a backup that went well, older archives of the same kind are pruned (backup_files.py: BACKUP_KEEP,
# BACKUP_KEEP_DAYS); without it nothing is ever deleted (a run by hand, your own cron line, the update's backup).
# The folder is never /, the home itself or a dot-folder in it, the platform's folder (but its backups/), inside it, or
# above it: writable for the daily unit, such a folder would undo its sandbox or put each archive into the next.
# Usage: manage/backup.sh [--unencrypted] [--with-db] [--with-pipeline] [--prune] [destination folder]   (default: BACKUP_DIR in .env, else ~/backups)
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$(id -u)" = 0 ]]; then
  echo "NOT BACKED UP: refused as root. Run it as $(stat -c %U "$project/data" 2>/dev/null || echo "the owner of data/"): sudo -u $(stat -c %U "$project/data" 2>/dev/null || echo USER) $0 $*" >&2
  exit 2
fi
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
name="$(basename "$project")"
. "$project/manage/backup_crypt.sh"
plain=0; with_db=0; with_pipeline=0; do_prune=0
while :; do
  case "${1:-}" in --unencrypted) plain=1; shift ;; --with-db) with_db=1; shift ;;
    --with-pipeline) with_pipeline=1; shift ;; --prune) do_prune=1; shift ;; *) break ;; esac
done
dest="$(bc_dir "$project" "${1:-}")"
case "$dest" in /*) ;; *) [[ -n "${1:-}" ]] || { echo "NOT BACKED UP: BACKUP_DIR in .env must be a full path, not $dest" >&2; exit 2; } ;; esac
# the folder's place, links resolved (deploy/service_unit.py backup_dir_refusal: the same rule for the unit file)
bk_dest_refusal() {  # FOLDER -> why it is refused, or nothing
  local d p h
  d="$(realpath -m -- "$1")"; p="$(realpath -m -- "$project")"
  h="${HOME:-}"; [[ -n "$h" ]] || h="$(getent passwd "$(id -un)" 2>/dev/null | cut -d: -f6 || true)"
  h="$(realpath -m -- "${h:-/nonexistent-home}")"
  if [[ "$d" = / ]]; then echo "the root folder"
  elif [[ "$d" = "$h" ]]; then echo "the home folder itself"
  else case "$d/" in
    "$p"/backups/*) ;;                                         # also when the platform is in a dot-folder
    "$h"/.*) echo "a dot-folder of the home ($h)" ;;
    "$p"/*) echo "the platform's folder or a folder in it (only its backups/ is left out of the archive)" ;;
    *) case "$p/" in "$d"/*) echo "a folder above the platform's folder" ;; esac ;;
  esac; fi
}
why="$(bk_dest_refusal "$dest")"
[[ -z "$why" ]] || { echo "NOT BACKED UP: $dest is refused as the backup folder: $why. Choose another (BACKUP_DIR in .env)." >&2; exit 2; }
# what the Task monitor shows of the backups (its web service cannot look at the backup folder: it sees nothing of the
# home): data/update/backup_status.json (the database's: db_backup_status.json, the pipeline's:
# pipeline_backup_status.json), written at the end of every backup,
# also one that did not finish: when, whether it went well, the last good one, the archive and its size, where, and
# whether that place is on an encrypted volume (at_rest.py)
write_status() {  # OK|FAIL|NOTSET [ARCHIVE] [WHY] [STATUS FILE NAME] [SIGNED: 1|0]
  LG_ST_OK="$1" LG_ST_OUT="${2:-}" LG_ST_WHY="${3:-}" LG_ST_DEST="$dest" LG_ST_FILE="${4:-backup_status.json}" LG_ST_SIGNED="${5:-}" python3 -I -X "$LG_PYX" -c '
import json, os, sys, time
p = sys.argv[1]
sys.path.insert(0, p)
out, dest = os.environ.get("LG_ST_OUT", ""), os.environ.get("LG_ST_DEST", "")
try:
    import at_rest
    state, detail = at_rest.one(dest)
except Exception as e:
    state, detail = "unknown", f"not looked at ({type(e).__name__})"
kind = os.environ.get("LG_ST_OK")
st = {"at": int(time.time()), "ok": kind == "OK", "state": {"OK": "ok", "NOTSET": "not set up"}.get(kind, "failed"),
      "where": dest, "file": os.path.basename(out),
      "bytes": os.path.getsize(out) if out and os.path.isfile(out) else 0, "why": os.environ.get("LG_ST_WHY", "")[:300],
      "at_rest": {"state": state, "detail": detail}}
if kind == "OK":                         # is its checksum signed? (an unsigned one is complete, but the bell says so)
    st["signed"] = os.environ.get("LG_ST_SIGNED") == "1"
name = os.environ.get("LG_ST_FILE", "backup_status.json")
if name not in ("backup_status.json", "db_backup_status.json", "pipeline_backup_status.json"):
    sys.exit(0)
try:                                     # the last good backup, carried over a failed run
    with open(os.path.join(p, "data", "update", name), encoding="utf-8") as fh:
        prev = json.load(fh)
    last_ok = prev.get("at") if prev.get("ok") else prev.get("last_ok")
except (OSError, ValueError, AttributeError):
    last_ok = None
st["last_ok"] = st["at"] if st["ok"] else (last_ok if isinstance(last_ok, int) else None)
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
tmp = os.path.join(d, ".%s.%d.tmp" % (name, os.getpid()))
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(st, fh)
os.replace(tmp, os.path.join(d, name))
' "$project" 2>/dev/null || echo "note: data/update/${4:-backup_status.json} not written (the Task monitor shows the last one)" >&2
}
# after a backup that went well, with --prune only (the daily unit): the older archives of that kind (backup_files.py),
# each one named
prune() {  # platform|db|pipeline
  [[ "$do_prune" = 1 ]] || return 0
  python3 -I -X "$LG_PYX" "$project/backup_files.py" prune "$dest" "$name" "$1" "$(bk_env "$project" BACKUP_KEEP)" "$(bk_env "$project" BACKUP_KEEP_DAYS)" \
    || echo "note: older backups not pruned (see above)" >&2
}
# how the dump and the pipeline's archive end, each in its own subshell ($out, $st and fail are theirs)
seal() {  # WHAT (dump or archive) KIND (db or pipeline) LABEL NOT-TAKEN
  local signed=0
  chmod "$mode" "$out.part" && mv -f -- "$out.part" "$out" || fail "the finished $1 could not be put in place ($out)"
  (cd "$dest" && sha256sum "$(basename "$out")") > "$out.sha256" && chmod "$mode" "$out.sha256" \
    || { rm -f -- "$out" "$out.sha256"; fail "its checksum could not be written (the $1 is removed)"; }
  if "$py" "$project/audit_checkpoint.py" sign-file "$out.sha256" looking-glass-backup >/dev/null; then signed=1
  else echo "WARNING: the checksum of the $3 is NOT signed" >&2; fi
  echo "$3: $out"
  write_status OK "$out" "$4" "$st" "$signed"
  prune "$2"
}
# --with-db: the report database, mongodump streamed into the encryption; its own status (db_backup_status.json) and
# its own result: it never changes the platform backup's. Settings from backup_db.py, the password only in a mode 600
# --config file in a private folder. In a subshell of its own (as bc_decrypt): the folder and a partial dump
# (<archive>.part, renamed to its name only when mongodump and the encryption both ended well) go on every way out,
# also when the run is stopped (systemctl stop, the unit's time limit, Ctrl-C). Each step's failure is its own FAIL
# (the caller's || turns errexit off in here).
db_backup() (
  st=db_backup_status.json; cfgdir=""; out=""
  trap 'if [ -n "$cfgdir" ]; then rm -rf -- "$cfgdir"; fi; if [ -n "$out" ]; then rm -f -- "$out.part"; fi' EXIT
  # stopped (the unit's time limit, systemctl stop, Ctrl-C): a failed status the bell names, then the EXIT clean-up
  trap 'write_status FAIL "" "backup stopped: timeout (a signal: the time limit or a stop)" "$st"; exit 130' INT TERM HUP
  fail() { echo "DATABASE NOT BACKED UP: $1" >&2; write_status FAIL "" "$1" "$st"; exit 1; }
  if [[ "$plain" = 1 ]]; then write_status FAIL "" "the report database is never dumped unencrypted (--unencrypted)" "$st"; exit 1; fi
  if [[ -z "$key" ]]; then write_status FAIL "" "no public key to encrypt the database dump to" "$st"; exit 1; fi
  [[ -z "$refused" ]] || fail "$refused"
  command -v mongodump >/dev/null || fail "mongodump is not installed (sudo apt install mongodb-database-tools)"
  cfgdir="$(mktemp -d)" && chmod 700 "$cfgdir" || fail "no private temporary folder for its settings (mktemp)"
  rc=0; db="$(python3 -I -X "$LG_PYX" "$project/backup_db.py" config "$project" "$cfgdir/mongodump.yaml")" || rc=$?
  if [[ "$rc" = 4 ]]; then
    echo "note: the report database is not backed up: its backup account is not set up (deploy/create_backup_db_user.py)" >&2
    write_status NOTSET "" "its backup account is not set up (deploy/create_backup_db_user.py)" "$st"; exit 0
  elif [[ "$rc" != 0 ]]; then
    fail "the database settings in .env were refused (above)"
  fi
  out="$dest/$name-db-$stamp.archive.gz$(bc_ext "$kind")"
  set +e
  mongodump --config="$cfgdir/mongodump.yaml" --db="$db" --archive --gzip --quiet | bc_encrypt "$key" > "$out.part"
  s=("${PIPESTATUS[@]}")
  rm -rf -- "$cfgdir"; cfgdir=""
  [[ "${s[1]}" != 4 ]] || fail "$BC_PQ_REFUSED"
  if [[ "${s[0]}" != 0 ]] || [[ "${s[1]}" != 0 ]]; then
    fail "mongodump exit ${s[0]}, encryption exit ${s[1]}; the partial file is removed"
  fi
  seal dump db "report database" ""
)
# --with-pipeline: the named files of the pipeline (backup_pipeline.py), packed straight into the encryption, never
# unencrypted; its own status and result, as the dump's. Without a pipeline nothing is made and nothing said
pipeline_backup() (
  st=pipeline_backup_status.json; out=""
  trap 'if [ -n "$out" ]; then rm -f -- "$out.part"; fi' EXIT
  trap 'write_status FAIL "" "backup stopped: timeout (a signal: the time limit or a stop)" "$st"; exit 130' INT TERM HUP
  fail() { echo "PIPELINE NOT BACKED UP: $1" >&2; write_status FAIL "" "$1" "$st"; exit 1; }
  rc=0; why="$(python3 -I -X "$LG_PYX" "$project/backup_pipeline.py" look "$project" 2>&1)" || rc=$?
  if [[ "$rc" = 5 ]]; then exit 0
  elif [[ "$rc" = 4 ]]; then
    echo "note: the pipeline's settings are not backed up: $why" >&2
    write_status NOTSET "" "$why" "$st"; exit 0
  elif [[ "$rc" != 0 ]]; then fail "${why:-its files could not be looked at}"; fi
  [[ "$plain" = 0 ]] || fail "the pipeline's settings are never saved unencrypted (--unencrypted)"
  [[ -n "$key" ]] || fail "no public key to encrypt the pipeline's settings to"
  [[ -z "$refused" ]] || fail "$refused"
  out="$dest/$name-pipeline-$stamp.tar.gz$(bc_ext "$kind")"
  set +e
  python3 -I -X "$LG_PYX" "$project/backup_pipeline.py" pack "$project" 2> "$bk_tmp/left" | bc_encrypt "$key" > "$out.part"
  s=("${PIPESTATUS[@]}")
  cat "$bk_tmp/left" >&2
  [[ "${s[1]}" != 4 ]] || fail "$BC_PQ_REFUSED"
  if [[ "${s[0]}" != 0 ]] || [[ "${s[1]}" != 0 ]]; then
    fail "packing exit ${s[0]}, encryption exit ${s[1]}: $(tail -n 1 "$bk_tmp/left"); the partial file is removed"
  fi
  seal archive pipeline "pipeline settings" "$(paste -sd ';' "$bk_tmp/left")"
)
# the two further archives: neither changes the platform's result. 5: the pipeline's failed, 4: the dump did (or both)
others() {
  local rc=0
  [[ "$with_pipeline" = 0 ]] || pipeline_backup || rc=5
  [[ "$with_db" = 0 ]] || db_backup || rc=4
  return "$rc"
}
key="$(bc_pubkey "$project" || true)"; refused=""
if [[ "$plain" = 0 ]] && [[ -z "$key" ]]; then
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
  others || true
  exit 3
fi
# a private key in the public one's place: said before anything is written, and no other key or open copy instead
[[ "$plain" = 1 ]] || refused="$(bc_refused "$key")"
if [[ -n "$refused" ]]; then
  echo "NOT BACKED UP: $refused. The key is in $key; docs/OPERATIONS.md, Making the backup key." >&2
  write_status FAIL "" "$refused"
  others || true
  exit 3
fi
mkdir -p "$dest"
# the set-group bit is the evidence feed's (deploy/evidence_feed.sh): its account may read the encrypted backups, nothing unencrypted
mode=600
if [[ -g "$dest" ]] && [[ "$plain" = 0 ]]; then mode=640; elif [[ ! -g "$dest" ]]; then chmod 700 "$dest"; fi
dest="$(cd "$dest" && pwd)"
stamp="$(date -u +%Y%m%d-%H%M%S)UTC"
# two backups in the same second: the second gets its own name (-2, -3...), never the first one's archive and checksum
# written over (2026-11-17: a check making two backups at once caught it)
n=1; base="$stamp"
while ls "$dest/$name-$stamp".tar.gz* >/dev/null 2>&1; do n=$((n + 1)); stamp="$base-$n"; done
py="$project/.venv/bin/python"; [[ -x "$py" ]] || py=python3
umask 077
# an archive is written as <name>.part and renamed when whole: one cut short by a stop (systemctl stop, the unit's time
# limit, Ctrl-C) is removed, never left under an archive's name (db_backup does the same in its own subshell)
# Every temporary file of the run (tar's messages, the encryption's copy of the key, the dump's --config folder) goes
# in one private folder, removed on every way out: a stop leaves nothing in /tmp either
part=""
bk_tmp="$(mktemp -d "${TMPDIR:-/tmp}/lg-backup.XXXXXX")"
trap 'if [ -n "$part" ]; then rm -f -- "$part"; fi; case "$bk_tmp" in */lg-backup.*) rm -rf -- "$bk_tmp" ;; esac' EXIT
trap 'if [ -n "$part" ]; then write_status FAIL "" "backup stopped: timeout (a signal: the time limit or a stop)"; fi; exit 130' INT TERM HUP
export TMPDIR="$bk_tmp"
# the archive, to FILE (or - for stdout). GNU tar's exit code 1 means "a file changed while it was read" (the running
# service writes its data): what may be missing is said, a folder and a file each in its own words, and
# the backup goes on to its checksum and signature; any other failure stops it (audit 2026-11-27: exit 1 deleted the
# encrypted archive, and left the unencrypted one without its checksum and signature)
make_tar() {
  local rc=0 out="$1" errf f folders="" files="" gone
  # tar's messages are kept (only its messages, never file contents) to name the files it reported, then shown as they were
  errf="$(mktemp)"
  tar -C "$(dirname "$project")" --exclude="$name/.venv" --exclude="$name/.venvs" --exclude='__pycache__' \
      --exclude="$name/data/audit_signing/signing_key" --exclude="$name/data/audit_signing/.lock" \
      --exclude="$name/data/tried_names.json*" --exclude="$name/data/known_browsers.json*" \
      --exclude="$name/data/activity_payload.jsonl*" --exclude="$name/data/activity_cases.json*" --exclude="$name/data/outside_sources.json*" \
      --exclude="$name/data/activity_groups.json*" \
      --exclude="$name/backups" -czf "$out" "$name" 2> "$errf" || rc=$?
  cat "$errf" >&2
  if [[ "$rc" = 1 ]]; then
    # GNU tar: "tar: FILE: file changed as we read it", "...: File shrank by N bytes; padding with zeros",
    # "...: File removed before we read it" (review 2026-11-28: name them, never only "a file"). Of a folder, "changed"
    # means a file came or went in it: tar took its list of names first
    while IFS= read -r f; do
      if [[ -d "$(dirname "$project")/$f" ]]; then folders+="${folders:+, }$f"; else files+="${files:+, }$f"; fi
    done < <(sed -n -e 's/^tar: \(.*\): file changed as we read it$/\1/p' -e 's/^tar: \(.*\): File shrank by .*$/\1/p' "$errf" | sort -u)
    gone="$(sed -n 's/^tar: \(.*\): File removed before we read it$/\1/p' "$errf" | sort -u | paste -sd, - | sed 's/,/, /g')"
    rm -f "$errf"
    [[ -z "$folders" ]] || echo "note: files came or went in $folders while the backup read it, as they do while Looking Glass runs. One made or removed in that time may not be in this backup. Nothing to do: the next backup takes what is there then." >&2
    [[ -z "$files" ]] || echo "note: these files changed while the backup read them: $files. They are in this backup, but the newest part of each may be missing or damaged. If one of them matters now, run manage/backup.sh again." >&2
    [[ -z "$gone" ]] || echo "note: removed before the backup came to it, so not in this backup: $gone." >&2
    [[ -n "$folders$files$gone" ]] || echo "note: something changed while the backup read it (tar did not name it; see its messages above): it may be missing or not whole in this backup." >&2
    echo "The backup is kept." >&2
    return 0
  fi
  rm -f "$errf"
  return "$rc"
}
if [[ "$plain" = 1 ]]; then
  out="$dest/$name-$stamp.tar.gz"
  echo "WARNING: an UNENCRYPTED backup (--unencrypted): anyone who gets this file can read .env and the accounts." >&2
  part="$out.part"
  make_tar "$part" || { rm -f "$part"; echo "NOT BACKED UP: the archive could not be made (see above)" >&2; write_status FAIL "" "the archive could not be made"; others || true; exit 3; }
else
  kind="$(bc_kind "$key")"
  out="$dest/$name-$stamp.tar.gz$(bc_ext "$kind")"
  part="$out.part"
  make_tar - | bc_encrypt "$key" > "$part" || {
    rc=$?; why="the archive or its encryption failed"; [[ "$rc" != 4 ]] || why="$BC_PQ_REFUSED"      # 4: bc_encrypt's, never tar's
    rm -f "$part"; echo "NOT BACKED UP: $why (see above)" >&2; write_status FAIL "" "$why"; others || true; exit 3; }
  echo "encrypted ($kind) to the public key in $key"
fi
chmod "$mode" "$part"; mv -f -- "$part" "$out"; part=""          # under its name only when whole
(cd "$dest" && sha256sum "$(basename "$out")") > "$out.sha256"   # by name, so it checks wherever the two files are copied
chmod "$mode" "$out.sha256"
signed=0
if sig="$("$py" "$project/audit_checkpoint.py" sign-file "$out.sha256" looking-glass-backup)"; then
  echo "checksum signed: $sig"; signed=1
else
  echo "WARNING: the checksum is NOT signed (is openssh-client installed?); the backup itself is complete." >&2
fi
ls -l "$out" "$out.sha256" ${sig:+"$sig"}
write_status OK "$out" "" backup_status.json "$signed"
if [[ "$plain" = 1 ]]; then
  echo "--- contents ---"
  tar -tzvf "$out"
else
  echo "contents: encrypted (manage/restore_check.sh --identity YOUR-PRIVATE-KEY $out lists and checks them)"
fi
prune platform
# the results of the dump and of the pipeline's archive are their own; the platform backup above stands either way
others || exit $?
