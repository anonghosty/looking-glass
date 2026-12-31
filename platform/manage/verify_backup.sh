#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Verify a backup archive: the signature of its checksum file (this installation's key, or the public key you give),
# that the signed checksum is THIS archive's (its name and its SHA-256, computed here), and, for an encrypted backup
# opened with your private key (--identity) or an unencrypted one, .env identical to the live file and the number of
# files. Exits non-zero if the signature or the checksum fail. A backup without a signature, or with no public key to
# check it, fails too, unless --allow-unsigned is given (for backups made before they were signed).
# The signature and checksum are over the encrypted file: they are checked without any private key.
# Run it as the user the backups belong to; root is refused.
# Usage: manage/verify_backup.sh [--allow-unsigned] [--identity YOUR-PRIVATE-KEY] [archive] [public key file]
#        (default: the newest backup of this project in BACKUP_DIR of .env, else ~/backups, and this installation's data/audit_signing/signing_key.pub)
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
# before anything of the installation runs: its files belong to the service's user, and root would run them
if [[ "$(id -u)" = 0 ]]; then
  echo "NOT CHECKED: refused as root. Run it as $(stat -c %U "$project/data" 2>/dev/null || echo "the owner of data/"): sudo -u $(stat -c %U "$project/data" 2>/dev/null || echo USER) $0 $*" >&2
  exit 2
fi
# shellcheck disable=SC2034  # LG_PYX and LG_PYX_OTHER are set alike in every script (deploy/pycache.sh); not every script uses both
if [[ -f "$project/deploy/pycache.sh" ]]; then . "$project/deploy/pycache.sh"   # LG_PYX, LG_PYX_OTHER: no compiled Python beside the code
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
name="$(basename "$project")"
. "$project/manage/backup_crypt.sh"
allow_unsigned=0; identity=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-unsigned) allow_unsigned=1; shift ;;
    --identity) identity="${2:-}"; shift 2 ;;
    *) break ;;
  esac
done
f="${1:-}"
[[ -n "$f" ]] || f="$(bc_newest "$project" "$name")" || exit 2
[[ -n "$f" ]] && [[ -f "$f" ]] || { echo "No backup archive given or found$([[ -n "${1:-}" ]] || echo " in $(bc_dir "$project")")." >&2; exit 2; }
pub="${2:-$project/data/audit_signing/signing_key.pub}"
py="$project/.venv/bin/python"; [[ -x "$py" ]] || py=python3
case "$f" in *.age|*.gpg) enc="encrypted (${f##*.})" ;; *) enc="NOT encrypted" ;; esac
echo "archive: $f ($(stat -c %s "$f") bytes, $enc)"
rc=0
unsigned() {
  if [[ "$allow_unsigned" = 1 ]]; then echo "signature: $1 (accepted: --allow-unsigned)"; else echo "signature: $1: NOT VERIFIED (--allow-unsigned accepts it)"; rc=1; fi
}
if [[ ! -f "$f.sha256.sig" ]]; then
  unsigned "NONE (made before backups were signed, or without openssh-client)"
elif [[ ! -f "$pub" ]]; then
  unsigned "NOT CHECKED (no public key at $pub: give the one you keep as the second argument)"
else
  state="$("$py" "$project/audit_checkpoint.py" verify-file "$f.sha256" looking-glass-backup "$pub" || true)"
  echo "signature: $state"
  [[ "$state" = "valid" ]] || rc=1
fi
# the checksum file must be about THIS archive: its name, and the SHA-256 of the archive given here (sha256sum -c alone
# would check whichever file the line names; security review of edd2d57)
# (no checksum file: said, and a failure; it stopped on an unbound variable with no result, audit 2026-11-27)
want=""; named=""
[[ -f "$f.sha256" ]] && { read -r want named < "$f.sha256" || true; }
named="${named#\*}"
have="$(sha256sum "$f" | cut -d' ' -f1)"
if [[ ! -f "$f.sha256" ]]; then
  echo "checksum: NO CHECKSUM FILE ($(basename "$f").sha256 is missing: the archive cannot be checked)"; rc=1
elif [[ "$(basename "$named")" != "$(basename "$f")" ]]; then
  echo "checksum: the checksum file is for $(basename "$named"), not for this archive"; rc=1
elif [[ "$have" != "$want" ]]; then
  echo "checksum: DOES NOT MATCH (the archive changed or is damaged)"; rc=1
else
  echo "checksum: matches ($have)"
fi
# the newest one? an older genuine backup still verifies, and a file date can be changed: the audit log says (a warning,
# not a failure: restoring an older backup on purpose is allowed; security review of a40f17a)
echo "freshness: $("$py" "$project/audit_checkpoint.py" backup-age "$f" "${want:-}" 2>/dev/null || echo 'not checked')"
case "$f" in
  *.age|*.gpg)
    if [[ -z "$identity" ]]; then
      echo "contents: not opened (encrypted; give your private key with --identity to compare .env and count the files)"
      exit $rc
    fi ;;
esac
# read as it is decrypted, never written to disk: no readable copy of the backup (.env, the accounts) in /tmp, not even
# for a moment, nor left there when the check is stopped (audit 2026-11-27)
res="$(bc_decrypt "$f" "$identity" | "$py" -I -X "$LG_PYX" -c '
import sys, tarfile
name, live = sys.argv[1], sys.argv[2]
try:
    want = open(live, "rb").read()
except OSError:
    want = None
env, files = None, 0
try:
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as t:
        for m in t:
            if not m.isdir():
                files += 1
                if m.isfile() and m.name == name + "/.env":
                    env = t.extractfile(m).read()
except (tarfile.TarError, OSError, EOFError):
    print("unreadable"); sys.exit(0)
print(("same" if env is not None and env == want else "different"), files)
' "$name" "$project/.env")" || res="unreadable"
case "$res" in
  same\ *|different\ *) ;;
  *) echo "contents: NOT OPENED here: the reason is above. Keep the archive: this alone does not say that it is damaged"; exit 1 ;;
esac
if [[ "${res%% *}" = same ]]; then echo ".env: included and identical"; else echo ".env: MISSING OR DIFFERENT"; fi
echo "files: ${res##* }"
exit $rc
