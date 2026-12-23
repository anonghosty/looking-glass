#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Encryption of backups (sourced by manage/backup.sh, verify_backup.sh and restore_check.sh; review of d82a436: a backup
# holds .env with the database passwords and API keys, the accounts, the sessions, the audit log and the TLS key).
#
# The server keeps only a PUBLIC key; the private key stays with you, off the server. A backup copied off the server, or
# the server itself if it is broken into, cannot read a backup. Two kinds of key are accepted:
#   age (https://age-encryption.org): a file with one or more recipients "age1..." (age-keygen -y your-key.txt);
#   GnuPG: an exported public key ("-----BEGIN PGP PUBLIC KEY BLOCK-----", gpg --export --armor YOU > key.asc).
# Where: BACKUP_PUBLIC_KEY in .env (a path), else backup_public_key at the top of the platform folder, beside .env: a
# place the service can read but never write (its whole folder is read-only for it but data/). deploy/update_libraries.sh
# moves a key an earlier release kept in data/backup_public_key there, once; data/ itself is never read for it.
#
# bc_pubkey PROJECT          -> the public key file, or nothing
# bc_old_key PROJECT         -> data/backup_public_key when one is there (no longer read: said by backup.sh)
# bc_kind FILE               -> age | gpg | unknown
# bc_encrypt KEYFILE         stdin -> stdout, encrypted to the key (refuses an unknown key)
# bc_decrypt FILE IDENTITY   -> the archive (gzip tar) on stdout: IDENTITY is your age key file, or your GnuPG secret
#                               key (exported, --armor); a key with a passphrase asks for it on the terminal
# bc_ext KIND                -> .age | .gpg
# bk_env PROJECT KEY         -> a setting of .env, as written there
# bc_dir PROJECT [FOLDER]    -> the backup folder: FOLDER, else BACKUP_DIR in .env, else ~/backups ("~" filled in; a
#                               relative one is given back as it is: the caller refuses it)
# bc_newest PROJECT NAME     -> the newest archive of NAME in that folder, or nothing; 2 when BACKUP_DIR is relative
_pc="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../deploy/pycache.sh"   # no compiled Python beside the code
# shellcheck source=/dev/null disable=SC2034  # pycache.sh is found at run time; LG_PYX and LG_PYX_OTHER are set alike in every script, not every script uses both
if [[ -f "$_pc" ]]; then . "$_pc"
else LG_PYX="pycache_prefix=${PYTHONPYCACHEPREFIX:-/dev/null/looking-glass-no-pycache}"; LG_PYX_OTHER=pycache_prefix=/dev/null/looking-glass-no-pycache; [[ -n "${PYTHONPYCACHEPREFIX:-}" ]] || export PYTHONDONTWRITEBYTECODE=1; fi
# a setting of .env (the last line; quotes and spaces taken off at its ends, not inside: a folder's name may hold one), never a secret
bk_env() { grep -E "^$2=" "$1/.env" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r' | sed -E "s/^[[:space:]\"']+//; s/[[:space:]\"']+\$//" || true; }
bc_dir() {
  local d="${2:-$(bk_env "$1" BACKUP_DIR)}"
  # "~" is matched as typed (a literal tilde from the command line or .env), then replaced by $HOME: no expansion wanted
  # shellcheck disable=SC2088
  case "$d" in "~") d="$HOME" ;; "~/"*) d="$HOME/${d#"~/"}" ;; "") d="$HOME/backups" ;; esac
  printf '%s\n' "$d"
}
bc_newest() {
  local d; d="$(bc_dir "$1")"
  [[ "$d" = /* ]] || { echo "BACKUP_DIR in .env must be a full path, not $d: give the archive." >&2; return 2; }
  # (ls fails when one of the three kinds has no file yet: that is not an error here)
  { ls -t "$d/$2"-*.tar.gz "$d/$2"-*.tar.gz.age "$d/$2"-*.tar.gz.gpg 2>/dev/null || true; } | head -1
}
bc_pubkey() {
  local project="$1" p=""
  p="$(grep -E '^BACKUP_PUBLIC_KEY=' "$project/.env" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"'"'" )"
  [[ -n "$p" ]] && [[ "${p:0:1}" != "/" ]] && p="$project/$p"
  [[ -z "$p" ]] && p="$project/backup_public_key"
  [[ -s "$p" ]] && echo "$p"
}
bc_old_key() {
  [[ -e "$1/data/backup_public_key" ]] || [[ -L "$1/data/backup_public_key" ]] || return 1
  echo "$1/data/backup_public_key"
}
# bc_clean FILE -> a private temporary copy of a key file as plain UTF-8 lines: a key saved on Windows may start with a
# byte-order mark, be UTF-16 (PowerShell 5's ">" and Out-File) and end its lines with CR LF; age refuses all of that
bc_clean() {
  local out; out="$(mktemp)"; chmod 600 "$out"
  python3 - "$1" "$out" <<'EOF'
import sys
b = open(sys.argv[1], "rb").read()
t = b.decode("utf-16") if b[:2] in (b"\xff\xfe", b"\xfe\xff") else b.decode("utf-8-sig", "replace")
open(sys.argv[2], "w", encoding="utf-8").write(t.replace("\r\n", "\n").replace("\r", "\n"))
EOF
  echo "$out"
}
bc_kind() {
  local c rc; c="$(bc_clean "$1")"; bc_kind_clean "$c"; rc=$?; rm -f "$c"; return $rc
}
bc_kind_clean() {
  if grep -qE '^[[:space:]]*age1[0-9a-z]+' "$1" 2>/dev/null; then echo age
  elif grep -q 'BEGIN PGP PUBLIC KEY BLOCK' "$1" 2>/dev/null || grep -q 'BEGIN PGP PRIVATE KEY BLOCK' "$1" 2>/dev/null; then echo gpg
  elif grep -qE '^AGE-SECRET-KEY-' "$1" 2>/dev/null; then echo age
  else echo unknown; fi
}
bc_ext() { [[ "$1" = age ]] && echo .age || echo .gpg; }
# the gpg-agent a throwaway keyring started, and its socket folder (/run/user/<uid>/gnupg/d.*), go with the keyring
# (lastfix 2026-12-10: each decrypt left its agent running past the keyring's removal and a socket folder for good)
bc_agent_stop() {
  if [[ -n "${1:-}" ]] && [[ -d "$1" ]] && command -v gpgconf >/dev/null; then
    gpgconf --homedir "$1" --kill gpg-agent >/dev/null 2>&1
    gpgconf --homedir "$1" --remove-socketdir >/dev/null 2>&1
  fi
  return 0
}
bc_encrypt() {
  local key="$1" kind clean rc
  clean="$(bc_clean "$key")"
  kind="$(bc_kind_clean "$clean")"
  case "$kind" in
    age)
      if command -v age >/dev/null; then age -R "$clean"; rc=$?
      else echo "age is not installed (sudo apt install age), or give a GnuPG public key instead" >&2; rc=2; fi ;;
    gpg)
      if command -v gpg >/dev/null; then
        local home; home="$(mktemp -d)"; chmod 700 "$home"
        # a throwaway keyring: nothing is added to this user's own; the key given is the only recipient
        gpg --homedir "$home" --batch --quiet --no-tty --trust-model always --recipient-file "$clean" --output - --encrypt
        rc=$?; bc_agent_stop "$home"; rm -rf "$home"
      else echo "gpg is not installed (sudo apt install gnupg)" >&2; rc=2; fi ;;
    *) echo "$key is neither an age recipient (age1...) nor a GnuPG public key" >&2; rc=2 ;;
  esac
  rm -f "$clean"
  return $rc
}
# in a subshell of its own: the temporary copy of the PRIVATE key (age) or the keyring it is imported into (GnuPG) goes
# on every way out, also when the check is stopped while it decrypts (Ctrl-C, a kill; audit 2026-11-27: left in /tmp)
bc_decrypt() (
  f="$1"; id="$2"; tk=""
  trap 'bc_agent_stop "$tk"; rm -rf "$tk"' EXIT; trap 'exit 130' INT TERM HUP
  case "$f" in
    *.age)
      command -v age >/dev/null || { echo "age is not installed (sudo apt install age)" >&2; exit 2; }
      tk="$(bc_clean "$id")"                                # a private key saved on Windows too
      age -d -i "$tk" "$f" ;;
    *.gpg)
      tk="$(mktemp -d)"; chmod 700 "$tk"
      gpg --homedir "$tk" --batch --quiet --no-tty --import "$id" 2>/dev/null
      gpg --homedir "$tk" --quiet --pinentry-mode loopback --output - --decrypt "$f" ;;
    *) cat "$f" ;;     # an unencrypted backup (made with --unencrypted, or before backups were encrypted)
  esac
)
