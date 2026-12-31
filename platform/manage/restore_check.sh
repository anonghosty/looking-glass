#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# Rehearse a restore without touching this installation: check the backup's signature and checksum, unpack it into a
# temporary folder, and check what a restore needs is there and sound: .env, the accounts and roles, the settings, the
# TLS certificate, whether the saved keys open with the secret of that .env (warnings only: keys can be entered again; none is
# shown, and no source is asked), and the audit log, whose chain and signed checkpoints are checked by the same verifier an auditor
# runs. A damaged line of that log which an administrator recorded as known (audit_known.py) is a warning, never OK.
# The temporary folder is removed at the end. Exits non-zero if anything a restore needs fails; an unsigned
# backup, or one with no public key to check it, fails too unless --allow-unsigned is given. An encrypted backup
# (manage/backup_crypt.sh) is opened with your private key, --identity, straight into the temporary folder.
# Run it as the service's own user (the owner of data/), who must be able to read the archive and the key; root is refused.
# --checkpoint: a signed checkpoint of the audit log that was kept on another computer (its .sig beside it); it must fit the log.
# Usage: manage/restore_check.sh [--allow-unsigned] [--identity YOUR-PRIVATE-KEY] [--checkpoint FILE] [archive] [public key file]
#        (defaults as manage/verify_backup.sh)
set -uo pipefail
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
allow_unsigned=0; identity=""; copy=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-unsigned) allow_unsigned=1; shift ;;
    --identity) identity="${2:-}"; shift 2 ;;
    --checkpoint) copy="$(realpath -- "${2:-}" 2>/dev/null)"; [[ -f "$copy" ]] || { echo "No checkpoint file: ${2:-none given}" >&2; exit 2; }
      case "$copy" in "$(realpath "$project")"/*) echo "$copy belongs to this installation: give the copy that was kept on another computer." >&2; exit 2 ;; esac
      shift 2 ;;
    *) break ;;
  esac
done
f="${1:-}"
[[ -n "$f" ]] || f="$(bc_newest "$project" "$name")" || exit 2
[[ -n "$f" ]] && [[ -f "$f" ]] || { echo "No backup archive given or found$([[ -n "${1:-}" ]] || echo " in $(bc_dir "$project")")." >&2; exit 2; }
pub="${2:-$project/data/audit_signing/signing_key.pub}"
py="$project/.venv/bin/python"; [[ -x "$py" ]] || py=python3
fails=0
row() { printf '  %-5s %-22s %s\n' "$1" "$2" "$3"; [[ "$1" = FAIL ]] && fails=$((fails + 1)); return 0; }

echo "Restore rehearsal: $f"
unsigned_state=$([[ "$allow_unsigned" = 1 ]] && echo WARN || echo FAIL)
unsigned_tail=$([[ "$allow_unsigned" = 1 ]] && echo "(accepted: --allow-unsigned)" || echo "(--allow-unsigned accepts it)")
if [[ ! -f "$f.sha256.sig" ]]; then row "$unsigned_state" signature "none: an older or unsigned backup $unsigned_tail"
elif [[ ! -f "$pub" ]]; then row "$unsigned_state" signature "not checked: no public key at $pub $unsigned_tail"
else
  state="$("$py" "$project/audit_checkpoint.py" verify-file "$f.sha256" looking-glass-backup "$pub" 2>/dev/null || true)"
  fp="$(LG_P="$project" LG_K="$pub" "$py" -I -X "$LG_PYX" -c 'import os, sys; sys.path.insert(0, os.environ["LG_P"]); import audit_checkpoint as a; print(a.fingerprint(open(os.environ["LG_K"]).read()))' 2>/dev/null || echo '?')"
  [[ "$state" = valid ]] && row OK signature "valid (key $fp)" || row FAIL signature "$state"
fi
# the checksum file must be about THIS archive: its name, and the SHA-256 of the archive given here (security review of edd2d57)
# (no checksum file: a FAIL row, and the rehearsal goes on to its RESULT; it stopped on an unbound variable, audit 2026-11-27)
want=""; named=""
[[ -f "$f.sha256" ]] && { read -r want named < "$f.sha256" 2>/dev/null || true; }
named="${named#\*}"
have="$(sha256sum "$f" | cut -d' ' -f1)"
if [[ ! -f "$f.sha256" ]]; then row FAIL checksum "no checksum file ($(basename "$f").sha256 is missing): the archive cannot be checked"
elif [[ "$(basename "${named:-?}")" != "$(basename "$f")" ]]; then row FAIL checksum "the checksum file is for $(basename "${named:-nothing}"), not for this archive"
elif [[ "$have" != "${want:-}" ]]; then row FAIL checksum "does not match: the archive changed or is damaged"
else row OK checksum "matches"; fi
# the newest signed backup? (a warning: restoring an older one on purpose is allowed; security review of a40f17a)
age="$("$py" "$project/audit_checkpoint.py" backup-age "$f" "${want:-}" 2>/dev/null || echo 'not checked')"
case "$age" in "the newest"*) row OK freshness "$age" ;; *) row WARN freshness "$age" ;; esac

case "$f" in
  *.age|*.gpg)
    if [[ -z "$identity" ]]; then
      row FAIL encryption "encrypted (${f##*.}): give your private key with --identity to rehearse the restore"
      echo "RESULT: NOT checked (the backup is encrypted)"; exit 1
    fi
    row OK encryption "encrypted (${f##*.})" ;;
  *) row WARN encryption "NOT encrypted: anyone with this file can read .env and the accounts (manage/backup.sh encrypts by default)" ;;
esac
# the unpacked backup (.env, the accounts) is removed on every way out, also when the rehearsal is stopped (Ctrl-C, a
# kill): the EXIT trap alone did not run then (audit 2026-11-27)
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT; trap 'exit 130' INT TERM HUP
chmod 700 "$tmp"
if bc_decrypt "$f" "$identity" | tar -xzf - -C "$tmp" 2>/dev/null; then row OK unpack "opened: $(find "$tmp" -type f | wc -l) files"
else
  row FAIL unpack "the archive was not opened or not unpacked here: the reason is above"
  echo "RESULT: NOT CHECKED: it did not open here. Keep the archive: this alone does not say that it is damaged"; exit 1
fi
r="$tmp/$name"
[[ -f "$r/.env" ]] && row OK ".env" "present ($(grep -c '=' "$r/.env") settings)" || row FAIL ".env" "missing: the database and mail credentials would be lost"
cd "$project" || { echo "RESULT: cannot open $project"; exit 1; }
[[ "$pub" = /* ]] || pub="$OLDPWD/$pub"          # given from the folder this was started in
known="$(mktemp "$tmp/known.XXXXXX")"            # what the RESULT line says of the audit log's known damage
"$py" -I -X "$LG_PYX" - "$r/data" "$r/.env" "$pub" "$known" "$copy" <<'EOF' || fails=$((fails + 1))
import json, os, sys
d = sys.argv[1]
bad = 0
def row(state, what, text):
    global bad
    print(f"  {state:<5} {what:<22} {text}")
    bad += state == "FAIL"
def load(name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return json.load(f)
try:
    users = load("users.json")
    people = {n: u for n, u in (users.get("users", users) if isinstance(users, dict) else {}).items() if not str(n).startswith("lg-selftest-")}
    admins = sum(1 for u in people.values() if isinstance(u, dict) and u.get("role") == "admin")
    row("OK" if admins else "FAIL", "accounts", f"{len(people)} accounts, {admins} administrator(s)" + ("" if admins else ": nobody could sign in to manage it"))
except (OSError, ValueError) as e:
    row("FAIL", "accounts", f"users.json cannot be read ({type(e).__name__})")
for name, what in (("roles.json", "roles"), ("settings.json", "settings"), ("organisation.json", "organisation")):
    p = os.path.join(d, name)
    if not os.path.exists(p):
        row("WARN", what, f"{name} not in the backup (defaults would be used)")
        continue
    try:
        load(name); row("OK", what, f"{name} readable")
    except ValueError:
        row("FAIL", what, f"{name} is not valid JSON")
tls = os.path.join(d, "tls", "cert.pem")
row("OK" if os.path.exists(tls) else "WARN", "TLS certificate", "present" if os.path.exists(tls) else "not in the backup (a proxy may terminate TLS, or make a new one)")
sys.path.insert(0, os.getcwd())


def saved_keys():
    """Read and opened by the program's own classes. Names of sources, for the connectors only how many; never a key."""
    sources, targets = "keys: outside sources", "keys: connectors"
    enc, noted, conn = (os.path.join(d, n) for n in ("source_keys.enc", "source_keys.json", "connector_keys.enc"))
    if not any(os.path.exists(p) for p in (enc, noted, conn)):
        row("OK", sources, "none saved")
        row("OK", targets, "none saved")
        return
    try:
        import dotenv                     # (without it the .env would read as empty, and every key as lost)
        import config_page
        import connectors
        import key_vault
        import source_keys
    except ImportError as e:
        row("WARN", "saved keys", f"not checked: this Python has no {e.name}. Run this in an installation with its .venv")
        return
    env = {key_vault.SECRET: config_page.env_file_values(sys.argv[2]).get(key_vault.SECRET, "")}
    box, vault, known = source_keys.Box(enc, env), connectors.Vault(conn, env), source_keys.KEYS

    def of_sources():
        return {known[n].name: box.vault.opened(e, n, known[n].origin) is not None for n, e in box.vault.entries().items() if n in known}

    def of_targets():                # the base class's entries(): it says that a file is damaged, the connectors' own does not
        return {n: vault.get(n) is not None for n in key_vault.KeyVault.entries(vault)}
    found = {}
    for what, path, read in ((sources, enc, of_sources), (targets, conn, of_targets)):
        try:
            found[what] = read()
        except (OSError, ValueError, TypeError, AttributeError, RecursionError) as e:
            row("FAIL", what, f"{os.path.basename(path)} is damaged or cannot be read ({type(e).__name__}): take it from another backup, or enter the keys again")
    right = any(any(opens.values()) for opens in found.values())      # one key that opens proves the secret
    for what, opens in found.items():
        shut = [n for n, good in opens.items() if not good]
        names = f" ({', '.join(shut if shut else opens)})" if what == sources else ""
        if not opens:
            gone = box.problem() if what == sources else ""           # source_keys.json names keys whose file is not there
            row("WARN" if gone else "OK", what, gone or "none saved")
        elif not shut:
            row("OK", what, f"{len(opens)} saved, all open{names}")
        elif right:
            why = "their entries were changed" if what == sources else "their targets' addresses were changed, or they were saved before keys were tied to them"
            row("WARN", what, f"{len(shut)} of {len(opens)} cannot be opened{names}: the secret in .env is right, but {why}. Enter these keys again")
        else:
            why = "the secret in .env is not the one they were saved under" if box.vault.ready() else "the .env has no secret for them"
            row("WARN", what, f"{len(shut)} of {len(opens)} cannot be opened{names}: {why}. Put the old {key_vault.SECRET} back into .env, or enter the keys again")


saved_keys()
key = os.path.join(d, "audit_signing", "signing_key")
row("FAIL" if os.path.exists(key) else "OK", "private signing key", "IN THE BACKUP: it should be left out" if os.path.exists(key)
    else "left out, as it should be (the restored installation makes a new one)")
import audit_verifier
r = audit_verifier.check(d)
cp = r["checkpoints"]
state = audit_verifier.word(r)


def trusted_key():
    try:
        with open(sys.argv[3], encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def known_damage():
    """What the log says itself of its damaged lines (audit_known.py), or ""."""
    if state != "damaged":
        return ""
    import audit_known
    found = audit_known.since(d, r, trusted_key(), sys.argv[5])
    n = len(r["damaged"])
    return (f"{n} damaged line{'' if n == 1 else 's'}, recorded as known on {audit_verifier.when(found[0])[:10]} by this server's own log"
            + (", confirmed by a copy kept off this server" if found[1] else "")) if found else ""


def kept_checkpoint():
    """The row of a checkpoint given with --checkpoint."""
    import audit_known
    gone = r["removed_by_retention"]
    result, _n, words = audit_known.compared(sys.argv[5], audit_known.read(d, [], gone)[1], gone, audit_verifier._KEY_RX.findall(trusted_key()))
    row(result, "checkpoint copy", words)


known = known_damage()
if known:
    with open(sys.argv[4], "w", encoding="utf-8") as f:
        f.write(known)
row("OK" if state == "whole" else "WARN" if r["ok"] or known else "FAIL", "audit log", (f"chain whole: {r['entries']:,} entries, head entry {r['head_entry']}" if state == "whole"
                                               else (f"{known}. " if known else "") + audit_verifier.told(r)))
if sys.argv[5]:
    kept_checkpoint()
if cp["count"]:
    sigs = ", ".join(f"{v} {k}" for k, v in sorted(cp["signatures"].items()))
    row("OK" if not cp["problems"] else "FAIL", "audit checkpoints", f"{cp['count']} ({cp['matched']} found at their entry; signatures: {sigs})")
sys.exit(1 if bad else 0)
EOF
echo
if [[ "$fails" -eq 0 ]]; then echo "RESULT: restorable$([[ ! -s "$known" ]] || echo "; the audit log has $(cat "$known")"). To restore: see 'Backups' in docs/OPERATIONS.md."; else echo "RESULT: NOT restorable as it is ($fails problem(s) above)"; fi
[[ "$fails" -eq 0 ]]
