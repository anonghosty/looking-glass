#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The backup scripts as an operator runs them (manage/backup.sh, verify_backup.sh, restore_check.sh), on a throwaway
installation: a signed backup verifies and rehearses as restorable; a genuine checksum and signature placed beside
ANOTHER archive fail (the checksum is bound to the archive checked: security review of edd2d57); an archive changed
under its own name fails; an unsigned backup, or one with no public key, fails unless --allow-unsigned is given.
Needs ssh-keygen (openssh-client). Run: .venv/bin/python tests/check_backup_scripts.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


if not shutil.which("ssh-keygen"):
    print("SKIPPED: ssh-keygen not found (openssh-client)")
    sys.exit(77)
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass

tmp = tempfile.mkdtemp(prefix="lg-bk-")
proj = os.path.join(tmp, "platform")
os.makedirs(os.path.join(proj, "manage")); os.makedirs(os.path.join(proj, "data"))
for f in ("audit_checkpoint.py", "audit_verifier.py", "audit_chain.py", "filesig.py", "stored_text.py", "backup_fresh.py", "audit_key_place.py"):
    shutil.copy(os.path.join(HERE, f), proj)
for f in ("backup.sh", "verify_backup.sh", "restore_check.sh", "backup_crypt.sh"):
    shutil.copy(os.path.join(HERE, "manage", f), os.path.join(proj, "manage", f))
    os.chmod(os.path.join(proj, "manage", f), 0o755)
open(os.path.join(proj, ".env"), "w").write("SECRET_KEY=test-only-not-a-secret\nPORT=5000\n")
open(os.path.join(proj, "data", "users.json"), "w").write('{"admin1": {"role": "admin"}, "ana": {"role": "analyst"}}')
for n in ("roles.json", "settings.json", "organisation.json"):
    open(os.path.join(proj, "data", n), "w").write("{}")
env = dict(os.environ, HOME=tmp)
after_run = []                                # called after each script (the GnuPG rows count its agents)
errors, gpg_why = [], []                      # each script's error lines; what is printed at the end when a GnuPG row failed


def run(*cmd):
    r = subprocess.run(list(cmd), cwd=proj, env=env, capture_output=True, text=True, timeout=300)
    errors.extend(r.stderr.splitlines())
    for f in after_run:
        f()
    return r.returncode, r.stdout + r.stderr


def backup():
    """The archive this run made: the one new in the folder, not the last name in order (a clock stepped back, as WSL's
    resync does, gives a new name that sorts first; the old way then took the first backup for the second)."""
    d = os.path.join(tmp, "backups")
    before = set(os.listdir(d)) if os.path.isdir(d) else set()
    rc, out = run("manage/backup.sh", "--unencrypted", d)
    new = sorted(p for p in set(os.listdir(d)) - before if p.endswith(".tar.gz"))
    arch = new[-1] if new else sorted(p for p in os.listdir(d) if p.endswith(".tar.gz"))[-1]
    return rc, out, os.path.join(d, arch)


print("No public key: no backup (review of d82a436)")
rc, out = run("manage/backup.sh", os.path.join(tmp, "refused"))
ok("refused with exit 3, saying how to make a key", rc == 3 and "NOT BACKED UP" in out and "age-keygen" in out, out[-400:])
ok("…and nothing written", not os.path.exists(os.path.join(tmp, "refused")) or not os.listdir(os.path.join(tmp, "refused")))

print("A signed (unencrypted, --unencrypted) backup")
rc, out, A = backup()
ok("backup.sh makes the archive, its checksum and the signature", rc == 0 and os.path.exists(A + ".sha256.sig"), out[-300:])
ok("…and records it in the audit log", '"backup_signed"' in open(os.path.join(proj, "data", "audit.log")).read())
rc, out = run("manage/verify_backup.sh", A)
ok("verify_backup.sh: valid, matches, exit 0", rc == 0 and "signature: valid" in out and "checksum: matches" in out, out)
rc, out = run("manage/restore_check.sh", A)
ok("restore_check.sh: restorable, exit 0", rc == 0 and "RESULT: restorable" in out, out[-500:])

print("A genuine checksum and signature beside another archive")
import time
time.sleep(1.1)
open(os.path.join(proj, "data", "settings.json"), "w").write('{"changed": true}')
rc, out, B = backup()
ok("a second backup is made beside the first (a new archive, not the first one again)", rc == 0 and B != A, f"rc {rc}: {out[-600:]}")

print("The newest signed backup? (an older genuine one still verifies: security review of a40f17a)")
rc, out = run("manage/verify_backup.sh", B)
ok("the newest backup: said so", rc == 0 and "freshness: the newest signed backup" in out, out)
rc, out = run("manage/verify_backup.sh", A)
ok("an older one: verifies, with a warning naming the newer one", rc == 0 and "NOT THE NEWEST" in out
   and os.path.basename(B) in out, out)
# the attack: the old archive given a newer file date. Set past every other backup's date, not to "now": file times
# move in coarse clock ticks, so "now" can equal the newer backup's own time (a flaky result under load)
_later = max(os.path.getmtime(os.path.join(tmp, "backups", p)) for p in os.listdir(os.path.join(tmp, "backups"))) + 5
os.utime(A, (_later, _later)); os.utime(A + ".sha256", (_later, _later))
newest_by_date = sorted((os.path.getmtime(os.path.join(tmp, "backups", p)), p) for p in os.listdir(os.path.join(tmp, "backups"))
                        if p.endswith(".tar.gz"))[-1][1]
rc, out = run("manage/verify_backup.sh")                     # the default: the newest by file date
ok("an old backup made to look newest by its file date: the warning still says it is not",
   newest_by_date == os.path.basename(A) and "NOT THE NEWEST" in out, out)
rc, out = run("manage/restore_check.sh", A)
ok("restore_check.sh: a WARN row for it, still restorable", rc == 0 and "WARN  freshness" in out and "NOT THE NEWEST" in out, out[-600:])
other = os.path.join(tmp, "elsewhere"); os.makedirs(other)
fake = os.path.join(other, os.path.basename(B))
shutil.copy(B, fake)
shutil.copy(A + ".sha256", fake + ".sha256"); shutil.copy(A + ".sha256.sig", fake + ".sha256.sig")
shutil.copy(A, os.path.join(other, os.path.basename(A)))   # the archive the checksum names is there too (the attack)
rc, out = run("manage/verify_backup.sh", fake)
ok("verify_backup.sh: refused, the checksum file is for another archive", rc == 1 and "not for this archive" in out, out)
rc, out = run("manage/restore_check.sh", fake)
ok("restore_check.sh: refused too", rc != 0 and "not for this archive" in out, out[-400:])
named = os.path.join(other, "same-name"); os.makedirs(named)
swap = os.path.join(named, os.path.basename(A))
shutil.copy(B, swap); shutil.copy(A + ".sha256", swap + ".sha256"); shutil.copy(A + ".sha256.sig", swap + ".sha256.sig")
rc, out = run("manage/verify_backup.sh", swap)
ok("another archive under the signed name: DOES NOT MATCH", rc == 1 and "DOES NOT MATCH" in out, out)
rc, out = run("manage/restore_check.sh", swap)
ok("…restore_check.sh too", rc != 0 and "does not match" in out, out[-400:])

print("Unsigned, or no key to check it")
uns = os.path.join(tmp, "unsigned"); os.makedirs(uns)
u = os.path.join(uns, os.path.basename(A)); shutil.copy(A, u); shutil.copy(A + ".sha256", u + ".sha256")
rc, out = run("manage/verify_backup.sh", u)
ok("no signature: NOT VERIFIED, exit 1", rc == 1 and "NOT VERIFIED" in out, out)
rc, out = run("manage/verify_backup.sh", "--allow-unsigned", u)
ok("…accepted with --allow-unsigned (an old backup), said so", rc == 0 and "accepted: --allow-unsigned" in out, out)
rc, out = run("manage/restore_check.sh", u)
ok("restore_check.sh: no signature fails", rc != 0 and "FAIL" in out and "unsigned backup" in out, out[-400:])
rc, out = run("manage/restore_check.sh", "--allow-unsigned", u)
ok("…and passes with --allow-unsigned", rc == 0 and "RESULT: restorable" in out, out[-400:])
rc, out = run("manage/verify_backup.sh", A, os.path.join(tmp, "no-such-key.pub"))
ok("no public key to check it: NOT VERIFIED, exit 1", rc == 1 and "NOT CHECKED" in out, out)
rc, out = run("manage/restore_check.sh", A)
ok("restore_check.sh says an unencrypted backup is not encrypted (a warning)", "WARN  encryption" in out, out[-500:])


def encrypted(kind, pub_text, identity):
    open(os.path.join(proj, "backup_public_key"), "w").write(pub_text)
    time.sleep(1.1)
    d = os.path.join(tmp, "enc-" + kind)
    rc, out = run("manage/backup.sh", d)
    files = sorted(p for p in os.listdir(d) if p.endswith(".tar.gz." + kind)) if os.path.isdir(d) else []
    ok(f"{kind}: the backup is encrypted (.tar.gz.{kind}), with its checksum and signature",
       rc == 0 and files and os.path.exists(os.path.join(d, files[-1]) + ".sha256.sig"), out[-400:])
    if not files:
        return
    E = os.path.join(d, files[-1])
    raw = open(E, "rb").read()
    ok(f"{kind}: nothing readable in it (.env, accounts)", b"SECRET_KEY" not in raw and b"admin1" not in raw and not raw.startswith(b"\x1f\x8b"))
    ok(f"{kind}: only the owner may read it (0600)", oct(os.stat(E).st_mode & 0o777) == "0o600")
    rc, out = run("manage/verify_backup.sh", E)
    ok(f"{kind}: verify without the private key: signature and checksum checked, contents not opened",
       rc == 0 and "signature: valid" in out and "checksum: matches" in out and "not opened" in out, out)
    rc, out = run("manage/verify_backup.sh", "--identity", identity, E)
    ok(f"{kind}: verify with the private key: .env included and identical", rc == 0 and ".env: included and identical" in out, out)
    rc, out = run("manage/restore_check.sh", E)
    ok(f"{kind}: restore rehearsal without the key: refused, saying why", rc != 0 and "give your private key with --identity" in out, out[-400:])
    rc, out = run("manage/restore_check.sh", "--identity", identity, E)
    ok(f"{kind}: restore rehearsal with the key: restorable", rc == 0 and "RESULT: restorable" in out and "OK    encryption" in out, out[-600:])
    wrong = os.path.join(tmp, f"wrong-{kind}")
    if kind == "age":
        subprocess.run(["age-keygen", "-o", wrong], capture_output=True)
    else:
        open(wrong, "w").write("not a key")
    rc, out = run("manage/restore_check.sh", "--identity", wrong, E)
    ok(f"{kind}: the wrong key: not restorable", rc != 0 and "cannot be opened" in out, out[-300:])


print("Encrypted backups (GnuPG)")
if shutil.which("gpg"):
    gh = os.path.join(tmp, "gnupg"); os.makedirs(gh); os.chmod(gh, 0o700)
    fails_before = len(fails)
    errors.clear()

    def g(*a):
        r = subprocess.run(["gpg", "--homedir", gh, "--batch", *a], capture_output=True, text=True)
        errors.extend(r.stderr.splitlines())
        return r
    # the key made two minutes in the past: a clock that steps back a second (WSL, virtual machines) made gpg refuse a
    # key "created 1 second in the future" (r90 staging); the same fix as the certificate test's backdating
    import time as _time
    g("--faked-system-time", f"{int(_time.time()) - 120}!", "--passphrase", "", "--pinentry-mode", "loopback",
      "--quick-gen-key", "LG backup test <test@example.invalid>", "default", "default", "never")
    pub = g("--export", "--armor").stdout
    sec_path = os.path.join(tmp, "secret.asc")
    open(sec_path, "w").write(g("--export-secret-keys", "--armor", "--pinentry-mode", "loopback", "--passphrase", "").stdout)
    # lastfix 2026-12-10: each decrypt left its gpg-agent running past the keyring's removal and its socket folder
    # (/run/user/<uid>/gnupg/d.*) for good. The scripts' throwaway keyrings (mktemp -d) are made in a folder of this
    # test's own and every mktemp they call is logged (a stand-in first on PATH), so only THEIR agents and socket
    # folders are counted, never another of the account's.
    tk_root = os.path.join(tmp, "keyrings"); os.makedirs(tk_root)
    mk_bin, mk_log = os.path.join(tmp, "mk-bin"), os.path.join(tmp, "mktemp.log")
    os.makedirs(mk_bin)
    with open(os.path.join(mk_bin, "mktemp"), "w") as fh:
        fh.write(f'#!/bin/bash\nout=$("{shutil.which("mktemp")}" "$@") || exit $?\necho "$out" >> "{mk_log}"\necho "$out"\n')
    os.chmod(os.path.join(mk_bin, "mktemp"), 0o755)
    saved_env = dict(env)
    env.update(TMPDIR=tk_root, PATH=mk_bin + os.pathsep + env.get("PATH", ""))
    sock_root = f"/run/user/{os.getuid()}/gnupg"
    socks0 = set(os.listdir(sock_root)) if os.path.isdir(sock_root) else set()
    agents_seen = []

    def agents_under(root):
        n = 0
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                argv = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
            except OSError:
                continue
            if argv and os.path.basename(argv[0]) == b"gpg-agent" and any(a.startswith(root.encode()) for a in argv[1:]):
                n += 1
        return n
    after_run.append(lambda: agents_seen.append(agents_under(tk_root)))   # each script's agents, the moment it ends
    encrypted("gpg", pub, sec_path)
    after_run.clear()
    env.clear(); env.update(saved_env)
    ok("gpg: no gpg-agent still running when a script has ended (its throwaway keyring's)", not any(agents_seen),
       f"agents after each script: {agents_seen}")
    socks1 = set(os.listdir(sock_root)) if os.path.isdir(sock_root) else set()
    homes = [p for p in open(mk_log).read().split() if p.startswith(tk_root)] if os.path.exists(mk_log) else []
    left = []
    for h in homes:                           # the socket folder each keyring would use (asking makes it: removed after)
        sd = subprocess.run(["gpgconf", "--homedir", h, "--list-dirs", "socketdir"], capture_output=True, text=True).stdout.strip()
        if os.path.basename(sd) in socks1 - socks0:
            left.append(sd)
        subprocess.run(["gpgconf", "--homedir", h, "--remove-socketdir"], capture_output=True)
    ok("gpg: no socket folder left behind for the scripts' throwaway keyrings", homes and not left,
       f"{len(homes)} keyrings, {len(left)} socket folders left")
    if len(fails) > fails_before:             # the cause of a now and then "Bad secret key" is not known: what to look at
        lengths = []
        for h in [gh, *homes]:
            p = subprocess.run(["gpgconf", "--homedir", h, "--list-dirs", "agent-socket"], capture_output=True, text=True).stdout.strip()
            lengths.append(len(os.fsencode(p)))
            if h != gh:                       # its agent is still to be stopped, below
                subprocess.run(["gpgconf", "--homedir", h, "--remove-socketdir"], capture_output=True)
        gpg_why.append(f"gpg-agent's socket path: {lengths[0]} characters for this test's keyring, {max(lengths[1:], default=0)} at "
                       "most for the scripts' (the system takes 107)")
        gpg_why.extend(list(dict.fromkeys(x[:300] for x in errors if x.startswith(("gpg:", "gpg-agent"))))[-20:])
    subprocess.run(["gpgconf", "--homedir", gh, "--kill", "gpg-agent"], capture_output=True)   # this test's own keyring
    subprocess.run(["gpgconf", "--homedir", gh, "--remove-socketdir"], capture_output=True)
else:
    print("  gpg not installed: its part not run")
    NOT_HERE.append("encrypted backups with GnuPG (gpg is not installed here)")
print("Encrypted backups (age)")
if shutil.which("age") and shutil.which("age-keygen"):
    idf = os.path.join(tmp, "age-key.txt")
    subprocess.run(["age-keygen", "-o", idf], capture_output=True)
    rec = subprocess.run(["age-keygen", "-y", idf], capture_output=True, text=True).stdout
    encrypted("age", rec, idf)
    print("Keys saved on Windows (a byte-order mark, UTF-16, CR LF line ends)")
    for label, data in (("UTF-8 with a byte-order mark and CR LF", b"\xef\xbb\xbf" + rec.strip().encode() + b"\r\n"),
                        ("UTF-16 (PowerShell 5's >)", ("﻿" + rec.strip() + "\r\n").encode("utf-16-le"))):
        open(os.path.join(proj, "backup_public_key"), "wb").write(data)
        time.sleep(1.1)
        d = os.path.join(tmp, "win-" + str(len(data)))
        rc, out = run("manage/backup.sh", d)
        made = sorted(p for p in os.listdir(d) if p.endswith(".tar.gz.age")) if os.path.isdir(d) else []
        ok(f"a public key in {label}: the backup is made", rc == 0 and made, out[-300:])
        if made:
            winid = os.path.join(tmp, "win-identity.txt")
            open(winid, "wb").write(("﻿" + open(idf).read().replace("\n", "\r\n")).encode("utf-16-le"))
            rc, out = run("manage/restore_check.sh", "--identity", winid, os.path.join(d, made[-1]))
            ok("…and opens with a private key saved as UTF-16 with CR LF", rc == 0 and "RESULT: restorable" in out, out[-300:])
else:
    # each tool's part is its own (the age-only rows: keys saved on Windows); a missing one is not run, and counted
    print("  age not installed here: its part not run")
    NOT_HERE.append("encrypted backups with age, and age keys saved on Windows (age and age-keygen are not installed here)")
open(os.path.join(proj, "backup_public_key"), "w").write("hello")
rc, out = run("manage/backup.sh", os.path.join(tmp, "badkey"))
ok("a public key file that is neither age nor GnuPG: refused", rc == 3 and "neither an age recipient" in out, out[-300:])

print("Two backups in the same second (2026-11-17: the second wrote over the first, archive and checksum)")
d_ = os.path.join(tmp, "backups")
before_ = set(os.listdir(d_))
rc1, _ = run("manage/backup.sh", "--unencrypted", d_)
rc2, _ = run("manage/backup.sh", "--unencrypted", d_)
made = sorted(p for p in set(os.listdir(d_)) - before_ if p.endswith(".tar.gz"))
ok("each its own archive and checksum (the second named -2 when the second is the same), none written over",
   rc1 == 0 and rc2 == 0 and len(made) == 2 and all(os.path.exists(os.path.join(d_, p + ".sha256")) for p in made), str(made))

print("No archive given: the newest in the folder backup.sh writes to (BACKUP_DIR), not an older one in ~/backups")
with open(os.path.join(proj, ".env")) as fh:
    plain_env = fh.read()
usb = os.path.join(tmp, "usb disk")
with open(os.path.join(proj, ".env"), "w") as fh:
    fh.write(plain_env + f'BACKUP_DIR="{usb}"\n')
rc, out = run("manage/backup.sh", "--unencrypted")
made = [p for p in os.listdir(usb) if p.endswith(".tar.gz")] if os.path.isdir(usb) else []
ok("a backup in BACKUP_DIR, others in ~/backups", rc == 0 and len(made) == 1 and any(p.endswith(".tar.gz") for p in os.listdir(d_)), out[-300:])
there = os.path.join(usb, made[0]) if made else "none made"
rc, out = run("manage/verify_backup.sh")
ok("verify_backup.sh checks that one", rc == 0 and f"archive: {there} " in out, out[-400:])
rc, out = run("manage/restore_check.sh")
ok("restore_check.sh rehearses that one", rc == 0 and f"Restore rehearsal: {there}\n" in out, out[-400:])
with open(os.path.join(proj, ".env"), "w") as fh:
    fh.write(plain_env + "BACKUP_DIR=relative/place\n")
for script in ("manage/verify_backup.sh", "manage/restore_check.sh"):
    rc, out = run(script)
    ok(f"{script}, a relative BACKUP_DIR: said so (exit 2), no other folder searched", rc == 2 and "must be a full path" in out, out[-300:])
    rc, out = run(script, there)
    ok("…an archive given is checked as before", rc == 0 and there in out, out[-400:])
with open(os.path.join(proj, ".env"), "w") as fh:
    fh.write(plain_env)
for script in ("manage/verify_backup.sh", "manage/restore_check.sh"):
    rc, out = run("env", "-u", "HOME", script, there)
    ok(f"{script}, an archive given and no HOME: the backup folder is not looked for", rc == 0 and there in out, out[-400:])
readers = {}
for f in ("backup.sh", "verify_backup.sh", "restore_check.sh"):
    with open(os.path.join(HERE, "manage", f), encoding="utf-8") as fh:
        readers[f] = 'bc_dir "$project"' in fh.read()
ok("the three scripts take the backup folder from one function (backup_crypt.sh bc_dir)", all(readers.values()), readers)
os.remove(os.path.join(proj, "data", "audit.head"))
backup()                                       # its own entry is the next one: the log is whole now, with a past event...
time.sleep(1.1)
rc, out, D = backup()                          # ...and in this archive
rc, out = run("manage/restore_check.sh", D)
ok("restore_check.sh, a log with a past event: a WARN row that names it, still restorable", rc == 0 and "WARN  audit log" in out
   and "Past event at entry" in out, out[-900:])
shutil.rmtree(tmp, ignore_errors=True)
for line in gpg_why:                          # at the end: a suite keeps a failed row's last lines only
    print(f"  why: {line}")
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
