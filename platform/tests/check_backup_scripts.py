#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The backup scripts as an operator runs them (manage/backup.sh, verify_backup.sh, restore_check.sh), on a throwaway
installation: a signed backup verifies and rehearses as restorable; a genuine checksum and signature placed beside
ANOTHER archive fail (the checksum is bound to the archive checked: security review of edd2d57); an archive changed
under its own name fails; an unsigned backup, or one with no public key, fails unless --allow-unsigned is given.
The rehearsal also says whether the saved keys open with the .env of the backup: none, all, another secret, a damaged file; no key is
printed, nothing is asked or written. It and verify_backup.sh refuse root before anything of the installation runs. The rehearsal takes its modules from the installation it
belongs to (not from the folder it is started in, nor from the backup) and leaves that installation as it was.
Needs ssh-keygen (openssh-client). Run: .venv/bin/python tests/check_backup_scripts.py"""
import hashlib
import io
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tarfile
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
for f in ("audit_checkpoint.py", "audit_verifier.py", "audit_chain.py", "filesig.py", "stored_text.py", "backup_fresh.py", "audit_key_place.py", "backup_gpg.py"):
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
    ok(f"{kind}: the wrong key: not restorable", rc != 0 and "NOT CHECKED: it did not open here" in out and "wrong key" not in out and "NOT restorable" not in out, out[-600:])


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
# all that opens a copy: age in one script, GnuPG in one module, and lg_keep.py, which goes alone to another computer
direct = []
for d_, folders, names in os.walk(HERE):
    folders[:] = [x for x in folders if x not in ("tests", "data", "node_modules", "static") and not x.startswith(".")]
    for n in names:
        if n.endswith((".py", ".sh")):
            with open(os.path.join(d_, n), encoding="utf-8", errors="replace") as fh:
                if any(re.search(r"--decrypt\b|\bage[\s\"',]+-d\b", x.split("#", 1)[0]) for x in fh):
                    direct.append(os.path.relpath(os.path.join(d_, n), HERE))
# what gpg says while it encrypts can name the key's owner: a terminal shows it, a journal or a log does not. A stand-in gpg repeats the key and refuses it
owner = ("Made-up Owner", "made-up.owner@example.org")
key_, stand_ = os.path.join(tmp, "owner.asc"), os.path.join(tmp, "naming")
os.makedirs(stand_)
with open(key_, "w") as fh:
    fh.write(f"-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: {owner[0]} <{owner[1]}>\n-----END PGP PUBLIC KEY BLOCK-----\n")
with open(os.path.join(stand_, "gpg"), "w") as fh:
    fh.write('#!/bin/bash\nwhile [[ $# -gt 1 && "$1" != --recipient-file ]]; do shift; done\ncat "$2" >&2\nexit 2\n')
os.chmod(os.path.join(stand_, "gpg"), 0o755)
naming = {**env, "PATH": stand_ + os.pathsep + env.get("PATH", "")}
seal_ = ["bash", "-c", '. "$1"; bc_encrypt "$2"', "_", os.path.join(proj, "manage", "backup_crypt.sh"), key_]
r = subprocess.run(seal_, env=naming, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
ok("the encryption is refused into a log: the exit code and where to look, no name and no address", r.returncode == 2 and r.stdout == "" and "ended with 2" in r.stderr
   and "on a terminal" in r.stderr and not any(x in r.stderr for x in owner), (r.returncode, r.stderr))
master, slave = os.openpty()
r = subprocess.run(seal_, env=naming, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=slave, timeout=60)
os.close(slave)
shown_ = os.read(master, 4096).decode("utf-8", "replace")
os.close(master)
ok("...on a terminal: its own words", r.returncode == 2 and all(x in shown_ for x in owner), (r.returncode, shown_))
ok("no other program opens an encrypted copy by itself", sorted(direct) == ["backup_gpg.py", os.path.join("deploy", "lg_keep.py"), os.path.join("manage", "backup_crypt.sh")], direct)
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

print("The saved keys of a backup: do they open with its .env?")
sys.path.insert(0, HERE)
import connectors  # noqa: E402
import source_keys  # noqa: E402
SECRET, OTHER = "ab" * 32, "cd" * 32
PLANTED = {"nvd": ["planted-nvd-0123456789"], "geolite": ["91827364", "planted_geolite_0123456789"], "a1b2c3d4": ["planted-misp-0123456789"], "b1b2c3d4": ["planted-opencti-0123456789"]}
SAID, NET = [], os.path.join(tmp, "asked.txt")
inst, src = os.path.join(tmp, "installation", "platform"), os.path.join(tmp, "source")
os.makedirs(os.path.join(inst, ".venv", "bin"))
os.makedirs(src)
shutil.copytree(os.path.join(proj, "manage"), os.path.join(inst, "manage"))
for f in os.listdir(HERE):
    if f.endswith(".py"):
        shutil.copy(os.path.join(HERE, f), inst)
hook = os.path.join(tmp, "hook")
os.makedirs(hook)
with open(os.path.join(hook, "sitecustomize.py"), "w") as fh:        # every name looked up and every connection is written down
    fh.write(f"import sys\ndef seen(event, _args):\n    if event in ('socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname'):\n        open({NET!r}, 'a').write(event)\nsys.addaudithook(seen)\n")
with open(os.path.join(inst, ".venv", "bin", "python"), "w") as fh:
    # python -I reads no PYTHONPATH: a program on standard input gets the hook in front of it
    fh.write(f'#!/bin/bash\nfor a in "$@"; do\n  if [[ "$a" = - ]]; then cat "{hook}/sitecustomize.py" - | "{sys.executable}" "$@"; exit; fi\ndone\n')
    fh.write(f'PYTHONPATH="{hook}${{PYTHONPATH:+:$PYTHONPATH}}" exec "{sys.executable}" "$@"\n')
os.chmod(os.path.join(inst, ".venv", "bin", "python"), 0o755)
box = source_keys.Box(os.path.join(src, "source_keys.enc"), {"CONNECTOR_KEY_SECRET": SECRET})
for name in ("nvd", "geolite"):
    box.save(name, PLANTED[name], "Made-up Person", 1)
places = connectors.Targets(os.path.join(src, "connectors.json"))
vault = connectors.Vault(os.path.join(src, "connector_keys.enc"), {"CONNECTOR_KEY_SECRET": SECRET})
for tid, address in (("a1b2c3d4", "https://misp.example.org/"), ("b1b2c3d4", "https://opencti.example.org/")):
    places.save(tid, {"name": "Made up", "kind": "misp", "address": address, "tlp": "amber"})
    vault.put(tid, PLANTED[tid][0], address)
FILES = {}
for f in ("source_keys.enc", "source_keys.json", "connector_keys.enc", "connectors.json"):
    with open(os.path.join(src, f), "rb") as fh:
        FILES[f] = fh.read()


def tree(folder):
    return sorted((os.path.join(p, f), os.stat(os.path.join(p, f)).st_mtime_ns) for p, _d, fs in os.walk(folder) for f in fs)


def rehearsed(files, secret=SECRET, at=inst, cwd=tmp, more=(), given=env, options=(), pub=()):
    """({row: (state, words)}, exit code) of restore_check.sh for a backup with these files of data/ and this secret in its .env."""
    with open(os.path.join(proj, "data", "users.json"), "rb") as fh:
        whole = {".env": f"PORT=5000\nCONNECTOR_KEY_SECRET={secret}\n".encode(), "data/users.json": fh.read(), "data/roles.json": b"{}", "data/settings.json": b"{}", "data/organisation.json": b"{}",
                 **{f"data/{n}": b for n, b in files.items()}, **dict(more)}
    arch = os.path.join(tmp, "made-up.tar.gz")
    with tarfile.open(arch, "w:gz") as t:
        for n, b in whole.items():
            info = tarfile.TarInfo(f"platform/{n}")
            info.size, info.mode = len(b), 0o600
            t.addfile(info, io.BytesIO(b))
    with open(arch, "rb") as fh:
        total = hashlib.sha256(fh.read()).hexdigest()
    with open(arch + ".sha256", "w") as fh:
        fh.write(f"{total}  made-up.tar.gz\n")
    before = tree(inst)
    r = subprocess.run([os.path.join(at, "manage", "restore_check.sh"), "--allow-unsigned", *options, arch, *pub], cwd=cwd, env=given, capture_output=True, text=True, timeout=120)
    SAID.append(r.stdout + r.stderr)
    if tree(inst) != before:
        SAID.append("WRITTEN IN THE INSTALLATION")
    lines = [x for x in r.stdout.splitlines() if " keys: " in x or " saved keys " in x]
    return {x[8:30].strip(): (x[2:7].strip(), x[31:]) for x in lines}, r.returncode, r.stdout[-900:]


S, C = "keys: outside sources", "keys: connectors"
got, rc, out = rehearsed({})
ok("none saved: said for both, restorable", got == {S: ("OK", "none saved"), C: ("OK", "none saved")} and rc == 0, out)
got, rc, out = rehearsed({"source_keys.json": b"[]", "source_keys.enc": b"{}", "connector_keys.enc": b"{}"})
ok("every key removed again: the same", got == {S: ("OK", "none saved"), C: ("OK", "none saved")} and rc == 0, out)
got, rc, out = rehearsed(FILES)
ok("all open: how many, the sources by name, the connectors by number only", got == {S: ("OK", "2 saved, all open (NVD, MaxMind GeoLite)"), C: ("OK", "2 saved, all open")} and rc == 0, out)
got, rc, out = rehearsed(FILES, OTHER)
ok("another secret in .env: how many, why, and what to do, for both; a warning", rc == 0 and set(got) == {S, C} and all(state == "WARN" and "2 of 2 cannot be opened" in words
   and "is not the one they were saved under. Put the old CONNECTOR_KEY_SECRET back into .env, or enter the keys again" in words for state, words in got.values()), out)
got, rc, out = rehearsed(FILES, "")
ok("no secret in .env: said so", rc == 0 and all(state == "WARN" and "the .env has no secret for them" in words for state, words in got.values()) and len(got) == 2, out)
moved = json.loads(FILES["connectors.json"])
moved["targets"]["b1b2c3d4"]["address"] = "https://other.example.org/"
got, rc, out = rehearsed({**FILES, "connectors.json": json.dumps(moved).encode()})
ok("one target's address changed: that one, and the secret is not blamed", rc == 0 and got[S][0] == "OK" and got[C][0] == "WARN" and "1 of 2 cannot be opened: the secret in .env is right" in got[C][1], out)
for name, text in (("cut off", b'{"nvd": {"v": 2'), ("not of this form", b"[1]"), ("not text", b"\xff\xfe{")):
    got, rc, out = rehearsed({**FILES, "source_keys.enc": text})
    ok(f"the sources' file is {name}: a failure that names it; the connectors' are still checked", rc == 1 and got[S][0] == "FAIL" and "source_keys.enc is damaged" in got[S][1] and got[C] == ("OK", "2 saved, all open"), out)
    got, rc, out = rehearsed({**FILES, "connector_keys.enc": text})
    ok("...the connectors' file: the same", rc == 1 and got[C][0] == "FAIL" and "connector_keys.enc is damaged" in got[C][1] and got[S][0] == "OK", out)
got, rc, out = rehearsed({n: b for n, b in FILES.items() if n != "source_keys.enc"})
ok("the sources' file is not in the backup, though keys were saved: said, by name", rc == 0 and got[S][0] == "WARN" and "NVD" in got[S][1] and "missing" in got[S][1], out)
got, rc, out = rehearsed(FILES, at=proj)
ok("a folder without the program: not checked, and said so, never as lost", rc == 0 and list(got) == ["saved keys"] and got["saved keys"][0] == "WARN" and "not checked" in got["saved keys"][1], out)
told = "\n".join(SAID)
hidden = [x for parts in PLANTED.values() for x in parts] + [SECRET, OTHER, "a1b2c3d4", "b1b2c3d4", "misp.example.org", "other.example.org"]
ok("no key, part of the secret, target or address in anything it printed", not [x for x in hidden if x in told or x[:12] in told], [x[:6] for x in hidden if x[:12] in told])
ok("nothing was looked up, asked or written", not os.path.exists(NET) and "WRITTEN IN" not in told, os.path.exists(NET))
r = subprocess.run([os.path.join(inst, ".venv", "bin", "python"), "-I", "-B", "-"], input=b"import socket; socket.getaddrinfo('127.0.0.1', 1)", env=env, capture_output=True, timeout=60)
ok("...and a look-up would have been seen", os.path.exists(NET), r.stderr[-300:])

print("A damaged line of the audit log: known by an entry of the log, or not")
import audit_checkpoint  # noqa: E402
import audit_verifier  # noqa: E402
PIECE = '{"t": 1, "event": "logo'                                    # what a crash left of an entry: always the fourth line here
trusted = os.path.join(inst, "data", "audit_signing", "signing_key.pub")
os.makedirs(os.path.dirname(trusted))


def damaged_log(steps, user="lg-test-chief", place="entry 4", piece=PIECE, change=(b"", b""), other_key=False, copy=None, given=""):
    """restore_check.sh on a backup whose log was made in these steps: e an entry, x a line cut off, k "known", c a
    checkpoint. change: bytes of audit.log replaced afterwards. copy: which checkpoint is given as the one kept elsewhere, what
    is changed in it, whether its signature is there.
    given: the public key lies only at this path below another folder, where the script is started with it. (exit code, the audit log's row, the RESULT line, the verifier's own word, the copy's row)."""
    at = tempfile.mkdtemp(dir=tmp)
    signer = audit_checkpoint.Signer(at)
    for step in steps:
        audit = audit_checkpoint._CliAudit(at)                       # opened anew each time, as after a restart
        if step == "x":
            with open(audit.chain.path, "a", encoding="utf-8") as fh:
                fh.write(PIECE)
        elif step == "c":
            signer.make(audit, force=True)
        elif step == "k":
            audit.add("audit_damage_known", user=user, target=place, detail=f"SHA-256 {audit_verifier.sha(piece)}: made up")
        else:
            audit.add("logout", user="lg-test-clerk")
    if other_key:
        signer = audit_checkpoint.Signer(tempfile.mkdtemp(dir=tmp))
        signer.ensure_key()
    start = tempfile.mkdtemp(dir=tmp) if given else tmp
    if given:
        os.makedirs(os.path.dirname(os.path.join(start, given)), exist_ok=True)
        if os.path.exists(trusted):
            os.remove(trusted)
    shutil.copy(signer.pub, os.path.join(start, given) if given else trusted)
    with open(os.path.join(at, "audit.log"), "rb") as fh:
        log = fh.read()
    with open(os.path.join(at, "audit.log"), "wb") as fh:
        fh.write(log.replace(*change, 1) if change[0] else log)
    files = {}
    for p, _d, fs in os.walk(at):
        for f in fs:
            if os.path.basename(p) != "audit_signing" and not f.endswith(".lock"):
                with open(os.path.join(p, f), "rb") as fh:
                    files[os.path.relpath(os.path.join(p, f), at)] = fh.read()
    options = ()
    if copy:
        which, other, signed = copy
        name = sorted(f for f in os.listdir(signer.dir) if f.endswith(".json"))[which]
        kept = os.path.join(tempfile.mkdtemp(dir=tmp), name)
        with open(os.path.join(signer.dir, name), encoding="utf-8") as fh:
            said = fh.read()
        with open(kept, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({**json.loads(said), **other}) if other else said)
        if signed:
            shutil.copy(os.path.join(signer.dir, name + ".sig"), kept + ".sig")
        options = ("--checkpoint", kept)
    _got, code, _out = rehearsed(files, options=options, cwd=start, pub=(given,) if given else ())
    said = SAID[-1].splitlines()
    return (code, "".join(x for x in said if x[8:30].strip() == "audit log"), "".join(x for x in said if x.startswith("RESULT")),
            audit_verifier.word(audit_verifier.check(at)), "".join(x for x in said if x[8:30].strip() == "checkpoint copy"))


def refused(got, word="damaged"):
    return got[0] == 1 and got[1].startswith("  FAIL ") and "recorded as known" not in got[1] + got[2] and "NOT restorable" in got[2] and got[3] == word


today = time.strftime("%Y-%m-%d", time.gmtime())
got = damaged_log("eeexekc")
today = (today, time.strftime("%Y-%m-%d", time.gmtime()))             # midnight may pass meanwhile
ok("recorded, with a checkpoint after it: WARN with the date and whose word it is, restorable, and the RESULT line says it", got[0] == 0 and got[1].startswith("  WARN ") and "NOT verified. 1 damaged line" in got[1]
   and any(f"1 damaged line, recorded as known on {x} by this server's own log. " in got[1]
           and got[2].startswith(f"RESULT: restorable; the audit log has 1 damaged line, recorded as known on {x} by this server's own log. ") for x in today), got)
ok("...the verifier's own answer stays: damaged", got[3] == "damaged", got)
got = damaged_log("eeexekc", given="keys/signing_key.pub")
ok("the public key given by a path of the folder the script is started in: found, the same answer", got[0] == 0 and got[1].startswith("  WARN ") and "by this server's own log. " in got[1], got)
for label, how in (("not said to be known", {"steps": "eeexec"}),
                   ("a second damaged line behind the known one", {"steps": "eeexekcxec"}),
                   ("the entry names other bytes than the line has now", {"steps": "eeexekc", "piece": PIECE + "u"}),
                   ("the entry names another place", {"steps": "eeexekc", "place": "entry 3"}),
                   ("the entry is older than the damage", {"steps": "eekxec"}),
                   ("the entry is Looking Glass's own, nobody's", {"steps": "eeexekc", "user": "Looking Glass"}),
                   ("no checkpoint after the entry", {"steps": "eeexecke"}),
                   ("the checkpoint is signed with another key than the reader's", {"steps": "eeexekc", "other_key": True})):
    got = damaged_log(**how)
    ok(f"{label}: FAIL, not restorable as it is", refused(got), got)
CONFIRMED = "by this server's own log, confirmed by a copy kept off this server. "
got = damaged_log("eeexekc", copy=(-1, {}, True))
ok("a checkpoint kept elsewhere that covers the record: both lines say so, still a WARN", got[0] == 0 and got[1].startswith("  WARN ") and CONFIRMED in got[1] and CONFIRMED in got[2]
   and got[4].startswith("  OK "), got)
for label, how, state in (("one from before the record", {"steps": "eeecxekc", "place": "entry 6", "copy": (0, {}, True)}, "OK"),
                          ("one without its signature", {"steps": "eeexekc", "copy": (-1, {}, False)}, "WARN")):
    got = damaged_log(**how)
    ok(f"{label}: confirms nothing, the server's own word stays", got[0] == 0 and "by this server's own log. " in got[1] and "confirmed" not in got[1] + got[2]
       and got[4].startswith(f"  {state} "), got)
for label, other in (("another entry than the log has there", {"head": "1" * 64}), ("an entry beyond the end", {"entry": 1000}), ("something else changed in it", {"made": 1})):
    for steps in ("eeexekc", "eeec"):
        got = damaged_log(steps, copy=(-1, other, True))
        ok(f"a copy with {label}, the log {'damaged' if 'x' in steps else 'whole'}: FAIL", got[0] == 1 and got[4].startswith("  FAIL ") and "NOT restorable" in got[2] and "confirmed" not in got[1], got)
r = subprocess.run([os.path.join(inst, "manage", "restore_check.sh"), "--checkpoint", trusted, A], cwd=tmp, env=env, capture_output=True, text=True, timeout=60)
ok("a file of the installation itself is no copy kept elsewhere: refused", r.returncode == 2 and "belongs to this installation" in r.stderr, (r.returncode, r.stderr[-300:]))
with open(os.path.join(HERE, "manage", "restore_check.sh"), encoding="utf-8") as fh:
    ok("the part that reads the unpacked copy runs isolated (-I) and compiles nothing beside the code", '"$py" -I -X "$LG_PYX" - "$r/data"' in fh.read())
got = damaged_log("eeexekc", change=(PIECE.encode(), PIECE.replace("logo", "lodo").encode()))
ok("the known line changed again: FAIL, and the verifier calls it a break", refused(got, "BROKEN"), got)
shutil.rmtree(os.path.join(inst, "data"))

print("restore_check.sh and verify_backup.sh as root")
rooted, ran, fake = os.path.join(tmp, "rooted", "platform"), os.path.join(tmp, "ran.txt"), os.path.join(tmp, "fakebin")
for d in ("manage", "deploy", "data", os.path.join(".venv", "bin")):
    os.makedirs(os.path.join(rooted, d))
for f in ("restore_check.sh", "verify_backup.sh"):
    shutil.copy(os.path.join(HERE, "manage", f), os.path.join(rooted, "manage"))
    os.chmod(os.path.join(rooted, "manage", f), 0o755)
for f in (os.path.join("manage", "backup_crypt.sh"), os.path.join("deploy", "pycache.sh"), os.path.join(".venv", "bin", "python")):   # each says that it ran
    with open(os.path.join(rooted, f), "w") as fh:
        fh.write(f'#!/bin/bash\necho "{f}" >> "{ran}"\n')
    os.chmod(os.path.join(rooted, f), 0o755)
os.makedirs(fake)
with open(os.path.join(fake, "id"), "w") as fh:                      # root is stood in for, as in check_backup_sh.py
    fh.write('#!/bin/sh\nif [ "${1:-}" = -u ]; then echo 0; else exec /usr/bin/id "$@"; fi\n')
os.chmod(os.path.join(fake, "id"), 0o755)
for f in ("restore_check.sh", "verify_backup.sh"):
    cmd = [os.path.join(rooted, "manage", f), "--allow-unsigned", A]
    r = subprocess.run(cmd, cwd=tmp, env=dict(env, PATH=fake + os.pathsep + env.get("PATH", "")), capture_output=True, text=True, timeout=60)
    ok(f"{f}: refused with exit 2, naming the user to run it as", r.returncode == 2 and "NOT CHECKED: refused as root" in r.stderr and f"sudo -u {pwd.getpwuid(os.getuid()).pw_name} " in r.stderr
       and not r.stdout, (r.returncode, r.stdout[-200:], r.stderr[-300:]))
    ok("...before anything of the installation ran", not os.path.exists(ran))
    subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, timeout=60)
    ok("...and it would have been seen: as another user it runs", os.path.exists(ran))
    os.remove(ran)

print("restore_check.sh and verify_backup.sh started in another folder, and what they leave")
own, start, temp, loaded = (os.path.join(tmp, *p) for p in (("own", "platform"), ("start",), ("temp",), ("loaded.txt",)))
shutil.copytree(inst, own)
for d in (start, temp, os.path.join(own, "data"), os.path.join(own, "deploy")):
    os.makedirs(d)
shutil.copy(os.path.join(HERE, "deploy", "pycache.sh"), os.path.join(own, "deploy"))
with open(os.path.join(own, ".env"), "w") as fh:
    fh.write(f"PORT=5000\nCONNECTOR_KEY_SECRET={SECRET}\n")
for f, b in FILES.items():
    with open(os.path.join(own, "data", f), "wb") as fh:
        fh.write(b)
with open(os.path.join(own, "source_keys.py"), encoding="utf-8") as fh:
    code = fh.read()
ok("its own source_keys.py is marked", code.count('Key("NVD", ') == 1)
with open(os.path.join(own, "source_keys.py"), "w", encoding="utf-8") as fh:
    fh.write(code.replace('Key("NVD", ', 'Key("NVD of this installation", '))
DECOY = f"open({loaded!r}, 'a').write(__file__ + chr(10))\n".encode()
NAMES = ("source_keys", "connectors", "key_vault", "config_page", "audit_verifier", "audit_checkpoint", "dotenv", "json", "hashlib", "subprocess", "tarfile")
for n in NAMES:
    with open(os.path.join(start, f"{n}.py"), "wb") as fh:
        fh.write(DECOY)
bare = {k: v for k, v in env.items() if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX")} | {"TMPDIR": temp}


def whole(folder):
    """{path: mode and content} of everything in it, folders too."""
    out = {}
    for p, ds, fs in os.walk(folder):
        out.update({os.path.join(p, x): (os.stat(os.path.join(p, x)).st_mode, "a folder") for x in ds})
        for f in fs:
            with open(os.path.join(p, f), "rb") as fh:
                out[os.path.join(p, f)] = (os.stat(fh.fileno()).st_mode, hashlib.sha256(fh.read()).hexdigest())
    return out


before = whole(own)
got, rc, out = rehearsed(FILES, at=own, cwd=start, more=[(f"{n}.py", DECOY) for n in NAMES], given=bare)
ok("its modules are its own installation's", rc == 0 and got[S] == ("OK", "2 saved, all open (NVD of this installation, MaxMind GeoLite)") and got[C] == ("OK", "2 saved, all open"), out)
r = subprocess.run([os.path.join(own, "manage", "restore_check.sh"), A, os.path.join(proj, "data", "audit_signing", "signing_key.pub")], cwd=start, env=bare, capture_output=True, text=True, timeout=120)
ok("...a signed backup too, with the key's fingerprint", re.search(r"OK +signature +valid \(key [^?)]", r.stdout), r.stdout[-900:])
verify = [os.path.join(own, "manage", "verify_backup.sh"), A, os.path.join(proj, "data", "audit_signing", "signing_key.pub")]
r = subprocess.run(verify, cwd=start, env=bare, capture_output=True, text=True, timeout=120)
ok("verify_backup.sh reads the archive there too", r.returncode == 0 and "signature: valid" in r.stdout and re.search(r"^files: [1-9]", r.stdout, re.M), (r.returncode, r.stdout[-600:], r.stderr[-300:]))
said = ""
if os.path.exists(loaded):
    with open(loaded) as fh:
        said = fh.read()
ok("no module of the folder it was started in, and none out of the backup, was loaded", not said, said)
after = whole(own)
ok("the installation is as it was: every file, folder and mode, no __pycache__, no lock file", after == before, sorted(set(after.items()) ^ set(before.items()))[:6])
ok("no unpacked backup is left", os.listdir(temp) == [], os.listdir(temp))
# without -B on purpose (tests/pycache_known.json): the row needs the cache file, in this throwaway copy; -S: no lg_no_pycache.pth of this
# environment (deploy/safe_libraries.py), which keeps every other start from writing one
r = subprocess.run([os.path.join(own, ".venv", "bin", "python"), "-S", "-c", "import filesig"], cwd=own, env=bare, capture_output=True, text=True, timeout=60)
ok("...and a cache file would have been seen: a plain import writes one", r.returncode == 0 and os.path.isdir(os.path.join(own, "__pycache__")), (r.returncode, r.stderr[-300:]))
r = subprocess.run([os.path.join(own, ".venv", "bin", "python"), "-B", "-c", "import json"], cwd=start, env=bare, capture_output=True, timeout=60)
ok("...as a module of the folder it was started in", os.path.exists(loaded), r.stderr[-300:])
os.remove(loaded)
with open(verify[0], encoding="utf-8") as fh:
    text = fh.read()
with open(verify[0], "w", encoding="utf-8") as fh:
    fh.write(text.replace(' -I -X "$LG_PYX" -c', " -c"))
subprocess.run(verify, cwd=start, env=bare, capture_output=True, timeout=120)
ok("...also by verify_backup.sh, were it not isolated", os.path.exists(loaded))
shutil.rmtree(tmp, ignore_errors=True)
for line in gpg_why:                          # at the end: a suite keeps a failed row's last lines only
    print(f"  why: {line}")
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
