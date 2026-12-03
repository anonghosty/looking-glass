#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The backup public key is read from a place the service cannot write: BACKUP_PUBLIC_KEY in .env, else
backup_public_key at the top of the platform folder (manage/backup_crypt.sh); data/backup_public_key is never read.
The update (deploy/update_libraries.sh) moves a key an earlier release kept in data/ to the new place once, a plain file
only, never through a link. In temporary folders, with stand-ins for the library steps.
Run: .venv/bin/python tests/check_backup_key_place.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []
KEY = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def write(p, text, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)
    os.chmod(p, mode)


def pubkey(project):
    r = subprocess.run(["bash", "-c", '. "$1/manage/backup_crypt.sh"; bc_pubkey "$2"', "x", HERE, project],
                       capture_output=True, text=True, timeout=30)
    return r.stdout.strip()


W = tempfile.mkdtemp(prefix="lg-backup-key-")
try:
    print("1. Where backups read the key")
    p = os.path.join(W, "p1")
    write(os.path.join(p, "data", "backup_public_key"), KEY)
    write(os.path.join(p, ".env"), "ACCESS_MODE=local\n")
    ok("a key only in data/backup_public_key: not read", pubkey(p) == "", pubkey(p))
    write(os.path.join(p, "backup_public_key"), KEY)
    ok("backup_public_key beside .env: read", pubkey(p) == os.path.join(p, "backup_public_key"), pubkey(p))
    write(os.path.join(p, "keys", "mine.pub"), KEY)
    write(os.path.join(p, ".env"), "ACCESS_MODE=local\nBACKUP_PUBLIC_KEY=keys/mine.pub\n")
    ok("BACKUP_PUBLIC_KEY in .env (relative to the folder): still read first", pubkey(p) == os.path.join(p, "keys", "mine.pub"), pubkey(p))
    write(os.path.join(p, ".env"), f"BACKUP_PUBLIC_KEY={os.path.join(p, 'keys', 'mine.pub')}\n")
    ok("BACKUP_PUBLIC_KEY in .env (a full path): read", pubkey(p) == os.path.join(p, "keys", "mine.pub"), pubkey(p))
    src = open(os.path.join(HERE, "manage", "backup_crypt.sh"), encoding="utf-8").read()
    body = src[src.index("bc_pubkey() {"):src.index("}", src.index("bc_pubkey() {"))]
    ok("the rule: bc_pubkey never names data/", "data/" not in body, body)

    print("2. The update moves an earlier key once")
    def project(name):
        q = os.path.join(W, name)
        write(os.path.join(q, "deploy", "update_libraries.sh"), open(os.path.join(HERE, "deploy", "update_libraries.sh")).read(), 0o755)
        # the update's own steps that are not library steps run as shipped (env_backups.py: the copies of .env move
        # into env_backups/ once); only the library steps are stand-ins
        write(os.path.join(q, "deploy", "env_backups.py"), open(os.path.join(HERE, "deploy", "env_backups.py")).read(), 0o755)
        for stub in ("deploy/safe_libraries.py", "deploy/stale_files.py", "deploy/service_unit.py", "tests/check_libraries.py"):
            write(os.path.join(q, *stub.split("/")), "import sys\nsys.exit(0)\n")
        os.makedirs(os.path.join(q, ".venv", "bin"))
        os.symlink(sys.executable, os.path.join(q, ".venv", "bin", "python"))
        write(os.path.join(q, "requirements.lock"), "")
        return q

    def update(q):
        return subprocess.run(["bash", os.path.join(q, "deploy", "update_libraries.sh")], capture_output=True, text=True,
                              timeout=120, cwd=q)
    q = project("p2")
    write(os.path.join(q, "data", "backup_public_key"), KEY)
    r = update(q)
    ok("a plain data/backup_public_key: moved beside .env, the same key, readable (644)",
       r.returncode == 0 and open(os.path.join(q, "backup_public_key")).read() == KEY
       and not os.path.exists(os.path.join(q, "data", "backup_public_key"))
       and oct(os.stat(os.path.join(q, "backup_public_key")).st_mode & 0o777) == "0o644", r.stdout + r.stderr)
    ok("…said in the update's output", "moved from data/backup_public_key" in r.stdout, r.stdout)
    r = update(q)
    ok("…once: the next update moves nothing", r.returncode == 0 and open(os.path.join(q, "backup_public_key")).read() == KEY
       and "moved" not in r.stdout.lower(), r.stdout)
    ok("…and warns of nothing", "WARNING" not in r.stdout and "WARNING" not in r.stderr, r.stdout + r.stderr)
    write(os.path.join(q, ".env.before-update-20260101"), "ACCESS_MODE=local\n", 0o644)
    r = update(q)
    ok("a copy of .env beside it: moved into env_backups/ (600) by the same update",
       os.path.isfile(os.path.join(q, "env_backups", ".env.before-update-20260101"))
       and not os.path.lexists(os.path.join(q, ".env.before-update-20260101"))
       and oct(os.stat(os.path.join(q, "env_backups", ".env.before-update-20260101")).st_mode & 0o777) == "0o600", r.stdout + r.stderr)
    r = update(q)
    ok("…once: the update after that moves nothing and warns of nothing", r.returncode == 0 and "moved" not in r.stdout.lower()
       and "WARNING" not in r.stdout, r.stdout)
    q = project("p3")
    outside = os.path.join(W, "outside.pub")
    write(outside, "not a key of this installation\n")
    os.makedirs(os.path.join(q, "data"))
    os.symlink(outside, os.path.join(q, "data", "backup_public_key"))
    r = update(q)
    ok("data/backup_public_key is a link: not moved, not followed, said",
       not os.path.lexists(os.path.join(q, "backup_public_key")) and os.path.islink(os.path.join(q, "data", "backup_public_key"))
       and open(outside).read() == "not a key of this installation\n" and "is a link" in r.stdout, r.stdout + r.stderr)
    q = project("p4")
    write(os.path.join(q, "backup_public_key"), KEY)
    write(os.path.join(q, "data", "backup_public_key"), "another\n")
    r = update(q)
    ok("a key already beside .env is never replaced by data/'s", open(os.path.join(q, "backup_public_key")).read() == KEY
       and "no longer read" in r.stdout, r.stdout)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} backup key checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
