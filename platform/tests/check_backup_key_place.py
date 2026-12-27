#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The backup public key is read from a place the service cannot write: BACKUP_PUBLIC_KEY in .env, else
backup_public_key at the top of the platform folder (manage/backup_crypt.sh); data/backup_public_key is never read.
The update (deploy/update_libraries.sh) moves a key an earlier release kept in data/ to the new place once, a plain file
only, never through a link. The same update removes the pipeline's OLD run lock (<pipeline>/.pipeline.lock; the lock
is shared/.pipeline.lock) beside it as ../database or ../shadowserver: never a held one, never through a link, never
for a pipeline without shared/ (a real folder), and nothing at all in a pipeline that a further account can change.
In temporary folders, with stand-ins for the library steps.
Run: .venv/bin/python tests/check_backup_key_place.py"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tests"))
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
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
        # may the pipeline beside it be used: the real answer, from the real program
        for real, there in (("service_unit.py", "real_unit.py"), ("trusted_place.py", "trusted_place.py")):
            if os.path.exists(os.path.join(HERE, "deploy", real)):
                shutil.copy(os.path.join(HERE, "deploy", real), os.path.join(q, "deploy", there))
        write(os.path.join(q, "deploy", "service_unit.py"), "import os, runpy, sys\nif sys.argv[1:2] == ['pipeline-code']:\n"
              "    runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'real_unit.py'), run_name='__main__')\nsys.exit(0)\n")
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

    print("3. The update removes the pipeline's old run lock (the lock is shared/.pipeline.lock)")
    def pipeline(top, name, marker=True, shared=True):
        d = os.path.join(W, top, name)
        if shared:
            write(os.path.join(d, "shared", ".pipeline.lock"), "")
        write(os.path.join(d, ".pipeline.lock"), "")
        write(os.path.join(d, "requirements.lock"), "")
        if marker:
            write(os.path.join(d, "shadowserver_pipeline.py"), "")
        return d
    for top, name in (("l1", "shadowserver"), ("l2", "database")):
        d = pipeline(top, name)
        r = update(project(f"{top}/platform"))
        ok(f"../{name}: its old .pipeline.lock removed, shared/.pipeline.lock kept, said",
           r.returncode == 0 and not os.path.lexists(os.path.join(d, ".pipeline.lock"))
           and os.path.isfile(os.path.join(d, "shared", ".pipeline.lock")) and "old run lock" in r.stdout,
           r.stdout + r.stderr)
    d = pipeline("l3", "shadowserver")
    os.remove(os.path.join(d, ".pipeline.lock"))
    os.symlink(os.path.join(d, "shared", ".pipeline.lock"), os.path.join(d, ".pipeline.lock"))
    r = update(project("l3/platform"))
    ok("../shadowserver/.pipeline.lock a link: left, not followed, said",
       os.path.islink(os.path.join(d, ".pipeline.lock")) and os.path.isfile(os.path.join(d, "shared", ".pipeline.lock"))
       and "symbolic link" in r.stdout, r.stdout + r.stderr)
    d = pipeline("l4", "shadowserver")
    q = project("l4/platform")
    # -o: the sleep does not inherit the lock, so killing flock frees it
    holder = subprocess.Popen(["flock", "-o", os.path.join(d, ".pipeline.lock"), "sleep", "60"],
                              stdin=subprocess.DEVNULL)
    took = None
    try:
        r = None
        for _ in range(50):                    # wait until the holder has it
            if subprocess.run(["flock", "-n", os.path.join(d, ".pipeline.lock"), "true"]).returncode != 0:
                t0 = time.monotonic()
                r = update(q)
                took = time.monotonic() - t0
                break
            time.sleep(0.1)
    finally:
        holder.kill(); holder.wait()
    # never waited for: the whole update (stand-ins) takes about 0.2 s; 5 s leaves 25x room for a slow machine and still
    # catches a bounded wait (flock -w 10); the holder keeps the lock 60 s
    ok("../shadowserver/.pipeline.lock held by a run: kept, never waited for (the update returns within 5 s), said",
       r is not None and r.returncode == 0 and os.path.isfile(os.path.join(d, ".pipeline.lock"))
       and took is not None and took < 5 and "holds the old run lock" in r.stdout,
       (took, r and (r.stdout + r.stderr)))
    d = pipeline("l5", "shadowserver", marker=False)
    r = update(project("l5/platform"))
    ok("a ../shadowserver with requirements.lock but no shadowserver_pipeline.py: its .pipeline.lock untouched",
       os.path.isfile(os.path.join(d, ".pipeline.lock")) and "old run lock" not in r.stdout, r.stdout + r.stderr)
    # a pipeline older than shared/: the top-level file is still its run lock (pipeline_link.lock_path), kept
    for top, name in (("l6", "shadowserver"), ("l7", "database")):
        d = pipeline(top, name, shared=False)
        r = update(project(f"{top}/platform"))
        ok(f"../{name} without shared/: its .pipeline.lock kept, no 'the lock is ... now' line",
           r.returncode == 0 and os.path.isfile(os.path.join(d, ".pipeline.lock")) and "old run lock" not in r.stdout
           and "/shared/.pipeline.lock now" not in r.stdout, r.stdout + r.stderr)
    d = pipeline("l8", "shadowserver", shared=False)
    write(os.path.join(W, "l8", "elsewhere", ".pipeline.lock"), "")
    os.symlink(os.path.join(W, "l8", "elsewhere"), os.path.join(d, "shared"))
    r = update(project("l8/platform"))
    ok("../shadowserver/shared a link (not a real folder): its .pipeline.lock kept",
       r.returncode == 0 and os.path.isfile(os.path.join(d, ".pipeline.lock")) and "old run lock" not in r.stdout,
       r.stdout + r.stderr)

    print("4. A pipeline beside the platform that a further account can change: nothing of it is started or changed")
    d = pipeline("l9", "database")
    q, ran = project("l9/platform"), os.path.join(W, "l9", "ran")
    write(os.path.join(d, "shared_files.py"), f"open({ran!r}, 'w').close()\n")
    write(os.path.join(d, ".env.before-x"), "MAIL_AUTH=log\n")
    for x, what in ((os.path.join(d, "shared_files.py"), "a program in it"), (d, "its folder")):
        os.chmod(x, 0o777)
        r = update(q)
        ok(f"every account can write {what}: the update goes on without it and says why",
           r.returncode == 0 and not os.path.exists(ran) and os.path.exists(os.path.join(d, ".env.before-x")) and os.path.exists(os.path.join(d, ".pipeline.lock"))
           and f"WARNING: {d} was left as it is, its libraries too: an account other than" in r.stdout, r.stdout + r.stderr)
        os.chmod(x, 0o755)
    r = update(q)
    ok("…put right: its shared files are written, its copy of .env and its old lock are looked after again", r.returncode == 0 and os.path.exists(ran)
       and os.path.exists(os.path.join(d, "env_backups", ".env.before-x")) and not os.path.exists(os.path.join(d, ".pipeline.lock"))
       and "was left as it is" not in r.stdout, r.stdout + r.stderr)

    print("5. Two accounts: the platform's cannot change the pipeline's folder")
    d = pipeline("l10", "database")
    q, ran = project("l10/platform"), os.path.join(W, "l10", "ran")
    mark = f"import sys\nopen({ran!r}, 'a').write(' '.join(sys.argv) + '\\n')\n"
    # as safe_libraries.py does when libraries are due: the new environment is made in .venvs/ beside .venv
    write(os.path.join(q, "deploy", "safe_libraries.py"), mark + "import os\nif 'database' in sys.argv:\n"
          "    os.makedirs(os.path.join(os.path.dirname(sys.argv[sys.argv.index('--venv') + 1]), '.venvs'))\n")
    for n in ("deploy/stale_files.py", "tests/check_libraries.py"):
        write(os.path.join(q, *n.split("/")), mark)
    write(os.path.join(d, "shared_files.py"), mark)
    for bits, own in ((0o555, False), (0o755, True)):
        os.chmod(d, bits)
        r = update(q)
        os.chmod(d, 0o755)
        did = open(ran).read()
        os.remove(ran)
        steps = ["--part platform" in did, "stale_files.py" in did, "check_libraries.py" in did]
        there = ["--part database" in did, "shared_files.py" in did, not os.path.exists(os.path.join(d, ".pipeline.lock"))]
        ok("…it can: the pipeline's libraries, shared files and old lock are looked after, no note" if own else
           "nothing is started or changed there, the update goes on to its end and names the command for the other account",
           r.returncode == 0 and all(steps) and there == [own] * 3
           and (f"cannot change {d} (it belongs to " in r.stdout and f"cd {d} && python3 safe_libraries.py install" in r.stdout) != own,
           (r.returncode, did, r.stdout + r.stderr))
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} backup key checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
