#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Pruning of the backup folder (backup_files.py, run by manage/backup.sh after a good backup), on planted stand-in
archives (empty files with backup names; no real age needed): keeps the newest BACKUP_KEEP, keeps every one younger
than BACKUP_KEEP_DAYS, deletes only its own names (and their .sha256 / .sha256.sig), never through a link, never
after a failed backup; the platform and the database archives each by their own pattern.
Run: .venv/bin/python tests/check_backup_prune.py"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)} of {checks} backup prune checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


try:
    import backup_files as BFL
except ImportError as e:
    ok("backup_files.py is there", False, e)
    done()

NOW = 1_800_000_000
NAME = "platform"


def stamp(age_days, now=NOW):
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime(now - age_days * 86400 - 3600)) + "UTC"


def plant(d, age_days, kind="platform", ext=".age", now=NOW):
    f = f"{NAME}-{stamp(age_days, now)}.tar.gz{ext}" if kind == "platform" else f"{NAME}-db-{stamp(age_days, now)}.archive.gz{ext}"
    for x in (f, f + ".sha256", f + ".sha256.sig"):
        open(os.path.join(d, x), "w").write("x")
    return f


W = tempfile.mkdtemp(prefix="lg-backup-prune-")
try:
    print("1. Keep the newest N and the young")
    d = os.path.join(W, "b1")
    os.makedirs(d)
    files = {age: plant(d, age) for age in range(1, 11)}
    gone = BFL.prune(d, NAME, "platform", keep=3, keep_days=5, now=NOW)
    left = set(os.listdir(d))
    ok("ages 1-4 days kept (younger than 5), 5-10 removed with their .sha256 and .sig",
       all(files[a] in left and files[a] + ".sha256.sig" in left for a in range(1, 5))
       and not any(files[a] in left or files[a] + ".sha256" in left for a in range(5, 11)) and len(gone) == 18, (sorted(left), gone))
    d = os.path.join(W, "b2")
    os.makedirs(d)
    files = {age: plant(d, age) for age in range(20, 30)}
    BFL.prune(d, NAME, "platform", keep=3, keep_days=14, now=NOW)
    left = set(os.listdir(d))
    ok("all older than BACKUP_KEEP_DAYS: the newest 3 kept", {files[a] for a in (20, 21, 22)} <= left
       and not any(files[a] in left for a in range(23, 30)), sorted(left))
    BFL.prune(d, NAME, "platform", keep=0, keep_days=0, now=NOW)
    ok("BACKUP_KEEP=0 still keeps the newest one", files[20] in os.listdir(d), os.listdir(d))
    print("2. Only its own names")
    d = os.path.join(W, "b3")
    os.makedirs(d)
    strangers = [f"other-{stamp(40)}.tar.gz.age", f"{NAME}-notes.txt", f"{NAME}-{stamp(40)}.tar.gz.bak",
                 f"{NAME}-db-{stamp(40)}.archive.gz", f"{NAME}-{stamp(40)}.tar", f"x{NAME}-{stamp(40)}.tar.gz"]
    for s in strangers:
        open(os.path.join(d, s), "w").write("keep")
    plain = plant(d, 41, ext="")
    gpg = plant(d, 42, ext=".gpg")
    db_old = plant(d, 43, kind="db")
    newest = plant(d, 1)
    BFL.prune(d, NAME, "platform", keep=1, keep_days=0, now=NOW)
    left = set(os.listdir(d))
    ok("other names untouched (another folder's, notes, .bak, an unencrypted db name, .tar, a longer name)",
       all(s in left for s in strangers), sorted(left))
    ok("its own .tar.gz and .tar.gz.gpg removed, the newest kept", plain not in left and gpg not in left and newest in left, sorted(left))
    ok("the platform prune leaves database archives alone", db_old in left)
    BFL.prune(d, NAME, "db", keep=0, keep_days=0, now=NOW)
    ok("the database prune keeps its newest (only) one", db_old in os.listdir(d))
    db_new = plant(d, 2, kind="db")
    BFL.prune(d, NAME, "db", keep=1, keep_days=0, now=NOW)
    left = set(os.listdir(d))
    ok("the database prune removes its older archive and its companions, keeps the newer and the platform's",
       db_old not in left and db_old + ".sha256" not in left and db_new in left and newest in left, sorted(left))
    # N8: a left-over <archive>.part (a run killed outright, SIGKILL): removed once a day old; never a young one, another
    # name's, or a link
    d = os.path.join(W, "b3p")
    os.makedirs(d)
    old_p = f"{NAME}-{stamp(2)}.tar.gz.age.part"
    old_dbp = f"{NAME}-db-{stamp(3)}.archive.gz.age.part"
    young_p = f"{NAME}-{stamp(0.5)}.tar.gz.age.part"      # about 13 hours: under a day, so it stays (PONY_BK3 nice 3)
    other_p = f"other-{stamp(5)}.tar.gz.age.part"
    link_p = f"{NAME}-{stamp(6)}.tar.gz.age.part"
    for f in (old_p, old_dbp, young_p, other_p):
        open(os.path.join(d, f), "w").write("partial")
    open(os.path.join(W, "outside.part"), "w").write("precious")
    os.symlink(os.path.join(W, "outside.part"), os.path.join(d, link_p))
    gp = BFL.prune(d, NAME, "platform", keep=7, keep_days=14, now=NOW) + BFL.prune(d, NAME, "db", keep=7, keep_days=14, now=NOW)
    left = set(os.listdir(d))
    ok("N8: its own .part files over a day old removed (platform and database); a young one, another name's and a link "
       "left", old_p not in left and old_dbp not in left and {young_p, other_p, link_p} <= left
       and open(os.path.join(W, "outside.part")).read() == "precious" and sorted(gp) == sorted([old_p, old_dbp]),
       (sorted(left), gp))
    print("3. Never through a link")
    d = os.path.join(W, "b4")
    os.makedirs(d)
    outside = os.path.join(W, "outside.age")
    open(outside, "w").write("precious")
    link = f"{NAME}-{stamp(50)}.tar.gz.age"
    os.symlink(outside, os.path.join(d, link))
    os.symlink(outside, os.path.join(d, link + ".sha256"))
    plant(d, 1)
    BFL.prune(d, NAME, "platform", keep=1, keep_days=0, now=NOW)
    ok("a link named like an old archive: left, its target untouched", os.path.islink(os.path.join(d, link))
       and open(outside).read() == "precious")
    real = os.path.join(W, "b5")
    os.makedirs(real)
    old = plant(real, 60)
    plant(real, 1)
    os.symlink(real, os.path.join(W, "b5link"))
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(PLAT, "backup_files.py"), "prune", os.path.join(W, "b5link"),
                        NAME, "platform", "1", "0"], capture_output=True, text=True)
    ok("the folder given is a link: refused (exit 1), nothing removed", r.returncode == 1 and old in os.listdir(real),
       (r.returncode, r.stderr))
    print("4. Through manage/backup.sh: pruned after a good backup, never after a failed one")
    proj = os.path.join(W, NAME)
    for sub in ("data", "manage", "deploy"):
        os.makedirs(os.path.join(proj, sub))
    for f in ("manage/backup.sh", "manage/backup_crypt.sh", "at_rest.py", "audit_checkpoint.py", "backup_files.py",
              "backup_db.py", "db_connect.py", "audit_chain.py", "audit_verifier.py", "filesig.py", "stored_text.py", "backup_fresh.py", "deploy/pycache.sh"):
        if os.path.isfile(os.path.join(PLAT, f)):
            shutil.copy(os.path.join(PLAT, f), os.path.join(proj, f))
    dest = os.path.join(W, "dest")
    os.makedirs(dest)
    now = time.time()
    olds = [plant(dest, a, now=now) for a in (30, 31, 32)]
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\nBACKUP_KEEP=1\nBACKUP_KEEP_DAYS=0\n")
    env = dict(os.environ, HOME=os.path.join(W, "home"))
    r = subprocess.run(["bash", os.path.join(proj, "manage", "backup.sh"), "--prune", dest], capture_output=True, text=True,
                       env=env, timeout=300)
    ok("no key: the backup fails (exit 3) and nothing is pruned", r.returncode == 3 and all(o in os.listdir(dest) for o in olds),
       (r.returncode, r.stderr[-300:]))
    ten = [plant(dest, a, now=now) for a in range(40, 50)]
    r = subprocess.run(["bash", os.path.join(proj, "manage", "backup.sh"), "--unencrypted", dest], capture_output=True,
                       text=True, env=env, timeout=300)
    left = os.listdir(dest)
    ok("M1: a good backup WITHOUT --prune (by hand, cron, the update's backup) deletes nothing: all 13 old archives stay",
       r.returncode == 0 and all(o in left for o in olds + ten) and "pruned:" not in r.stdout,
       (r.returncode, sorted(left), r.stdout[-300:], r.stderr[-300:]))
    r = subprocess.run(["bash", os.path.join(proj, "manage", "backup.sh"), "--unencrypted", "--prune", dest], capture_output=True,
                       text=True, env=env, timeout=300)
    left = os.listdir(dest)
    olds += ten
    ok("...with --prune (the daily unit): the old archives pruned, each named in the output, the new ones kept",
       r.returncode == 0 and not any(o in left for o in olds) and all(f"pruned: {o}" in r.stdout for o in olds)
       and any(f.endswith(".tar.gz") for f in left), (r.returncode, sorted(left), r.stdout[-400:], r.stderr[-300:]))
finally:
    shutil.rmtree(W, ignore_errors=True)
done()
