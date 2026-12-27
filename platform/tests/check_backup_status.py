#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings, Task monitor, "Backups": what the backup job itself wrote, never a look at a folder the service cannot see.
1. before any backup: "Checked by the backup job: status not written yet"
2. manage/backup.sh (in a throwaway copy of the platform's folder) writes data/update/backup_status.json at the end of a
   backup: when, ok, the archive's name and size, where, and the volume check (at_rest.py); the row shows them
3. a backup that did not finish (no public key): the status says so, ok false, and the row says it did NOT finish
4. the row never names the home's backups folder by itself (no guess)
Run: .venv/bin/python tests/check_backup_status.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
checks, fails = 0, []


def run_g(argv, timeout=120, **kw):
    """A command in its own process group, stdin /dev/null, ended whole (killpg) at the timeout: a FAIL, never a hang."""
    import signal

    class R:
        pass
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True, **kw)
    r = R()
    try:
        r.stdout, r.stderr = p.communicate(timeout=timeout)
        r.returncode = p.returncode
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            r.stdout, r.stderr = p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            r.stdout, r.stderr = "", ""
        r.returncode, r.stderr = 124, (r.stderr or "") + f"\n(stopped after {timeout} s)"
    return r

def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


import task_monitor  # noqa: E402

W = tempfile.mkdtemp(prefix="lg-backup-status-")
try:
    proj = os.path.join(W, "platform")
    os.makedirs(os.path.join(proj, "data"))
    os.makedirs(os.path.join(proj, "manage"))
    for f in ("manage/backup.sh", "manage/backup_crypt.sh", "at_rest.py", "audit_checkpoint.py", "backup_fresh.py"):
        if os.path.isfile(os.path.join(PLAT, f)):
            shutil.copy(os.path.join(PLAT, f), os.path.join(proj, f))
    os.chmod(os.path.join(proj, "manage", "backup.sh"), 0o755)
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n")
    open(os.path.join(proj, "data", "made-up.json"), "w").write("{}")
    print("1. Before any backup")
    row = task_monitor.backup_row(os.path.join(proj, "data"))
    ok("the row says the backup job has not written its status yet", row["detail"] == "Checked by the backup job: status not written yet"
       and row["path"] == "", row)
    print("2. A backup")
    dest = os.path.join(W, "backups")
    env = dict(os.environ, HOME=os.path.join(W, "home"))
    r = run_g(["bash", os.path.join(proj, "manage", "backup.sh"), "--unencrypted", dest], 
                       timeout=300, env=env)
    try:
        st = json.load(open(os.path.join(proj, "data", "update", "backup_status.json")))
    except (OSError, ValueError) as e:
        st = {"error": repr(e)}
    ok("backup.sh writes data/update/backup_status.json: ok, the archive, its size, where, the volume check",
       r.returncode == 0 and st.get("ok") is True and st.get("bytes", 0) > 0 and st.get("where") == os.path.realpath(dest)
       and st.get("file", "").endswith(".tar.gz") and isinstance(st.get("at_rest"), dict), (r.returncode, st, r.stderr[-300:]))
    ok("…owner only (600)", os.stat(os.path.join(proj, "data", "update", "backup_status.json")).st_mode & 0o777 == 0o600)
    row = task_monitor.backup_row(os.path.join(proj, "data"))
    ok("the row shows the last backup, its size and its folder", row["path"] == st.get("where") and "last backup" in row["detail"]
       and "MB" in row["detail"], row)
    print("3. A backup that did not finish")
    r = run_g(["bash", os.path.join(proj, "manage", "backup.sh"), dest], timeout=120, env=env)
    st = json.load(open(os.path.join(proj, "data", "update", "backup_status.json")))
    ok("no public key: exit 3, the status says not ok and why", r.returncode == 3 and st.get("ok") is False
       and "public key" in st.get("why", ""), (r.returncode, st))
    row = task_monitor.backup_row(os.path.join(proj, "data"))
    ok("…and the row says it did NOT finish", "did NOT finish" in row["detail"] and row["state"] == "unknown", row)
    print("4. No guess")
    ok("the Task monitor no longer looks at ~/backups itself", "~/backups" not in open(os.path.join(PLAT, "task_monitor.py"),
       encoding="utf-8").read())
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} backup status checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
