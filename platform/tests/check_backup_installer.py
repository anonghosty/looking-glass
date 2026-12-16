#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer's daily backup step and its progress file (tools/release_root/install.sh, the release's
installer: a maintainer's check, an installation has no tools/). Read only: the optional step installs the backup timer
through bg_wait sudo and never fails the install, says what to do without a key and that the same disk is not a real
backup, adds the database account; gauge_status (B03-3) writes its file through mktemp, never through a planted
"$GAUGE_STATUS.tmp" link, and leaves no temporary file.
Run: .venv/bin/python tests/check_backup_installer.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


try:
    with open(os.path.join(PLAT, "tools", "release_root", "install.sh"), encoding="utf-8") as f:
        ins = f.read()
except OSError as e:
    ins = ""
    ok("tools/release_root/install.sh is there (the source tree, not an installation)", False, e)
W = tempfile.mkdtemp(prefix="lg-backup-installer-")
try:
    print("1. The installer's optional step")
    step = ins.split("# the daily backup (deploy/backup_timer.sh", 1)[-1].split("# Settings -> Update's helper", 1)[0] \
        if "# the daily backup (deploy/backup_timer.sh" in ins else ""
    ok("installs the timer through bg_wait sudo bash, never failing the install",
       'bg_wait sudo bash "$PF_DIR/deploy/backup_timer.sh" install' in step and "fail " not in step and "exit" not in step)
    ok("no key: the note says it refuses until a key is added, with the steps", "Daily backup is on but refuses until you add a key:" in step
       and "platform/backup_public_key" in step)
    ok("says plainly the same disk is not a real backup", "same disk are not a real backup" in step)
    ok("the database account step, with a note when it fails", "backup_timer.sh\" db-account" in step and "db-account." in step)
    print("2. The installer's progress file (B03-3): no temporary file at a name known in advance")
    m = re.search(r"(?ms)^gauge_status\(\) \{.*?^\}$|^gauge_status\(\) \{[^\n]*\}$", ins)
    gd = os.path.join(W, "gauge")
    os.makedirs(gd)
    gs = os.path.join(gd, "status")
    outside = os.path.join(W, "outside")
    with open(outside, "w") as fh:
        fh.write("precious\n")
    os.symlink(outside, gs + ".tmp")                     # planted where the old code wrote
    r = subprocess.run(["bash", "-c", (m.group(0) if m else "false") + '\ngauge_status 42 "Step"', "x"], capture_output=True,
                       text=True, env=dict(os.environ, GAUGE_STATUS=gs))
    with open(outside) as fh:
        kept = fh.read()
    got = open(gs).read() if os.path.isfile(gs) and not os.path.islink(gs) else ""
    ok("gauge_status writes the file whole, never through a planted .tmp link, leaves no temporary file",
       r.returncode == 0 and got == "42\nStep\n" and kept == "precious\n"
       and sorted(os.listdir(gd)) == ["status", "status.tmp"], (r.returncode, r.stderr, sorted(os.listdir(gd))))
    ok("no `$GAUGE_STATUS.tmp` left in install.sh", bool(ins) and '"$GAUGE_STATUS.tmp"' not in ins)
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} backup installer checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
