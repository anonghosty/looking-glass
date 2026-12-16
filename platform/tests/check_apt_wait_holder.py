#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Who holds the package manager's lock (database/apt_wait.sh, apt_lock_holder), on stand-in commands in a scratch
folder: no package, lock or service is touched.
1. fuser ran (with sudo) and found no lock held: NO holder, even while an idle PackageKit runs (a test machine, 2026-12-11:
   the installer waited 8+ minutes on an idle packagekitd);
2. fuser finds the holder: that process is named;
3. no fuser: the holders by name are used (packagekitd named);
4. fuser present but no sudo to run it: the holders by name are used.
Usage: tests/check_apt_wait_holder.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APT = next((p for p in (os.path.join(HERE, "..", "database", "apt_wait.sh"), os.path.expanduser("~/shadowserver/apt_wait.sh"))
            if os.path.exists(p)), None)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:200]}]" if info else ""), flush=True)


def shim(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, 0o755)


def holder(fuser=None, sudo_ok=True):
    """apt_lock_holder with stand-ins: pgrep always finds an (idle) packagekitd, pid 4242; fuser prints FUSER"""
    with tempfile.TemporaryDirectory() as d:
        shim(d, "pgrep", "echo 4242")
        shim(d, "ps", 'case "$*" in *4242*) echo packagekitd ;; *5151*) echo unattended-upgr ;; esac')
        shim(d, "sudo", ('[ "$1" = -n ] && shift; exec "$@"' if sudo_ok else "exit 1"))
        if fuser is not None:
            shim(d, "fuser", f'echo "{fuser}"')
        for t in ("tr", "grep", "head", "bash", "true"):  # the real ones, nothing else from the system's PATH
            os.symlink(shutil.which(t), os.path.join(d, t))
        r = subprocess.run(["bash", "--noprofile", "--norc", "-c", f". '{APT}'; apt_lock_holder; echo rc=$?"],
                           capture_output=True, text=True, timeout=30, env={"PATH": d, "LC_ALL": "C"})
        return r.stdout.strip()


if not APT:
    # an honest skip (77), never a pass that tried nothing; LG_NO_SKIP=1 (every release run) makes it a failure
    print("SKIPPED: database/apt_wait.sh is not next to this platform")
    sys.exit(77)
out = holder(fuser="")
ok("fuser ran and no lock is held: no holder, although an idle packagekitd runs", out == "rc=1", out)
out = holder(fuser=" 5151")
ok("fuser finds the lock's holder: it is named", out.splitlines()[0:1] == ["5151 unattended-upgr"] and out.endswith("rc=0"), out)
out = holder(fuser=None)
ok("no fuser: the holders by name are used (packagekitd)", out.splitlines()[0:1] == ["4242 packagekitd"], out)
out = holder(fuser="", sudo_ok=False)
ok("fuser present but no sudo to run it: the holders by name are used", out.splitlines()[0:1] == ["4242 packagekitd"], out)
print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
