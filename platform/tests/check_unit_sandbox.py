#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The service files' sandbox: the web service and the update helper hide the user's ~/.ssh (InaccessiblePaths, "-"
for a computer without it), and the update helper runs with systemd's @system-service system calls only, like the web
service. The web service still reads the pipeline's .env (Settings -> Workers reads it on purpose).
Rule: every @NAME@ placeholder of a template is filled by what writes it (deploy/service_unit.py for the web service,
deploy/update_helper.sh for the update helper): none is left in a written file.
Run: .venv/bin/python tests/check_unit_sandbox.py"""
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


import service_unit as SU  # noqa: E402

me = pwd.getpwuid(os.getuid())
home = me.pw_dir.rstrip("/")
web = SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), me.pw_name, "/srv/lg-made-up/platform", "127.0.0.1:5000")
d = SU.directives(web)
hidden = SU.paths_of(d, "InaccessiblePaths")
print("1. The web service")
ok("~/.ssh of the service's user is hidden from it", f"{home}/.ssh" in hidden, hidden)
ok("…with '-' (no error where it does not exist)", f"-{home}/.ssh" in " ".join(d.get("InaccessiblePaths", [])), d.get("InaccessiblePaths"))
ok("the pipeline's .env is not hidden (read on purpose by Settings -> Workers)", not any(p.endswith(".env") for p in hidden), hidden)
ok("the system buses stay hidden as before", "/run/user" in hidden and "/run/dbus" in hidden, hidden)
ok("no placeholder is left in the written service file", not re.search(r"@[A-Z]+@", web), re.findall(r"@[A-Z]+@", web))
_home_of = getattr(SU, "home_of", lambda u: None)
ok("a user that does not exist here: /home/<user>", _home_of("lg-no-such-user-x") == "/home/lg-no-such-user-x",
   _home_of("lg-no-such-user-x"))

print("2. The update helper (deploy/update_helper.sh fills its template)")
W = tempfile.mkdtemp(prefix="lg-unit-sandbox-")
try:
    proj = os.path.join(W, "platform")
    os.makedirs(os.path.join(proj, "deploy"))
    for f in ("update_helper.sh", "service_unit.py", "looking-glass-update.service.template", "looking-glass-update.path.template"):
        shutil.copy(os.path.join(HERE, "deploy", f), os.path.join(proj, "deploy", f))
    with open(os.path.join(proj, ".env"), "w") as fh:
        fh.write("ACCESS_MODE=local\n")
    # only the writing of the two files: sudo is a stand-in that refuses, so nothing is installed
    bindir = os.path.join(W, "bin")
    os.makedirs(bindir)
    with open(os.path.join(bindir, "sudo"), "w") as fh:
        fh.write("#!/bin/sh\nexit 1\n")
    os.chmod(os.path.join(bindir, "sudo"), 0o755)
    # empty stand-in unit folders: the script's name check (service_unit.py name-check) then never reads this
    # computer's own units (an installation's looking-glass.service of another folder refuses the copy, rightly)
    for d in ("systemd", "vendor"):
        os.makedirs(os.path.join(W, d))
    r = subprocess.run(["bash", os.path.join(proj, "deploy", "update_helper.sh"), "install"], capture_output=True, text=True,
                       timeout=60, env=dict(os.environ, PATH=bindir + ":" + os.environ.get("PATH", ""),
                                            LG_SYSTEMD_DIR=os.path.join(W, "systemd"),
                                            LG_SYSTEMD_VENDOR_DIRS=os.path.join(W, "vendor")))
    unit = os.path.join(proj, "deploy", "looking-glass-update.service")
    text = open(unit).read() if os.path.isfile(unit) else ""
    ok("the update unit is written", bool(text), r.stdout + r.stderr)
    ok("no placeholder is left in it", text and not re.search(r"@[A-Z]+@", text), re.findall(r"@[A-Z]+@", text))
    du = SU.directives(text)
    ok("the update helper: SystemCallFilter=@system-service, refused calls answer EPERM",
       "@system-service" in du.get("SystemCallFilter", []) and du.get("SystemCallErrorNumber") == ["EPERM"], du.get("SystemCallFilter"))
    ok("the update helper: ~/.ssh hidden", f"{home}/.ssh" in SU.paths_of(du, "InaccessiblePaths"), du.get("InaccessiblePaths"))
    ok("the update helper keeps what it needs: no new privileges, the folder writable, the bus reachable (restart)",
       du.get("NoNewPrivileges") == ["true"] and du.get("ReadWritePaths") and "/run/dbus" not in SU.paths_of(du, "InaccessiblePaths"), du)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} sandbox checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
