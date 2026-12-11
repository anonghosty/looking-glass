#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/quarantine_run.py: moves what Security -> Code check marked "not ours", and NEVER a file listed in
live_edits/ADDED (added on this server for the next release; the maintainer 2026-12-02: "Move all" had marked the new
own_password.py, and moving it would break the password change).
On a temporary copy (the tool and verify_install.py in a made-up installation); nothing outside it is touched.
Run: .venv/bin/python tests/check_quarantine_run.py"""
import hashlib
import json
import os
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
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info != "" and not cond else ""), flush=True)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


tmp = tempfile.mkdtemp(prefix="lg-qrun-")
try:
    plat = os.path.join(tmp, "threatmap")
    os.makedirs(os.path.join(plat, "deploy")); os.makedirs(os.path.join(plat, "data")); os.makedirs(os.path.join(tmp, "live_edits"))
    for f in os.listdir(os.path.join(PLAT, "deploy")):      # the tool and what verify_install.py imports beside it
        if f.endswith(".py"):
            shutil.copy(os.path.join(PLAT, "deploy", f), os.path.join(plat, "deploy", f))
    with open(os.path.join(plat, "own_new.py"), "w") as fh:
        fh.write("X = 1\n")                                  # added by a live edit: listed in ADDED
    with open(os.path.join(plat, "planted.py"), "w") as fh:
        fh.write("Y = 2\n")                                  # not ours
    dec = {k: {"sha256": sha(os.path.join(plat, k.split("/", 1)[1])), "kind": "unknown"} for k in ("platform/own_new.py", "platform/planted.py")}
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": dec}, fh)
    with open(os.path.join(tmp, "live_edits", "ADDED"), "w") as fh:
        fh.write("# added on this server\nplatform/own_new.py   # the live edit\n")
    env = dict(os.environ, PYTHONPYCACHEPREFIX=os.path.join(tmp, "pyc"))
    run = lambda *a: subprocess.run([sys.executable, os.path.join(plat, "deploy", "quarantine_run.py"), *a],
                                    capture_output=True, text=True, env=env, cwd=tmp, timeout=120)
    print("== a dry run")
    r = run("--dry-run")
    ok("says it keeps the listed file and would move the other; moves nothing",
       "Kept: platform/own_new.py" in r.stdout and "Would move: platform/planted.py" in r.stdout
       and "Would move: platform/own_new.py" not in r.stdout and os.path.exists(os.path.join(plat, "planted.py")), r.stdout + r.stderr)
    print("== the run")
    r = run()
    ok("the listed file stays where it is", os.path.exists(os.path.join(plat, "own_new.py")), r.stdout + r.stderr)
    ok("…the other is moved to quarantine (never deleted)", not os.path.exists(os.path.join(plat, "planted.py"))
       and any(os.path.exists(os.path.join(plat, "backups", d, "planted.py")) for d in os.listdir(os.path.join(plat, "backups"))
               if d.startswith("quarantine-")) if os.path.isdir(os.path.join(plat, "backups")) else False, r.stdout + r.stderr)
    ok("…and it says the page clears the moved files on its own (no Check now needed)", "on its own" in r.stdout, r.stdout)
    env.pop("PYTHONPYCACHEPREFIX", None)                      # as the administrator runs it: no prefix set
    for f in ("planted2.py",):
        with open(os.path.join(plat, f), "w") as fh:
            fh.write("Z = 3\n")
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": {**dec, "platform/planted2.py": {"sha256": sha(os.path.join(plat, "planted2.py")), "kind": "unknown"}}}, fh)
    r = run()
    pyc = [os.path.join(d, n) for d, _, ns in os.walk(plat) for n in ns if n.endswith(".pyc") and "backups" not in d]
    ok("a run leaves no compiled Python beside the code (the tool writes no bytecode)", not pyc and r.returncode == 0,
       (pyc, r.stdout + r.stderr))
    print("== without an ADDED list")
    os.remove(os.path.join(tmp, "live_edits", "ADDED"))
    r = run("--dry-run")
    ok("a marked file is moved as before (the list only ever keeps)", "Would move: platform/own_new.py" in r.stdout, r.stdout)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} quarantine-run checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
