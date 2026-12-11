#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""tests/verify_constituency.py restarts the service on a test system: lead only, and only on the same installation
(suitefix2, the lead 2026-12-10). Nothing here restarts, stops or reloads any service.

1. A worker's run (LG_TEST_SYSTEM=1, no LG_LEAD_RESTART_OK=1): REFUSED, exit 1, "lead only"; a stand-in
   deploy/reload.sh in a temporary copy is never run and its settings.json is untouched.
2. The refusal comes first: before lgauth (no service asked) and before any write or restart in the file.
3. tests/_service_instance.same_instance: a small web server of this check's own, started in folder A on a free port
   (made-up, 127.0.0.1): A is its folder; NEGATIVE: folder B (the copy case: settings of one folder, the service of
   another) is refused. The server is this check's own child and is ended by it.
4. verify_constituency asks same_instance before its backup, its first write and its first restart.
Run: tests/check_constituency_lead_only.py"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _service_instance as SI  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


SRC = open(os.path.join(HERE, "verify_constituency.py"), encoding="utf-8").read()
T = tempfile.mkdtemp(prefix="lg-constituency-lead-")
try:
    print("1. a worker's run is refused, nothing run or changed")
    os.makedirs(os.path.join(T, "tests")); os.makedirs(os.path.join(T, "deploy")); os.makedirs(os.path.join(T, "data"))
    for f in ("verify_constituency.py", "_service_instance.py"):
        shutil.copy(os.path.join(HERE, f), os.path.join(T, "tests", f))
    marker = os.path.join(T, "reload_ran")
    with open(os.path.join(T, "deploy", "reload.sh"), "w") as fh:
        fh.write(f"#!/bin/sh\ntouch '{marker}'\n")
    os.chmod(os.path.join(T, "deploy", "reload.sh"), 0o755)
    settings = os.path.join(T, "data", "settings.json")
    with open(settings, "w") as fh:
        fh.write('{"networks": [64500], "cidrs": []}\n')
    before = open(settings, "rb").read()
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": T, "LG_TEST_SYSTEM": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run([sys.executable, "-B", os.path.join(T, "tests", "verify_constituency.py")], cwd=T, env=env,
                       capture_output=True, text=True, timeout=120)
    ok("exit 1 with REFUSED ... lead only", r.returncode == 1 and "REFUSED" in r.stdout and "lead only" in r.stdout,
       (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    ok("the stand-in deploy/reload.sh was never run", not os.path.exists(marker))
    ok("settings.json is untouched, no backup folder made", open(settings, "rb").read() == before
       and not os.path.exists(os.path.join(T, ".lg_constituency_check")))

    print("2. the refusal comes first")
    g = SRC.index('LG_LEAD_RESTART_OK") != "1"')
    ok("the guard is before lgauth is imported (no service asked)", g < SRC.index("import lgauth"))
    ok("…and before any write, backup or restart", all(g < SRC.index(s) for s in ("def restart(", "os.makedirs(KEEP", "os.replace(")))

    print("3. same_instance tells the service's folder")
    a, b = os.path.join(T, "A"), os.path.join(T, "B")
    os.makedirs(a); os.makedirs(b)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = subprocess.Popen([sys.executable, "-B", "-m", "http.server", str(port), "--bind", "127.0.0.1"], cwd=a,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        for _ in range(50):
            if SI.listening_pids(port):
                break
            time.sleep(0.1)
        ok("this check's own server is found by its port", srv.pid in SI.listening_pids(port), SI.listening_pids(port))
        ok("same folder: accepted", SI.same_instance(port, a) == "", SI.same_instance(port, a))
        ok("NEGATIVE: another folder (the copy case) is refused, naming both", "runs from" in SI.same_instance(port, b)
           and os.path.realpath(a) in SI.same_instance(port, b), SI.same_instance(port, b))
    finally:
        srv.terminate()                            # this check's own child, never a service
        srv.wait(timeout=20)
    ok("NEGATIVE: a port nothing listens on is refused (cannot be told)", SI.same_instance(port, a) != "")

    print("4. verify_constituency asks it before changing anything")
    q = SRC.index("same_instance(")
    ok("same_instance before the backup, the first write and the first restart",
       all(q < SRC.index(s) for s in ("os.makedirs(KEEP", "os.replace(tmp.name, F)", "if restart() and")))
finally:
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
