#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The security retest (security_testing/security_retest.py) leaves no lg-selftest-* account behind: it removes those
an earlier run left when it starts, and its own when it ends, also when it is stopped (SIGTERM, SIGHUP). Run against a
stand-in platform in a temporary folder (its own data/users.json) and a stand-in service that accepts connections and
never answers, so the retest is stopped while it waits. Nothing of the real installation is read or written.
Run: .venv/bin/python tests/check_retest_cleanup.py"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


W = tempfile.mkdtemp(prefix="lg-retest-cleanup-")
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(64)                       # accepts (the kernel's queue) and never answers
port = srv.getsockname()[1]
try:
    plat = os.path.join(W, "platform")
    os.makedirs(os.path.join(plat, "security_testing"))
    os.makedirs(os.path.join(plat, "data"))
    for name in os.listdir(HERE):         # the code as links; data/, .env and the retest itself are the copy's own
        if name in ("data", "security_testing", ".env", "logs", "backups", ".venv", ".venvs", "tests") or name.startswith(".release"):
            continue
        os.symlink(os.path.join(HERE, name), os.path.join(plat, name))
    # tests/ a folder of the copy's own (lgauth.py finds data/ beside itself: the copy's, never the installation's)
    os.makedirs(os.path.join(plat, "tests"))
    for name in os.listdir(os.path.join(HERE, "tests")):
        if name.endswith(".py") and name != "lgauth.py":
            os.symlink(os.path.join(HERE, "tests", name), os.path.join(plat, "tests", name))
    shutil.copy(os.path.join(HERE, "tests", "lgauth.py"), os.path.join(plat, "tests", "lgauth.py"))
    shutil.copy(os.path.join(HERE, "security_testing", "security_retest.py"), os.path.join(plat, "security_testing", "security_retest.py"))
    with open(os.path.join(plat, ".env"), "w") as fh:
        fh.write(f"LG_PORT={port}\nACCESS_MODE=local\n")
    users_json = os.path.join(plat, "data", "users.json")
    sys.path.insert(0, HERE)
    import auth                                       # noqa: E402  (the reserved prefix of the checks' own accounts)
    OTHER = auth.CHECK_PREFIX + str(int.from_bytes(os.urandom(4), "big")) + "-admin"     # stands for a person's account
    with open(users_json, "w") as fh:
        json.dump({"users": {
            "lg-selftest-admin": {"hash": "x", "role": "admin", "status": "active", "created": 1},
            "lg-selftest-lock": {"hash": "x", "role": "analyst", "status": "active", "created": 1},
            OTHER: {"hash": "x", "role": "admin", "status": "active", "created": 1}}}, fh)

    def accounts():
        try:
            return json.load(open(users_json)).get("users", {})
        except (OSError, ValueError):
            return {}
    # LG_LIVE_RETEST=1: the retest refuses without it (it writes to the service it tests); here the service is this
    # check's own throwaway one
    env = dict(os.environ, LG_RETEST_NO_RESTART="1", LG_PORT=str(port), PYTHONDONTWRITEBYTECODE="1", LG_LIVE_RETEST="1")
    for k in ("SIGNIN_CHECK", "VIEWER_NETWORKS"):
        env.pop(k, None)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        p = subprocess.Popen([sys.executable, os.path.join(plat, "security_testing", "security_retest.py")], cwd=plat, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        made = False
        for _ in range(300):             # until the run has made its own temporary accounts and waits for the service
            time.sleep(0.1)
            a = accounts()
            if "lg-selftest-viewer" in a or p.poll() is not None:
                made = "lg-selftest-viewer" in a
                break
        left_gone = "lg-selftest-lock" not in accounts()
        p.send_signal(sig)
        try:
            out = p.communicate(timeout=60)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
        a = accounts()
        name = signal.Signals(sig).name
        ok(f"{name}: the run had made its temporary accounts and was waiting", made, out[-600:])
        ok(f"{name}: an account an earlier run left (lg-selftest-lock) was removed when it started", left_gone, sorted(a))
        ok(f"{name}: stopped, it left no lg-selftest-* account behind", not [n for n in a if n.startswith("lg-selftest-")], sorted(a))
        ok(f"{name}: another account is untouched", OTHER in a, sorted(a))
        with open(users_json, "w") as fh:     # the next round starts with a leftover again
            json.dump({"users": dict(a, **{"lg-selftest-lock": {"hash": "x", "role": "analyst", "status": "active", "created": 1}})}, fh)
finally:
    srv.close()
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} retest clean-up checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
