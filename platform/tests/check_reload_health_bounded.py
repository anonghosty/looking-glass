#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/reload.sh ends its health wait in bounded time (2026-12-16): a /healthz check that connects while a large
install is still loading its days used to hold the script open without limit (no curl time limit), past the 180 s
the constituency check allows. Runs the real shipped reload.sh against a made-up service: systemctl is a stub in a
temp folder on PATH (no real unit is touched), the "service" is a sleep process this check starts, and its port is a
local socket that accepts and never answers (then one that answers 200). "healthy" is said only of a new process: an old one
that stays, a stop refused, a service that does not come back end with exit 1 (a stand-in sleep: no row waits). No sudo, no network beyond 127.0.0.1.
Run: .venv/bin/python -B tests/check_reload_health_bounded.py"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RELOAD = os.path.join(os.path.dirname(HERE), "deploy", "reload.sh")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


text = open(RELOAD, encoding="utf-8").read()
curls = re.findall(r"curl [^;|&}]*", text)
ok("every curl in reload.sh has a time limit (-m)", curls and all(re.search(r"(^| )-m \d+", c) for c in curls), curls)
ok("the health wait has one end (LG_RELOAD_WAIT, SECONDS)", "LG_RELOAD_WAIT" in text and "SECONDS" in text)

STUB = """#!/bin/bash
# systemctl stub for check_reload_health_bounded.py: answers only the "show" questions reload.sh asks
d="$(dirname "$0")"
case "$*" in
  *"-p LoadState"*) echo loaded;;
  *"-p MainPID"*) n=$(cat "$d/n" 2>/dev/null || echo 0); echo $((n + 1)) > "$d/n"
                  if [[ "$n" -lt "$(cat "$d/change")" ]]; then cat "$d/pid_a"; else cat "$d/pid_b"; fi;;
  *"-p TimeoutStopUSec"*) cat "$d/stop";;
  *"-p ExecStart"*) echo "{ path=/x ; argv[]=/x --bind 127.0.0.1:$(cat "$d/port") ; }";;
  *"-p ConditionResult"*) echo yes;;
  *"-p ActiveState"*) cat "$d/active";;
  *) exit 0;;
esac
"""


def serve(answer):
    """A local socket on a free port: answer=False accepts and never answers; True answers 200 to every request."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    held = []

    def run():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            if answer:
                try:
                    c.recv(4096)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
                finally:
                    c.close()
            else:
                held.append(c)
    threading.Thread(target=run, daemon=True).start()
    return s, held


def run_reload(answer, wait_s, limit, script=RELOAD, change=1, stop="1min 30s", active="active", fast=False, refused=False, **pids):
    """change: the question for MainPID from which on the new pid is told; stop, active: the unit's stop limit and state;
    fast: sleep returns at once; refused: kill fails; pid_a, pid_b: told instead of the two processes'."""
    tmp = tempfile.mkdtemp(prefix="lg-reload-chk.")
    a = subprocess.Popen(["sleep", "300"])
    b = subprocess.Popen(["sleep", "300"])
    s, held = serve(answer)
    try:
        stub = os.path.join(tmp, "systemctl")
        with open(stub, "w") as f:
            f.write(STUB)
        os.chmod(stub, 0o700)
        if fast:
            with open(os.path.join(tmp, "sleep"), "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(os.path.join(tmp, "sleep"), 0o700)
        with open(os.path.join(tmp, "bash_env"), "w") as f:
            f.write("kill() { echo 'kill: Operation not permitted' >&2; return 1; }\n" if refused else "")
        for name, val in (("pid_a", pids.get("pid_a", a.pid)), ("pid_b", pids.get("pid_b", b.pid)), ("port", s.getsockname()[1]),
                          ("change", change), ("stop", stop), ("active", active)):
            with open(os.path.join(tmp, name), "w") as f:
                f.write(f"{val}\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("LG_")}
        env.update(PATH=tmp + os.pathsep + env.get("PATH", "/usr/bin:/bin"), LG_SERVICE="lg-reload-check-fake",
                   LG_RELOAD_WAIT=str(wait_s), BASH_ENV=os.path.join(tmp, "bash_env"))
        t0 = time.monotonic()
        try:
            r = subprocess.run(["bash", script], env=env, capture_output=True, text=True, timeout=limit)
            return r.returncode, r.stdout + r.stderr, time.monotonic() - t0
        except subprocess.TimeoutExpired:
            return None, "still waiting after %d s" % limit, time.monotonic() - t0
    finally:
        s.close()
        for c in held:
            c.close()
        for p in (a, b):
            p.kill()
            p.wait()
        shutil.rmtree(tmp, ignore_errors=True)


if not shutil.which("curl"):
    print("FAIL: curl is not installed; reload.sh needs it")
    sys.exit(1)

rc, out, took = run_reload(False, 6, 60)
ok("a port that accepts and never answers: reload.sh ends (exit 1) instead of waiting without limit", rc == 1, out)
ok("  ... within the wait it was given plus one round of checks (6 s + 10 s + slack)", took < 25, f"{took:.1f} s")
ok("  ... and says it did not become healthy within 6 s, and how to look", "did not become healthy within 6 s" in out
   and "systemctl status" in out, out)
rc, out, took = run_reload(True, 6, 60)
ok("a port that answers 200: reload.sh says healthy, exit 0", rc == 0 and "healthy" in out, out)

# a platform folder of its own with a made-up .env: the unclear settings are named after "healthy", never their values
with tempfile.TemporaryDirectory(prefix="lg-reload-env.") as plat:
    os.makedirs(os.path.join(plat, "deploy"))
    os.makedirs(os.path.join(plat, ".venv", "bin"))
    shutil.copy(RELOAD, os.path.join(plat, "deploy", "reload.sh"))
    shutil.copy(os.path.join(os.path.dirname(HERE), "switches.py"), plat)
    py = os.path.join(plat, ".venv", "bin", "python")
    with open(py, "w") as f:
        f.write(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    os.chmod(py, 0o700)
    envf = os.path.join(plat, ".env")

    def reload_with(text):
        with open(envf, "w") as f:
            f.write(text)
        return run_reload(True, 6, 60, os.path.join(plat, "deploy", "reload.sh"))[:2]
    rc, out = reload_with('REGISTRATION="made-up-value"\nTRUST_PROXY=made-up-value\nMFA_REQUIRED=1\n')
    ok("unclear settings in .env: still healthy and exit 0, each named with what it counts as, no value", rc == 0
       and out.count("NOTE: .env:") == 2 and "REGISTRATION is neither on nor off, so it counts as off" in out
       and "TRUST_PROXY is neither on nor off, so it counts as on" in out and "made-up-value" not in out, out)
    rc, out = reload_with("REGISTRATION=0\n")
    ok("clear settings: nothing more is said", rc == 0 and "healthy" in out and "NOTE" not in out, out)
    os.remove(os.path.join(plat, "switches.py"))
    rc, out = reload_with("REGISTRATION=maybe\n")
    ok("the settings cannot be read: healthy and exit 0 all the same", rc == 0 and "healthy" in out and "Traceback" not in out, out)

NEVER, BY_HAND = 10 ** 6, "On the server: sudo systemctl restart lg-reload-check-fake"
for stop, wait in (("1min 30s", 120), ("infinity", 120), ("", 120), ("made up", 120), ("10s", 60), ("10min", 150)):
    rc, out, took = run_reload(True, 6, 60, change=NEVER, stop=stop, fast=True)
    ok(f"the old process stays (the unit's stop limit {stop!r}): exit 1 after {wait} s, never healthy, the command named", rc == 1
       and "was not restarted" in out and f"within {wait} s" in out and BY_HAND in out and "healthy" not in out, out)
rc, out, took = run_reload(True, 6, 60, change=40, fast=True)
ok("a slow stop, the new process after 40 s: waited for, then healthy", rc == 0 and "new pid" in out and "healthy" in out, out)
rc, out, took = run_reload(True, 6, 60, change=NEVER, refused=True)
ok("the stop is refused: exit 1 at once, the command named", rc == 1 and "could not be told to stop" in out and "was not restarted" in out
   and BY_HAND in out and "healthy" not in out and took < 10, (took, out))
rc, out, took = run_reload(True, 6, 60, pid_b=0, fast=True)
ok("the service does not come back: exit 1, said as that, though something answers on the port", rc == 1 and "did not start again" in out
   and "was not restarted" not in out and BY_HAND in out and "healthy" not in out, out)
rc, out, took = run_reload(True, 6, 60, pid_a=0, change=3, active="activating", fast=True)
ok("between two starts (a roll back after a release that fails as it starts): the next start is waited for", rc == 0 and "new pid" in out
   and "healthy" in out, out)
rc, out, took = run_reload(True, 6, 60, pid_a=0, change=NEVER, active="inactive", fast=True)
ok("not running at all: exit 1 at once, as before", rc == 1 and "is not running" in out and took < 10, out)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
