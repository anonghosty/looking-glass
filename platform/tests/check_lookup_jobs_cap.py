#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Look-up jobs kept in memory are capped (lookup_jobs.py), with made-up people and jobs in a throwaway job table:
1. one person's finished jobs: at most LOOKUP_JOBS_PER_USER, the oldest out first, the newest kept;
2. everyone's: at most LOOKUP_JOBS_TOTAL, the oldest finished out first;
3. a running job is never dropped for the caps; jobs started more than 30 minutes ago go, as before;
4. the caps are read from .env, within sane bounds.
Run: .venv/bin/python tests/check_lookup_jobs_cap.py"""
import os
import subprocess
import sys
import threading
import time
import types

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


import lookup_jobs as LJ  # noqa: E402

clock = {"t": 1_000_000.0}
fake_time = types.SimpleNamespace(time=lambda: clock["t"], strftime=time.strftime, gmtime=time.gmtime)
LJ._A = types.SimpleNamespace(_JOBS={}, _JOBS_LOCK=threading.Lock(), time=fake_time)
JOBS = LJ._A._JOBS
PER, TOTAL = getattr(LJ, "JOBS_PER_USER", 20), getattr(LJ, "JOBS_TOTAL", 500)


def new(user, state="done"):
    clock["t"] += 1
    j = LJ._job_new("issues", 1, user)
    j["state"] = state
    return j


print("1. One person")
first = [new("person-a")["id"] for _ in range(3 * PER)]
mine = [k for k, j in JOBS.items() if j["user"] == "person-a"]
ok(f"at most {PER} jobs kept for one person ({len(mine)} after {3 * PER})", len(mine) <= PER, len(mine))
ok("...the newest kept, the oldest gone", first[-1] in JOBS and first[0] not in JOBS)

print("2. Everyone")
for i in range(TOTAL + 50):
    new(f"person-{i}")
ok(f"at most {TOTAL} jobs kept in all ({len(JOBS)})", len(JOBS) <= TOTAL, len(JOBS))

print("3. Running jobs")
JOBS.clear()
run = new("person-b", state="running")
for _ in range(2 * PER):
    new("person-b")
ok("a running job is kept whatever the cap", run["id"] in JOBS)
clock["t"] += 1801
new("person-c")
ok("jobs started more than 30 minutes ago go, as before", run["id"] not in JOBS and len(JOBS) == 1, len(JOBS))

print("4. From .env")
code = ("import os,sys; sys.path.insert(0, %r); os.environ['LOOKUP_JOBS_PER_USER']='7'; os.environ['LOOKUP_JOBS_TOTAL']='99';"
        "import lookup_jobs as L; print(L.JOBS_PER_USER, L.JOBS_TOTAL)") % HERE
out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60).stdout.split()
ok("LOOKUP_JOBS_PER_USER and LOOKUP_JOBS_TOTAL are read", out == ["7", "99"], out)
code = code.replace("'7'", "'0'").replace("'99'", "'x'")
out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60).stdout.split()
ok("...a value out of bounds or not a number: a sane one", len(out) == 2 and int(out[0]) >= 3 and int(out[1]) >= 10, out)

print("5. The background name check's progress")
import tempfile  # noqa: E402
from datetime import datetime, timezone  # noqa: E402


def lookup(kind, name):
    if name == "name-unreachable":
        raise RuntimeError("Malpedia not reachable")
    return {"family": {"id": f"fam.{name}"}}


class NowThread:                                   # the check runs at once, in this thread
    def __init__(self, target, **k):
        self.target = target

    def start(self):
        self.target()


with tempfile.TemporaryDirectory(prefix="lg-ljcap-") as d:
    os.makedirs(os.path.join(d, "data"))
    saved_a = LJ._A
    LJ._A = types.SimpleNamespace(
        _AUTOCHECK={"running": False}, malpedia=types.SimpleNamespace(enabled=True, lookup=lookup), os=os, BASE_DIR=d,
        _unchecked_names=lambda: ["name-a", "name-unreachable", "name-b"], _record_check=lambda *a, **k: None,
        utcnow=lambda: datetime.now(timezone.utc), threading=types.SimpleNamespace(Thread=NowThread),
        time=types.SimpleNamespace(sleep=lambda s: None))
    try:
        started = LJ._autocheck()
        st = dict(LJ._A._AUTOCHECK)
    finally:
        LJ._A = saved_a
ok("a name the check could not reach is no longer counted as left when the run ends (B09-2: 'left' stayed above 0)",
   started and st.get("done") == 2 and st.get("left") == 0 and not st.get("running"), st)

print(f"\n{checks - len(fails)} of {checks} look-up job cap checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
