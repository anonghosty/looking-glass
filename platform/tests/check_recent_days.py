#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Older days kept up to half an hour for analyst codes (recent_days.py; 2026-11-18: the same older day was loaded three times
in 13 s for one analyst code's page and counts). Made-up days, no database:
1. a day asked again while kept is not loaded again
2. two requests for the same day at once load it once
3. a new constituency or new stored data (another version): loaded again, never the old copy
4. after its time: loaded again
5. at most ANALYST_DAY_KEEP days kept, the one used longest ago dropped; 0 keeps none (as before)
6. a day that could not be loaded is not kept (asked again later)
7. keep 1: never two days in memory together
8. the default (3): a code's day stays while a services day and another code's day are read; memory stays bounded
9. the counts after a start (acode_warm.py) start only in the running service
10. the default time (1800 s): two uses 10 minutes apart load the day once; after 30 minutes it is loaded again
Run: .venv/bin/python tests/check_recent_days.py"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recent_days import RecentDays  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


class Loader:
    def __init__(self, secs=0.0):
        self.n, self.secs = 0, secs

    def __call__(self):
        self.n += 1
        time.sleep(self.secs)
        return {"day": "2026-11-13", "load": self.n}


print("1. Kept: not loaded again")
r, ld = RecentDays(keep=1, ttl=60), Loader()
a = r.get(("services", "2026-11-13"), (1, 0), ld)
b = r.get(("services", "2026-11-13"), (1, 0), ld)
ok("the page, its records and its counts share one load", a is b and ld.n == 1, f"{ld.n} loads")

print("2. Two requests at once")
r, ld, got = RecentDays(keep=1, ttl=60), Loader(.4), []
ts = [threading.Thread(target=lambda: got.append(r.get(("services", "2026-11-13"), (1, 0), ld))) for _ in range(3)]
for t in ts:
    t.start()
for t in ts:
    t.join()
ok("three requests at once: one load, the same day for all", ld.n == 1 and all(x is got[0] for x in got), f"{ld.n} loads")

print("3. Another version: loaded again")
r, ld = RecentDays(keep=1, ttl=60), Loader()
r.get(("services", "2026-11-13"), (1, 0), ld)
c = r.get(("services", "2026-11-13"), (2, 0), ld)
ok("a new constituency: a fresh load, never the old copy", ld.n == 2 and c["load"] == 2)
d = r.get(("services", "2026-11-13"), (2, 1), ld)
ok("new stored data: a fresh load", ld.n == 3 and d["load"] == 3)

print("4. After its time: loaded again")
r, ld = RecentDays(keep=1, ttl=.3), Loader()
r.get(("comms", "2026-11-13"), (1, 0), ld)
time.sleep(.4)
r.get(("comms", "2026-11-13"), (1, 0), ld)
ok("past ANALYST_DAY_KEEP_S: loaded again", ld.n == 2)

print("5. How many are kept")
r, ld = RecentDays(keep=1, ttl=60), Loader()
r.get(("services", "2026-11-12"), (1, 0), ld)
r.get(("services", "2026-11-13"), (1, 0), ld)
ok("keep 1: only the newest day held (memory stays one day)", list(r.days) == [("services", "2026-11-13")], str(list(r.days)))
r, ld = RecentDays(keep=0, ttl=60), Loader()
r.get(("services", "2026-11-13"), (1, 0), ld)
r.get(("services", "2026-11-13"), (1, 0), ld)
ok("keep 0: nothing kept, every request loads (as before)", ld.n == 2 and not r.days)

print("6. A day that could not be loaded")
r = RecentDays(keep=1, ttl=60)
ok("not kept, asked again later", r.get(("services", "2026-11-13"), (1, 0), lambda: None) is None and not r.days)

print("7. Never two days in memory together (a code spanning many days)")
held, peak = [0], [0]


class Held:
    def __init__(self):
        held[0] += 1; peak[0] = max(peak[0], held[0])

    def __del__(self):
        held[0] -= 1


r = RecentDays(keep=1, ttl=60)
for i in range(5):
    r.get(("services", f"2026-11-0{i + 1}"), (1, 0), Held)
ok("keep 1, five days read in turn: at most one day held at any moment", peak[0] == 1, f"at most {peak[0]} held")

print("8. The default: both platforms and several codes keep each other loaded (2026-12-08)")
os.environ.pop("ANALYST_DAY_KEEP", None)
ok("the default keeps 3 days", RecentDays().keep == 3, RecentDays().keep)
os.environ["ANALYST_DAY_KEEP"] = "99"
ok("…ANALYST_DAY_KEEP above 7 is held at 7", RecentDays().keep == 7, RecentDays().keep)
os.environ.pop("ANALYST_DAY_KEEP", None)
# live, 2026-12-08 07:44-07:46: a code's Sinkhole day, then a services day and another code's day, then the code again
r, ld = RecentDays(), Loader()
r.get(("comms", "2026-12-02"), (1, 0), ld)
r.get(("services", "2026-11-16"), (1, 0), ld)
r.get(("comms", "2026-12-01"), (1, 0), ld)
r.get(("comms", "2026-12-02"), (1, 0), ld)
ok("a code's day stays while a services day and another code's day are read (was loaded again: 7.1 s)", ld.n == 3, f"{ld.n} loads")
r.get(("services", "2026-12-02"), (1, 0), ld)
ok("…the same date on the other platform is its own day", ld.n == 4, f"{ld.n} loads")
r.get(("comms", "2026-12-02"), (1, 0), ld)
ok("the day still in use stays, the one used longest ago went (not the one loaded first)", ld.n == 4 and len(r.days) == 3, f"{ld.n} loads")
held[0] = peak[0] = 0
r = RecentDays()
for i in range(9):
    r.get(("comms" if i % 2 else "services", f"2026-11-0{i + 1}"), (1, 0), Held)
ok("nine days of both platforms read in turn: at most 3 held at any moment (memory stays bounded)",
   peak[0] <= 3 and len(r.days) <= 3, f"at most {peak[0]} held, {len(r.days)} kept")

print("9. The counts after a start (acode_warm.py) start only in the running service")
import acode_warm  # noqa: E402
import index_refresh  # noqa: E402
calls = []
api = type("Api", (), {"warm": lambda self, stop=None: calls.append(1) or 3})()
s = acode_warm.install(None, {"acodes": api})
ok("in a check or a tool (not the service): never started", not s["started"])
was, index_refresh.SERVING = index_refresh.SERVING, True
os.environ["ANALYST_WARM_DELAY_S"] = "0"
try:
    ok("ANALYST_WARM_DELAY_S 0: never started, even in the service", not acode_warm.install(None, {"acodes": api})["started"])
    os.environ["ANALYST_WARM_DELAY_S"] = "1"
    s = acode_warm.install(None, {"acodes": api})
    time.sleep(1.6)
    ok("in the service: started after its delay, once", s["started"] and calls == [1] and s["made"] == 3, f"{len(calls)} runs")
finally:
    index_refresh.SERVING = was
    os.environ.pop("ANALYST_WARM_DELAY_S", None)

print("10. The default time (1800 s): two uses 10 minutes apart load the day once (2026-12-08: 300 s was too short)")
import recent_days  # noqa: E402
was_time, was_env = recent_days.time, os.environ.pop("ANALYST_DAY_KEEP_S", None)
clock = [1_000_000.0]


class _Clock:
    @staticmethod
    def time():
        return clock[0]


recent_days.time = _Clock
try:
    r, ld = RecentDays(), Loader()
    ok("the default is 1800 s", r.ttl == 1800, str(r.ttl))
    r.get(("comms", "2026-12-02"), (1, 0), ld)
    clock[0] += 600
    r.get(("comms", "2026-12-02"), (1, 0), ld)
    ok("two uses 10 minutes apart: the day loaded once", ld.n == 1, f"{ld.n} loads")
    clock[0] += 1199
    r.get(("comms", "2026-12-02"), (1, 0), ld)
    ok("29 min 59 s after it was loaded: still kept", ld.n == 1, f"{ld.n} loads")
    clock[0] += 2
    r.get(("comms", "2026-12-02"), (1, 0), ld)
    ok("past 30 minutes: loaded again", ld.n == 2, f"{ld.n} loads")
    os.environ["ANALYST_DAY_KEEP_S"] = "300"
    ok("still .env-tunable: ANALYST_DAY_KEEP_S=300 gives 300", RecentDays().ttl == 300)
    os.environ["ANALYST_DAY_KEEP_S"] = "99999"
    ok("out of range: held to 3600 at most", RecentDays().ttl <= 3600, str(RecentDays().ttl))
finally:
    recent_days.time = was_time
    os.environ.pop("ANALYST_DAY_KEEP_S", None)
    if was_env is not None:
        os.environ["ANALYST_DAY_KEEP_S"] = was_env

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
