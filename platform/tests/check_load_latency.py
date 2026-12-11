#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pages keep answering while days load (n18, the lead 2026-12-08: pages stalled 3-7 s during background loads;
measured 7.1 s on /api/notifications and 14.6 s on /api/settings before loader_gate.py).

1. loader_gate.py on its own (no database): one heavy load at a time; a load waits at most LOADER_GATE_WAIT_S and then
   runs, so none queues behind several; the gate is never taken with a store's lock held; pause() gives the
   interpreter away every LOADER_YIELD_ROWS rows; the .env settings are read and clamped; configure() sets the
   collector's thresholds and the 1 ms switch interval, and a load then ends with gc.freeze().
2. timezones._zone: a zone is made once and kept, a name that fails is never kept, at most 1024 names.
3. With report data (on a test system): in a platform copy, two request threads poll /api/notifications
   and /api/settings every 100 ms; every loaded day is dropped, and three days with data load in both stores at once
   together with the first-views warm-up. Every load and the warm-up finish (no deadlock) within 120 s, and both
   pages' p99 stays under 300 ms during the loads. n18f (the Architect, 2026-12-09: the old "at least 20 answers"
   failed on a small seed's 0.6 s loads, base and new alike): only requests made while the loads run are counted, the
   loads must last at least MIN_LOAD_S (else the row says "load too short to judge" and FAILS, never an empty pass),
   and each page must answer at least half as often as an unhindered 100 ms poller would in that time. Without report data it stops with 77 (SKIPPED); a release run
   (LG_NO_SKIP=1) counts that as a failure. A timing row: it runs alone.
Every wait and duration here is measured on the monotonic clock (time.monotonic(), as loader_gate.py measures its
own), never the wall clock: on the test system the wall clock steps (systemd-timesyncd corrects WSL's drift; measured
a -0.544 s step within one minute, 2026-12-10), and a step during a 2.3 s wait made "...while the next warm-up job
waits its turn" read 0.43 s (svcwarm3, 2026-12-10; the run before, 32/33).
Run: .venv/bin/python tests/check_load_latency.py"""
import gc
import os
import sys
import tempfile
import threading
import time

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PF)
sys.path.insert(0, os.path.join(PF, "tests"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def done(code=None):
    print(f"{checks - len(fails)}/{checks} load latency checks passed")
    sys.stdout.flush()
    os._exit(code if code is not None else (1 if fails else 0))


import lg_inproc  # noqa: E402
lg_inproc.platform_copy("lg-test-load-latency")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.setdefault("LG_QUIET", "1")
import loader_gate as LG  # noqa: E402

print("1. loader_gate.py on its own")
for k in ("LOADER_POOL", "LOADER_GEO_POOL", "LOADER_YIELD_ROWS", "LOADER_GATE_WAIT_S", "LOADER_GC_GEN0", "LOADER_GC_GEN1", "LOADER_GC_GEN2"):
    os.environ.pop(k, None)
ok("defaults: 2 readers, 2 place look-ups, 30 s gate wait", (LG.pool_size(), LG.geo_pool_size(), LG.gate_wait_s()) == (2, 2, 30))
os.environ.update(LOADER_POOL="999", LOADER_GEO_POOL="0", LOADER_GATE_WAIT_S="many")
ok("clamped: 999 -> 16, 0 -> 1, not a number -> the default", (LG.pool_size(), LG.geo_pool_size(), LG.gate_wait_s()) == (16, 1, 30))
for k in ("LOADER_POOL", "LOADER_GEO_POOL", "LOADER_GATE_WAIT_S"):
    os.environ.pop(k, None)

order, inside, most = [], [0], [0]
mx = threading.Lock()


def heavy(i, hold):
    with LG.gate(f"t{i}"):
        with mx:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
        order.append(i)
        time.sleep(hold)
        with mx:
            inside[0] -= 1


ts = [threading.Thread(target=heavy, args=(i, 0.15)) for i in range(4)]
t0 = time.monotonic()
for t in ts:
    t.start()
for t in ts:
    t.join(10)
ok("four loads at once: one at a time in the gate, all four ran", most[0] == 1 and sorted(order) == [0, 1, 2, 3], (most[0], order))
ok("…one after the other (about 4 x 0.15 s)", 0.55 <= time.monotonic() - t0 < 3, round(time.monotonic() - t0, 2))

os.environ["LOADER_GATE_WAIT_S"] = "1"
inside[0] = most[0] = 0
hog = threading.Thread(target=heavy, args=(9, 2.5))
hog.start()
time.sleep(0.1)
t0 = time.monotonic()
heavy(10, 0)
waited = time.monotonic() - t0
hog.join(5)
ok("a load waits for the gate at most LOADER_GATE_WAIT_S, then runs anyway (no queue behind a long load)",
   0.9 <= waited < 2.0 and LG.status()["waited_out"] >= 1, (round(waited, 2), LG.status()))
os.environ.pop("LOADER_GATE_WAIT_S", None)


def warm_job(hold):
    with LG.gate("warm-up"):
        time.sleep(hold)


from flask import Flask  # noqa: E402
_fa = Flask("lg-check-load-latency")
wj = threading.Thread(target=warm_job, args=(5,))
wj.start()
time.sleep(0.2)
t0 = time.monotonic()
with _fa.test_request_context("/"):
    with LG.gate("day") as got_it:
        waited = time.monotonic() - t0
wj.join(10)
ok(f"a load a request leads, behind a long warm-up job, waits only WARM_YIELD_S ({LG.WARM_YIELD_S} s), then runs beside it",
   LG.WARM_YIELD_S - 0.2 <= waited < LG.WARM_YIELD_S + 1 and got_it is False, round(waited, 2))
wj = threading.Thread(target=warm_job, args=(3,))
wj.start()
time.sleep(0.2)
t0 = time.monotonic()
with LG.gate("day") as got_it:
    waited = time.monotonic() - t0
wj.join(10)
ok("…a background load (no request) waits its turn behind it", got_it is True and waited >= 2.5, round(waited, 2))
wj = threading.Thread(target=warm_job, args=(2.5,))
wj.start()
time.sleep(0.2)
t0 = time.monotonic()
with LG.gate("warm-up") as got_it:
    waited = time.monotonic() - t0
wj.join(10)
ok("…while the next warm-up job waits its turn (no two warm-up jobs at once)", got_it is True and waited >= 2.0, round(waited, 2))


seq = []


def take(what, hold, tag):
    with LG.gate(what):
        seq.append(tag)
        time.sleep(hold)


th = [threading.Thread(target=take, args=("day", 1.0, "load A"))]
th[0].start()
time.sleep(0.1)
th.append(threading.Thread(target=take, args=("warm-up", 0.1, "warm-up job")))
th[1].start()
time.sleep(0.2)
th.append(threading.Thread(target=take, args=("services", 0.1, "load B")))
th[2].start()
for t in th:
    t.join(10)
ok("loads go before warm-up jobs: a load that came later still runs before the waiting warm-up job",
   seq == ["load A", "load B", "warm-up job"], seq)


class FakeStore:
    """The stores' pattern (app.DayStore.get, services.ServiceStore.get): their lock is released before the gate."""
    def __init__(self):
        self.lock = threading.Lock()
        self.seen_locked = []

    def get(self):
        with self.lock:
            pass
        with LG.gate("fake"):
            self.seen_locked.append(self.lock.locked())
            time.sleep(0.05)


a, b = FakeStore(), FakeStore()
ts = [threading.Thread(target=s.get) for s in (a, b, a, b)]
for t in ts:
    t.start()
for t in ts:
    t.join(10)
ok("two stores' loads and a warm-up's at once: all finish, the gate never taken with a store's lock held",
   not any(t.is_alive() for t in ts) and a.seen_locked + b.seen_locked == [False] * 4, a.seen_locked + b.seen_locked)
t0 = time.monotonic()
with LG.gate("outer"):
    with LG.gate("inner"):                  # a warm-up job that needs a day: its load takes the gate again
        pass
ok("the gate is re-entrant: a load inside a warm-up job in the same thread does not wait", time.monotonic() - t0 < 0.5
   and LG.status()["held"] is False, round(time.monotonic() - t0, 2))
ok("warmup.py runs each job in the gate", 'with loader_gate.gate("warm-up"):' in open(os.path.join(PF, "warmup.py")).read())
src_app = open(os.path.join(PF, "app.py")).read()
src_svc = open(os.path.join(PF, "services.py")).read()
ok("app.py: the day load runs in the gate, outside the store's lock, with the readers' pool and the pauses",
   'with _loader_gate.gate("day"):' in src_app and "max_workers=_loader_gate.pool_size()" in src_app
   and "max_workers=_loader_gate.geo_pool_size()" in src_app and src_app.count("_loader_gate.pause(i)") == 2
   and "max_workers=6" not in src_app and "max_workers=8" not in src_app)
ok("services.py: the services load runs in the gate, with the readers' pool and the pauses",
   'with loader_gate.gate("services"):' in src_svc and "max_workers=loader_gate.pool_size()" in src_svc
   and src_svc.count("loader_gate.pause(i)") == 1 and "max_workers=6" not in src_svc)
ok("app.py configures the collector and the switch interval once, before the day loads", "_loader_gate.configure(force=_SERVING)" in src_app)
ok("the switch interval is set in one place only (loader_gate.py)",
   sum(open(os.path.join(PF, f)).read().count("setswitchinterval(") for f in os.listdir(PF) if f.endswith(".py")) == 1)

os.environ["LOADER_YIELD_ROWS"] = "5"
LG._YIELD[0] = None
real_sleep, slept = time.sleep, []
time.sleep = lambda s: slept.append(s)
for i in range(1, 21):
    LG.pause(i)
time.sleep = real_sleep
ok("pause(): a turn (sleep(0)) every LOADER_YIELD_ROWS rows (5: 4 turns in 20 rows)", slept == [0] * 4, slept)
os.environ["LOADER_YIELD_ROWS"] = "0"
LG._YIELD[0] = None
slept.clear()
time.sleep = lambda s: slept.append(s)
for i in range(1, 101):
    LG.pause(i)
time.sleep = real_sleep
ok("LOADER_YIELD_ROWS=0: never", not slept, slept)
os.environ.pop("LOADER_YIELD_ROWS", None)
LG._YIELD[0] = None

was = (gc.get_threshold(), sys.getswitchinterval())
ok("configure() does nothing in a check unless asked", LG.configure() is False and gc.get_threshold() == was[0])
want = (50000, 20, 100) if sys.version_info < (3, 14) else (50000, 20, 0)     # 3.14 ignores the third threshold
ok("configure(force=True): thresholds 50000, 20 (and 100 before Python 3.14) and the 1 ms switch interval",
   LG.configure(force=True) and gc.get_threshold() == want and abs(sys.getswitchinterval() - 0.001) < 1e-9,
   (gc.get_threshold(), sys.getswitchinterval()))
junk = [[i] for i in range(1000)]
frozen0 = gc.get_freeze_count()
with LG.gate("freeze"):
    pass
ok("after a load: what is in memory is collected once and set aside (gc.freeze)", gc.get_freeze_count() > frozen0,
   (frozen0, gc.get_freeze_count()))
del junk

print("2. timezones: each zone made once")
import timezones as TZ  # noqa: E402
TZ._ZONES.clear()
z1 = TZ._zone("Europe/Amsterdam")
ok("a zone is kept after its first use and handed out again", z1 is not None and TZ._zone("Europe/Amsterdam") is z1 and "Europe/Amsterdam" in TZ._ZONES)
ok("a name that is no zone is never kept", TZ._zone("Not/AZone") is None and "Not/AZone" not in TZ._ZONES
   and TZ._zone("../../etc/passwd") is None and len(TZ._ZONES) == 1)
for i in range(TZ._ZONES_MAX + 50):
    TZ._ZONES.setdefault(f"fill{i}", z1)
TZ._ZONES.pop("Europe/Amsterdam", None)
TZ._zone("Europe/Amsterdam")
ok("at most 1024 names kept", len(TZ._ZONES) <= TZ._ZONES_MAX + 50 and "Europe/Amsterdam" not in TZ._ZONES, len(TZ._ZONES))
TZ._ZONES.clear()
ok("Settings' zone check still refuses a zone not in the country's list", not TZ.valid("NL", "Asia/Tokyo") and TZ.valid("NL", "Europe/Amsterdam"))

print("3. With report data: the pages answer while three days load")
import app as A  # noqa: E402
import auth  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
now = datetime.now(timezone.utc)
cands = []
try:
    for i in range(40):
        d = A.day_start(now - timedelta(days=i))
        if A.store.signature(d):
            cands.append(d)
        if len(cands) >= 3:
            break
except Exception as e:  # noqa: BLE001
    cands = []
    print(f"  the report database is not reachable here: {type(e).__name__}")
if len(cands) < 3:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("three report days with data (LG_NO_SKIP=1)", False, len(cands))
        done()
    print(f"  SKIPPED: {len(cands)} report day(s) with data here; needs 3 (a test system with report data)")
    if fails:
        done(1)
    done(77)
tmp = tempfile.mkdtemp(prefix="lg-load-latency-")
acc = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + "latency", "lg-check-load-latency", ["admin"])
tok = acc["admin"][0].get_cookie("lg_session").value
LG._STATE.pop("frozen_base", None)          # as at a service start (section 1 settled made-up loads)
for d in cands:                             # the process as a running service is: its days loaded once
    A.store.get(d)
    A.svc["store"].get(d)
A._warm_views()
PATHS = ("/api/notifications", "/api/settings")
lat = {p: [] for p in PATHS}
bad = []
phase, stop = ["warm"], threading.Event()


def poller(path):
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    while not stop.is_set():
        t0 = time.perf_counter()
        r = c.get(path, headers={"User-Agent": "lg-check-load-latency"})
        ms = (time.perf_counter() - t0) * 1000
        if phase[0] == "load":
            lat[path].append(ms)
            if r.status_code != 200:
                bad.append((path, r.status_code))
        time.sleep(max(0, 0.1 - (time.perf_counter() - t0)))


ps = [threading.Thread(target=poller, args=(p,), daemon=True) for p in PATHS]
for t in ps:
    t.start()
time.sleep(1.5)
A.store.reset()
A.svc["store"].reset()
full_before = LG.status()["full_cleanups"]
phase[0] = "load"
finished = []


import warmup  # noqa: E402
WSTATE = {}


def warm_in_gate():
    """The service's own warm-up: as its loop, it starts once the days in memory changed (here: the first of the
    reloaded days is in), then runs every job, each in the gate (warmup.run_once), while the other days still load."""
    ctx = {"stores": lambda: [A.store, A.svc["store"]], "jobs": A._WARM_JOBS}
    t = time.monotonic()
    while not warmup.days_key(ctx["stores"]()) and time.monotonic() - t < 100:
        time.sleep(0.2)
    warmup.run_once(ctx, WSTATE)


jobs =[(f"day {d.date()}", (lambda d=d: A.store.get(d))) for d in cands] + \
       [(f"services {d.date()}", (lambda d=d: A.svc["store"].get(d))) for d in cands] + \
       [("the warm-up (every job)", warm_in_gate)]


def run(name, f):
    try:
        f()
        finished.append(name)
    except Exception as e:  # noqa: BLE001
        finished.append(f"{name}: {type(e).__name__}")


t0 = time.monotonic()
ws = [threading.Thread(target=run, args=j, daemon=True) for j in jobs]
for t in ws:
    t.start()
for t in ws:
    t.join(max(0.1, 120 - (time.monotonic() - t0)))
took = time.monotonic() - t0
phase[0] = "after"
stop.set()
time.sleep(0.3)
ok(f"every load and the warm-up finished, none failed, within 120 s ({took:.1f} s; no deadlock)",
   not any(t.is_alive() for t in ws) and sorted(finished) == sorted(n for n, _ in jobs), (round(took, 1), finished))
# n18f: the floor follows how long the loads ran. A poller asks every POLL_S; one that is never held up answers about
# took / POLL_S times; at least half of that is required. Below MIN_LOAD_S there is too little time to judge: a failure.
POLL_S, MIN_LOAD_S = 0.1, 3.0
enough = took >= MIN_LOAD_S
ok(f"the loads lasted long enough to judge (at least {MIN_LOAD_S:.0f} s; else: load too short to judge)", enough,
   f"{took:.1f} s")
floor = max(10, int(0.5 * took / POLL_S))
for p in PATHS:
    xs = sorted(lat[p])
    p99 = xs[min(len(xs) - 1, int(len(xs) * 0.99))] if xs else None
    print(f"  {p}: n={len(xs)} in {took:.1f} s of loads (floor {floor}) p50={round(xs[len(xs) // 2]) if xs else None} p99={round(p99) if xs else None} max={round(xs[-1]) if xs else None} ms")
    ok(f"{p}: answered at least half as often as an unhindered poller during the loads", enough and len(xs) >= floor,
       f"{len(xs)} of floor {floor}" if enough else "load too short to judge")
    ok(f"{p}: p99 under 300 ms during the loads", p99 is not None and p99 < 300, round(p99) if p99 else p99)
ok("every answer during the loads was 200", not bad, bad[:5])
print(f"  warm-up jobs: {WSTATE.get('done')}; failed: {WSTATE.get('failed')}")
ok("the warm-up ran every job, none failed", len(WSTATE.get("done") or []) == len(A._WARM_JOBS) and not WSTATE.get("failed"),
   (WSTATE.get("done"), WSTATE.get("failed")))
print(f"  loader_gate: {LG.status()}; full clean-ups during the measured loads: {LG.status()['full_cleanups'] - full_before}")
for p in PATHS:
    print(f"  {p}: the 5 slowest {[round(x) for x in sorted(lat[p])[-5:]]} ms")
done()
