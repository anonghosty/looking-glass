# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Day loads that leave the pages answering (n18, the lead 2026-12-08: pages stalled 3-7 s while days loaded).

What was measured (the test system, 3 report days, tests/check_load_latency.py's method; 2026-12-08): while both stores loaded
three days at once, /api/notifications took up to 7.1 s and /api/settings up to 14.6 s (6 ms and 28 ms otherwise). No
lock was waited on: about 30 loader threads (6 report readers per day and store, 8 geocoders) ran pure Python in one
process and took the interpreter lock (the GIL) in turn with the request threads, 0.9 of 16 cores busy, and the
collector stopped every thread for up to 1 s at a time (4.0 s of full collections during the load). Together the changes
here brought the slowest request to 251 ms (p99 237 ms) with the load done sooner (17.9 s, 19-23 s before):

1. gate(): one heavy load at a time in the process (DayStore._load, ServiceStore._load, each warm-up job of
   warmup.py; re-entrant, so a warm-up job that needs a day loads it in its own turn). A load waits for the gate at
   most LOADER_GATE_WAIT_S seconds (default 30; WARM_YIELD_S, 2 s, behind a warm-up job, which can run for half a
   minute, for a load a person's request leads) and then runs anyway, so nothing queues behind several loads, and a
   page that needs its day is answered well inside gunicorn's 120 s (DayStore.get: the leader loads, the others get
   the copy in memory or wait at most 120 s, as before).
   Lock order: the gate is taken with no store lock held (the stores call _load outside their own lock) and, while it
   is held, only the leaf locks of what a load uses (registry, settings, geocoder, host references, load stamps) are
   taken, never a store's lock: no cycle.
2. pool_size() and geo_pool_size(): the report readers per load (LOADER_POOL, default 2; it was 6) and the place
   look-ups (LOADER_GEO_POOL, default 2; it was 8).
3. pause(n): a loader gives the interpreter away (time.sleep(0)) every LOADER_YIELD_ROWS rows (default 50; 0 = never),
   so a waiting request runs within milliseconds. The test system, 3 days (78k Sinkhole + 126k services rows): load 17.8 s
   with it, 18.4 s without; the slowest request 288 ms with it, 451 ms without (a 0.5 ms sleep: 18.6 s, 276 ms).
4. The collector: thresholds LOADER_GC_GEN0/GEN1/GEN2 (default 50000, 20, 100; Python's are 700, 10, 10 before 3.14,
   2000, 10 from 3.14, which ignores the third), and after
   each load gc.collect() then gc.freeze(): the days in memory are no longer scanned again and again (gc.freeze only
   excludes them from the cycle search; when a day is dropped its rows are still freed by their reference counts).
   Memory over 10 drop-and-load cycles stayed flat: 1113-1168 MB (1353-1411 MB without). settle() bounds what cycles
   could leave behind (a full clean-up when the set-aside count doubles).
5. The switch interval 1 ms (Python's 5 ms): here, once, in configure().
Only the running service configures 3-5 (index_refresh.SERVING); a check calls configure(force=True)."""
import gc
import os
import sys
import threading
import time
from contextlib import contextmanager
from datetime import timedelta

import index_refresh
from security import public_error

# re-entrant: a warm-up job in the gate may need a day, whose load takes the gate again in the same thread
_GATE = threading.RLock()
_WAITING = threading.Lock()          # guards the count of loads waiting for the gate (a leaf lock)
_STATE = {"configured": False, "waited_out": 0, "loads": 0, "held": 0, "waiting": 0}


def _int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.environ.get(name, str(default)))))
    except ValueError:
        return default


def pool_size():
    return _int("LOADER_POOL", 2, 1, 16)


def geo_pool_size():
    return _int("LOADER_GEO_POOL", 2, 1, 16)


def gate_wait_s():
    return _int("LOADER_GATE_WAIT_S", 30, 1, 100)


KEEP_DAYS = 2        # a store lets go of the days older than this many before the one it loads (app.DayStore, services.ServiceStore)

# (the store's reports, day) -> (failing since, why, last tried): the days whose last load failed. The stores set and clear
# it; the administrators' bell reads it (system_alerts.load_alerts)
_FAILED = {}
UNTRIED_S = 3600     # a failed day not tried again for this long goes at the next failure: the bell says each is tried again


def load_failed(what, start, exc):
    now, tried = time.time(), time.monotonic()
    with _WAITING:
        for k in [k for k, f in _FAILED.items() if tried - f[2] > UNTRIED_S]:
            del _FAILED[k]
        since = _FAILED.get((what, start), (now,))[0]
        _FAILED[what, start] = (since, public_error(exc, "the database could not be reached or answered with an error"), tried)


def loaded(what, start):
    """The day is in memory as the database holds it. Days the store has let go by now are no longer tried: gone too."""
    with _WAITING:
        for k in [k for k in _FAILED if k[0] == what and (k[1] == start or k[1] < start - timedelta(days=KEEP_DAYS))]:
            del _FAILED[k]


def failed_loads():
    """[(the store's reports, day, failing since, why)], by day."""
    with _WAITING:
        return sorted(((w, d, *v[:2]) for (w, d), v in _FAILED.items()), key=lambda f: (f[1], f[0]))


_YIELD = [None]


def pause(n):
    """Call with a running row count: every LOADER_YIELD_ROWS rows the interpreter is given away (item 3)."""
    step = _YIELD[0]
    if step is None:
        step = _YIELD[0] = _int("LOADER_YIELD_ROWS", 50, 0, 100000)
    if step and n % step == 0:
        time.sleep(0)        # gives the interpreter lock away; measured as good as a 0.5 ms sleep, at no fixed cost


def configure(force=False):
    """Items 4 and 5, once, in the running service (or when a check asks)."""
    if _STATE["configured"] or not (force or index_refresh.SERVING):
        return False
    gc.set_threshold(_int("LOADER_GC_GEN0", 50000, 700, 1000000), _int("LOADER_GC_GEN1", 20, 1, 1000),
                     _int("LOADER_GC_GEN2", 100, 1, 1000))
    sys.setswitchinterval(0.001)        # measured: the request threads' worst wait halved with it (n18, item 5)
    _STATE["configured"] = True
    _STATE["t0"] = time.monotonic()
    return True


# n18c (the lead, 2026-12-09: /api/notifications up to 9.85 s in the first ~2 min after a start, on live with n18):
# measured on the test system (tests/n18c probe, a start as the service makes it): the slow answers were the collector, not
# the requests' own work; /healthz stayed at 1 ms. Two kinds of stop, each holding every thread:
#  a. full collections DURING a load, each walking the half-loaded day again (23 over 100 ms in the first minute;
#     up to 1.1 s each, growing with the day);
#  b. settle()'s full clean-up (everything taken back, collected, set aside again: 485 and 1212 ms), which a start
#     triggers by itself, because every day it loads doubles the set-aside count (that is growth, not garbage).
# So: (a) while a load holds the gate, the collector's automatic runs wait (a load makes long-lived rows, not
# garbage; settle() collects once at its end, as before); (b) during the start (START_S after configure()), settle()
# only collects and sets aside, and the size it compares later is the start's own end size.
START_S = 600
_GC_OFF = {"n": 0}
_GC_LOCK = threading.Lock()


def _start_window():
    t0 = _STATE.get("t0")
    return t0 is not None and time.monotonic() - t0 < _int("LOADER_START_S", START_S, 0, 3600)


def _gc_pause():
    """(a) the collector's automatic runs wait while any load runs (counted: loads may run side by side)."""
    if not _STATE["configured"]:
        return False
    with _GC_LOCK:
        _GC_OFF["n"] += 1
        if _GC_OFF["n"] == 1:
            _GC_OFF["was"] = gc.isenabled()
            gc.disable()
    return True


def _gc_resume():
    with _GC_LOCK:
        _GC_OFF["n"] = max(0, _GC_OFF["n"] - 1)
        if _GC_OFF["n"] == 0 and _GC_OFF.get("was", True):
            gc.enable()


REFREEZE_GROWTH = 2.0      # 1.5 also fired on the warm-up's own caches (the test system: 3 full clean-ups, up to 1037 ms)


def settle():
    """Item 4 after a load: collect what is not set aside, then set everything aside (gc.freeze). A dropped day's rows
    are freed by their reference counts even when set aside (measured: the set-aside count stayed 552k over 10
    drop-and-load cycles of three real days). Only garbage in cycles would stay; so when the set-aside count has grown
    past REFREEZE_GROWTH times its size at the last full clean-up, everything is taken back, collected in full and set
    aside again (measured 120-800 ms for 124k-552k objects, so not after every load: a start's first loads, and then
    only if cycles are left behind)."""
    gc.collect()
    gc.freeze()
    n = gc.get_freeze_count()
    base = _STATE.get("frozen_base")
    if base is None or _start_window():          # n18c (b): a start's own growth is the base, not a reason to redo it
        _STATE["frozen_base"] = n
    elif n > base * REFREEZE_GROWTH:
        t = time.monotonic()
        gc.unfreeze()
        gc.collect()
        gc.freeze()
        _STATE["frozen_base"] = gc.get_freeze_count()
        _STATE["full"] = _STATE.get("full", 0) + 1
        _STATE["full_ms"] = (_STATE.get("full_ms", []) + [round((time.monotonic() - t) * 1000)])[-5:]


# A person's request never waits long behind a warm-up job (a job can run 27 s: "first views" on the test system, 2026-12-09):
# while the gate is held by a warm-up job, a load led by a request waits at most this long and then runs beside it
# (Architect Q1, n18). Background loads (the schedule, the report checks) wait their turn as usual.
WARM_YIELD_S = 2.0
WARM = "warm-up"
try:
    from flask import has_request_context as _in_request
except ImportError:                                     # pragma: no cover  (the platform always has Flask)
    def _in_request():
        return False


WARM_WAIT_S = 120          # a warm-up job lets every waiting load go first, but runs after this long anyway


def _acquire(what):
    """True with the gate, False when the wait ran out: gate_wait_s(), or WARM_YIELD_S for a request behind a warm-up.
    Loads go before warm-up jobs: a job takes the gate only while no load waits for it (the test system: with six loads and the
    warm-up's jobs queued together, the last loads waited past 30 s and then ran beside the warm-up)."""
    t0 = time.monotonic()
    if _STATE.get("owner") == threading.get_ident():  # this thread holds it already (a load inside a warm-up job)
        return _GATE.acquire()
    if what == WARM:
        while True:
            if _STATE["waiting"] == 0 and _GATE.acquire(timeout=0.1):
                if _STATE["waiting"] == 0 or time.monotonic() - t0 >= WARM_WAIT_S:
                    return True
                _GATE.release()                      # a load came in meanwhile: it goes first
            elif time.monotonic() - t0 >= WARM_WAIT_S:
                return _GATE.acquire(timeout=0.1)
            time.sleep(0.05)
    limit, short = gate_wait_s(), _in_request()
    with _WAITING:
        _STATE["waiting"] += 1
    try:
        while True:
            if _GATE.acquire(timeout=0.1):
                return True
            waited = time.monotonic() - t0
            if waited >= limit or (short and _STATE.get("holder") == WARM and waited >= WARM_YIELD_S):
                return False
    finally:
        with _WAITING:
            _STATE["waiting"] -= 1


@contextmanager
def gate(what=""):
    """One heavy piece of work at a time (item 1): waits at most gate_wait_s() (WARM_YIELD_S behind a warm-up job), then
    runs anyway. After it: item 4's settle()."""
    with _WAITING:
        _STATE["running"] = _STATE.get("running", 0) + 1     # busy(): also a load that waited out and runs anyway
    try:
        got = _acquire(what)
    except BaseException:
        _ended()
        raise
    outer = False
    if got:
        _STATE["held"] += 1
        if _STATE["held"] == 1:
            outer, _STATE["holder"], _STATE["owner"] = True, what, threading.get_ident()
    else:
        _STATE["waited_out"] += 1
    paused = what != WARM and _gc_pause()       # n18c (a): loads only; a warm-up job makes passing garbage
    try:
        yield got
    finally:
        _STATE["loads"] += 1
        try:
            if paused:
                _gc_resume()
            if _STATE["configured"]:
                settle()
        finally:
            if got:
                if outer:
                    _STATE["holder"] = _STATE["owner"] = None
                _STATE["held"] -= 1
                _GATE.release()
            _ended()


def _ended():
    with _WAITING:
        _STATE["running"] = max(0, _STATE.get("running", 0) - 1)
        _STATE["last_end"] = time.monotonic()


# suitefix (2026-12-10, /api/notifications p99 297 ms of its 300 ms during the loads): measured on a stage copy, one bell
# request makes about 85 blocking file calls (stat/open: the system alerts' ~40 sources); each gives the interpreter
# lock away and waits up to a switch interval to get it back from a loader thread: 2.5 ms idle, p50 171 ms beside one
# busy thread at 5 ms. busy() tells the bell (system_alerts.Alerts.for_user) that this is such a time.
QUIET_S = 2.0


def busy(quiet_s=QUIET_S):
    """True while a heavy load (or a warm-up job) runs, waits for the gate, or ended less than quiet_s ago (the gap
    between one load and the next)."""
    if _STATE.get("running", 0) > 0 or _STATE["held"] > 0 or _STATE["waiting"] > 0:
        return True
    end = _STATE.get("last_end")
    return end is not None and time.monotonic() - end < quiet_s


def status():
    return {"configured": _STATE["configured"], "loads": _STATE["loads"], "waited_out": _STATE["waited_out"],
            "held": _STATE["held"] > 0, "frozen": gc.get_freeze_count(), "full_cleanups": _STATE.get("full", 0),
            "full_cleanup_ms": _STATE.get("full_ms", []), "collector_paused": _GC_OFF["n"] > 0,
            "start_window": _start_window()}
