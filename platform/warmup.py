# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Warm-up: the heavy summaries of the Definitions page are worked out in the background, not by the first person who
opens it (speed review, 2026-11-15: on the first visit after a start, or after the days changed, the page waited 14 s
for Intel gathered and over 15 s for the services definitions, and its loading logo stayed 21 s).

Every CHECK_SECONDS a background thread looks at which copies of the days are in memory (both platforms). When they
differ from the ones it last warmed (a start, a new report, the hourly refresh), it runs each job in turn: each job is
one of the existing cached functions (Intel gathered's index, the services definitions' figures, the sinkholes per
report, the names' evidence), so the next request finds its answer ready. Nothing new is computed and nothing is sent
anywhere: the same answers, earlier. A job that fails is logged and tried again at the next change.

The first warm-up starts when the start-up's day loads are done, not on a timer (svcwarm4, 2026-12-10): it waits until
days are in memory, their copies have not changed and no load has run (loader_gate.busy) for QUIET_S, READY_MAX_S at
most. On live after the restart of 05:36:55 the 20 s timer started it beside the day loads: they took turns in the
loader gate, the days changed under it, and its first round took 203 s, a second one followed.

install(ctx) -> the state dict (for the Task monitor and tests). ctx: stores() -> [store, ...] (objects with .days),
jobs -> [(label, callable)], logger, check_seconds (optional), start (default True: start the thread), quiet_s and
ready_max_s (optional: the start-up's wait).
"""
import os
import threading
import time

import loader_gate

CHECK_SECONDS = 30
FIRST_DONE = threading.Event()        # set when the first warm-up round is done (code_integrity waits for it)


def _env_s(name, default, lo, hi):
    try:
        return max(lo, min(hi, float(os.environ.get(name, default))))
    except ValueError:
        return float(default)


QUIET_S = _env_s("LG_WARM_QUIET_S", 12, 2, 120)          # the days unchanged and no load for this long: the start-up is done
READY_MAX_S = _env_s("LG_WARM_READY_MAX_S", 300, 30, 1800)   # the longest the first warm-up waits for that


def days_key(stores):
    """Which copies of the days are in memory: (start, serial, rows) of every loaded day of every store. A day with no
    rows counts the same however often it is loaded again (its serial is left out): a day waiting for its reports is
    reloaded every minute, and each new copy used to set off a whole warm-up over nothing (2026-11-26, every minute
    on two installations whose mailbox could not be read)."""
    out = []
    for s in stores:
        for k, d in sorted(list(getattr(s, "days", {}).items())):
            rows = len(getattr(d, "events", ()) or ())
            out.append((str(k), getattr(d, "serial", 0) if rows else 0, rows))
    return tuple(out)


def run_once(ctx, state):
    """Warm every job if the days changed since the last warm-up. Returns True when it ran the jobs."""
    key = days_key(ctx["stores"]())
    if not key or key == state.get("key"):
        return False
    t0 = time.time()
    done, failed = [], []
    for label, job in ctx["jobs"]:
        t = time.time()
        try:
            with loader_gate.gate("warm-up"):     # one heavy piece of work at a time, with the day loads (n18)
                job()
            done.append((label, round(time.time() - t, 1)))
        except Exception as e:                                # noqa: BLE001  (logged; tried again at the next change)
            failed.append((label, type(e).__name__))
            if ctx.get("logger"):
                ctx["logger"].warning("Warm-up: %s failed: %s", label, e)
    FIRST_DONE.set()
    state.update(key=key, at=time.time(), took=round(time.time() - t0, 1), done=done, failed=failed, runs=state.get("runs", 0) + 1)
    if ctx.get("logger"):
        ctx["logger"].warning("Warm-up after a change of the days in memory: %s in %.1fs", ", ".join(f"{a} {b}s" for a, b in done) or "nothing",
                              time.time() - t0)
    return True


def wait_ready(ctx, state, sleep=time.sleep, clock=time.monotonic):
    """Until the start-up's day loads are done: days in memory, the same copies and no load (loader_gate.busy) for
    quiet_s; ready_max_s at most. Returns the seconds waited (also state["ready_after"], and whether it timed out)."""
    quiet, most = ctx.get("quiet_s", QUIET_S), ctx.get("ready_max_s", READY_MAX_S)
    t0 = clock()
    key, since = None, t0
    while clock() - t0 < most:
        k = days_key(ctx["stores"]())
        if k != key or loader_gate.busy():
            key, since = k, clock()
        elif k and clock() - since >= quiet:
            break
        sleep(1.0)
    waited = round(clock() - t0, 1)
    state.update(ready_after=waited, ready_timed_out=waited >= most)
    if ctx.get("logger"):
        ctx["logger"].warning("Warm-up: the start-up's day loads are done after %.1fs%s; warming now", waited,
                              " (waited the longest, READY_MAX_S)" if waited >= most else "")
    return waited


def install(ctx):
    state = {"key": None, "at": 0.0, "runs": 0}
    if not ctx.get("start", True):
        return state

    def loop():
        if "first_delay" in ctx:                          # a fixed wait, when a caller asks for one
            time.sleep(ctx["first_delay"])
        else:
            wait_ready(ctx, state)                        # when the start-up's day loads are done (svcwarm4)
        while True:
            try:
                run_once(ctx, state)
            except Exception:                                 # noqa: BLE001
                if ctx.get("logger"):
                    ctx["logger"].exception("Warm-up check failed")
            time.sleep(ctx.get("check_seconds", CHECK_SECONDS))

    threading.Thread(target=loop, name="warmup", daemon=True).start()
    return state
