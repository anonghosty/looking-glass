#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A loaded day is "done" (beacon_stats.ready) only when its background labelling skipped no line. A pass whose decode
budget ran out leaves the day not done; the next ready() labels the rest in a new thread, so the Beacon filter, the
figure and the Details list never decode in a request (past the proxy's time limit). The module only: no platform, no
database. Made-up check-ins only (tests/beacon_samples.py, addresses from 192.0.2.0/24).
Run: .venv/bin/python tests/check_beacon_stats_done.py"""
import os
import sys
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import beacon_decode as B  # noqa: E402
import beacon_stats as BS  # noqa: E402
from beacon_samples import encode, line, made_up, rkey  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def decodable(o):
    for _ in range(50):
        u = line(encode(o, rkey()))
        if B.first(u):
            return u
    raise SystemExit("no decodable sample: the decoder changed")


def forget():
    """Nothing decoded so far is kept: the background pass has to decode every line itself."""
    with B._CACHE_LOCK:
        B._CACHE.clear()
        B._GAVE_UP.clear()
        B._SUMMARY.clear()


def day_of(n, base):
    d = type("Day", (), {})()
    d.events = [{"src_ip": f"192.0.2.{base + i}", "infection": "android.badbox2", "http_host": "c2.example",
                 "http_url": decodable(made_up(base + i, operator="WT", version="WT:1.0.0")), "_t": 1763280000 + i}
                for i in range(n)]
    return d


def wait_idle(day, limit=60):
    t0 = time.time()
    while day in BS._busy and time.time() - t0 < limit:
        time.sleep(0.05)


real_for_index = B.Budget.for_index.__func__
passes = []                                    # one entry per labelling thread's budget: "spent" or "real"


def for_index(cls, name="index"):
    if threading.current_thread().name == "beacon-labels":
        if starve and not passes:
            passes.append("spent")
            return cls(0.0, name)              # the first pass's budget is spent before it starts: every line skipped
        passes.append("real")
    return real_for_index(cls, name)


print("1. A pass that skipped lines does not mark the day done")
with mock.patch.object(B.Budget, "for_index", classmethod(for_index)):
    starve = True
    day = day_of(3, 20)
    forget()
    first = BS.ready(day)
    wait_idle(day)
    ok("the first call starts the labelling (not ready yet)", first is False)
    ok("its budget was spent: every line skipped, none labelled", passes == ["spent"]
       and not any("_bc" in e for e in day.events), passes)
    ok("so the day is not done: ready() stays False after that pass", day not in BS._done and not BS.ready(day))
    t0 = time.time()
    while not BS.ready(day) and time.time() - t0 < 60:
        time.sleep(0.1)
    ok("the next ready() labelled the rest in a new thread with a budget of its own, then the day is done",
       BS.ready(day) and passes[:2] == ["spent", "real"], passes)
    ok("...every record then has its label", all("_bc" in e and e["_bc"][0] for e in day.events))
    with mock.patch.object(B, "_decode_once", side_effect=AssertionError("decoded in the request")):
        try:
            rows, c, d = BS.facet_rows(day.events), BS.counts(day.events), BS.drill(day.events)
            ok("filter options, figure and Details list then decode nothing in the request",
               rows and rows[0]["count"] == 3 and c["decoded_beacons"] == 3 and d["rows"][0]["events"] == 3, (rows, c))
        except AssertionError as e:
            ok("filter options, figure and Details list then decode nothing in the request", False, e)

    print("2. A pass that skipped nothing marks the day done at once (as before)")
    starve, passes[:] = False, []
    day2 = day_of(2, 40)
    forget()
    BS.ready(day2)
    wait_idle(day2)
    ok("one pass, then ready", passes == ["real"] and BS.ready(day2), passes)

    print("3. Past SKIPPED_MAX a spent budget's skips are not recorded: a line not decoded is still not kept")
    starve, passes[:] = True, []
    day3 = day_of(6, 60)
    forget()
    with mock.patch.object(B.Budget, "SKIPPED_MAX", 2):
        BS.ready(day3)
        wait_idle(day3)
        ok("after the spent pass no record keeps a label (none was decoded)", not any("_bc" in e for e in day3.events),
           [e.get("_bc") for e in day3.events])
        t0 = time.time()
        while not BS.ready(day3) and time.time() - t0 < 60:
            time.sleep(0.1)
    ok("the day is done only with all 6 records decoded and labelled",
       BS.ready(day3) and all(e.get("_bc") and e["_bc"][1] == "decoded" for e in day3.events),
       [e.get("_bc") for e in day3.events])

    print("3b. A line with no beacon candidate is kept even after the budget is spent (it is never decoded)")
    starve, passes[:] = True, []
    day5 = day_of(2, 80)
    day5.events += [{"src_ip": "192.0.2.90", "http_url": "GET /index.html HTTP/1.1"},
                     {"src_ip": "192.0.2.91", "http_url": "GET /search?q=made-up HTTP/1.1"}]
    forget()
    BS.ready(day5)
    wait_idle(day5)
    ok("after the spent pass the check-ins are not kept, the plain lines are kept with no label",
       [e.get("_bc") for e in day5.events] == [None, None, ("", ""), ("", "")], [e.get("_bc") for e in day5.events])

print("4. The Beacon filter in a page request decodes only within the request's budget")
from flask import Flask, g  # noqa: E402
day4 = day_of(20, 100)                         # 20 check-ins at ~14 ms each: more than the request's 0.05 s
forget()
old_env = os.environ.get("BEACON_DECODE_REQUEST_BUDGET")
os.environ["BEACON_DECODE_REQUEST_BUDGET"] = "0.05"
try:
    with Flask("check-beacon-stats-done").test_request_context("/api/events?beacon=x"):
        labels = [BS.label(e) for e in day4.events]
        rb = g.get("beacon_budget")
        left = sum("_bc" not in e for e in day4.events)
        ok("label() was charged to the request's budget", rb is not None and rb.seconds == 0.05,
           None if rb is None else rb.seconds)
        ok("...and kept to it (at most one line's cap past it)", rb is not None and rb.spent <= 0.05 + B.TIME_BUDGET,
           None if rb is None else round(rb.spent, 3))
        ok("the lines it skipped are not kept: the background pass labels them", 0 < left < 20, left)
finally:
    if old_env is None:
        os.environ.pop("BEACON_DECODE_REQUEST_BUDGET", None)
    else:
        os.environ["BEACON_DECODE_REQUEST_BUDGET"] = old_env

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
