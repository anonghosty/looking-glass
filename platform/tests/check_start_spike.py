#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""n18c: the start-up spike (the lead, 2026-12-09: /api/notifications up to 9.85 s in the first ~2 min after a start).

Measured on the test system (a start as the service makes it): the slow answers were the collector stopping every thread,
during the day loads and in settle()'s full clean-up, and each bell answer parsed the 260 KB report_map.json for its
small status. Checked here, without a database:
1. loader_gate.gate(): the collector's automatic runs wait while a load runs, counted over loads side by side and
   nested ones; it runs again after the last; a warm-up job does not pause it; an error inside still resumes it;
   nothing paused before configure().
2. settle(): during the start window the set-aside count is the new base (no full clean-up); after it, growth past
   REFREEZE_GROWTH still triggers one.
3. system_alerts._read_status(): the status is parsed once per file version, read again when the file changes, a
   copy each time, {} for a missing or broken file; the bell's report feed check uses it."""
import gc
import json
import os
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import loader_gate as lg  # noqa: E402

checks, fails = 0, []


def ok(name, cond, extra=""):
    global checks
    checks += 1
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
    if not cond:
        fails.append(name)


gc.enable()
print("1. the collector waits while a load runs")
with lg.gate("day 1"):
    ok("before configure(): nothing paused", gc.isenabled())
lg.configure(force=True)
ok("configure() starts the start window", lg.status()["start_window"])
with lg.gate("day 1"):
    ok("inside a load: the collector's automatic runs wait", not gc.isenabled() and lg.status()["collector_paused"])
    with lg.gate("day 1 inside"):
        ok("…a nested load keeps it paused", not gc.isenabled())
    ok("…still paused after the nested load ends", not gc.isenabled())
ok("after the last load: it runs again", gc.isenabled() and not lg.status()["collector_paused"])
with lg.gate(lg.WARM):
    ok("a warm-up job does not pause it", gc.isenabled())
try:
    with lg.gate("day 2"):
        raise RuntimeError("load failed")
except RuntimeError:
    pass
ok("a load that fails still lets it run again", gc.isenabled())

# two loads side by side in two threads (the gate lets a load run after its wait runs out)
os.environ["LOADER_GATE_WAIT_S"] = "1"
inside, release, seen = threading.Event(), threading.Event(), {}


def first():
    with lg.gate("a"):
        inside.set()
        release.wait(10)


t = threading.Thread(target=first)
t.start()
inside.wait(10)
with lg.gate("b") as got:
    seen["second_got"] = got
    seen["paused_both"] = not gc.isenabled()
seen["paused_after_second"] = not gc.isenabled()
release.set()
t.join(10)
os.environ.pop("LOADER_GATE_WAIT_S", None)
ok("two loads side by side: paused while either runs, running again after both",
   seen.get("second_got") is False and seen.get("paused_both") and seen.get("paused_after_second") and gc.isenabled(), seen)

print("2. settle(): no full clean-up during the start")
lg._STATE.pop("full", None)
lg._STATE["frozen_base"] = 10
keep = [[i] for i in range(50000)]          # objects that survive: the set-aside count grows far past twice the base
lg.settle()
ok("in the start window: growth sets the base, no full clean-up", lg._STATE.get("full", 0) == 0
   and lg._STATE["frozen_base"] == gc.get_freeze_count())
lg._STATE["t0"] = time.monotonic() - lg.START_S - 1
ok("the start window ends after START_S", not lg.status()["start_window"])
lg._STATE["frozen_base"] = 10
lg.settle()
ok("after it: growth past REFREEZE_GROWTH still triggers the full clean-up", lg._STATE.get("full", 0) == 1)
gc.unfreeze()
del keep

print("3. the bell reads report_map.json's status once per file version")
import system_alerts as sa  # noqa: E402

calls = {"n": 0}
real = sa._read_json


def counting(path):
    calls["n"] += 1
    return real(path)


sa._read_json = counting
with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "report_map.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"status": {"feed_checked": "2026-12-09T00:00:00Z"}, "map": ["x" * 100] * 1000}, f)
    a = sa._read_status(p)
    b = sa._read_status(p)
    ok("parsed once for two reads of the same file", calls["n"] == 1 and a == b == {"feed_checked": "2026-12-09T00:00:00Z"},
       (calls, a))
    a["feed_error"] = "changed by a caller"
    ok("…each read gets its own copy", "feed_error" not in sa._read_status(p))
    time.sleep(0.01)
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"status": {"feed_error": "HTTP 503"}}, f)
    ok("a changed file is read again", sa._read_status(p) == {"feed_error": "HTTP 503"} and calls["n"] == 2, calls)
    with open(p, "w", encoding="utf-8") as f:
        f.write("{broken")
    ok("a broken file: {}", sa._read_status(p) == {})
    ok("a missing file: {}", sa._read_status(os.path.join(d, "none.json")) == {})
sa._read_json = real
src = open(sa.__file__, encoding="utf-8").read()
ok("the report feed check uses it", 'st = _read_status(os.path.join(self.data, "report_map.json"))' in src
   and '_read_json(os.path.join(self.data, "report_map.json"))' not in src)
ok("…its only caller (so the cache holds one entry per data folder, the bound in check_bounded_memory.py)",
   src.count("_read_status(") == 2)

print(f"\n{checks - len(fails)}/{checks} start spike checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
