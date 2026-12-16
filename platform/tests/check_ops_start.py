#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Operations start (ops_day.py, schedule.py, settings.py; the user, 2026-12-11). Offline, made-up data only.
- the ready time: work at 08:00 in Accra (UTC) -> yesterday ready at 07:00 UTC; Nairobi (UTC+3) -> 04:00 UTC; New
  York across the daylight-saving change (EST -> EDT) keeps 07:00 local; a zone behind UTC (Sao Paulo)
- the due day before and after the ready time
- completeness: a report received every day before and missing now; one far under its usual size; a report seen only
  on some days is not expected; nothing at all is not complete
- the schedule with Operations start on: before the ready time the old day stays; at it, a complete day starts from
  00:00 at the ready time; an incomplete one is held (wait) with the missing report named, and starts once it is in;
  switch starts on time and keeps saying what is missing until it is in; off: the schedule as before
- the clock check: synchronised and close is fine; not synchronised, the database 10 minutes off, the browsers off:
  each named with the way to put it right
- Settings: HH:MM or empty only, wait or switch only; saved and read back; an older settings file without them: off
- the administrators' bell: a held day and a wrong clock are items, for the settings permission only
Run: .venv/bin/python -B tests/check_ops_start.py"""
import atexit
import json
import os
import shutil
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
for k in ("OPS_START", "OPS_MISSING"):
    os.environ.pop(k, None)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import schedule as O  # noqa: E402  (Operations start)
import schedule as S  # noqa: E402
from settings import Settings  # noqa: E402

U = timezone.utc
print("== the ready time")
ok("Accra 08:00: 10 Dec ready 11 Dec 07:00 UTC", O.ready_at(date(2026, 12, 10), "08:00", "Africa/Accra") == datetime(2026, 12, 11, 7, 0, tzinfo=U))
ok("Nairobi (UTC+3) 08:00: 04:00 UTC", O.ready_at(date(2026, 12, 10), "08:00", "Africa/Nairobi") == datetime(2026, 12, 11, 4, 0, tzinfo=U))
# New York: 7 Mar 2026 EST (UTC-5), 9 Mar 2026 EDT (UTC-4): 07:00 local both days
ok("New York before daylight saving: 12:00 UTC", O.ready_at(date(2026, 3, 6), "08:00", "America/New_York") == datetime(2026, 3, 7, 12, 0, tzinfo=U))
ok("New York after daylight saving: 11:00 UTC", O.ready_at(date(2026, 3, 8), "08:00", "America/New_York") == datetime(2026, 3, 9, 11, 0, tzinfo=U))
ok("Sao Paulo (UTC-3) 06:30: 08:30 UTC", O.ready_at(date(2026, 12, 10), "06:30", "America/Sao_Paulo") == datetime(2026, 12, 11, 8, 30, tzinfo=U))
ok("an unknown zone: UTC, no crash", O.ready_at(date(2026, 12, 10), "08:00", "Nowhere/Else") == datetime(2026, 12, 11, 7, 0, tzinfo=U))
print("== the due day")
ok("06:59 UTC on 11 Dec: 9 Dec still", O.due_day(datetime(2026, 12, 11, 6, 59, tzinfo=U), "08:00", "Africa/Accra") == date(2026, 12, 9))
ok("07:00 UTC on 11 Dec: 10 Dec", O.due_day(datetime(2026, 12, 11, 7, 0, tzinfo=U), "08:00", "Africa/Accra") == date(2026, 12, 10))
ok("next switch after 07:00: 11 Dec at 12 Dec 07:00", O.next_switch(datetime(2026, 12, 11, 7, 0, tzinfo=U), "08:00", "Africa/Accra")
   == (date(2026, 12, 11), datetime(2026, 12, 12, 7, 0, tzinfo=U)))

print("== completeness")
SIG = {}
for k in range(1, 8):
    d = (date(2026, 12, 10) - timedelta(days=k)).isoformat()
    SIG[d] = {"event4_sinkhole_http": 24000, "event4_sinkhole_dns": 6000, "scan_ssl": 900, **({"special_x": 5} if k == 3 else {})}
sig_of = lambda iso: SIG.get(iso, {})  # noqa: E731
SIG["2026-12-10"] = {"event4_sinkhole_http": 23000, "event4_sinkhole_dns": 5800, "scan_ssl": 950}
c = O.completeness(sig_of, date(2026, 12, 10))
ok("all in: complete", c["complete"] and c["expected"] == 3, c)
SIG["2026-12-10"] = {"event4_sinkhole_dns": 5800, "scan_ssl": 950}
c = O.completeness(sig_of, date(2026, 12, 10))
ok("one missing: named, not complete", not c["complete"] and c["missing"] == ["event4_sinkhole_http"], c)
SIG["2026-12-10"] = {"event4_sinkhole_http": 1000, "event4_sinkhole_dns": 5800, "scan_ssl": 950}
c = O.completeness(sig_of, date(2026, 12, 10))
ok("one far under its usual: a DROP, news, and the day is still complete (the user: a drop is good news)",
   c["complete"] and c["drops"] == [["event4_sinkhole_http", 1000, 24000]] and not c["what"], c)
ok("a report seen on some days only is not expected", "special_x" not in str(c))
print("== the pattern pages")
have = {"event4_sinkhole_http": 23000, "scan_ssl": 950}
ok("no pattern day yet: being built", O.pattern_ready(None, have) == "the pattern pages are being built")
ok("built from other reports (a report came after it): being built from the latest",
   "latest reports" in O.pattern_ready({"reports": {"scan_ssl": 950}}, have))
ok("built from exactly these reports: ready", O.pattern_ready({"reports": dict(have)}, have) is None)
ok("a collection the platform does not count is ignored", O.pattern_ready({"reports": dict(have, lg_x=3)}, have, set(have)) is None)
ok("partial (the run ran out of time): not ready", "ran out of time" in O.pattern_ready({"reports": dict(have), "partial": True}, have))
ok("a day file from before the worker recorded its reports: counts as built", O.pattern_ready({"sig": "x"}, have) is None)
SIG["2026-12-10"] = {"event4_sinkhole_http": 23000, "event4_sinkhole_dns": 5800, "scan_ssl": 950}
c = O.completeness(sig_of, date(2026, 12, 10), patterns=lambda d, h: "the pattern pages are being built")
ok("reports all in, pattern pages not built: not complete, and said", not c["complete"] and c["what"] == "the pattern pages are being built", c)
ok("the hourly timer is read as hourly", O.hourly_patterns("[Timer]\nOnBootSec=15min\nOnUnitActiveSec=1h\n"))
ok("the daily 06:00 timer is not (the switch does not wait for patterns then)",
   not O.hourly_patterns("[Timer]\nOnCalendar=*-*-* 06:00:00 UTC\n") and not O.hourly_patterns(""))
SIG["2026-12-10"] = {}
ok("nothing at all: not complete", not O.completeness(sig_of, date(2026, 12, 10))["complete"])

print("== the schedule with Operations start")
tmp = tempfile.mkdtemp(prefix="lg-ops-")
try:
    rows = {}
    now = {"t": datetime(2026, 12, 11, 6, 0, tzinfo=U)}
    sch = S.ReplaySchedule(os.path.join(tmp, "s.json"), 24, 600, has_data=lambda d: rows.get(d.date().isoformat(), 0),
                           now=lambda: now["t"])
    conf = {"start": "08:00", "zone": "Africa/Accra", "missing": "wait"}
    sch.ops = lambda: dict(conf)
    state = {"complete": True, "missing": []}
    sch.complete = lambda d: {"complete": state["complete"], "missing": list(state["missing"]), "low": []}
    rows["2026-12-09"] = 70000
    sch.tick()
    ok("first start before the ready time: 9 Dec, playing", sch.day.date() == date(2026, 12, 9) and sch.started is not None)
    rows["2026-12-10"] = 72000
    now["t"] = datetime(2026, 12, 11, 6, 59, tzinfo=U)
    sch.tick()
    ok("06:59, 10 Dec already in: still 9 Dec (not yet the ready time)", sch.day.date() == date(2026, 12, 9))
    now["t"] = datetime(2026, 12, 11, 7, 0, 10, tzinfo=U)
    sch.tick()
    ok("07:00: 10 Dec, from 00:00 at the ready time", sch.day.date() == date(2026, 12, 10)
       and sch.started == datetime(2026, 12, 11, 7, 0, tzinfo=U), (sch.day, sch.started))
    pos, st = sch.position(datetime(2026, 12, 11, 9, 0, tzinfo=U))
    ok("09:00: the replay at 02:00 of 10 Dec", pos == datetime(2026, 12, 10, 2, 0, tzinfo=U) and st == "playing", pos)
    # the next day, incomplete: wait
    state.update(complete=False, missing=["event4_sinkhole_http"])
    rows["2026-12-11"] = 900
    now["t"] = datetime(2026, 12, 12, 7, 0, 5, tzinfo=U)
    sch.tick()
    aw = sch.status(now["t"])["awaiting"]
    ok("wait: 10 Dec stays, 11 Dec awaited with the missing report named", sch.day.date() == date(2026, 12, 10)
       and aw and aw["day"] == "2026-12-11" and aw["check"]["missing"] == ["event4_sinkhole_http"] and not aw["switched"], aw)
    ok("wait: it says until when at most (work starts, 08:00 UTC)", aw.get("until") == "2026-12-12T08:00:00Z", aw)
    pos, _ = sch.position(datetime(2026, 12, 12, 7, 30, tzinfo=U))
    ok("wait: the old day holds on its last moment, never a half-empty day", pos.date() == date(2026, 12, 10), pos)
    state.update(complete=True, missing=[])
    now["t"] = datetime(2026, 12, 12, 7, 41, tzinfo=U)
    sch.tick()
    ok("in at 07:41: 11 Dec starts from 00:00 now", sch.day.date() == date(2026, 12, 11) and sch.started == now["t"]
       and sch.status(now["t"])["awaiting"] is None)
    # wait, and the report never comes: at most until work starts, then the day changes and says what is missing
    state.update(complete=False, missing=["scan_ssl"])
    rows["2026-12-12"] = 50000
    now["t"] = datetime(2026, 12, 13, 7, 30, tzinfo=U)
    sch.tick()
    ok("wait, 07:30, not complete: still 11 Dec", sch.day.date() == date(2026, 12, 11))
    now["t"] = datetime(2026, 12, 13, 8, 0, 5, tzinfo=U)
    sch.tick()
    aw = sch.status(now["t"])["awaiting"]
    ok("wait, work starts (08:00): 12 Dec anyway, naming what is still missing", sch.day.date() == date(2026, 12, 12)
       and aw and aw["switched"] and aw["waited"] and aw["check"]["missing"] == ["scan_ssl"], aw)
    state.update(complete=True, missing=[])
    now["t"] += timedelta(minutes=1)
    sch.tick()
    ok("…and the note goes once it is in", sch.status(now["t"])["awaiting"] is None)
    rows["2026-12-13"] = 0
    now["t"] = datetime(2026, 12, 14, 8, 30, tzinfo=U)
    sch.tick()
    ok("work started and the day has no records at all: nothing to show, the previous day stays",
       sch.day.date() == date(2026, 12, 12))
    rows["2026-12-13"] = 61000
    # switch on time with a report missing
    conf["missing"] = "switch"
    state.update(complete=False, missing=["scan_ssl"])
    rows["2026-12-14"] = 50000
    now["t"] = datetime(2026, 12, 15, 7, 0, 5, tzinfo=U)
    sch.tick()
    aw = sch.status(now["t"])["awaiting"]
    ok("switch: 14 Dec on time, still naming the missing report", sch.day.date() == date(2026, 12, 14)
       and sch.started == datetime(2026, 12, 15, 7, 0, tzinfo=U) and not aw.get("waited")
       and aw and aw["switched"] and aw["check"]["missing"] == ["scan_ssl"], aw)
    now["t"] += timedelta(minutes=1)
    sch.tick()
    ok("switch: said again on the next tick while missing", (sch.status(now["t"])["awaiting"] or {}).get("switched"))
    state.update(complete=True, missing=[])
    now["t"] += timedelta(minutes=1)
    sch.tick()
    ok("switch: the note goes once it is in", sch.status(now["t"])["awaiting"] is None)
    # off: as before (the settle time)
    sch.ops = lambda: None
    now["t"] += timedelta(minutes=1)
    sch.tick()
    ok("off: no awaiting, the schedule as before", sch.status(now["t"])["awaiting"] is None)
    sch.ops = lambda: {"start": "25:99"}
    sch.tick()
    ok("a broken setting: the schedule as before, no crash", sch.day is not None)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("== the clock check")
t0 = datetime(2026, 12, 11, 7, 0, tzinfo=U)
ok("synchronised and close: fine", O.clock_check(t0, True, t0 + timedelta(seconds=3), [1, -2, 0])["ok"])
c = O.clock_check(t0, False, None, [])
ok("not synchronised: said, with the command", not c["ok"] and "timedatectl set-ntp true" in c["problems"][0])
c = O.clock_check(t0, True, t0 + timedelta(minutes=10), [])
ok("database 10 minutes off: said", not c["ok"] and "600 seconds" in c["problems"][0], c)
c = O.clock_check(t0, None, None, [600, 610, 590])
ok("browsers 10 minutes off: said", not c["ok"] and "browsers" in c["problems"][0], c)
O.SKEWS.clear()
O.note_browser_skew(str((t0.timestamp() + 5) * 1000), t0)
O.note_browser_skew("nonsense", t0)
ok("a browser's clock kept, nonsense dropped", O.SKEWS == [5], O.SKEWS)

print("== Settings")
cl, e = Settings.validate({"country": "GH", "ops_start": "08:00", "ops_missing": "switch"})
ok("08:00 and switch accepted", not e and cl["ops_start"] == "08:00" and cl["ops_missing"] == "switch", e)
for bad in ("8:00", "24:00", "08:60", "eight", "08:00:00"):
    _cl, e = Settings.validate({"country": "GH", "ops_start": bad})
    ok(f"{bad!r} refused", bool(e))
_cl, e = Settings.validate({"country": "GH", "ops_missing": "later"})
ok("a late-reports choice other than wait or switch refused", bool(e))
cl, e = Settings.validate({"country": "GH", "ops_start": ""})
ok("empty: off", not e and cl["ops_start"] == "")
tmp = tempfile.mkdtemp(prefix="lg-ops2-")
try:
    p = os.path.join(tmp, "settings.json")
    s = Settings(p)
    cl, _ = Settings.validate({"country": "GH", "ops_start": "07:30", "ops_missing": "wait"})
    s.save(cl)
    s2 = Settings(p)
    ok("saved and read back", s2.data["ops_start"] == "07:30" and s2.data["ops_missing"] == "wait")
    with open(p, "w") as fh:
        json.dump({"country": "GH", "timezone": "Africa/Accra", "networks": [], "cidrs": []}, fh)
    ok("an older settings file: off", Settings(p).data["ops_start"] == "")
    with open(p, "w") as fh:
        json.dump({"country": "GH", "ops_start": "99:99", "ops_missing": "x"}, fh)
    s3 = Settings(p)
    ok("a broken saved value: off, wait", s3.data["ops_start"] == "" and s3.data["ops_missing"] == "wait")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("== the administrators' bell")
O.STATE.update(awaiting={"day": "2026-12-11", "ready_at": "2026-12-12T07:00:00Z", "switched": False,
                         "until": "2026-12-12T08:00:00Z",
                         "check": {"missing": ["event4_sinkhole_http"], "drops": [], "patterns": None}},
               clock=O.clock_check(t0, False, None, []))
items = O.bell(t0.timestamp())
ok("a held day and a wrong clock: two items", len(items) == 2 and "event4_sinkhole_http" in items[0]["text"]
   and "at most until work starts (2026-12-12T08:00:00Z)" in items[0]["text"], items)
ok("for the settings permission only", all(i["perms"] == ("settings",) for i in items))
O.STATE.update(awaiting=None, clock=O.clock_check(t0, True, t0, []))
ok("all well: no item", O.bell(t0.timestamp()) == [])
print("== late reports for the Executive portal (/api/day/updates): names and times only")
from flask import Flask  # noqa: E402
fa = Flask("ops-test")
perms = {"p": set()}


class _Set:
    data = {"ops_start": "", "timezone": "UTC", "ops_missing": "wait"}


_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

import threading as _th  # noqa: E402
_real_start = _th.Thread.start
_th.Thread.start = lambda self: None                       # no clock thread in the check
try:
    O.install(fa, {"schedule": S.ReplaySchedule(os.path.join(_tmp(tempfile.mkdtemp(prefix="lg-ops3-")), "s.json"), 24, 600,
                                                has_data=lambda d: 0), "settings": _Set(), "db": None,
                   "has_perm": lambda p: p in perms["p"],
                   "updates": lambda: {"replay_day": "2026-12-10", "version": "v1",
                                       "changes": [{"source": "event4_sinkhole_http", "label": "Sinkhole HTTP (IPv4)",
                                                    "rows": 23000, "added": 23000, "new": True,
                                                    "arrived_at": "2026-12-11T09:01:00Z", "seen_at": "2026-12-11T09:01:20Z"}]}})
finally:
    _th.Thread.start = _real_start
cl = fa.test_client()
ok("no permission: refused", cl.get("/api/day/updates").status_code == 403)
perms["p"] = {"management"}
r = cl.get("/api/day/updates")
j = r.get_json() or {}
ok("management: the report's name and when it arrived", r.status_code == 200 and j["updates"][0]["label"] == "Sinkhole HTTP (IPv4)"
   and j["updates"][0]["arrived_at"] == "2026-12-11T09:01:00Z" and j["replay_day"] == "2026-12-10", j)
ok("…never its records or counts, nor the collection name", set(j["updates"][0]) == {"label", "new", "arrived_at", "seen_at"}
   and "23000" not in r.get_data(as_text=True) and "event4_sinkhole_http" not in r.get_data(as_text=True), j)

print("== the words")
w = O.describe("08:00", "Africa/Accra", datetime(2026, 12, 11, 6, 0, tzinfo=U))
ok("on: when the day is ready, in the zone and UTC", w["on"] and "07:00 Africa/Accra (07:00 UTC)" in w["text"], w["text"])
ok("off: says so", not O.describe("", "Africa/Accra", t0)["on"])

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
