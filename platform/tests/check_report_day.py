#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Intel gathered counts the report day (report_day.py; the user, 2026-11-17: "across reports is supposed to count 16
Nov only ie yesterday"). A services pattern counted 53 devices across 15 and 16 Nov while the Executive portal, on 16
Nov, counted 50 (43 on 16 Nov alone). Made-up records only (documentation addresses), no database needed:
1. report_day.select: the report day (the replay day), the newest day when it is not in memory, a named day, or
   every day in memory for the analysts' search
2. services Intel gathered: a host that is a router on one day and calls a sinkhole on the other is NOT counted on the
   report day; one that does both on the report day is
3. the analysts' combination search keeps its range (both days); the Executive portal's code filter matches on the day
   it shows
4. infections Intel gathered: the report day only, the search scope every day
5. Across reports: an IPv6 report under its twin on both sides, the day of each side named, units on the page
Run: .venv/bin/python tests/check_report_day.py"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import report_day  # noqa: E402
import services_intel as SI  # noqa: E402
import intel as I  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


D15 = datetime(2026, 11, 15, tzinfo=timezone.utc)
D16 = D15 + timedelta(days=1)


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d.start: d for d in days}

    def get(self, _t):
        return None


print("1. Which day")
days = [Day(D15, []), Day(D16, [])]
now16 = lambda: D16 + timedelta(hours=7)                       # noqa: E731  (replaying 16 Nov)
now17 = lambda: D16 + timedelta(days=1, hours=1)               # noqa: E731  (17 Nov not in memory)
ok("the report day: the day being replayed", [d.start for d in report_day.select(days, None, now16)] == [D16])
ok("... the newest day in memory when the replay day is not there", [d.start for d in report_day.select(days, None, now17)] == [D16])
ok("a named day (the Executive portal's)", [d.start for d in report_day.select(days, "2026-11-15", now16)] == [D15])
ok("... every day in memory when the named day is not there", len(report_day.select(days, "2026-11-01", now16)) == 2)
ok("every day in memory for the analysts' search", len(report_day.select(days, "memory", now16)) == 2)


def svc(ip, day, report="scan_mikrotik_service"):
    return {"ip": ip, "report": report, "report_label": "Accessible MikroTik Service", "asn": "64500", "issues": [],
            "_t": (day + timedelta(hours=3)).timestamp()}


def sink(ip, day, name="m0yv"):
    return {"src_ip": ip, "infection": name, "source": "event4_sinkhole_http", "_t": (day + timedelta(hours=4)).timestamp()}


# A: router and sinkhole on 16 Nov. B: router on 15 Nov only, sinkhole on 16 Nov. C: router on 16 Nov, sinkhole on 15 Nov only
svc_days = [Day(D15, [svc("192.0.2.2", D15)]), Day(D16, [svc("192.0.2.1", D16), svc("192.0.2.3", D16)])]
comms_days = [Day(D15, [sink("192.0.2.3", D15)]), Day(D16, [sink("192.0.2.1", D16), sink("192.0.2.2", D16)])]


class Patterns:
    def fields_for(self, base):
        return []

    def items(self, base, e, fields):
        return []


ctx = {"svc_store": Store(svc_days), "comms_store": Store(comms_days), "patterns": Patterns(), "replay_now": now16,
       "labels": lambda: {"event4_sinkhole_http": "Sinkhole HTTP"}}
sv = SI.ServicesIntel(ctx)

print("2. Services Intel gathered: the report day only")
rep = sv.index()
ok("counted from 16 Nov only", rep["days"] == ["2026-11-16"], str(rep["days"]))
s = sv.sinkholes_of("scan_mikrotik_service", rep, full=True)
ok("routers also calling a sinkhole on 16 Nov: only the one that does both that day (A), not B or C",
   s["hosts"] == 1 and [n["name"] for n in s["names"]] == ["m0yv"], str(s["hosts"]))

print("3. The analysts' search keeps its range; the Executive portal matches its day")
mem = sv.index("memory")
ok("the search scope counts both days", mem["days"] == ["2026-11-15", "2026-11-16"], str(mem["days"]))
ok("... where a router and a sinkhole on different days are linked (A, B and C)",
   sv.sinkholes_of("scan_mikrotik_service", mem, full=True)["hosts"] == 3)
entry = {"name": "scan_mikrotik_service", "kind": "x", "report": "scan_mikrotik_service",
         "parts": [["scan_mikrotik_service", []], [SI.SINK, ["Infection: m0yv"]]]}
ex = sv.matcher(entry, "2026-11-16").match(svc_days[1].events)
ok("Executive portal on 16 Nov: the 16 Nov router records whose host calls a sinkhole that day (A only)",
   [e["ip"] for e in ex] == ["192.0.2.1"], str([e["ip"] for e in ex]))
srch = sv.matcher(entry).match(svc_days[0].events + svc_days[1].events)
ok("the analysts' search (its range): every router record whose host calls a sinkhole on any day in memory",
   sorted(e["ip"] for e in srch) == ["192.0.2.1", "192.0.2.2", "192.0.2.3"], str(sorted(e["ip"] for e in srch)))
ok("each scope keeps its own cache (the report day is not worked out again by a search)", sv.index() is rep and sv.index("memory") is mem)

print("4. Infections Intel gathered")
ictx = {"store": Store(comms_days), "svc_store": Store(svc_days), "replay_now": now16, "labels": lambda: {"event4_sinkhole_http": "Sinkhole HTTP"}}
iv = I.Intel(ictx)
ok("the report day only", I.Intel._days(iv)[0][0].start == D16 and len(I.Intel._days(iv)[0]) == 1)
ok("every day in memory for a code look-up or search", len(I.Intel._days(iv, "memory")[0]) == 2)
ictx.update(labels=lambda: {"event4_sinkhole_http": "Sinkhole HTTP"}, defined=lambda: {})
first = iv.index()
ok("the report day's counts are kept (2026-11-17: they were worked out again for every answer, ~3 s each)",
   iv.index() is first and iv.cache["key"] is not None)
ok("... and each scope keeps its own", iv.index("memory") is iv.index("memory") and iv.index("memory") is not first)

print("5. Across reports: the IPv6 twins, and the day of each side")
LAB = {"event4_sinkhole_http": "Sinkhole HTTP", "event6_sinkhole_http": "Sinkhole HTTP (IPv6)",
       "event4_sinkhole_dns": "Sinkhole DNS", "event6_only": "Only (IPv6)"}
tw = I.twin_labels(LAB)
ok("an IPv6 report goes under its twin's name, also when the twin has no report yet; an IPv4 one is left alone",
   tw == {"Sinkhole HTTP (IPv6)": "Sinkhole HTTP", "Only (IPv6)": "Only"}, str(tw))
V6 = "2001:db8::1"
sx = [Day(D16, [svc("192.0.2.1", D16), svc(V6, D16)])]
cx = [Day(D16, [sink("192.0.2.1", D16), dict(sink(V6, D16), source="event6_sinkhole_http")])]
sv6 = SI.ServicesIntel(dict(ctx, svc_store=Store(sx), comms_store=Store(cx), labels=lambda: LAB))
s6 = sv6.sinkholes_of("scan_mikrotik_service", sv6.index(), full=True)
ok("services side: one sinkhole report, both devices", s6["reports"] == [{"report": "Sinkhole HTTP", "hosts": 2}], str(s6["reports"]))
old = {"name": "scan_mikrotik_service", "kind": "x", "section": "services",
       "parts": [["scan_mikrotik_service", []], ["Sinkhole HTTP (IPv6)", ["Infection: m0yv"]]]}
ok("a code made under the IPv6 report's name still finds its devices, and the stored code is not changed",
   V6 in [e["ip"] for e in sv6.matcher(old).match(sx[0].events)] and old["parts"][1][0] == "Sinkhole HTTP (IPv6)")
iv6 = I.Intel(dict(ictx, store=Store(cx), svc_store=Store(sx), labels=lambda: LAB))
ok("infections side: one set of reports, both devices", dict(iv6.index()["sets"][("infections", "m0yv")]) == {("Sinkhole HTTP",): 2},
   str(iv6.index()["sets"]))
ok("both sides on one day: not said to differ", sv6.for_hosts({"192.0.2.1"})["stores"]
   == {"services": ["2026-11-16"], "communications": ["2026-11-16"], "differ": False} == iv6.index()["stores"])
late = SI.ServicesIntel(dict(ctx, svc_store=Store(sx), comms_store=Store([Day(D15, [sink("192.0.2.1", D15)])]), labels=lambda: LAB))
ok("the infections a day behind: both days named, and that they differ", late.for_hosts({"192.0.2.1"})["stores"]
   == {"services": ["2026-11-16"], "communications": ["2026-11-15"], "differ": True})
ok("a side that is not known: nothing is said to differ", report_day.stores(["2026-11-16"], None)["differ"] is False)

import page_harness as H  # noqa: E402
if H.NODE:
    JS = H.page_src("across-tally.js") + H.extract(H.page_src("intel.js"), ["el", "fmt", "plural", "acrossNote", "repCount"]) + r"""
const D = JSON.parse(process.argv[1]);
console.log(JSON.stringify({ same: lines(acrossNote(D.same)), late: lines(acrossNote(D.late)), none: lines(acrossNote({})),
  one: repCount("Sinkhole HTTP", 1, "device").textContent, rec: repCount("Sinkhole HTTP", 1200, "record").textContent }));
"""
    o, err = H.run(JS, {"same": {"stores": sv6.for_hosts({"192.0.2.1"})["stores"]}, "late": {"cross": {"stores": late.for_hosts({"192.0.2.1"})["stores"]}}})
    o = o or {}
    ok("the page: the units and the matching by exact IP address are said", any("records" in x and "devices" in x for x in o.get("none", []))
       and any("matched by exact IP address" in x for x in o.get("none", [])), "" if o else str(err))
    ok("... the day of each side; a difference only when there is one",
       any("services 2026-11-16, network communications 2026-11-16" in x for x in o.get("same", [])) and not any("differ" in x for x in o.get("same", []))
       and any("services 2026-11-16, network communications 2026-11-15" in x and "The two days differ" in x for x in o.get("late", [])), str(o))
    ok("... every count beside a report carries its unit", o.get("one") == "Sinkhole HTTP1 device" and o.get("rec") == "Sinkhole HTTP1,200 records", str(o))
else:
    H.no_node(ok, "the Across view's opening lines (node)")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
