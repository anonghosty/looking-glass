#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""/api/intelligence/totals and the Intelligence summary (intelligence.py, svcwarm3, 2026-12-10): fewer database calls,
the same answer, byte for byte, for every role.

The cause measured on the test system (tests/svcwarm3 probe, 3 of 15 Intelligence reports held): every summary asked
the database for its collection names once per report (ever(): 15 list_collection_names calls, all of a warm
answer's time), and every TTL (120 s) the counts of all 8 days again (24 count_documents, 8 per report, about half of
a cold answer). Now: the names once per summary; when TTL runs out the latest report day is counted again, and an
earlier day only when its report's change marker (intelligence.change_marker, the row count from the collection's
metadata) moved since it was counted.

No database and no app: intelligence.install() on a small Flask app with a made-up database (15 reports in the map,
12 held, 8 days of rows; one report external accounts do not see), which counts its calls.
1. Byte-equal: the totals and the summary (without "generated", the time of the count), the earlier way
   (legacy=True) against the new, for management, an analyst, an administrator and an external account, cold and
   warm, in a whole country and in a constituency (Settings: restricted, rows counted one by one); a researcher still
   gets 403.
2. The calls: a warm summary asks the names once (was once per report); after TTL, with no row added, the latest day
   only (one count per report, was 8) and one marker per report; another constituency version: every day again.
3. A late file for an earlier day: for each of the 7 earlier days a row is added 1 s after a count, and the clock is
   stepped 1 s at a time until the totals show it: the time measured must be at most 120 s (2 minutes, as before
   svcwarm3), and the figures then equal the earlier way's. The marker moves for every insert into every earlier day,
   and for a delete. NEGATIVE: the same measurement with the withdrawn rule (the earlier days kept one hour, modelled by
   a marker that moves only every 3600 s) must FAIL the 2 minutes, so the measurement can tell the two apart.
4. TIMING (a modelled cost per call, the test system's: list_collection_names 1.3 ms, count_documents 0.9 ms,
   estimated_document_count 0.7 ms).
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from flask import Flask, g  # noqa: E402
import intelligence as IM  # noqa: E402

checks, fails = 0, []


def ok(label, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{detail}]" if detail != "" else ""))
    if not cond:
        fails.append(label)


COST = {"list_collection_names": 0.0013, "count_documents": 0.0009, "estimated_document_count": 0.0007, "find": 0.0009}
CALLS = {}
MODEL = [False]


def call(name):
    CALLS[name] = CALLS.get(name, 0) + 1
    if MODEL[0]:
        time.sleep(COST[name])


class Coll:
    def __init__(self, docs):
        self.docs = docs

    def count_documents(self, q):
        call("count_documents")
        rx = re.compile(q["filename"]["$regex"])
        return sum(1 for d in self.docs if isinstance(d.get("filename"), str) and rx.match(d["filename"]))

    def find(self, q, proj=None):
        call("find")
        rx = re.compile(q["filename"]["$regex"])
        return iter([dict(d) for d in self.docs if isinstance(d.get("filename"), str) and rx.match(d["filename"])])

    def estimated_document_count(self):
        call("estimated_document_count")
        return len(self.docs)


class DB:
    def __init__(self, colls):
        self.colls = colls

    def list_collection_names(self):
        call("list_collection_names")
        return list(self.colls)

    def __getitem__(self, n):
        return self.colls.setdefault(n, Coll([]))


TODAY = IM.datetime.now(IM.timezone.utc).date() - IM.timedelta(days=1)
GROUPS = IM.GROUP_ORDER
NAMES_ = [f"madeup_intel_{i}" for i in range(14)] + ["ransomware_victim"]
REPORTS = {n: {"section": "Intelligence", "group": GROUPS[i % len(GROUPS)], "title": f"Made-up report {i}",
               "has_ip": i % 7 != 3} for i, n in enumerate(NAMES_)}
REPORTS["madeup_other_section"] = {"section": "Communications", "group": GROUPS[0]}


def rows(seed, n_days=8):
    out = []
    for k in range(n_days):
        d = (TODAY - IM.timedelta(days=k)).isoformat()
        for j in range((seed * 7 + k * 3) % 23 + (0 if (seed + k) % 5 else 0)):
            out.append({"filename": f"{d}-report-{seed}.csv", "ip": f"198.51.100.{(seed * 31 + j) % 250}",
                        "asn": str(64500 + (j % 12))})
        if (seed + k) % 4 == 0:      # a file whose name is not a date, and one of another day before the window
            out.append({"filename": f"x{d}-other.csv", "ip": "198.51.100.1", "asn": "64500"})
    out.append({"filename": (TODAY - IM.timedelta(days=20)).isoformat() + "-old.csv", "ip": "198.51.100.2", "asn": "64501"})
    return out


HELD = {n: Coll(rows(i)) for i, n in enumerate(NAMES_) if i not in (2, 9, 13)}      # 12 of 15 held
HELD["madeup_intel_5"].docs[:] = [d for d in HELD["madeup_intel_5"].docs if not d["filename"].startswith(TODAY.isoformat())]
HELD["madeup_other_section"] = Coll(rows(40))


class Settings:
    version, restricted = 7, False

    def in_scope(self, asn, ip):
        return asn is not None and int(asn) % 3 != 0


class RM:
    def get(self):
        return {"reports": REPORTS}


app = Flask("lg-check-intel-totals")
app.secret_key = "made-up"
SET = Settings()
db = DB(HELD)
ctx = {"db": db, "report_map": RM(), "settings": SET, "is_demo": lambda: False, "csrf_ok": lambda: True,
       "has_perm": lambda p: p in ((getattr(g, "user", None) or {}).get("perms") or ()),
       "audit": type("A", (), {"add": staticmethod(lambda *a, **k: None)})(), "svc_reports": lambda: set(),
       "network": lambda asn: "", "alias": lambda asn: "Unlisted network", "cross": lambda hosts: {}}
I = IM.install(app, ctx)
VIEW = app.view_functions["api_intelligence_totals"]
ROLES = {"management": {"management"}, "analyst": {"view", "unmasked", "export", "malpedia"},
         "admin": {"view", "unmasked", "export", "malpedia", "management", "definitions"}, "external": {"view"}}


def as_role(role, fn):
    with app.test_request_context("/api/intelligence/totals"):
        g.user = {"user": "", "role": role, "perms": set(ROLES.get(role, {"definitions", "networks"})), "csrf": None}
        return fn()


def body(r):
    r = r[0] if isinstance(r, tuple) else r
    return r.get_data()


def blob(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), default=str).encode()


def no_generated(s):
    return {k: v for k, v in s.items() if k != "generated"}


print("1. The same answer, byte for byte, every role (the earlier way against the new)")
bad = []
for scope in (False, True):
    SET.restricted = scope
    I.reset()
    for phase in ("cold", "warm", "warm"):
        for role in ROLES:
            new = as_role(role, lambda: body(VIEW()))
            old = as_role(role, lambda: app.response_class(json.dumps(I.totals_of(I.summary(legacy=True)))).get_data())
            if json.loads(new) != json.loads(old) or blob(json.loads(new)) != blob(json.loads(old)):
                bad.append(f"totals {role} {phase} restricted={scope}")
            with app.test_request_context("/"):
                g.user = {"user": "", "role": role, "perms": set(ROLES[role]), "csrf": None}
                if blob(no_generated(I.summary())) != blob(no_generated(I.summary(legacy=True))):
                    bad.append(f"summary {role} {phase} restricted={scope}")
ok("totals and summary byte-equal, earlier way against new: 4 roles x cold/warm x whole country/constituency", not bad, bad[:4])
SET.restricted = False
I.reset()
t_mg = json.loads(as_role("management", lambda: body(VIEW())))
t_ex = json.loads(as_role("external", lambda: body(VIEW())))
ok("the made-up data reaches the figures: groups, a report not received, the latest day counted",
   len(t_mg["groups"]) >= 3 and t_mg["not_received"] >= 1 and any(gr["today"] for gr in t_mg["groups"]),
   (len(t_mg["groups"]), t_mg["not_received"]))
ok("an external account's totals leave out the report it does not see (as before)",
   sum(gr["reports"] for gr in t_ex["groups"]) == sum(gr["reports"] for gr in t_mg["groups"]) - 1)
r = as_role("researcher", VIEW)
ok("a researcher still gets 403", isinstance(r, tuple) and r[1] == 403)

print("2. The database calls")
I.reset()
as_role("management", lambda: body(VIEW()))          # cold: every day once
CALLS.clear()
as_role("management", lambda: body(VIEW()))          # warm
ok("a warm answer asks the collection names once (was once per report: 15)", CALLS.get("list_collection_names") == 1
   and not CALLS.get("count_documents"), dict(CALLS))
CALLS.clear()
as_role("management", lambda: I.summary(legacy=True))
legacy_lists = CALLS.get("list_collection_names", 0)
ok("...the earlier way, for comparison: once per report (and once more when it counts)", legacy_lists in (len(NAMES_), len(NAMES_) + 1), legacy_lists)
held = sum(1 for n in NAMES_ if n in HELD)
real_time = IM.time.time
try:
    IM.time.time = lambda: real_time() + IM.TTL + 1            # TTL run out, no row added
    CALLS.clear()
    as_role("management", lambda: body(VIEW()))
    # estimated_document_count: one marker per held report, and one per held report for "kept" (ever(), as before)
    ok(f"after TTL, nothing added: the latest day counted again only, one count per report ({held}; was {held * IM.DAYS}),"
       f" one marker per report", CALLS.get("count_documents") == held
       and CALLS.get("estimated_document_count") == 2 * held, dict(CALLS))
finally:
    IM.time.time = real_time
SET.version = 8
CALLS.clear()
as_role("management", lambda: body(VIEW()))
ok("another constituency version (Settings): every day counted again", CALLS.get("count_documents") == held * IM.DAYS, dict(CALLS))
HELD["madeup_intel_0"].docs.append({"filename": TODAY.isoformat() + "-late.csv", "ip": "198.51.100.9", "asn": "64502"})
try:
    IM.time.time = lambda: real_time() + IM.TTL + 1
    a = json.loads(as_role("management", lambda: body(VIEW())))
    b = json.loads(as_role("management", lambda: app.response_class(json.dumps(I.totals_of(I.summary(legacy=True)))).get_data()))
    ok("a row of the latest day arriving shows after TTL, the same as the earlier way", a == b and blob(a) == blob(b))
finally:
    IM.time.time = real_time

print("3. A late file for an earlier day shows within 2 minutes (the time measured on a stepped clock)")
LIMIT = 120                                       # seconds: as before svcwarm3 (TTL), the lead's condition
CLOCK = [real_time()]


def legacy_totals():
    return json.loads(as_role("management", lambda: app.response_class(
        json.dumps(I.totals_of(I.summary(legacy=True)))).get_data()))


def time_to_show(report, day, give_up):
    """Count (cold), 1 s later add one row of `day` to `report`, then step the clock 1 s at a time, asking the totals
    each second, until the report's count for that day has the row: the seconds from the insert. None: not shown
    within give_up seconds."""
    I.reset()
    as_role("management", lambda: body(VIEW()))
    before = I.counts()[report][day]
    CLOCK[0] += 1
    HELD[report].docs.append({"filename": f"{day}-late-{CLOCK[0]:.0f}.csv", "ip": "198.51.100.77", "asn": "64502"})
    t_insert = CLOCK[0]
    while CLOCK[0] - t_insert <= give_up:
        as_role("management", lambda: body(VIEW()))
        if I.counts()[report][day] == before + 1:
            return CLOCK[0] - t_insert
        CLOCK[0] += 1
    return None


real_marker = IM.change_marker
try:
    IM.time.time = lambda: CLOCK[0]
    earlier = [(TODAY - IM.timedelta(days=k)).isoformat() for k in range(1, IM.DAYS)]
    took = {d: time_to_show("madeup_intel_0", d, 4000) for d in earlier}
    ok(f"each of the 7 earlier days: a late row shows within {LIMIT} s (seconds measured: {sorted(set(took.values()))})",
       all(v is not None and v <= LIMIT for v in took.values()), took)
    a = json.loads(as_role("management", lambda: body(VIEW())))
    ok("...and the totals then equal the earlier way's, byte for byte", blob(a) == blob(legacy_totals()))
    moved = []
    for n, c in HELD.items():
        if n not in NAMES_:
            continue
        for d in earlier:
            m0 = IM.change_marker(c)
            c.docs.append({"filename": f"{d}-marker.csv", "ip": "198.51.100.78", "asn": "64502"})
            moved.append(IM.change_marker(c) != m0)
        m0 = IM.change_marker(c)
        c.docs.pop()
        moved.append(IM.change_marker(c) != m0)
    ok(f"the marker moves for every insert into every earlier day of every held report, and for a delete ({len(moved)} cases)",
       moved and all(moved), moved.count(False))
    # NEGATIVE: the withdrawn rule (svcwarm3_frz: the earlier days kept PAST_TTL = 3600 s), modelled as a marker that
    # moves only once an hour after the cold count
    T0 = [0.0]

    def hour_rule(coll):
        return int((CLOCK[0] - T0[0]) // 3600)
    IM.change_marker = hour_rule
    T0[0] = CLOCK[0]
    neg = time_to_show("madeup_intel_0", earlier[2], 4000)
    ok(f"NEGATIVE: the withdrawn one-hour rule fails the {LIMIT} s test (its late row showed after {neg} s)",
       neg is None or neg > LIMIT, neg)
finally:
    IM.change_marker = real_marker
    IM.time.time = real_time
I.reset()

print("4. TIMING (a modelled cost per database call, the test system's)")
MODEL[0] = True
try:
    res = {}
    for way in ("earlier", "new"):
        for phase in ("cold", "warm"):
            if phase == "cold":
                I.reset()
            t = time.perf_counter()
            if way == "new":
                as_role("management", lambda: body(VIEW()))
            else:
                as_role("management", lambda: I.totals_of(I.summary(legacy=True)))
            res[(way, phase)] = (time.perf_counter() - t) * 1000
    I.reset()
    as_role("management", lambda: body(VIEW()))
    IM.time.time = lambda: real_time() + IM.TTL + 1
    t = time.perf_counter()
    as_role("management", lambda: body(VIEW()))
    res[("new", "after TTL")] = (time.perf_counter() - t) * 1000
finally:
    IM.time.time = real_time
    MODEL[0] = False
print(f"  TIMING totals, {held} of {len(NAMES_)} reports held: earlier way cold {res[('earlier', 'cold')]:.0f} ms, warm "
      f"{res[('earlier', 'warm')]:.0f} ms (after each TTL it counts all 8 days again, as cold); new cold {res[('new', 'cold')]:.0f} ms, warm "
      f"{res[('new', 'warm')]:.0f} ms, after TTL {res[('new', 'after TTL')]:.0f} ms")
ok("new: a warm answer and one after TTL cost less than the earlier way's",
   res[("new", "warm")] < res[("earlier", "warm")] and res[("new", "after TTL")] < res[("earlier", "cold")])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
