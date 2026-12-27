#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Findings over time (finding_watch.py, 2026-11-14): the day a finding's records were reported, its devices in the
latest report again, who sees which addresses, and closing a finding whose time to act has passed.
Run: .venv/bin/python tests/check_finding_watch.py"""
import atexit
import json
import os
import secrets
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from flask import Flask, g  # noqa: E402

import auth  # noqa: E402
import finding_watch  # noqa: E402
import findings as FM  # noqa: E402
import much_viewed  # noqa: E402
import page_harness as H  # noqa: E402
import services_intel as SI  # noqa: E402

# this run's made-up people: lg-test-<random>-<role> (auth.CHECK_PREFIX, reserved), made once per run
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
GRACE, RACHEL, NOBODY, EVE = f"{RUN}-analyst", f"{RUN}-researcher", f"{RUN}-advisor", f"{RUN}-external"

checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


UTC = timezone.utc
# The replayed day, counted from today (suitefix 2026-12-10): a fixed day (13 Nov) made the "act by" row fail from
# 7 Dec on, once a finding opened today had its 7-day grace end after 13 Nov + 30 days. Ten days ago keeps the 30 days
# after it ahead of the grace on any day the check runs.
LATEST = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=10)
DAY_REPORTED = (LATEST - timedelta(days=4)).date().isoformat()     # was 9 Nov (4 days before the replayed day)
DAY_LATEST = LATEST.date().isoformat()                              # was 13 Nov


class Day:
    def __init__(self, start, events):
        self.start, self.events = start, events


class Store:
    """The day the platform replays (LATEST), and, as in a running service, a later day partly loaded too."""
    def __init__(self, events):
        later = LATEST + timedelta(days=1)
        self.days = {LATEST: Day(LATEST, events), later: Day(later, [])}

    def get(self, dt):
        return self.days[LATEST]


class People:
    def name(self, u, default=""):
        return {GRACE: "Grace", RACHEL: "Rachel"}.get(u, default)


_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        for _ in range(50):                    # the finding-watch worker (a thread) may still be saving into it: again
            shutil.rmtree(p, ignore_errors=True)
            if not os.path.exists(p):
                break
            time.sleep(0.1)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-finding-watch-"))
path = os.path.join(tmp, "findings.json")
now = time.time()
old = (datetime.now(UTC) - timedelta(days=45)).date().isoformat()
items = {
    "1": {"id": "1", "section": "issues", "name": "x", "title": "an analyst's selection", "text": "", "codes": ["LG-A-00000001"],
          "user": GRACE, "role": "analyst", "at": now, "status": "researcher", "participants": [GRACE, RACHEL],
          "history": [{"status": "researcher", "user": GRACE, "role": "analyst", "at": now}]},
    "2": {"id": "2", "section": "issues", "name": "y", "title": "an old one", "text": "", "codes": ["LG-A-00000002"],
          "user": GRACE, "role": "analyst", "at": now - 50 * 86400, "status": "researcher", "participants": [GRACE],
          "reported": {"first": old, "last": old},
          "history": [{"status": "researcher", "user": GRACE, "role": "analyst", "at": now - 50 * 86400}]},
    "3": {"id": "3", "section": "issues", "name": "z", "title": "from a name", "text": "", "codes": [],
          "user": RACHEL, "role": "researcher", "at": now, "status": "new", "participants": [RACHEL],
          "history": [{"status": "new", "user": RACHEL, "role": "researcher", "at": now}]},
    # made before channels (no participants): visible to every team role (Security Reviewer, 2026-11-14)
    "8": {"id": "8", "section": "issues", "name": "s", "title": "from before channels", "text": "", "codes": ["LG-A-00000001"],
          "user": GRACE, "role": "analyst", "at": now, "status": "researcher",
          "history": [{"status": "researcher", "user": GRACE, "role": "analyst", "at": now}]},
    # the reviewer's cases (external review, 2026-11-14): all reported 45 days ago
    "4": {"id": "4", "section": "issues", "name": "w", "title": "with the advisor", "text": "", "codes": [],
          "user": GRACE, "role": "analyst", "at": now - 50 * 86400, "status": "advisor", "participants": [GRACE],
          "reported": {"first": old, "last": old}, "history": [{"status": "advisor", "user": GRACE, "role": "analyst", "at": now - 50 * 86400}]},
    "5": {"id": "5", "section": "issues", "name": "v", "title": "an advisory not sent", "text": "", "codes": [],
          "user": GRACE, "role": "analyst", "at": now - 50 * 86400, "status": "analyst", "participants": [GRACE],
          "reported": {"first": old, "last": old}, "history": [{"status": "analyst", "user": GRACE, "role": "analyst", "at": now - 50 * 86400}]},
    "6": {"id": "6", "section": "issues", "name": "u", "title": "still being reported", "text": "", "codes": [],
          "user": GRACE, "role": "analyst", "at": now - 50 * 86400, "status": "analyst", "participants": [GRACE],
          "reported": {"first": old, "last": old, "seen": datetime.now(UTC).date().isoformat()},
          "history": [{"status": "analyst", "user": GRACE, "role": "analyst", "at": now - 50 * 86400}]},
    "7": {"id": "7", "section": "issues", "name": "t", "title": "a review opened today of old records", "text": "", "codes": [],
          "user": GRACE, "role": "analyst", "at": now, "status": "management", "participants": [GRACE],
          "reported": {"first": old, "last": old}, "history": [{"status": "management", "user": GRACE, "role": "analyst", "at": now}]},
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump({"seq": 8, "items": items}, fh)
F = FM.Findings(path, People())
F.advisories_of = lambda fid: [{"status": "drafted"}] if str(fid) == "5" else []
audited = []

# analyst code 1: three devices reported 4 days before the replayed day in one report; the latest day has two of them in that report again
codes = {"LG-A-00000001": {"kind": "a", "code": "LG-A-00000001", "platform": "services", "day": DAY_REPORTED, "section": "issues"},
         "LG-A-00000002": {"kind": "a", "code": "LG-A-00000002", "platform": "services", "day": old, "section": "issues"},
         "LG-A-00000003": {"kind": "a", "code": "LG-A-00000003", "platform": "services", "day": DAY_LATEST, "section": "issues"}}
recs = {"LG-A-00000001": [{"ip": ip, "report": "compromised_website"} for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3")],
        "LG-A-00000002": [{"ip": "192.0.2.9", "report": "compromised_website"}],
        "LG-A-00000003": [{"ip": "192.0.2.1", "report": "compromised_website"}]}
latest = [{"ip": "192.0.2.1", "report": "compromised_website"}, {"ip": "192.0.2.2", "report": "compromised_website"},
          {"ip": "192.0.2.3", "report": "blocklist"}]                    # .3 is there, but in another report


class Book:
    def get(self, c):
        return codes.get(c)


class ACodes:
    def records(self, entry):
        return recs[entry["code"]]


perms = {"analyst": {"unmasked", "export"}, "researcher": {"definitions"}, "advisor": {"advisory"}, "admin": {"settings", "users"}}
app = Flask(__name__)
W = finding_watch.install(app, {"findings": F, "book": Book(), "acodes": ACodes(), "replay_now": lambda: LATEST,
                                "stores": {"comms": Store([]), "services": Store(latest)}, "network": lambda a: "",
                                "svc_matcher": None, "comms_matcher": None, "no_loop": True,
                                "audit": type("A", (), {"add": staticmethod(lambda *a, **k: audited.append((a, k)))})(),
                                "has_perm": lambda p: p in perms.get(getattr(g, "user", {}).get("role", ""), set())})

print("When the records were reported, and the devices in the latest report again")
r = W.compute(F.get("1"))
ok("an analyst code: its day is the reported day", r.get("reported_last") == DAY_REPORTED, str(r))
ok("…2 of its 3 devices are in the same report again on the latest day (a device in another report does not count)",
   r.get("devices") == 3 and r.get("again") == 2 and r.get("again_ips") == ["192.0.2.1", "192.0.2.2"], str(r))
ok("a finding from a name has no records: nothing to compare", W.compute(F.get("3")) == {"state": "none"})
F.data["items"]["9"] = dict(F.get("3"), id="9", codes=["LG-A-00000003"], status="analyst", participants=[GRACE])
r9 = W.compute(F.get("9"))
ok("reported on the replay day itself: not 'seen again', even with a later day in memory (sweep 2026-11-14)",
   r9.get("latest") == DAY_LATEST and r9.get("again") is None, str(r9))

print("A services code: the latest day's own calls and values, whatever other days are in memory")
THREE = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
ssh_on = lambda day, **k: [dict({"ip": ip, "report": "scan_ssh", "extracted_date": day.date().isoformat()}, **k) for ip in THREE]  # noqa: E731
calls_on = lambda day: [{"src_ip": ip, "infection": "examplebot", "source": "event4_sinkhole_http", "extracted_date": day.date().isoformat()} for ip in THREE]  # noqa: E731


class Memory:
    def __init__(self, days):
        self.days = {d: Day(d, evs) for d, evs in days.items()}

    def get(self, dt):
        return self.days[LATEST]


class Kept(Book):
    """A review whose kept search found the three devices with this code."""
    def __init__(self, entry):
        self.entry = entry

    def review_kept(self, fid):
        return True

    def review_records(self, fid):
        return {"entry": self.entry, "m": None, "plat": "services", "per_day": [(DAY_REPORTED, 3)], "found": ssh_on(LATEST - timedelta(days=4))}, ""


class One:
    """The findings: a review of this one code."""
    OPEN = {"researcher"}

    def get(self, fid):
        return dict(F.get("1"), id="50", review={"decision": ""})

    def set_reported(self, *a, **k):
        pass


def watching(entry, stores, logger=None):
    """(the watch of a review of this code with these days in memory, its services index)."""
    pat = type("P", (), {"fields_for": lambda s, b: [{"label": "Product", "kind": "product", "field": "product"}],
                         "items": lambda s, b, e, f: [("Product", e["product"])] if e.get("product") else []})()
    sv = SI.ServicesIntel({"svc_store": stores["services"], "comms_store": stores["comms"], "patterns": pat, "labels": dict, "replay_now": lambda: LATEST})
    w = finding_watch.install(Flask("again"), {"findings": One(), "book": Kept(entry), "acodes": ACodes(), "replay_now": lambda: LATEST, "stores": stores, "logger": logger,
                                               "network": lambda a: "", "svc_matcher": sv.matcher, "comms_matcher": None, "no_loop": True, "has_perm": lambda p: True})
    return w, sv


def seen_again(entry, svc, comms):
    """How many devices are again in the latest report; what is not loaded when that is not worked out."""
    r = watching(entry, {"services": Memory(svc), "comms": Memory(comms)})[0].compute(One().get("50"))
    return r["again"] if r["state"] == "ready" else (r["state"], r["missing"], r["latest"])


BEFORE = LATEST - timedelta(days=1)
CALLED = {"kind": "x", "section": "services", "name": "scan_ssh", "parts": [("scan_ssh", []), (SI.SINK, ["Infection: examplebot"])]}
n = seen_again(CALLED, {LATEST: ssh_on(LATEST)}, {BEFORE: calls_on(BEFORE), LATEST: []})
ok("the devices called the day before, not on the latest day: none again", n == 0, str(n))
n = seen_again(CALLED, {LATEST: ssh_on(LATEST)}, {BEFORE: [], LATEST: calls_on(LATEST)})
ok("NEGATIVE: they called on the latest day: 3 again", n == 3, str(n))
n = seen_again(CALLED, {LATEST: ssh_on(LATEST)}, {BEFORE: calls_on(BEFORE)})
ok("the latest day's network communications are not loaded yet: no number from another day", n == ("not_loaded", "network communications", DAY_LATEST), str(n))
PLAIN = {"kind": "r", "section": "services", "name": "scan_ssh", "report": "scan_ssh", "items": []}
other = [dict(ssh_on(BEFORE, product="ExampleServer")[0], ip=f"198.51.100.{i}") for i in range(1, 6)]
n = seen_again(PLAIN, {BEFORE: other, LATEST: ssh_on(LATEST, product="ExampleServer")}, {LATEST: []})
ok("a value that five devices share on the day before only is not one of the latest day's: 3 again", n == 3, str(n))
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app.py"), encoding="utf-8") as fh:
    ok("the platform hands the day on to the matcher", '"svc_matcher": lambda entry, day: SVC_INTEL.matcher(entry, day), "comms_matcher"' in fh.read())

print("A report of the latest day that comes in later, and a day that is not loaded")


def copy_of(events, version):
    d = Day(LATEST, events)
    d.version, d.serial = version, int(version)
    return d


def asked(w, want, tries=250):
    """The page's looks at this finding until it gets this answer (state or number); the last answer."""
    for _ in range(tries):
        r = w.result("50")
        if want in (r["state"], r.get("again")) and not (r["state"] == "ready" and r["stale"]):
            break
        time.sleep(.02)
    return r


class Said:
    def __init__(self):
        self.lines, self.traces = [], []

    def warning(self, text, *a):
        self.lines.append(text % a)

    def exception(self, *a):
        self.traces.append(a)


for behind in (False, True):
    stores = {"services": Memory({LATEST: ssh_on(LATEST)}), "comms": Memory({LATEST: []})}
    stores["comms"].days[LATEST] = copy_of([], "1")
    w, sv = watching(CALLED, stores)
    sv.gate.background = behind                    # as in the running service: the earlier counts are answered while it counts again
    first = asked(w, "ready")
    stores["comms"].days[LATEST] = copy_of(calls_on(LATEST), "2")
    then = asked(w, 3)
    ok("the day's network communications come in after it was compared: 0 again, then 3" + (" (counted behind the page)" if behind else ""),
       (first.get("again"), then.get("again")) == (0, 3), f"{first} {then}")

log_ = Said()
stores = {"services": Memory({LATEST: ssh_on(LATEST)}), "comms": Memory({BEFORE: calls_on(BEFORE)})}
w, _sv = watching(CALLED, stores, log_)
r = asked(w, "not_loaded")
for _ in range(5):                                 # looked at again: tried again each time
    w.result("50")
    time.sleep(.05)
ok("network communications not loaded: its own answer, with what is missing and the day", (r["state"], r.get("missing"), r.get("latest")) == ("not_loaded", "network communications", DAY_LATEST), str(r))
ok("...one line in the service log, no trace", len(log_.lines) == 1 and DAY_LATEST in log_.lines[0] and not log_.traces, f"{log_.lines} {log_.traces}")
stores["comms"].days[LATEST] = copy_of(calls_on(LATEST), "3")
ok("...and compared once they are loaded", asked(w, 3).get("again") == 3)


class Failed(Memory):
    """A store whose day could not be loaded: an empty stand-in, not kept (app.DayStore.get, services.ServiceStore.get)."""
    def get(self, dt):
        return Day(LATEST, [])


for name, entry in (("a services code", PLAIN), ("an analyst's selection", dict(PLAIN, kind="a"))):
    r = watching(entry, {"services": Failed({}), "comms": Memory({LATEST: []})})[0].compute(One().get("50"))
    ok(f"services reports not loaded, {name}: not 0 again", (r["state"], r.get("missing")) == ("not_loaded", "services reports"), str(r))

if H.NODE:
    src = H.page_src("findings.js")
    drawn, out = H.run("const el = (t, c, s) => { const n = document.createElement(t); if (c) n.className = c; if (s != null) n.textContent = s; return n; };\n"
                       "let watchP = null, watchT = null, LOOKS = 0, AFTER = [];\nconst A = JSON.parse(process.argv[1]);\nconst watchOf = async () => (LOOKS++, A);\n"
                       "globalThis.setTimeout = (f, ms) => { AFTER.push(ms); return 1; }; globalThis.clearTimeout = () => {};\n" + H.extract(src, ["dayTxt", "n0", "watchLine"]) + """
(async () => { const w = watchLine({ id: "50" }); await null; await null; await null;
  console.log(JSON.stringify({ lines: lines(w), loading: w.querySelectorAll(".lg-loading").length, again: w.querySelectorAll(".fd-w-again").length, after: AFTER })); })();
""", {"50": {"state": "not_loaded", "missing": "network communications", "latest": "2026-12-20", "reported_last": "2026-12-16"}})
    ok("the card says it in words, without the loading line, and looks again after 15 s", drawn == {"lines": ["Reported 16 Dec 2026",
       "The network communications of 20 Dec 2026 are not loaded yet: not compared"], "loading": 0, "again": 1, "after": [15000]}, out[-400:])
else:
    H.no_node(ok, "the card says that the latest day is not loaded")
    NOT_HERE.append("the card's words for a latest day that is not loaded (needs Node: a maintainer's part, run by LG_SUITE=all)")


def call(path, role, user):
    with app.test_request_context(path):
        g.user = {"user": user, "role": role}
        ep, kw = app.url_map.bind("localhost").match(path)
        rv = app.view_functions[ep](**kw)
        rv, st = (rv if isinstance(rv, tuple) else (rv, 200))
        return st, rv.get_json()


# the worker fills the cache in the background: wait for it
for _ in range(50):
    st, d = call("/api/findings/watch", "researcher", RACHEL)
    if d["findings"].get("1", {}).get("state") == "ready":
        break
    time.sleep(.1)
print("Who sees what")
ok("the list gives counts and days, never an address", st == 200 and d["findings"]["1"].get("again") == 2
   and "again_ips" not in json.dumps(d) and "192.0.2" not in json.dumps(d), json.dumps(d)[:300])
ok("…only the findings in the user's channel (and, as for every team role, those from before channels)", set(d["findings"]) == {"1", "3", "8"}, str(sorted(d["findings"])))
ok("…and the reported day is kept with the finding", (F.get("1").get("reported") or {}).get("last") == DAY_REPORTED)
counted = set()
much_viewed.saw_ips = lambda ips, masked: counted.update(ips)         # what the count of viewed hosts is given
st, d = call("/api/findings/1/again", "researcher", RACHEL)
ok("a researcher is refused the addresses, and none is counted as viewed", st == 403 and not counted, str((st, counted)))
st, d = call("/api/findings/1/again", "analyst", GRACE)
ok("every address in the answer is counted as viewed", bool(counted) and counted == set(d.get("again_ips") or []), str(counted))
ok("an analyst in the channel gets them", st == 200 and d.get("again_ips") == ["192.0.2.1", "192.0.2.2"], str(d))
st, d = call("/api/findings/3/again", "advisor", NOBODY)
ok("…an advisor outside the channel does not", st == 404)
st, d = call("/api/findings/8/again", "advisor", NOBODY)
ok("…nor an advisor on a finding from before channels that management has not approved (Security Reviewer)", st == 404, str(st))
st, d = call("/api/findings/8/again", "analyst", GRACE)
ok("…while an analyst still gets that finding's addresses", st == 200, str(st))
st, d = call("/api/findings/watch", "external", EVE)
ok("an account outside the findings team (external) is refused the list (r90)", st == 403 and "findings" not in d, str(st))

print("Time to act")
os.environ["FINDING_ACT_DAYS"] = "30"
ok("act by: 30 days after its devices were last seen (still in the latest report: the replayed day)",
   W.act_until(F.get("1")) == (LATEST + timedelta(days=30)).date().isoformat() and F.get("1")["reported"].get("seen") == DAY_LATEST, W.act_until(F.get("1")))
closed = W.expire_due()
x2 = F.get("2")
ok("an open finding reported 45 days ago, nobody acting on it, is closed", closed == ["2"] and x2["status"] == "closed" and x2.get("expired"), str(closed))
ok("…not one with the advisor (organisations wait for their advisory)", F.get("4")["status"] == "advisor")
ok("…not one with an advisory not yet sent", F.get("5")["status"] == "analyst")
ok("…not one whose devices the latest report still shows", F.get("6")["status"] == "analyst")
ok("…not a review opened today of old records (grace period)", F.get("7")["status"] == "management"
   and W.act_until(F.get("7")) >= (datetime.now(UTC) + timedelta(days=6)).date().isoformat(), W.act_until(F.get("7")))
ok("…and the closing is in the audit log: finding_status by looking-glass, with the reason",
   any(a and a[0] == "finding_status" and k.get("user") == "looking-glass" and "#2" in k.get("target", "") and "expired" in k.get("detail", "")
       for a, k in audited), str(audited))
h = x2["history"][-1]
ok("…'Time to act expired' in its history, by Looking Glass", h.get("kind") == "expired" and h["comment"].startswith(finding_watch.EXPIRED)
   and F.shown(x2)["history"][-1]["by"] == "Looking Glass", str(h))
ok("…the others stay open", F.get("1")["status"] == "researcher" and F.get("3")["status"] == "new")
ok("the page shows no 'act by' where it cannot expire (with the advisor, an advisory waiting)",
   call("/api/findings/watch", "admin", GRACE)[1]["findings"].get("4", {}).get("act_until") == ""
   and call("/api/findings/watch", "admin", GRACE)[1]["findings"].get("5", {}).get("act_until") == "")
ok("…and it is not closed twice", W.expire_due() == [])
os.environ["FINDING_ACT_DAYS"] = "0"
ok("FINDING_ACT_DAYS=0: nothing ever expires", W.act_until(F.get("1")) == "" and W.expire_due() == [])
os.environ.pop("FINDING_ACT_DAYS")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
