#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""combowarm (2026-12-10): a services combination code looked up by a viewer who does not see hosts (researcher,
management) is floored with the services counts over the days in memory (combos.floored -> services_intel
index("memory")). On live after the 09:10:50Z restart: 15.6 s, 26.4 s and 14.2 s per look-up, 5 ms once warm.
Measured cause: services_intel._slot emptied the other scopes' counts whenever the report day's key was None, which is
also the state from the start until the report day's first count, so every look-up counted the days in memory again.
1. a cold masked look-up counts the days in memory ONCE; the next look-ups count nothing (the index's runs) and stay
   under a bound (TIMING row); NEGATIVE: the old _slot rule counts again at every look-up (caught);
2. services_kb's "count again" (cache["key"] = None) still empties the other scopes once, also before the report day
   was ever counted; the next call after it counts nothing again (the data guard of check_cov_services_kb.py:279/306:
   the key is None after it, and setting it to "x" then None counts again);
3. the warm-up's job (warm_views.MEMORY_JOB, svc_memory) works the counts out, so the first masked look-up after it
   counts nothing and stays under the bound; the job comes right before the views;
4. a look-up that finds no services counts (being_worked.Working past the request's bound, or a failed count) holds
   every item and writes ONE line to the service log per look-up: the code, why and how many items, never an item, a
   host or the error's own text; NEGATIVE: an infections code writes no line.
Made-up records only (documentation addresses, private AS numbers), no database, a throwaway code book.
Run from the platform's folder: .venv/bin/python tests/check_combowarm.py"""
import atexit
import logging
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import being_worked  # noqa: E402
import combos  # noqa: E402
import intel as I  # noqa: E402
import services_intel as SI  # noqa: E402
import warm_views  # noqa: E402

checks, fails = 0, []
BOUND_S = 0.5          # a warm look-up (the code book, the floor, the masking): milliseconds; this leaves room for load


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"), flush=True)
    if not cond:
        fails.append(name)


# ---------------------------------------------------------------------------------------- made-up services days
D0 = datetime(2026, 11, 20, tzinfo=timezone.utc)
R1, R2 = "scan_ssh", "scan_http"
FIELDS = {R1: [{"field": "tag", "kind": "tags", "label": "Tag"}, {"field": "product", "kind": "exact", "label": "Product"}],
          R2: [{"field": "tag", "kind": "tags", "label": "Tag"}]}
PER_DAY = 25000


class Patterns:
    def fields_for(self, base):
        return FIELDS.get(base, [])

    def items(self, base, e, fields):
        return list(e.get("_pi") or [])


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d.start: d for d in days}

    def get(self, _t):
        return None


def made_up_day(n):
    day = D0 + timedelta(days=n)
    t = (day + timedelta(hours=3)).timestamp()
    evs = []
    for i in range(PER_DAY):
        ip = f"192.0.2.{i % 250 + 1}" if i % 2 else f"198.51.100.{i % 250 + 1}"
        rep = R1 if i % 3 else R2
        pi = [("Tag", f"t{i % 7}")] + ([("Product", f"ExampleSSH {i % 5}")] if rep == R1 else [])
        evs.append({"ip": ip, "report": rep, "asn": f"6450{i % 9}", "_pi": pi, "issues": [], "tags": [], "_t": t,
                    "port": 22 if rep == R1 else 80, "protocol": "tcp"})
    return Day(day, evs)


svc_days = [made_up_day(n) for n in range(3)]
comms_days = [Day(d.start, []) for d in svc_days]
now = lambda: svc_days[-1].start + timedelta(hours=7)          # noqa: E731


def new_sv():
    return SI.ServicesIntel({"svc_store": Store(svc_days), "comms_store": Store(comms_days), "patterns": Patterns(),
                             "replay_now": now, "labels": lambda: {R1: R1, R2: R2}})


# ------------------------------------------------------------------------------------------------- the app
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

base = _tmp(tempfile.mkdtemp(prefix="lg-combowarm-"))
os.makedirs(os.path.join(base, "data"))
WHO = {"perms": set(), "role": ""}
ROLES = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions"}, "management": {"management"}}
LOG_LINES = []


class _Collect(logging.Handler):
    def emit(self, record):
        LOG_LINES.append((record.levelname, record.getMessage()))


log = logging.getLogger("check_combowarm")
log.propagate = False
log.addHandler(_Collect())
log.setLevel(logging.INFO)
app = Flask(__name__)


@app.before_request
def _who():
    g.user = {"user": "lg-test-combowarm", "role": WHO["role"], "perms": set(WHO["perms"]), "persist": False,
              "created": time.time()}


def hp(p):
    return p in (getattr(g, "user", None) or {}).get("perms", ())


class _Intel:
    on_codes = None

    def index(self, scope=None):
        return {"by": {}, "days": []}


class _Notes:
    def list(self, *a, **k):
        return []


SV = {"sv": new_sv()}
MATCHER = {"fn": None}


def svc_matcher(entry, scope="memory"):
    if MATCHER["fn"]:
        return MATCHER["fn"](entry, scope)
    return SV["sv"].matcher(entry, scope)


ctx = {"intel": _Intel(), "store": Store(comms_days), "svc_store": Store(svc_days), "labels": lambda: {R1: R1, R2: R2},
       "has_perm": hp, "csrf_ok": lambda: True, "is_demo": lambda: False,
       "audit": type("A", (), {"add": lambda *a, **k: None})(), "base_dir": base, "can_note": lambda: hp("definitions"),
       "notes": _Notes(), "network": lambda a: "", "replay_now": now, "logger": log, "svc_matcher": svc_matcher}
book = combos.install(app, ctx)
c = app.test_client()

X_PARTS = [(R1, ("Product: ExampleSSH 1", "Tag: t1")), (R2, ("Tag: t2",))]
book.record("services", R1, None, [tuple(X_PARTS)])
CODE_X = I.cross_code("services", R1, [[r, sorted(i)] for r, i in X_PARTS])
C_ITEMS = ["Product: ExampleSSH 2", "Tag: t3"]
book.record("services", R1, R1, [tuple(C_ITEMS)])
CODE_C = I.combo_code("services", R1, R1, C_ITEMS)
book.record("infections", "combowarm-made-up-family", "Sinkhole HTTP", [("Tag: example",)])
CODE_I = I.combo_code("infections", "combowarm-made-up-family", "Sinkhole HTTP", ["Tag: example"])


def look(role, code):
    WHO["perms"], WHO["role"] = ROLES[role], role
    t = time.perf_counter()
    r = c.get(f"/api/combo-codes/{code}")
    return r.status_code, (r.get_json(silent=True) or {}), time.perf_counter() - t


def runs():
    return SV["sv"].gate.runs


# --------------------------------------------------------------------- 1. one count of the days in memory, then none
for role in ("researcher", "management"):
    print(f"1. {role}: a cold masked look-up counts the days in memory once")
    SV["sv"] = new_sv()
    st, j, t_cold = look(role, CODE_X)
    ok(f"{role}: the cold look-up is answered, floored (nothing held: the items are shared by many hosts)",
       st == 200 and j.get("parts") and not j.get("held"), (st, j))
    ok(f"{role}: it counted the days in memory once", runs() == 1, runs())
    st2, _j, t_again = look(role, CODE_X)
    st3, j3, t_other = look(role, CODE_C)
    print(f"  TIMING {role}: cold {t_cold * 1000:.0f} ms, again {t_again * 1000:.0f} ms, another services code "
          f"{t_other * 1000:.0f} ms ({3 * PER_DAY} made-up records)", flush=True)
    ok(f"{role}: the next look-ups count nothing (the report day was never counted: live's start-up state)",
       st2 == 200 and st3 == 200 and j3.get("items") is not None and runs() == 1, runs())
    ok(f"{role}: the next look-ups stay under {BOUND_S} s", t_again < BOUND_S and t_other < BOUND_S, (t_again, t_other))

print("1b. NEGATIVE: the old _slot rule (the report day's key None empties the other scopes) is caught")


class OldRule(SI.ServicesIntel):
    def _slot(self, scope):
        with self.lock:
            if self.cache["key"] is None:                 # the rule before combowarm, as it was in _slot
                self.others.clear()
        self.resets_seen = getattr(self.cache, "resets", 0)
        return SI.ServicesIntel._slot(self, scope)


SV["sv"] = OldRule({"svc_store": Store(svc_days), "comms_store": Store(comms_days), "patterns": Patterns(),
                    "replay_now": now, "labels": lambda: {R1: R1, R2: R2}})
look("researcher", CODE_X)
_s, _j, t_old = look("researcher", CODE_X)
print(f"  TIMING old rule: again {t_old * 1000:.0f} ms", flush=True)
ok("NEGATIVE: with the old rule the second look-up counts the days in memory again (caught by the runs row)", runs() == 2, runs())

# ------------------------------------------------------------------------------------------------ 2. count again
print("2. services_kb's \"count again\" still empties the other scopes, once")
sv = SV["sv"] = new_sv()
mem = sv.index("memory")
sv.cache["key"] = None                                    # as services_kb.py does after a change of fields or rules
ok("the data guard (check_cov_services_kb.py:279): the key is None after it", sv.cache["key"] is None)
mem2 = sv.index("memory")
ok("before the report day was ever counted: the days in memory are counted again once", mem2 is not mem and runs() == 2, runs())
ok("...and then kept", sv.index("memory") is mem2 and runs() == 2, runs())
rep = sv.index()
ok("the report day counted (its key set)", sv.cache["key"] is not None and runs() == 3, runs())
ok("...the days in memory still kept", sv.index("memory") is mem2 and runs() == 3, runs())
sv.cache["key"] = "x"                                     # check_cov_services_kb.py:306 sets a key, then the route None
sv.cache["key"] = None
mem3 = sv.index("memory")
ok("after the report day was counted: a count again empties them once (check_cov_services_kb.py:306's sequence)",
   mem3 is not mem2 and sv.index("memory") is mem3, runs())

# ------------------------------------------------------------------------------------------------ 3. the warm-up job
print("3. The warm-up's job works the days in memory out")
labels = [a for a, _ in warm_views.jobs(Flask("check_combowarm_jobs"), [("Intel gathered", lambda: None)])]
first_view = next(i for i, x in enumerate(labels) if x.startswith("first views: "))
ok("the job is in the warm-up, right before the views", labels[first_view - 1] == warm_views.MEMORY_JOB, labels[first_view - 3:first_view + 1])
SV["sv"] = new_sv()
saved = SI._INSTANCE["svc"]
SI._INSTANCE["svc"] = SV["sv"]
t = time.perf_counter()
warm_views.svc_memory()
t_warm = time.perf_counter() - t
before = runs()
for role in ("researcher", "management"):
    st, j, t_first = look(role, CODE_X)
    print(f"  TIMING {role} after the warm-up job ({t_warm * 1000:.0f} ms): first look-up {t_first * 1000:.0f} ms", flush=True)
    ok(f"{role}: the first look-up after the warm-up counts nothing and stays under {BOUND_S} s",
       st == 200 and runs() == before and t_first < BOUND_S, (runs(), before, t_first))
SI._INSTANCE["svc"] = None
ok("no services intel: the job does nothing", warm_views.svc_memory() is None)
SI._INSTANCE["svc"] = saved

# ------------------------------------------------------------------------------------- 4. fails closed, one log line
print("4. No services counts: every item held, one line in the service log")
for why, exc, said in (("still being worked out", being_worked.Working("The sinkholes per report are being worked out"),
                        "the services counts are still being worked out"),
                       ("a failed count", RuntimeError("count failed for 192.0.2.77 at mongodb://203.0.113.9:27018"),
                        "the services counts could not be worked out (RuntimeError)")):
    MATCHER["fn"] = lambda entry, scope="memory", e=exc: (_ for _ in ()).throw(e)
    del LOG_LINES[:]
    st, j, _t = look("researcher", CODE_X)
    stc, jc, _t = look("management", CODE_C)
    ok(f"{why}: every item held", st == 200 and stc == 200 and j.get("held") == 3 and jc.get("held") == 2
       and all(not p[1] for p in j.get("parts") or []) and not jc.get("items"), (j, jc))
    lines = [m for lv, m in LOG_LINES if m.startswith("Combination code ")]
    ok(f"{why}: one line per look-up (2), at WARNING", len(lines) == 2 and all(lv == "WARNING" for lv, m in LOG_LINES), LOG_LINES)
    ok(f"{why}: the line names the code, why and how many", lines and CODE_X in lines[0] and said in lines[0]
       and lines[0].endswith(": 3 item(s)") and CODE_C in lines[1] and lines[1].endswith(": 2 item(s)"), lines)
    ok(f"{why}: never an item, a host or the error's own text", not [m for m in lines for s in
                                                                     ("ExampleSSH", "Tag: t", "192.0.2.", "203.0.113.", "mongodb", "count failed")
                                                                     if s in m], lines)
del LOG_LINES[:]
look("researcher", CODE_I)
ok("NEGATIVE: an infections code (never floored) writes no line", not [m for _lv, m in LOG_LINES if m.startswith("Combination code ")], LOG_LINES)
MATCHER["fn"] = None
del LOG_LINES[:]
st, j, _t = look("researcher", CODE_X)
ok("with the counts there again: no line, nothing held", st == 200 and not j.get("held") and not LOG_LINES, (j, LOG_LINES))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
