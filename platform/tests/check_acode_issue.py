#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A CVE ticked on an analyst code's page (acodes.py, 2026-11-14): an analyst code of exactly the selection's devices
that carry it, the same code when ticked again, nothing for a CVE none of them carry, the channel and CSRF rules, and
no address in the answer. Stand-ins for the code book and the days (no database). Run: .venv/bin/python tests/check_acode_issue.py"""
import atexit
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from flask import Flask, g  # noqa: E402

import acodes  # noqa: E402
import auth  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up people: lg-test-<random>-<who>, once per run
MEMBER = f"{RUN}-participant"   # in the finding's channel (acts as a researcher and as an analyst)
OUTSIDER = f"{RUN}-outsider"    # an analyst outside the channel
ADMIN = f"{RUN}-admin"

checks, fails = 0, []
_TMPS = []


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit)
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


class Book:
    def __init__(self):
        self.lock, self.data = threading.RLock(), {}

    def _load(self):
        pass

    def get(self, c):
        e = self.data.get(c)
        return dict(e, code=c) if e else None

    def put(self, c, e):
        self.data[c] = dict(e)

    def record(self, *a, **k):
        pass


class Day:
    def __init__(self, events):
        self.events = events


class Findings:
    asked_of = None

    def of_code(self, c):
        return ({"id": "7", "participants": [MEMBER], "title": "a finding", "text": "", "status": "analyst", "user": MEMBER}
                if c == SRC else None)

    def sees(self, f, user, admin, strict=False):
        return admin or user in (f.get("participants") or [])


SRC = "LG-A-00000AAA"
CROSS_CALLS = []          # how the every-category section was asked for (hold_small or not)
# the selection: three services records on three hosts; .1 and .2 carry the CVE, .3 another one
EVS = [{"id": "r1", "ip": "192.0.2.1", "issues": ["CVE-2023-48795"], "extracted_date": "2026-11-13"},
       {"id": "r2", "ip": "192.0.2.2", "issues": ["CVE-2023-48795"], "extracted_date": "2026-11-13"},
       {"id": "r3", "ip": "192.0.2.3", "issues": ["CVE-2024-6387"], "extracted_date": "2026-11-13"}]
book, audited = Book(), []
book.put(SRC, {"kind": "a", "platform": "services", "day": "2026-11-13", "sel": {"query": []}, "label": "a selection"})
tmp = _tmp(tempfile.mkdtemp(prefix="lg-acode-issue-"))
perms = {"researcher": {"definitions"}, "admin": {"settings"}}
CSRF = [True]


def cross_hosts(hosts):
    by = {}
    for e in EVS:
        if e["ip"] in hosts:
            for i in e["issues"]:
                by.setdefault(i, set()).add(e["ip"])
    return {"days": ["2026-11-13"], "issues": [{"name": n, "hosts": len(h), "ips": sorted(h)} for n, h in by.items()]}


app = Flask(__name__)
# as the app: a role without 'unmasked' (a researcher) is a masked viewer, is_demo() true for it
api = acodes.install(app, {"book": book, "findings": Findings(), "base_dir": tmp,
                           "is_demo": lambda: "unmasked" not in perms.get(getattr(g, "user", {}).get("role", ""), set()),
                           "csrf_ok": lambda: CSRF[0], "fresh": lambda: True,
                           "has_perm": lambda p: p in perms.get(getattr(g, "user", {}).get("role", ""), set()),
                           "audit": type("A", (), {"add": staticmethod(lambda *a, **k: audited.append((a, k)))})(),
                           "day": lambda platform, iso: Day(EVS), "cross_hosts": cross_hosts, "labels": dict,
                           "cross": lambda hosts, **kw: CROSS_CALLS.append(kw) or {},
                           "network": lambda a: "", "defined": dict, "people_name": lambda u: u})
api.paths["ids"] = os.path.join(tmp, "acodes")
os.makedirs(api.paths["ids"], exist_ok=True)
with open(os.path.join(api.paths["ids"], f"{SRC}.json"), "w") as fh:
    json.dump(["r1", "r2", "r3"], fh)


def tick(name, role="researcher", user=MEMBER, code=SRC):
    path = f"/api/intel/acode/{code}/issue"
    with app.test_request_context(path, method="POST", json={"name": name}):
        g.user = {"user": user, "role": role}
        ep, kw = app.url_map.bind("localhost").match(path, method="POST")
        rv = app.view_functions[ep](**kw)
        rv, st = rv if isinstance(rv, tuple) else (rv, 200)
        return st, rv.get_json()


print("A CVE ticked on the analyst code's page")
st, d = tick("CVE-2023-48795")
ok("a code for exactly the devices of the selection that carry it", st == 200 and d.get("hosts") == 2 and d.get("code", "").startswith("LG-A-"), str(d))
code = d.get("code", "")
e = book.get(code) or {}
ok("…its records are those two devices' records with that CVE", sorted(json.load(open(os.path.join(api.paths["ids"], f"{code}.json")))) == ["r1", "r2"])
ok("…made from the selection, marked with the CVE", (e.get("sel") or {}).get("from_code") == SRC and e["sel"].get("issue") == "CVE-2023-48795")
ok("…no address in the answer", "192.0.2" not in json.dumps(d))
ok("…and it is in the audit log", any(a and a[0] == "analyst_code" for a, _ in audited))
st2, d2 = tick("CVE-2023-48795")
ok("ticked again: the same code", st2 == 200 and d2.get("code") == code, str(d2))
ok("a CVE none of its devices carry: refused, said why", tick("CVE-1999-0001")[0] == 409)
ok("no name: refused", tick("")[0] == 400)
ok("someone outside the finding's channel: refused as unknown", tick("CVE-2024-6387", user=OUTSIDER)[0] == 404)
ok("a role that does not read codes: refused", tick("CVE-2024-6387", role="external")[0] == 403)
CSRF[0] = False
ok("without the page's token: refused", tick("CVE-2024-6387")[0] == 403)
CSRF[0] = True

print("The ticked code belongs to its parent's channel (security review of 7db98d1)")
perms["analyst"] = {"unmasked", "export"}


def as_user(user, role, fn):
    with app.test_request_context("/"):
        g.user = {"user": user, "role": role}
        return fn()


def listed(user):
    def f():
        rv = app.view_functions["api_acode_list"]()
        rv = rv[0] if isinstance(rv, tuple) else rv
        return [c["code"] for c in (rv.get_json() or {}).get("codes") or []]
    return as_user(user, "analyst", f)


ok("an analyst outside the channel cannot open it (pages, searches, Executive)", not as_user(OUTSIDER, "analyst", lambda: api.allowed(code)))
ok("…nor sees it in the analysts' list", code not in listed(OUTSIDER) and SRC not in listed(OUTSIDER), str(listed(OUTSIDER)))
ok("a participant can open it and sees it listed", as_user(MEMBER, "analyst", lambda: api.allowed(code)) and code in listed(MEMBER))
ok("an admin can open it", as_user(ADMIN, "admin", lambda: api.allowed(code)))
book.put("LG-A-0000CCCC", {"kind": "a", "platform": "services", "day": "2026-11-13", "sel": {"from_code": code, "issue": "x"}})
ok("a code ticked on the ticked code: still the first finding's channel", not as_user(OUTSIDER, "analyst", lambda: api.allowed("LG-A-0000CCCC")))
print("A chain that cannot be followed to its end stays closed (security review of c0f9311)")
book.put("LG-A-0000DDDD", {"kind": "a", "platform": "services", "day": "2026-11-13", "sel": {"from_code": "LG-A-0000DDDD"}})
ok("a chain that loops back on itself: no endless walk, closed to analysts",
   not as_user(OUTSIDER, "analyst", lambda: api.allowed("LG-A-0000DDDD")))
ok("…an admin can still open it", as_user(ADMIN, "admin", lambda: api.allowed("LG-A-0000DDDD")))
prev = code
for i in range(40):                                        # 40 codes, each ticked on the one before
    c_ = f"LG-A-1{i:07X}"
    book.put(c_, {"kind": "a", "platform": "services", "day": "2026-11-13", "sel": {"from_code": prev, "issue": "x"}})
    prev = c_
ok("a chain longer than the walk: closed to analysts, even participants", not as_user(MEMBER, "analyst", lambda: api.allowed(prev)))
book.put("LG-A-0000EEEE", {"kind": "a", "platform": "services", "day": "2026-11-13", "sel": {"from_code": "LG-A-0000GONE"}})
ok("a parent code no longer kept: closed to analysts", not as_user(OUTSIDER, "analyst", lambda: api.allowed("LG-A-0000EEEE")))
book.put("LG-A-0000FFFF", {"kind": "a", "platform": "services", "day": "2026-11-13", "sel": {"query": []}})
ok("a code made before channels (no parent, no finding): open to analysts, as before",
   as_user(OUTSIDER, "analyst", lambda: api.allowed("LG-A-0000FFFF")))
perms["admin"] = {"settings", "unmasked", "export"}         # an admin reads the analysts' list too
admin_list = as_user(ADMIN, "admin", lambda: [c["code"] for c in app.view_functions["api_acode_list"]().get_json()["codes"]])
ok("the admins' list still works with closed chains in it", "LG-A-0000DDDD" in admin_list)

print("A selection made from decoded beacons keeps the 5-device rule for researchers (security review of 3ba9e60)")
SRCB = "LG-A-0000BEAC"
book.put(SRCB, {"kind": "a", "platform": "services", "day": "2026-11-13", "label": "beacons",
                "sel": {"from_code": SRC, "beacon": {"name": "android.badbox2", "os_family": "windows"}}})
with open(os.path.join(api.paths["ids"], f"{SRCB}.json"), "w") as fh:
    json.dump(["r1", "r2", "r3"], fh)


def tick_as(name, role, perms_, code):
    path = f"/api/intel/acode/{code}/issue"
    with app.test_request_context(path, method="POST", json={"name": name}):
        g.user = {"user": MEMBER, "role": role, "perms": perms_}
        ep, kw = app.url_map.bind("localhost").match(path, method="POST")
        rv = app.view_functions[ep](**kw)
        rv, st = rv if isinstance(rv, tuple) else (rv, 200)
        return st, rv.get_json()


st_r, d_r = tick_as("CVE-2023-48795", "researcher", ["definitions"], SRCB)
ok("a researcher ticking a CVE 2 of its devices carry: refused, no code (fewer than 5 devices)",
   st_r == 409 and "code" not in d_r and "5" in d_r.get("error", ""), f"{st_r} {d_r}")
st_a, d_a = tick_as("CVE-2023-48795", "analyst", ["unmasked", "export"], SRCB)
ok("…an analyst, who sees the devices, gets its code", st_a == 200 and d_a.get("code", "").startswith("LG-A-"), f"{st_a} {d_a}")
st_r2, d_r2 = tick_as("CVE-2023-48795", "researcher", ["definitions"], SRCB)
ok("…the researcher ticking it again after the analyst: still refused, not handed the analyst's code (B03-2)",
   st_r2 == 409 and "code" not in d_r2 and d_a.get("code", "-") not in json.dumps(d_r2), f"{st_r2} {d_r2}")
BIG = "LG-A-0000B1F5"                         # a cached beacon child on 5 devices: at the floor, so it is handed over
book.put(BIG, {"kind": "a", "platform": "services", "day": "2026-11-13", "hosts": 5, "records": 7,
               "sel": {"from_code": SRCB, "issue": "CVE-2099-0005", "beacon": {"name": "android.badbox2", "os_family": "windows"}}})
st_r5, d_r5 = tick_as("CVE-2099-0005", "researcher", ["definitions"], SRCB)
ok("…a cached beacon code on 5 or more devices: the researcher gets that code (the hold refuses only under the floor)",
   st_r5 == 200 and d_r5.get("code") == BIG and d_r5.get("hosts") == 5, f"{st_r5} {d_r5}")


def tick_role(name, role, perms_, code, demo=False):
    path = f"/api/intel/acode/{code}/issue"
    with app.test_request_context(path + ("?demo=1" if demo else ""), method="POST", json={"name": name}):
        g.user = {"user": MEMBER, "role": role, "perms": perms_}
        ep, kw = app.url_map.bind("localhost").match(path, method="POST")
        rv = app.view_functions[ep](**kw)
        rv, st = rv if isinstance(rv, tuple) else (rv, 200)
        return st, rv.get_json() or {}


# one rule for both paths (the user's decision, 2026-12-15): the cached code of SRCB's CVE (2 devices, the analyst's
# tick above) and a fresh tick of the same CVE on a copy of the selection with nothing cached give each role the same
# answer: held (409) for every role that does not see hosts, the code (200) for one who does
# the sentence of decoded beacons, not small_codes.HELD: a researcher is refused here, so it must not name them (12-22)
_HELD = "Fewer than 5 devices: a selection from decoded beacons is not narrowed further for this role. An analyst can drill into it."
perms["management"] = {"management"}                       # the fixed management role (auth.py FIXED_ROLES), here only
try:
    for i, (kind, role, perms_, demo, want) in enumerate((
            ("a researcher", "researcher", ["definitions"], False, 409),
            ("management", "management", ["management"], False, 409),
            ("an analyst in demo mode", "analyst", ["unmasked", "export"], True, 409),
            ("an analyst who sees hosts", "analyst", ["unmasked", "export"], False, 200))):
        fresh = f"LG-A-0000BF0{i}"
        book.put(fresh, dict(book.get(SRCB), label=f"beacons, fresh for {kind}"))
        with open(os.path.join(api.paths["ids"], f"{fresh}.json"), "w") as fh:
            json.dump(["r1", "r2", "r3"], fh)
        st_f, d_f = tick_role("CVE-2023-48795", role, perms_, fresh, demo)
        st_c, d_c = tick_role("CVE-2023-48795", role, perms_, SRCB, demo)
        same = (st_f == st_c == want and (d_f.get("error") == d_c.get("error") == _HELD if want == 409
                                          else d_c.get("code") == d_a.get("code") and d_f.get("hosts") == d_c.get("hosts")))
        ok(f"…{kind}: the cached code and a fresh tick give the same answer ({want})", same, f"fresh {st_f} {d_f} / cached {st_c} {d_c}")
finally:
    perms.pop("management", None)                         # the rows below run as before


def devices_as(role, perms_, code):
    path = f"/api/intel/acode/{code}/devices"
    with app.test_request_context(path):
        g.user = {"user": MEMBER, "role": role, "perms": perms_}
        ep, kw = app.url_map.bind("localhost").match(path)
        rv = app.view_functions[ep](**kw)
        rv = rv[0] if isinstance(rv, tuple) else rv
        return rv.get_json() or {}


as_analyst = devices_as("analyst", ["unmasked", "export"], SRCB)           # an analyst opens it first (the cache warms)
# lgolink3d (the user, 2026-12-10: "should researchers get codes under 5 too? yes"): a researcher now gets the small
# codes too, so the cache check is made with a viewer who gets none (small_codes.viewer_gets_small_codes False: the
# external role and demo mode); the analyst's warmed answer must not reach it
import small_codes as _SC  # noqa: E402
_real = _SC.viewer_gets_small_codes
_SC.viewer_gets_small_codes = lambda: False
try:
    as_nosmall = devices_as("researcher", ["definitions"], SRCB)
finally:
    _SC.viewer_gets_small_codes = _real
small = sorted({c for c in json.dumps(as_analyst).split('"') if c.startswith(("LG-C-", "LG-X-"))})
ok("the devices of a beacon selection: an analyst's answer is not served afterwards to a viewer without small codes (review of 04696d5)",
   bool(small) and not any(c in json.dumps(as_nosmall) for c in small) and "null" not in json.dumps(as_nosmall),
   f"{as_analyst} / {as_nosmall}")
as_researcher = devices_as("researcher", ["definitions", "networks"], SRCB)
ok("...a researcher gets the small codes (the CSIRT's choice of 2026-12-10)",
   all(c in json.dumps(as_researcher) for c in small), f"{as_researcher}")
# after the researcher, management with its real permission (auth.py FIXED_ROLES), so the call reaches the route and
# its cache (with ["view"] and no role entry it was a 403 that never asked the cache): the held answer of the one
# rule, the same as the viewer without small codes above, and none of the researcher's small codes
perms["management"] = {"management"}
try:
    as_mgmt = devices_as("management", ["management"], SRCB)
finally:
    perms.pop("management", None)
ok("...and the researcher's answer is not served to management afterwards (the cache keeps the small-code level apart)",
   bool(as_mgmt.get("devices")) and SRCB in as_mgmt["devices"] and not any(c in json.dumps(as_mgmt) for c in small)
   and as_mgmt["devices"] == as_nosmall.get("devices"), f"{as_mgmt} / held level {as_nosmall}")
SRCB2 = "LG-A-0000BEA2"                      # a fresh beacon selection: nothing of it cached yet
book.put(SRCB2, dict(book.get(SRCB), label="beacons again"))
with open(os.path.join(api.paths["ids"], f"{SRCB2}.json"), "w") as fh:
    json.dump(["r1", "r2", "r3"], fh)
CROSS_CALLS.clear(); devices_as("researcher", ["definitions"], SRCB2)
ok("…its every-category section holds small patterns back for a researcher too (review of d3e2bf6)",
   any(c.get("hold_small") for c in CROSS_CALLS), str(CROSS_CALLS))
CROSS_CALLS.clear(); devices_as("analyst", ["unmasked", "export"], SRC)
ok("…an analyst's handed-over selection keeps every code there, as before", CROSS_CALLS and not any(c.get("hold_small") for c in CROSS_CALLS),
   str(CROSS_CALLS))
# security review of bc92a26: the page's chain named the beacon code a selection came from, with its parts. The code
# book describes a held beacon code to nobody who may not see it (combos.described); the chain follows that answer.
HELDB = "LG-B-0000HE1D"
book.put(HELDB, {"kind": "b", "section": "infections", "name": "android.badbox2", "text": "beacons of operator HTM"})
book.describe = lambda c: ("Decoded beacons: beacons of operator HTM" if "unmasked" in g.user["perms"] else "") if c == HELDB else ""
SRCB3 = "LG-A-0000BEA3"
book.put(SRCB3, dict(book.get(SRCB), label="beacons handed over", sel={"from_code": HELDB, "beacon": {"name": "android.badbox2", "operator": "HTM"}}))
with open(os.path.join(api.paths["ids"], f"{SRCB3}.json"), "w") as fh:
    json.dump(["r1", "r2", "r3"], fh)
def page_as(role, perms_, code):
    """The analyst code's page (/api/intel/acode/<code>), where the chain is."""
    path = f"/api/intel/acode/{code}"
    with app.test_request_context(path):
        g.user = {"user": MEMBER, "role": role, "perms": perms_}
        ep, kw = app.url_map.bind("localhost").match(path)
        rv = app.view_functions[ep](**kw)
        rv = rv[0] if isinstance(rv, tuple) else rv
        return rv.get_json() or {}


ch_r = page_as("researcher", ["definitions"], SRCB3).get("chain") or []
ch_a = page_as("analyst", ["unmasked", "export"], SRCB3).get("chain") or []
ok("a selection made from a held beacon code: the chain names it to nobody who may not see it",
   ch_r and ch_r[0].get("hidden") is True and "HTM" not in json.dumps(ch_r) and "label" not in ch_r[0], str(ch_r))
ok("...not even its code (it would confirm a guess offline; security review of 84bfb69)",
   ch_r and ch_r[0].get("code") == "" and HELDB not in json.dumps(ch_r) and ch_r[0].get("held") is True, str(ch_r))
ok("…an analyst still sees where it came from", ch_a and ch_a[0]["code"] == HELDB and "HTM" in ch_a[0].get("label", ""), str(ch_a))
del book.describe
ok("…and the code made from it carries the beacon mark on (the rule follows it)",
   ((book.get(d_a.get("code", "")) or {}).get("sel") or {}).get("beacon") == {"name": "android.badbox2", "os_family": "windows"})

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
