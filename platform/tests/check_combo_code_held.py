#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A combination code a researcher builds for a note (POST /api/combo-codes/new, combos.py) follows the rule Intel
gathered follows (small_codes.py). The CSIRT's choice of 2026-12-10 (the user: "should researchers get codes under 5
too? yes"): a researcher gets a code at any count; in demo mode (?demo=1, PUBLIC_DEMO) a combination fewer than 5
devices carry gets no lasting code, the answer gives the counts and no code, and nothing is written to the code book.
5 or more devices: a code, as before. Viewers who see hosts (an administrator) keep every code. The route needs a recent sign-in like every
other change (fresh()). The gate: every POST route in combos.py and acodes.py that writes a code (book.record, book.put,
new_acode, make_selection) checks fresh(). In-process, made-up data (documentation addresses), throwaway code book.
Run from the platform's folder: .venv/bin/python tests/check_combo_code_held.py
"""
import ast
import atexit
import json
import os
import re
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import combos  # noqa: E402
import small_codes  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


NAME, REPORT = "g3-made-up-family", "Sinkhole HTTP"


def hosts(n):
    return {f"192.0.2.{i + 1}": 1 for i in range(n)}


COMBOS = {("c2-one.example.org",): 1, ("c2-four.example.org",): 4, ("c2-five.example.org",): 5}
SLOT = {"kinds": {"C2 domain": {v[0]: n for v, n in COMBOS.items()}},
        "combos": {k: n * 3 for k, n in COMBOS.items()}, "ch": {k: hosts(n) for k, n in COMBOS.items()}}


class Intel:
    on_codes = None

    def index(self, scope=None):
        return {"by": {("infections", NAME): {REPORT: SLOT}}, "days": ["2026-11-29"]}


class Audit:
    def __init__(self):
        self.events = []

    def add(self, event, **kw):
        self.events.append(event)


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

base = _tmp(tempfile.mkdtemp(prefix="lg-g3combo-"))
os.makedirs(os.path.join(base, "data"))
WHO = {"perms": set(), "fresh": True}
FRESH = {"fn": None}
app = Flask(__name__)


@app.before_request
def _who():
    g.user = {"user": "lg-test-g3combo-person", "perms": set(WHO["perms"]), "persist": True,
              "created": time.time() - (60 if WHO["fresh"] else 13 * 3600)}


def hp(p):
    return p in (getattr(g, "user", None) or {}).get("perms", ())


audit = Audit()
SVC = {"devices": 2}
ctx = {"intel": Intel(), "store": None, "svc_store": None, "labels": lambda: {}, "has_perm": hp, "csrf_ok": lambda: True,
       "is_demo": lambda: not hp("unmasked"), "audit": audit, "base_dir": base, "can_note": lambda: hp("definitions") or hp("settings"),
       "svc_new_code": lambda report, items: ({"report": report, "items": sorted(items), "records": 6, "devices": SVC["devices"],
                                               "repeat_devices": 0, "days": ["2026-11-29"]}, None)}
book = combos.install(app, ctx)
c = app.test_client()
RESEARCHER, ADMIN = {"definitions", "networks"}, {"view", "unmasked", "export", "settings", "users", "definitions"}


def new(items, perms, section="infections", fresh=True, query=""):
    WHO["perms"], WHO["fresh"] = perms, fresh
    r = c.post("/api/combo-codes/new" + query, json={"section": section, "name": NAME, "report": REPORT, "items": items})
    return r.status_code, (r.get_json(silent=True) or {})


def book_codes():
    with book.lock:
        book._load()
        return {k: v for k, v in book.data.items() if v.get("name") == NAME or v.get("report") == REPORT}


print("== demo mode (?demo=1): no code under 5")
for n, items in ((1, ["c2-one.example.org"]), (4, ["c2-four.example.org"])):
    st, d = new(items, RESEARCHER, query="?demo=1")
    ok(f"demo, {n} device(s): no code, refused with the rule's words", st == 409 and d.get("held") is True and "code" not in d
       and d.get("error") == small_codes.HELD, (st, d))
    ok(f"demo, {n} device(s): the counts are still given", d.get("devices") == n and d.get("records") == n * 3, d)
ok("…and nothing was written to the code book", not book_codes(), book_codes())
ok("…nor a code in the answer's text", "LG-C-" not in json.dumps(new(["c2-one.example.org"], RESEARCHER, query="?demo=1")[1]))
SVC["devices"] = 2
st, d = new(["tag-a"], RESEARCHER, section="services", query="?demo=1")
ok("demo, services, 2 devices: no code", st == 409 and d.get("held") is True and "code" not in d, (st, d))
print("== a researcher (the CSIRT's choice 2026-12-10): a code at any count")
for n, items in ((1, ["c2-one.example.org"]), (4, ["c2-four.example.org"])):
    st, d = new(items, RESEARCHER)
    ok(f"{n} device(s): a code, recorded", st == 200 and str(d.get("code", "")).startswith("LG-C-") and d.get("devices") == n
       and d["code"] in book_codes(), (st, d))
st, d = new(["c2-five.example.org"], RESEARCHER)
ok("5 devices: a code, recorded", st == 200 and str(d.get("code", "")).startswith("LG-C-") and d.get("devices") == 5
   and d["code"] in book_codes(), (st, d))
SVC["devices"] = 2
st, d = new(["tag-a"], RESEARCHER, section="services")
ok("services, 2 devices: a code", st == 200 and str(d.get("code", "")).startswith("LG-C-"), (st, d))
SVC["devices"] = 6
st, d = new(["tag-a"], RESEARCHER, section="services")
ok("services, 6 devices: a code", st == 200 and str(d.get("code", "")).startswith("LG-C-"), (st, d))

print("== a viewer who sees hosts (an administrator)")
st, d = new(["c2-one.example.org"], ADMIN)
ok("1 device: a code (the analyst's drill-down keeps every code)", st == 200 and str(d.get("code", "")).startswith("LG-C-"), (st, d))

print("== a recent sign-in")
before = dict(book_codes())
st, d = new(["c2-five.example.org"], RESEARCHER, fresh=False)
ok("a session older than 12 hours is refused (fresh)", st == 403 and "Sign in again" in d.get("error", ""), (st, d))
ctx["fresh"] = lambda: False
st, d = new(["c2-five.example.org"], ADMIN)
ok("…by auth's fresh() when the app passes it", st == 403, (st, d))
ctx.pop("fresh")
ok("…and nothing new was recorded", book_codes() == before)
st, d = new(["c2-five.example.org"], {"view"})
ok("a role that may not make codes is refused", st == 403, st)

print("== the gate: POST routes that write a code check fresh()")
WRITERS = ("book.record(", "book.put(", "new_acode(", "make_selection(")
for mod in ("combos.py", "acodes.py"):
    src = open(os.path.join(ROOT, mod), encoding="utf-8").read()
    tree = ast.parse(src)
    seen = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        post = any(isinstance(dc, ast.Call) and getattr(dc.func, "attr", "") == "route"
                   and any(k.arg == "methods" and "POST" in ast.literal_eval(k.value) for k in dc.keywords)
                   for dc in node.decorator_list)
        if not post:
            continue
        body = ast.get_source_segment(src, node) or ""
        if any(w in body for w in WRITERS):
            seen += 1
            ok(f"{mod} {node.name}: writes a code and checks fresh()", bool(re.search(r"\bfresh(?:\"\])?\(\)", body)))
    ok(f"{mod}: code-writing POST routes found", seen >= 1, seen)

print(f"\n{checks - len(fails)} of {checks} held-code checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
