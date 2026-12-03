#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Unusual activity is for analysts and administrators only (unusual.py): every route it serves, called as a researcher,
a manager, an advisor and an external account, is refused (403 or 404), except management's week card
(/api/mgmt/unusual-week) for management; analysts and administrators open them. The routes are read from the app
itself, so a route added later is checked too. Made-up suggestion data, made-up people. DB-free.
Run from the platform's folder: .venv/bin/python tests/check_unusual_analysts_only.py
"""
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import unusual  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


TID = "0123456789ab"
base = tempfile.mkdtemp(prefix="lg-g3unusual-")
os.makedirs(os.path.join(base, "data", "unusual", "days"))
sug = [{"id": TID, "kind": "network", "key": "64500|sinkhole", "asn": "64500", "reports": ["sinkhole"], "day": "2026-11-29",
        "value": 40, "normal": 10, "ratio": 4.0, "z": 5.0, "new": False, "history": [["2026-11-29", 40]]}]
with open(os.path.join(base, "data", "unusual", "suggestions.json"), "w") as fh:
    json.dump({"day": "2026-11-29", "made": int(time.time()), "config": {}, "suggestions": sug, "week": {"2026-11-29": sug}}, fh)
PERMS = {"p": set()}


class Audit:
    def add(self, *a, **k):
        pass


app = Flask(__name__)


@app.before_request
def _who():
    g.user = {"user": "lg-test-g3unusual-person", "perms": set(PERMS["p"])}


unusual.install(app, {"base_dir": base, "has_perm": lambda p: p in PERMS["p"], "csrf_ok": lambda: True, "audit": Audit(),
                      "db": None, "settings": None, "network": lambda a: "Example Telecom", "svc_label": lambda n: n})
c = app.test_client()
routes = [(r.rule, m) for r in app.url_map.iter_rules() if r.endpoint != "static" for m in sorted(r.methods - {"HEAD", "OPTIONS"})]
WEEK = "/api/mgmt/unusual-week"
ok("the routes are found", len(routes) >= 7 and any(p == "/api/unusual" for p, _ in routes), routes)


def call(rule, method):
    path = rule.replace("<tid>", TID)
    if "<" in path:
        return None
    r = c.open(path, method=method, json={"name": "x"} if method == "POST" else None)
    return r.status_code


ROLES = {"researcher": {"definitions", "networks"}, "management": {"management"}, "advisor": {"advisory"},
         "external": {"view"}, "auditor": {"audit"}}
for role, perms in ROLES.items():
    PERMS["p"] = perms
    for rule, method in routes:
        st = call(rule, method)
        if st is None:
            ok(f"{role} {method} {rule}: a route this check does not know how to call", False, "add it here")
            continue
        if rule == WEEK and role == "management":
            ok(f"management {method} {rule}: the week card opens", st == 200, st)
            continue
        ok(f"{role} {method} {rule}: refused", st in (403, 404), st)

PERMS["p"] = {"definitions", "networks"}
r = c.get("/api/unusual")
ok("a researcher's /api/unusual carries no suggestion", r.status_code == 403 and b"64500" not in r.data, r.status_code)
for role, perms in (("analyst", {"view", "unmasked", "export"}), ("admin", {"view", "unmasked", "export", "settings", "users", "definitions"})):
    PERMS["p"] = perms
    r = c.get("/api/unusual")
    d = r.get_json(silent=True) or {}
    ok(f"{role}: /api/unusual opens with the suggestions", r.status_code == 200 and len(d.get("suggestions") or []) == 1, r.status_code)

print(f"\n{checks - len(fails)} of {checks} unusual-access checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
