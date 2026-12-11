#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""ONE Looking Glass asks list with a kind filter, Indicators | Organisational patterns (patterns_spec.md :187-188,
:216, :244; QUESTIONS.md 6, "build them all in this release"). DB-free, on a made-up asks file in a temporary folder
and a stand-in for Intel gathered (the module intel is replaced in sys.modules: its leads, its cache, its leads_shown).

1. hostpat_asks.indicator_rows: each Intel gathered lead becomes an ask of the kind "indicator" in Intel gathered's own
   order (not re-ranked by the pair statistics: spec :244 says the indicator leads were not measured for them),
   counted in records, never hosts ("hosts": None).
2. GET /api/intel/patterns/asks: the analyst gets both kinds in the one list, "kinds" counts each, "indicators_ready"
   true; the researcher gets the indicators as Intel gathered shows researchers, every records count under 5 as "fewer
   than 5"; management gets NO Looking Glass asks (lgolink3b, the user, 2026-12-09): refused here, and /api/mgmt/asks
   is gone (404).
3. Intel gathered not counted yet (its cache empty): no indicator row, "indicators_ready" false, the pattern asks as
   before; Intel gathered's leads() is never called then (nothing heavy started from the asks list).
4. The page: org-patterns.js filters the list by kind (#patKinds), the card has the three buttons, a CSV says the
   kind; no address, innerHTML or inline style is added. The Today card (asks-today.js) is removed (lgolink3b).
NEGATIVES (prove the checks can fail): counts-only rows built WITH the value (with_value=True) must be caught by
the value-leak check; a records count of 3 left as 3 must be caught by the small-count check; a list re-ranked by
records must fail the "Intel gathered's own order" check.
Run from the platform's folder: .venv/bin/python tests/check_asks_indicators.py
"""
import json
import os
import re
import shutil
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g, request  # noqa: E402

import hostpat_asks as ha  # noqa: E402
import hostpat_more  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def read(*p):
    return open(os.path.join(ROOT, *p), encoding="utf-8").read()


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory", "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"},
         "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"}, "external": {"view"}}
VALUE, NAME = "c2.examplebad.test", "familyalpha"
# Intel gathered's leads, in its own order (priority 1 first, then 2): the second has more records on purpose
LEADS = [{"priority": 1, "kind": "C2 domain", "value": VALUE, "reports": ["botnet_drone", "ssl_cert"], "count": 3,
          "text": f"Looking Glass saw the C2 domain {VALUE} for {NAME} and as a certificate name.", "verdict": "Strong",
          "names": [{"section": "infections", "name": NAME}, {"section": "issues", "name": "ssl"}]},
         {"priority": 2, "kind": "user agent", "value": "AgentX/1.0", "reports": ["botnet_drone"], "count": 40,
          "text": f"Looking Glass saw the same user agent AgentX/1.0 for {NAME} and familybeta.", "verdict": "Worth a look",
          "names": [{"section": "infections", "name": NAME}, {"section": "infections", "name": "familybeta"}]}]


class FakeIntel:
    def __init__(self, ready):
        self.cache = {"data": {"x": 1} if ready else None}
        self.calls = 0

    def leads(self):
        self.calls += 1
        return {"leads": [dict(x) for x in LEADS]}


fake = types.ModuleType("intel")
fake._INSTANCE = {"intel": FakeIntel(True)}
fake.leads_shown = lambda leads: [{k: v for k, v in x.items() if k != "names_key"} for x in leads]
sys.modules["intel"] = fake


def small(rows):
    return [r for r in rows for v in (r.get("records"), r.get("hosts")) if isinstance(v, int) and 0 < v < 5]


def leaks(body):
    return [s for s in (VALUE, "AgentX/1.0", NAME, "familybeta") if s in body]


def own_order(rows):
    ind = [r for r in rows if r.get("kind") == "indicator"]
    return [r["key"] for r in ind] == [f"ind:{i}" for i in range(len(ind))]


print("1. hostpat_asks.indicator_rows")
rows = ha.indicator_rows(fake.leads_shown(LEADS))
ok("one ask per lead, kind indicator, Intel gathered's order kept (3 records before 40)",
   [r["kind"] for r in rows] == ["indicator", "indicator"] and [r["records"] for r in rows] == [3, 40] and own_order(rows), rows)
ok("counted in records, never hosts", all(r["hosts"] is None for r in rows))
ok("its label is the kind and the value, its reason Intel gathered's words",
   rows[0]["labels"] == [f"C2 domain: {VALUE}"] and rows[0]["reason"] == LEADS[0]["text"])
mg = ha.indicator_counts_only(rows, 5, with_value=False)
ok("management's rows: the kind and counts only", not leaks(json.dumps(mg)) and mg[0]["labels"] == ["An indicator (C2 domain)"]
   and "2 names" in mg[0]["reason"] and "2 reports" in mg[0]["reason"], mg)
ok("…a records count under 5 reads 'fewer than 5'", mg[0]["records"] == "fewer than 5" and mg[1]["records"] == 40 and not small(mg), mg)
rs = ha.indicator_counts_only(rows, 5, with_value=True)
ok("researchers' rows keep Intel gathered's label and words, the small count floored", rs[0]["labels"] == rows[0]["labels"]
   and rs[0]["records"] == "fewer than 5" and not small(rs))

tmp = tempfile.mkdtemp(prefix="asks-ind-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    # every field hostpat_asks.find writes for a pattern ask (hostpat_asks.py:204-206): masked() reads kind, lift,
    # expected, usual and concentration, so a row without them is not what the routes ever get
    pat_ask = {"key": "inf:mirai|rep:scan_telnet", "items": ["inf:mirai", "rep:scan_telnet"], "labels": ["mirai", "In report scan_telnet"], "hosts": 41, "reason": "Seen together on 41 hosts.",
               "expected": 2.5, "lift": 16.4, "p": 1e-9, "z": 6.0, "usual": None, "history_days": 9, "label": "new",
               "concentration": None, "kind": "pattern"}
    json.dump({"day": "2026-12-03", "made": 1, "asks": [pat_ask], "known": [], "important": [], "trend": {},
               "config": ha.config(), "history_days": 9}, open(os.path.join(data, "asks.json"), "w"))
    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"lg-test-check-{role}", "role": role, "perms": set(ROLES.get(role, ()))}

    has_perm = lambda p: p in g.user["perms"]  # noqa: E731
    hostpat_more.install(app, {"base_dir": tmp, "has_perm": has_perm, "network": lambda a: f"Net {a}", "audit": None})
    c = app.test_client()

    def get(role, url):
        return c.get(url, headers={"X-Role": role})

    print("2. The routes: one list, two kinds, each role through its own masking")
    for role in ("analyst", "admin"):
        j = get(role, "/api/intel/patterns/asks").get_json()
        kinds = [a.get("kind") for a in j["asks"]]
        ok(f"{role}: the pattern ask and both indicators in one list", kinds.count("indicator") == 2 and len(j["asks"]) == 3
           and j["kinds"] == {"pattern": 1, "indicator": 2} and j["indicators_ready"] is True, j.get("kinds"))
        ok(f"…{role}: Intel gathered's order kept", own_order(j["asks"]))
    r = get("researcher", "/api/intel/patterns/asks")
    j = r.get_json()
    ok("researcher: both kinds, counts floored, no address", r.status_code == 200 and j["kinds"] == {"pattern": 1, "indicator": 2}
       and not small(j["asks"]) and not IPV4.search(r.get_data(as_text=True)), j)
    # lgolink3b (the user, 2026-12-09: management gets NO Looking Glass asks)
    for role in ("management", "advisor", "auditor", "external"):
        ok(f"{role}: refused on the asks route, and /api/mgmt/asks is gone (404)", get(role, "/api/intel/patterns/asks").status_code == 403
           and get(role, "/api/mgmt/asks").status_code == 404)

    print("3. Intel gathered not counted yet")
    fake._INSTANCE["intel"] = cold = FakeIntel(False)
    j = get("analyst", "/api/intel/patterns/asks").get_json()
    ok("no indicator row, indicators_ready false, the pattern ask as before", j["kinds"] == {"pattern": 1, "indicator": 0}
       and j["indicators_ready"] is False and j["asks"][0]["key"] == pat_ask["key"], j)
    ok("…and Intel gathered's leads() never called (nothing heavy started)", cold.calls == 0, cold.calls)
    fake._INSTANCE["intel"] = None
    ok("Intel gathered not installed: the patterns kind alone", get("researcher", "/api/intel/patterns/asks").get_json()["indicators_ready"] is False)
    fake._INSTANCE["intel"] = FakeIntel(True)

    print("4. The pages")
    js = read("static", "js", "org-patterns.js")
    card = read("templates", "_patterns_card.html")
    for name, t, box in (("_patterns_card.html", card, "patKinds"),):
        ok(f"{name}: the three kind buttons (Every kind, Indicators, Organisational patterns)", f'id="{box}"' in t
           and all(f'data-kind="{k}"' in t for k in ("", "indicator", "pattern")) and ">Indicators <b>" in t
           and ">Organisational patterns <b>" in t)
    ok("org-patterns.js: the asks list filtered by kind, its CSV says the kind",
       "(a) => !kind || kindOf(a) === kind" in js and '"#patKinds [data-kind]"' in js and '["Kind", "Seen together"' in js)
    ok("org-patterns.js: no address, innerHTML or inline style", not re.search(r"innerHTML|\.style\b", js))
    ok("the Today card's files are gone (lgolink3b)", not os.path.exists(os.path.join(ROOT, "static", "js", "asks-today.js"))
       and not os.path.exists(os.path.join(ROOT, "templates", "_asks_today.html")))

    print("5. NEGATIVES: the checks above can fail")
    ok("NEGATIVE: counts-only rows built with the value are caught by the leak check",
       bool(leaks(json.dumps(ha.indicator_counts_only(rows, 5, with_value=True)))))
    ok("NEGATIVE: a records count of 3 left as 3 is caught by the small-count check", bool(small([dict(rows[0])])))
    ok("NEGATIVE: a list re-ranked by records fails the own-order check",
       not own_order(sorted(rows, key=lambda r: -r["records"])))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
