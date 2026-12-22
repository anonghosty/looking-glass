#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An analyst code's combination items, as a researcher reads them, are what Intel gathered shows (the maintainer,
2026-12-08: the sinkholed domains a device looked up are needed by the researcher; every one showed as "<host>").
Made-up records only (example names, documentation addresses); no database, no server.
1. A fresh process: no count has built the constituency's names; ensure_constituency builds them once from the days
   in memory (before it, a constituent name in a DNS lookup would be checked against an empty list).
2. record_items (what an analyst code's page counts, and what Intel gathered counts): a sinkholed domain shown as
   written; a constituent name and a name under a constituent domain masked; a dotless name never an item; an
   address literal partly masked.
3. acodes.masked_names(..., items_as_shown=True) gives a researcher those items unchanged (= Intel gathered's); a
   viewer who does not see free text (management) gets exactly what it got before (items_as_shown changes nothing).
4. A constituent name seen only in the code's own records is masked inside intel.with_records (this request, this
   thread), and the shared list is not changed; an empty memory at the first request does not mark the list built.
5. acodes.py: both routes pass items_as_shown=True; the page builds the list and adds its own records before both
   record_items calls.
Run: .venv/bin/python tests/check_acode_dns_items.py"""
import os
import re
import sys
import threading

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PF)
from flask import Flask, g  # noqa: E402
import acodes  # noqa: E402
import intel as I  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


class Day:
    def __init__(self, events):
        self.events, self.start = events, 0


class Store:
    def __init__(self, days):
        self.days = {i: d for i, d in enumerate(days)}


OWN = "constituent-example.gh"                       # the constituency's own domain (a device's host name is under it)
SINK, UNDER, DOTLESS, LITERAL = "c2-sink.example.net", "mail." + OWN, "WORKPC-07", "192.0.2.77"
DEVICE = {"src_ip": "192.0.2.10", "infection": "examplebot", "source": "event4_sinkhole_dns", "src_hostname": "pc1." + OWN}


def dns(q):
    return {"src_ip": "192.0.2.10", "infection": "examplebot", "source": "event4_sinkhole_dns", "extras": {"query": q}}


RECORDS = {k: dns(q) for k, q in (("sink", SINK), ("own", OWN), ("under", UNDER), ("dotless", DOTLESS), ("literal", LITERAL))}

print("1. a fresh process: the constituency's names built once, on first use")
ok("no count has built them (built False, no names)", I._CONSTITUENCY["built"] is False and not I._CONSTITUENCY["names"])
I._INSTANCE["intel"] = I.Intel({"store": Store([]), "svc_store": Store([]), "replay_now": None})
I.ensure_constituency()
ok("no day in memory yet (warmup still loading): ensure leaves it unbuilt, the next request tries again",
   I._CONSTITUENCY["built"] is False and not I._CONSTITUENCY["names"])
I._INSTANCE["intel"] = I.Intel({"store": Store([Day([DEVICE, *RECORDS.values()])]), "svc_store": Store([]), "replay_now": None})
before = {k: I.record_items("infections", e, "examplebot") for k, e in RECORDS.items()}
ok("…so, before ensure_constituency, a constituent name in a DNS lookup would show (the gap this closes)", (OWN,) == before["own"], before["own"])
I.ensure_constituency()
ok("ensure_constituency built them from the days in memory", I._CONSTITUENCY["built"] and OWN in I._CONSTITUENCY["names"],
   sorted(I._CONSTITUENCY["names"]))
names = I._CONSTITUENCY["names"]
I._INSTANCE["intel"] = None                          # a second call builds nothing again (it would fail with no Intel)
I.ensure_constituency()
ok("…once: a second call leaves the same list", I._CONSTITUENCY["names"] is names)

print("2. record_items: what the code's page and Intel gathered count")
items = {k: I.record_items("infections", e, "examplebot") for k, e in RECORDS.items()}
ok("a sinkholed domain is shown as written", items["sink"] == (SINK,), items["sink"])
ok("a constituent name is masked", items["own"] != (OWN,) and not any(OWN in x for x in items["own"]), items["own"])
ok("a name under a constituent domain is masked", not any(OWN in x for x in items["under"]), items["under"])
ok("a dotless machine name is never an item", items["dotless"] == (), items["dotless"])
ok("an address literal is partly masked, never whole", items["literal"] and LITERAL not in items["literal"], items["literal"])

print("3. the analyst code's page as a researcher, and as management")
VIEW = {"names": [{"name": "examplebot", "combinations": [{"report": "Sinkhole DNS", "items": list(v), "records": 1, "devices": 1}
                                                            for v in items.values() if v]}]}
app = Flask(__name__)


def served(perms, shown):
    with app.test_request_context("/api/intel/acode/LG-A-00000000"):
        g.user = {"user": "lg-test-viewer", "role": "x", "perms": set(perms)}
        return acodes.masked_names(VIEW, items_as_shown=shown)


rv = served({"definitions"}, True)
got = [c["items"] for c in rv["names"][0]["combinations"]]
want = [list(v) for v in items.values() if v]
ok("a researcher gets every item exactly as Intel gathered shows it", got == want, got)
ok("…the sinkholed domain readable", [SINK] in got, got)
ok("…before this fix (items_as_shown=False) the same domain was '<host>'",
   SINK not in str(served({"definitions"}, False)), str(served({"definitions"}, False))[:160])
ok("management (no free text): items_as_shown changes nothing", served({"management"}, True) == served({"management"}, False))
ok("management never gets the sinkholed domain whole through this path", SINK not in str(served({"management"}, True)))

print("4. a constituent name only in the code's own days (not in memory, not in the last count)")
OTHER = "branch-example.ke"                          # a constituent domain the shared list does not hold
own_day = [{"src_ip": "192.0.2.20", "infection": "examplebot", "source": "event4_sinkhole_dns", "src_hostname": "pc9." + OTHER},
           dns("files." + OTHER)]
ok("the shared list does not hold it", not I.constituency_name("files." + OTHER))
ok("…so outside the request the lookup would show", I.record_items("infections", own_day[1], "examplebot") == ("files." + OTHER,))
shared = I._CONSTITUENCY["names"]
with I.with_records(own_day):
    inside = I.record_items("infections", own_day[1], "examplebot")
    seen_elsewhere = []
    t = threading.Thread(target=lambda: seen_elsewhere.append(I.constituency_name("files." + OTHER)))
    t.start(); t.join()
ok("inside with_records (the code's own records) it is masked", not any(OTHER in x for x in inside), inside)
ok("…the sinkholed domain still shown there", I.record_items("infections", RECORDS["sink"], "examplebot") == (SINK,))
ok("another thread at the same time does not get the request's names", seen_elsewhere == [False], seen_elsewhere)
ok("the shared list is unchanged afterwards", I._CONSTITUENCY["names"] is shared and not I.constituency_name("files." + OTHER))
SVC_REC = {"ip": "198.51.100.9", "hostname": "srv." + OTHER}
with I.with_records([SVC_REC], svc=True) as extra:
    ok("services records give their names too (svc=True)", OTHER in extra and I.constituency_name("files." + OTHER), sorted(extra))

print("5. acodes.py")
src = open(os.path.join(PF, "acodes.py"), encoding="utf-8").read()
ok("the code's page passes items_as_shown=True", "masked_names(v, items_as_shown=True)" in src)
ok("the analysts' list passes items_as_shown=True", "masked_names(out, items_as_shown=True)" in src)
ok("no masked_names call left without it", not re.search(r"masked_names\((v|out)\)", src))
i_e, i_w = src.find("I.ensure_constituency()"), src.find('with I.with_records(evs, svc=section == "issues"):')
i_r, i_x = src.find("items = I.record_items(section, e, I._norm(n))"), src.find("rep(e), I.record_items(section, e, I._norm(n))))")
ok("the page builds the shared list, then adds the code's own records, before both record_items calls",
   0 < i_e < i_w < i_r < i_x, (i_e, i_w, i_r, i_x))
body = src[i_w:i_x]
ok("…both record_items calls inside that with block (indented under it)",
   all(ln.startswith(" " * 12) or not ln.strip() for ln in body.splitlines()[1:]))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
