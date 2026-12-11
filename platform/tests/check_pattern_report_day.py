#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pattern pages on the platform's one report day, and a pattern code in the Executive portal (2026-12-11).
Offline, made-up data only (documentation addresses).
- hostpat_detect.upto_report_day: no kept day newer than the report day; unknown report day or none that old: as is
- hostpat's day list (the pattern pages, hostpat_table, hostpat_intel, combos_pattern): with 12-09 the report day and a
  12-10 day file already made (the worker run before 12-10's reports were in), the pages' latest day is 12-09
- combos_pattern.portal_records: the records of the devices carrying EXACTLY the pattern on that kept day; a record
  that only reaches one of them (another device's infection, by the device rule) is not counted; a day not kept, an
  unknown code: nothing
- combos_pattern.portal_view: the kind and the set in words and the day; no organisation, no address
Run: .venv/bin/python -B tests/check_pattern_report_day.py"""
import json
import os
import shutil
import sys
import tempfile
import types
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


from flask import Flask  # noqa: E402
import combos_pattern as CP  # noqa: E402
import hostpat  # noqa: E402
import hostpat_detect as hp  # noqa: E402

print("== upto_report_day")
rows = [{"day": "2026-12-08"}, {"day": "2026-12-09"}, {"day": "2026-12-10"}]
ok("a newer day is dropped", [r["day"] for r in hp.upto_report_day(rows, "2026-12-09")] == ["2026-12-08", "2026-12-09"])
ok("report day unknown: as is", hp.upto_report_day(rows, None) == rows)
ok("no kept day that old: as is", hp.upto_report_day(rows, "2026-12-01") == rows)
ok("the report day itself newest: all", len(hp.upto_report_day(rows, "2026-12-10")) == 3)

print("== the pattern pages' day list")
base = tempfile.mkdtemp(prefix="lg-prd-")
try:
    os.makedirs(os.path.join(base, "data", "hostpat", "days"))
    for d, n in (("2026-12-08", 40000), ("2026-12-09", 47625), ("2026-12-10", 834)):
        with open(os.path.join(base, "data", "hostpat", "days", d + ".json"), "w") as fh:
            json.dump({"day": d, "patterns": [], "n_hosts": n}, fh)
    rd = {"iso": "2026-12-09"}
    app = Flask("t")
    out = hostpat.install(app, {"base_dir": base, "has_perm": lambda p: False, "audit": None, "network": None,
                                "report_day": lambda: rd["iso"]})
    ds = out["days"]()
    ok("12-10 made early is not the pages' day", ds[-1]["day"] == "2026-12-09", ds[-1]["day"])
    rd["iso"] = "2026-12-10"
    ok("on 12-10 as the report day it is", out["days"]()[-1]["day"] == "2026-12-10")
    rd["iso"] = None
    ok("no report day: the newest", out["days"]()[-1]["day"] == "2026-12-10")
finally:
    shutil.rmtree(base, ignore_errors=True)

print("== a pattern code in the Executive portal")
WANT = ["inf:android.badbox2", "inf:android.midnight-mimosa", "inf:bondat"]
ENTRY = {"kind": "p", "code": "LG-XO-0000AAAA", "pattern_kind": "LG-XO", "items": WANT, "orgs": ["64496", "64497"],
         "row_day": "2026-12-09", "parts": [("Infections", ["android.badbox2", "android.midnight-mimosa", "bondat"])],
         "name": "Cross-organisation pattern LG-XO-0000AAAA", "section": "infections"}
KEPT = {"day": "2026-12-09", "items_of": {"192.0.2.1": WANT, "192.0.2.2": WANT, "192.0.2.3": WANT + ["inf:ipidea"]},
        "asn_of": {"192.0.2.1": "64496", "192.0.2.2": "64497", "192.0.2.3": "64496"}}
HOSTS_ON = CP.hosts_on                                  # the real one (the LG-KP rows below)
CP.entry_cached = lambda code, ttl=60: ENTRY if code == "LG-XO-0000AAAA" else None
CP.kept_days = lambda: [KEPT]
CP.hosts_on = lambda res, entry: set(hp.exact_hosts(res, {"items": WANT, "hosts": list(res["items_of"])},
                                                    set(entry["orgs"]), WANT))
EV = [{"src_ip": "192.0.2.1", "dst_ip": "198.51.100.9", "infection": "android.badbox2"},
      {"src_ip": "192.0.2.2", "dst_ip": "198.51.100.9", "infection": "bondat"},
      {"src_ip": "192.0.2.3", "dst_ip": "198.51.100.9", "infection": "ipidea"},
      {"src_ip": "203.0.113.7", "dst_ip": "192.0.2.1", "infection": "ipidea"}]
dev = lambda e: (e["src_ip"], None, "comms")  # noqa: E731  (unrestricted: the source is the device)
day = types.SimpleNamespace(start=datetime(2026, 12, 9, tzinfo=timezone.utc))
got = CP.portal_records("LG-XO-0000AAAA", "infections", EV, day, dev)
ok("only the exact-set devices' own records", [e["infection"] for e in got] == ["android.badbox2", "bondat"],
   [e["infection"] for e in got])
ok("a record that only reaches a device is not its", not any(e["src_ip"] == "203.0.113.7" for e in got))
other = types.SimpleNamespace(start=datetime(2026, 12, 8, tzinfo=timezone.utc))
ok("a day not kept: nothing", CP.portal_records("LG-XO-0000AAAA", "infections", EV, other, dev) == [])
ok("an unknown code: nothing", CP.portal_records("LG-XO-0000BBBB", "infections", EV, day, dev) == [])
v = CP.portal_view("LG-XO-0000AAAA")
blob = json.dumps(v)
ok("the view: kind, set, day", v["kind"] == "p" and v["day"] == "2026-12-09" and "android.badbox2" in v["text"])
ok("the view: no organisation, no address", "64496" not in blob and "192.0.2." not in blob and "orgs" not in v)

print("== a Known pattern opened by a researcher (/api/intel/pattern-pairs/counts)")
import hostpat_more  # noqa: E402
base = tempfile.mkdtemp(prefix="lg-prk-")
try:
    dd = os.path.join(base, "data", "hostpat")
    os.makedirs(os.path.join(dd, "days"))
    PAIR = ["rep:scan_http", "rep:scan_ssl"]
    own, asn_of = {}, {}
    for i in range(13):                                   # 8 in one network, 5 in another, 0 elsewhere
        ip = f"192.0.2.{i + 1}"
        own[ip], asn_of[ip] = PAIR, ("64496" if i < 8 else "64497")
    own["192.0.2.99"], asn_of["192.0.2.99"] = PAIR, "64498"   # 1 host: under the floor, never named
    with open(os.path.join(dd, "days", "2026-12-09.json"), "w") as fh:
        json.dump({"day": "2026-12-09", "patterns": [], "items_of": own, "asn_of": asn_of}, fh)
    key = "|".join(PAIR)
    with open(os.path.join(dd, "asks.json"), "w") as fh:
        json.dump({"day": "2026-12-09", "known": [{"key": key, "kind": "pattern", "items": PAIR, "hosts": 14,
                                                   "day": "2026-12-09"}]}, fh)
    perms = {"p": {"definitions"}}
    app = Flask("t2")
    hostpat_more.install(app, {"base_dir": base, "has_perm": lambda p: p in perms["p"], "audit": None,
                               "network": lambda asn: {"64496": "Harbour Fibre", "64497": "Coast Net"}.get(str(asn)),
                               "is_demo": lambda: False, "report_day": lambda: "2026-12-09"})
    cl = app.test_client()
    r = cl.get("/api/intel/pattern-pairs/counts", query_string={"key": key})
    j = r.get_json() or {}
    blob = json.dumps(j)
    ok("researcher: 200 with the counts", r.status_code == 200 and j.get("day") == "2026-12-09", (r.status_code, j.get("error")))
    ok("researcher: no address anywhere", "192.0.2." not in blob)
    ok("networks at the floor named with their counts",
       {k: v["hosts"] for k, v in (j.get("networks") or {}).items()} == {"64496": 8, "64497": 5}, j.get("networks"))
    ok("a network under the floor is not named", "64498" not in blob)
    ok("each issue: carried by every host", set(j.get("items") or {}) == set(PAIR))
    perms["p"] = {"management"}
    ok("another role: 403", cl.get("/api/intel/pattern-pairs/counts", query_string={"key": key}).status_code == 403)
    perms["p"] = {"definitions"}
    ok("a key not on the list: 404", cl.get("/api/intel/pattern-pairs/counts", query_string={"key": "rep:nope"}).status_code == 404)
    # 2026-12-11 (the user's screenshot: "That day is not kept"): the hourly worker made the 12-10 list while every
    # role is still on 12-09; the pages read the report day's own list (asks/D.json), not the latest asks.json
    os.makedirs(os.path.join(dd, "asks"))
    with open(os.path.join(dd, "asks", "2026-12-09.json"), "w") as fh:     # a row as the worker writes it (lift, expected)
        json.dump({"day": "2026-12-09", "known": [{"key": key, "kind": "pattern", "items": PAIR, "hosts": 14, "lift": 5.0,
                                                   "expected": 2.8, "networks": 3, "day": "2026-12-09"}]}, fh)
    with open(os.path.join(dd, "asks.json"), "w") as fh:
        json.dump({"day": "2026-12-10", "known": [{"key": key, "kind": "pattern", "items": PAIR, "hosts": 14,
                                                   "day": "2026-12-10"}]}, fh)
    with open(os.path.join(dd, "asks", "2026-12-10.json"), "w") as fh:
        json.dump({"day": "2026-12-10", "known": []}, fh)
    r = cl.get("/api/intel/pattern-pairs/counts", query_string={"key": key})
    ok("the latest list a day ahead: the report day's list is opened", r.status_code == 200 and (r.get_json() or {}).get("day") == "2026-12-09",
       (r.status_code, (r.get_json() or {}).get("error")))
    r = cl.get("/api/intel/patterns/asks")
    a = r.get_json(silent=True) or {}
    ok("the Known patterns list is the report day's", a.get("day") == "2026-12-09", (r.status_code, a.get("day"), r.get_data(as_text=True)[:200]))

    print("== a Known pattern's own code (LG-KP, 2026-12-11)")
    kp = hp.kp_code(PAIR)
    ok("LG-KP- and 10 hex, the same for the same set in any order", hp.KP_CODE_RX.match(kp) and kp == hp.kp_code(list(reversed(PAIR))), kp)
    ok("not the Abnormal key of the same set", kp[6:] != hp.combination_key(PAIR)[6:])
    j = cl.get("/api/intel/pattern-pairs/counts", query_string={"key": key}).get_json() or {}
    ok("the counts route gives the code", j.get("kp_code") == kp, j.get("kp_code"))
    ok("the code finds its row on the report day's list", hostpat_more.KP_KEY(kp) == key)
    ok("another set's code finds nothing", hostpat_more.KP_KEY(hp.kp_code(["rep:scan_http", "rep:scan_ftp"])) is None)
    ok("anything not a code finds nothing", hostpat_more.KP_KEY("LG-AB-" + kp[6:]) is None and hostpat_more.KP_KEY("") is None)
    import notes as _nt  # noqa: E402
    import findings as _fd  # noqa: E402
    ok("a note may carry it (notes.PATTERN_RX)", bool(_nt.PATTERN_RX.match(kp)))
    ok("findings name its kind", _fd._pattern_kind(kp) == "Known pattern")
    ok("the Executive and the search take it (combos_pattern)", bool(CP.PATTERN_RX.match(kp)) and CP.kind_of(kp) == "KP")
    E = {"kind": "p", "code": kp, "pattern_kind": "KP", "items": sorted(PAIR), "orgs": None,
         "parts": [("Services issues", ["scan_http", "scan_ssl"])]}
    res9 = {"day": "2026-12-09", "items_of": dict(own, **{"192.0.2.200": ["rep:scan_http"], "192.0.2.201": PAIR + ["cve:CVE-2024-1"]})}
    got = HOSTS_ON(res9, E)
    ok("its hosts: every host carrying all its items, more allowed, in any network",
       "192.0.2.201" in got and "192.0.2.200" not in got and "192.0.2.99" in got and len(got) == 15, len(got))
    ok("its words name no organisation", "every host that carries all of them" in CP.describe(E))
finally:
    shutil.rmtree(base, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
