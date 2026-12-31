#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The calculations behind the Executive portal's grades and the analysis's shares, offline (review 2026-11-13).
- the 7-day grade follows the published scale: a change on small numbers is Normal; "New this week" is Danger only at
  20 or more, under 20 it is Normal (it was amber); every level the grade gives is on the scale
- the 7-day memory: an item a complete day did not have counts as 0, one missing from an old short summary is unknown
- a share in the analysis is of the whole selection, events without a value included (it was of those with one)
No database needed. Run: .venv/bin/python tests/check_calc_offline.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-calc-offline")   # before management / app: every write lands in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import management as M  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


print("The 7-day grade follows the published scale")
week0 = [0, 0, 0, 0, 0, 0, 0]
g = M.assess(5, week0)
ok("new this week, 5 today (under 20): Normal, not amber", g["level"] == "normal" and "New this week" in g["label"], str(g))
g = M.assess(19, week0)
ok("…19 today: still Normal", g["level"] == "normal", g["level"])
g = M.assess(20, week0)
ok("…20 today: Danger (red), as the scale says", g["level"] == "high" and g["label"] == "New this week", str(g))
ok("none this week and none today: Normal", M.assess(0, week0)["level"] == "normal")
ok("fewer than 3 known days: no grade", M.assess(50, [None, None, 10, None, 12, None, None]) is None)
ok("+9.9 % is Normal (cut, not rounded up to 10 %)", M.assess(1099, [1000] * 7)["level"] == "normal")
ok("+30 % on large numbers: Caution", M.assess(1300, [1000] * 7)["level"] == "watch")
ok("+60 %: Danger", M.assess(1600, [1000] * 7)["level"] == "high")
ok("-30 %: Clear drop (good)", M.assess(700, [1000] * 7)["level"] == "good")
ok("-60 %: Unusual drop (amber)", M.assess(400, [1000] * 7)["level"] == "watch")
ok("+50 % on small numbers (12 vs 8): Normal (small numbers)", M.assess(12, [8] * 7)["level"] == "normal")
ok("went quiet after 10 or more a day: amber", M.assess(0, [15] * 7)["label"] == "Went quiet")
apart = M.assess(19, [9, 9, 9, 9, 9, 9, 10])["note"]
ok("small numbers: the difference is cut, not rounded up to the 10 the scale names", "Only 9.8 devices apart" in apart, apart)
ok("Normal says what it is, never that there is nothing to do (a figure can hold exploited hosts)",
   not any("nothing to do" in M.assess(t, [v] * 7)["note"].lower() for t, v in ((1099, 1000), (12, 8), (1000, 1000))))
first = getattr(M, "exposed_text", lambda *a: "")
said = [first(*a) for a in ((1, 0, "2026-12-23"), (1, 1, "2026-12-23"), (40, 1, "2026-12-23"), (40, 5, "2026-12-23"))]
ok("the services figures' first sentence: one host is not 'one of them (100%)'", said[0] == "1 internet-facing host in the constituency was reported on 2026-12-23; it does not have a concrete issue."
   and said[1].endswith("; it has a concrete issue.") and "1 of them (3%) has a" in said[2] and "were reported" in said[3] and "have a concrete" in said[3], said)
try:
    said = [first(*a) for a in ((400, 0, "2026-12-28", 356), (1, 0, "2026-12-28", 1), (40, 10, "2026-12-28", 10))]
except TypeError as e:                                   # the sentence without the day's other records
    said = [repr(e)] * 3
ok("...of a selection whose hosts have their issues in the day's other records: both numbers, never '0 of them have an issue'",
   said[0] == "400 internet-facing hosts in the constituency were reported on 2026-12-28; 356 of them (89%) have a concrete issue, 0 of them in the records selected here."
   and said[1].endswith("it has a concrete issue in the day's other records, not in the records selected here.") and said[2].endswith("; 10 of them (25%) have a concrete issue."), said)
levels = {s["level"] for s in M.SCALE}
seen = {M.assess(t, w)["level"] for t, w in ((5, week0), (25, week0), (1000, [1000] * 7), (1150, [1000] * 7), (1300, [1000] * 7),
                                             (1600, [1000] * 7), (700, [1000] * 7), (400, [1000] * 7), (0, [15] * 7))}
ok("every level the grade gives is on the published scale", seen <= levels, f"{sorted(seen - levels)}")

print("The 7-day memory")
ok("an item a complete day did not have counts as 0", M.item_count({"items": {"a": 30}, "all": True}, "b") == 0)
ok("an item missing from an old top-80 summary is unknown, not 0", M.item_count({"items": {f"x{i}": 1 for i in range(80)}}, "b") is None)
ok("a day without reports is unknown", M.item_count({"none": True, "items": {}}, "a") is None)

print("Shares in the analysis are of the whole selection")
import app as A  # noqa: E402
evs = [{"dst_port": 443}] * 10 + [{"dst_port": ""}] * 90
top = A._top(evs, "dst_port")
ok("10 of 100 events have port 443, the other 90 none: its share is 10 %, not 100 %", top and top[0]["share"] == 0.1, str(top))
ok("…an empty value is never listed", all(r["value"] for r in top))
print("C2 / sinkhole rows in the Executive portal: domains by name, IP addresses never (the user, 2026-11-13)")
rows = M.c2_rows([("tv-update.example", 30), ("203.0.113.7", 20), ("198.51.100.9:8080", 10), ("cdn.example.net", 5),
                  ("203.0.113.8.nip.io", 4), ("", 2)], {k: {1, 2} for k in ("tv-update.example", "203.0.113.7", "198.51.100.9:8080",
                                                                          "cdn.example.net", "203.0.113.8.nip.io", "")}, 100)
labels = [r["label"] for r in rows]
ok("a domain is shown by its name", labels[0] == "tv-update.example" and labels[3] == "cdn.example.net", str(labels))
ok("an IP address, one with a port, one inside a name, or an empty value: IP address 1, 2…, numbered among those only",
   labels[1] == "IP address 1" and labels[2] == "IP address 2" and labels[4] == "IP address 3" and labels[5] == "IP address 4", str(labels))
ok("…no address in any row", not any(x in str(rows) for x in ("203.0.113", "198.51.100")))
ok("counts and devices kept", rows[0]["count"] == 30 and rows[0]["hosts"] == 2 and rows[0]["share"] == 0.3)
calls, by = {"often.example": 90, "wide.example": 9, "b.example": 5, "a.example": 5, **{f"one{i}.example": 80 for i in range(8)}}, {"often.example": {1}, "wide.example": {1, 2, 3}, "b.example": {1, 2}, "a.example": {1, 2}}
by.update({f"one{i}.example": {i} for i in range(8)})
top8 = [k for k, _ in getattr(M, "c2_top", lambda c, h: sorted(c.items(), key=lambda kv: -kv[1])[:8])(calls, by)]
ok("the eight domains are those most devices contacted, in the order of that figure (events, then name, where it is equal)",
   top8[:4] == ["wide.example", "a.example", "b.example", "often.example"] and len(top8) == 8 and "c2_rows(c2_top(c2, c2_h)" in open(M.__file__, encoding="utf-8").read(), top8)
# an address spelled in the name (review 2026-11-13: cloud and ISP host names gave the address away)
spelled = ["ec2-203-0-113-7.compute.amazonaws.com", "c-203-0-113-7.hsd1.comcast.net", "ip203-0-113-7.dyn.example",
           "host_203_0_113_7.example", "2001-db8--1.sslip.io", "3405803783", "0xcb007107",
           "203-000-113-007.example", "ip-010-001-002-003.example"]           # leading zeros too
kept = ["sc.dqmop.com", "dlynankz.biz", "cdn-77.example.net", "a1-b2.example", "web-2024-11-13.example",
        "abc-def-ghi.example", "deadbeef.example"]
rs = M.c2_rows([(k, 1) for k in spelled + kept], {k: {1} for k in spelled + kept}, 10)
got = {k: r["label"] for k, r in zip(spelled + kept, rs)}
ok("an address spelled with dashes, underscores, as IPv6 with dashes, or as a decimal or hex number: IP address N",
   all(got[k].startswith("IP address ") for k in spelled), str({k: got[k] for k in spelled if not got[k].startswith("IP address")}))
ok("…the reviewer's ec2-203-0-113-7… example: masked", got["ec2-203-0-113-7.compute.amazonaws.com"].startswith("IP address"))
ok("domain names with numbers or dashes that are no address stay as they are", all(got[k] == k for k in kept),
   str({k: got[k] for k in kept if got[k] != k}))
ok("…no part of 203.0.113.7 or 2001:db8::1 left in any row", not any(s in str(rs) for s in ("203-0-113", "203_0_113", "2001-db8", "3405803783", "0xcb007107", "203-000-113")))
ok("…203-000-113-007 (leading zeros) is masked like 203-0-113-7", got["203-000-113-007.example"].startswith("IP address"))
ok("…but a number above 255 is no address part: 300-1-2-3.example stays", M.c2_rows([("300-1-2-3.example", 1)], {"300-1-2-3.example": {1}}, 1)[0]["label"] == "300-1-2-3.example")

print("An advisory's report is out of date only when the advisory changed after it")
import advisory as ADV  # noqa: E402
a = {"heading": "", "subject": "S", "tlp": "TLP:AMBER", "description": "D", "actions": "A", "history": []}
a["reports"] = [{"n": 1, "at": 100, "content": ADV.content_sig(a)}]
ok("a report with its fingerprint, nothing changed: current", ADV.report_stale(a) is False)
ok("…the TLP changed: out of date", ADV.report_stale(dict(a, tlp="TLP:CLEAR")) is True)
old = dict(a, reports=[{"n": 1, "at": 100}], history=[{"at": 90, "what": "edited"}, {"at": 100, "what": "report generated: x.pdf"}])
ok("a report from before fingerprints, not edited since: current (no needless regeneration)", ADV.report_stale(old) is False)
old2 = dict(old, history=old["history"] + [{"at": 150, "what": "edited after it was drafted: back to draft"}])
ok("…edited after it was generated: out of date", ADV.report_stale(old2) is True)
ok("no report yet: not out of date", ADV.report_stale(dict(a, reports=[])) is False)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
