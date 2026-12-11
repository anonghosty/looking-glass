#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A pattern code's report and advisory carry "Across reports" (walkthrough 2026-12-11: the pattern window said
"Across reports: 3 devices in 2+" for organisation A; the advisory had no Across reports page, no
"Reports these devices were seen in" chart, and "In other reports: 0": combos.package blanked it for pattern codes).

combos_pattern.across_of builds it from the pattern search's own records (made-up records in the one shape, documentation
addresses only; no live data, no server), and combos.package / combo_pdf use it. Planted negatives: a device in one
report is not counted; an empty search gives nothing; the old blanking line is gone."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import combos_pattern as CP  # noqa: E402

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{info}]"))
    if not cond:
        fails.append(label)


def rec(ip, report, *items):
    return {"src_ip": ip, "source": report, "_items": list(items), "_shaped": True}


DNS, HTTP = "Sinkhole DNS Events", "Sinkhole HTTP Events"
found = []
for i in range(1, 20):                                     # 19 devices in Sinkhole DNS only, 2 records each
    ip = f"192.0.2.{i}"
    found += [rec(ip, DNS, "inf:examplebot", "inf:exampleproxy")] * 2
for i in range(20, 23):                                    # 3 in both reports
    ip = f"192.0.2.{i}"
    found += [rec(ip, DNS, "inf:examplebot", "inf:exampleproxy"), rec(ip, HTTP, "inf:examplebot")]

print("1. the walkthrough's shape (made-up records): 22 devices, 3 in two reports")
x = CP.across_of(found)
P0 = (x.get("all_patterns") or [{}])[0]                    # safe when a broken across_of lists none (planted run)
ok("22 devices", x["devices"] == 22, x["devices"])
ok("3 devices in two or more reports (the window's '3 devices in 2+')", x["multi"] == 3, x["multi"])
ok("two sets of reports: DNS only 19, DNS + HTTP 3",
   [(s["reports"], s["devices"]) for s in x["sets"]] == [([DNS], 19), (sorted([DNS, HTTP]), 3)], x["sets"])
ok("one exact pattern, its 3 devices by IP address", x["patterns_total"] == 1 and P0.get("ips") == ["192.0.2.20", "192.0.2.21", "192.0.2.22"],
   x["all_patterns"])
ok("…each report with what the devices carried there, readable (no inf: prefix)",
   P0.get("parts") == [{"report": DNS, "items": ["examplebot", "exampleproxy"]}, {"report": HTTP, "items": ["examplebot"]}],
   P0.get("parts"))
ok("…no code (an LG-X code is one name's; a pattern has several)", all(p["code"] == "" for p in x["all_patterns"]))
ok("the shape combos.package reads", set(x) >= {"devices", "multi", "sets", "patterns", "all_patterns", "patterns_total", "totals"})

print("2. planted negatives")
ok("a device seen in one report only is not counted as across", CP.across_of(found[:4])["multi"] == 0)
ok("no records: nothing", CP.across_of([]) == {"devices": 0, "multi": 0, "sets": [], "patterns": [], "all_patterns": [],
                                                 "patterns_total": 0, "totals": {"patterns": 0, "sets": 0}})
ok("a record without a device or a report is left out", CP.across_of([rec("", DNS, "inf:examplebot"), rec("192.0.2.9", "", "inf:examplebot")])["devices"] == 0)

print("3. wired: combos.package and the PDF")
cs = open(os.path.join(ROOT, "combos.py"), encoding="utf-8").read()
pdf = open(os.path.join(ROOT, "combo_pdf.py"), encoding="utf-8").read()
ok("package uses across_of for a pattern", "x = (CP.across_of(found) if is_p else" in cs)
ok("…the old blanking for patterns is gone", not re.search(r"if is_a or is_p else across\(entry, m, around\)\)", cs))
ok("…a pattern's key finding names no code and no single name", 'if x["multi"] and is_p:' in cs and "listed under Across reports with their devices by IP address." in cs)
ok("the PDF's tile reads 'In 2+ reports' for a pattern", '"In 2+ reports", "of the pattern\'s reports"' in pdf)
ok("…no code pill when a pattern has none", 'if p.get("code"):' in pdf)

print(f"{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
