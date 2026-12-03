#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Repeating means more than one day (the owner, 2026-11-30: a drill-down said "repeating" while every device's Days
column said 1; it had been presented to management). Offline, on made-up devices through combos.device_counts, the one
rule the search's tiles, its PDF and the review's figures use.
Laws: repeating <= devices; repeating = devices with Days > 1 (the column the table shows); several records on one day
is never repeating; a device's Days <= its records; repeating + several-records-one-day <= devices.
Run: .venv/bin/python tests/check_repeat_days.py"""
import os
import random
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import combos  # noqa: E402


def dev(records, days):
    return {"records": records, "days": set(days)}


# the case shown to management: Cisco routers, several ports or reports each, all on one day
routers = [dev(3, ["2026-11-18"]), dev(2, ["2026-11-18"]), dev(1, ["2026-11-18"]), dev(4, ["2026-11-18"])]
r, m, s = combos.device_counts(routers)
ok("routers with several records, all on ONE day: none repeating (their Days column says 1)", r == 0, f"repeating {r}")
ok("…they are counted as several records on one day instead (3 of 4)", s == 3, f"{s}")
mixed = [dev(2, ["2026-11-17", "2026-11-18"]), dev(1, ["2026-11-18"]), dev(5, ["2026-11-16", "2026-11-17", "2026-11-18"]), dev(2, ["2026-11-18"])]
r, m, s = combos.device_counts(mixed)
ok("devices seen on 2 and 3 days: repeating (2); one with 2 records on a single day is not", r == 2 and s == 1, f"{r}, {s}")
ok("'on several days' is the same number as repeating", m == r)
ok("no device: all zero", combos.device_counts([]) == (0, 0, 0))
rng = random.Random(20261130)
bad = []
for _ in range(2000):
    devs = []
    for _ in range(rng.randint(0, 30)):
        nd = rng.randint(1, 4)
        devs.append(dev(rng.randint(nd, nd + 5), [f"2026-11-{10 + i:02d}" for i in rng.sample(range(15), nd)]))
    r, m, s = combos.device_counts(devs)
    shown = sum(1 for d in devs if len(d["days"]) > 1)
    if not (r == shown == m and 0 <= r <= len(devs) and r + s <= len(devs)
            and all(len(d["days"]) <= d["records"] for d in devs)):
        bad.append((r, m, s, shown, len(devs)))
ok("2,000 random sets: repeating = the devices whose Days column is over 1, never more than the devices, and with "
   "several-records-one-day never more than the devices", not bad, str(bad[:2]))
src = open(os.path.join(HERE, "combos.py"), encoding="utf-8").read()
ok("the search counts with device_counts (no second rule of its own)", "repeat, multi_day, same_day = device_counts(devs)" in src
   and 'repeat = sum(1 for d in devs if d["records"] > 1)' not in src)
js = open(os.path.join(HERE, "static", "js", "combos.js"), encoding="utf-8").read()
ok("the page says what repeating means and shows several records on one day apart", "on more than one day" in js
   and "several records, one day" in js)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
