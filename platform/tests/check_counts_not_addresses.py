#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The portal's text masker (management.no_address) leaves counts, days and dates as written (3 Dec: the Advisor's key
findings and the Exposure heading showed <address> for every number) and still masks real addresses in any spelling."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import management as M

ok = fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1; print(f"  ok   {name}")
    else:
        fail += 1; print(f"  FAIL {name}  {detail}")


KEEP = [
    "Devices with several infections: 412 today; over the last 30 days the average was 175 a day, so today is 135% higher.",
    "Affected devices: 6,970 today; over the last 30 days the average was 5,866 a day, so today is 18% higher.",
    "3120 internet-facing hosts in the constituency were reported on 2026-11-16; 530 of them (17%) have a concrete issue.",
    "android.hummer: 12 devices today; over the last 30 days the average was 4 a day.",
    "Vo1d (variant 2): 2,235 devices today",
    "16777215 events",
]
for s in KEEP:
    got = M.no_address(s)
    check(f"kept as written: {s[:60]}", got == s, got)
MASK = [("seen from 192.0.2.10 today", "<address>"), ("host 3405803783 seen", "<address>"), ("0xcb007107", "<address>"),
        ("10-0-0-1.sslip.io", "<address>"), ("192[.]0[.]2[.]1 again", "<address>"), ("2001-db8--1.sslip.io", "<address>")]
for s, want in MASK:
    got = M.no_address(s)
    check(f"masked: {s}", want in got and not any(p in got for p in ("192.0.2.10", "3405803783", "0xcb007107")), got)

print(f"\n{ok}/{ok + fail} checks passed" + (f"; FAILED: {fail}" if fail else ""))
sys.exit(1 if fail else 0)
