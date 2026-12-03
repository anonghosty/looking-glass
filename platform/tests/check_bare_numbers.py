#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Bare numbers are shown (the maintainer's decision, 2026-12-01): a bare decimal number or a 32-bit 0x number that is
not in a host's place is never read as an address (ip_find.BARE_NUMBERS_OFF), and this data guard holds the decision
to the data:
1. the masker shows them (a time, a counter, a size, a status code), and still masks a number in a host's place
   (after "://", "@", "host=") and the dotted, IPv6, mapped, hardware and e-mail forms;
2. the guard's own counter finds a planted disguised address (a number equal to an address the same data reports):
   it would fail on such data;
3. a made-up fixture shaped like the live data (times, counters, sizes and codes, no live value): 0 disguised;
4. the configured database (the demo data; read only): over every FREE-TEXT field, the bare numbers and 0x values
   that EQUAL an address the same data reports: 0. If this ever fails, the decision is open again.
Run: .venv/bin/python tests/check_bare_numbers.py"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


import hostmask  # noqa: E402
import ip_find  # noqa: E402

print("1. The masker: bare numbers shown, the other forms masked")
ok("bare numbers are off as addresses (ip_find.BARE_NUMBERS_OFF)", getattr(ip_find, "BARE_NUMBERS_OFF", False) is True)
for t in ("uptime 3221226010 s", "time 1732791234", "status 0xC0000201", "bytes 0xc000020a", "count 3325256703"):
    ok(f"shown as written: {t!r}", hostmask.mask(t) == t, hostmask.mask(t))
for t in ("http://3221226010/x", "connect to 3221226010", "host=0xC0000201", "via 192.0.2.10", "via 2001:db8::5",
          "via ::ffff:192.0.2.9", "mac 00:1a:2b:3c:4d:5e", "mail someone@example.net"):
    out = hostmask.mask(t)
    ok(f"masked: {t!r}", out != t, out)

TOKEN = re.compile(r"(?<![\w.])(\d{8,12}|0[xX][0-9A-Fa-f]{8})(?![\w])")


def disguised(values, addresses):
    """[(value, address)] of the bare numbers and 0x values in the texts that equal one of the addresses."""
    out = []
    for v in values:
        for m in TOKEN.finditer(str(v)):
            a = ip_find._aton(m.group(1))
            if a and a in addresses:
                out.append((v, a))
    return out


print("2. The guard's counter finds a planted disguised address")
fake_addresses = {"192.0.2.10", "198.51.100.7"}
planted = ["uptime 1234 s", "peer said 3221225994 twice", "code 0x0A0B0C0D"]      # 3221225994 is 192.0.2.10
ok("one planted value equal to a reported address: found (the guard fails on it)",
   [a for _, a in disguised(planted, fake_addresses)] == ["192.0.2.10"], disguised(planted, fake_addresses))

print("3. A fixture shaped like the live data (times, counters, sizes, codes): 0 disguised")
FIXTURE = ["1732791234", "uptime 86400123", "bytes 104857600", "0x00000005", "0xC0000005", "reftime e8f3a1b2.1c2d3e4f",
           "size 3000000000", "clock 2026-11-28 10:11:12", "count 16777217"]
ok("no made-up live-shaped value equals a reported address", not disguised(FIXTURE, {"192.0.2.10", "203.0.113.5"}),
   disguised(FIXTURE, {"192.0.2.10", "203.0.113.5"}))

print("4. The configured database (read only): disguised addresses in the FREE-TEXT fields")
import needs_db  # noqa: E402
needs_db.require()
from dotenv import dotenv_values  # noqa: E402
from pymongo import MongoClient  # noqa: E402
import db_connect  # noqa: E402
E = {**dotenv_values(os.path.join(PLATFORM, ".env")), **os.environ}
db = MongoClient(**db_connect.kwargs(E.get), username=E.get("MONGO_USER") or None, password=E.get("MONGO_PASSWORD") or None,
                 authSource=E.get("MONGO_AUTH_SOURCE") or "admin", serverSelectionTimeoutMS=8000)[E.get("MONGO_DB") or "shadowserver"]
T = json.load(open(os.path.join(HERE, "field_classes.json"), encoding="utf-8"))["fields"]
FREE = sorted(f for f, c in T.items() if c["class"] == "FREE-TEXT")
colls = [c for c in db.list_collection_names() if not c.startswith(("system.", "files_", "discovered_fields_", "lg_"))]
addresses, values = set(), []


def distinct_of(c, f, match=None):
    q = {f: {"$exists": True}} if match is None else {f: match}
    return (r["_id"] for r in db[c].aggregate([{"$match": q}, {"$group": {"_id": "$" + f}}], allowDiskUse=True))


NUMBERISH = {"$regex": r"(^|[^\w.])(\d{8,12}|0[xX][0-9A-Fa-f]{8})([^\w]|$)"}
for c in colls:
    keys = set()
    for r in db[c].aggregate([{"$sample": {"size": 2000}}, {"$project": {"kv": {"$objectToArray": "$$ROOT"}}},
                              {"$unwind": "$kv"}, {"$group": {"_id": "$kv.k"}}]):
        keys.add(r["_id"])
    for f in ("ip", "src_ip", "dst_ip", "http_referer_ip", "attack_src_ip", "external_ip"):
        if f in keys:
            addresses |= {str(v).strip() for v in distinct_of(c, f) if v}
    for f in FREE:
        if f in keys:
            values += [v for v in distinct_of(c, f, NUMBERISH) if isinstance(v, str)]
if not addresses:
    print("FAIL the database reports no addresses: needs loaded report data (the demo seed: tests/ci_seed.py)")
    sys.exit(1)
found = disguised(values, addresses)
print(f"   {len(addresses):,} reported addresses, {len(values):,} free-text values holding a bare number or 0x value")
ok("0 bare numbers or 0x values equal an address the same data reports (else the decision is open again)", not found,
   [(str(v)[:60], a) for v, a in found[:5]])

print(f"\n{checks - len(fails)} of {checks} bare-number checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
