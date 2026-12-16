#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The decoder against this installation's own latest report day (the user, 2026-11-16: "recheck the decoded, add a
check for that"). Counts only, never a value: how many CLogin check-ins decode and how many do not, and that every one
that decodes passes the recheck (its field names are the format's and its fixed-shape values have their shape). Also
that no decoded value is flagged as instruction-like without the note. Skipped (77) when there are none on the day.
Run: tests/verify_beacon_decode.py [YYYY-MM-DD]   (default: the newest day with CLogin requests in MongoDB)"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
# the database's host and port FIRST, from db_target, before anything reads the .env (Ponytail batch 6 M2, 2026-12-15):
# a load_dotenv() before it put the .env's MONGO_HOST and MONGO_PORT into the environment, so the rule "a port read
# from the installation's own .env is live: refused" never fired. The account is read from the .env without setting
# anything (dotenv_values); the environment still wins, as load_dotenv's did.
import db_target  # noqa: E402  (tests/db_target.py: MONGO_HOST/MONGO_PORT, never a default; live ports refused)

_DB = db_target.mongo()
from dotenv import dotenv_values  # noqa: E402
from pymongo import MongoClient  # noqa: E402

import beacon_decode as B  # noqa: E402

_E = {**dotenv_values(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")), **os.environ}
try:
    c = MongoClient(host=_DB[0], port=_DB[1], username=_E.get("MONGO_USER"),
                    password=_E.get("MONGO_PASSWORD"), authSource=_E.get("MONGO_AUTH_SOURCE") or "admin",
                    serverSelectionTimeoutMS=8000)
    db = c[_E["MONGO_DB"]]
    cols = [x for x in db.list_collection_names() if x.startswith(("event4_", "event6_")) and "http" in x]
except Exception as e:                                    # noqa: BLE001  (no database here: CI)
    print(f"SKIPPED: no reports database ({type(e).__name__})"); sys.exit(77)
CL = {"http_url": {"$regex": "/CLogin", "$options": "i"}}
if len(sys.argv) > 1:
    day = datetime.fromisoformat(sys.argv[1]).replace(tzinfo=timezone.utc)
else:
    newest = None
    for col in cols:
        # the newest CLogin request by insertion order (_id, always indexed), walking back from the newest record; sorting
        # by extracted_date read and sorted every record ever kept (no index on it: review of v2026.11.17)
        d = db[col].find_one(CL, {"extracted_date": 1}, sort=[("_id", -1)])
        v = (d or {}).get("extracted_date")
        if isinstance(v, str):
            v = datetime.fromisoformat(v[:19]).replace(tzinfo=timezone.utc)
        elif isinstance(v, datetime) and v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        if v and (newest is None or v > newest):
            newest = v
    if newest is None:
        print("SKIPPED: no CLogin requests in the reports"); sys.exit(77)
    day = newest.replace(hour=0, minute=0, second=0, microsecond=0)
end = day + timedelta(days=1)
# the day as the platform reads it: the files dated that day or the next (the indexed file-name prefix), then the event
# time inside the day; never a range over extracted_date alone, which has no index
q = {"$and": [{"$or": [{"filename": {"$regex": "^" + p}} for p in (day.strftime("%Y-%m-%d"), end.strftime("%Y-%m-%d"))]},
              {"$or": [{"extracted_date": {"$gte": day, "$lt": end}},
                       {"extracted_date": {"$gte": day.strftime("%Y-%m-%dT"), "$lt": end.strftime("%Y-%m-%dT")}}]}], **CL}
n = ok_n = bad = noted = 0
for col in cols:
    for e in db[col].find(q, {"http_url": 1}):
        n += 1
        r = B.first(e["http_url"])
        if not r or r.get("generic"):
            continue
        ok_n += 1
        obj = {str(k).lower(): v for k, v in (r.get("json") or {}).items()}
        fmt = next((f for f in B.FORMATS if f.name == r.get("format")), None)
        if B.recheck(obj) or (fmt and not set(obj) <= fmt.vocab):
            bad += 1
        if B.instruction_like(obj) and B.INJECTION_NOTE not in r.get("notes", []):
            noted += 1
if not n:
    print(f"SKIPPED: no CLogin requests on {day.date()}"); sys.exit(77)
print(f"CLogin requests on {day.date()}: {n}; decoded {ok_n} ({ok_n / n:.1%}); not decoded {n - ok_n}")
if not ok_n:            # no decoded check-in: the two checks below would look at nothing (not a pass)
    print(f"SKIPPED: none of the {n} CLogin requests on {day.date()} decoded, so no decoded check-in was checked"); sys.exit(77)
print(f"  {'ok  ' if not bad else 'FAIL'} every decoded check-in passes the recheck  [{bad} do not]")
print(f"  {'ok  ' if not noted else 'FAIL'} every instruction-like value carries its note  [{noted} without]")
sys.exit(1 if bad or noted else 0)
