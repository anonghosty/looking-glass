# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Check that the platform's totals match MongoDB exactly for the replayed day.

For every report (collection) it counts records with extracted_date on the day directly in MongoDB and
compares them with what the running app reports (/api/sources and /api/stats). A row sent in two files of one
report day is counted once (counting_keys.row_key), as the platform counts it.

Usage: .venv/bin/python tests/verify_totals.py [YYYY-MM-DD]   (default: yesterday UTC)
"""
import os as _os, sys as _sys; _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import lgauth  # noqa: E402,F401  local API login (automation key)
BASE = (_os.environ.get("LG_BASE") or lgauth.BASE).rstrip("/")     # LG_BASE when set, else this installation's own
if BASE == lgauth.BASE:
    lgauth.require_server()   # no running service (a fresh clone, CI): skipped, not crashed
else:
    try:
        lgauth.urlopen(BASE + "/healthz", timeout=4).read()
    except Exception as _exc:  # noqa: BLE001  any reason is "not running" here; the name says which
        print(f"SKIPPED: needs the running Looking Glass service at {BASE}, which did not answer ({_exc.__class__.__name__})")
        _sys.exit(77)
import mongo_derive  # noqa: E402  the one rule's row key (counting_keys.row_key)
import os, sys  # noqa: E401
# These totals are for the whole country. With a constituency set in Settings the platform shows only that part, which
# tests/verify_constituency.py checks against MongoDB: skip (exit 77) instead of reporting a false difference.
try:
    import json as _json
    _st = _json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "settings.json")))
    if _st.get("networks") or _st.get("cidrs"):
        print(f"SKIPPED: a constituency is set in Settings ({len(_st.get('networks') or [])} AS numbers, "
              f"{len(_st.get('cidrs') or [])} address ranges); the constituency check compares it with MongoDB.")
        sys.exit(77)
except (OSError, ValueError):
    pass

import json
import os
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))
get = lambda p: json.load(urllib.request.urlopen(f"{BASE}{p}", timeout=180))
# default: the day the platform is replaying (after midnight it keeps the previous day until the new reports arrive)
day = sys.argv[1] if len(sys.argv) > 1 else (get("/api/clock").get("replay_day")
                                             or (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d"))[:10]
start = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
end = start + timedelta(days=1)
at = (start + timedelta(hours=12)).isoformat().replace("+00:00", "Z")

import db_target  # noqa: E402  (tests/db_target.py: MONGO_HOST/MONGO_PORT, never a default; live ports refused)
_DB = db_target.mongo()
client = MongoClient(host=_DB[0], port=_DB[1],
                     username=os.environ.get("MONGO_USER"), password=os.environ.get("MONGO_PASSWORD"),
                     authSource=os.environ.get("MONGO_AUTH_SOURCE", "admin"), serverSelectionTimeoutMS=8000)
db = client[os.environ["MONGO_DB"]]

app_sources = get(f"/api/sources?at={at}")
stats = get(f"/api/stats?at={at}")

print(f"Day {day} (app day {app_sources['day']})\n")
print(f"{'report':38} {'mongo':>8} {'app':>8}  ok")
total_mongo = total_app = 0
bad = 0
# Counted by event time on purpose, NOT by the platform's own rule (files dated the day or the next): a record the
# platform misses still shows here. But only in the report files dated 3 days either side of the day: no Shadowserver
# file carries events further from its date, and MongoDB then reads those files through the file-name index instead of
# every record ever kept (2026-11-17: MongoDB's slow-query log showed this check scanning whole collections,
# up to 12 s a query, at every release).
FILES = {"filename": {"$gte": (start - timedelta(days=3)).strftime("%Y-%m-%d"), "$lt": (end + timedelta(days=3)).strftime("%Y-%m-%d")}}


def on_the_day(times):
    return {"$and": [FILES, {"extracted_date": times}]}


for s in app_sources["sources"]:
    name = s["name"]
    c = db[name]
    # extracted_date may be stored as a date or as an ISO string; count both forms (each row once, see the docstring)
    n = mongo_derive.count_rows(c, on_the_day({"$gte": start, "$lt": end}))
    n += mongo_derive.count_rows(c, on_the_day({"$gte": start.strftime("%Y-%m-%dT"), "$lt": end.strftime("%Y-%m-%dT")}))
    a = s["rows_today"]
    total_mongo += n; total_app += a
    ok = n == a
    bad += not ok
    print(f"{s['label'][:38]:38} {n:8,} {a:8,}  {'yes' if ok else 'NO'}")
print(f"{'TOTAL':38} {total_mongo:8,} {total_app:8,}  {'yes' if total_mongo == total_app else 'NO'}")

# The list of reports above is the app's own: a report it wrongly counts, or wrongly leaves out, would match itself.
# So it is also checked against MongoDB's own list of collections, by rules that do not come from the platform
# (review 2026-11-13): one-off Special Reports and the pipeline's bookkeeping are never counted; every report the app
# counts is a real collection; and every event report (event4_*, event6_*: the communications reports by Shadowserver's
# own naming) that has records on the day is counted.
names = set(db.list_collection_names())
app_names = {s["name"] for s in app_sources["sources"]}
wrong_in = sorted(n for n in app_names if n.startswith(("special", "files_", "discovered_fields_")))
missing_db = sorted(app_names - names)


def on_day(n):
    c = db[n]
    return bool(c.find_one(on_the_day({"$gte": start, "$lt": end}), {"_id": 1})
                or c.find_one(on_the_day({"$gte": start.strftime("%Y-%m-%dT"), "$lt": end.strftime("%Y-%m-%dT")}), {"_id": 1}))


left_out = sorted(n for n in names if n.startswith(("event4_", "event6_")) and n not in app_names and on_day(n))
for label, xs in (("special or bookkeeping collections counted", wrong_in), ("reports counted that are not in MongoDB", missing_db),
                  ("event reports with records on the day NOT counted", left_out)):
    print(f"{label}: {', '.join(xs) if xs else 'none'}")
    bad += bool(xs)
print(f"\n/api/stats total (shown as 'Events yesterday'): {stats['total']:,}  "
      f"{'matches' if stats['total'] == total_mongo else 'DIFFERS from'} MongoDB")
print(f"critical {stats['critical']:,} · source hosts {stats['unique_src_ip']:,} · reports {stats['unique_sources']} · "
      f"cross-report hosts {stats['multi_source_hosts']:,}")
if not bad and total_mongo == total_app == stats["total"] == 0:   # 0 = 0 compared nothing: not a pass
    print(f"SKIPPED: no records on {day} in MongoDB or on the platform, so nothing was compared")
    sys.exit(77)
sys.exit(1 if bad or stats["total"] != total_mongo else 0)
