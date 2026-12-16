# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Check the publicly accessible / vulnerable services platform against MongoDB for one day:
records per report (extracted_date on the day), total, hosts, and that demo mode hides IP addresses.

Usage: .venv/bin/python tests/verify_services.py [YYYY-MM-DD]   (default: the day the service replays). Read-only.
Exit code: 0 everything matches, 1 any mismatch or an address shown in demo mode (so tests/run_all_checks.sh reports
it), 77 skipped (no services data for the day yet, or none in the demo-mode window). Before 2026-11-11 it always
exited 0, and its demo check still expected the old x.161.x.34 masking; masked views now show "Host <reference>"
(host_label.py).
With a constituency set (in Settings or in .env: tests/_constituency.py) the platform shows only that part: the counts
against MongoDB are left to tests/verify_constituency.py, and the demo-mode check still runs (2026-12-15).
"""
import ipaddress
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
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from pymongo import MongoClient

import mongo_derive  # the one rule's row key (counting_keys.row_key)

load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))
# the counts below are for the whole country; with a constituency (in Settings or .env) they are
# tests/verify_constituency.py's, and only the demo-mode check runs here (B29-1)
import _constituency  # noqa: E402
SCOPE = _constituency.scope()
day = sys.argv[1] if len(sys.argv) > 1 else lgauth.replay_day(BASE)    # the day the service replays (lgauth.replay_day)
start = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
end = start + timedelta(days=1)
at = (start + timedelta(hours=12)).isoformat().replace("+00:00", "Z")
import db_target  # noqa: E402  (tests/db_target.py: MONGO_HOST/MONGO_PORT, never a default; live ports refused)
# with a constituency no record is read here: the demo-mode check runs with no database set (need=False; a live
# port set is still refused)
_DB = db_target.mongo(need=not SCOPE.restricted)
db = None
if not SCOPE.restricted:
    client = MongoClient(host=_DB[0], port=_DB[1],
                         username=os.environ.get("MONGO_USER"), password=os.environ.get("MONGO_PASSWORD"),
                         authSource=os.environ.get("MONGO_AUTH_SOURCE", "admin"), serverSelectionTimeoutMS=8000)
    db = client[os.environ["MONGO_DB"]]
get = lambda p: json.load(urllib.request.urlopen(f"{BASE}{p}", timeout=180))
once = mongo_derive.Once()      # a row in two files of one report day counted once (counting_keys.row_key)

facets = get(f"/api/svc/facets?at={at}")
# Just after 00:00 UTC "yesterday" is a day the platform does not replay yet (it waits for that day's reports and
# serves the day before): comparing would report every report as different. Skip, as tests/verify_stats.py does.
if facets.get("day") and facets["day"] != day:
    print(f"SKIPPED: the platform answers for {facets['day']}, not {day} (it moves on once {day}'s reports are in).")
    sys.exit(77)
app_rows = {r["name"]: r["rows"] for r in facets["reports"]}
nxt = end.strftime("%Y-%m-%d")
total_db, ips, bad = 0, set(), 0
for name in ([] if SCOPE.restricted else sorted(app_rows)):
    n = 0
    for d in db[name].find({"$or": [{"filename": {"$regex": "^" + re.escape(p)}} for p in (day, nxt)]},
                           {"extracted_date": 1, "ip": 1, "filename": 1, "line_hash": 1}):
        ed = d.get("extracted_date")
        if isinstance(ed, str):
            try:
                ed = datetime.fromisoformat(ed.replace("Z", "+00:00"))
            except ValueError:
                continue
        if not isinstance(ed, datetime):
            continue
        if ed.tzinfo is None:
            ed = ed.replace(tzinfo=timezone.utc)
        if start <= ed < end and once.first(name, d):
            n += 1
            ips.add(str(d.get("ip") or ""))
    total_db += n
    if n != app_rows[name]:
        bad += 1
        print(f"  MISMATCH {name}: MongoDB {n}, platform {app_rows[name]}")
stats = get(f"/api/svc/stats?at={at}")
if SCOPE.restricted:
    if not stats["total"]:
        print(f"SKIPPED: no services records for {day} yet")
        sys.exit(77)
    print(f"counts: not compared here, a constituency is set ({len(SCOPE.asns)} AS numbers, {len(SCOPE.nets)} address "
          f"ranges, from {SCOPE.data.get('source')}); tests/verify_constituency.py compares it with MongoDB")
    rec_ok = host_ok = True
else:
    if not total_db and not stats["total"]:
        print(f"SKIPPED: no services records for {day} yet")
        sys.exit(77)
    print(f"{day}: {len(app_rows)} reports, {sum(1 for v in app_rows.values() if v)} with data, mismatching reports: {bad}")
    rec_ok, host_ok = total_db == stats["total"], len(ips - {""}) == stats["hosts"]
    print(f"records: MongoDB {total_db:,} · platform {stats['total']:,} · {'match' if rec_ok else 'DIFFERENT'}")
    print(f"hosts:   MongoDB {len(ips - {''}):,} · platform {stats['hosts']:,} · {'match' if host_ok else 'DIFFERENT'}")
demo = get(f"/api/svc/events?from={start.isoformat().replace('+00:00', 'Z')}&to={(start + timedelta(minutes=30)).isoformat().replace('+00:00', 'Z')}&demo=1")


def shows_address(v):
    """A real address, whole or in part, where demo mode must show only an opaque label."""
    v = str(v or "")
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return bool(re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\bx\.\d{1,3}\.x\.\d{1,3}\b", v))


leak = [e for e in demo["events"] if shows_address(e.get("ip"))]
labels = sum(1 for e in demo["events"] if str(e.get("ip") or "").startswith("Host "))
print(f"demo mode: {len(demo['events'])} records checked, shown as host labels: {labels}, addresses shown: {len(leak)}")
problems = bad + (not rec_ok) + (not host_ok) + bool(leak) + (labels != len(demo["events"]))
if not demo["events"] and not problems:
    # 0 records in the demo window compared nothing: not a pass (a count difference above still fails)
    print(f"SKIPPED: no services records in the demo-mode window ({start:%H:%M} to {start + timedelta(minutes=30):%H:%M} "
          "UTC), so the demo-mode check compared nothing")
    sys.exit(77)
print("ALL MATCH" if not problems else f"{problems} PROBLEM(S)")
sys.exit(1 if problems else 0)
