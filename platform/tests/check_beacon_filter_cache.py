#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A Beacon-filtered answer worked out while the day is not labelled yet is partial (the request decodes only within
its own budget); the cached answers of /api/stats, /api/geo, /api/replayed, and for masked viewers /api/facets,
/api/insight and /api/insight/drill, carry whether the day was labelled, so once beacon_stats.ready() turns True the
full answer is served, not the partial one kept; without a Beacon filter ready() is never asked. Made-up days in memory
(tests/madeup_days.py, check-ins from tests/beacon_samples.py, addresses from documentation ranges), no database.
Run: .venv/bin/python tests/check_beacon_filter_cache.py"""
import json
import os
import sys
import time
from unittest import mock
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-beacon-filter-cache")   # before the platform is imported: writes land in a copy
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import analytics_api as AN  # noqa: E402
import beacon_decode as B  # noqa: E402
import beacon_stats as BS  # noqa: E402
import madeup_days as MD  # noqa: E402
from beacon_samples import encode, line, made_up, rkey  # noqa: E402
from flask import g  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def decodable(o):
    for _ in range(50):
        u = line(encode(o, rkey()))
        if B.first(u):
            return u
    raise SystemExit("no decodable sample: the decoder changed")


N = 40
SRC = MD.comms_source("event4_madeup_beacon", "Made-up beacon report")
docs = [(SRC, {"src_ip": f"192.0.2.{10 + i}", "src_port": 40000 + i, "src_asn": "64500", "src_geo": "GH",
               "src_region": "Made-up Region", "src_city": f"Made-up City {i % 4}", "src_hostname": "",
               "dst_ip": "203.0.113.5", "dst_port": 80, "dst_asn": "64600", "dst_geo": "US", "dst_city": "",
               "http_host": "c2.example", "http_url": decodable(made_up(i)), "http_agent": "",
               "infection": "android.badbox2", "tag": "", "severity": "high", "protocol": "tcp"}) for i in range(N)]
MD.install(A, comms=docs)
day = A.store.get()
LABEL = B.first(day.events[0]["http_url"])["title"] + ", Windows"
with B._CACHE_LOCK:                            # nothing decoded so far is kept: the requests decode for themselves
    B._CACHE.clear()
    B._GAVE_UP.clear()
    B._SUMMARY.clear()
os.environ["BEACON_DECODE_REQUEST_BUDGET"] = "0.05"   # a request decodes ~3 of the 40 check-ins


def call(path):
    with A.app.test_request_context(path):
        g.user = {"user": "lg-test-made-up-analyst", "role": "analyst", "perms": {"view", "unmasked"}, "csrf": None,
                  "automation": True}
        ep = A.app.url_map.bind("localhost").match(path.split("?")[0])
        r = A.app.view_functions[ep[0]](**ep[1])
        return json.loads(r.get_data(as_text=True))


Q = "?beacon=" + quote(LABEL)
ROUTES = (("stats", "/api/stats" + Q, lambda o: o["total"]),
          ("geo", "/api/geo" + Q, lambda o: o),
          ("replayed", "/api/replayed" + Q, lambda o: o["total"]))

print("1. The day not labelled yet: each Beacon-filtered answer is partial (worked out within the request's budget)")
first = {}
with mock.patch.object(BS, "ready", return_value=False):
    for name, path, pick in ROUTES:
        first[name] = pick(call(path))
ok("the filtered totals count fewer than the 40 check-ins", first["stats"] < N and first["replayed"] < N,
   (first["stats"], first["replayed"]))

print("2. Once the day is labelled, the full answer is served, not the partial one kept")
BS.ready(day)
t0 = time.time()
while not BS.ready(day) and time.time() - t0 < 120:
    time.sleep(0.1)
ok("the day was labelled in the background", BS.ready(day))
with mock.patch.object(A.RCACHE, "get", lambda key, compute: compute()), \
        mock.patch.object(A.REPLAY_COUNTS.cache, "get", lambda key, compute: compute()):
    fresh = {name: pick(call(path)) for name, path, pick in ROUTES}     # worked out again, no cache
ok("worked out again on the labelled day: all 40", fresh["stats"] == N and fresh["replayed"] == N,
   (fresh["stats"], fresh["replayed"]))
for name, path, pick in ROUTES:
    got = pick(call(path))
    ok(f"/api/{name}: the answer after labelling is the full one (key changes with readiness)",
       got == fresh[name] and got != first[name], (got, first[name]) if name != "geo" else "")

print("3. Masked viewers (the Demo button): /api/facets, /api/insight and its drill list, a new day not labelled yet")
docs2 = [(SRC, dict(d, src_ip=f"192.0.2.{100 + i}", http_url=decodable(made_up(100 + i)))) for i, (_, d) in enumerate(docs)]
MD.install(A, comms=docs2)
day2 = A.store.get()
with B._CACHE_LOCK:
    B._CACHE.clear()
    B._GAVE_UP.clear()
    B._SUMMARY.clear()
SELV = quote("beacon=" + LABEL)
PER_REQUEST = ("as_of", "current_hour", "current_quarter")


def same(o):
    """An answer without what is worked out per request (the moment asked)."""
    return {k: v for k, v in o.items() if k not in PER_REQUEST} if isinstance(o, dict) else o


MASKED = (("facets", "/api/facets?demo=1&beacon=" + quote(LABEL), same),
          ("insight", f"/api/insight?demo=1&kind=filters&value={SELV}", same),
          ("drill", f"/api/insight/drill?demo=1&kind=filters&value={SELV}&metric=hosts", same))
first2 = {}
with mock.patch.object(BS, "ready", return_value=False):
    for name, path, pick in MASKED:
        first2[name] = pick(call(path))
BS.ready(day2)
t0 = time.time()
while not BS.ready(day2) and time.time() - t0 < 120:
    time.sleep(0.1)
ok("the new day was labelled in the background", BS.ready(day2))
with mock.patch.object(A.RCACHE, "get", lambda key, compute: compute()), \
        mock.patch.object(AN._VIEW, "get", lambda key, compute: compute()):
    fresh2 = {name: pick(call(path)) for name, path, pick in MASKED}
for name, path, pick in MASKED:
    got = pick(call(path))
    ok(f"masked /api/{name}: the answer after labelling is the full one, not the partial one kept",
       got == fresh2[name] and got != first2[name])

print("4. No Beacon filter: ready() is never asked (the keys and the work as before)")
spy = mock.Mock(wraps=BS.ready)
with mock.patch.object(BS, "ready", spy):
    for path in ("/api/stats", "/api/geo", "/api/replayed?source=event4_madeup_beacon",
                 "/api/facets?demo=1", "/api/insight?demo=1&kind=source&value=event4_madeup_beacon",
                 "/api/insight/drill?demo=1&kind=source&value=event4_madeup_beacon&metric=hosts"):
        spy.reset_mock()
        call(path)
        ok(f"{path.split('?')[0]} without a Beacon filter{' (masked)' if 'demo=1' in path else ''}: ready() not asked",
           spy.call_count == 0, spy.call_count)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
