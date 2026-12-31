#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Long-lived structures stay within their bounds, and a day without events is not loaded again while nothing changes.

Part 1, each structure fed far more distinct keys than its cap (small caps set in the environment before the modules
are read), through the module's own code, and its size checked against the cap:
  combos.CodeBook (codes given out, not recorded)   COMBO_HELD_MAX; a code let go comes back the same
  audit_chain.Chain (archives read)                 AUDIT_CACHE_ARCHIVES; every line still read
  request_limits (one semaphore per person)         only while a request of theirs works or waits
  recent_days.RecentDays (one lock per day)         only while a request loads or waits for that day
  cves.CveIntel (answers per source)                CVE_CACHE_MAX_ENTRIES
  geo.Geocoder (places)                             GEO_CACHE_MAX
  beacon_keep.SummaryStore (summaries held once)    2 x entries + 1000
  finding_watch.keep_result                         FINDING_WATCH_KEEP
  management.keep_sig (rows per report per day)     64, older than 10 minutes let go
  request_tracker (per account, Task monitor)       TASK_MONITOR_USERS_MAX; quiet accounts let go
  insider.count_in_window (per person limits)       people with no time in the last day let go
  app.DayStore / services.ServiceStore .changes     a day's arrivals go with the day
  loader_gate (days that did not load)              only those tried within the last hour (UNTRIED_S)
Part 2, a day without events: checked again with the same counts in MongoDB it keeps its copy (same serial, no thread
pool, no place file written); when MongoDB counts more rows it loads (a new serial). For both stores.
Part 3, the gate: every module-level dict, list, set, deque or Counter of the platform that is filled at run time with
keys that are not fixed is listed in BOUNDS with its bound (found by AST); a new one without a bound fails, and an entry
in BOUNDS that is no longer found fails too, so the list stays the code's.
Everything runs on made-up values in a temporary copy of the platform (lg_inproc.platform_copy); MongoDB is only read.
Run: .venv/bin/python tests/check_bounded_memory.py"""
import ast
import atexit
import os
import shutil
import sys
import tempfile
import threading
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-test-bounds")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
SMALL = {"COMBO_HELD_MAX": "100", "AUDIT_CACHE_ARCHIVES": "3", "CVE_CACHE_MAX_ENTRIES": "100", "GEO_CACHE_MAX": "100",
         "BEACON_KEEP_MAX": "50", "FINDING_WATCH_KEEP": "100", "TASK_MONITOR_USERS_MAX": "10"}
os.environ.update(SMALL)
TMP = tempfile.mkdtemp(prefix="lg-test-bounds-")
atexit.register(shutil.rmtree, TMP, True)        # registered first: runs last, after the stores' own flushes
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def part(label, fn):
    """One structure's check; a check that cannot run fails (never skipped)."""
    print(label, flush=True)
    try:
        fn()
    except Exception as exc:                         # noqa: BLE001
        ok(f"{label}: runs", False, f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- part 1
def t_combos():
    import combos
    import intel as I
    book = combos.CodeBook(os.path.join(TMP, "combo_codes.json"))
    book.loaded = True
    cap = int(SMALL["COMBO_HELD_MAX"])
    keys = [I.combo_key("infections", "examplebot", "event4_sinkhole", [f"tag:made-up-{i}"]) for i in range(cap * 10)]
    first = {k: book.assign("LG-C-", k) for k in keys}
    ok(f"codes given out but not recorded stay within {cap}", len(book.held) <= cap, f"{len(book.held)} held")
    ok("the index of combinations stays within the cap too", len(book.by_key or {}) <= cap + len(book.data),
       f"{len(book.by_key or {})}")
    again = all(book.assign("LG-C-", k) == first[k] for k in keys[:50])
    ok("a code let go is given again the same for the same combination", again)
    book.record("infections", "examplebot", "event4_sinkhole", [(f"tag:made-up-{cap * 20}",)])
    rec = I.combo_code("infections", "examplebot", "event4_sinkhole", [f"tag:made-up-{cap * 20}"])
    for k in keys:
        book.assign("LG-C-", k)
    ok("a recorded code is untouched by the cap", rec in book.data and book.assign("LG-C-", I.combo_key(
        "infections", "examplebot", "event4_sinkhole", [f"tag:made-up-{cap * 20}"])) == rec)


def t_audit():
    import gzip
    import audit_chain
    d = os.path.join(TMP, "audit")
    os.makedirs(os.path.join(d, "audit_archive"))
    for i in range(12):
        with gzip.open(os.path.join(d, "audit_archive", f"audit-2026-11-{i + 1:02d}T000000.log.gz"), "wt") as f:
            for j in range(5):
                f.write(f'{{"t": {i * 10 + j}, "event": "made_up", "user": "check"}}\n')
    ch = audit_chain.Chain(os.path.join(d, "audit.log"))
    n1 = len(ch.lines())
    n2 = len(ch.lines())
    cap = int(SMALL["AUDIT_CACHE_ARCHIVES"])
    ok(f"archives kept in memory stay within {cap}", len(ch._cache) <= cap, f"{len(ch._cache)} kept")
    ok("every line of every archive is still read, twice the same", n1 == n2 == 60, f"{n1}, {n2}")
    newest = sorted(os.path.basename(p) for p in ch._cache)
    ok("the newest archives are the ones kept", newest == [f"audit-2026-11-{i:02d}T000000.log.gz" for i in range(13 - cap, 13)],
       str(newest))


def _closure(fn, name):
    return fn.__closure__[fn.__code__.co_freevars.index(name)].cell_contents


def t_request_limits():
    from flask import Flask, request
    import request_limits
    app = Flask("lg-test-bounds")
    hold, inside = threading.Event(), threading.Event()

    @app.route("/heavy")
    def heavy():
        if request.headers.get("X-Hold"):
            inside.set()
            hold.wait(10)
        return "ok"
    request_limits.install(app, ["/heavy"], lambda: request.headers.get("X-Who"))
    fn = [f for f in app.before_request_funcs[None] if f.__name__ == "_heavy_in"][0]
    sems = _closure(fn, "sems")
    c = app.test_client()
    for i in range(500):
        c.get("/heavy", headers={"X-Who": f"lg-test-bounds-{i}"})
    ok("after 500 people, no semaphore is kept for anyone with nothing at work", len(sems) == 0, f"{len(sems)} kept")
    t = threading.Thread(target=lambda: app.test_client().get("/heavy", headers={"X-Who": "lg-test-bounds-hold", "X-Hold": "1"}))
    t.start()
    inside.wait(10)
    ok("the semaphore of a request at work is kept", "lg-test-bounds-hold" in sems)
    for i in range(50):
        c.get("/heavy", headers={"X-Who": f"lg-test-bounds-other-{i}"})
    ok("...while others come and go", "lg-test-bounds-hold" in sems and len(sems) == 1, f"{len(sems)}")
    hold.set()
    t.join(10)
    ok("...and let go when it is done", len(sems) == 0, f"{len(sems)}")


def t_recent_days():
    import recent_days
    rd = recent_days.RecentDays(keep=1, ttl=300)
    for i in range(500):
        rd.get(("comms", f"2026-01-{i}"), 1, lambda: object())
    ok("after 500 days asked, no lock is kept for a day nobody loads", len(rd.locks) == 0, f"{len(rd.locks)} kept")
    go, inside = threading.Event(), threading.Event()

    def slow():
        inside.set()
        go.wait(10)
        return object()
    t = threading.Thread(target=lambda: rd.get(("comms", "held"), 1, slow))
    t.start()
    inside.wait(10)
    ok("the lock of a day being loaded is kept", ("comms", "held") in rd.locks)
    go.set()
    t.join(10)
    ok("...and let go when it is loaded", len(rd.locks) == 0, f"{len(rd.locks)}")


def t_cves():
    import cves
    ci = cves.CveIntel(os.path.join(TMP, "cve_cache.json"))
    ci._get = lambda url, headers=None, timeout=30: {"data": []}       # no network: EPSS answers "not scored"
    ci.epss([f"CVE-2026-{10000 + i}" for i in range(1000)])
    cap = int(SMALL["CVE_CACHE_MAX_ENTRIES"])
    ok(f"EPSS answers kept stay within {cap}", len(ci.cache["epss"]) <= cap, f"{len(ci.cache['epss'])} kept")


def t_geo():
    import geo
    g = geo.Geocoder("made-up-token", os.path.join(TMP, "geocache.json"))
    g._query = lambda q, cc, types: [36.8, -1.3]                        # no network: every place found
    for i in range(1000):
        g.lookup("KE", "Made Up Region", f"Made Up Town {i}")
    cap = int(SMALL["GEO_CACHE_MAX"])
    ok(f"places kept stay within {cap}", len(g.cache) <= cap + 1, f"{len(g.cache)} kept")
    ok("a place still answers after the cap", g.lookup("KE", "Made Up Region", "Made Up Town 5") == [36.8, -1.3])


def t_beacon_keep():
    import beacon_keep
    st = beacon_keep.SummaryStore(os.path.join(TMP, "beacon_keep.json"), "made-up-version")
    for i in range(5000):
        st.put(f"http://c2.example/{i}", "c2.example", (("kind", f"made-up-{i}"),))
    ok("entries stay within BEACON_KEEP_MAX", len(st.data) <= 50, f"{len(st.data)}")
    ok("summaries held once stay within 2 x entries + 1000", len(st.shared) <= 2 * len(st.data) + 1000, f"{len(st.shared)}")
    ok("every entry still points at its one held summary", all(st.shared.get(v) is v for v in st.data.values()))


def t_finding_watch():
    import finding_watch
    cache = {}
    for i in range(1000):
        finding_watch.keep_result(cache, f"f{i}", {"key": None, "at": float(i), "result": {"state": "ready"}})
    cap = int(SMALL["FINDING_WATCH_KEEP"])
    ok(f"findings' results kept stay within {cap}", len(cache) <= cap, f"{len(cache)}")
    ok("the newest result is kept", "f999" in cache)


def t_management():
    import management
    book = {}
    for i in range(1000):
        management.keep_sig(book, f"comms|2026-01-01+{i}", {"made_up": i}, now=1_000_000.0 + i * 60)
    ok("a day's counts are kept for at most 64 days asked (10 minutes each)", len(book) <= 64, f"{len(book)}")


def t_request_tracker():
    from flask import Flask, g, request
    import request_tracker as RT
    app = Flask("lg-test-bounds-rt")
    RT.install_start(app)

    @app.before_request
    def _who():
        g.user = {"user": request.headers.get("X-Who"), "role": "analyst"}
    RT.install_tag(app)

    @app.route("/x")
    def x():
        return "ok"
    c = app.test_client()
    for i in range(200):
        c.get("/x", headers={"X-Who": f"lg-test-bounds-{i}"})
    cap = int(SMALL["TASK_MONITOR_USERS_MAX"])
    ok(f"accounts counted stay within {cap}", len(RT.DONE) <= cap and len(RT.META) <= cap, f"{len(RT.DONE)}, {len(RT.META)}")
    ok("the last account is counted", "lg-test-bounds-199" in RT.DONE)
    with RT._LOCK:
        RT.sweep(time.time() + RT.WINDOW_S + 5)
    ok("accounts with nothing in the window are let go", len(RT.DONE) == 0 and len(RT.META) == 0, f"{len(RT.DONE)}")


def t_insider():
    import insider
    book, t0 = {}, 1_000_000.0
    for i in range(1000):
        insider.count_in_window(book, f"lg-test-bounds-{i}|min", 10, 60, now=t0)
    insider.count_in_window(book, "lg-test-bounds-late|min", 10, 60, now=t0 + 86400 + 5)
    ok("people with no time in the last day are let go", len(book) == 1, f"{len(book)} kept")
    for _ in range(3):
        insider.count_in_window(book, "lg-test-bounds-late|min", 3, 60, now=t0 + 86400 + 6)
    ok("the limit itself still counts", insider.count_in_window(book, "lg-test-bounds-late|min", 3, 60, now=t0 + 86400 + 7))


for _label, _fn in (("combination codes (combos.CodeBook)", t_combos), ("audit archives (audit_chain.Chain)", t_audit),
                    ("heavy views per person (request_limits)", t_request_limits),
                    ("older days loaded (recent_days.RecentDays)", t_recent_days), ("CVE answers (cves.CveIntel)", t_cves),
                    ("places (geo.Geocoder)", t_geo), ("beacon answers (beacon_keep.SummaryStore)", t_beacon_keep),
                    ("findings over time (finding_watch)", t_finding_watch), ("Executive baseline counts (management)", t_management),
                    ("Task monitor accounts (request_tracker)", t_request_tracker), ("copy and trace limits (insider)", t_insider)):
    part(_label, _fn)


# ---------------------------------------------------------------- part 2 (and the stores' .changes)
def t_services_store():
    import services as SV
    from datetime import datetime, timedelta, timezone

    class Reg:
        def get(self):
            return []
    ss = SV.ServiceStore(None, Reg(), None, None)
    sig = [{}]
    ss.signature = lambda start: dict(sig[0])
    start = datetime(2026, 11, 20, tzinfo=timezone.utc)
    for i in range(100):                                       # arrivals of days that have left memory
        ss.changes[start - timedelta(days=10 + i)] = [{"source": "made_up", "rows": 1}]
    d0 = ss.get(start)
    ok("services: a day's arrivals go with the day (only days in memory keep them)",
       set(ss.changes) <= set(ss.days), f"{len(ss.changes)} kept")
    same = True
    for _ in range(5):
        d0.checked_at -= 120                                   # its minute is up
        same = same and ss.get(start) is d0
    ok("services: a day without records, the same counts: the same copy (same serial)", same and ss.days[start].serial == d0.serial)
    sig[0] = {"made_up_report": 5}
    d0.checked_at -= 120
    d1 = ss.get(start)
    ok("services: when MongoDB counts more rows, the day loads (a new serial)", d1.serial != d0.serial)


def t_app_store():
    import app as A
    from datetime import datetime, timedelta, timezone
    import counting_keys as ck
    ds = A.DayStore()
    sig = [{}]
    ds.signature = lambda start: dict(sig[0])
    ds._fetch_collection = lambda src, s, e: (ck.Rows([], dups=0, outside=0, undated=0), None)
    counts = {"pools": 0, "flush": 0}
    real_pool, real_flush = A.ThreadPoolExecutor, A.geocoder.flush
    real_reg, real_stamps = A.registry.get, A._STAMPS.of

    class Pool(real_pool):
        def __init__(self, *a, **k):
            counts["pools"] += 1
            super().__init__(*a, **k)
    A.ThreadPoolExecutor = Pool
    A.geocoder.flush = lambda: counts.__setitem__("flush", counts["flush"] + 1) or True
    A.registry.get = lambda: []                                # no report collection: nothing read from MongoDB
    A._STAMPS.of = lambda prefixes: None
    try:
        start = datetime(2026, 11, 20, tzinfo=timezone.utc)
        for i in range(100):
            ds.changes[start - timedelta(days=10 + i)] = [{"source": "made_up", "rows": 1}]
        d0 = ds.get(start)
        ok("communications: a day's arrivals go with the day", set(ds.changes) <= set(ds.days), f"{len(ds.changes)} kept")
        counts.update(pools=0, flush=0)
        same = True
        for _ in range(5):
            d0.checked_at -= 120
            same = same and ds.get(start) is d0
        ok("communications: a day without events, the same counts: the same copy (same serial)",
           same and ds.days[start].serial == d0.serial)
        ok("...no thread pool started and no place file written", counts["pools"] == 0 and counts["flush"] == 0, str(counts))
        sig[0] = {"event4_sinkhole": 5}
        d0.checked_at -= 120
        d1 = ds.get(start)
        ok("communications: when MongoDB counts more rows, the day loads (a new serial)", d1.serial != d0.serial)
    finally:
        A.ThreadPoolExecutor, A.geocoder.flush = real_pool, real_flush
        A.registry.get, A._STAMPS.of = real_reg, real_stamps


part("a day without events (services.ServiceStore)", t_services_store)
part("a day without events (app.DayStore)", t_app_store)


def t_geo_flush():
    import geo
    path = os.path.join(TMP, "geocache-flush.json")
    g = geo.Geocoder("made-up-token", path)
    g._query = lambda q, cc, types: [36.8, -1.3]
    g.lookup("KE", "Made Up Region", "Made Up Town A")
    ok("the first flush writes the places", g.flush() and os.path.exists(path))
    m = os.stat(path).st_mtime_ns
    os.utime(path, ns=(m - 10_000_000_000, m - 10_000_000_000))
    m = os.stat(path).st_mtime_ns
    g2 = geo.Geocoder("made-up-token", path)
    g2._query = g._query
    g2.lookup("KE", "Made Up Region", "Made Up Town A")             # a reload with places already known
    g2.flush()
    ok("a flush with no new place writes nothing", os.stat(path).st_mtime_ns == m)
    g2.lookup("KE", "Made Up Region", "Made Up Town B")
    g2.flush()
    import json as _json
    ok("a new place is written", os.stat(path).st_mtime_ns != m
       and "KE|MADE UP REGION|MADE UP TOWN B" in _json.load(open(path, encoding="utf-8")))


def t_lookup_seen():
    """POST /api/networks/lookup through the test client, one signed-in made-up account at a time; the look-up itself
    and the networks in the data are stubbed (no network, no database)."""
    import base64
    from collections import Counter
    import app as A
    import asn_lookup
    import auth
    from werkzeug.security import generate_password_hash
    AU = A.AUTH
    users, sessions = AU["users"], AU["sessions"]
    saved = (AU["audit"].add, sessions.path, users.path, A._networks_in_data_cached, asn_lookup.identify, asn_lookup.load)
    AU["audit"].add = lambda ev, **k: None
    sessions.path = os.path.join(TMP, "sessions.json")
    A._networks_in_data_cached = lambda: (Counter({"64500": 3}), {})
    asn_lookup.identify = lambda path, asns, meta: {"added": 0, "failed": 0}
    asn_lookup.load = lambda path: {"asns": {}}
    try:
        h = generate_password_hash(lg_inproc.PASSWORD)
        n = 150
        acc = {f"lg-test-bounds-{i}": {"hash": h, "role": "admin", "status": "active",
                                       "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="), "changed": 0, "created": 1,
                                       "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {i}"}} for i in range(n + 1)}
        import json as _json
        with open(os.path.join(TMP, "users.json"), "w") as fh:
            _json.dump({"users": acc}, fh)
        users.path, users.mtime = os.path.join(TMP, "users.json"), None
        A._LOOKUP_SEEN.clear()
        answered = 0
        for i in range(n):
            tok = sessions.create(f"lg-test-bounds-{i}", "127.0.0.1", "lg-test-bounds")
            c = A.app.test_client(); c.set_cookie("lg_session", tok)
            r = c.post("/api/networks/lookup", json={"asns": ["64500"]},
                       headers={"User-Agent": "lg-test-bounds", "X-CSRF-Token": sessions.s[auth._h(tok)]["csrf"]})
            answered += r.status_code == 200
        ok(f"{n} accounts looked a network up", answered == n, f"{answered} answered 200")
        for k in list(A._LOOKUP_SEEN):                         # a minute and more has passed for all of them
            A._LOOKUP_SEEN[k] = [t - 120 for t in A._LOOKUP_SEEN[k]]
        tok = sessions.create(f"lg-test-bounds-{n}", "127.0.0.1", "lg-test-bounds")
        c = A.app.test_client(); c.set_cookie("lg_session", tok)
        c.post("/api/networks/lookup", json={"asns": ["64500"]},
               headers={"User-Agent": "lg-test-bounds", "X-CSRF-Token": sessions.s[auth._h(tok)]["csrf"]})
        ok("people with no look-up in the last minute are let go (one look-up later)", len(A._LOOKUP_SEEN) == 1,
           f"{len(A._LOOKUP_SEEN)} kept")
    finally:
        (AU["audit"].add, sessions.path, users.path, A._networks_in_data_cached, asn_lookup.identify, asn_lookup.load) = saved
        users.mtime = None


part("place file written only with new places (geo.Geocoder.flush)", t_geo_flush)


def t_frozen_days():
    """loader_gate.py (n18): after each load what is in memory is set aside (gc.freeze). A dropped day must still be
    freed: made-up days of 30,000 rows each (rows that refer to their day: cycles, the worst case for a freeze),
    each loaded through the gate, then dropped; loader_gate.settle() takes them back once the set-aside count
    doubles. Measured on the test system with three real days: RSS 1113-1168 MB over 10 cycles (1353-1411 MB without)."""
    import gc
    import loader_gate

    class MadeUpDay:
        def __init__(self, n):
            self.rows = [{"i": i, "ip": f"192.0.2.{i % 250}"} for i in range(n)]
            for r in self.rows:
                r["day"] = self                      # a cycle: the row refers to its day

    import weakref
    was = dict(loader_gate._STATE)
    loader_gate._STATE["configured"] = True          # the settle after each load, as in the service
    loader_gate._STATE.pop("frozen_base", None)
    try:
        held, refs, alive = {}, [], []
        for k in range(12):
            with loader_gate.gate("made-up"):
                held[k] = MadeUpDay(30000)
                refs.append(weakref.ref(held[k]))
            for old in [x for x in held if x < k - 1]:     # two days kept, as DayStore keeps the days around today
                del held[old]
            alive.append(sum(1 for r in refs if r() is not None))
        full = loader_gate._STATE.get("full", 0)
        held.clear()
        gc.unfreeze()
        gc.collect()
        ok(f"12 load/drop cycles of days made of cycles: bounded, never more than 12 days in memory (2 kept; {alive}), "
           f"full clean-ups {full}", max(alive) <= 12 and full >= 1, (alive, full))
        ok("…and none left once let go", all(r() is None for r in refs))
        loader_gate._STATE.pop("frozen_base", None)
        for k in range(10):                               # days without cycles: freed at once, no full clean-up
            with loader_gate.gate("made-up"):
                held[k] = [{"i": i} for i in range(30000)]
            for old in [x for x in held if x < k - 1]:
                del held[old]
        ok("days without cycles (as the real ones: 552k set aside over 10 cycles on the test system): no full clean-up",
           loader_gate._STATE.get("full", 0) == full, loader_gate._STATE.get("full", 0) - full)
        held.clear()
    finally:
        gc.unfreeze()
        loader_gate._STATE.clear()
        loader_gate._STATE.update(was)


def t_failed_loads():
    """The database is away for 60 days, on a made-up clock: every half hour both stores try the days schedule_loop (app.py)
    asks for. The replay stands still, so its day and its neighbours stay the same; the day to come moves on each midnight."""
    import datetime as dt
    import types
    from unittest import mock
    import loader_gate
    base, clock = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc), {"t": 1_000_000.0}
    made_up = types.SimpleNamespace(**dict(vars(time), time=lambda: clock["t"], monotonic=lambda: clock["t"]))
    kept = {base + dt.timedelta(days=n) for n in (-1, 0, 1)}
    stores = ("network communications reports", "services reports")

    def outage(**limit):
        """(the most entries held at once, what the bell is told at the end)."""
        most, clock["t"] = 0, 1_000_000.0
        with mock.patch.object(loader_gate, "time", made_up), mock.patch.dict(loader_gate._FAILED, clear=True), \
                mock.patch.multiple(loader_gate, create=True, **limit):
            for n in range(60 * 48):
                for day in kept | {base + dt.timedelta(days=n // 48)}:
                    for what in stores:
                        loader_gate.load_failed(what, day, OSError("made up"))
                most = max(most, len(loader_gate._FAILED))
                clock["t"] += 1800
            return most, loader_gate.failed_loads()

    limit = {"UNTRIED_S": getattr(loader_gate, "UNTRIED_S", 3600)}
    most, told = outage(**limit)
    ok("60 days without the database: never more than 12 failed days held", most <= 12, most)
    ok("...the bell names exactly the days still tried", {(w, d) for w, d, *_ in told} == {(w, d) for w in stores for d in kept | {base + dt.timedelta(days=59)}},
       sorted({f"{d:%Y-%m-%d}" for _, d, *_ in told}))
    ok("...and each of them since its first failure, so a cleared alert does not come back for the same days",
       {since for _, d, since, _ in told if d in kept} == {1_000_000.0}, told)
    ok("NEGATIVE: a day that is never let go is caught", outage(UNTRIED_S=10 ** 9)[0] > 12)
    ok("NEGATIVE: a day let go between two tries is caught (its failure would begin again)",
       {since for _, d, since, _ in outage(UNTRIED_S=60)[1] if d in kept} != {1_000_000.0})


part("days set aside after a load are still freed when dropped (loader_gate.py)", t_frozen_days)
part("days that did not load, while the database is away (loader_gate._FAILED)", t_failed_loads)
part("network look-ups per person (app._LOOKUP_SEEN)", t_lookup_seen)


# ---------------------------------------------------------------- part 3: the gate
# module-level structures filled at run time with keys that are not fixed: file::name -> its bound
BOUNDS = {
    "app.py::_COUNTRY_BBOX": "one per country code in the country file (about 250 at most)",
    "app.py::_LOOKUP_SEEN": "people with a network look-up in the last minute (swept at each look-up)",
    "asn_lookup.py::_LOCK_WARNED": "at most 3 paths per process: the registry lock (asn_lookup.py "
                                   "REGISTRY_LOCK_PATH), the accounts' (auth.Users, data/users.json.lock) and data/connectors.json.lock (connectors.py:171/:175; every "
                                   "product Targets() is built on the fixed data/connectors.json: connectors.py:83, "
                                   ":341, connectors_worker.py:173); no part of the path comes from a request",
    "asn_prefixes.py::_CACHE": "one entry per kind (stored table, shipped copy, the listed AS numbers' ranges, added "
                               "ranges): a new table version or file replaces it (_put); cleared when a table is taken",
    "audit_portal.py::LABEL": "filled once at import, from fixed lists",
    "audit_portal.py::TAB_OF": "filled once at import, from fixed lists",
    "backup_gpg.py::TYPED": "one passphrase at most: added only while the list is empty, then replaced (open_copy); a program of its own for one backup, never in the service",
    "code_integrity.py::_SF": "one per platform folder (deploy/stale_files.py read once)",
    "comment_strip.py::_CACHE": "one per served JavaScript or CSS file while unchanged; at most CACHE_MAX_FILES files "
                                "and CACHE_MAX_BYTES bytes, the least recently used let go first (n10p)",
    "combo_pdf.py::_WATERMARKS": "cleared before each new picture: one entry",
    "offline_regions.py::_MAPS": "one per country map file (about 250 at most; an address's country, or one of _countries(), names it), "
                                 "replaced when the file changes",
    "loader_gate.py::_FAILED": "the days tried within the last hour (UNTRIED_S, swept at each failure), per store: the replay day, "
                               "the days beside it and the one to come (app.schedule_loop), 12 entries at most; no request can add "
                               "another day (app.parse_iso keeps it to the replay day and the day before)",
    "schedule.py::SKEWS": "the newest 50 browser clock differences (del SKEWS[:-50] after each append)",
    "combos_pattern.py::_CACHE": "one per code asked, for a minute; cleared past 500 entries (entry_cached)",
    "system_alerts.py::_DG_SAID": "one per data folder (its key is that folder's data guard report path, "
                                  "data_guard_items(): os.path.join(data_dir, DATA_GUARD_FILE)), the value replaced "
                                  "each time; popped on a good report",
    "system_alerts.py::_STATUS_CACHE": "one per data folder (its key is that folder's report_map.json path, "
                                       "_report_feed(): os.path.join(self.data, \"report_map.json\"), the only caller of "
                                       "_read_status), the value replaced when the file changes (n18c)",
    "index_refresh.py::GATES": "one per Gate made at start (a fixed number)",
    "infection_kb.py::_FLAGGED": "one per section (two)",
    "intel.py::COMMS_FIELDS": "extended once at import",
    "intel.py::INBOUND": "cleared before each fill: the inbound report names now",
    "pdf_refs.py::_DAY_LEVELS": "cleared past 4 entries",
    "pdf_refs.py::_SNAP": "one per snapshot file (one)",
    "notifications.py::_log_last": "one per failure reason logged (an exception's class name); at most "
                                   "LOG_REASONS_MAX (32), the oldest let go first (log_once, n18)",
    "people.py::_DEFAULT": "one per People made at start",
    "pipeline_link.py::_mods": "one per pipeline module name (an older copy of the name is removed)",
    "region_matches.py::_NAMES_CACHE": "one per country map file (about 250 at most)",
    "reports_not_loaded.py::_BUSY": "one per (platform folder, pipeline folder): one or two",
    "request_tracker.py::RUNNING": "the requests running now (each removed when it ends)",
    "request_tracker.py::DONE": "TASK_MONITOR_USERS_MAX accounts; quiet ones let go (sweep)",
    "request_tracker.py::META": "with DONE (sweep)",
    "services_api.py::_MASKED": "at most _MASKED_DAYS days",
    "slow_log.py::_MINUTES": "the last 60 minutes",
    "timezones.py::_ZONES": "one per time zone that exists (names from the fixed zone list or the stored setting); at "
                            "most _ZONES_MAX (1024) (n18)",
}
MUT = {"append", "add", "extend", "insert", "appendleft"}
CTORS = {"dict", "list", "set", "defaultdict", "deque", "OrderedDict", "Counter"}


def _const(node):
    return isinstance(node, ast.Constant)


def growing(path):
    """Module-level containers that take keys that are not fixed (a variable key, append/add/extend, setdefault with
    a variable key, update with a mapping or iterable), or a defaultdict read by key (which adds the key)."""
    tree = ast.parse(open(path, encoding="utf-8").read())
    made, ddict = {}, set()
    for node in tree.body:
        tg = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else \
            node.target if isinstance(node, ast.AnnAssign) else None
        v = getattr(node, "value", None)
        if not isinstance(tg, ast.Name) or v is None:
            continue
        fn = (getattr(v.func, "id", None) or getattr(v.func, "attr", None)) if isinstance(v, ast.Call) else None
        if isinstance(v, (ast.Dict, ast.List, ast.Set)) or fn in CTORS:
            made[tg.id] = node.lineno
            if fn == "defaultdict":
                ddict.add(tg.id)
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                and n.func.value.id in made:
            name, m = n.func.value.id, n.func.attr
            if m in MUT or (m == "setdefault" and n.args and not _const(n.args[0])) or (m == "update" and n.args):
                out.add(name)
        elif isinstance(n, (ast.Assign, ast.AugAssign)):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                for s in (t.elts if isinstance(t, ast.Tuple) else [t]):
                    if isinstance(s, ast.Subscript) and isinstance(s.value, ast.Name) and s.value.id in made \
                            and not _const(s.slice):
                        out.add(s.value.id)
        elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load) and isinstance(n.value, ast.Name) \
                and n.value.id in ddict:
            out.add(n.value.id)
    return out


print("the gate: module-level structures that grow at run time have a declared bound")
HERE = os.path.dirname(TESTS)
found = set()
for f in sorted(os.listdir(HERE)):
    if f.endswith(".py"):
        found |= {f"{f}::{n}" for n in growing(os.path.join(HERE, f))}
for k in sorted(found):
    ok(f"{k}: {BOUNDS[k]}" if k in BOUNDS else f"{k}: grows at run time and has no declared bound (add it to BOUNDS)",
       k in BOUNDS)
for k in sorted(set(BOUNDS) - found):
    ok(f"{k}: in BOUNDS but no longer found (remove it)", False)

print(f"\n{checks - len(fails)}/{checks} checks passed" + ("" if not fails else f"; FAILED: {len(fails)}"))
sys.exit(1 if fails else 0)
