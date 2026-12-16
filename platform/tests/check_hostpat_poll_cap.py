#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""F1 (suitefix2): the answers hostpat.py keeps for the patterns page's "being worked out" polls are capped, per viewer
(HOSTPAT_POLL_PER_VIEWER, 32) and in all (HOSTPAT_POLL_TOTAL, 512), the oldest finished one dropped first.

On a made-up day in a temp folder (documentation addresses only, no live data, no database):
 1. the settings: the defaults, a value out of range held to its range, a bad value read as the default;
 2. poll_trim on its own: the cap per viewer, the cap in all, a finished job dropped before a running one, other
    viewers' jobs untouched by one viewer's cap;
 3. the route (/api/intel/patterns with X-LG-Poll: 1, caps 2 per viewer and 3 in all): the kept answers never pass
    either cap while two viewers ask many questions; a dropped answer asked again is made again and is the same answer
    the route gives without polling (still correct);
 4. NEGATIVE: the same asks with poll_trim taken out keep every answer (more than the caps): the check can fail;
 5. the data-access log (B08-1): a researcher's polled counts answer is not logged as a view of host data (the flag
    is set in the answer's thread, which has its own g under Flask 3), the body unchanged; an analyst's still is.
Run: tests/check_hostpat_poll_cap.py   (its own #! line: compiled files kept away from the code)
"""
import datetime
import json
import os
import shutil
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
for k in ("HOSTPAT_POLL_PER_VIEWER", "HOSTPAT_POLL_TOTAL"):
    os.environ.pop(k, None)
from flask import Flask, g, request  # noqa: E402
import hostpat  # noqa: E402
import hostpat_detect as hp  # noqa: E402

FAILS = []
N = [0]


def ok(label, cond, detail=""):
    N[0] += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{str(detail)[:300]}]"))
    if not cond:
        FAILS.append(label)


print("1. The settings")
ok("defaults: 32 per viewer, 512 in all", (hostpat.POLL_PER_VIEWER, hostpat.POLL_TOTAL) == (32, 512),
   (hostpat.POLL_PER_VIEWER, hostpat.POLL_TOTAL))
os.environ["HOSTPAT_POLL_X"] = "0"
ok("a value under the range is held to its lowest (1)", hostpat._env_int("HOSTPAT_POLL_X", 32, 1, 1000) == 1)
os.environ["HOSTPAT_POLL_X"] = "999999999"
ok("a value over the range is held to its highest", hostpat._env_int("HOSTPAT_POLL_X", 512, 1, 100000) == 100000)
os.environ["HOSTPAT_POLL_X"] = "many"
ok("a value that is not a number reads as the default", hostpat._env_int("HOSTPAT_POLL_X", 32, 1, 1000) == 32)
os.environ.pop("HOSTPAT_POLL_X")
cfg_env = open(os.path.join(ROOT, ".env.example"), encoding="utf-8").read()
ok(".env.example names both settings with their defaults",
   "#HOSTPAT_POLL_PER_VIEWER=32" in cfg_env and "#HOSTPAT_POLL_TOTAL=512" in cfg_env)

print("2. poll_trim on its own")


def job(done):
    e = threading.Event()
    if done:
        e.set()
    return {"done": e, "out": None}


def key(viewer, q):
    return ("/api/intel/patterns", q.encode(), viewer, "analyst", ("view",), ())


jobs = {}
for q in ("a", "b", "c"):
    hostpat.poll_trim(jobs, key("ann", q), per_viewer=2, total=100)
    jobs[key("ann", q)] = job(True)
ok("per viewer: three questions, cap 2: the two newest kept", [k[1] for k in jobs] == [b"b", b"c"], list(jobs))
jobs = {key("ann", "a"): job(False), key("ann", "b"): job(True)}
d = hostpat.poll_trim(jobs, key("ann", "c"), per_viewer=2, total=100)
ok("a finished answer is dropped before a running one (the older)", d == [key("ann", "b")] and key("ann", "a") in jobs, d)
jobs = {key("ann", "a"): job(True), key("bob", "a"): job(True), key("bob", "b"): job(True)}
d = hostpat.poll_trim(jobs, key("ann", "b"), per_viewer=2, total=100)
ok("one viewer's cap leaves the other viewers' answers alone", d == [] and len(jobs) == 3, d)
d = hostpat.poll_trim(jobs, key("cat", "a"), per_viewer=2, total=3)
ok("in all: cap 3 with 3 kept: the oldest dropped to make room", d == [key("ann", "a")] and len(jobs) == 2, d)
jobs = {key("ann", "a"): job(False), key("bob", "a"): job(False)}
d = hostpat.poll_trim(jobs, key("cat", "a"), per_viewer=2, total=2)
ok("every answer still running: the oldest is dropped (the cap holds)", d == [key("ann", "a")], d)

print("3. The route, caps 2 per viewer and 3 in all")
DAY = "2026-12-08"
T0 = int(datetime.datetime(2026, 12, 8, tzinfo=datetime.timezone.utc).timestamp())
tmp = tempfile.mkdtemp(prefix="lg-check-poll-cap-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    cfg = hp.config()
    day = hp.Day(DAY)
    n = 0
    for items, nets in ((["android.badbox2", "android.vo1d2"], {"64511": 7, "64512": 6}),):
        for asn, cnt in nets.items():
            for _j in range(cnt):
                n += 1
                ip = f"203.0.113.{n}"
                for name in items:
                    for r in range(3):
                        t = T0 + n * 41 + r * 900
                        day.add(ip, asn, "comms", "sinkhole_http",
                                {"timestamp": datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                                 "src_port": 40000 + r, "infection": name})
    res = hp.analyse(day, [], cfg)
    json.dump(res, open(os.path.join(data, "days", f"{DAY}.json"), "w"))
    store = {}
    hp.update_findings(store, res, cfg)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    json.dump({"made": 1, "day": DAY, "alarms": [], "counts": res["counts"]}, open(os.path.join(data, "status.json"), "w"))

    def make_app():
        app = Flask("check-hostpat-poll-cap")
        app.config["TESTING"] = True

        @app.before_request
        def _who():
            g.user = {"user": request.headers.get("X-Who", "ann"), "role": "analyst", "perms": {"view", "unmasked"}}
        hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda a: f"Net {a}"})
        return app, app.test_client(), app.extensions["lg_hostpat_poll_jobs"]

    def asks(c, jobs_):
        worst_all, worst_viewer, codes = 0, 0, set()
        for who in ("ann", "bob"):
            for q in range(1, 6):
                r = c.get(f"/api/intel/patterns?q={q}", headers={"X-LG-Poll": "1", "X-Who": who})
                codes.add(r.status_code)
                worst_all = max(worst_all, len(jobs_))
                worst_viewer = max(worst_viewer, max(sum(1 for k in jobs_ if k[2] == w) for w in ("ann", "bob")))
        return worst_all, worst_viewer, codes

    hostpat.POLL_PER_VIEWER, hostpat.POLL_TOTAL = 2, 3
    app, c, jobs = make_app()
    plain = c.get("/api/intel/patterns", headers={"X-Who": "ann"})
    pj = plain.get_json() or {}
    ok("the made-up day's answer is read (200, the day's counts in it)", plain.status_code == 200 and bool(pj) and "error" not in pj,
       (plain.status_code, sorted(pj)[:12]))
    worst_all, worst_viewer, codes = asks(c, jobs)
    ok(f"two viewers, five questions each: never more than 3 kept in all (most {worst_all}), 2 per viewer (most {worst_viewer})",
       worst_all <= 3 and worst_viewer <= 2 and codes == {200}, (worst_all, worst_viewer, codes))
    ok("ann's first question was dropped", key("ann", "q=1")[:3] not in {k[:3] for k in jobs})
    again = c.get("/api/intel/patterns?q=1", headers={"X-LG-Poll": "1", "X-Who": "ann"})
    ok("asked again it is made again: 200, the same answer as without polling (still correct)",
       again.status_code == 200 and again.get_json() == plain.get_json())

    print("4. Negative: poll_trim taken out")
    real = hostpat.poll_trim
    hostpat.poll_trim = lambda *a, **k: []
    try:
        app2, c2, jobs2 = make_app()
        worst_all2, worst_viewer2, _codes = asks(c2, jobs2)
    finally:
        hostpat.poll_trim = real
    ok(f"without it every answer is kept ({worst_all2} in all, {worst_viewer2} for one viewer): the check fails then",
       worst_all2 > 3 and worst_viewer2 > 2, (worst_all2, worst_viewer2))

    print("5. The data-access log of a polled answer (B08-1)")
    import data_access
    hostpat.POLL_PER_VIEWER, hostpat.POLL_TOTAL = 32, 512
    logged = []
    app3 = Flask("check-hostpat-poll-audit")
    app3.config["TESTING"] = True

    @app3.before_request
    def _who3():
        role = request.headers.get("X-Role", "researcher")
        g.user = {"user": request.headers.get("X-Who", "rita"), "role": role,
                  "perms": {"view", "definitions"} if role == "researcher" else {"view", "unmasked"}}
    hostpat.install(app3, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda a: f"Net {a}"})
    data_access.register(app3, lambda event, **kw: logged.append((event, kw.get("user"), kw.get("target"))),
                         lambda: (getattr(g, "user", None) or {}).get("user", ""), lambda ip: "h1")
    c3 = app3.test_client()
    r = c3.get("/api/intel/patterns", headers={"X-Who": "rita"})
    ok("a researcher's counts, not polled: 200 and not in the data-access log (as before)",
       r.status_code == 200 and (r.get_json() or {}).get("analyst") is False and logged == [], (r.status_code, logged))
    plain_r = r.get_json()
    r = c3.get("/api/intel/patterns", headers={"X-Who": "rosa", "X-LG-Poll": "1"})
    ok("a researcher's counts, polled (X-LG-Poll: 1, org-patterns.js): 200 and NOT in the data-access log",
       r.status_code == 200 and logged == [], (r.status_code, logged))
    ok("the polled answer is the same body as without polling (only the log changed)", r.get_json() == plain_r)
    r = c3.get("/api/intel/patterns", headers={"X-Who": "rosa", "X-LG-Poll": "1"})
    ok("the same researcher polls again (the kept answer): still not in the log", r.status_code == 200 and logged == [], logged)
    r = c3.get("/api/intel/patterns", headers={"X-Who": "ann", "X-Role": "analyst", "X-LG-Poll": "1"})
    ok("an analyst's polled answer (host-level) is still logged: one data_viewed line for ann",
       r.status_code == 200 and [(e, u) for e, u, _t in logged] == [("data_viewed", "ann")], logged)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{N[0] - len(FAILS)}/{N[0]} passed" + (f"; FAILED: {FAILS}" if FAILS else ""))
sys.exit(1 if FAILS else 0)
