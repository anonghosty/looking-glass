#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""svcwarm4 (2026-12-10): no request counts for minutes after a start. On live after the restart of 05:36:55 the first
visitors counted /api/intel/summary (155.7 s), /api/intel/leads (291.2 s) and /api/kb/services (137.3 s) themselves;
Caddy cuts an answer after 120 s. Checked here, on small stand-ins (no data, no database, nothing written):
1. the contract (being_worked.py): X-LG-Poll: 1 -> 202, Retry-After: 3, {"working": true, "what", "retry_after": 3}
   within 2 s, then the real answer once the background fill is done; without the header the old wait, at most the
   bound (LG_WORK_BOUND_S), then 503 with the same JSON; a quick count is answered as before; a failed fill is an
   error, not "being worked out" for ever; outside the service, and in the warm-up's own requests, counted at once;
2. the kept answers (response_cache): a second request for an answer being worked out gets "being worked out" within
   2 s (polling) or the bound, never a second count; a 202 or 503 is never kept;
3. the warm-up's order (warm_views.jobs): the heavy counts app.py passes in FIRST, then the answers asked for first
   (Intel summary and leads, the services definitions, the host patterns), then the services codes' counts over the
   days in memory (combowarm), then the views;
4. the warm-up starts when the start-up's day loads are done (warmup.wait_ready), not on a timer: not while the days
   change or a load runs; at READY_MAX_S at most;
5. the code check's first run waits for the first warm-up (code_integrity.after_warmup);
6. the Services card polls (static/js/kb-services.js): sends the header, handles 202, looks up its elements first.
Each with a NEGATIVE where it can fail: the old behaviour fails the row.
Run: .venv/bin/python tests/check_svcwarm4.py"""
import json
import os
import re
import sys
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ["LG_WORK_BOUND_S"] = "5"            # the bound, short for the check (90 in the service)
from flask import Flask, jsonify  # noqa: E402

import being_worked  # noqa: E402
import code_integrity  # noqa: E402
import index_refresh  # noqa: E402
import loader_gate  # noqa: E402
import response_cache  # noqa: E402
import warm_views  # noqa: E402
import warmup  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


class Index:
    """A stand-in for Intel gathered: a count of `secs` seconds behind index_refresh.Gate, kept like intel.py's."""

    def __init__(self, name, secs, fail=False):
        self.gate, self.secs, self.fail, self.kept, self.builds = index_refresh.Gate(name), secs, fail, None, 0
        self.gate.background = True

    def build(self, cached_only=False):
        if cached_only:
            return self.kept
        self.builds += 1
        time.sleep(self.secs)
        if self.fail:
            raise ValueError("a record no rule expected")
        self.kept = {"n": 42}
        return self.kept

    def index(self):
        return self.gate.serve("all", self.kept, None, self.build)


app = Flask("check_svcwarm4")
being_worked.install(app)
IDX = {"slow": Index("intel", 4), "quick": Index("quick", 0.3), "long": Index("long", 8), "bad": Index("bad", 2.5, True)}


IDX.update(two_a=Index("two_a", 8), two_b=Index("two_b", 8))


@app.route("/idx/<k>")
def idx(k):
    return jsonify(IDX[k].index())


@app.route("/two")
def two():
    """As /api/kb/services: two counts in one answer (the services definitions, then the sinkholes per report)."""
    try:
        IDX["two_a"].index()
    except being_worked.Working:
        pass
    return jsonify(IDX["two_b"].index())


def fills_done():
    """The background fills started so far are done (each holds the loader gate: the next one waits behind it)."""
    for th in threading.enumerate():
        if th.name.endswith("-all"):
            th.join(30)


def get(path, poll):
    c = app.test_client()
    t = time.perf_counter()
    r = c.get(path, headers={"X-LG-Poll": "1"} if poll else {})
    return r.status_code, r.headers, r.get_json(silent=True), time.perf_counter() - t


print("1. the contract")
st, hd, js, d = get("/idx/slow", True)
ok("polling, nothing counted yet: 202 within 2 s", st == 202 and d < 2.0, f"{st} in {d:.2f} s")
ok("Retry-After: 3 and the JSON", hd.get("Retry-After") == "3" and js == {"working": True, "what": "Intel gathered is being worked out", "retry_after": 3}, json.dumps(js))
ok("never kept by a browser or Caddy (Cache-Control: no-store)", "no-store" in (hd.get("Cache-Control") or ""))
polls, t0 = 1, time.perf_counter()
while st == 202 and time.perf_counter() - t0 < 30:
    time.sleep(float(hd.get("Retry-After") or 3))
    st, hd, js, _ = get("/idx/slow", True)
    polls += 1
ok("asked again after Retry-After: the real answer once the fill is done", st == 200 and js == {"n": 42}, f"{st} after {polls} asks, {time.perf_counter() - t0:.1f} s")
ok("one count only, in the background", IDX["slow"].builds == 1, f"{IDX['slow'].builds} counts")
st, _, js, d = get("/idx/quick", False)
ok("no header, a quick count: the answer as before", st == 200 and js == {"n": 42}, f"{st} in {d:.2f} s")
st, hd, js, d = get("/idx/long", False)
ok("no header, a count past the bound: 503 at the bound (5 s here, 90 s in the service), with the JSON",
   st == 503 and 4.5 < d < 7 and js and js.get("working") is True and hd.get("Retry-After") == "3", f"{st} in {d:.2f} s")
st, _, js, d = get("/two", False)
ok("NEGATIVE: two waits in one answer stay inside ONE bound (not 5 s each)", st == 503 and d < 6.5, f"{st} in {d:.2f} s")
os.environ.pop("LG_WORK_BOUND_S")
b_default = being_worked.bound_s()
os.environ["LG_WORK_BOUND_S"] = "500"
b_most = being_worked.bound_s()
os.environ["LG_WORK_BOUND_S"] = "5"
ok("NEGATIVE: the bound stays under Caddy's 120 s (90 by default, 110 at most, whatever .env says)",
   b_default == 90 and b_most == 110, f"{b_default}, {b_most}")
fills_done()
st, _, js, d = get("/idx/bad", True)
time.sleep(1.0)
st2, _, _, _ = get("/idx/bad", False)
ok("a failed fill: an error, not 'being worked out' for ever", st == 202 and st2 == 500, f"{st}, then {st2}")
plain = Index("plain", 0.2)
plain.gate.background = False
ok("outside the service (checks): counted at once", plain.index() == {"n": 42} and plain.builds == 1)
inline = Index("inline", 0.5)
with app.test_request_context("/x"), being_worked.count_here():
    got = inline.index()
ok("the warm-up's own request: counted in its thread (no fill, no bound)", got == {"n": 42} and inline.builds == 1)
fills_done()                                           # the fills are done before the next part

print("2. the kept answers (response_cache)")
response_cache.OVERRIDE.update(path=None, ttl=None)
os.environ["CACHE_TTL_S"] = "180"
served = index_refresh.SERVING
index_refresh.SERVING = True
app2 = Flask("check_svcwarm4_cache")
counts = {"n": 0}


@app2.route("/api/heavy")
def heavy():
    counts["n"] += 1
    time.sleep(4)
    return jsonify(done=True)


RC = response_cache.install(app2, ("heavy",))
res = {}
first = threading.Thread(target=lambda: res.update(first=app2.test_client().get("/api/heavy").status_code))
first.start()
time.sleep(0.5)
t = time.perf_counter()
r2 = app2.test_client().get("/api/heavy", headers={"X-LG-Poll": "1"})
d2 = time.perf_counter() - t
ok("a second request while it is worked out, polling: 202 within 2 s", r2.status_code == 202 and d2 < 2.0, f"{r2.status_code} in {d2:.2f} s")
first.join()
r3 = app2.test_client().get("/api/heavy", headers={"X-LG-Poll": "1"})
ok("then the kept answer; one count in all (never a second count)", res.get("first") == 200 and r3.status_code == 200 and counts["n"] == 1,
   f"first {res.get('first')}, then {r3.status_code}, {counts['n']} counts")
ok("a 202 is never kept (only the one 200 answer is)", [e[2] for e in RC.entries.values()] == [200] and r3.get_json() == {"done": True},
   str([e[2] for e in RC.entries.values()]))
index_refresh.SERVING = served

import services_kb  # noqa: E402

services_kb._LOCK.acquire()                            # as _stats holds it for a whole count
try:
    t = time.perf_counter()
    services_kb._kept(type("S", (), {"days": {}})())
    dk = time.perf_counter() - t
finally:
    services_kb._LOCK.release()
ok("the services definitions' kept figures are read without waiting for a count that holds the lock", dk < 0.1, f"{dk * 1000:.1f} ms")

print("3. the warm-up's order")
extra = [("Intel gathered", lambda: None), ("services definitions", lambda: None)]


class FakeMap:
    def bind(self, host):
        return self

    def match(self, path):
        return ("ep", {})


class FakeApp:
    url_map = FakeMap()


labels = [a for a, _ in warm_views.jobs(FakeApp(), extra)]
ok("the heavy counts first", labels[:2] == ["Intel gathered", "services definitions"], labels[0])
asked = [x for x in labels if x.startswith("first asked: ")]
need = {"/api/intel/summary", "/api/intel/leads", "/api/kb/services", "/api/intel/patterns"}
ok("then the answers asked for first: Intel summary and leads, the services definitions, the host patterns (not the bell: per person, 401 to the warm-up; tests/check_warm_jobs.py)",
   labels[2:2 + len(asked)] == asked and {x.split(": ")[1].split(" (")[0] for x in asked} == need, f"{len(asked)} jobs")


# combowarm (2026-12-10): the services counts over the days in memory (what a masked services code look-up is floored
# with) right after the answers asked for first, right before the views
def memory_job_row(lb):
    return lb[2 + len(asked):3 + len(asked)] == [warm_views.MEMORY_JOB] and warm_views.MEMORY_JOB == "services codes (days in memory)"


ok("then the services codes' counts over the days in memory (combowarm), right before the views", memory_job_row(labels), labels[2 + len(asked):4 + len(asked)])
ok("NEGATIVE: without that job the row fails", not memory_job_row([x for x in labels if x != warm_views.MEMORY_JOB]))
ok("then the views", all(x.startswith("first views: ") for x in labels[3 + len(asked):]) and len(labels) == 3 + len(asked) + 18)
ok("NEGATIVE: the old order (views first) fails the row", not labels[0].startswith("first views: "))
app3, hit = Flask("check_svcwarm4_late"), []
late = dict(warm_views.jobs(app3, []))                 # built before the route exists, as app.py does
app3.add_url_rule("/api/intel/patterns", "late_patterns", lambda: hit.append(1) or jsonify(ok=True))
late["first asked: /api/intel/patterns (researcher)"]()
late["first asked: /api/intel/leads (admin)"]()         # a route this app does not have: passed over, no error
ok("a route registered after the list was built is still warmed (live: /api/intel/patterns came later)", hit == [1], str(hit))

print("4. the warm-up starts when the start-up's day loads are done")


class Day:
    def __init__(self, n, serial=1):
        self.events, self.serial = [0] * n, serial


class Store:
    days = {}


clock = [0.0]
steps = {3: {"a": Day(5)}, 6: {"a": Day(5), "b": Day(7)}, 9: {"a": Day(5), "b": Day(7, 2)}}
busy_at = {14, 15}


def sleep(s):
    clock[0] += s
    Store.days = steps.get(int(clock[0]), Store.days)


real_busy = loader_gate.busy
loader_gate.busy = lambda quiet_s=2.0: int(clock[0]) in busy_at
st4 = {}
waited = warmup.wait_ready({"stores": lambda: [Store], "quiet_s": 12, "ready_max_s": 300}, st4, sleep=sleep, clock=lambda: clock[0])
ok("not while the days change or a load runs: ready 12 s after the last load", waited == 27.0 and not st4["ready_timed_out"], f"{waited} s")
Store.days, clock[0], steps = {}, 0.0, {}
st5 = {}
waited = warmup.wait_ready({"stores": lambda: [Store], "quiet_s": 12, "ready_max_s": 60}, st5, sleep=sleep, clock=lambda: clock[0])
ok("no days at all: READY_MAX_S at most, then on", waited == 60.0 and st5["ready_timed_out"], f"{waited} s")
loader_gate.busy = real_busy
src = open(os.path.join(HERE, "warmup.py"), encoding="utf-8").read()
ok("NEGATIVE: no fixed 20 s timer before the first warm-up", 'ctx.get("first_delay", 20)' not in src and "wait_ready(ctx, state)" in src)

print("5. the code check's first run waits for the first warm-up")
warmup.FIRST_DONE.clear()
t = time.perf_counter()
code_integrity.after_warmup(None, most=1.5)
d5 = time.perf_counter() - t
threading.Timer(0.5, warmup.FIRST_DONE.set).start()
t = time.perf_counter()
code_integrity.after_warmup(None, most=30)
d6 = time.perf_counter() - t
ok("waits for the warm-up's first round (no round: `most` at most)", 1.4 < d5 < 3 and 0.4 < d6 < 3.5, f"{d5:.1f} s, {d6:.1f} s")
ok("run_once sets FIRST_DONE", "FIRST_DONE.set()" in src)

print("6. the Services card polls")
js_src = open(os.path.join(HERE, "static", "js", "kb-services.js"), encoding="utf-8").read()
ok("sends X-LG-Poll: 1", re.search(r'fetch\("/api/kb/services", \{[^}]*headers: \{ "X-LG-Poll": "1" \}', js_src) is not None)
ok("on 202: says so in the card and asks again after retry_after", "r.status === 202" in js_src and "retry_after" in js_src and "setTimeout" in js_src)
body = js_src.split("function working(w) {", 1)[1].split("\n  }\n", 1)[0]
ok("looks up its elements before use", "if (card" in body and "if (stat)" in body)
# the lead's walk 12-10: "1 hosts / 3 records" on a services report row; the count words agree with the number. The
# negative: the old fixed plural is gone
ok("a report row says 1 host / 1 record, not '1 hosts'",
   'host${x.hosts === 1 ? "" : "s"}' in js_src and 'record${x.records === 1 ? "" : "s"}' in js_src
   and "`${fmt(x.hosts)} hosts`" not in js_src)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
