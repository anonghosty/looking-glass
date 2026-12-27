#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The bell answers quickly while report days load (suitefix 2026-12-10). check_load_latency measured /api/notifications
at p99 297 ms of its 300 ms limit during the loads. Measured cause: one bell request (an administrator's) made about 85
blocking file calls (stat and open: the system alerts' ~40 sources read anew on every request, system_alerts.current()),
and each one gives the interpreter lock away and waits up to a switch interval to get it back from a loader thread:
2.5 ms idle, p50 171 ms beside one busy thread at Python's 5 ms (19 ms at 0.5 ms). Now, while a load runs
(loader_gate.busy()), the bell hands out the system alerts it read at most system_alerts.BUSY_REUSE_S ago; at any other
time it reads them anew, as before.
1. loader_gate.busy(): during a load, while one waits, for QUIET_S after; not otherwise.
2. Alerts.for_user (a throwaway folder): idle, every source read anew (a new alert shows at once); during a load, at
   most 8 blocking file calls and the earlier list; a cleared alert still disappears at once; after the load, read anew;
   a list older than BUSY_REUSE_S is read anew even during a load; an explicit time is always read anew.
3. Timing (in-process app, a temporary platform copy, no database): an administrator's GET /api/notifications beside a
   busy thread holding the gate, at the service's 1 ms switch interval: p99 of 60 requests under 20 ms, the median of
   5 runs (a timing row; measured: live's code p99 31-45 ms; with the fix 6-9 ms).
Run: .venv/bin/python tests/check_bell_during_loads.py"""
import atexit, builtins, json, os, shutil, sys, tempfile, threading, time
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import lg_inproc  # noqa: E402
lg_inproc.platform_copy("lg-bell-loads")       # before any platform module (check_test_names): a temporary copy, no data/
import loader_gate as LG  # noqa: E402
import system_alerts as SA  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)


def done():
    print(f"\n{checks - len(fails)}/{checks} bell-during-loads checks passed" + (f"; FAILED: {fails}" if fails else ""))
    _tmp_rm()
    _tmp_left()
    sys.stdout.flush()
    os._exit(1 if fails else 0)


class Count:
    """Blocking file calls (os.stat, os.lstat, os.open, open(), os.listdir, os.scandir) while on."""
    NAMES = ("stat", "lstat", "open", "listdir", "scandir")

    def __enter__(self):
        self.n, self.real, self.ropen = 0, {k: getattr(os, k) for k in self.NAMES}, builtins.open
        for k, f in self.real.items():
            setattr(os, k, self._wrap(f))
        builtins.open = self._wrap(self.ropen)
        return self

    def _wrap(self, f):
        def g(*a, **k):
            self.n += 1
            return f(*a, **k)
        return g

    def __exit__(self, *e):
        for k, f in self.real.items():
            setattr(os, k, f)
        builtins.open = self.ropen


class Load:
    """A made-up load: a thread holding the gate (as DayStore._load does), busy in pure Python until stop()."""
    def __init__(self, burn=False):
        self.stop_ev, self.in_ev, self.burn = threading.Event(), threading.Event(), burn

    def run(self):
        with LG.gate("lg-test-load"):
            self.in_ev.set()
            x = 0
            while not self.stop_ev.is_set():
                if self.burn:
                    for i in range(20000):
                        x += i * i
                else:
                    time.sleep(0.01)

    def __enter__(self):
        self.t = threading.Thread(target=self.run, daemon=True); self.t.start(); self.in_ev.wait(10)
        return self

    def __exit__(self, *e):
        self.stop_ev.set(); self.t.join(10)


HAS = hasattr(LG, "busy") and hasattr(SA, "BUSY_REUSE_S")
if not HAS:
    ok("loader_gate.busy() and system_alerts.BUSY_REUSE_S exist (the bell knows when days load)", False,
       (hasattr(LG, "busy"), hasattr(SA, "BUSY_REUSE_S")))
    print("  parts 1 and 2 need them; part 3, the timing, still runs")
if HAS:
    print("1. loader_gate.busy()")
    LG._STATE.pop("last_end", None)
    ok("idle (no load ever): not busy", LG.busy() is False)
    with Load():
        ok("while a load holds the gate: busy", LG.busy() is True)
    ok("right after it: busy (the gap before the next load)", LG.busy() is True)
    ok("QUIET_S after it: not busy", LG.busy(quiet_s=0.0) is False)
    LG._STATE["last_end"] = time.monotonic() - LG.QUIET_S - 1

    print("2. Alerts.for_user (a throwaway folder)")
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "data"))
        os.environ["PIPELINE_DIR"] = ""
        al = SA.Alerts(tmp, env={})
        rs = os.path.join(tmp, "data", "restarts.jsonl")

        def restart(t):
            with open(rs, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"t": t}) + "\n")

        def keys(items):
            return {i["id"] for i in items}

        al.for_user("lg-test-admin")
        with Count() as c:
            al.for_user("lg-test-admin")
        idle_calls = c.n
        ok("idle: every source read anew (>= 20 blocking file calls)", idle_calls >= 20, idle_calls)
        t1 = time.time() - 60
        restart(t1)
        ok("idle: a new alert shows at once", f"sys:restart:{t1}" in keys(al.for_user("lg-test-admin")))
        with Load():
            with Count() as c:
                during = al.for_user("lg-test-admin")
            ok("during a load: at most 8 blocking file calls", c.n <= 8, f"{c.n} (idle {idle_calls})")
            ok("...and the list read before the load", f"sys:restart:{t1}" in keys(during))
            al.clear("lg-test-admin", [f"sys:restart:{t1}"])
            ok("...a cleared alert disappears at once", f"sys:restart:{t1}" not in keys(al.for_user("lg-test-admin")))
            t2 = time.time() - 30
            restart(t2)
            ok("...a newer alert waits for the next read (at most BUSY_REUSE_S)", f"sys:restart:{t2}" not in keys(al.for_user("lg-test-admin")))
            ok("...an explicit time is always read anew", f"sys:restart:{t2}" in keys(al.for_user("lg-test-admin", now=time.time())))
            # the data guard's items depend on who asks: an administrator's read is never handed to the next person
            # (review 2026-12-15, B15-2). A stand-in data guard that answers by "who asks" (VIEWER).
            VIEWER = {"admin": True}
            al._data_guard = lambda now: ([{"key": "data-guard:x:1", "problem": True, "title": "HIGH", "text": "",
                                            "at": 0.0, "perms": ("settings",)}] if VIEWER["admin"] else [])
            al._last_current = None
            first = {a["key"] for a in al._bell_current()}
            VIEWER["admin"] = False
            reused = {a["key"] for a in al._bell_current()}
            VIEWER["admin"] = True
            again = {a["key"] for a in al._bell_current()}
            ok("...the data guard's item is never handed from one person's read to another's during a load",
               "data-guard:x:1" in first and "data-guard:x:1" not in reused and "data-guard:x:1" in again, (first, reused, again))
            del al._data_guard
            al._last_current = (time.monotonic() - SA.BUSY_REUSE_S - 1, al._last_current[1])
            ok(f"...a list older than BUSY_REUSE_S ({SA.BUSY_REUSE_S} s) is read anew", f"sys:restart:{t2}" in keys(al.for_user("lg-test-admin")))
            restart(time.time() - 10)
        LG._STATE["last_end"] = time.monotonic() - LG.QUIET_S - 1
        with Count() as c:
            after = al.for_user("lg-test-admin")
        ok("after the load: read anew (the newest alert shows)", c.n >= 20 and len([k for k in keys(after) if k.startswith("sys:restart:")]) == 1
           and "3 times" in " ".join(i["title"] for i in after), c.n)
        # the reuse is 0 s when no load runs (the lead's decision 1, suitefix2 12-10): a read right after another is
        # read anew, and a new alert written between two idle reads shows on the second
        ok("no load runs: not busy", LG.busy() is False)
        t0 = time.time() - 5
        restart(t0)
        with Count() as c:
            second = al.for_user("lg-test-admin")
        ok("no load: reuse 0 s (a read right after another reads anew, >= 20 blocking file calls, the new alert shows)",
           c.n >= 20 and f"sys:restart:{t0}" in keys(second), c.n)
        # planted negative: a bell that also reused while NO load runs (busy() forced true) hides such an alert, so the
        # row above can fail
        real_busy = LG.busy
        LG.busy = lambda *a, **k: True
        try:
            al.for_user("lg-test-admin")
            tn = time.time() - 2
            restart(tn)
            hidden = f"sys:restart:{tn}" not in keys(al.for_user("lg-test-admin"))
        finally:
            LG.busy = real_busy
        ok("planted: a bell that reuses while no load runs (busy() forced) hides a new alert (the row above can fail)", hidden)
        # a pipeline with its shared/ folder: the mail server's certificate is read once, whatever there is to say of it
        pipe = os.path.join(tmp, "pipeline")
        os.makedirs(os.path.join(pipe, "shared"))
        os.environ["PIPELINE_DIR"] = pipe
        day = lambda n: time.strftime("%Y-%m-%d", time.gmtime(time.time() + n * 86400))  # noqa: E731
        calls, said = {}, {}
        for what, left in (("far from its end", 80), ("near its end", 5)):
            with open(os.path.join(pipe, "shared", "mail_cert_state.json"), "w", encoding="utf-8") as fh:
                json.dump({"state": "good", "expires": day(left), "warn_from": day(left - 14), "seen": f"{day(0)}T00:00:00Z"}, fh)
            al.for_user("lg-test-admin")
            with Count() as c:
                items = al.for_user("lg-test-admin")
            calls[what], said[what] = c.n, any(i["id"].startswith("sys:mail-cert-ends:") for i in items)
        os.environ["PIPELINE_DIR"] = ""
        ok("idle, a pipeline beside it: the warning before the certificate's end costs no file call", len(set(calls.values())) == 1, calls)
        ok("...and it is said only near the end", said == {"far from its end": False, "near its end": True}, said)

print("3. Timing: an administrator's bell beside a busy load, at the service's 1 ms switch interval")
import app as A  # noqa: E402
import auth  # noqa: E402
acc = lg_inproc.accounts(A, auth, _tmp(tempfile.mkdtemp(prefix="lg-bell-loads-")), auth.CHECK_PREFIX + "bell-loads", "lg-check-bell-loads", ["admin"])
cl = acc["admin"][0]


def get():
    t0 = time.perf_counter()
    r = cl.get("/api/notifications", headers={"User-Agent": "lg-check-bell-loads"})
    return (time.perf_counter() - t0) * 1000, r.status_code


for _ in range(3):
    get()                                   # the bell before the load (as the poller's warm phase)
was = sys.getswitchinterval()
sys.setswitchinterval(0.001)
p99s, codes = [], set()
try:
    for _round in range(5):                # a timing row: the median of 5 runs (run_all_checks.sh TIMING_ROWS)
        with Load(burn=True):
            xs = [get() for _ in range(60)]
        codes |= {s for _, s in xs}
        ms = sorted(x for x, _ in xs)
        p99s.append(ms[min(len(ms) - 1, int(len(ms) * 0.99))])
        print(f"  /api/notifications beside a load, run {_round + 1}: n={len(ms)} p50={ms[len(ms) // 2]:.1f} p99={p99s[-1]:.1f} ms")
finally:
    sys.setswitchinterval(was)
p99 = sorted(p99s)[2]
ok("every answer 200", codes == {200}, sorted(codes))
ok("p99 under 20 ms beside a busy load, the median of 5 runs (check_load_latency's limit is 300 ms with many loaders)",
   p99 < 20, f"{p99:.1f} ms")
done()
