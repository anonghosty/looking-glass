#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The daily read of the signed report feed as an installed service does it: the service, when it serves, starts
report_map's own loop (app.py), and that loop (ReportMap.loop, run here as it is, its waits made instant) reads the
feed from a local copy signed for this run with a throwaway key (ssh-keygen -t ed25519):
1. the service starts the loop when it serves, and the loop reads the feed (unless REPORT_MAP_FETCH=0);
2. round 1: a newer signed feed is taken; round 2, the same day: not read again (once a day, after 06:30 GMT);
3. the next day: a newer signed feed is taken again (its serial recorded);
4. the next day again: a newer feed with a bad signature, one signed by a key not in FEED_SIGNERS, and an older
   serial are refused: the map stays as it was and the administrators' bell rings with the reason;
5. nothing tried to reach another computer (every connection refused and counted; the feed answers locally).
A temporary installation folder; nothing real is read or written.
Run: .venv/bin/python tests/check_feed_daily_read.py"""
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
os.environ.pop("REPORT_MAP_FETCH", None)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


OUTSIDE = []
_real_connect = socket.socket.connect


def _local_only(self, addr, *a, **k):
    host = addr[0] if isinstance(addr, tuple) else addr
    if isinstance(host, str) and (host.startswith("127.") or host in ("::1", "localhost") or host.startswith("/")):
        return _real_connect(self, addr, *a, **k)
    OUTSIDE.append(str(addr))
    raise PermissionError("check_feed_daily_read: no outside connections")


socket.socket.connect = _local_only


def run(args, timeout=30):
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                         env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        return 124, "timed out"
    return p.returncode, out.decode("utf-8", "replace")


print("1. The service starts the report map's loop when it serves; the loop reads the feed")
src = open(os.path.join(HERE, "app.py"), encoding="utf-8").read()
ok("app.py starts ReportMap.loop in a thread when it serves (gunicorn or app.py run)",
   "if _SERVING:" in src and "target=REPORT_MAP.loop" in src.split("if _SERVING:", 2)[-1], "")
import report_map as rm  # noqa: E402
import system_alerts as SA  # noqa: E402
import inspect  # noqa: E402
ok("the loop reads the feed each round (update_feed), the shipped copy only with REPORT_MAP_FETCH=0",
   "self.update_feed()" in inspect.getsource(rm.ReportMap.loop) and "REPORT_MAP_FETCH" in inspect.getsource(rm.ReportMap.loop))

KEYGEN = "/usr/bin/ssh-keygen"
TMP = tempfile.mkdtemp(prefix="lg-feed-daily-")
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def newkey(name):
    p = os.path.join(TMP, "keys", name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    rc, out = run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", f"throwaway {name}", "-f", p])
    if rc:
        print(f"FAIL ssh-keygen could not make a throwaway key: {out}")
        sys.exit(1)
    rc, out = run([KEYGEN, "-l", "-f", p + ".pub"])
    return p, open(p + ".pub").read().strip(), out.split()[1]


def sign(body, key):
    d = tempfile.mkdtemp(dir=TMP)
    f = os.path.join(d, "report_feed.json")
    open(f, "wb").write(body)
    rc, out = run([KEYGEN, "-Y", "sign", "-q", "-n", "lg-report-feed", "-f", key, f])
    if rc:
        print(f"FAIL ssh-keygen could not sign: {out}")
        sys.exit(1)
    return open(f + ".sig", "rb").read()


N = rm.MIN_REPORTS + 5


def facts(prefix):
    return {f"sample_{i}": {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["ip", "port"],
                            "name": f"Sample {i}", "url": f"{rm.SS_BASE}sample-{i}/", "title": f"{prefix} report {i}",
                            "severity": "medium"} for i in range(N)}


def feed(serial, generated, prefix):
    return json.dumps({"format": rm.FEED_FORMAT, "schema_commit": hashlib.sha1(prefix.encode()).hexdigest(),
                       "built": stamp(generated), "text_included": False, "facts": facts(prefix), "pages": {},
                       "serial": serial, "generated": stamp(generated)}, sort_keys=True).encode()


KA, LINE_A, FP_A = newkey("feed_a")
KX, LINE_X, FP_X = newkey("other")
SHIPPED_GEN = NOW - timedelta(days=10)
SHIPPED = feed(5, SHIPPED_GEN, "Shipped")
LOCAL, ASKED = {}, []


def local_feed(url, headers=None, timeout=25, **kw):
    """The feed as a local copy answers it (the published address, its signature beside it)."""
    ASKED.append(url)
    v = LOCAL.get(url)
    if v is None:
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
    return v


def publish(body, sig):
    LOCAL.clear()
    LOCAL[rm.FEED_URL] = (200, body, {})
    LOCAL[rm.FEED_URL + ".sig"] = (200, sig, {})


rm._get = local_feed
rm.FEED_SIGNERS = ((LINE_A, FP_A),)
rm.FEED_SHA256 = hashlib.sha256(SHIPPED).hexdigest()
rm.SHIPPED_FEED_SERIAL = 5
rm.SHIPPED_FEED_GENERATED = stamp(SHIPPED_GEN)
base = os.path.join(TMP, "install")
os.makedirs(os.path.join(base, "data"))
os.makedirs(os.path.join(base, "reference"))
shutil.copy(os.path.join(HERE, "reference", "report_map_rules.json"), os.path.join(base, "reference", "report_map_rules.json"))
snap = {"status": {"schema_commit": "1" * 40}, "facts": facts("Snapshot"), "events": []}
snap["reports"] = rm.build(snap["facts"], {})
json.dump(snap, open(os.path.join(base, "reference", "report_map_snapshot.json"), "w"))
open(os.path.join(base, "data", "report_feed.json"), "wb").write(SHIPPED)
M = rm.ReportMap(base)


def title():
    return (M.entry("sample_7") or {}).get("title")


def bell():
    return [x for x in SA.Alerts(base, env={})._report_feed(time.time()) if x["key"].startswith("report-feed-refused")]


def next_day():
    """The next day's round: the last read moved back two days, as the clock would have moved on."""
    M._status(feed_checked=stamp(datetime.now(timezone.utc) - timedelta(days=2)))


class StopLoop(BaseException):
    pass


RESULTS = {}
G6 = feed(6, NOW - timedelta(hours=2), "Six")
G7 = feed(7, NOW - timedelta(hours=1), "Seven")
G8 = feed(8, NOW - timedelta(minutes=30), "Eight")
G4 = feed(4, NOW - timedelta(minutes=20), "Four")
STEPS = []


def after_round(i):
    """What happens between the loop's rounds (each step: note what the round did, set up the next one)."""
    if i == 1:
        RESULTS["r1"] = (title(), (M.get().get("status") or {}).get("feed_serial"), len(ASKED))
        RESULTS["asked_before_r2"] = len(ASKED)             # round 2, the same day: nothing set up
    elif i == 2:
        RESULTS["r2_asked"] = len(ASKED) - RESULTS["asked_before_r2"]
        next_day()
        publish(G7, sign(G7, KA))
    elif i == 3:
        RESULTS["r3"] = (title(), (M.get().get("status") or {}).get("feed_serial"))
        next_day()
        publish(G8, sign(G7, KA))                          # a signature over other bytes
    elif i == 4:
        RESULTS["bad_sig"] = (title(), str((M.get().get("status") or {}).get("feed_refused") or ""), bell())
        next_day()
        publish(G8, sign(G8, KX))                          # a key that is not in FEED_SIGNERS
    elif i == 5:
        RESULTS["other_key"] = (title(), str((M.get().get("status") or {}).get("feed_refused") or ""), bell())
        next_day()
        publish(G4, sign(G4, KA))                          # signed, but an older serial than the one in use
    elif i == 6:
        RESULTS["older"] = (title(), str((M.get().get("status") or {}).get("feed_refused") or ""))
        raise StopLoop()


class _Clock:
    """report_map's own clock module with the loop's waits made instant: each wait between rounds is one step."""
    def __init__(self, real):
        self.real, self.rounds, self.started = real, 0, False

    def __getattr__(self, name):
        return getattr(self.real, name)

    def sleep(self, s):
        if not self.started:                          # the wait before the first round (after a start)
            self.started = True
            return
        if s >= rm.ARRIVALS_EVERY:                    # the wait after a round
            self.rounds += 1
            after_round(self.rounds)


publish(G6, sign(G6, KA))
real_time = rm.time
rm.time = _Clock(real_time)
try:
    M.loop()
except StopLoop:
    pass
finally:
    rm.time = real_time

print("2-3. Once a day: a newer signed feed taken, not read again the same day, taken again the next day")
r1 = RESULTS.get("r1", (None, None, 0))
ok("round 1: the newer signed feed (serial 6) is taken by the loop", r1[0] == "Six report 7" and r1[1] == 6, r1)
ok("round 2, the same day: the feed is not read again", RESULTS.get("r2_asked") == 0, RESULTS.get("r2_asked"))
ok("the next day: the newer signed feed (serial 7) is taken", RESULTS.get("r3", (None, None)) == ("Seven report 7", 7), RESULTS.get("r3"))
print("4. Refused feeds leave the map as it was and ring the bell")
for k, label in (("bad_sig", "a signature over other bytes"), ("other_key", "a key not in FEED_SIGNERS")):
    t, why, b = RESULTS.get(k, (None, "", []))
    ok(f"{label}: refused, the map kept (serial 7's titles)", t == "Seven report 7" and bool(why), (t, why))
    ok(f"…{label}: the administrators' bell rings with the reason", bool(b) and why[:40] in b[0]["text"], b)
t, why = RESULTS.get("older", (None, ""))
ok("an older serial (4 after 7): refused, the map kept", t == "Seven report 7" and bool(why), (t, why))
print("5. No outside contact")
ok("nothing tried to reach another computer (the feed answered locally)", not OUTSIDE, OUTSIDE[:5])
ok("…and the feed and its signature were asked at the published address (answered by the local copy)",
   rm.FEED_URL in ASKED and rm.FEED_URL + rm.SIG_SUFFIX in ASKED, ASKED[-4:])

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} daily feed read checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
