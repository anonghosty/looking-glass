#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The administrators' bell and the attack stories of LG Activity (activity_bell.py), off until somebody switches it on.
1 the setting: off when it is not there or not understood, and then said; the same everywhere it is written (switched on the page: check_activity_switches.py)
2 off: no line. On: one line for one story, the same at the next reading, none again once it was cleared, a new one when it got worse
3 opening the page never rings; own monitoring and Shadowserver's scanners never do; what cannot be read changes nothing
4 many stories: a line each for the most urgent, one for the rest, which rings again for a story no line told of, at most once an hour;
  a start of the service, a damaged file, a clock that was set back
5 a system restored from a backup, which does not hold the cases: the page opens, and no story is said to have gone on after closing
6 who gets it: administrators alone
7 the thread: only in the process that serves, also while the alerts are off, one, goes on after an error and says it, ends with the server
8 what a round works out: a page is judged once and not again in the next reading, the page's counts are not made, and the stories are those
  of the full working-out; a route that came since: every page is judged again
In-process, on a temporary copy of the platform with made-up accounts and entries: no server, no database.
Run: .venv/bin/python -B tests/check_activity_bell.py"""
import json
import logging
import os
import random
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
from unittest import mock

from flask import Flask

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-activity-bell")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ.pop("ACTIVITY_BELL", None)
import app as A  # noqa: E402
import activity as C  # noqa: E402
import activity_bell as B  # noqa: E402
import activity_cases  # noqa: E402
import activity_groups  # noqa: E402
import activity_made_up as G  # noqa: E402
import auth  # noqa: E402
import config_page  # noqa: E402
import switches  # noqa: E402

checks, fails = 0, []
SETTING = "ACTIVITY_BELL"
T0 = int(time.time() // 3600) * 3600 - 7200
ONE, TWO = "192.0.2.10", "198.51.100.11"
SCANNER = str(next(n for n in C.visitor_memory.SCANNERS_FROM if n.version == 4)[1])
ADDRESS = re.compile(r"\d+\.\d+\.\d+\.\d+")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


class Seen:
    """A reader that already read."""

    def __init__(self, *ips):
        self.hold(0, *ips)

    def hold(self, later, *ips):
        self.got = {"state": "ok", "by": {ip: [C.Event(T0 + i, ip, "GET", "/.env", 404, None, None, "", "", "", "") for i in range(3)] for ip in ips},
                    "bad": 0, "older": False, "t": T0 + 3600 + later}

    def exists(self, path):
        return path == "/"

    def read(self):
        return self.got


class Audit:
    def records(self):
        return []

    def is_selftest(self, _r):
        return False

    def add(self, *_a, **_k):
        pass


STAGE = {}


def stories(events, _facts, now, **_more):
    """One story for each address there is, as activity_story.py tells one that needs a person."""
    out = []
    for ip in sorted({e.ip for e in events}):
        n = STAGE.get(ip, 1)
        out.append({"id": f"s-{ip.replace('.', '')}", "title": "Resource probing", "level": "low", "person": True, "why": [], "grouped_by": "", "first": T0, "last": now,
                    "ips": [ip], "more": 0, "networks": [], "got": {}, "steps": [], "steps_more": 0, "stage": n, "needs": ["in"], "signs": 1, "accounts": [], "going": True,
                    "gap": 0, "quiet_since": None, "locked": False, "news": "", "absorbed": [], "keys": [ip], "acted": T0 + n, "password": False})
    return out


def lines(user=None):
    """The story lines of the bell, for everybody or as this person still has them."""
    al = A.NOTIFS_ALERTS
    if user is None:
        return [x for x in al.current() if x["key"].startswith(B.KEY)]
    return [x for x in al.for_user(user, has_perm=lambda _p: True) if x["id"].startswith("sys:" + B.KEY)]


def setting():
    print("1. the setting")
    for v, want in ((None, False), ("", False), ("0", False), ("1", True), ("maybe", False), ("1   # x", False), ("true", False)):
        ok(f"{SETTING}={v!r}: {'on' if want else 'off'}", B.on({} if v is None else {SETTING: v}) is want)
    said = switches.problems(switches.PLATFORM, {SETTING: "maybe"})
    ok("a value that is not understood is said, without the value", len(said) == 1 and SETTING in said[0] and "counts as off" in said[0] and "maybe" not in said[0], said)
    with open(os.path.join(PLAT, ".env.example"), encoding="utf-8") as f:
        ok(".env.example leaves it unset, and the Configuration page says that it is off", re.findall(rf"^(#? ?){SETTING}=(.*)$", f.read(), re.M) == [("# ", "0")] and ["0"] == [d for k, _g, _l, d, _h in config_page.READ_ONLY if k == SETTING])


def rings(tmp):
    print("2. off and on")
    cases = activity_cases.Cases(tmp)
    seen = Seen(ONE)
    act = C.Activity(seen, {"audit": Audit(), "cases": cases})

    def round_(later, *ips):
        seen.hold(later, *ips)
        act.ring()
    act.ring()
    ok("off, and nothing can be kept of linked hosts: no line, and nothing is worked out", lines() == [] and not B.BELL.good and act.answer(C.parse({}))["abuse"]["bell"] is False)
    worked, counts, folder = [], [], tempfile.mkdtemp(dir=tmp)
    quiet = C.Activity(Seen(ONE), {"audit": Audit(), "cases": activity_cases.Cases(folder), "groups": activity_groups.Groups(folder, lambda: b"made-up", lambda: True)})
    with mock.patch.object(C.activity_story, "stories", lambda *a, **k: worked.append(1) or stories(*a, **k)):
        for later in (0, 60, C.HOUR - 1, C.HOUR):
            quiet.seen.hold(later, ONE)
            quiet.ring()
            counts.append(len(worked))
    ok("off, while linked hosts are kept: no line; the stories are worked out once an hour, for the cases and the groups", counts == [1, 1, 1, 2] and lines() == [] and not B.BELL.good, counts)
    os.environ[SETTING] = "maybe"
    act.ring()
    ok("a value that is not understood: no line", lines() == [] and not B.BELL.good and act.answer(C.parse({}))["abuse"]["bell"] is False)
    os.environ[SETTING] = "1"
    for _ in range(3):
        act.answer(C.parse({}))
        act.live(C.parse({}))
    ok("on: the page says so; opening it never rings", act.answer(C.parse({}))["abuse"]["bell"] is True and lines() == [] and not B.BELL.good)
    round_(60, ONE)
    first = lines()
    ok("one line for one story", len(first) == 1 and first[0]["link"] == f"/activity#story=s-{ONE.replace('.', '')}", first)
    ok("…without an address or an account", not ADDRESS.search(json.dumps(first)), first)
    round_(120, ONE)
    ok("the next reading: the same line, no second one, nothing in it changed", lines() == first, lines())
    ok("somebody clears it", A.NOTIFS_ALERTS.clear("made-up", ["sys:" + first[0]["key"]]) == 1 and lines("made-up") == [] and len(lines("another")) == 1)
    round_(180, ONE)
    ok("…it does not come back while the story is as it was", lines("made-up") == [], lines("made-up"))
    STAGE[ONE] = 2
    round_(240, ONE)
    ok("…it does when the story got worse, once", len(lines("made-up")) == 1 and len(lines()) == 1 and lines()[0]["key"] != first[0]["key"], lines())
    os.environ[SETTING] = "0"
    ok("switched off: gone", lines() == [])
    act.ring()
    os.environ[SETTING] = "1"
    ok("on again: no line of before, the next look makes them", lines() == [])
    act.ring()
    ok("...and they are there again", len(lines()) == 1, lines())
    print("3. what never rings")
    before = lines()
    for bad in ({**seen.got, "state": "closed", "by": {}, "t": T0 + 3900}, None):
        seen.got = bad
        act.ring()
        ok(f"a log that {'was not read yet' if bad is None else 'cannot be read'} changes nothing", lines() == before)
    whole, cases.read = cases.read, lambda: (_ for _ in ()).throw(activity_cases.Damaged())
    round_(360, ONE, TWO)
    ok("nor does a case file that cannot be read", lines() == before, lines())
    cases.read = whole
    round_(420, "127.0.0.1", SCANNER)
    ok("own monitoring and Shadowserver's scanners: no line", lines() == [], lines())
    print("4. many stories, and a start of the service")
    clock = [T0 + 10000.0]
    B.BELL.__init__(clock=lambda: clock[0])
    B.BELL.open(tmp)
    many = [f"203.0.113.{i}" for i in range(1, 10)]              # in this order the most urgent first
    turn = iter(range(480, 9000, 60))

    def mine(*ips, after=60):
        """The keys of the lines somebody has who cleared all before, once these stories are there."""
        clock[0] += after
        round_(next(turn), *ips)
        return [x["id"][4:] for x in lines("made-up")]

    def clear():
        A.NOTIFS_ALERTS.clear("made-up", ["sys:" + x["key"] for x in lines()])
    ok("five stories: a line for each, no other", len(mine(*many[:5])) == 5 and len(lines()) == 5, lines())
    clear()
    first = mine(*many[:6])
    ok("a sixth story after clearing: the shared line rings", len(first) == 1 and first[0].startswith(B.MORE) and lines()[-1]["title"] == "1 more attack story needs a decision", (first, lines()))
    clear()
    ok("a seventh and an eighth within the hour: silent for now", mine(*many[:7], after=600) == [] and mine(*many[:8], after=600) == [])
    ok("…who did not clear the line sees their number in it", lines()[-1]["title"] == "3 more attack stories need a decision", lines()[-1])
    ring = mine(*many[:8], after=B.HOUR - 1200)
    ok("…when the hour is over: one ring for both", len(ring) == 1 and ring != first and ring[0].startswith(B.MORE), ring)
    ok("…and the same line at the next reading", mine(*many[:8]) == ring)
    clear()
    ok("nothing new for hours: it stays quiet", mine(*many[:8], after=5 * B.HOUR) == [] and mine(*many[:8], after=5 * B.HOUR) == [])
    ok("one more after that: it rings at once", len(mine(*many)) == 1)
    clear()
    urgent = mine(TWO, *many, after=2 * B.HOUR)
    ok("a more urgent one takes a line of its own; the one it moves to the rest was told already and does not ring", len(urgent) == 1 and not urgent[0].startswith(B.MORE), urgent)
    clear()
    ok("…nor when it moves back", mine(*many, after=2 * B.HOUR) == [])
    with open(os.path.join(tmp, B.FILE), encoding="utf-8") as f:
        ok("the file holds no address", not ADDRESS.search(f.read()))

    def begin():
        B.BELL.__init__(clock=lambda: clock[0])                  # as after a start
        B.BELL.open(tmp)
    begin()
    ok("after a start nothing is said before the first look", lines() == [])
    A.NOTIFS_ALERTS.clear("made-up", ["sys:made-up"])
    ok("…and what was cleared before the start stays cleared", mine(*many, after=2 * B.HOUR) == [])
    begin()
    ok("…a story that came while the service stood still rings", len(mine(*many, "203.0.113.91")) == 1)
    clear()
    with open(os.path.join(tmp, B.FILE), "w") as f:
        f.write("{")
    begin()
    ok("a damaged file: once too often, not silent", len(mine(*many, "203.0.113.91", after=2 * B.HOUR)) == 1)
    clock[0] -= 9 * B.HOUR
    clear()
    ok("a clock that was set back does not silence it", len(mine(*many, "203.0.113.91", "203.0.113.92")) == 1)
    asked, looked, look = [], [], B.BELL.look
    act.seen.read, B.BELL.look = lambda *_a: asked.append(1) or act.seen.got, lambda *a: looked.append(1) or look(*a)
    mine(*many, after=2 * B.HOUR)
    ok("a round never has the log read: it uses the reading there is", looked == [1] and asked == [], (looked, asked))
    del act.seen.read, B.BELL.look


def restored(tmp):
    print("5. a system restored from a backup, which does not hold the cases (manage/backup.sh)")
    os.environ[SETTING] = "1"
    STAGE.clear()
    seen, case = Seen(ONE), f"s-{ONE.replace('.', '')}"

    def begin():
        """As after a start: the bell and the cases of this folder."""
        B.BELL.__init__()
        B.BELL.open(tmp)
        return C.Activity(seen, {"audit": Audit(), "cases": activity_cases.Cases(tmp)})

    def round_(act, later):
        seen.hold(later, ONE)
        act.ring()
        return [x["text"] for x in lines()]
    act = begin()
    round_(act, 60)
    act.ctx["cases"].decide(case, {"do": "close", "result": "harmless", "note": "made up"}, "made-up", T0 + 3700)
    ok("a case that is closed is closed on the page at once, in the same reading", [s["case"]["state"] for s in act.answer(C.parse({}))["stories"]] == ["closed"])
    ok("a closed case: no line", round_(act, 120) == [], lines())
    STAGE[ONE] = 2
    text = round_(act, 180)
    ok("with the file: the bell says that it went on after closing", len(text) == 1 and "continued after the case was closed" in text[0], text)
    os.remove(os.path.join(tmp, activity_cases.FILE))
    act = begin()
    page = act.answer(C.parse({}))
    ok("without the file: the page opens, the story is a new case, and no source is said to be missing", [s["case"]["state"] for s in page["stories"]] == ["new"]
       and [(s["ok"], s["said"]) for s in page["sources"] if s["name"] == "Cases"] == [(True, "")], page["sources"])
    text = round_(act, 240)
    ok("...the bell tells of it as a new one, never as one that went on after closing", len(text) == 1 and "continued" not in text[0], text)
    STAGE.clear()


class Heard(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def thread(tmp):
    print("7. the thread")

    def running():
        return [t for t in threading.enumerate() if t.name == "activity-bell"]

    def install(serving):
        """The real install() in an application of its own, as features.py calls it."""
        C.install(Flask("made-up"), {"visitors": Seen(ONE), "audit": Audit(), "data_dir": tmp, "public_demo": lambda: False, "serving": serving})
        return len(running())
    B.BELL.thread = None
    os.environ[SETTING] = "0"
    ok("not in the process that serves (a script, a check): none", install(False) == 0 and install(None) == 0)
    ok("serving: one, also while the alerts are off, for they can be switched on at any time", install(True) == 1)
    os.environ[SETTING] = "1"
    ok("asked for again: still one", install(True) == 1)
    env = dict(os.environ)
    four = types.SimpleNamespace(cfg=types.SimpleNamespace(workers=4), log=logging.getLogger("lg-check-made-up"))
    try:
        runpy.run_path(os.path.join(PLAT, "gunicorn.conf.py"))["on_starting"](four)
        refused = False
    except SystemExit:
        refused = True
    os.environ.clear()                                           # the file may set some
    os.environ.update(env)
    ok("one for the server: it does not start with more than one worker", refused)
    ok("…it does not hold the server up when that stops", all(t.daemon for t in running()))
    child = subprocess.run([sys.executable, "-B", "-c", "import activity_bell as B, sys; t = B.start(lambda: None, sys.argv[1], True); print(t.is_alive())", tmp], cwd=PLAT,
                           env={**os.environ, "PYTHONPATH": PLAT}, capture_output=True, text=True, timeout=30, check=False)
    ok("…a process with the thread running ends by itself", child.returncode == 0 and child.stdout.strip() == "True", (child.returncode, child.stdout, child.stderr[-300:]))
    done, waits, heard, log = [], [], Heard(), logging.getLogger("looking-glass")

    class Over(Exception):
        """The end of the made-up time."""

    def look():
        done.append(1)
        if len(done) == 2:
            raise OSError("made up")

    def sleep(s):
        if len(waits) == 4:
            raise Over
        waits.append(s)
    log.addHandler(heard)
    try:
        B.watch(look, sleep)
    except Over:
        pass
    finally:
        log.removeHandler(heard)
    ok("a round that fails is said once, and the next ones go on", len(done) == 4 and len([x for x in heard.lines if "could not be looked at" in x]) == 1, (done, heard.lines))
    ok("one round a minute", waits == [B.EVERY] * 4 == [60] * 4, waits)


def roles(tmp):
    print("6. who gets it")
    names, agent = lg_inproc.builtin_roles(auth), "lg-check-activity-bell"
    cl = lg_inproc.accounts(A, auth, tmp, f"lg-test-{random.randint(100000, 999999)}", agent, names)
    for role in [*names, "signed out"]:
        r = cl[role][0].get("/api/notifications", base_url="https://localhost", headers={"User-Agent": agent})
        text = r.get_data(as_text=True)
        if role == "admin":
            ok("admin: the lines", r.status_code == 200 and sum(x["id"].startswith("sys:" + B.KEY) for x in r.get_json()["items"]) == C.activity_story.RINGS + 1, text[:300])
        else:
            ok(f"{role}: none", (r.status_code == 200 or role == "signed out") and "Attack stor" not in text and "sys:" + B.KEY not in text, (r.status_code, text[:300]))


def growing():
    """Four readings of a made-up log, six hours apart: each lost its oldest lines and has new ones."""
    log = G.make()
    ends = [log.now - h * G.HOUR - 100 for h in (18, 12, 6, 0)]
    events = sorted([*log.events, *(G.Event(t - 1, TWO, "GET", f"/new-{i}", 404, 1, 1, "", "", "") for i, t in enumerate(ends))], key=lambda e: e.t)
    readings = []
    for end in ends:
        by = {}
        for e in events:
            if end - 6 * G.DAY < e.t <= end:
                by.setdefault(e.ip, []).append(e)
        readings.append({"state": "ok", "by": by, "bad": 0, "older": True, "t": end})
    return readings, [{"t": t, "event": "login" if fine else "login_failed", "user": who, "ip": ip} for t, ip, fine, who in log.facts["signins"]]


def rounds(tell):
    print("8. what a round works out")
    readings, records = growing()
    audit, told, judged, counted, stories_made = Audit(), [], [], [], []
    audit.records = lambda: records
    seen = types.SimpleNamespace(got=None, exists=G.exists)
    seen.read = lambda: seen.got
    ctx = {"audit": audit, "cases": types.SimpleNamespace(read=dict, update=lambda found, _now, _audit: told.append(found))}
    act, before, kind_of, add = C.Activity(seen, ctx), set(), C.kind_of, C.Tally.add
    os.environ[SETTING] = "1"
    with mock.patch.object(C, "kind_of", lambda e, exists: judged.append((e.path, e.status, e.reason)) or kind_of(e, exists)), \
            mock.patch.object(C.Tally, "add", lambda self, r: counted.append(1) or add(self, r)), \
            mock.patch.object(C.activity_story, "stories", lambda *a, **k: stories_made.append(1) or tell(*a, **k)):
        for n, seen.got in enumerate(readings, 1):
            asked = {(e.path, e.status, "" if e.status else e.path) for es in seen.got["by"].values() for e in es}
            judged.clear()
            act.ring()
            lines_held = sum(map(len, seen.got["by"].values()))
            ok(f"round {n}: {len(asked - before)} new things asked are judged, once each, of {lines_held} lines", sorted(judged) == sorted(asked - before) != [], len(judged))
            ok("…none of the page's counts is made", not counted, len(counted))
            whole = C.Activity(seen, ctx)._kept(seen.got, C.EVERYTHING._replace(asof=seen.got["t"] - .001))[1]["stories"]      # a moment before: the long way, by the page's counts
            ok("…its stories are those of the full working-out", len(told) == n and told[-1] == whole != [], (len(told), len(whole)))
            counted.clear()
            before = asked
        stories_made.clear()
        act.ring()
        page = act.answer(C.parse({}))
    ok("the page of the same reading has the stories the round found, not worked out again", not stories_made and len(told) == len(readings)
       and {s["id"] for s in page["stories"]} <= {s["id"] for s in told[-1]} and page["stories"] != [], len(stories_made))


def routes(tmp):
    """A route that comes after a reading was judged, as while the service still starts."""
    app = Flask("made-up")
    seen = C.visitors.install(app, {"has_perm": None, "csrf_ok": None, "audit": Audit(), "folder": tmp})["visitors"]
    act, real = [], C.Activity
    with mock.patch.object(C, "Activity", lambda *a: act.append(real(*a)) or act[-1]):
        C.install(app, {"visitors": seen, "audit": Audit(), "data_dir": tmp, "public_demo": lambda: False, "serving": False})

    def kinds(later):
        got = {"state": "ok", "by": {ONE: [G.Event(T0, ONE, "GET", "/late", 200, 1, 1, "", "", "")]}, "bad": 0, "older": False, "t": T0 + later}
        return [r.kind for r in act[0].base(got)["rows"]]
    first = kinds(1)
    app.add_url_rule("/late", "late", lambda: "")
    ok("a page whose route came later is a page from the next reading on", (first, kinds(2)) == (["missing"], ["page"]), first)


def main():
    tmp = tempfile.mkdtemp(prefix="lg-activity-bell-")
    tell, C.activity_story.stories = C.activity_story.stories, stories
    try:
        setting()
        rings(tmp)
        roles(tmp)
        restored(tempfile.mkdtemp(dir=tmp))
        thread(tmp)
        rounds(tell)
        routes(tmp)
    finally:
        C.activity_story.stories = tell
        shutil.rmtree(tmp, ignore_errors=True)


main()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
