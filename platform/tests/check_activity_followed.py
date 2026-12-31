#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, "Followed within seconds" (activity_followed.py): one host was sent to the sign-in page, another one opened it. On made-up logs.
1 when it is said, from the side of each of the two
2 when it is not: who followed by itself, several that fit, another or a common signature, a third host with it, who is left in peace, a browser
3 what the log has to hold: a day before, half an hour after, no hole, few hosts; a flood of lines and its cost, counted in steps
4 nothing else reads it: stories, traces, cases, the groups' file, the bell, profiles, their score, both CSV files, the locks and the door's list stay the same
Each row that holds a rule is tried on code with that rule broken (planted). In-process, on a temporary copy of the platform: no server, no
database, no real log. Who may read it: check_activity_profile.py; the page's words: check_activity_profile_page.py.
Run: .venv/bin/python -B tests/check_activity_followed.py"""
import ast
import json
import os
import re
import shutil
import sys
import tempfile
import types
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-activity-followed")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app  # noqa: E402,F401   (the modules as the service has them)
import activity as C  # noqa: E402
import activity_cases  # noqa: E402
import activity_followed as F  # noqa: E402
import activity_groups as K  # noqa: E402
import activity_made_up as G  # noqa: E402
import activity_patterns as P  # noqa: E402
import activity_story as S  # noqa: E402
import visitor_memory as M  # noqa: E402

checks, fails = 0, []
MINUTE, HOUR, DAY = 60, 3600, 86400
NOW = G.NOW
AT = NOW - 2 * HOUR                              # when the sign-in page was opened
ONE, TWO, THIRD, EARLY, SOMEBODY = "192.0.2.8", "198.51.100.9", "203.0.113.30", "203.0.113.90", "203.0.113.40"
ONCE = "203.0.113.50"                            # asks once for a file that holds passwords
AGENT, OTHER, TLS = "made-up-agent/1", "made-up-agent/2", "made-up-tls 772"
OLD_BROWSER = "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0 Safari/537.36"
LIST = ("/.git/config", "/.aws/credentials", "/server-status", "/console/login.do", "/v2/_catalog", "/backup.sql", "/old/site.zip")      # four of them files of other systems: in this order a pattern
NOTHING = (None, None)
tmp = tempfile.mkdtemp(prefix="lg-activity-followed-")
M.public = lambda ip: ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:"))      # the addresses of examples stand for public ones here: no other is ever locked


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def held(label, test, target, name, value, broken):
    """A row, and the same row on code that is broken in this one place: there it must be red."""
    good, info = test()
    ok(label, good, info)
    with mock.patch.object(target, name, value):
        red, info = test()
    ok(f"…planted: {broken}: found", not red, info)


class Audit:
    def __init__(self, records=()):
        self.rows = list(records)

    def records(self):
        return self.rows

    def is_selftest(self, _r):
        return False

    def add(self, *_a, **_k):
        """Nothing is recorded here."""


class Seen:
    """A reader that already read."""

    def __init__(self, events, unread=()):
        by = {}
        for e in sorted(events, key=lambda x: x.t):
            by.setdefault(e.ip, []).append(e)
        self.got = {"state": "ok", "by": by, "bad": 0, "older": False, "unread": list(unread), "t": NOW}

    exists = staticmethod(G.exists)

    def read(self):
        return self.got


def line(ip, t, path="/", status=302, ua=AGENT, tls=TLS, came="alone"):
    return C.Event(t, ip, "GET", path, status, 5, 100, ua, tls, "", "", came)


def sent(ip=ONE, before=3.0, **more):
    return line(ip, AT - before, **more)


def opened(ip=TWO, after=0.0, **more):
    return line(ip, AT + after, P.SIGN_IN, 200, **more)


def quiet(*lines, reach=DAY + 60):
    """These lines, in a log that begins so long before."""
    return [line(EARLY, AT - reach, ua=OTHER), *lines]


def pair(*more, one=ONE, two=TWO):
    return quiet(sent(one), opened(two), *more)


def act(events, signins=(), unread=(), spared=None, where=None, restarts=(), tried=()):
    """spared: {host: why visitor_memory.py leaves it alone}, tried: the failed sign-ins."""
    by = {k: {"state": "watch", "until": 0, "why": [], "spared": why} for k, why in (spared or {}).items()}
    records = [{"t": t, "event": what, "user": "lg-test-anna", "ip": ip} for what, rows in (("login", signins), ("login_failed", tried)) for t, ip in rows]
    ctx = {"audit": Audit(records), "restarts": lambda: list(restarts),
           "memory": types.SimpleNamespace(read=lambda: {"by": by}, locked=lambda _r, _now: False)}
    if where:
        ctx.update(cases=activity_cases.Cases(where), groups=K.Groups(where, lambda: b"made-up-secret", lambda: True))
    return C.Activity(Seen(events, unread), ctx)


def ask(a, **choice):
    return a.answer(C.parse(choice))


def told(events, one=ONE, two=TWO, asof=NOW, **more):
    """What the windows of the two hosts say."""
    a = act(events, **more)
    return tuple(ask(a, host=ip, asof=asof)["host"]["followed"] for ip in (one, two))


def both(after=3, one=ONE, two=TWO):
    return {"ip": two, "after": after, "first": True}, {"ip": one, "after": after, "first": False}


def said(events, after=3, **more):
    x = told(events, **more)
    return x == both(after), x


def unsaid(*logs, **more):
    """No window says it in any of these logs. On broken code one is enough to be found."""
    x = [told(events, **more) for events in logs]
    return all(y == NOTHING for y in x), x


# ---- 1
def pairs():
    print("1. when it is said")
    real = F._pairs
    held("one host was sent to the sign-in page, another one opened it 3 seconds later: each window names the other, and says which one it is", lambda: said(pair()),
         F, "_pairs", lambda log, host: [] if host == TWO else real(log, host), "the one that opened it is not asked")
    ok("any other host's window says nothing", ask(act(pair()), host=EARLY)["host"]["followed"] is None and ask(act(pair()), host="203.0.113.99")["host"]["followed"] is None)
    ok("no host chosen: it is nowhere in the answer", "host" not in (o := ask(act(pair()))) and not any("followed" in h for h in o["hosts"]))
    six = "2001:db8:5::/64"
    x = told(quiet(sent("2001:db8:5::7"), opened()), one=six)
    ok("an IPv6 address is told as its network, as everywhere on the page", x == both(one=six), x)
    for before in (1, 5):
        ok(f"{before} s between the two: said", *said(quiet(sent(before=before), opened()), before))
    held("6 s: not said", lambda: unsaid(quiet(sent(before=6), opened())), F, "SOON", 60, "a minute is near enough")
    held("half a second: not said, that is no answer to where it was sent", lambda: unsaid(quiet(sent(before=.5), opened())), F, "SOONEST", 0, "at once is good")
    ok("the sign-in page before the redirect: not said", *unsaid(quiet(sent(), opened(after=-5))))
    for what, e in (("a page of the API, refused", sent(status=401)), ("a page that is there", sent(status=200))):
        ok(f"the first one was not sent there ({what}): not said", *unsaid(quiet(e, opened())))
    for path in (P.SIGN_IN, "/%6cogin"):
        held(f"the redirect of {path} itself, which leads to the sign-up: not said", lambda path=path: unsaid(quiet(sent(path=path), opened())), F, "_at_sign_in", only_the_second, "every redirect leads to the sign-in page")
    ok("the second one asked for another page, or the sign-in page was not given: not said", *unsaid(quiet(sent(), line(TWO, AT, "/", 200)), quiet(sent(), line(TWO, AT, P.SIGN_IN, 429))))


# ---- 2
def only_the_second(e, real=F._at_sign_in):
    """Broken: where the first host was at the sign-in page is not seen."""
    return e.ip != ONE and real(e)


def others():
    print("2. when it is not said")
    def by_itself():
        return unsaid(pair(line(ONE, AT - 1, P.SIGN_IN, 200)))
    ok("the first one followed by itself: not said", *by_itself())
    with mock.patch.object(F, "CLEAR", 0), mock.patch.object(F, "_at_sign_in", only_the_second):      # two rules hold it
        red, info = by_itself()
    ok("…planted: neither its own next request nor its visit to the sign-in page is looked at: found", not red, info)
    never = {"target": F, "name": "_at_sign_in", "value": only_the_second}
    for when, after in (("31 minutes later", 31 * MINUTE), ("5 hours earlier", -5 * HOUR)):
        held(f"the first one opened the sign-in page itself, {when}: not said, it would not be true", lambda after=after: unsaid(pair(opened(ONE, after))), **never, broken="only the half hour around is looked at")
    for what, more in (("was slowed down or locked there (429)", {"status": 429}), ("was there while it was out of order (503)", {"status": 503}), ("was sent on from there to the sign-up", {"status": 302}),
                       ("asked for its head alone", {"status": 200, "method": "HEAD"}), ("sent something to it", {"status": 401, "method": "POST"}),
                       ("wrote its address with a percent sign", {"status": 200, "path": "/%6cogin"}), ("wrote its address with two slashes", {"status": 200, "path": "//login"}),
                       ("wrote its address with the server's name", {"status": 200, "path": "https://lg.example.org/login"})):
        there = line(ONE, AT + HOUR)._replace(**{"path": P.SIGN_IN, **more})
        held(f"the first one {what}, an hour later: not said, in doubt", lambda there=there: unsaid(pair(there)), **never, broken="that is no visit")
    ok("…it asked for another page an hour later, also one whose address ends like that: said", *said(pair(line(ONE, AT + HOUR), line(ONE, AT + 2 * HOUR - 60, "/made-up/login"))))
    real = F._pairs
    for what, more in (("two hosts opened it", opened(THIRD, 1, ua=OTHER)), ("two hosts were sent there", sent(THIRD, 2, ua=OTHER))):
        held(f"{what}: not said, whatever the signature of the other one", lambda more=more: unsaid(pair(more)), F, "_pairs", lambda log, host: real(log, host)[:1], "the first that fits is taken")
    again = [line(ONE, AT - 5 * HOUR), line(THIRD, AT - 5 * HOUR + 2, P.SIGN_IN, 200, ua=OTHER)]
    held("the first one was followed twice, by two hosts: not said", lambda: unsaid(pair(*again)), F, "_pairs", lambda log, host: real(log, host)[-1:], "the last that fits is taken")
    print("   the signature")

    def alike(_e):
        return "made up", "alike"

    def nothing_is_one(b, first, then, signed, real=F._fit):
        return real(b, *(r._replace(e=r.e._replace(tls=r.e.tls or "none")) for r in (first, then)), signed)
    held("another client signature, in one half or the other: not said", lambda: unsaid(quiet(sent(), opened(ua=OTHER)), quiet(sent(), opened(tls="made-up-tls 771"))), F, "_signature", alike, "nobody compares them")
    held("no signature on either side: not said", lambda: unsaid(quiet(sent(tls=""), opened(tls=""))), F, "_fit", nothing_is_one, "nothing is equal to nothing")
    known = line(SOMEBODY, AT - 5 * HOUR)
    held("the signature of a host somebody signed in from: not said", lambda: unsaid(pair(known), signins=[(AT - 4 * HOUR, SOMEBODY)]), C.Activity, "_signed", staticmethod(lambda _b, _asof: frozenset()), "who signed in is not looked at")
    ok("…the same host without a sign-in: said", *said(pair(known)))
    crowd = [line(f"192.0.2.{100 + i}", AT - 5 * HOUR - 60 * i) for i in range(S.MANY_USE - 1)]
    held(f"a signature of {S.MANY_USE + 1} hosts, a common tool: not said", lambda: unsaid(pair(*crowd)), F, "MANY_USE", 10 * S.MANY_USE, "no limit on how many")
    ok(f"…of {S.MANY_USE}: said", *said(pair(*crowd[1:])))
    for what, t in (("before", AT - 20 * MINUTE), ("after", AT + 20 * MINUTE)):
        held(f"a third host with it 20 minutes {what}: not said", lambda t=t: unsaid(pair(line(THIRD, t))), F, "CLEAR", 0, "a third one is not looked at")
    ok("…31 minutes before or after: said", said(pair(line(THIRD, AT - 31 * MINUTE)))[0] and said(pair(line(THIRD, AT + 31 * MINUTE)))[0])
    print("   who is left in peace")
    for what, ip in (("the one that was sent", ONE), ("the one that opened", TWO)):
        for when, t in (("29 days before", NOW - 29 * DAY), ("afterwards", NOW - HOUR)):
            held(f"somebody signed in from {what}, {when}: not said", lambda ip=ip, t=t: unsaid(pair(), signins=[(t, ip)]), C.Activity, "_signed", staticmethod(lambda _b, _asof: frozenset()), "who signed in is not spared")
        for why in ("exception: made up", "a scanner of Shadowserver"):
            held(f"{what} is spared ({why.split(':')[0]}): not said", lambda ip=ip, why=why: unsaid(pair(), spared={ip: why}), F, "_fit", lambda *_a: True, "nobody is spared")
    for one, two in (("127.0.0.1", TWO), (ONE, "127.0.0.1")):
        held(f"this server itself as the {'first' if two == TWO else 'second'}: not said", lambda one=one, two=two: unsaid(pair(one=one, two=two), one=one, two=two), F, "_fit", lambda *_a: True, "this server is a visitor")
    print("   a browser")
    for what, more in (("a browser that was led here", {"came": "led"}), ("an old browser, which does not say so", {"ua": OLD_BROWSER}), ("a line without Caddy's word", {"came": ""})):
        for half, log in (("first", quiet(sent(**more), opened(ua=more.get("ua", AGENT)))), ("second", quiet(sent(ua=more.get("ua", AGENT)), opened(**more)))):
            held(f"{what}, the {half}: not said", lambda log=log: unsaid(log), M, "alone", lambda _e: True, "a browser is a program")
    print("   more than one request")
    read = F._read

    def last_alone(b, asof):
        log = read(b, asof)
        log.of[TWO] = log.of[TWO][-1:]
        return log
    held("the second one had asked for something 5 hours earlier: not said", lambda: unsaid(pair(line(TWO, AT - 5 * HOUR, "/", 404))), F, "_read", last_alone, "its other lines are not counted")
    ok("…or asks again later: not said any more", *unsaid(pair(line(TWO, AT + HOUR))))
    for what, t in (("before", AT - 20 * MINUTE), ("after", AT + 20 * MINUTE)):
        held(f"the first one asked for something 20 minutes {what}: not said", lambda t=t: unsaid(pair(line(ONE, t, "/", 404))), F, "CLEAR", 0, "its other lines are not looked at")
    ok("…31 minutes before or after: said", said(pair(line(ONE, AT - 31 * MINUTE, "/", 404)))[0] and said(pair(line(ONE, AT + 31 * MINUTE, "/", 404)))[0])


# ---- 3
class Counted(list):
    """A list that counts what is taken out of it, also out of a part of it."""

    def __init__(self, rows, steps=None):
        super().__init__(rows)
        self.steps = [0] if steps is None else steps             # one count for the list and all its parts

    def __getitem__(self, i):
        got = super().__getitem__(i)
        self.steps[0] += len(got) if isinstance(i, slice) else 1
        return Counted(got, self.steps) if isinstance(i, slice) else got

    def __iter__(self):
        for x in super().__iter__():
            self.steps[0] += 1
            yield x


def holds():
    print("3. what the log has to hold")
    whole = {"target": F, "name": "_whole", "value": lambda *_a: True}
    held("the log begins less than a day before: not said, for the hosts of that day cannot be counted", lambda: unsaid(quiet(sent(), opened(), reach=DAY - 60)), **whole, broken="what it has is enough")
    held("the log begins less than 30 minutes before the first one: not said", lambda: unsaid(quiet(sent(), opened(), reach=20 * MINUTE)), **whole, broken="what it has is enough")
    refused = C.Event(AT - 3 * DAY, EARLY, "", "", 0, None, None, "", "", "", "EOF", "alone")
    read = F._read
    held("only failed connections reach back a day, the requests do not: not said", lambda: unsaid([refused, *quiet(sent(), opened(), reach=6 * HOUR)]), F, "_read", lambda b, asof: read(b, asof)._replace(began=b["ts"][0]), "any line will do")
    held("a part of that day could not be read: not said", lambda: unsaid(pair(), unread=[(AT - 5 * HOUR, AT - 4 * HOUR)]), **whole, broken="a hole is no matter")
    ok("…of the day before it: said; and a restart of Looking Glass is no hole", said(pair(line(EARLY, AT - 3 * DAY, ua=OTHER)), unread=[(AT - 2 * DAY, AT - 2 * DAY + 60)])[0] and said(pair(), restarts=[AT - 5 * HOUR])[0])
    held("looked at 29 minutes after it: not said yet, for a third one could still come", lambda: unsaid(pair(), asof=AT + 29 * MINUTE), **whole, broken="it is said at once")
    ok("…30 minutes after it: said", *said(pair(), asof=AT + 30 * MINUTE))
    held("looked at 31 minutes after it, and the first one opened the sign-in page after that moment: said, a later line does not count", lambda: said(pair(opened(ONE, HOUR)), asof=AT + 31 * MINUTE), F, "_read", lambda b, _asof: read(b, NOW), "the log is not cut at that moment")
    print("   how many hosts")
    many = [line(f"2001:db8:{i + 1:x}::1", AT - 20 * HOUR + 30 * i, "/", 200, ua=OTHER) for i in range(998)]
    ok("the limit is a line of the code: 1,000 hosts in the day before", F.BUSY == 1000, F.BUSY)
    ok("999 hosts, the two among them: said", *said(pair(*many[1:])))
    held("1,000 hosts: not said", lambda: unsaid(pair(*many)), F, "BUSY", 10 ** 9, "a busy server is like a quiet one")
    ok("…when they came more than a day before: said", *said(pair(*(e._replace(t=e.t - 2 * DAY) for e in many))))


def flood():
    print("   a flood of lines")
    lots = 50000

    def cost(events, *hosts):
        """({host: what is said}, the most steps of one of them, all lines)."""
        a = act(events)
        b, out, most = a.base(a.seen.got), {}, 0
        for ip in hosts:
            rows = Counted(b["rows"])
            out[ip] = F.followed({**b, "rows": rows}, NOW, ip, frozenset())
            most = max(most, rows.steps[0])
        return out, most, len(b["rows"])
    day = [line(THIRD, AT - 20 * HOUR + i, "/", 200, ua=OTHER) for i in range(lots)]
    out, most, n = cost(pair(*day), ONE, TWO, THIRD)
    ok(f"{lots:,} lines of one host on that day: still said, no more than three times the lines and 900 steps", (out[ONE], out[TWO]) == both() and out[THIRD] is None and 2 * n < most <= 3 * n + 900, (out, most, n))
    wave = [line(THIRD, AT - 3 + 3 * i / lots, "/", 200, ua=OTHER) for i in range(lots)]

    def bounded():
        out, most, n = cost(pair(*wave), ONE, TWO, THIRD)
        return not any(out.values()) and most <= 3 * n + 900, (out, most, n)
    held(f"{lots:,} lines between the two: not said, and no more steps", bounded, F, "NEAR", 10 ** 9, "all of them are read")


# ---- 4
LAST = {}                                        # the LG Activity that is asked now, for the planted readers


def clue():
    a = LAST["it"]
    return F.followed(a.base(a.seen.got), NOW, ONE, frozenset()) is not None


def everything(events, tried=()):
    """All that LG Activity and the locks make of these lines, but for the one sentence."""
    where = tempfile.mkdtemp(dir=tmp)
    a = LAST["it"] = act(events, where=where, tried=tried)
    page, stories = ask(a), a._whole(a.seen.got)[0]
    hosts = [ask(a, host=ip)["host"] for ip in (ONE, TWO)]
    memory = M.Memory(tempfile.mkdtemp(dir=tmp), G.exists, lambda _since: set(), lambda _ip: False, lambda: True)
    memory.learn(events, NOW, NOW)
    files = {"the door's list": []}
    if os.path.exists(memory.locks):
        with open(memory.locks, encoding="ascii") as f:
            files["the door's list"] = f.read().splitlines()
    for name in (activity_cases.FILE, K.FILE):
        path = os.path.join(where, name)
        if os.path.exists(path):
            with open(path, "rb") as f:
                files[name] = f.read()
    return {"page": page, "stories and traces": stories, "hosts": [{k: v for k, v in h.items() if k != "followed"} for h in hosts], "bell": S.bell(stories, a.ctx["cases"].read()), **files,
            "profiles and score": [a.profile(C.parse({"host": ip})) for ip in (ONE, TWO, THIRD)], "csv": a.csv(C.parse({})), "csv of the patterns": a.patterns_csv(C.parse({})), "locks": memory.read()["by"]}, [h["followed"] for h in hosts]


def locked(o):
    """[(the host, its lock)] in everything()'s memory."""
    return [(k, r) for k, r in sorted(o["locks"].items()) if M.Memory.locked(r, NOW)]


def groups(o):
    return json.loads(o.get(K.FILE, '{"groups": {}}'))["groups"]


def nowhere():
    print("4. nothing else reads it")
    attack = [line(ip, AT - 9 * HOUR + n * 3 * HOUR + 3 * i, p, ua=OTHER) for n, ip in enumerate((THIRD, SOMEBODY)) for i, p in enumerate(LIST)]
    attack.append(line(ONCE, AT - HOUR, LIST[0], ua=OTHER))
    events = pair(*attack)
    tried = [(AT - 8 * HOUR + 60 * i, ip) for i, ip in enumerate((THIRD, SOMEBODY, "203.0.113.41", "203.0.113.42"))]      # one account from four places: that rings

    def same():
        """(whether all is the same with the sentence and without, what is not, all of it with the sentence)."""
        with mock.patch.object(F, "followed", lambda *_a: None):
            without, silent = everything(events, tried)
        there, spoken = everything(events, tried)
        apart = [k for k in there.keys() | without.keys() if there.get(k) != without.get(k)]
        return not apart and spoken == list(both()) and silent == [None, None], (apart, spoken, silent), there
    good, info, there = same()
    ok("stories, traces, cases, the groups' file, the bell, profiles and score, both CSV files, the locks and the door's list: the same with the sentence and without", good, info)
    page, held_now = there["page"], locked(there)
    for what, has in (("a story whose hosts are linked", any(s["link"] for s in page["stories"])), ("a trace", any(s["trace"] for s in there["stories and traces"])), ("a host with a link", any(h["link"] for h in page["hosts"])),
                      ("a case", activity_cases.FILE in there), ("a group that is kept", groups(there)), ("a line for the bell", there["bell"]), ("a score above 0", there["profiles and score"][-1][0]["score"]["score"] > 0),
                      ("lines for the CSV", there["csv"][1] > 0), ("a pattern", there["csv of the patterns"][1] > 0), ("a lock for good", any(r["state"] == "good" for _k, r in held_now)),
                      ("a lock for a time", any(r["state"] == "time" and r["until"] > NOW for _k, r in held_now)),
                      ("each lock in the door's list", held_now and there["the door's list"] == [f"{k} {int(r['until'])}" for k, r in held_now])):
        ok(f"…on a log that has {what}", bool(has), {k: str(v)[:80] for k, v in there.items()})

    def told_too(real, change):
        return lambda *a, **k: change(real(*a, **k)) if clue() else real(*a, **k)

    def none_of_them(real):
        return lambda self, found, *more: real(self, [] if clue() else found, *more)

    def a_line_less(x):
        return x[0].rsplit(b"\r\n", 2)[0], *x[1:]

    def not_listed(self, d, now, real=M.Memory._write):
        real(self, d, now)
        if clue():
            os.truncate(self.locks, 0)

    def slowed_down(self, entries, read_at, now, real=M.Memory.learn):
        return real(self, entries, read_at, now, [(ONE, 1)] if clue() else ())
    readers = (("a story", "stories and traces", S, "stories", told_too(S.stories, lambda x: x[1:])),
               ("a trace", "stories and traces", S, "stories", told_too(S.stories, lambda x: [{**s, "trace": s["trace"] and {**s["trace"], "slow": not s["trace"]["slow"]}} for s in x])),
               ("the cases", activity_cases.FILE, activity_cases.Cases, "update", none_of_them(activity_cases.Cases.update)), ("the groups' file", K.FILE, K.Groups, "update", none_of_them(K.Groups.update)),
               ("the bell", "bell", S, "bell", told_too(S.bell, lambda _x: [])), ("the score of a profile", "profiles and score", C.Activity, "profile", told_too(C.Activity.profile, lambda x: ({**x[0], "score": None}, x[1]))),
               ("the CSV", "csv", C.Activity, "csv", told_too(C.Activity.csv, a_line_less)), ("the CSV of the patterns", "csv of the patterns", C.Activity, "patterns_csv", told_too(C.Activity.patterns_csv, a_line_less)),
               ("a lock", "locks", M.Memory, "_verdict", staticmethod(told_too(M.Memory._verdict, lambda x: ("watch", x[1])))), ("the door's list", "the door's list", M.Memory, "_write", not_listed),
               ("the link of a host", "page", C.Activity, "_joined", staticmethod(told_too(C.Activity._joined, lambda _x: {}))))
    for what, part, target, name, value in readers:              # found in the part it is about, not somewhere
        with mock.patch.object(target, name, value):
            _good, (apart, *info), _there = same()
        ok(f"…planted: {what} reads it: found", part in apart, (apart, *info))
    ours, _spoken = everything(pair())
    ok("the two alone: no story, no link, no case, no group, no alert", ours["stories and traces"] == [] and ours["page"]["stories"] == [] and all(h["link"] is None for h in ours["hosts"]) and ours["bell"] == []
       and activity_cases.FILE not in ours and not groups(ours), {k: str(v)[:200] for k, v in ours.items()})

    def no_lock():
        o, spoken = everything(pair())
        return spoken == list(both()) and not locked(o) and not o["the door's list"], (o["locks"], o["the door's list"], spoken)
    held("…and no lock, nor a line in the door's list", no_lock, M.Memory, "learn", slowed_down, "the first one is locked for it")
    twin, silent = everything([e._replace(ua="made-up-agent/3") if e.ip == TWO else e for e in events], tried)
    ok("…and beside an attack they change none of these: the same as with two that do not fit", silent == [None, None] and all(there[k] == twin.get(k) for k in ("stories and traces", activity_cases.FILE, K.FILE, "bell", "locks", "the door's list")),
       [k for k in there if there[k] != twin.get(k)])


def readers_of_it():
    took, words = set(), set()
    for f in sorted(os.listdir(PLAT)):
        if not f.endswith(".py"):
            continue
        with open(os.path.join(PLAT, f), encoding="utf-8") as fh:
            text = fh.read()
        for n in ast.walk(ast.parse(text)):
            if isinstance(n, ast.Import) and "activity_followed" in [a.name for a in n.names] or isinstance(n, ast.ImportFrom) and n.module == "activity_followed":
                took.add(f)
        if f == "activity.py":
            ok("it is asked in one place, for the host that is chosen", text.count("activity_followed.followed(") == 1 and text.count('"followed"') == 1)
        elif '"followed"' in text:
            words.add(f)
    ok("LG Activity's answer alone takes it in, no other module knows its name", took == {"activity.py"} and not words, (took, words))
    scripts = os.path.join(PLAT, "static", "js")
    use = set()
    for f in os.listdir(scripts):
        if f.endswith(".js"):
            with open(os.path.join(scripts, f), encoding="utf-8") as fh:
                if re.search(r"\.followed\b", fh.read()):
                    use.add(f)
    ok("one script of the page shows it", use == {"activity-names.js"}, use)


try:
    C.offline_networks.of = lambda ip: ("AS64496 Example Hosting", "Exampleland")
    pairs()
    others()
    holds()
    flood()
    nowhere()
    readers_of_it()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
