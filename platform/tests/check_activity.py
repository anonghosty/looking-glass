#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, the core (activity.py): one choice, one answer for the whole page.
1 the numbers agree: whatever is chosen, every panel adds up to the same entries
2 one host: median gap, middle half, rhythm, answer time; none under three
3 each limit at its number, and how many more there are
4 hostile texts: plain in the JSON and in the CSV, no formula, cut
5 time: how far back it sees, gaps by name, the usual level and its days, a frozen moment
6 the reader's lock is free while an answer is worked out; one pass; an answer is kept by its reading and its choice
7 the audit log's part: sign-ins, changes, decoys and locks of the chosen hosts, no sign-in name
8 the cases: a story's state as it is now; only the whole log as it is now is saved; a damaged file is said
9 the routes: by role, in demo mode, without the page's token, with a wrong choice; what the audit log gets, never an address
In-process, on a temporary copy of the platform with made-up accounts and entries: no server, no database.
Run: .venv/bin/python -B tests/check_activity.py"""
import csv
import importlib.util
import io
import json
import os
import random
import re
import shutil
import sys
import tempfile
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-activity")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"


class NoCases:
    def __init__(self, _folder):
        self.rows = {}

    def read(self):
        return self.rows

    def update(self, _found, _now, _audit):
        return self.rows


def _with_cases(found, kept, remembered=True):
    return [{**s, "case": {"state": "new", **((kept.get(s["id"]) or {}).get("case") or {})}} for s in found]


for _name, _what in (("activity_story", {"stories": lambda events, facts, now, **_more: [], "with_cases": _with_cases}),
                     ("activity_cases", {"RESULTS": {"harmless": "Benign"}, "Damaged": type("Damaged", (Exception,), {}), "Cases": NoCases, "change": lambda ctx, store: ("", 403)}),
                     ("offline_networks", {"of": lambda ip: ("", "")})):
    if importlib.util.find_spec(_name) is None:                  # built beside this module: a stand-in of the same shape until it is here
        sys.modules[_name] = types.ModuleType(_name)
        vars(sys.modules[_name]).update(_what)
import app as A  # noqa: E402
import activity as C  # noqa: E402
import auth  # noqa: E402
import visitors as V  # noqa: E402

checks, fails = 0, []
T0 = int(time.time() // 3600) * 3600 - 7200      # a whole hour
ONE, TWO, SIX = "192.0.2.10", "198.51.100.11", "2001:db8::9"
MANY = [f"{n}.{i}" for n in ("192.0.2", "198.51.100", "203.0.113") for i in range(1, 255)]
NAME = "made-up-person"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


class Seen:
    """A reader that already read."""

    def __init__(self, entries, t=None, **over):
        by = {}
        for e in sorted(entries, key=lambda x: x[0]):
            by.setdefault(e[1], []).append(e)
        self.got = {"state": "ok", "by": by, "bad": 0, "older": False, "t": T0 + 3600 if t is None else t, **over}

    def exists(self, path):
        return path in ("/", "/login")

    def read(self):
        return self.got


class Audit:
    def __init__(self, records=()):
        self.rows = list(records)

    def records(self):
        return self.rows

    def is_selftest(self, r):
        return bool(r.get("test"))


class Memory:
    def __init__(self, by):
        self.by = by

    def read(self):
        return {"by": self.by}

    def locked(self, r, now):
        return r["state"] == "good" or r["until"] > now


def made(entries, records=(), locks=None, t=None, restarts=(), cases=None, answered=None, **over):
    ctx = {"audit": Audit(records), "restarts": lambda: list(restarts), "answered": lambda _t: answered,
           **({"memory": Memory(locks)} if locks else {}), **({"cases": cases} if cases else {})}
    return C.Activity(Seen(entries, t, **over), ctx)


def story(ident, ips, **over):
    """As activity_story.py tells one."""
    return {"id": ident, "title": "made up", "level": "low", "person": True, "why": [], "grouped_by": "", "first": T0, "last": T0, "ips": ips, "more": 0, "networks": [],
            "got": {}, "steps": [], "steps_more": 0, "stage": 0, "needs": [], "signs": 1, "accounts": [], "going": True, "gap": 0, "quiet_since": None, "locked": False,
            "news": "", "absorbed": [], "keys": ips, "acted": T0, "password": False, **over}


def full(t=T0, ip=ONE, path="/", status=200, method="GET", ms=None, size=None, ua="", tls="", query=""):
    return C.Event(t, ip, method, path if status else "", status, ms, size, ua, tls, query, "" if status else path)


def ask(a, **choice):
    return a.answer(C.parse(choice))


def agree(o):
    """Every panel adds up to the entries of the answer."""
    n, more = o["numbers"]["events"], o["more"]
    return (sum(o["numbers"]["kinds"].values()) == n and sum(sum(k.values()) for _t, k in o["hours"]) == n and sum(map(sum, o["week"])) == n
            and sum(h["n"] for h in o["hosts"]) + more["hosts"]["n"] == n and len(o["hosts"]) + more["hosts"]["different"] == o["numbers"]["hosts"]
            and all(sum(x[1] for x in o["rankings"][r]) + more[r]["n"] == n for r in ("networks", "countries")) and len(o["log"]) + more["log"] == n)


def numbers():
    print("1. the numbers agree")
    ips = [ONE, TWO, SIX, "2001:db8::a"]
    asked = [("/", 200), ("/", V.SLOWED), ("/login", 200), ("/wp-login.php", 302), ("/nothing", 302), ("/login", 403), ("/", V.LEFT), ("EOF", 0)]
    rnd = random.Random(8)
    es = [full(T0 - rnd.randrange(0, 40 * 3600), rnd.choice(ips), *rnd.choice(asked), ua=rnd.choice(("", "made-up/1", "made-up/2"))) for _ in range(900)]
    a = made(es)
    C.offline_networks.of = lambda ip: ("Example Net", "Exampleland") if ip == ONE else ("", "")
    whole = ask(a)
    ok("nothing chosen: every entry, in every panel", whole["numbers"]["events"] == 900 and agree(whole), whole["numbers"])
    ok("each kind is there", all(whole["numbers"]["kinds"][k] for k in C.KINDS), whole["numbers"]["kinds"])
    ok("IPv6 counts by its /64", {h["ip"] for h in whole["hosts"]} == {ONE, TWO, "2001:db8::/64"}, whole["hosts"])
    ok("a network that is not known is said so, and is none of the networks", whole["numbers"]["networks"] == 1 and {x[0] for x in whole["rankings"]["networks"]} == {"Example Net", C.UNKNOWN})
    day = T0 - 86400
    for name, choice, want in (("a network", {"net": "Example Net"}, lambda e: e.ip == ONE), ("a client", {"sig": "made-up/1"}, lambda e: e.ua == "made-up/1"),
                               ("a kind", {"kind": "tls"}, lambda e: not e.status), ("what was asked", {"asked": "/wp-login.php"}, lambda e: e.path == "/wp-login.php"),
                               ("a host", {"host": TWO}, lambda e: e.ip == TWO), ("a host of IPv6", {"host": "2001:db8::/64"}, lambda e: ":" in e.ip),
                               ("a time", {"from": day, "to": day + 3600}, lambda e: day <= e.t < day + 3600),
                               ("an hour of the week", {"hour": time.gmtime(day).tm_wday * 24 + time.gmtime(day).tm_hour}, lambda e: day <= e.t < day + 3600),
                               ("several together", {"kind": "page", "host": ONE, "sig": "made-up/2", "from": day}, lambda e: e.status == 200 and e.ip == ONE and e.ua == "made-up/2" and e.t >= day)):
        o = ask(a, **choice)
        ok(f"{name}: its entries and no other, in every panel", o["numbers"]["events"] == sum(map(want, es)) > 0 and agree(o), (choice, o["numbers"], sum(map(want, es))))
    ok("the CSV has the same entries as the page", len(rows_of(a.csv(C.parse({"kind": "tls"}))[0])) == ask(a, kind="tls")["numbers"]["events"])
    o = ask(made([V.Event(T0, ONE, "GET", "/", 200, None, None, "", "", ""), V.Event(T0, TWO, "", "EOF", 0, None, None, "", "", "")]))
    ok("an entry of visitors.py without size and time: what is not in it is not known, and no error", agree(o) and o["got"]["bytes"] is None and o["log"][0]["ms"] is None, o)
    ok("a connection without a request says so in the place of a method", {r["method"] for r in o["log"]} == {"GET", C.NO_REQUEST})
    o = ask(made([], state="none"))
    ok("no log: said why, every panel empty", o["why"] == C.STATE_WORDS["none"] and agree(o) and o["sources"][0]["ok"] is False, o)


def rows_of(data):
    """The entries of a CSV, without its head and its sums."""
    rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
    return [r for r in rows[1:] if not r[0].startswith(("and ", "Total: "))]


def host():
    print("2. one host")
    ok("a visitor who went away while the answer was made is no page and none missing", {C.kind_of(full(status=s), lambda _p: True) for s in V.GONE} == {"left"})
    words = [(p, s, C.kind_of(full(path=p, status=s), lambda p: p == "/"), V.kind(full(path=p, status=s), lambda p: p == "/")) for p in ("/", "/none", "/.env") for s in (0, 200, 302, 404, 429, 500, *V.GONE, *V.REFUSALS)]
    ok("an entry has the word visitors.py has for it, but for the answer 429", all(ours == ("limited" if s == 429 else theirs) for _p, s, ours, theirs in words) and {x[3] for x in words} == {"tls", "left", "refused", "page", "missing", "file"}, words)
    a = made([full(T0 + s, ONE, ms=ms) for s, ms in ((0, 5), (10, 9), (30, 100), (60, None))] + [full(T0 + s, TWO, ms=7) for s in (0, 50)] + [full(T0, SIX)])
    o = ask(a, host=ONE)["host"]
    ok("median gap 20 s, the middle half 15 to 25 s, regular", (o["gap"], o["gap_low"], o["gap_high"], o["rhythm"]) == (20, 15, 25, "Regular"), o)
    ok("median answer time, of those that have one", o["ms"] == 9, o["ms"])
    ok("against the median of all hosts, though one is chosen", o["median_n"] == 2, o["median_n"])
    ok("every connection on its time line, the gaps by length", [t[0] for t in o["times"]] == [T0, T0 + 10, T0 + 30, T0 + 60] and dict(o["lengths"])["10 to 60 s"] == 3, o)
    o = ask(a, host=TWO)["host"]
    ok("two connections: no median and no rhythm", o["gap"] is None and o["gap_low"] is None and o["rhythm"] == "" and o["ms"] is None, o)
    ok("three at the same moment: none either", ask(made([full()] * 3), host=ONE)["host"]["gap"] is None)
    ok("many at once, then a long wait: in bursts", C.times([*range(20), 5000])["rhythm"] == "Short bursts", C.times([*range(20), 5000]))
    o = ask(a, host="203.0.113.77")
    ok("a host that is not in the log: empty, no error", o["host"]["n"] == 0 and agree(o), o["host"])
    days = types.SimpleNamespace(start=1, version="1", events=[{"src_ip": ONE, "dst_ip": "203.0.113.5"}, {"ip": SIX}])
    a.ctx["days"] = lambda: [days]
    a.bases.clear(); a.answers.clear()
    ok("whether it stands in the Shadowserver data of the loaded day", {h["ip"]: h["own"] for h in ask(a)["hosts"]} == {ONE: True, TWO: False, "2001:db8::/64": True})


def limits():
    print("3. the limits")
    n = C.HOSTS_MAX + 5
    C.offline_networks.of = lambda ip: (f"Net {ip}", "")
    o = ask(made([full(ip=ip) for ip in MANY[:n]]))
    ok(f"hosts: {C.HOSTS_MAX}, and 5 more", len(o["hosts"]) == C.HOSTS_MAX and o["more"]["hosts"] == {"different": 5, "n": 5} and agree(o), o["more"])
    ok(f"a ranking: {C.RANKED}, and the rest", len(o["rankings"]["networks"]) == C.RANKED and o["more"]["networks"]["different"] == n - C.RANKED, o["more"])
    C.offline_networks.of = lambda ip: ("", "")
    o = ask(made([full(T0 + i / 10, path=f"/no-{i}", status=302) for i in range(C.DIFFERENT + 7)] + [full(T0 + 3599, path="/no-1", status=302)] + [full(T0 + 3600, path="/late", status=302)]))
    m = o["more"]["files"]
    ok(f"different things asked in one hour: {C.DIFFERENT}, 7 others; one already known and the next hour's still count", m["other"] == 7
       and sum(x[1] for x in o["rankings"]["files"]) + m["n"] == C.DIFFERENT + 2 and o["rankings"]["files"][0] == ["/no-1", 2], m)
    ok("…the other panels count them all", o["numbers"]["events"] == C.DIFFERENT + 9 and agree(o), o["numbers"])
    o = ask(made([full(T0 + i / 10, path=f"/flood-{i}", status=302) for i in range(C.DIFFERENT + 100)] + [full(T0 + 3000 + i, path="/.env", status=302) for i in range(5)]))
    ok("a flood that comes first does not hide what is asked for often after it", o["rankings"]["files"][0] == ["/.env", 5] and o["more"]["files"]["other"] == 101 and agree(o),
       (o["rankings"]["files"][:2], o["more"]["files"]))
    for what, e in (("clients", lambda i: full(ua=f"made-up/{i}")), ("reasons", lambda i: full(path=f"made up {i}", status=0))):
        o = ask(made([e(i) for i in range(C.DIFFERENT + 3)]))
        ok(f"…{what} alike", o["more"][what]["other"] == 3, o["more"][what])
    o = ask(made([full(T0 + i) for i in range(C.LINES_MAX + 4)]), host=ONE)
    ok(f"the log: the newest {C.LOG_MAX}, and the rest", len(o["log"]) == C.LOG_MAX and o["log"][0]["t"] == T0 + C.LINES_MAX + 3 and o["more"]["log"] == C.LINES_MAX + 4 - C.LOG_MAX, o["more"])
    ok(f"one host's time line: the newest {C.LINES_MAX}, and 4 more", len(o["host"]["times"]) == C.LINES_MAX and o["host"]["times_more"] == 4)
    o = ask(made([full(T0 - i * 3600) for i in range(C.HOURS_MAX + 3)], restarts=[T0 - i * 3600 + 60 for i in range(C.GAPS_MAX + 2)]))
    ok(f"hours: the newest {C.HOURS_MAX}, and 3 more", len(o["hours"]) == C.HOURS_MAX and o["more"]["hours"] == 3 and o["hours"][-1][0] == T0, o["more"])
    ok(f"gaps: {C.GAPS_MAX}, and 2 more", len(o["gaps"]) == C.GAPS_MAX and o["more"]["gaps"] == 2, (len(o["gaps"]), o["more"]))
    o = ask(made([full()], [{"t": T0 + i, "event": "user_role", "user": NAME, "ip": ONE} for i in range(C.CHANGES_MAX + 2)]))
    ok(f"changes: the newest {C.CHANGES_MAX}, and 2 more", len(o["changes"]) == C.CHANGES_MAX and o["more"]["changes"] == 2 and o["changes"][0]["t"] == T0 + C.CHANGES_MAX + 1)
    step = {"t": T0, "ip": ONE, "what": "", "text": "", "technique": "", "events": list(range(C.STEP_LINES + 1))}
    long = story("1", MANY[:C.STORY_HOSTS + 2], more=1, steps=[step] * (C.STEPS + 3), steps_more=4)
    was, C.activity_story.stories = C.activity_story.stories, lambda events, facts, now, **_more: [long] * (C.STORIES + 1)
    try:
        o = ask(made([full()]))
    finally:
        C.activity_story.stories = was
    limit, counts = C.activity_story.STORIES, lambda a: (a["top"]["stories"], a["more"]["stories"], a["more"].get("stories_least"))
    try:
        for n, least in ((limit - 1, False), (limit, True)):
            C.activity_story.stories = lambda events, facts, now, n=n, **_more: [story("1", [TWO]), *[story("2", [ONE])] * (n - 1)]
            a = made([full(), full(T0 + 1, TWO)])
            got = counts(ask(a))
            ok(f"{n} stories told: {'there may be more, and the counts say at least' if least else 'the counts are all'}", got == (n, n - C.STORIES, least), got)
            got = counts(ask(a, host=TWO))
            ok("…also of a choice that has one of them", got == (1, 0, least), got)
    finally:
        C.activity_story.stories = was
    s = o["stories"][0]
    ok(f"stories: {C.STORIES}, and 1 more", len(o["stories"]) == C.STORIES and o["more"]["stories"] == 1)
    ok(f"a story: {C.STEPS} steps, {C.STORY_HOSTS} addresses, {C.STEP_LINES} entries to a step, and the rest of each",
       (len(s["steps"]), s["steps_more"], len(s["ips"]), s["more"], len(s["steps"][0]["events"]), s["steps"][0]["more"]) == (C.STEPS, 3 + 4, C.STORY_HOSTS, 3, C.STEP_LINES, 1), s)
    o = ask(made([full(ip=f"2001:db8::{i:x}") for i in range(1, C.STORY_HOSTS + 4)]), host="2001:db8::1")["host"]
    ok(f"one /64: {C.STORY_HOSTS} of its addresses, and 3 more", len(o["ips"]) == C.STORY_HOSTS and o["ips_more"] == 3, o["ips_more"])
    most, C.CSV_MAX = C.CSV_MAX, 5
    try:
        data, n, of, _asof = made([full(T0 + i, size=10) for i in range(8)]).csv(C.parse({}))
    finally:
        C.CSV_MAX = most
    text = data.decode("utf-8-sig")
    ok("the CSV: its most, and 3 more; the sums are those of all", (n, of) == (5, 8) and len(rows_of(data)) == 5 and '"and 3 more"' in text
       and '"Total: 8 events from 1 host"' in text and '"80"' in text.splitlines()[-1], text)
    ok("…every line has every column", {len(r) for r in csv.reader(io.StringIO(text))} == {len(C.CSV_HEAD)})
    ok("every kind, state and reason of a lock has its word for the page", set(C.KIND_WORDS) == set(C.KINDS) and set(C.STATE_WORDS) == set(V.WHY)
       and set(C.LOCK_WORDS) >= set(C.visitor_memory.WORDS) and set(C.RESPONSES) == set(V.RESULT))
    ok("…and the CSV says the word, not the code's own", [r[4] for r in rows_of(made([full(T0, path="/login", status=403), full(T0 + 1, path="EOF", status=0)]).csv(C.parse({}))[0])] == ["TLS failure", "Refused"])


HOSTILE = ("<script>alert(1)</script>", "\x1b[31m\x07red", '=HYPERLINK("http://192.0.2.1/","x")', "/" + "a" * 10000, "/\u202egpj.exe", "@x\r\n=1+1")


def texts(tmp):
    print("4. hostile texts")

    def line(uri, method="GET"):
        return json.dumps({"ts": T0, "logger": "http.log.access.log0", "msg": "handled request", "status": 302,
                           "request": {"remote_ip": ONE, "method": method, "host": "lg.example", "uri": uri}}).encode()
    d = tempfile.mkdtemp(prefix="log-", dir=tmp)
    with open(os.path.join(d, "requests.log"), "wb") as f:
        f.write(b"\n".join([*(line(x) for x in HOSTILE), *(line("/", x) for x in HOSTILE[:3])]))
    read = C.Activity(V.Visitors(lambda _p: False, folder=d, conf="/nonexistent"), {"audit": Audit()})
    given = made([full(path=x, method=x, ua=x, tls=x, query=x, status=302) for x in HOSTILE] + [full(path=x, status=0) for x in HOSTILE])
    for name, a, n in (("from the log", read, len(HOSTILE) + 3), ("handed over as they came", given, 2 * len(HOSTILE))):
        o = ask(a)
        said = [str(v) for r in o["log"] for v in r.values()] + [x[0] for r in o["rankings"].values() for x in r]
        ok(f"{name}: all there", o["numbers"]["events"] == n and agree(o), o["numbers"])
        ok(f"{name}: plain text in the answer", all(s.replace("…", "").isascii() and s.replace("…", "").isprintable() for s in said), [s for s in said if not s.isprintable()][:3])
        ok(f"{name}: none longer than the page shows", max(len(r[k]) for r in o["log"] for k in ("path", "method", "reason", "client")) <= C.TEXT_SHOWN + 1)
        text = a.csv(C.parse({}))[0].decode("utf-8-sig")
        cells = [c for r in csv.reader(io.StringIO(text)) for c in r]
        ok(f"{name}: plain text in the CSV", all(c.replace("…", "").isascii() and c.replace("…", "").isprintable() for c in cells))
        ok(f"{name}: no cell of the CSV is a formula", not [c for c in cells if c[:1] in ("=", "+", "-", "@")] and any(c.startswith("'=HYPERLINK") for c in cells), cells[:30])
        ok(f"{name}: the CSV cuts too", max(map(len, cells)) <= C.TEXT_KEPT + 4, max(map(len, cells)))
    cut = next(x[0] for x in ask(given)["rankings"]["files"] if x[0].startswith("/aaa"))
    ok("a text that was cut can be chosen as it is shown", ask(given, asked=cut, kind="missing")["numbers"]["events"] == 1, cut)


def moments():
    print("5. time")
    steady = [full(T0 - h * 3600 + s) for h in range(1, 5 * 24 + 1) for s in (60, 1860)]
    o = ask(made([*steady, *(full(T0 + 5 + i) for i in range(50))], t=T0 + 100, older=True))
    ok("how far back it sees, and that older ones were left out", o["sees_from"] == T0 - 5 * 86400 + 60 and o["cut"] is True, o["sees_from"])
    ok("the usual hour, learned from whole days, without the hour that runs", o["usual"]["days"] == 4 and o["usual"]["hour"][0] == 2 and o["usual"]["kinds"]["page"][0] == 2, o["usual"])
    ok("no gap, none named", o["gaps"] == [], o["gaps"])
    o = ask(made(steady[:2 * 48], t=T0))
    ok("fewer than three days: how many, and no level", o["usual"] == {"days": 1, "hour": None, "kinds": {}}, o["usual"])
    night = [full(T0 - 30000), full(T0)]
    o = ask(made(night, t=T0 + 9000))
    ok("a night and an evening without a visitor: hours without one, no gap", o["gaps"] == [] and len(o["hours"]) == 2, (o["gaps"], o["hours"]))
    o = ask(made(night, t=T0 + 9000, restarts=[T0 - 99999, T0 - 20000]))
    ok("a restart: a gap from the last line before it; one from before the log is none", o["gaps"] == [[T0 - 30000, T0 - 20000, "restart"]], o["gaps"])
    o = ask(made(night, [{"t": T0 - 520, "event": "x"}, {"t": T0 - 10, "event": "x"}, {"t": T0 - 500, "event": "x"}, {"t": T0 - 520, "event": "x"}]))
    ok("the clock was put back: a gap by its name; less than a minute is none", o["gaps"] == [[T0 - 500, T0 - 10, "clock"]], o["gaps"])
    o = ask(made(night, unread=[(T0 - 900, T0 - 800)]))
    ok("a stretch the reader could not read: named", o["gaps"] == [[T0 - 900, T0 - 800, "unreadable"]], o["gaps"])
    o = ask(made(night, unread=[(T0 - 900, T0 - 800)], unread_more=3))
    ok("…and those the reader only counted are among the 'more'", len(o["gaps"]) == 1 and o["more"]["gaps"] == 3, o["more"])
    a = C.Answered()
    for t in (T0, T0 + 30, T0 + 70):
        a.add(t)
    ok("when it last answered: only what must be in the log by then", [a.before(T0 + x) for x in (50, 60, 129, 130)] == [None, T0, T0, T0 + 70], a.times)
    asks = {"werkzeug.proxy_fix.orig": {}, "HTTP_X_FORWARDED_FOR": "x", "REMOTE_ADDR": ONE}
    ok("…asked through Caddy: neither a program on this computer nor a header without TRUST_PROXY", C.through_proxy(asks) and not C.through_proxy({**asks, "REMOTE_ADDR": "127.0.0.1"})
       and not C.through_proxy({**asks, "REMOTE_ADDR": "::1"}) and not C.through_proxy({"HTTP_X_FORWARDED_FOR": "x", "REMOTE_ADDR": ONE}) and not C.through_proxy({**asks, "HTTP_X_FORWARDED_FOR": ""}))
    es = [full(T0 + i) for i in range(10)]
    o, later = ask(made(es), asof=T0 + 4), ask(made([*es, *(full(T0 + 50 + i) for i in range(9))]), asof=T0 + 4)
    now = [x.pop("abuse")["preview"]["asked"] for x in (o, later)]
    ok("a frozen moment: what came later is not in it, whatever the log holds by then", o["numbers"]["events"] == 5 and o == later and o["asof"] == T0 + 4, (o["numbers"], later["numbers"]))
    ok("…but the abuse protection's preview: always of every request of the reading", now == [10, 19], now)
    ok("a moment that is still to come: the reading's", ask(made(es), asof=T0 + 9e6)["asof"] == T0 + 3600)


def work(tmp):
    print("6. the lock, the pass, what is kept")
    d = tempfile.mkdtemp(prefix="log-", dir=tmp)
    with open(os.path.join(d, "requests.log"), "w") as f:
        for i in range(300):
            f.write(json.dumps({"ts": T0 + i, "logger": "a", "status": 302, "request": {"remote_ip": MANY[i % 3], "method": "GET", "uri": f"/x{i % 5}"}}) + "\n")
    seen, free = V.Visitors(lambda _p: False, folder=d, conf="/nonexistent"), []

    def look(*_a, **_more):
        def take():
            got = seen.lock.acquire(timeout=2)
            free.append(got)
            if got:
                seen.lock.release()
        t = threading.Thread(target=take)
        t.start(); t.join()
        return []
    was = C.activity_story.stories, C.offline_networks.of, C.kind_of, C.Tally.add
    looked, passed = [], []
    C.activity_story.stories = look
    C.offline_networks.of = lambda ip: (look(), ("", ""))[1]
    C.kind_of = lambda e, exists: looked.append(1) or was[2](e, exists)
    C.Tally.add = lambda self, r: passed.append(1) or was[3](self, r)
    try:
        a = C.Activity(seen, {"audit": Audit()})
        first = ask(a)
        ok("another one can read while an answer is worked out", len(free) == 4 and all(free), free)
        ok("each entry is counted once, each page looked up once", len(passed) == 300 and len(looked) == 5, (len(passed), len(looked)))
        ok("the same choice again: the same answer, nothing worked out", ask(a) == first and len(passed) == 300)
        ask(a, host=MANY[0])
        ok("another choice: one more pass, the pages are not looked up again", len(passed) == 600 and len(looked) == 5, (len(passed), len(looked)))
        with open(os.path.join(d, "requests.log"), "a") as f:
            f.write(json.dumps({"ts": T0 + 300, "logger": "a", "status": 302, "request": {"remote_ip": MANY[0], "method": "GET", "uri": "/new"}}) + "\n")
        seen.at = None
        ok("a new reading: a new answer, and only the page that is new in it is looked up", ask(a)["asof"] > first["asof"] and len(looked) == 6, len(looked))
        for i in range(a.answers.size + 5):
            ask(a, **{"from": i})
        ok("the kept answers stay within their number, and one reading is held", len(a.answers.data) <= a.answers.size and len(a.bases.data) == 1)
    finally:
        C.activity_story.stories, C.offline_networks.of, C.kind_of, C.Tally.add = was


def most(tmp):
    print("   …the most that is held while one hour is counted")
    line = json.dumps({"ts": T0, "logger": "a", "status": 302, "request": {"remote_ip": ONE, "method": "GET", "uri": "/n%08d"}}) + "\n"
    n, rest = divmod(V.READ_MAX, len(line % 0))
    d = tempfile.mkdtemp(prefix="log-", dir=tmp)
    name = os.path.join(d, "requests.log")
    with open(name, "w", newline="") as f:                       # to the byte what is read at most, each line another page
        f.write((line % 0)[:-1] + " " * rest + "\n")
        f.writelines(line % i for i in range(1, n))
    was, held = (C.activity_story.stories, C.Tally._end_hour), []
    C.activity_story.stories = lambda events, facts, now, **_more: []
    C.Tally._end_hour = lambda self: held.append(len(self.hour["files"])) or was[1](self)

    def look():
        held.clear()
        o = ask(C.Activity(V.Visitors(lambda _p: False, folder=d, conf="/nonexistent"), {"audit": Audit()}))
        m = o["more"]["files"]
        return o, max(held), sum(x[1] for x in o["rankings"]["files"]) + m["n"] + m["other"]
    try:
        o, top, total = look()
        ok(f"a log of READ_MAX bytes, all in one hour and all different: {n} texts held, {C.DIFFERENT} kept, the total exact",
           os.path.getsize(name) == V.READ_MAX and top == total == o["numbers"]["events"] == n and o["more"]["files"]["other"] == n - C.DIFFERENT and not o["cut"], (n, top, total, o["cut"]))
        with open(name, "a", newline="") as f:
            f.write(line % n)
        o, top, total = look()
        ok("one line more: the oldest goes, no more is held, the total is exact and the answer says that older ones are left out",
           top <= n and top == total == o["numbers"]["events"] and o["cut"] is True, (n, top, total, o["cut"]))
    finally:
        C.activity_story.stories, C.Tally._end_hour = was


def facts():
    print("7. the audit log's part")
    rec = [{"t": T0 + 1, "event": "login", "user": NAME, "ip": ONE}, {"t": T0 + 2, "event": "login_failed", "user": NAME, "ip": TWO},
           {"t": T0 + 3, "event": "login_failed", "user": "", "ip": TWO, "decoy": True}, {"t": T0 + 4, "event": "settings_changed", "user": NAME, "ip": ONE},
           {"t": T0 + 5, "event": "login", "user": NAME, "ip": ONE, "test": True}, {"t": T0 - 9999, "event": "login", "user": NAME, "ip": ONE}, {"t": "x", "event": "login"}]
    lock = {"state": "good", "until": 0, "why": ["dead"], "signs": {}}
    given, was = [], C.activity_story.stories
    C.activity_story.stories = lambda events, f, now, **_more: given.append((events, f, now)) or []
    try:
        a = made([full(T0 + i, ip) for i in range(3) for ip in (ONE, TWO)], rec, {TWO: lock, "203.0.113.9": {**lock, "state": "watch"}})
        o, one, two = ask(a), ask(a, host=ONE), ask(a, host=TWO)
    finally:
        C.activity_story.stories = was
    n = o["numbers"]
    ok("sign-ins, failed ones, decoys and locks; no self-test's, none from before the log", (n["signins"], n["signins_failed"], n["decoys"], n["locked"]) == (1, 2, 1, 1), n)
    ok("of one host: its own alone", (one["numbers"]["signins"], one["numbers"]["signins_failed"], one["numbers"]["locked"], len(one["changes"])) == (1, 0, 0, 1)
       and (two["numbers"]["signins"], two["numbers"]["signins_failed"], two["numbers"]["locked"], len(two["changes"])) == (0, 2, 1, 0), (one["numbers"], two["numbers"]))
    ok("why it is locked, in words; locked ones first", two["host"]["state"] == "good" and two["rankings"]["locks"] == [[C.LOCK_WORDS["dead"], 1]] and o["hosts"][0]["ip"] == TWO, two["host"])
    ok("a change in words", o["changes"][0]["what"] == "Settings changed", o["changes"])
    ok("no sign-in name, neither in an answer nor for the stories", NAME not in json.dumps([o, one, two]) and NAME not in str(given))
    ok("the stories get the chosen entries, in the order of time, and the moment", [e.ip for e in given[1][0]] == [ONE] * 3 and given[1][2] == one["asof"]
       and set(given[0][1]) >= {"signins", "changes", "locks", "decoys", "own", "learned_days"}, given[1])
    print("   …and the stories")

    log = story("log", [], keys=["log:1"])
    long_ago = {"t": T0 - 60 * 86400, "event": "login", "user": NAME, "ip": ONE}
    heard = []
    C.activity_story.stories = lambda events, f, now, kind=None, kept=None: heard.append((f, now, {kind(e) for e in events})) or [story(ONE, [ONE]), story(TWO, [TWO]), log]
    networks, C.offline_networks.of = C.offline_networks.of, lambda ip: ("Example Net", "") if ip == ONE else ("", "")
    try:
        a = made([full(T0, ONE), full(T0 + 9, TWO, "/x.php", 302)], [long_ago, *rec], {TWO: {**lock, "spared": "exception: made up"}, ONE: {**lock, "spared": "somebody signed in from it"}})
        o, one, early = ask(a), ask(a, host=ONE), ask(a, to=T0 + 5)
    finally:
        C.activity_story.stories, C.offline_networks.of = was, networks
    ok("nothing chosen: all; a host or a time: those with a part in it, none about the log itself", [len(x["stories"]) for x in (o, one, early)] == [3, 1, 1] and one["stories"][0]["id"] == ONE, one["stories"])
    ok("they learn of a sign-in 60 days ago, the numbers do not count it", (long_ago["t"], ONE) in {s[:2] for s in heard[1][0]["signins"]} and o["numbers"]["signins"] == 1, heard[1][0]["signins"])
    ok("…the kinds by the platform's own list of pages, who is spared, and the end of the chosen time", heard[0][2] == {"page", "file"} and heard[0][0]["spared"] == {TWO} and heard[2][1] == T0 + 5, heard[0])
    first = next(s for s in o["stories"] if s["id"] == ONE)
    ok("a story has its networks, and no list without a limit", first["networks"] == ["Example Net"] and not C.INSIDE & set(first), first)
    signs()
    o = ask(made([full(T0, ONE, status=200, size=100), full(T0, ONE, status=302, size=20), full(T0, TWO, path="EOF", status=0)]))
    ok("what was sent back: answered with a page, and the bytes of all", o["got"]["answered"] == 1 and o["got"]["bytes"] == 120, o["got"])


def signs():
    """What a silent log and a harmless sign-in are told by: "answered", "half" and "usual"."""
    print("   …and what they are told by")
    with open(auth.__file__, encoding="utf-8") as f:
        ok("auth.py says a new browser in the words that are looked for", f'"{C.NEW_BROWSER}"' in f.read())

    def signed(t, flow, step, detail="", who=NAME, ip=TWO, done=True):
        rec = [{"t": T0 + t, "event": "password_ok", "user": who, "ip": ip, "ua": "", "flow": flow, **({"step": step} if step else {})}]
        return rec + [{"t": T0 + t + 5, "event": "login", "user": who, "ip": ip, "ua": "", "flow": flow, "detail": detail}] * done
    rec = [*signed(-900, "f0", "code", who="made-up-new"), *signed(-800, "f1", "code", f"{C.NEW_BROWSER}; made up"), *signed(20, "f2", "code"), *signed(40, "f3", "passkey"),
           *signed(60, "f4", "code", C.NEW_BROWSER), *signed(80, "f5", "none"), *signed(100, "f6", ""), *signed(120, "f7", "code", who="made-up-new"),
           *(x for i in range(3) for x in signed(200 + i, f"h{i}", "code", who="made-up-half", done=False)), *signed(300, "h9", "code", who="made-up-once", done=False)]
    heard, was = [], C.activity_story.stories
    C.activity_story.stories = lambda events, f, now, **_more: heard.append(f) or []
    try:
        a = made([full(T0 - 1000, ONE), full(T0 + 400, TWO)], rec, answered=T0 + 3000)
        ask(a), ask(a, host=ONE), ask(a, asof=T0 + 3500)
        label = C.people.person_label
        ok("a browser the account knew: by its cookie, after a second step; not a new one, not one step, not an account nobody told of",
           heard[0]["usual"] == {(T0 + 25, label(NAME)), (T0 + 45, label(NAME))}, heard[0]["usual"])
        ok("…the times and names are those of the sign-ins", heard[0]["usual"] <= {(s[0], s[3]) for s in heard[0]["signins"]}, heard[0]["signins"])
        ok("a right password three times without a second step: each with its address; once alone is not on that level",
           heard[0]["half"] == [(T0 + 200 + i, TWO, label("made-up-half")) for i in range(3)], heard[0]["half"])
        ok("…of another host: not told", heard[1]["half"] == [], heard[1]["half"])
        ok("when it last answered goes with the whole log as it is now, not with a choice or an earlier moment", [f.get("answered") for f in heard] == [T0 + 3000, None, None], [f.get("answered") for f in heard])
        ask(made([], state="empty", answered=T0 + 3000))
        ok("a log without a line: the stories are asked too, with that time", len(heard) == 4 and heard[3]["answered"] == T0 + 3000, len(heard))
        ask(made([], state="closed", answered=T0 + 3000))
        ok("a log that cannot be read: they are not", len(heard) == 4, len(heard))
        judge, C.signin_watch.judge = C.signin_watch.judge, lambda *_a: 1 / 0
        try:
            o = ask(made([full()], rec))
        finally:
            C.signin_watch.judge = judge
        ok("the unfinished sign-ins cannot be worked out: said, and the page is there", agree(o) and [s["ok"] for s in o["sources"] if s["name"] == "Incomplete sign-ins"] == [False], o["sources"])
    finally:
        C.activity_story.stories = was


class Store:
    """The cases, in memory."""

    def __init__(self, rows, damaged=False):
        self.rows, self.damaged, self.saved = rows, damaged, []

    def read(self):
        if self.damaged:
            raise C.activity_cases.Damaged("made up")
        return self.rows

    def update(self, found, now, _audit):
        self.saved.append(([(s["id"], s["ips"]) for s in found], now))
        return self.read()


def remembered(ips, **case):
    """A row as activity_cases.py keeps one."""
    return {"first": T0, "last": T0, "acted": T0, "stage": 0, "needs": [], "keys": ips, "worse": 0, "title": "made up", "level": "low", "password": False,
            "case": {"state": "mine", "by": "Made Up", "at": T0 + 1, "result": "", "note": "", "upto": T0, "worse": 0, "needs": [], **case}}


def cases():
    print("8. the cases")
    rows = {"a": remembered([ONE, TWO], state="closed", result="harmless", note="made up")}
    store, heard, told = Store(rows), [], []
    was = C.activity_story.stories, C.activity_story.with_cases
    # a story holds the addresses it was given: of a choice it is a part
    C.activity_story.stories = lambda events, f, now, kind=None, kept=None: heard.append(kept) or [story("a", sorted({e.ip for e in events}), going=False, quiet_since=T0)]
    C.activity_story.with_cases = lambda found, kept, remembered=True: told.append(remembered) or was[1](found, kept, remembered)
    try:
        a = made([full(T0, ONE), full(T0 + 1, TWO)], cases=store)
        o, whole = ask(a, host=ONE), [([("a", [ONE, TWO])], T0 + 3600)]
        ok("a choice is asked for first: the whole log is saved, and never the part", store.saved == whole and o["stories"][0]["ips"] == [ONE], store.saved)
        for choice in ({"asof": T0}, {"asof": T0 + 1}, {"kind": "page"}, {"from": T0}, {"to": T0 + 1}, {"hour": 5}, {"net": C.UNKNOWN}):
            ask(a, **choice)
            ok(f"…nor of {choice}", store.saved == whole, store.saved)
        ok("…a case whose lines are gone is told with the whole log alone", not any(told) and ask(a) and told[-1] is True, told)
        s = o["stories"][0]
        ok("a story carries its case: state, by whom, when, result, note; no more of it", s["case"] == {"state": "closed", "by": "Made Up", "result": "harmless", "note": "made up", "at": T0 + 1}, s["case"])
        ok("…and whether it goes on, or since when it is quiet", (s["going"], s["quiet_since"]) == (False, T0), s)
        ok("activity_story.py knows the stories that are remembered", all(k is rows for k in heard), heard)
        ok("the words of the results are there once for all, those the audit log has", o["results"] == C.activity_cases.RESULTS and o["results"]["harmless"] == "Benign", o["results"])
        n, store.rows = len(heard), {"a": remembered([ONE, TWO])}
        ok("a change shows at once, though the answer is kept", ask(a, host=ONE)["stories"][0]["case"]["state"] == "mine" and len(heard) == n, len(heard))
        store.rows = {}
        ok("one that nobody took is new", ask(a)["stories"][0]["case"]["state"] == "new")
        shut = Store({})
        ask(made([], state="closed", cases=shut))
        ok("a log that cannot be read saves nothing", shut.saved == [], shut.saved)
        o = ask(made([full(T0, ONE)], cases=Store({}, damaged=True)))
        ok("a damaged file: said, no state made up, the rest of the page is there", o["stories"][0]["case"] is None and o["sources"][-1]["ok"] is False and agree(o), o["sources"])
    finally:
        C.activity_story.stories, C.activity_story.with_cases = was
    said = C.without_names(f"asked {NAME.upper()}, then {NAME}.", ["made", NAME])
    ok("a sign-in name somebody typed: its reference; a part of a word stays", NAME not in said.lower() and said.startswith("asked ") and C.without_names("remade-up", ["made"]) == "remade-up", said)


def routes(tmp):
    print("9. the routes")
    ok("features.py installs it", "activity" in A.FEATURES)
    ok("the auditor's paths let the routes through that only read (auth.AUDIT_PATHS)", all(auth.path_in(u, auth.AUDIT_PATHS) for u in ("/api/activity", "/api/activity/export.csv", "/api/activity/payload", "/api/activity/live", "/api/activity/profile", "/api/activity/patterns.csv"))
       and not any(auth.path_in(u, auth.AUDIT_PATHS) for u in ("/api/admin/activity/case", "/api/admin/activity/place")))
    if "activity" not in A.FEATURES:                             # not joined yet (the two rows above are red): the rest is checked all the same
        A.FEATURES["activity"] = C.install(A.app, {**A.FEATURES["visitors"], **{k: A.AUTH[k] for k in ("audit", "csrf_ok", "has_perm")}, "host_ref": A.host_refs.mark, "fresh": A.AUTH["fresh"], "old_session": A.AUTH["old_session"],
                                                   "public_demo": lambda: A.PUBLIC_DEMO, "data_dir": tmp, "names": lambda: A.AUTH["users"].all()})
    if not auth.path_in("/api/activity", auth.AUDIT_PATHS):
        auth.AUDIT_PATHS += ("/api/activity", "/api/activity/")
    roles, agent = lg_inproc.builtin_roles(auth), "lg-check-activity"
    cl = lg_inproc.accounts(A, auth, tmp, f"lg-test-{random.randint(100000, 999999)}", agent, roles)
    logged = []
    A.AUTH["audit"].add = lambda ev, **k: logged.append((ev, k))
    A.AUTH["audit"].records = lambda *a, **k: []
    seen = A.FEATURES["visitors"]["visitors"]
    seen.read = Seen([full(T0 + i, ip) for i in range(3) for ip in (ONE, TWO)]).read
    page, file, sent, case = "/api/activity", "/api/activity/export.csv", "/api/activity/payload", "/api/admin/activity/case"
    act, looks = A.FEATURES["activity"]["activity"], A.FEATURES["activity"]["looks"]

    def post(who, url, body, token=True, **more):
        head = {"User-Agent": agent, **({"X-CSRF-Token": cl[who][1]} if token and cl[who][1] else {})}
        logged.clear()
        r = cl[who][0].post(url, base_url="https://localhost", headers=head, **({"json": body} if not more else more))
        return r.status_code, r.get_data(as_text=True)
    for role in [*roles, "signed out"]:
        may = role in ("auditor", "admin")
        for url, event in ((page, V.VIEW_EVENT), (file, "audit_export"), (sent, V.VIEW_EVENT)):
            for body in {page: [{"host": ONE}], file: [{}, {"host": ONE}], sent: [{"t": T0, "ip": ONE}]}[url]:
                s, text = post(role, url, body)
                what = f"{role}: {url}{', one host' if body else ''}"
                if may:
                    said = json.dumps([x[1] for x in logged])
                    ok(f"{what}: shown, one audit entry, no address in it", s == 200 and (ONE in text or url == sent) and [x[0] for x in logged] == [event] and not re.search(r"\d+\.\d+\.\d+\.\d+", said), (s, text[:200], logged))
                    ok(f"{what}: …{'with' if body else 'without'} a host's reference", (f"host {A.host_refs.mark(ONE)}" in said) is bool(body), said)
                else:
                    ok(f"{what}: refused, no address, no entry", s in ((302, 401, 403) if role == "signed out" else (403,)) and ONE not in text and TWO not in text and not logged, (s, text[:200], logged))
        s, text = post(role, page, {})
        ok(f"{role}: {page}, no host: {'shown, no entry yet' if may else 'refused, no address'}", not logged and ((s == 200 and ONE in text) if may else (s in (302, 401, 403) and ONE not in text)), (s, text[:200], logged))
    for _ in range(3):
        post("admin", page, {"kind": "page"})
    ok("one open hour for each person who looked, and no other", len(looks.open) == 2 and not logged, len(looks.open))
    looks.close()
    ok("an hour of looking is one entry for each person, with the least number of views", sorted(x[1]["detail"].split(" in ")[0] for x in logged) == ["at least 1 view", "at least 4 views"]
       and {x[0] for x in logged} == {V.VIEW_EVENT} and all(x[1]["ip"] and x[1]["ua"] == agent for x in logged) and not looks.open, logged)
    s, text = post("auditor", page, {})
    ok("the answer has no payload in it: each look at one is asked for by itself", s == 200 and not {"payload", "query"} & set(json.loads(text)["log"][0]), text[:200])
    seen.read = Seen([full(T0, ONE, "/x.php", 302, query="a=<b>\x1b"), full(T0 + 1, ONE, "EOF", 0)]).read
    act.bases.clear(); act.answers.clear()
    row = json.loads(post("auditor", sent, {"t": T0, "ip": ONE})[1])["rows"][0]
    ok("a payload: plain text with what follows the ?, and the same in hexadecimal", row["text"].startswith("GET /x.php?a=<b>") and row["text"].isascii() and row["text"].isprintable()
       and bytes.fromhex(row["hex"]).decode() == row["text"], row)
    ok("…of a connection without a request: Caddy's reason", json.loads(post("auditor", sent, {"t": T0 + 1, "ip": ONE})[1])["rows"][0]["text"] == "EOF")
    ok("…of an entry that is not there: 404 and no entry; no time or no address: 400", post("auditor", sent, {"t": T0, "ip": TWO})[0] == 404 and not logged
       and post("auditor", sent, {"ip": ONE})[0] == 400 and post("auditor", sent, {"t": T0})[0] == 400 and not logged)
    account = next(n for n, u in A.AUTH["users"].all().items() if u["role"] == "admin")
    was = C.activity_story.stories, act.ctx["cases"], C.activity_cases.change
    C.activity_story.stories = lambda events, f, now, **_more: [story("a", [ONE])]
    act.ctx["cases"] = Store({"a": remembered([ONE], note=f"asked {account}")})
    act.answers.clear()
    C.activity_cases.change = lambda ctx, store: C.jsonify(ref=ctx["ref"](account))
    try:
        for who, has in (("admin", True), ("auditor", False)):
            note = json.loads(post(who, page, {})[1])["stories"][0]["case"]["note"]
            ok(f"{who}: a case's note {'as it was typed' if has else 'without the sign-in name in it'}", (account in note) is has and note.startswith("asked "), note)
        s, text = post("admin", case, {"id": "a", "do": "take"})
        ok("a change goes to activity_cases.py, which calls the person by the reference", s == 200 and json.loads(text)["ref"] == C.people.person_label(account) != account, (s, text[:200]))
        ok("…in demo mode it does not", post("admin", case + "?demo=1", {"id": "a", "do": "take"})[0] == 403)
    finally:
        C.activity_story.stories, act.ctx["cases"], C.activity_cases.change = was
    for role in [*roles, "signed out"]:
        if role != "admin":
            ok(f"{role}: a change of a case: refused", post(role, case, {"id": "a", "do": "take"})[0] in ((302, 401, 403) if role == "signed out" else (403,)))
    ok("without the page's token, or not as JSON: refused", post("auditor", page, {}, token=False)[0] == 403 and post("auditor", page, None, data="host=" + ONE)[0] in (403, 415) and not logged)
    ok("an address in the page's address is not read: GET is no way in", cl["auditor"][0].get(f"{page}?host={ONE}", base_url="https://localhost", headers={"User-Agent": agent}).status_code in (403, 404, 405))
    for bad in ({"host": "made up"}, {"host": 5}, {"kind": "x"}, {"net": ["x"]}, {"asked": "a" * 5000}, {"behaviour": "x"}, {"behaviour": ["calm"]}, {"behaviour": 5}, {"hour": 168}, {"hour": True}, {"with_own": 1}, {"with_scanners": "yes"}, {"country": 5}, {"pattern": ["x"]}, {"from": "now"}, {"to": -1}, {"asof": 1e300}):
        s, text = post("auditor", page, bad)
        ok(f"a wrong choice is refused in words: {str(bad)[:40]}", s == 400 and json.loads(text)["error"] in C.WRONG and not logged, (s, text[:200]))
    s, text = post("auditor", page, None, data='{"from": NaN}', content_type="application/json")
    ok("…a number that is none too", s == 400 and not logged, (s, text[:200]))
    ok("the Demo button (demo=1): refused", all(post(who, u + "?demo=1", {})[0] == 403 for who in ("auditor", "admin") for u in (page, file, sent)))
    A.PUBLIC_DEMO, was = True, A.PUBLIC_DEMO
    try:
        ok("a public demo installation: refused for everybody", all(post(who, u, {})[0] == 403 for who in ("auditor", "admin") for u in (page, file, sent, case)))
    finally:
        A.PUBLIC_DEMO = was


def main():
    tmp = tempfile.mkdtemp(prefix="lg-activity-")
    networks = C.offline_networks.of
    try:
        numbers()
        C.offline_networks.of = lambda ip: ("", "")
        host()
        limits()
        texts(tmp)
        moments()
        work(tmp)
        most(tmp)
        facts()
        cases()
        routes(tmp)
    finally:
        C.offline_networks.of = networks
        shutil.rmtree(tmp, ignore_errors=True)


main()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
