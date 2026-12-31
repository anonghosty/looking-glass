#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity's linked hosts (activity_story.py, activity.py) and what is kept of them (activity_groups.py), on made-up logs.
1 what hosts have in common; no link from a list many use; the lanes and their limits; the same link and name under every filter
2 a visitor whose addresses were forgotten, and one whose story is still kept
3 who signed in, before or after: no name, link, lane or group for them, though somebody copies their browser whole
4 the stories and the bell are the same with the links and without
5 the file: no address, path or name; keyed; 180 days by itself; another REF_SECRET, none, full, damaged, not writable; one writer at a time
6 the time it adds to the first answer on a large log, with the collector as the service sets it (loader_gate.py)
Each row that holds a rule is tried on code with that rule broken (planted). In-process, on a temporary copy of the platform: no server, no
database, no real log.
Run: .venv/bin/python -B tests/check_activity_groups.py"""
import collections
import csv
import fcntl
import gc
import hashlib
import io
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-activity-groups")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app  # noqa: E402,F401   (the modules as the service has them)
import activity as C  # noqa: E402
import activity_cases  # noqa: E402
import activity_groups as K  # noqa: E402
import activity_made_up as G  # noqa: E402
import activity_names as N  # noqa: E402
import activity_story as S  # noqa: E402

checks, fails = 0, []
NOW, HOUR, DAY = G.NOW, 3600, 86400
LIST = ("/.git/config", "/.aws/credentials", "/server-status", "/console/login.do", "/v2/_catalog")
OTHER = ("/made-up-1.php", "/made-up-2.php", "/made-up-3", "/made-up-4", "/made-up-5")
AGENT, TLS, USER, SECRET = "made-up-agent/1", "made-up-tls 772", "lg-test-anna", b"made-up-secret"
OLD, NEW, HONEST = ("192.0.2.21", "192.0.2.22"), ("198.51.100.31", "198.51.100.32"), "203.0.113.50"
MORE_S = 1.0                                     # what names and links may add to the first answer, in seconds (the median of three pairs)
tmp = tempfile.mkdtemp(prefix="lg-activity-groups-")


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
        self.rows, self.added = list(records), []

    def records(self):
        return self.rows

    def is_selftest(self, _r):
        return False

    def add(self, event, **k):
        self.added.append((event, k))


class Seen:
    """A reader that already read."""

    def __init__(self, events, t):
        by = {}
        for e in sorted(events, key=lambda x: x.t):
            by.setdefault(e.ip, []).append(e)
        self.got = {"state": "ok", "by": by, "bad": 0, "older": False, "t": t}

    exists = staticmethod(G.exists)

    def read(self):
        return self.got


def folder():
    return tempfile.mkdtemp(dir=tmp)


def visit(ip, t, paths=LIST, ua=AGENT, tls=TLS, gap=3):
    return [C.Event(t + gap * n, ip, "GET", p, 302, 5, 100, ua, tls, "", "", "alone") for n, p in enumerate(paths)]


def logins(*signins):
    return [{"t": t, "event": "login" if fine else "login_failed", "user": who, "ip": ip} for t, ip, fine, who in sorted(signins)]


def act(where, events, now=NOW, signins=(), secret=SECRET, able=True):
    """LG Activity over these lines, with its cases and groups in this folder."""
    return C.Activity(Seen(events, now), {"audit": Audit(logins(*signins)), "cases": activity_cases.Cases(where), "groups": K.Groups(where, lambda: secret, lambda: able)})


def ask(a, **choice):
    return a.answer(C.parse(choice))


def links(o):
    return [s["link"] for s in o["stories"] if s["link"]]


def row_of(o, ip):
    return next(h for h in o["hosts"] if h["ip"] == ip)


def kept(where):
    with open(os.path.join(where, K.FILE), encoding="utf-8") as f:
        return json.load(f)


def raw(where):
    with open(os.path.join(where, K.FILE), "rb") as f:
        return f.read()


def pair(ips, t, apart=3 * HOUR, **more):
    return [e for n, ip in enumerate(ips) for e in visit(ip, t + n * apart, **more)]


# ---- 1
def common():
    print("1. what hosts have in common")
    a = act(folder(), pair(NEW, NOW - 5 * HOUR))
    o = ask(a)
    link = links(o)[0]
    ok("two hosts with one list in the same order: strongly linked, and it says by what", len(links(o)) == 1 and link["strength"] == "strong" and [x["key"] for x in link["same"]][0] == "order" and {"client", "network"} <= {x["key"] for x in link["same"]}, link)
    ok("…two hosts, none locked, none forgotten, no new one", (link["hosts"], link["locked"], link["forgotten"], link["new"], link["new_since"], link["lanes_cut"]) == (2, 0, None, [], None, False), link)
    ok("…a lane each, the first one on top; the second began when the first had ended", [(x["ip"], x["n"], x["steps"]) for x in link["lanes"]] == [(NEW[0], 5, False), (NEW[1], 5, True)] and link["lanes"][0]["marks"][0][0] == 0, link["lanes"])
    ident = next(s["id"] for s in o["stories"] if s["link"])
    ok("each host names its story", all(row_of(o, ip)["link"] == {"story": ident, "strength": "strong"} for ip in NEW) and ask(a, host=NEW[0])["host"]["link"] == {"story": ident, "strength": "strong"})
    ok("one host alone: a story and no link", (o := ask(act(folder(), visit(NEW[0], NOW - HOUR))))["stories"] and not links(o) and row_of(o, NEW[0])["link"] is None)
    ok("other lists, other networks, other signatures: no link", not links(ask(act(folder(), [*visit(NEW[0], NOW - 5 * HOUR), *visit(OLD[0], NOW - HOUR, OTHER, "made-up-agent/2", "made-up-tls 771")]))))
    mixed = links(ask(act(folder(), [*visit(NEW[0], NOW - 5 * HOUR), *visit(NEW[1], NOW - 2 * HOUR, OTHER)])))
    ok("one network and one client signature, no list: moderately", len(mixed) == 1 and mixed[0]["strength"] == "moderate" and {x["key"] for x in mixed[0]["same"] if x["same"]} == {"client", "network"}, mixed)
    crowd = [e for i in range(S.MANY_USE + 1) for e in visit(f"2001:db8:{i + 1:x}::1", NOW - 2 * DAY + 600 * i, ua=f"made-up-agent/{i}")]
    held(f"{S.MANY_USE + 1} hosts with one list, a public one: no link", lambda: (not (x := links(ask(act(folder(), crowd)))), x[:1]), S, "MANY_USE", 2 * S.MANY_USE, "no limit on how many")
    now = act(folder(), pair(NEW, NOW - 5 * HOUR))
    ok("as of a moment before the second host came: no link; after it: linked", not links(ask(now, asof=NOW - 3 * HOUR)) and len(links(ask(now, asof=NOW - HOUR))) == 1)
    a = act(folder(), pair(NEW, NOW - 5 * HOUR))
    ident = ask(a)["stories"][0]["id"]
    a.ctx["cases"].decide(ident, {"id": ident, "do": "take"}, "Person 1", NOW - 3 * HOUR)
    link = links(ask(a))[0]
    ok("who came after the case was taken is named as new", (link["new"], link["new_more"], link["new_since"]) == ([NEW[1]], 0, NOW - 3 * HOUR), link)


def limits():
    print("   the limits")
    many = [f"192.0.2.{i}" for i in range(1, N.LANES + 5)]
    a = act(folder(), [*pair(many, NOW - 2 * DAY, HOUR), *visit(many[0], NOW - 2 * DAY + 60, ["/"] * 300, gap=1)])
    link = links(ask(a))[0]

    def drawn():
        x = links(ask(act(folder(), pair(many, NOW - 2 * DAY, HOUR))))[0]
        return len(x["lanes"]) == N.LANES and x["lanes_more"] == 4 and x["hosts"] == len(many), (len(x["lanes"]), x["lanes_more"])
    held(f"{N.LANES} lanes, and 4 more are told", drawn, K, "LANES", N.LANES + 1, "one line more than the page has room for")
    first = link["lanes"][0]
    ok(f"{N.LANE_MARKS} marks of a lane, the first and the last line among them", first["n"] == 305 and len(first["marks"]) == N.LANE_MARKS and first["marks"][0][0] == 0 and first["marks"][-1][0] == 60 + 299, first["marks"][-1])
    a = act(folder(), [*pair(NEW, NOW - 5 * HOUR), *pair(OLD, NOW - 9 * HOUR, paths=OTHER, ua="made-up-agent/2", tls="made-up-tls 771")])
    with mock.patch.object(N, "LINKED", 1):
        o = ask(a)
        cut = [s["id"] for s in o["stories"] if s["link"] and s["link"]["lanes_cut"]]
        ok("past the most that are drawn: linked, without lanes, and it says so", len(links(o)) == 2 and len(cut) == 1 and all(x["lanes"] == [] for x in links(o) if x["lanes_cut"]), links(o))
        alone = links(ask(a, story=cut[0])) if cut else []
        ok("…chosen by itself it has them", len(alone) == 1 and not alone[0]["lanes_cut"] and len(alone[0]["lanes"]) == 2, alone)
    long = pair(NEW, NOW - 5 * HOUR, paths=[f"/{i}{'x' * 8000}" for i in range(5)], ua="u" * 8000)
    where = folder()
    link = links(ask(act(where, long)))[0]
    ok("8,000 characters in a path and in the signature: the answer and the file stay small", len(json.dumps(link)) < 4000 and len(raw(where)) < 2000, (len(json.dumps(link)), len(raw(where))))


def filters():
    print("   the same under every filter")
    lines = [*pair(NEW, NOW - 5 * HOUR), *(e for n in range(N.LEAST["missing"]) for e in visit(OLD[0], NOW - (N.LEAST["missing"] - n) * HOUR, [f"/made-up-{n}"], "made-up-agent/2", "made-up-tls 771"))]
    ends = NOW - 90 * 60                                         # the last line of OLD[0] is after it, one in the choice

    def same():
        a = act(folder(), lines)
        whole = {h["ip"]: h["behaviour"] for h in ask(a)["hosts"]}
        parts = [ask(a, **c) for c in ({"from": ends}, {"kind": "missing"}, {"sig": "made-up-agent/2 | made-up-tls 771"}, {"host": OLD[0]})]
        seen = [(h["ip"], h["behaviour"]) for o in parts for h in o["hosts"]]
        return whole[OLD[0]]["key"] == "scan" and any(ip == OLD[0] for ip, _b in seen) and all(whole[ip] == b for ip, b in seen), (whole, seen)

    def filtered(self, got, asof):
        return collections.defaultdict(lambda: N.OPEN, N.named(r for r in self.base(got)["rows"] if ends <= r.e.t <= asof))
    held("a host has the same name whatever is chosen", same, C.Activity, "_names", filtered, "named from the chosen lines")
    a = act(folder(), lines)
    o = ask(a)
    ok("as of a moment before the last sign: the name it had then", row_of(ask(a, asof=ends - HOUR), OLD[0])["behaviour"]["key"] == "open" and row_of(o, OLD[0])["behaviour"]["key"] == "scan", row_of(o, OLD[0])["behaviour"])
    ok("the tiles add up to the hosts", sum(t["value"] for t in o["behaviours"]) == o["numbers"]["hosts"] == 3, o["behaviours"])
    one = ask(a, behaviour="scan")
    ok("a tile chosen: its hosts and no other", {h["ip"] for h in one["hosts"]} == {h["ip"] for h in o["hosts"] if h["behaviour"]["key"] == "scan"} and one["numbers"]["hosts"] == next(t["value"] for t in o["behaviours"] if t["id"] == "scan") >= 1, one["hosts"])
    ok("one host: its name with the signs, the same as in the list", ask(a, host=OLD[0])["host"]["behaviour"]["signs"] and ask(a, host=OLD[0])["host"]["behaviour"]["name"] == row_of(o, OLD[0])["behaviour"]["name"])
    rows = list(csv.DictReader(io.StringIO(a.csv(C.parse({"host": OLD[0]}))[0].decode("utf-8-sig"))))
    ok("the CSV has the name in its last column", {r["Classification"] for r in rows[:-1]} == {N.NAMES["scan"][0]}, rows[:1])
    part = ask(a, host=NEW[0])
    ok("a link is of the whole log, though one host is chosen", [x["hosts"] for x in links(part)] == [2], links(part))


# ---- 2
def forgotten():
    print("2. a visitor whose addresses were forgotten")
    where, last = folder(), K.day(NOW - 20 * DAY + 3 * HOUR)
    ask(act(where, pair(OLD, NOW - 20 * DAY), NOW - 19 * DAY))
    ok("a group is kept: the days, how many hosts, marks", [(r["first"], r["last"], r["hosts"], len(r["marks"])) for r in kept(where)["groups"].values()] == [(K.day(NOW - 20 * DAY), last, 2, len(LIST))], kept(where))
    lines = pair(NEW, NOW - 5 * HOUR)
    link = links(ask(act(where, lines)))[0]
    ok("its story is still kept: the lane names the story, and nothing is said to be forgotten", link["forgotten"] is None and link["lanes"][0]["ip"] is None and link["lanes"][0]["story"] and link["lanes"][0]["day"] == last and link["lanes"][0]["hosts"] == 2, link["lanes"][:1])
    os.remove(os.path.join(where, activity_cases.FILE))

    def told():
        link = links(ask(act(where, lines)))[0]
        return (link["forgotten"] == {"groups": 1, "hosts": 2, "last": last} and [(x["ip"], x["story"], x["day"]) for x in link["lanes"]][0] == (None, None, last)
                and [x["ip"] for x in link["lanes"]] == [None, *NEW]), link
    held("the story is gone too: how many hosts, and the day, without an address", told, K.activity_story, "nearest", lambda *_a: None, "nothing is ever compared")
    ok("another list: not the same visitor", links(ask(act(where, pair(NEW, NOW - 5 * HOUR, paths=OTHER))))[0]["forgotten"] is None)
    alone(where, last)
    crowd = folder()
    shutil.copy(os.path.join(where, K.FILE), crowd)
    link = links(ask(act(crowd, pair([f"192.0.2.{i}" for i in range(1, N.LANES + 5)], NOW - 2 * DAY, HOUR))))[0]
    ok(f"with an earlier group there are {N.LANES} lanes too, its own among them, and 5 more hosts are told", len(link["lanes"]) == N.LANES and link["lanes"][0]["ip"] is None and all(x["ip"] for x in link["lanes"][1:]) and link["lanes_more"] == 5,
       (len(link["lanes"]), link["lanes_more"]))
    o = ask(act(where, lines))
    ok("the page says since when it remembers", o["groups"] == {"state": "ok", "full": False, "from": K.day(NOW - 19 * DAY)}, o["groups"])


def alone(before, last):
    """before: a folder that holds the group of OLD and not its case."""
    print("   one host alone that repeats it")

    def one(cases=None, signins=(), asof=None, **more):
        """(its link in the story, in the list of hosts, in the host's own answer, all links)."""
        where = folder()
        shutil.copy(os.path.join(before, K.FILE), where)
        if cases is not None:
            with open(os.path.join(where, activity_cases.FILE), "wb") as f:
                f.write(cases)
        a, choice = act(where, visit(NEW[0], NOW - 5 * HOUR, **more), signins=signins), {} if asof is None else {"asof": asof}
        o = ask(a, **choice)
        return next(iter(links(o)), None), row_of(o, NEW[0])["link"], ask(a, host=NEW[0], **choice)["host"]["link"], o

    def found():
        link, listed, own, o = one()
        ident = next((s["id"] for s in o["stories"] if s["link"]), None)
        return (link is not None and (link["hosts"], link["strength"], link["forgotten"]) == (1, "strong", {"groups": 1, "hosts": 2, "last": last}) and [x["key"] for x in link["same"]] == ["order", "client"]
                and [(x["ip"], x["day"]) for x in link["lanes"]] == [(None, last), (NEW[0], None)] and listed == own == {"story": ident, "strength": "strong"}), (link, listed, own)
    held("linked, strongly: one host, its lane under the earlier one's; the list of hosts and the host's own answer tell it too", found, K.Groups, "finder", lambda _self, _kept: lambda _trace: [], "nothing is looked for")
    link, listed, own, _o = one(paths=OTHER)
    ok("another list: no link", link is listed is own is None, link)
    link, listed, _own, _o = one(ua="made-up-agent/2", tls="made-up-tls 771")
    ok("the same list with another client signature: moderately, and it says what differs", link is not None and link["strength"] == listed["strength"] == "moderate" and [(x["key"], x["same"]) for x in link["same"]] == [("order", True), ("client", False)], link)
    link, *_rest = one(paths=LIST[::-1])
    ok("…in another order: that is what it says", link is not None and link["same"][0]["key"] == "list", link)
    link, *_rest = one(tls="")
    ok("…without a signature to compare: moderately, and no word on it", link is not None and link["strength"] == "moderate" and [x["key"] for x in link["same"]] == ["order"], link)

    def signed():
        out = [one(signins=[(t, NEW[0], True, USER)], asof=asof)[:3] for t, asof in ((NOW - 6 * HOUR, None), (NOW - HOUR, None), (NOW - HOUR, NOW - 2 * HOUR))]
        return all(x is None for three in out for x in three), out
    held("somebody signed in from it, before, after, or after the moment that is looked at: no link", signed, C.Activity, "_signed", staticmethod(lambda _b, _asof: frozenset()), "who signed in is not spared")
    link, listed, profile, o = one(cases=b"{")
    ok("the cases cannot be read: nobody is told to be forgotten, so one host alone has no link", link is listed is profile is None and any(s["name"] == "Cases" and not s["ok"] for s in o["sources"]), link)
    where = folder()
    shutil.copy(os.path.join(before, K.FILE), where)
    was = raw(where)
    with open(os.path.join(where, activity_cases.FILE), "wb") as f:
        f.write(b"{")
    told = links(ask(act(where, pair(NEW, NOW - 5 * HOUR))))
    ok("…two hosts are linked all the same, without earlier ones, and no group is taken in or lost", len(told) == 1 and told[0]["forgotten"] is None and [x["ip"] for x in told[0]["lanes"]] == [*NEW] and raw(where) == was, told)


# ---- 3
def honest():
    print("3. who signed in")
    copies = ("192.0.2.41", "198.51.100.42")
    lines = [*visit(HONEST, NOW - 6 * HOUR), *pair(copies, NOW - 5 * HOUR)]      # the same list, browser and TLS: copied whole

    def left_alone(signed_in):
        where = folder()
        o = ask(act(where, lines, signins=[(signed_in, HONEST, True, USER)]))
        mine, ls = row_of(o, HONEST), links(o)
        good = (mine["behaviour"]["key"] in ("open", "calm") and mine["link"] is None and ls and all(x["hosts"] == 2 for x in ls) and all(row_of(o, ip)["link"] for ip in copies)
                and not any(x["ip"] == HONEST for link in ls for x in link["lanes"]) and "client" not in [x["key"] for link in ls for x in link["same"] if x["same"]]
                and sum(r["hosts"] for r in kept(where)["groups"].values()) == 2)
        return good, (mine["behaviour"], mine["link"], ls, kept(where)["groups"])
    for when, t in (("ten days before", NOW - 10 * DAY), ("an hour before", NOW - 7 * HOUR), ("after it", NOW - HOUR)):
        held(f"somebody signed in from here, {when}: no hostile name, link, lane or group; the two copies are linked", lambda t=t: left_alone(t), C.Activity, "_signed", staticmethod(lambda _b, _asof: frozenset()), "who signed in is not spared")
    ok("one copy and the honest host: no link", not links(ask(act(folder(), [*visit(HONEST, NOW - 6 * HOUR), *visit(copies[0], NOW - 5 * HOUR)], signins=[(NOW - HOUR, HONEST, True, USER)]))))
    where = folder()
    ask(act(where, visit(HONEST, NOW - 6 * HOUR), NOW - 5 * HOUR))
    before = len(kept(where)["groups"])
    ask(act(where, visit(HONEST, NOW - 6 * HOUR), signins=[(NOW - HOUR, HONEST, True, USER)]))
    ok("a group kept before somebody signed in from there goes", (before, len(kept(where)["groups"])) == (1, 0), before)
    where = folder()
    ask(act(where, visit(HONEST, NOW - 9 * DAY), NOW - 8 * DAY))
    before = len(kept(where)["groups"])
    ask(act(where, visit(NEW[0], NOW - HOUR, ["/"]), signins=[(NOW - HOUR, HONEST, True, USER)]))
    ok("…also when its lines have left the log", (before, len(kept(where)["groups"])) == (1, 0), before)


# ---- 4
def unchanged():
    print("4. the stories and the bell")
    logs = [G.make(300, 7, seed) for seed in (1, 2, 3)]

    def same():
        for log in logs:
            plain = S.stories(log.events, log.facts, log.now, G.kind, G.tls_class)
            told = S.stories(log.events, {**log.facts, "links": True, "signed": ()}, log.now, G.kind, G.tls_class)
            bare = [{k: v for k, v in s.items() if k not in ("link", "trace")} for s in told]
            if any("link" in s or "trace" in s for s in plain) or json.dumps(plain, sort_keys=True, default=str) != json.dumps(bare, sort_keys=True, default=str) or S.bell(plain, {}) != S.bell(told, {}):
                return False, ([s["id"] for s in plain], [s["id"] for s in told])
        return True, ""
    held("the same to the byte with the links and without", same, S._Links, "of_story", lambda _self, keys: keys.append("made-up") or (None, None), "a link adds a host to its story")
    told = [s for s in S.stories(logs[0].events, {**logs[0].facts, "links": True}, logs[0].now, G.kind, G.tls_class) if s["link"]]
    ok("…on logs that have linked hosts", told and any({f"192.0.2.{11 + n}" for n in range(8)} & set(s["trace"]["began"]) for s in told), len(told))


# ---- 5
def trace(words, t, ips=("a", "b")):
    return {"list": list(words), "slow": False, "client": f"{AGENT}\n{TLS}", "began": dict.fromkeys(ips, t), "ended": dict.fromkeys(ips, t + 60)}


def made(ident, words, t):
    return {"id": ident, "absorbed": [], "trace": trace(words, t)}


def the_file():
    print("5. the file")
    lines = [*visit(HONEST, NOW - 6 * HOUR, OTHER, "made-up-agent/2"), *pair(NEW, NOW - 5 * HOUR)]
    tokens = [f"GET {p}" for p in LIST]
    plain = [hashlib.sha256(x.encode()).hexdigest()[:16] for x in (*tokens, *LIST, *NEW, f"{AGENT}\n{TLS}")]

    def nothing_told():
        where = folder()
        ask(act(where, lines, signins=[(NOW - HOUR, HONEST, True, USER)]))
        text = raw(where).decode()
        there = [x for x in (*NEW, HONEST, *LIST, *OTHER, *(p.strip("/") for p in LIST), AGENT, TLS, USER, *plain) if x in text]
        return not there and len(kept(where)["groups"]) > 0, there
    held("no address, no path, no signature, no account in it, nor the plain hash of one", nothing_told, K.Groups, "mark", lambda _self, _use, text: hashlib.sha256(text.encode()).hexdigest()[:16], "hashed without the key")
    held("…nor anything of them as text", nothing_told, K.Groups, "mark", lambda _self, _use, text: text, "a path kept as text")
    where = folder()
    ask(act(where, lines))
    ok("its owner's alone, and no temporary file beside it", os.stat(os.path.join(where, K.FILE)).st_mode & 0o777 == 0o600 and not any("tmp" in n for n in os.listdir(where)), os.listdir(where))
    was = os.stat(os.path.join(where, K.FILE))
    ask(act(where, lines))
    ok("nothing new: not written again", os.stat(os.path.join(where, K.FILE)).st_ino == was.st_ino)
    g = K.Groups(folder(), lambda: SECRET, lambda: True)
    ok("one text gives another mark for each use", len({g.mark(use, "made up") for use in ("id", "mark", "client", "check")}) == 4)
    print("   180 days")
    last = NOW + 60

    def ends():
        where, audit = folder(), Audit()
        g = K.Groups(where, lambda: SECRET, lambda: True)
        g.update([made("a", tokens, NOW)], NOW, audit)
        read = [len(g.read(last + n * DAY)["groups"]) for n in (180, 181)]
        g.update([], last + 180 * DAY, audit)
        held_still = len(kept(where)["groups"])
        g.update([], last + 181 * DAY, audit)
        return (read, held_still, len(kept(where)["groups"]), audit.added) == ([1, 0], 1, 0, []), (read, held_still, kept(where), audit.added)
    held("day 180: there. Day 181: not read and not written again, though nothing was purged", ends, K, "KEEP", 400, "it is kept longer")
    where, audit = folder(), Audit()
    K.Groups(where, lambda: SECRET, lambda: True).update([made("a", tokens, NOW), made("b", tokens, NOW + 100 * DAY)], NOW + 100 * DAY, audit)
    gone = [K.drop_old(where, audit, last + n * DAY) for n in (180, 181, 181)]
    ok("the daily purge takes it off the disk, once, with one entry that has the count and nothing else", gone == [0, 1, 0] and len(kept(where)["groups"]) == 1 and [e for e, _k in audit.added] == ["activity_groups_purged"] and "1 group" in audit.added[0][1]["detail"], (gone, audit.added))
    print("   the secret")
    where, audit = folder(), Audit()
    K.Groups(where, lambda: SECRET, lambda: True).update([made("a", tokens, NOW)], NOW, audit)
    other = K.Groups(where, lambda: b"another", lambda: True)
    ok("another REF_SECRET: the groups say nothing any more", other.read(NOW) == {"state": "ok", "full": False, "from": None, "groups": {}}, other.read(NOW))
    other.update([made("b", tokens, NOW)], NOW + DAY, audit)
    ok("…they are dropped, which is recorded once, and it remembers from that day", len(kept(where)["groups"]) == 1 and kept(where)["from"] == K.day(NOW + DAY) and [e for e, _k in audit.added] == ["activity_groups_dropped"], (kept(where), audit.added))
    for label, a, state in (("no REF_SECRET", act(folder(), lines, secret=None), "unset"), ("nothing may be kept", act(folder(), lines, able=False), "off")):
        o = ask(a)
        ok(f"{label}: nothing is written, the page says {state!r}, and the hosts of the log are linked all the same", o["groups"] == {"state": state, "full": False, "from": None} and not os.path.exists(a.groups.path) and links(o), o["groups"])
    print("   full, damaged, not writable")
    where, audit = folder(), Audit()
    g = K.Groups(where, lambda: SECRET, lambda: True)
    many = [made(f"s-{i}", [f"GET /{i}-{n}" for n in range(5)], NOW - (150 if i == 7 else i % 100) * DAY) for i in range(N.GROUPS + 1)]
    for _ in range(2):
        g.update(many, NOW, audit)
    o = g.read(NOW)
    ok(f"{N.GROUPS + 1} groups: {N.GROUPS} are kept, the one quiet longest goes, and it is told and recorded once", len(o["groups"]) == N.GROUPS and o["full"] and g.mark("id", "s-7") not in o["groups"] and [e for e, _k in audit.added] == ["activity_groups_full"], (len(o["groups"]), o["full"], audit.added))
    good = {"format": K.FORMAT, "check": "x", "from": "2027-01-01", "full": False, "groups": {"0" * 16: {"first": "2027-01-01", "last": "2027-01-01", "hosts": 1, "slow": False, "marks": ["0" * 16], "client": None}}}
    bad = {"cut off": b"{", "no object": b"[]", "very deep": b"[" * 100000, "another format": json.dumps({**good, "format": 99}).encode(),
           "a path in it": json.dumps(good).replace('["' + "0" * 16, '["/made-up').encode(), "too large": b" " * (K.MOST_BYTES + 1)}

    def left():
        out = {}
        for name, data in bad.items():
            where = folder()
            with open(os.path.join(where, K.FILE), "wb") as f:
                f.write(data)
            o = ask(act(where, pair(NEW, NOW - 5 * HOUR)))
            out[name] = o["groups"]["state"], len(links(o)), raw(where) == data, K.drop_old(where, Audit(), NOW)
        return set(out.values()) == {("damaged", 1, True, 0)}, out
    load = K.Groups._load

    def forgiving(self):
        try:
            return load(self)
        except K.Damaged:
            return None
    held("a damaged or unknown file: told, never written over, and the page goes on", left, K.Groups, "_load", forgiving, "taken for an empty one")
    where, said = folder(), []
    a = act(where, pair(NEW, NOW - 5 * HOUR))
    with mock.patch.object(K, "write_json", side_effect=OSError("made up")), mock.patch.object(K._log, "error", lambda *x: said.append(x)):
        o = ask(a)
        a.groups.update([], NOW, Audit())
        a.groups.update([made("a", tokens, NOW)], NOW, Audit())
    ok("it cannot be written: told on the page, once in the service's log", o["groups"]["state"] == "damaged" and len(said) == 1, (o["groups"], len(said)))
    a.groups.update([made("a", tokens, NOW)], NOW, Audit())
    ok("…and good again when it can", a.groups.read(NOW)["state"] == "ok" and len(kept(where)["groups"]) == 1)


def taken(where):
    """Whether somebody holds this folder now."""
    fd = os.open(where, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def writers():
    print("   one writer at a time")
    cases, found = activity_cases, S.stories(visit(NEW[0], NOW - 5 * HOUR), {}, NOW, G.kind, G.tls_class)
    jobs = {"groups": (K, K.Groups, "_load", lambda where: K.Groups(where, lambda: SECRET, lambda: True).update([made("a", ["GET /made-up"], NOW)], NOW, Audit()), K.drop_old),
            "cases": (cases, cases.Cases, "read", lambda where: cases.Cases(where).update(found, NOW), cases.drop_old)}
    for what, (module, store, name, hourly, purge) in jobs.items():
        load, write = getattr(store, name), module.write_json

        def same(load=load, write=write, module=module, store=store, name=name, hourly=hourly, purge=purge):
            where, steps = folder(), []
            with (mock.patch.object(store, name, lambda self: steps.append(("read", taken(where))) or load(self)),
                  mock.patch.object(module, "write_json", lambda path, data: steps.append(("write", taken(where))) or write(path, data))):
                hourly(where)
                gone = purge(where, Audit(), NOW + 400 * DAY)
            return (steps, gone) == ([("read", True), ("write", True)] * 2, 1), (steps, gone)
        held(f"the {what}: the hourly update and the daily purge read and write under the one lock", same, module, "one_writer", lambda _folder: threading.Lock(), "each its own lock")
    where = folder()
    other = [sys.executable, "-c", "import fcntl, os, sys; fcntl.flock(os.open(sys.argv[1], os.O_RDONLY), fcntl.LOCK_EX | fcntl.LOCK_NB)", where]
    with K.one_writer(where):
        during = subprocess.run(other, capture_output=True, text=True, timeout=30, check=False)
    after = subprocess.run(other, capture_output=True, text=True, timeout=30, check=False)
    ok("…it holds for another process too, and is free again afterwards", "BlockingIOError" in during.stderr and after.returncode == 0, (during.stderr[-200:], after.stderr[-200:]))


# ---- 6
def fast():
    print("6. the time")
    log = G.make(30000, 7, 5)
    full = folder()
    K.Groups(full, lambda: SECRET, lambda: True).update([made(f"s-{i}", [f"GET {p}" for p in LIST] if i < 40 else [f"GET /made-up-{i % 24}-{n}" for n in range(40)], NOW - 20 * DAY) for i in range(N.GROUPS)], NOW - 19 * DAY, Audit())

    def first(with_them):
        where = folder()
        shutil.copy(os.path.join(full, K.FILE), where)
        a = act(where, log.events, log.now, log.facts["signins"], able=with_them)
        began = time.perf_counter()
        ask(a)
        return time.perf_counter() - began
    was, step = gc.get_threshold(), sys.getswitchinterval()
    gc.set_threshold(50000, 20, 100)                             # as loader_gate.configure() sets both
    sys.setswitchinterval(0.001)
    pairs = []
    try:
        for n in range(3):
            took = {}
            for with_them in (True, False) if n % 2 else (False, True):
                if with_them:
                    took[True] = first(True)
                    continue
                with mock.patch.object(S._Links, "of_story", lambda _self, _keys: (None, None)), mock.patch.object(N, "named", lambda *_a: collections.defaultdict(lambda: N.OPEN)):
                    took[False] = first(False)
            pairs.append((took[False], took[True]))
    finally:
        gc.set_threshold(*was)
        sys.setswitchinterval(step)
    more = statistics.median(b - a for a, b in pairs)
    print(f"     {len(log.events)} lines, {N.GROUPS} groups: " + ", ".join(f"{a:.2f} s without, {b:.2f} s with" for a, b in pairs))
    ok(f"names, links and groups add {MORE_S} s at most to the first answer", len(log.events) >= 140000 and more <= MORE_S, (len(log.events), more))


try:
    C.offline_networks.of = lambda ip: ("AS64496 Example Hosting", "Exampleland")
    common()
    limits()
    filters()
    forgotten()
    honest()
    unchanged()
    the_file()
    writers()
    fast()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
