#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The attack stories of LG Activity and their cases (activity_story.py, activity_cases.py), on made-up logs (activity_made_up.py).
1 the arithmetic: each figure at its bound and just under it
2 labelled logs at 300 and 30,000 lines a day: a table of hits and false alarms for each detector, with the limits it must hold; each
  attack is one story; many machines with one public list, and known scanners, are no attacker
3 each detector at its number and one below
4 nobody teaches us that scanning is ordinary: slowly rising noise, strangers, one signed-in address; an address many share
5 a story grows and keeps its id; two that turn out to be one; the bell, and what a taken case still rings for
6 every cap; the file of the cases: the owner's alone, damaged is said, the purge, its largest size
7 the words: no address and no account in the bell, no account in a sentence; a story changes nothing that it was given
8 the memory of visitors is not connected to the stories
9 the time for a week of 30,000 lines a day
10 cases: administrators only, the result from the list, the note, the tick for a new password, an audit entry for each change; a
   refused change writes nothing; what opens a closed case by itself and what does not; when a story is called quiet; the order
No server, no database, no real log.
Run: .venv/bin/python -B tests/check_activity_story.py"""
import ast
import collections
import copy
import ipaddress
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
import activity_made_up as G  # noqa: E402
import activity_cases as K  # noqa: E402
import activity_story as S  # noqa: E402
import visitor_memory as M  # noqa: E402
import visitors as V  # noqa: E402
from flask import Flask, g  # noqa: E402

checks, fails = 0, []
NOW, HOUR, DAY = G.NOW, 3600, 86400
ONE, TWO, THREE = "192.0.2.10", "198.51.100.20", "203.0.113.30"
SECONDS = 15                                 # for a week of 30,000 lines a day
tmp = tempfile.mkdtemp(prefix="lg-activity-story-")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def asked(path, t=NOW - HOUR, ip=ONE, status=302, method="GET"):
    return G.Event(t, ip, method, path, status, 5, 100, "", "", "")


def hello(reason, t=NOW - HOUR, ip=ONE):
    return G.Event(t, ip, "", reason, 0, None, None, "", "", "")


def wanted(ip, paths, t, gap=3):
    return [asked(p, t + gap * n, ip) for n, p in enumerate(paths)]


def look(events, kept=None, **facts):
    return S.look(events, facts, NOW, G.kind, G.tls_class, kept)


def whats(events, **facts):
    """The detectors that spoke, over all stories."""
    return {s["what"] for x in look(events, **facts)["stories"] for s in x["steps"]}


def arithmetic():
    print("\n1. The arithmetic")
    miss, page = [(True, f"/x{n}") for n in range(6)], [(False, f"/p{n}") for n in range(6)]
    ok("guess: speaks at the fourth different miss, not at the third", S.careful(miss[:3], 0.05)[0] is None and S.careful(miss[:4], 0.05)[0] == 3)
    ok("guess: the same miss again counts once", S.careful([miss[0]] * 50, 0.05)[0] is None)
    ok("guess: open pages in between weigh against it", S.careful([miss[0], page[0], miss[1], page[1], miss[2], miss[3]], 0.05)[0] is None)
    ok("guess: pages first give no credit", S.careful(page + miss[:4], 0.05)[0] == 9)
    ok("guess: where our own people miss often, more is needed", S.careful(miss[:5], 0.2)[0] is None)
    a = list("abcdefg")
    ok("alike: six of seven 0.92, one of six exchanged 0.83, two of six 0.67",
       [round(S.alike(x, y), 2) for x, y in ((a[:6], a), (a[:6], [*a[:5], "x"]), (a[:6], [*a[:4], "x", "y"]))] == [0.92, 0.83, 0.67])
    ok("alike: nothing in common, and nothing at all", S.alike("ab", "cd") == 0 and S.alike("", "") == 0)
    ok("order: the same 1, one left out 6/7, turned round 1/7", [S.same_order(a, a), S.same_order(a, a[:6]), S.same_order(a, a[::-1])] == [1, 6 / 7, 1 / 7])
    clock = [n * 4 * HOUR + (-1) ** n * 300 for n in range(10)]
    ok("beat: every four hours, give or take minutes", S.beat(clock) is not None)
    ok("beat: a missed one does no harm", S.beat(clock[:4] + clock[5:] + [40 * HOUR, 44 * HOUR]) is not None)
    ok("beat: eight gaps are needed, and six hours", S.beat(clock[:8]) is None and S.beat([n * 300 for n in range(20)]) is None)
    ok("beat: irregular visits, and bursts, are none", S.beat([0, 2e3, 9e3, 11e3, 30e3, 31e3, 50e3, 70e3, 71e3, 99e3]) is None
       and S.beat([d * 6000 + n * 600 for d in range(6) for n in range(3)]) is None)
    ok("usual level: 20 at least, three times and four spreads above", S.above_usual(31, [2] * 20) == 2 and S.above_usual(19, [0] * 20) is None
       and S.above_usual(40, [20] * 20) is None and S.above_usual(100, [40, 5, 90, 60, 10, 80] * 3) is None)
    rows = [(n * DAY, f"t{n}") for n in range(6)]
    ok("list: one request a day builds one list, however long; after a week without it begins anew",
       [len(x) for x in S.lists(rows[:4])] == [4] and [len(x) for x in S.lists(rows)] == [6] and S.lists([rows[0], rows[1], (20 * DAY, "t2"), (20 * DAY + 5, "t3")]) == [])
    # it was [3, 3]: a list of three is under FAMILY_LEAST, so nobody who kept to three a visit was ever compared with anybody
    ok("list: a pause after four things closes it, after three it goes on", [[len(x) for x in S.lists([(n, f"t{n}") for n in range(k)] + [(9000 + n, f"u{n}") for n in range(k)])]
                                                                             for k in (4, 3)] == [[4, 4], [6]])
    ok("list: small visits around a large one are one list, the large one its own", sorted(len(x) for x in S.lists([*rows[:2], *((2.5 * DAY + n, f"u{n}") for n in range(5)), *rows[3:]])) == [5, 5])
    ok("list: weak signs do not add up over days; within one visit they count", S.lists([(n * DAY, f"t{n}", n, "weak") for n in range(6)]) == []
       and [len(x) for x in S.lists([(n, f"t{n}", n, "weak") for n in range(6)])] == [6])
    ok("list: 40 things at most, and none that ended before the time asked for", [len(x) for x in S.lists([(n * DAY, f"t{n}") for n in range(60)])] == [40]
       and S.lists(rows, 5 * DAY + 1) == [] and [len(x) for x in S.lists(rows, 5 * DAY)] == [6])
    ok("order: by the shorter list, a part in the same order is 1, turned round 1/4", [S.same_order(a, x, min) for x in (a[:4], a[3::-1])] == [1, 1 / 4])
    ok("token: the address that asked is taken out, the versions stay",
       S.token(hello("read tcp 192.0.2.1:443->198.51.100.7:50123: i/o timeout"), True) == "read tcp N->N: i/o timeout"
       and S.token(hello("no certificate available for '2001:db8::7'"), True) == "no certificate available for 'N'" and "[302 301]" in S.token(hello(G.OLD), True))


EXPECTED = (("turner", "family"), ("careful", "guess"), ("spray", "aimed"), ("spray", "spray"), ("decoy", "decoy"), ("entered", "in"), ("entered", "change"), ("crowd", "many"), ("drip", "family"))


def of_attack(log, story):
    """The attacks a story holds: by its addresses, and by the labels of its steps' lines."""
    ips = set(story["ips"])
    return {a for a, mine in log.where.items() if ips & {M.key(ip) for ip in mine}} | {log.labels[i] for s in story["steps"] for i in s["events"]} - {""}


def measured(per_day, seeds):
    """(hits, false alarms, wrong) over some seeds: hits[(attack, detector)], false[detector], wrong: what is no single story."""
    hits, false, wrong = collections.Counter(), collections.Counter(), []
    for seed in seeds:
        log = G.make(per_day, 7, seed)
        got = S.stories(log.events, log.facts, log.now, G.kind, G.tls_class)
        by = collections.defaultdict(list)
        for s in got:
            attacks = of_attack(log, s)
            for a in attacks:
                by[a].append(s)
            if len(attacks) > 1:
                wrong.append((seed, "joined", sorted(attacks)))
            if not attacks:
                false.update({x["what"] for x in s["steps"]})
        wrong += [(seed, a, len(by[a])) for a in G.ATTACKS if len(by[a]) != (a != "scanners")]
        for a, what in EXPECTED:
            hits[(a, what)] += any(x["what"] == what for s in by[a] for x in s["steps"])
        for a in ("turner", "spray", "drip"):
            if by[a] and set(by[a][0]["ips"]) != {M.key(ip) for ip in log.where[a]}:
                wrong.append((seed, a, "not all of its addresses"))
        if got and got[0]["stage"] != 4:
            wrong.append((seed, "first", got[0]["title"]))
    return hits, false, wrong


def labelled():
    print("\n2. Labelled logs")
    for per_day, seeds in ((300, range(1, 11)), (30000, range(1, 3))):
        hits, false, wrong = measured(per_day, seeds)
        n = len(seeds)
        print(f"     {per_day} lines a day, {n} weeks\n     {'detector':10}{'attack':10}{'found':>8}{'false alarms':>14}")
        for a, what in EXPECTED:
            print(f"     {what:10}{a:10}{f'{hits[(a, what)]}/{n}':>8}{false[what]:>14}")
        print(f"     others, false alarms: {({k: v for k, v in false.items() if k not in dict((w, a) for a, w in EXPECTED)}) or 'none'}")
        for a, what in EXPECTED:
            ok(f"{per_day} a day: {what} finds {a} in every week", hits[(a, what)] == n, hits)
        ok(f"{per_day} a day: at most one false story a week, and none that needs a person",
           sum(false.values()) <= n and not {"aimed", "in", "inside", "change", "decoy", "silent"} & set(false), false)
        ok(f"{per_day} a day: each attack is one story with all its addresses, none is joined with another, the scanners are none, who got in stands first", not wrong, wrong)
    log = G.make(300, 7, 1)
    turner = next(s for s in S.stories(log.events, log.facts, log.now, G.kind, G.tls_class) if "192.0.2.11" in s["ips"])
    said = " ".join(turner["why"])
    ok("the group that takes turns: eight addresses, in order, none came back, likely one; nothing to do",
       all(w in said for w in ("8 hosts", "in the same order", "no host returned", "Likely one actor", "No action required")) and not turner["person"] and turner["level"] == "medium", turner["why"])
    ok("every step but a log's own names its lines, and they are its own", all(x["events"] and {log.labels[i] for i in x["events"]} == {"turner"} for x in turner["steps"]), turner["steps"])
    quiet = G.make(300, 7, 1, attacks=(), silent=True)
    got = S.stories(quiet.events, quiet.facts, quiet.now, G.kind, G.tls_class)
    ok("a silent log, and nothing else: one story that needs a person", [(s["needs"], s["ips"]) for s in got] == [(["silent"], [])], got)
    quiet = G.make(300, 7, 1, attacks=())
    ok("ordinary days: no story at all", S.stories(quiet.events, quiet.facts, quiet.now, G.kind, G.tls_class) == [])
    lines = [(e, V.entry(G.caddy(e))) for e in log.events[:400]]
    ok("the made-up events are what visitors.py reads from Caddy's lines", all(x and tuple(e[:5]) == tuple(x) for e, x in lines), [x for x in lines if not x[1] or tuple(x[0][:5]) != tuple(x[1])][:2])
    if hasattr(V, "Event"):
        ok("the made-up event has the fields of visitors.Event", V.Event._fields == G.Event._fields)


def tries(who, ips, t=NOW - 5 * HOUR, each=1):
    return [(t + 60 * n + k, ip, False, who) for n, ip in enumerate(ips) for k in range(each)]


def many_ips(n):
    return [f"192.0.2.{x + 1}" for x in range(n)]


def drip(ip, paths, ago, hours=0.0):
    """One request a day, the first so many days ago."""
    return [asked(p, NOW - (ago - n) * DAY + hours * HOUR, ip) for n, p in enumerate(paths)]


def slow():
    seven = (*G.LIST, "/q1", "/q2")
    hosts = ["192.0.2.10", "198.51.100.20", "203.0.113.30", "2001:db8:5::1"]
    spread = [e for n, ip in enumerate(hosts) for e in drip(ip, seven[:7 - n], 6.5 - n, 3 * n)]
    got = look(spread)["stories"]
    ok("slow: four hosts, one request a day each, begun on different days: one story with all four", len(got) == 1 and len(got[0]["ips"]) == 4 and "family" in {s["what"] for s in got[0]["steps"]}, got)
    said = " ".join(got[0]["why"])
    ok("slow: it says so: a few at a time, in order, likely one actor; not that no host returned", all(w in said for w in ("4 hosts", "same list of 7 in the same order", "a few at a time", "Likely one actor"))
       and "no host returned" not in said and got[0]["level"] == "medium" and not got[0]["person"], got[0]["why"])
    ok("slow: two hosts are enough, from the fourth thing on", len(look(drip(ONE, seven[:4], 4.5) + drip(TWO, seven[:4], 4.2))["stories"]) == 1
       and not whats(drip(ONE, seven[:3], 4.5) + drip(TWO, seven[:3], 4.2)))
    ok("slow: uneven pauses, and three a visit, are no way round", all(len(look(e)["stories"]) == 1 for e in (
        [asked(p, NOW - 6 * DAY + h * HOUR + m, ip) for ip, m in ((ONE, 0), (TWO, 9000)) for p, h in zip(seven, (0, 3, 40, 41, 90, 97, 130))],
        [asked(p, NOW - 6 * DAY + n // 3 * DAY + n % 3 + m, ip) for ip, m in ((ONE, 0), (TWO, 9000)) for n, p in enumerate(seven)])))
    ok("slow: the whole list in another order joins; a part of it in another order does not", len(look(drip(ONE, seven, 7) + drip(TWO, seven[::-1], 6.8))["stories"]) == 1
       and len(look(drip(ONE, seven, 7) + drip(TWO, seven[3::-1], 4.2))["stories"]) == 2)
    ok("slow: different lists stay two", len(look(drip(ONE, seven, 7) + drip(TWO, [f"/o{n}" for n in range(7)], 6.8))["stories"]) == 2)
    far = [f"/l{n}" for n in range(20)]
    ok("slow: longer than a week: one that began twenty days ago and one that began ten days ago", len(look(drip(ONE, far, 20) + drip(TWO, far[:10], 10, 2))["stories"]) == 1)
    crowd = look([e for n, ip in enumerate(many_ips(51)) for e in drip(ip, seven[:5], 5.5, n / 10)])["stories"]
    ok("slow: from 51 hosts it is still an attack, not a list many use; 50 are named", len(crowd) == 1 and (len(crowd[0]["ips"]), crowd[0]["more"]) == (50, 1) and "many" not in {s["what"] for s in crowd[0]["steps"]}, crowd)
    lone = [e for n in range(300) for e in wanted(f"2001:db8:d:{n:x}::1", [f"/{n}/{k}" for k in range(4)], NOW - 6 * DAY + n * 60)]
    ok("slow: 300 quick lists between the two do not push it out", any({ONE, TWO} == set(s["ips"]) for s in look(drip(ONE, seven, 6.9) + lone + drip(TWO, seven[:5], 5))["stories"]))
    daily = [asked(p, NOW - d * DAY - 60 * n - 60 + k, ip, 200 if G.exists(p) else 404) for d in range(13) for n, ip in enumerate(many_ips(20)) for k, p in enumerate(("/", "/login", "/favicon.ico", G.GONE[d % 3]))]
    ok("slow: twenty visitors who come every day for pages of ours, with three old bookmarks, are no story", not whats(daily), whats(daily))
    page = [asked(G.GONE[0], NOW - d * DAY - 60 * n - 60, ip, 404) for d in range(13) for n, ip in enumerate(many_ips(20))]
    shared = look(drip(ONE, (*seven[:4], "/same"), 5.5) + drip(TWO, ("/same", "/o1", "/o2", "/o3", "/o4"), 5.3))["stories"]
    ok("slow: visitors who share one page are not joined by it: twenty ordinary ones are no story, two that each probe a list of their own stay two",
       not whats(page) and [len(s["ips"]) for s in shared] == [1, 1], (whats(page), shared))
    phones = [hello(f"tls: client offered only unsupported versions: [{v}]", NOW - (6 - n) * DAY - h * HOUR, ip) for ip, h in ((ONE, 1), (TWO, 3)) for n, v in enumerate(("302 301", "301", "300", "2ff", "302", "301 300"))]
    ok("slow: nor are two old phones that try once a day", not whats(phones), whats(phones))


def bounds():
    print("\n3. Each detector at its number and one below")
    four = G.LIST[:4]
    ok("guess: four different things that are not here, three are nothing", whats(wanted(ONE, four, NOW - HOUR)) == {"guess"} and not whats(wanted(ONE, four[:3], NOW - HOUR)))
    ok("guess: one a day is seen all the same", whats([asked(p, NOW - (4 - n) * DAY) for n, p in enumerate(four)]) == {"guess"})
    ok("family: four things from two addresses; three from two are nothing",
       "family" in whats(wanted(ONE, four, NOW - 9 * HOUR) + wanted(TWO, four, NOW - HOUR)) and not whats(wanted(ONE, four[:3], NOW - 9 * HOUR) + wanted(TWO, four[:3], NOW - HOUR)))
    ok("family: two lists that share half are not joined", "family" not in whats(wanted(ONE, G.LIST[:4], NOW - 9 * HOUR) + wanted(TWO, G.LIST[2:] + ("/q",), NOW - HOUR)))
    phones = [hello(f"tls: client offered only unsupported versions: [{v}]", NOW - h * HOUR + n, ip) for ip, h in ((ONE, 9), (TWO, 3)) for n, v in enumerate(("302 301", "301", "300", "2ff"))]
    ok("family: two old phones that step down are no family", not whats(phones), whats(phones))
    crowd = [e for n, ip in enumerate(many_ips(51)) for e in wanted(ip, four, NOW - 5 * DAY + n * HOUR)]
    ok("family: from 50 addresses one story, from 51 a list that many use", "family" in whats(crowd[:200]) and whats(crowd) == {"many"}, whats(crowd))
    slow()
    ok("aimed: one account from four new addresses, not from three", "aimed" in whats([], signins=tries("acc-1", many_ips(4))) and not whats([], signins=tries("acc-1", many_ips(3))))
    ok("aimed: not where one address tries on and on", "aimed" not in whats([], signins=tries("acc-1", many_ips(4), each=4)))
    home = [(NOW - 20 * DAY, ip, True, "acc-1") for ip in many_ips(4)]
    ok("aimed: addresses the account signed in from do not count", not whats([], signins=home + tries("acc-1", many_ips(4))))
    ok("spray: three accounts from one address, not two", whats([], signins=[x for a in "abc" for x in tries(a, [ONE])]) == {"spray"} and not whats([], signins=[x for a in "ab" for x in tries(a, [ONE])]))
    names = tries("", many_ips(8), each=3)
    ok("names: 24 in a day where there were none, after 14 days of learning", whats([], signins=names, learned_days=20) == {"names"}
       and not whats([], signins=names, learned_days=13) and not whats([], signins=names[:18], learned_days=20))
    ok("decoy: one try", whats([], decoys=[(NOW - HOUR, ONE)]) == {"decoy"} and not whats([], decoys=[(NOW - 8 * DAY, ONE)]))
    came = [(NOW - HOUR, ONE, True, "acc-1")]
    ok("in: after three failures on that account, not after two", "in" in whats([], signins=tries("acc-1", [ONE], NOW - 2 * HOUR, 3) + came) and not whats([], signins=tries("acc-1", [ONE], NOW - 2 * HOUR, 2) + came))
    ok("in: after guesses at pages, and after a decoy name", "in" in whats(wanted(ONE, four, NOW - 2 * HOUR), signins=came) and {"in", "decoy"} <= whats([], signins=came, decoys=[(NOW - 2 * HOUR, ONE)]))
    ok("in: a clean sign-in from a new address is no story", not whats([], signins=came))
    group = look(wanted(TWO, four, NOW - 9 * HOUR) + wanted(THREE, four, NOW - 6 * HOUR) + wanted(ONE, four, NOW - 3 * HOUR), signins=[*tries("acc-1", [TWO], NOW - 8 * HOUR, 2), *tries("acc-2", [THREE], NOW - 5 * HOUR), *came])["stories"]
    ok("in: the failures came from other addresses with the same list: one story, on top", len(group) == 1 and "in" in group[0]["needs"] and set(group[0]["ips"]) == {ONE, TWO, THREE} and group[0]["level"] == "high", group)
    inside = wanted(ONE, four, NOW - 2 * HOUR) + [asked("/overview", NOW - HOUR, status=200)]
    ok("inside: a page behind the sign-in answered somebody who guessed; an open one is nothing", "inside" in whats(inside)
       and "inside" not in whats(inside[:-1] + [asked("/login", NOW - HOUR, status=200)]))
    facts = {"signins": tries("acc-1", [ONE], NOW - 9 * DAY / 2, 3) + [(NOW - 4 * DAY, ONE, True, "acc-1")], "learned_days": 20}
    changed = look([], **facts, changes=[(NOW - 3 * DAY, "user_role", "acc-1", ONE), (NOW - 3 * DAY, "user_role", "acc-2", TWO)])["stories"]
    ok("change: what that account did from there, said to be its first; nobody else's", [s["what"] for s in changed[0]["steps"]] == ["in", "change"] and "first time" in changed[0]["steps"][1]["text"] and changed[0]["stage"] == 4, changed)
    line = [asked("/", NOW - 600, status=302)]
    ok("silent: answered five minutes after the last line, not four", whats(line, answered=NOW - 300) == {"silent"} and not whats([asked("/", NOW - 250, status=302)], answered=NOW - 10))
    ok("silent: a log that became shorter, and an entry not written", whats(line, lost=[(NOW - HOUR, "short"), (NOW - HOUR, "audit")]) == {"silent"})
    days = [asked("/", hour + n, status=302) for hour in range(int(NOW - 20 * DAY), int(NOW - 7 * HOUR), HOUR) for n in range(5)]
    ok("quiet: seven hours without a line where 35 are usual, not three hours", whats(days) == {"quiet"} and not whats(days + [asked("/", NOW - 3.5 * HOUR)]), whats(days))
    own = look(wanted(ONE, four, NOW - HOUR), own={ONE}, ours={ONE})["stories"][0]
    ok("our own data: said; a device of our own constituency needs a person", own["person"] and own["needs"] == ["ours"] and any("Shadowserver" in w for w in own["why"]), own)
    beats = [e for d in range(12) for e in wanted(ONE, [f"/b{d}"], NOW - 3 * DAY + d * 5 * HOUR)]
    ok("beat: said of a visitor that comes like a clock", any("Regular intervals" in w for w in look(beats)["stories"][0]["why"]))
    noise = [asked(f"/n{d}-{n}", NOW - HOUR - d * DAY + n, G.OFFICE) for d in range(1, 21) for n in range(2)]
    ok("above the usual level: a sentence, no story of its own", any("baseline for this hour 2." in w for w in next(s for s in look(noise + wanted(ONE, [f"/m{n}" for n in range(30)], NOW - HOUR, 1))["stories"] if ONE in s["ips"])["why"]))
    ours = collections.Counter({("Chrome", G.TLS13): 50})
    ok("a browser that does not fit: two points; one of ours never", S.misfit({(G.CHROME, "771 47 http/1.1")}, ours) and not S.misfit({(G.CHROME, G.TLS13)}, ours)
       and not S.misfit({(G.CHROME, "772 4867 h2")}, ours) and not S.misfit({("curl/8.1", "772 4865 h2")}, ours))
    two = [e for ip, start in ((ONE, 0), ("192.0.2.77", 900)) for d in range(12) for e in wanted(ip, [f"/{ip[-1]}{d}"], NOW - 3 * DAY + d * 5 * HOUR + start)]
    ok("two weak likenesses join (one network and the same beat), one does not", len(look(two)["stories"]) == 1
       and len(look(wanted(ONE, four, NOW - 9 * HOUR) + wanted("192.0.2.77", ("/k1", "/k2", "/k3", "/k4"), NOW - HOUR))["stories"]) == 2)


def poisoned():
    print("\n4. Nobody teaches us that scanning is ordinary")
    log = G.make(300, 7, 3, attacks=("turner",))

    def seen(more=(), signins=()):
        got = S.stories([*log.events, *more], {**log.facts, "signins": log.facts["signins"] + list(signins)}, NOW, G.kind, G.tls_class)
        return [s for s in got if "192.0.2.11" in s["ips"] and len(s["ips"]) == 8 and any(x["what"] == "family" for x in s["steps"])]
    ok("without poison it is found", len(seen()) == 1)
    rising = [asked(G.ODD[n % len(G.ODD)], NOW - (28 - d) * DAY + n * 60, f"2001:db8:f{d:x}:{n:x}::1") for d in range(28) for n in range(5 + 3 * d)]
    ok("noise raised slowly over 28 days hides nothing", len(seen(rising)) == 1)
    single = [asked(G.LIST[n % 5], NOW - 5 * DAY + n * 600, f"2001:db8:e:{n:x}::1") for n in range(300)]
    ok("300 strangers who each ask for one thing of the list teach nothing", len(seen(single)) == 1)
    clean = [(NOW - 6 * DAY, TWO, True, "acc-001")]
    ok("one address that signed in and asked for the whole list teaches nothing", len(seen(wanted(TWO, G.LIST, NOW - 5 * DAY), clean)) == 1)
    guesser = [(NOW - 6 * DAY - 60 * n, ip, False, "acc-001") for ip in (TWO, THREE) for n in range(1, 5)] + [(NOW - 6 * DAY, ip, True, "acc-001") for ip in (TWO, THREE)]
    ok("two addresses that guessed their way in teach nothing", len(seen(wanted(TWO, G.LIST, NOW - 5 * DAY) + wanted(THREE, G.LIST, NOW - 5 * DAY), guesser)) == 1)
    r = S._Read([*wanted(TWO, G.GONE, NOW - 5 * DAY), *wanted(THREE, G.GONE, NOW - 5 * DAY)], {"signins": [(NOW - 6 * DAY, TWO, True, "a"), (NOW - 6 * DAY, THREE, True, "b")]}, NOW, G.kind, G.tls_class)
    ok("two addresses of our own people do teach it", S._ordinary(r, set())[0] == {f"GET {p}" for p in G.GONE})
    office = [(NOW - 20 * DAY, G.OFFICE, True, f"acc-{n}") for n in range(5)]
    new = [*tries("acc-new", [G.OFFICE], NOW - 2 * HOUR, 4), (NOW - HOUR, G.OFFICE, True, "acc-new")]
    ok("a shared address: a newcomer who mistypes four times there is no story", not whats([], signins=office + new))
    ok("the same from an address nobody else uses needs a person, unless the browser is known", "in" in look([], signins=new)["stories"][0]["needs"]
       and not look([], signins=new, usual={(NOW - HOUR, "acc-new")})["stories"][0]["person"])
    inside = [x for a in ("x", "y", "z") for x in tries(a, [G.OFFICE], NOW - 3 * HOUR)]
    ok("a shared address where three other accounts were tried first is one", "in" in whats([], signins=office + inside + new))
    with mock.patch.object(M, "SCANNERS_FROM", [ipaddress.ip_network("198.51.100.240/28")]):
        ok("Shadowserver's own networks form no story", not whats(wanted("198.51.100.241", G.LIST, NOW - HOUR)))
    spans = S.ranges(M.SCANNERS_FROM)
    edges = [type(n[0])(i) for n in M.SCANNERS_FROM for i in (int(n[0]) - 1, int(n[0]), int(n[-1]), int(n[-1]) + 1)]
    ok("the search in them says the same as each network by itself, at both ends of each", all(S.within(spans, a) == any(a in n for n in M.SCANNERS_FROM) for a in edges))
    with mock.patch.object(M, "SCANNERS_FROM", Passed(M.SCANNERS_FROM)) as nets:
        S._Read([e for i in range(1, 41) for e in wanted(f"192.0.2.{i}", ("/",), NOW - HOUR)], {}, NOW, G.kind, G.tls_class)
        ok("the list of them is gone through once for each version of IP, not for each address", nets.passed == 2, nets.passed)


class Passed(list):
    """A list that counts how often it is gone through."""
    passed = 0

    def __iter__(self):
        self.passed += 1
        return super().__iter__()


def identity():
    print("\n5. One story, one id")
    store = K.Cases(tempfile.mkdtemp(dir=tmp))
    a, b = wanted(ONE, G.LIST, NOW - 60 * HOUR), wanted(TWO, ("/k1", "/k2", "/k3", "/k4"), NOW - 50 * HOUR)
    first = look(a + b, store.read())["stories"]
    ids = {s["ips"][0]: s["id"] for s in first}
    store.update(first, NOW)
    more = wanted(THREE, G.LIST, NOW - 70 * HOUR)
    grown = look(a + b + more, store.read())["stories"]
    ok("it keeps its id when an earlier address joins", len(grown) == 2 and next(s["id"] for s in grown if ONE in s["ips"]) == ids[ONE] and THREE in next(s["ips"] for s in grown if ONE in s["ips"]), grown)
    ok("the same lines twice change nothing", look(a + b, store.read())["stories"] == look(a + b, store.read())["stories"] and store.update(first, NOW) == store.read())
    tied = tries("acc-1", [ONE, TWO, "192.0.2.90", "192.0.2.91"], NOW - 20 * HOUR)
    one = look(a + b, store.read(), signins=tied)["stories"]
    ok("two that turn out to be one: the older id stays, the other leads to it", len(one) == 1 and one[0]["id"] == ids[ONE] and one[0]["absorbed"] == [ids[TWO]], one)
    kept = store.update(one, NOW)
    ok("... and that is kept; it got worse once", kept[ids[TWO]]["into"] == ids[ONE] and kept[ids[ONE]]["worse"] == 1, kept)
    ok("the bell: its key says how often it got worse", [x["key"] for x in S.bell(one, kept)] == [f"story:{ids[ONE]}:1"])
    store.decide(ids[ONE], {"do": "take"}, "Person 1", NOW)
    loud = [asked(f"/z{n}", NOW - 10 * HOUR + n, ONE) for n in range(1000)]
    again = look(a + b + loud, store.read(), signins=tied)["stories"]
    ok("somebody has it: a thousand more lines do not ring", S.bell(again, store.update(again, NOW)) == [] and S.with_cases(again, store.read())[0]["news"] == "")
    came = tied + tries("acc-2", [ONE], NOW - 6 * HOUR, 3) + [(NOW - 5 * HOUR, ONE, True, "acc-2")]
    worse = look(a + b, store.read(), signins=came)["stories"]
    kept = store.update(worse, NOW)
    ok("a sign-in does, and it is said what is new", len(S.bell(worse, kept)) == 1 and S.with_cases(worse, kept)[0]["news"] == "New since assignment: suspicious sign-in." and kept[ids[ONE]]["password"], kept[ids[ONE]])
    decoy = look([], decoys=[(NOW - HOUR, ONE)])["stories"]
    half = look([], half=[(NOW - HOUR, ONE, "acc-1")])["stories"]
    ok("a decoy and an unfinished sign-in have their own message already: no second one", decoy[0]["person"] and S.bell(decoy) == [] and half[0]["needs"] == ["half"] and S.bell(half) == [])


def caps():
    print("\n6. Caps and the file")
    got = look([], decoys=[(NOW - n * 60, f"2001:db8:a:{n:x}::1") for n in range(1, 251)])
    ok("200 stories, the rest is counted", (len(got["stories"]), got["left_out"]) == (200, 50))
    ok("those that need a person are not the ones left out", "in" in look([e for n in range(250) for e in wanted(f"2001:db8:b:{n:x}::1", [f"/{n}-{k}" for k in range(4)], NOW - 5 * DAY + n * 1700)],
                                                                          signins=tries("acc-1", [ONE], NOW - 2 * DAY, 3) + [(NOW - 47 * HOUR, ONE, True, "acc-1")])["stories"][0]["needs"])
    ips = [f"2001:db8:c:{n:x}::1" for n in range(60)]
    wide = look([asked("/login", t, ip, 200, "POST") for t, ip, _ok, _who in tries("acc-1", ips, each=3) for _ in range(3)], signins=tries("acc-1", ips, each=3))["stories"][0]
    ok("50 addresses named, 10 counted; 200 lines a step", (len(wide["ips"]), wide["more"], max(len(s["events"]) for s in wide["steps"])) == (50, 10, 200), wide)
    signs = [S.Sign("change", NOW - n * DAY, ONE, 4, True, f"c{n}", "", "") for n in range(30)]
    steps, cut = S._steps(signs)
    ok("30 days of changes: 20 steps and 10 left out", (len(steps), cut) == (20, 10))
    lone = [e for n in range(300) for e in wanted(f"2001:db8:d:{n:x}::1", [f"/{n}/{k}" for k in range(4)], NOW - 5 * DAY + n * 60)]
    pair = wanted(ONE, G.LIST, NOW - 6 * DAY) + wanted(TWO, G.LIST, NOW - 6 * DAY + 60)
    ok("300 lists of single addresses do not push out one that two share", any({ONE, TWO} == set(s["ips"]) for s in look(pair + lone)["stories"]))
    folder = tempfile.mkdtemp(dir=tmp)
    store, path = K.Cases(folder), os.path.join(folder, K.FILE)
    row = {"first": NOW, "acted": NOW, "stage": 1, "needs": list(S.WHAT), "keys": [f"2001:db8:ffff:{n:x}ff::/64" for n in range(500, 560)], "absorbed": [],
           "title": max((w for _k, w in S.TITLES), key=len), "level": "medium", "password": False}
    store.update([{**row, "id": f"{n:012x}-0", "last": NOW - n} for n in range(260)], NOW)
    full = {"do": "close", "result": "harmless", "note": "\U0001f600" * K.NOTE}
    store._change(lambda rows: {i: {**r, "case": K.decided(r, full, "Person 1", NOW)} for i, r in rows.items()})
    ok("the file at its fullest: 200 cases of 50 addresses with the longest note, under its largest size, the owner's alone",
       len(store.read()) == 200 and os.path.getsize(path) < K.MOST_BYTES and stat.S_IMODE(os.stat(path).st_mode) == 0o600, os.path.getsize(path))
    said = []
    audit = mock.Mock(add=lambda *a, **k: said.append((a, k)))
    ok("the purge: nothing before 30 days, all after, one entry with the count", K.drop_old(folder, audit, NOW + 29 * DAY) == 0 and not said
       and K.drop_old(folder, audit, NOW + 30 * DAY) == 200 and store.read() == {} and [a for a, _k in said] == [(K.EVENTS["purge"],)] and said[0][1]["detail"].startswith("200 "), said)
    for text in ("{", "[]", '{"stories": []}', '{"stories": {"a": {"last": "x"}}}', " " * (K.MOST_BYTES + 1)):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        try:
            store.read()
            ok("a damaged file is said, never taken for empty", False, text[:40])
        except K.Damaged:
            ok(f"a damaged file is said ({len(text)} characters), and the purge leaves it", K.drop_old(folder, audit, NOW) == 0 and os.path.getsize(path) == len(text))


def words():
    print("\n7. The words")
    log = G.make(300, 7, 2)
    facts = copy.deepcopy(log.facts)
    got = S.look(log.events, log.facts, log.now, G.kind, G.tls_class)
    ok("a story changes nothing that it was given", facts == log.facts)
    accounts = {x[3] for x in facts["signins"]}
    text = json.dumps([[s["title"], s["why"], s["grouped_by"], [x["text"] for x in s["steps"]]] for s in got["stories"]])
    ok("no account and no address in a sentence", not any(a in text for a in accounts) and not any(ip in text for ips in log.where.values() for ip in ips), text)
    bell = json.dumps(S.bell(got["stories"]))
    ok("nor in the bell, which would ring for the two that need a person", len(S.bell(got["stories"])) == 2
       and not any(x in bell for x in [*accounts, *(ip for ips in log.where.values() for ip in ips)]), bell)
    ok("seven that need a person: a line for each, activity_bell.py puts the rest together", [x["story"] for x in S.bell([{**got["stories"][0], "id": str(n)} for n in range(7)])] == list("0123456"))
    ok("joined stories say that addresses are shared", all(S.SHARED in s["grouped_by"] for s in got["stories"] if len(s["ips"]) > 1))
    ok("every detector has its words and every story a title", {x["what"] for s in got["stories"] for x in s["steps"]} <= set(S.WHAT) and {k for k, _w in S.TITLES} <= set(S.WHAT))
    with open(os.path.join(PLAT, "auth.py"), encoding="utf-8") as f:
        public = next(ast.literal_eval(n.value) for n in ast.parse(f.read()).body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "PUBLIC_PATHS")
    ok("what is open without a sign-in is what auth.py says", set(public) | {"/"} == set(S.visitor_memory.OPEN), set(public) ^ set(S.visitor_memory.OPEN))


def apart():
    print("\n8. The memory of visitors")
    with open(os.path.join(PLAT, "visitor_memory.py"), encoding="utf-8") as f:
        ok("the memory of visitors does not know the stories", "activity_story" not in f.read())


def speed():
    print("\n9. The time")
    log = G.make(30000, 7, 5)
    began = time.perf_counter()
    S.look(log.events, log.facts, log.now, G.kind, G.tls_class)
    took = time.perf_counter() - began
    print(f"     {len(log.events)} lines in {took:.1f} s")
    ok(f"a week of 30,000 lines a day in under {SECONDS} s", len(log.events) > 150000 and took < SECONDS, (len(log.events), took))
    flood = [asked(f"/{n % 7}/{n}" if n % 3 else "/.env", NOW - 5 * DAY + n * 2, f"2001:db8:{n // 3 // 65536 + 9:x}:{n // 3 % 65536:x}::1") for n in range(140000)]
    began = time.perf_counter()
    look(flood)
    took = time.perf_counter() - began
    print(f"     a flood of {len(flood)} lines from {len(flood) // 3} addresses in {took:.1f} s")
    ok(f"a flood made to be slow in under {2 * SECONDS} s", took < 2 * SECONDS, took)
    drops = [asked(f"/s{(h * 7 + k * (h % 11 + 1)) % 60}", NOW - (5.9 - k) * DAY + h, f"2001:db8:{h // 65536 + 9:x}:{h % 65536:x}::1") for h in range(28000) for k in range(5)]
    began = time.perf_counter()
    got = look(drops)
    took = time.perf_counter() - began
    print(f"     {len(drops)} lines from 28000 hosts, one request a day each, in {took:.1f} s: {len(got['stories'])} stories, {got['left_out']} left out")
    ok(f"28,000 slow hosts in under {2 * SECONDS} s, every limit kept", took < 2 * SECONDS and len(got["stories"]) <= S.STORIES
       and all(len(s["ips"]) <= S.ADDRESSES and len(s["steps"]) <= S.STEPS and all(len(x["events"]) <= S.INDEXES for x in s["steps"]) for s in got["stories"]), took)


def case_of(events, closed=None, **facts):
    """(a store that holds these events' stories, the id of the first); closed: how it was closed."""
    store = K.Cases(tempfile.mkdtemp(dir=tmp))
    found = look(events, **facts)["stories"]
    store.update(found, NOW)
    if closed:
        store.decide(found[0]["id"], {"do": "close", **closed}, "Person 1", NOW)
    return store, found[0]["id"]


def asking(store, body, perms=("audit", "settings"), token=True, demo=False, mimetype="application/json"):
    """(status, answer, audit entries) of one request to change a case."""
    entries = []
    ctx = {"has_perm": lambda p: p in perms, "csrf_ok": lambda: token, "public_demo": lambda: demo, "ref": lambda name: "Person 1", "host_ref": lambda ip: "H-1",
           "audit": mock.Mock(add=lambda event, **k: entries.append((event, k)))}
    app = Flask("lg-test-cases")
    with app.test_request_context("/", method="POST", data=json.dumps(body), content_type=mimetype):
        g.user = {"user": "lg-test-admin"}
        out = K.change(ctx, store)
        answer, status = out if isinstance(out, tuple) else (out, 200)
        return status, answer.get_json(), entries


def cases():
    print("\n10. Cases")
    tale = wanted(ONE, G.LIST, NOW - 60 * HOUR)
    store, ident = case_of(tale)
    with open(store.path, "rb") as f:
        before = f.read()
    refused = [("an auditor", 403, {"do": "take"}, {"perms": ("audit",)}), ("a role without both", 403, {"do": "take"}, {"perms": ()}), ("demo mode", 403, {"do": "take"}, {"demo": True}),
               ("no form token", 403, {"do": "take"}, {"token": False}), ("a form instead of JSON", 403, {"do": "take"}, {"mimetype": "text/plain"}),
               ("an unknown change", 400, {"do": "delete"}, {}), ("no change named", 400, {}, {}), ("an unknown result", 400, {"do": "close", "result": "won", "note": "x"}, {}),
               ("a result that is no text", 400, {"do": "close", "result": ["nothing"]}, {}), ("no result", 400, {"do": "close", "note": "x"}, {}),
               *((f"{r} without a note", 400, {"do": "close", "result": r, "note": " \n "}, {}) for r in ("reached", "harmless", "unclear")),
               ("a note of 501 characters", 400, {"do": "close", "result": "harmless", "note": "x" * 501}, {}), ("a note that is no text", 400, {"do": "close", "result": "nothing", "note": {"a": 1}}, {}),
               ("opening what is not closed", 409, {"do": "open"}, {}), ("an unknown case", 404, {"do": "take", "id": "none"}, {}), ("a case that is no text", 404, {"do": "take", "id": [1]}, {})]
    for label, status, body, how in refused:
        got = asking(store, {"id": ident, **body}, **how)
        with open(store.path, "rb") as f:
            ok(f"refused, nothing written, no entry: {label}", got[0] == status and got[1]["error"] and not got[2] and f.read() == before, got)
    got = asking(store, {"id": ident, "do": "take"})
    ok("taken: who and since when, one audit entry; the file holds no sign-in name", got[0] == 200 and got[1]["case"]["state"] == "mine" and got[1]["case"]["by"] == "Person 1"
       and [e for e, _k in got[2]] == ["activity_case_taken"] and "lg-test-admin" not in json.dumps(store.read()), got)
    ok("taken by somebody already: refused", asking(store, {"id": ident, "do": "take"})[0] == 409)
    got = asking(store, {"id": ident, "do": "close", "result": "harmless", "note": "our\u202e own test\nfrom 192.0.2.10, and 2001:db8::7."})
    case = store.read()[ident]["case"]
    ok("closed: the result, the note as plain text", got[0] == 200 and case["state"] == "closed" and case["result"] == "harmless" and case["note"] == "our own test from 192.0.2.10, and 2001:db8::7.", case)
    ok("its audit entry says result and note, with references for addresses, and gives no address of its own", len(got[2]) == 1 and got[2][0][0] == "activity_case_closed" and "ip" not in got[2][0][1]
       and got[2][0][1]["detail"] == f"case {ident}: closed, Benign; note: our own test from host H-1, and host H-1.", got[2])
    ok("closed already: refused; opened again by a person: his, with an entry", asking(store, {"id": ident, "do": "close", "result": "nothing"})[0] == 409
       and [e for e, _k in asking(store, {"id": ident, "do": "open"})[2]] == ["activity_case_opened"] and store.read()[ident]["case"]["state"] == "mine")
    ok("the results are the words of the page", list(K.RESULTS.values()) == ["Confirmed attack, no impact", "Confirmed attack, with impact", "Benign", "Inconclusive"])
    ok("an attack that reached nothing needs no note", asking(store, {"id": ident, "do": "close", "result": "nothing"})[0] == 200)
    came = {"signins": tries("acc-1", [ONE], NOW - 2 * HOUR, 3) + [(NOW - HOUR, ONE, True, "acc-1")]}
    for label, facts in (("a sign-in that worked", came), ("an unfinished one", {"half": [(NOW - HOUR, ONE, "acc-1")]})):
        store, ident = case_of([], **facts)
        shut = {"id": ident, "do": "close", "result": "reached", "note": "told the person"}
        ok(f"a right password was given ({label}): closed only with the tick", [asking(store, {**shut, **x})[0] for x in ({}, {"password": "yes"}, {"password": 1}, {"password": True})] == [400, 400, 400, 200])

    print("     what opens a closed case")
    nothing = {"result": "nothing"}

    def later(events, more, **facts):
        store, ident = case_of(events, nothing)
        said, found = [], look(events + more, store.read(), **facts)["stories"]
        audit = mock.Mock(add=lambda event, **k: said.append((event, k)))
        kept = store.update(found, NOW, audit)
        store.update(look(events + more, store.read(), **facts)["stories"], NOW, audit)
        return ident, found, kept, said
    ident, found, kept, said = later(tale, [])
    ok("nothing new: it stays closed", kept[ident]["case"]["state"] == "closed" and not said)
    ident, found, kept, said = later(tale, [asked("/", NOW - 2 * HOUR, ONE), asked("/login", NOW - 2 * HOUR, ONE, 200)])
    ok("the same address only opens the first page: it stays closed", kept[ident]["case"]["state"] == "closed" and not said, kept)
    for label, more in (("the same address goes on", [asked("/next", NOW - 2 * HOUR, ONE)]), ("another address with the same list", wanted(THREE, G.LIST, NOW - 2 * HOUR))):
        ident, found, kept, said = later(tale, more)
        ok(f"{label}: open again, said once, with one audit entry that holds no address", kept[ident]["case"]["state"] == "again" and kept[ident]["worse"] == 1 and len(found) == 1
           and [e for e, _k in said] == ["activity_case_again"] and "192.0.2" not in str(said) and S.with_cases(found, kept)[0]["news"] != "", (kept, said))
    one, two = ([e for d in range(12) for e in wanted(ip, [f"/{ip[-1]}{d}"], NOW - 3 * DAY + d * 5 * HOUR + start)] for ip, start in ((ONE, 0), ("192.0.2.77", 900)))
    ident, found, kept, said = later(one, two)
    ok("one that only resembles it (its network and its beat) opens nothing, and is not hidden in it: a case of its own",
       kept[ident]["case"]["state"] == "closed" and not said and len(found) == 2 and {S.case_of(kept[s["id"]])["state"] for s in found} == {"closed", "new"}, kept)
    ident, found, kept, said = later(one + two, [])
    ok("two that were joined before it was closed stay one closed case", len(found) == 1 and kept[ident]["case"]["state"] == "closed" and not said)

    print("     going on, or quiet")

    def quiet(gap, last, n=12):
        return look([e for d in range(n) for e in wanted(ONE, [f"/s{d}{x}" for x in "abc"], NOW - last - (n - 1 - d) * gap)])["stories"][0]
    ok("every five minutes: going on after 29 minutes, quiet after 31, with the time of its last line", quiet(300, 29 * 60)["going"] and quiet(300, 31 * 60)["quiet_since"] == NOW - 31 * 60 + 6)
    ok("a slow one, a few lines every five hours: not quiet after 14 hours, quiet after 16", quiet(5 * HOUR, 14 * HOUR)["quiet_since"] is None and not quiet(5 * HOUR, 16 * HOUR)["going"])

    print("     the order")
    store, ident = case_of(tale + [asked("/overview", NOW - 59 * HOUR, ONE, 200)], {"result": "reached", "note": "looked into"})
    low = wanted(TWO, ("/k1", "/k2", "/k3", "/k4"), NOW - 5 * HOUR)
    found = look(tale + [asked("/overview", NOW - 59 * HOUR, ONE, 200)] + low, store.read(), decoys=[(NOW - HOUR, THREE)])["stories"]
    kept = store.update(found, NOW)
    ok("open before closed, then the most serious", [s["ips"][0] for s in S.with_cases(found, kept)] == [THREE, TWO, ONE], [s["ips"] for s in found])
    left = S.with_cases([], kept)
    ok("a case whose lines have left the log is still shown, in the same form; not on a narrowed page", {s["ips"][0] for s in left} == {ONE, THREE} and set(found[0]) <= set(left[0]) | {"acted"}
       and S.with_cases([], kept, remembered=False) == [], left)


try:
    arithmetic()
    labelled()
    bounds()
    poisoned()
    identity()
    caps()
    words()
    apart()
    speed()
    cases()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
