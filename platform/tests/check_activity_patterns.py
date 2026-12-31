#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: the attack patterns (activity_patterns.py) and the figures at the top of the page (activity_figures.py).
1 each of the seven rules at its bound: one less is no pattern
2 the limits: 12 shown, 50 addresses, 8 hosts drawn, 160 marks, 8 steps, a client signature cut at 40, and how many more
3 no address in a pattern's id; the CSV has every pattern
4 a hostile log: many hosts, each text another one: worked out in a few passes
5 the figures: their usual level from three earlier periods on, the level, the headline, the map, the state of a source
No server, no database, no file. Run: .venv/bin/python -B tests/check_activity_patterns.py"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import activity_figures as F  # noqa: E402
import activity_patterns as P  # noqa: E402

checks, fails = 0, []
T0 = 1_800_000_000.0
Event = collections.namedtuple("Event", "t ip method path status ms size ua tls query reason")
Row = collections.namedtuple("Row", "e key kind asked client hour")
Where = collections.namedtuple("Where", "net country region_key region city city_at left")
LISTS = ["/.env", "/.git/config", "/config.json", "/backup.zip", "/wp-login.php"]


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def ip(n):
    return f"{('192.0.2', '198.51.100', '203.0.113')[n % 3]}.{n // 3 + 1}"


def row(t=0.0, host="192.0.2.1", kind="file", asked="/.env", client="", method="GET", status=None, ms=None, size=None):
    status = {"file": 404, "limited": 429, "refused": 401, "page": 200, "tls": 0}.get(kind, 302) if status is None else status
    return Row(Event(T0 + t, host, method, asked if status else "", status, ms, size, client, "", "", "" if status else asked), host, kind, asked, client, int((T0 + t) // 3600))


def signin(t=0.0, host="192.0.2.1", client="made-up/1"):
    return row(t, host, "refused", "/login", client, "POST")


def kinds(rows, net=lambda k: "Example Net"):
    return collections.Counter(p.kind for p in P.found(sorted(rows, key=lambda r: r.e.t), net))


def rules():
    print("1. each rule at its bound")

    def asks(host, paths, start=0.0):
        return [row(start + i, host, asked=p) for i, p in enumerate(paths)]
    ok("the same four resources in the same order from two hosts", kinds([*asks(ip(0), LISTS), *asks(ip(1), LISTS[:4], 900)])["seq"] == 1)
    ok("…from one host: none", kinds(asks(ip(0), LISTS))["seq"] == 0)
    ok("…three alike, or another order: none", kinds([*asks(ip(0), LISTS[:3]), *asks(ip(1), LISTS[:3])])["seq"] == 0 and kinds([*asks(ip(0), LISTS), *asks(ip(1), LISTS[::-1])])["seq"] == 0)
    ok("a resource asked for twice counts once", kinds([*asks(ip(0), [LISTS[0], *LISTS]), *asks(ip(1), LISTS)])["seq"] == 1)
    ok("failed sign-ins of one client from three hosts", kinds([signin(i, ip(i)) for i in range(3)])["auth"] == 1 and kinds([signin(i, ip(i)) for i in range(2)])["auth"] == 0)
    ok("…another client, or a page that was only opened: none", kinds([signin(i, ip(i), f"made-up/{i}") for i in range(3)])["auth"] == 0
       and kinds([row(i, ip(i), "page", "/login", "made-up/1") for i in range(3)])["auth"] == 0)
    ok("the same TLS failure ten times from one network", kinds([row(i * i, ip(i), "tls", "EOF") for i in range(10)])["tls"] == 1 and kinds([row(i * i, ip(i), "tls", "EOF") for i in range(9)])["tls"] == 0)
    ok("…of hosts whose network is not known: none", kinds([row(i * i, ip(i), "tls", "EOF") for i in range(10)], lambda k: "Unknown")["tls"] == 0)
    ok("an even pace, ten connections", kinds([row(i * 30) for i in range(10)])["pace"] == 1 and kinds([row(i * 30) for i in range(9)])["pace"] == 0)
    ok("…in bursts: none", kinds([row(i + 5000 * (i // 5)) for i in range(10)])["pace"] == 0)
    slow = [0, 1200, 2500, 9000, 10300, 30000]
    ok("20 minutes or more between probes, six of them", kinds([row(t) for t in slow])["low"] == 1 and kinds([row(t) for t in slow[:5]])["low"] == 0, kinds([row(t) for t in slow]))
    ok("…a minute less, or no probe among them: none", kinds([row(t * 0.9) for t in slow])["low"] == 0 and kinds([row(t, kind="tls", asked="EOF") for t in slow])["low"] == 0)
    ok("over the request limit, five times", kinds([row(i, kind="limited") for i in range(5)])["rate"] == 1 and kinds([row(i, kind="limited") for i in range(4)])["rate"] == 0)
    ok("one client from three networks", kinds([row(i, ip(i), client="made-up/9") for i in range(3)], lambda k: k)["sig"] == 1 and kinds([row(i, ip(i), client="made-up/9") for i in range(2)], lambda k: k)["sig"] == 0)
    ok("pages that were served make no pattern", not kinds([row(i * 30, ip(i % 3), "page", "/", "made-up/1") for i in range(60)], lambda k: k))
    ok("every kind has a name, a rule and a technique with a name", set(P.KINDS) == {"seq", "auth", "tls", "pace", "low", "rate", "sig"} and all(x[2] in P.TECHNIQUES for x in P.KINDS.values()))


def limits():
    print("2. the limits, and 3. the id and the CSV")
    paths, long = [f"/made-up-{i}.php" for i in range(12)], "c" * 41
    rows = sorted((row(h * 1000 + i, ip(h), asked=p, client=long) for h in range(60) for i, p in enumerate(paths)), key=lambda r: r.e.t)
    found = P.found(rows, lambda k: k)
    seq, sig = (P.told(next(p for p in found if p.kind == k), T0, T0 + 60000) for k in ("seq", "sig"))
    ok("a pattern: 50 addresses and 10 more, 8 hosts drawn, 8 steps", (len(seq["ips"]), seq["ips_more"], len(seq["print"]), len(seq["steps"]), seq["hosts"]) == (50, 10, 8, 8, 60), seq["ips_more"])
    ok("…each step once in each line, by its number", [m[2] for m in seq["print"][0]["marks"]] == list(range(8)), seq["print"][0])
    ok("a client signature is cut at 40", sig["detail"] == f"client signature: {'c' * 40}…", sig["detail"])
    ok("the trend and the kinds add up to the events", sum(seq["trend"]) == seq["events"] == sum(seq["kinds"].values()) and len(seq["trend"]) == 24, seq["trend"])
    many = P.told(P.found([row(i * 30) for i in range(300)], lambda k: "x")[0], T0, T0 + 9000)
    ok("one line has 160 marks, its number says 300", len(many["print"][0]["marks"]) == 160 and many["print"][0]["n"] == 300 and many["print"][0]["marks"][1] == [30.0, "file", None], many["print"][0]["n"])
    ok("a failed sign-in is named so", P.told(P.found([signin(i, ip(i)) for i in range(3)], lambda k: "x")[0], T0, T0 + 3)["kinds"] == {"signin": 3})
    paced = P.found([row(i * 30, ip(h)) for h in range(20) for i in range(10)], lambda k: "x")
    ok("no address in an id, and none is given twice", len({p.id for p in paced}) == len(paced) >= 20 and not any(ip(h) in p.id for h in range(20) for p in paced), [p.id for p in paced][:3])
    ok("the same pattern has the same id again", [p.id for p in paced] == [p.id for p in P.found([row(i * 30, ip(h)) for h in range(20) for i in range(10)], lambda k: "x")])
    ok("the CSV: every pattern, every column", len(list(P.table(paced, str))) == len(paced) > P.SHOWN and {len(r) for r in P.table(paced, str)} == {len(P.COLUMNS)})
    ok("the widest first", [len(p.hosts) * P.WIDE + len(p.rows) for p in paced] == sorted((len(p.hosts) * P.WIDE + len(p.rows) for p in paced), reverse=True))


def hostile():
    print("4. a hostile log")
    asked = collections.Counter()

    def net(k):
        asked[k] += 1
        return f"Net {k[-1]}"
    hosts = [f"2001:db8:{i:x}::/64" for i in range(4000)]
    rows = [row(n * 0.01, hosts[n % 4000], "file" if n % 3 else "tls", f"<script>{n}</script>", f"made-up/{n}") for n in range(60000)]
    found = P.found(rows, net)
    ok("60,000 lines, each with a text of its own: the names of the networks are asked for a few times a line, no more", sum(asked.values()) <= 8 * len(rows), sum(asked.values()))
    ok("…and what a page gets of it stays small", sum(len(str(P.told(p, T0, T0 + 600))) for p in found[:P.SHOWN]) < 200000)
    ok("nothing at all: no pattern", P.found([], net) == [])


def figures():
    print("5. the figures")
    rows = [row(i, ip(i % 2), "file" if i % 2 else "page", size=10, ms=i + 1.0) for i in range(8)]
    earlier = [([row(-i, kind="page")] * n, 0) for i, n in enumerate((2, 4, 6), 1)]
    m = {x["id"]: x for x in F.metrics(rows, [T0 + 1], T0, T0 + 24, earlier, {"locks": 2, "firewall": None})}
    ok("the tiles, in their order", list(m) == [x[0] for x in F.METRICS] and [m[k]["value"] for k in ("events", "hosts", "file", "page", "signins_failed", "bytes", "ms", "locks")] == [8, 2, 4, 4, 1, 80, 4.5, 2], m)
    ok("the usual level: median, middle half and highest of three periods", [m["events"][k] for k in ("usual", "low", "high", "most", "periods")] == [4, 3, 5, 6, 3], m["events"])
    ok("…none from two", F.baseline([1, 2]) == {"usual": None, "low": None, "high": None, "most": None, "periods": 2})
    ok("…what a period did not have is not counted as 0", F.baseline([None, None, 5])["periods"] == 1 and m["bytes"]["periods"] == 0)
    ok("a trend of 24 parts that adds up; none for what is so now", len(m["events"]["trend"]) == 24 and sum(m["events"]["trend"]) == 8 and m["locks"]["trend"] == [] and m["firewall"]["value"] is None)
    ok("nothing in the period: no median is made up", F.measure([], 0)["ms"] is None and F.measure([], 0)["bytes"] is None and F.measure([], 0)["gap"] is None)
    n = {"numbers": {"events": 9, "hosts": 2, "locked": 1}}
    new, done, half = ({"case": {"state": "new"}}, {"case": {"state": "closed"}, "password": True}, {"case": {"state": "new"}, "password": True})
    ok("the level: quiet, low, raised, high, severe; a closed case does not raise it", [F.top(n, s, h)["level_word"] for s, h in (([], 0), ([], 1), ([], 51), ([new], 0), ([new, half], 0), ([done], 0))]
       == ["Quiet", "Low", "Raised", "High", "Severe", "Quiet"])
    k = collections.Counter(file=2, tls=1)
    ok("the headline", F.headline(3, k, 1, 0, False)["text"] == "3 hosts targeted this Looking Glass instance with 2 probes, 1 failed sign-in and 1 TLS failure. No unauthorised access.")
    ok("…it never says so when a valid password was used or somebody got in", not any("No unauthorised" in F.headline(3, k, 1, *x)["text"] for x in ((1, False), (3, False), (0, True), (2, True))))
    ok("…and nothing hostile is said so", F.headline(0, collections.Counter(), 0, 0, False)["tone"] == "good")
    where = {ip(0): Where("a", "Exampleland", "NORTH", "North", "Exampletown", (1.0, 2.0), ""), ip(1): Where("b", "Otherland", "", "", "", None, "")}
    by = P.grouped(rows, lambda r: r.key)
    hosts = [{"ip": h, "n": len(by[h]), "net": where[h].net, "last": by[h][-1].e.t, "kinds": dict(collections.Counter(r.kind for r in by[h]))} for h in by]
    on, more = F.on_map(hosts, by, where, {ip(0): T0 - 9e5, ip(1): T0}, T0 + 60, T0 - 9e5)
    ok("the map: place, kind and whether a host is new", [(h["city_at"], h["kind"], h["new"]) for h in on["hosts"]] == [((1.0, 2.0), "page", False), (None, "file", True)] and not any(more.values()), on["hosts"])
    ok("…a log of a few hours knows no new host", not any(h["new"] for h in F.on_map(hosts, by, where, {ip(0): T0, ip(1): T0}, T0 + 60, T0 - 60)[0]["hosts"]))
    ok("…countries, regions and cities each add up to all events and hosts", all((sum(p["events"] for p in on[x]), sum(p["hosts"] for p in on[x])) == (8, 2) for x in ("countries", "places", "cities")) and on["last"]["t"] == T0 + 7, on["places"])
    crowd = {f"h{i}": Where("a", f"Land {i}", "", "", "", None, "") for i in range(F.PLACES + 3)}
    lines = {h: [row(0, h)] for h in crowd}
    on, more = F.on_map([], lines, crowd, {}, T0, T0)
    ok(f"…{F.PLACES} of each, and 3 more", [len(on[x]) for x in ("countries", "places", "cities")] == [F.PLACES] * 3 and more == {"map_countries": 3, "places": 3, "map_cities": 3}, more)
    ok("a source: healthy, gaps, outdated, not configured, not available", [F.source("x", **k)["state"] for k in ({}, {"gaps": 2}, {"gaps": 1}, {"at": T0 - 31 * 86400, "now": T0, "gaps": 1}, {"said": "Not configured."}, {"ok": False, "said": "x"})]
       == ["Healthy", "2 gaps", "1 gap", "Outdated", "Not configured", "Not available"])


rules()
limits()
hostile()
figures()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
