#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The one name for how a host behaved (activity_names.py), on made-up lines.
1 each sign at its least and one line below it; a line counts once; what makes a name sure; the order of the names
2 a page a browser was led to, an old browser, who signed in, an exception: no hostile name for them
3 what the page gets: the signs, a filter only where it shows their lines and no other, the tiles
4 nothing but LG Activity reads the names or the groups of linked hosts: no lock, score, bell, report or management page
Each row that holds a rule is tried on code with that rule broken (planted). No server, no database, no real log.
Run: .venv/bin/python -B tests/check_activity_names.py"""
import ast
import collections
import json
import os
import sys
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
os.environ.setdefault("LG_QUIET", "1")
import activity as C  # noqa: E402
import activity_names as N  # noqa: E402

checks, fails = 0, []
T0, ONE, TWO = 1_800_000_000.0, "192.0.2.10", "198.51.100.11"
PAGES = ("/", "/login", "/made-up-a", "/made-up-b", "/made-up-c")
PROGRAM = "made-up-agent/1"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"
BY_NUMBER, NOT_TLS = "tls: no certificate available for '192.0.2.1'", "tls: first record does not look like a TLS handshake"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def held(label, test, target, name, value, broken):
    """A row, and the same row on code that is broken in this one place: there it must be red."""
    good, info = test()
    ok(label, good, info)
    with mock.patch.object(target, name, value):
        red, info = test()
    ok(f"…planted: {broken}: found", not red, info)


def row(path="/", n=0, status=302, method="GET", came="alone", ua=PROGRAM, ip=ONE, gap=60):
    """One line as activity.py has it. A path that does not begin with / is the reason of a failed connection."""
    status = status if path.startswith("/") else 0
    e = C.Event(T0 + n * gap, ip, method if status else "", path if status else "", status, None, None, ua if status else "", "", "", "" if status else path, came)
    return C.Row(e, ip, C.kind_of(e, lambda p: p in PAGES), C.shown(C.about(e)), ua, int(e.t // 3600))


def rows_of(paths, start=0, **more):
    return [row(p, start + n, **more) for n, p in enumerate(paths)]


def guesses(n, start=0):
    return [row("/login", start + i, 401, "POST") for i in range(n)]


def name(rows, *signed_in):
    return N.named(sorted(rows, key=lambda r: r.e.t), frozenset(signed_in)).get(ONE, N.OPEN)


SIGNS = {      # sign: (so many lines that show it, the name it gives)
    "secrets": (lambda n: rows_of(f"/made-up-{i}/.env" for i in range(n)), "secrets"), "guess": (guesses, "guess"),
    "entries": (lambda n: rows_of(f"/made-up-{i}/wp-login.php" for i in range(n)), "scan"), "files": (lambda n: rows_of(f"/made-up-{i}.zip" for i in range(n)), "scan"),
    "missing": (lambda n: rows_of(f"/made-up-{i}" for i in range(n)), "scan"), "number": (lambda n: rows_of([BY_NUMBER] * n), "port"), "tls": (lambda n: rows_of([NOT_TLS] * n), "port")}


def least():
    print("1. each sign at its least")
    ok("every sign with a least number is tried here", SIGNS.keys() == N.LEAST.keys())
    for sign, (lines, want) in SIGNS.items():
        n = N.LEAST[sign]
        rows = lines(n)
        met, below = N._Host(), name(lines(n - 1))
        for r in rows:
            met.add(r, N._sign(r))
        ok(f"{sign}: at its least the name is {N.NAMES[want][0]}, one line below it: {N.NAMES['open'][0]}", name(rows).key == want and set(met.signs()) == {sign} and below == N.OPEN, (name(rows), met.signs(), below))
        ok("…since the line that made it so", name(rows).since == rows[-1].e.t, name(rows))
    held("one page that does not exist is no scan", lambda: ((x := name(rows_of(["/made-up-1"]))) == N.OPEN, x), N, "LEAST", {**N.LEAST, "missing": 1}, "one is enough")
    held("the same resource again and again counts once", lambda: ((x := name(rows_of(["/made-up.zip"] * 20, gap=600))) == N.OPEN, x), N, "DIFFERENT", frozenset(), "each line counts")
    ok("a line shows one sign: a file of passwords is not a file of another system too", N._sign(row("/.env")) == "secrets" and N._sign(row("/.git/config")) == "secrets")
    ok("a connection that broke, as at everybody's, shows nothing", name(rows_of(["EOF"] * 20)) == N.OPEN)
    ok("failed connections are no scan of ports once a request came", name([*rows_of([NOT_TLS] * 9), row("/", 9)]) == N.OPEN)
    print("   how sure, and which name")
    ok("a file of passwords: high", name(rows_of(["/.env"])).confidence == "high")
    ok("one entry page and two files, neither enough alone, are enough together: high", name(rows_of(["/wp-login.php", "/made-up.zip", "/made-up.sql"])) == ("scan", "high", T0 + 120), name(rows_of(["/wp-login.php", "/made-up.zip", "/made-up.sql"])))
    few = SIGNS["missing"][0](N.LEAST["missing"])
    ok("pages that do not exist alone: medium; with a second sign: high", name(few).confidence == "medium" and name([*few, *guesses(N.LEAST["guess"], 50)]) == ("guess", "high", T0 + 60 * (49 + N.LEAST["guess"])), name([*few, *guesses(N.LEAST["guess"], 50)]))
    ok("…or faster than a person: high", name(rows_of((f"/made-up-{i}" for i in range(N.FAST_LEAST)), gap=0.2)).confidence == "high" and name(rows_of((f"/made-up-{i}" for i in range(N.FAST_LEAST)), gap=5)).confidence == "medium")
    ok("speed alone names nobody", name(rows_of(["/made-up-a"] * 40, gap=0.1)).key == "open")
    everything = [r for i, (lines, _want) in enumerate(SIGNS.values()) for r in lines(9)]
    ok("the first name of the list wins", name(everything).key == "secrets" and name([r for r in everything if N._sign(r) != "secrets"]).key == "guess", name(everything))


def spared():
    print("2. who gets no hostile name")
    opened = [row(p, n, came="led" if n == 0 else "alone", ua=CHROME) for n, p in enumerate(PAGES[:N.OPENED])]
    ok(f"{N.OPENED} pages, and it was led here: {N.NAMES['calm'][0]}", name(opened) == ("calm", "", None), name(opened))
    ok("…one page fewer, or nothing says that it was led here: not classified", name(opened[:-1]) == N.OPEN and name([row(p, n) for n, p in enumerate(PAGES[:N.OPENED])]) == N.OPEN)
    picture = [*opened, *(row(p, 10 + n, came="led", ua=CHROME) for n, p in enumerate(("/.env", "/wp-login.php", "/.git/config", "/made-up.zip")))]
    held("a browser that a mail or a page led to such files: no hostile name, no sign, and not said to be without signs either",
         lambda: ((x := name(picture)) == N.OPEN and not N.told(picture)["signs"], x), N, "_alone", lambda _came, _ua: True, "what the browser said of it is dropped")
    ok("the same from a program by itself: the name", name([r._replace(e=r.e._replace(came="alone", ua=PROGRAM)) for r in picture]).key == "secrets")
    ok("a line without Caddy's word (an earlier release, another proxy): no sign", name([row("/.env", came="")]) == N.OPEN)
    ok("a page that does not exist, by an old link: still without signs", name([*opened, *(row(f"/made-up-old-{i}", 20 + i, came="led", ua=CHROME) for i in range(9))]).key == "calm")
    bad = [r for lines, _want in SIGNS.values() for r in lines(9)]
    ok("somebody signed in from here: no hostile name, whatever came from there, and it says why", name(bad, ONE) == N.OPEN and N.told(bad, True)["why"] == N.WHY["signed_in"] and N.told(bad, True)["signs"], N.told(bad, True)["why"])
    ok("…and without a sign it says that there was none", name(opened, ONE).key == "calm" and N.told(opened, True)["why"] == N.WHY["calm_signed_in"])
    ok("another host's sign-in changes nothing", name(bad, TWO).key == "secrets")
    ok("an exception: the word is there, beside a good name and beside a bad one", N.told(opened, False, True)["why"] == f"{N.WHY['calm']} {N.WHY['excepted']}" and N.told(bad, False, True)["why"] == N.WHY["excepted"])
    ok("too little for a name is no clean bill, and is told so", [N.told(x)["why"] for x in ([], opened[:1], opened[:2])] == [N.WHY[k] for k in ("none", "one", "few")])

    def reasons():
        said = [(o["key"], o["why"]) for x in ([], opened[:1], opened[:2], opened, picture, bad) for o in (N.told(x), N.told(x, True))]
        return {k for k, _why in said} >= {"calm", "open"} and all(why for k, why in said if k in ("calm", "open")), said
    held("No hostile signs and Not yet classified never come without their reason: the page has no words of its own for them", reasons, N, "_why", lambda *_a: "", "no reason is sent")


def page():
    print("3. what the page gets")
    rows = [*rows_of(f"/made-up-{i}" for i in range(7)), row("/.env", 8)]
    o = N.told(rows)
    ok("the sign that gives the name first, then the others", [(s["key"], s["own"], s["n"]) for s in o["signs"]] == [("secrets", True, 1), ("missing", False, 7)], o["signs"])
    ok(f"{N.ITEMS} resources of a sign, and how many more", len(o["signs"][1]["items"]) == N.ITEMS and o["signs"][1]["items_more"] == 7 - N.ITEMS and all(i["look"] == {"asked": i["text"]} for i in o["signs"][1]["items"]), o["signs"][1])
    ok("a filter where it shows the sign's lines and no other", o["signs"][1]["look"] == {"kind": "missing"} and o["signs"][0]["look"] == {}, o["signs"])
    o = N.told([*rows, row("/made-up-0", 9, came="led", ua=CHROME)])["signs"][1]
    ok("…none where it would show more", o["look"] == {} and next((i for i in o["items"] if i["text"] == "/made-up-0"), {"look": {}})["look"] == {}, o)
    ok("the technique with its name", N.told(rows)["technique"] == "T1595.003" and N.told(rows)["technique_name"] and N.told([])["technique"] == N.told([])["technique_name"] == "")
    ok("every technique has a name", all(t in C.activity_patterns.TECHNIQUES for _n, t, _s in N.NAMES.values() if t))
    tiles = N.tiles([N.OPEN, name(rows), name(rows)])
    ok("a tile for each name, the hosts add up, and neither trend nor usual level", [(t["id"], t["name"]) for t in tiles] == [(k, v[0]) for k, v in N.NAMES.items()] and sum(t["value"] for t in tiles) == 3 and all(set(t) == {"id", "name", "value"} for t in tiles), tiles)
    long = N.told([row("/" + "x" * 8000 + str(i), i) for i in range(9)])
    ok("a path of 8,000 characters is cut", max(len(i["text"]) for s in long["signs"] for i in s["items"]) <= C.TEXT_SHOWN + 1 and len(json.dumps(long)) < 20000, len(json.dumps(long)))
    said = " ".join([*N.TEXTS.values(), *N.WHY.values(), *(n for n, _t, _s in N.NAMES.values())]).lower()
    ok("no word says that somebody is identified, or names a tool", not any(w in said for w in ("identif", "actor", "nmap", "bot")), said)


def readers():
    print("4. who reads it")
    of = collections.defaultdict(set)
    for f in sorted(os.listdir(PLAT)):
        if f.endswith(".py"):
            with open(os.path.join(PLAT, f), encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for n in ast.walk(tree):
                for m in [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module] if isinstance(n, ast.ImportFrom) else []:
                    of[m].add(f)
    ok("the names: LG Activity alone (its stories take one number from there, no name)", of["activity_names"] == {"activity.py", "activity_groups.py", "activity_story.py"}, of["activity_names"])
    ok("the groups: LG Activity and the daily purge alone", of["activity_groups"] == {"activity.py", "quarterly.py"}, of["activity_groups"])
    with open(os.path.join(PLAT, "activity_story.py"), encoding="utf-8") as fh:
        took = [a.name for n in ast.walk(ast.parse(fh.read())) if isinstance(n, ast.ImportFrom) and n.module == "activity_names" for a in n.names]
    ok("…that number", took == ["RARE"], took)


least()
spared()
page()
readers()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
