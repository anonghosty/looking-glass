#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: the profiles (activity_profile.py), the place on the map (activity_place.py), the choices by country, story and pattern,
and the question the open page asks by itself.
1 the score: every reason with its points, nothing beyond 100, the weights from their file and over them this installation's own
2 what a host tried, its techniques, the reports it may stand in, whether it may be compromised: never more than the data says
  and for each host of a pattern or a choice the figures of its own profile
3 the choice: names of networks, country, story, pattern, own monitoring and Shadowserver's scanners left out and counted, baselines, the end of the log; the abuse protection and its preview
4 the place: what is typed, damaged or missing files
5 the routes: by role; one entry for a look, by reference; no socket is opened; the place for administrators and the auditor alone; the id a session is ended by for administrators alone;
  which of our own Shadowserver reports a host is in, and whether it is a constituent's: for administrators alone, and no answer to the auditor differs by it
6 the live question: checked like the page, each time; it never has the log read and never keeps a session alive
7 region and city: for each host, as choices, counted for all hosts, not known as a group of its own; in no story, case, bell, score or file; the time they take;
  kept between readings, and looked up anew when a file or a match changed; a story that became part of another one
In-process, on a temporary copy of the platform with made-up accounts and entries: no server, no database.
Run: .venv/bin/python -B tests/check_activity_profile.py"""
import csv
import io
import json
import os
import random
import re
import shutil
import socket
import struct
import sys
import tempfile
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-activity-profile")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import abuse_gate as G  # noqa: E402
import activity as C  # noqa: E402
import activity_cases  # noqa: E402
import activity_place as L  # noqa: E402
import activity_profile as P  # noqa: E402
import auth  # noqa: E402
import insider  # noqa: E402
import outside_sources  # noqa: E402
import visitors as V  # noqa: E402

checks, fails = 0, []
T0 = int(time.time() // 3600) * 3600 - 7200      # a whole hour
ONE, TWO, THREE, SIX = "192.0.2.10", "198.51.100.11", "203.0.113.12", "2001:db8::9"
TRIED = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"
LISTS = ["/.env", "/.git/config", "/backup.zip", "/wp-login.php", TRIED]
WHERE = {ONE: ("AS64496 Example Hosting", "Exampleland"), TWO: ("AS64497", "Otherland"), THREE: ("", "")}
NAME = "made-up-person"
PLACED = ("country", "region_key", "region", "city", "city_at")
MOST_S = 0.2                                     # what region and city of 200 hosts may add to one reading, in seconds
ADDRESS = re.compile(r"\d+\.\d+\.\d+\.\d+")


R = C.offline_regions
NO_FILE = {"state": "off", "said": "", "source": "", "date": "", "old": False, "credit": None}
READY = {**NO_FILE, "state": "ready", "source": "DB-IP City Lite", "date": "2026-12-01", "credit": {"text": "Made-up credit", "url": "https://example.org", "licence": "", "also": "", "estimate": "An estimate."}}


def spot(key="", region=None, city=None, at=None):
    """As offline_regions.with_city answers."""
    return R.Place(R.Region(region, key, "", "", "", "" if region else "no file"), city, at)


def no_spot(_ip):
    return spot()


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def full(t=0, ip=ONE, path="/", status=200, method="GET", ua=""):
    return C.Event(T0 + t, ip, method, path if status else "", status, None, None, ua, "", "", "" if status else path)


class Seen:
    """A reader that already read."""

    def __init__(self, entries, t=None):
        by = {}
        for e in sorted(entries, key=lambda x: x.t):
            by.setdefault(e.ip, []).append(e)
        self.got = {"state": "ok", "by": by, "bad": 0, "older": False, "t": T0 + 3600 if t is None else t}

    def exists(self, path):
        return path in ("/", "/login", "/overview")

    def read(self):
        return self.got


class Audit:
    def __init__(self, records=()):
        self.rows = list(records)

    def records(self):
        return self.rows

    def is_selftest(self, _r):
        return False


def made(entries, records=(), t=None, **ctx):
    return C.Activity(Seen(entries, t), {"audit": Audit(records), **ctx})


def ask(a, **choice):
    return a.answer(C.parse(choice))


def story(ident, ips):
    """As activity_story.py tells one."""
    return {"id": ident, "title": "made up", "level": "low", "person": True, "why": [], "grouped_by": "", "first": T0, "last": T0, "ips": ips, "more": 0, "networks": [],
            "got": {}, "steps": [], "steps_more": 0, "stage": 0, "needs": [], "signs": 1, "accounts": [], "going": True, "gap": 0, "quiet_since": None, "locked": False,
            "news": "", "absorbed": [], "keys": ips, "acted": T0, "password": False}


def host(rows=(), **over):
    return P.Host(**{"ip": ONE, "net": "Example Hosting (AS64496)", "rows": list(rows), "seen": [], "failed": [], "half": [], "stories": [], "locked": False, "reports": {}, **over})


def scores(tmp):
    print("1. the score")
    probes = [types.SimpleNamespace(kind="file", e=None)] * 5
    points = P.weights(os.path.join(PLAT, "reference"), tmp)
    ok("the shipped file has a weight for every reason, 100 together", set(points) == set(P.WEIGHTS) and all(points.values()) and sum(points.values()) == 100, points)
    tried = types.SimpleNamespace(cve="CVE-2017-9841")
    all_of = host(probes, seen=[tried], failed=[(T0, False, "")] * 5, half=[T0], stories=["a"], locked=True, reports={("x", "2026-12-28"): 2})
    s = P.score(all_of, points)
    ok("every reason: 100, each with its points and events", s["score"] == 100 and [x["n"] for x in s["points"]] == [1, 1, 5, 5, 5, None, None], s)
    ok("never above 100", P.score(all_of, dict.fromkeys(P.WEIGHTS, 90))["score"] == 100)
    ok("four probes and four failed sign-ins: nothing yet", P.score(host(probes[:4], failed=[(T0, False, "")] * 4), points) == {"score": 0, "points": []})
    with open(os.path.join(tmp, P.FILE), "w") as f:
        json.dump({"files": 40, "password": -1, "exploits": True, "made_up": 5, "story": 500}, f)
    own = P.weights(os.path.join(PLAT, "reference"), tmp)
    ok("this installation's own weight counts; one that is none does not", own == {**points, "files": 40}, own)
    with open(os.path.join(tmp, P.FILE), "w") as f:
        f.write("{")
    ok("a damaged file: the shipped ones", P.weights(os.path.join(PLAT, "reference"), tmp) == points)
    os.remove(os.path.join(tmp, P.FILE))


def day(*ips):
    return types.SimpleNamespace(start=T0 - 86400, version="1", events=[{"src_ip": ip, "source": "made_up", "source_label": "Made-up report"} for ip in ips])


def attack(ua="made-up/1"):
    return [full(i * 7 + n * 60, ip, p, 404, ua=ua) for n, ip in enumerate((ONE, TWO, THREE)) for i, p in enumerate(LISTS)]


def profiles():
    print("2. the profiles")
    failed = [{"t": T0 + i, "event": "login_failed", "user": NAME, "ip": ONE} for i in range(6)]
    a = made([*attack(), full(200, SIX), full(300, ONE, "EOF", 0)], failed, cve_card=lambda c: {"id": c, "title": "made up"}, days=lambda: [day(ONE, ONE)],
             settings=types.SimpleNamespace(restricted=True, in_scope=lambda asn, ip: asn == "64496"))
    p, keys = a.profile(C.parse({"host": ONE}))
    ok("a host: its events and no other's", p["what"] == "host" and p["events"] == 6 and keys == [ONE] and p["hosts"] == 1, p["events"])
    x = p["exploits"][0]
    ok("what it tried: the number, the grade, our own record; whether the host has it is not said", (x["id"], x["grade"], x["n"], x["card"]["title"], x["on_host"]) == ("CVE-2017-9841", "resembles", 1, "made up", None), x)
    ok("…without a second look at the path nothing is called a match", x["grade_word"] == "Resembles exploit")
    ok("techniques with names", {t["id"] for t in p["techniques"]} >= {"T1190", "T1110.001"} and all(t["name"] != t["id"] for t in p["techniques"]), p["techniques"])
    ok("the reports it may stand in, by what it did here", [r["title"] for r in p["likely"]] == ["Honeypot Brute Force Events Report", "Honeypot HTTP Scanner Events Report"] and all(r["url"].startswith(P.SITE) for r in p["likely"]), p["likely"])
    ok("our own Shadowserver data of it: report, day, records", p["reports"] == [{"title": "Made-up report", "day": V.when(T0 - 86400)[:10], "n": 2}], p["reports"])
    ok("…so the owner is told", p["assessment"]["verdict"] == "Likely: notify the owner" and p["assessment"]["said"] == "", p["assessment"])
    ok("it belongs to the constituency", p["constituent"] is True and a.profile(C.parse({"host": TWO}))[0]["constituent"] is False)
    a.ctx["settings"].restricted = False
    a.profiles.clear()
    ok("…no constituency is set: not known, never 'everybody'", a.profile(C.parse({"host": ONE}))[0]["constituent"] is None)
    q = a.profile(C.parse({"host": TWO}))[0]
    ok("a host in no report: never called clean", q["reports"] == [] and "does not confirm a clean host" in q["assessment"]["said"] and q["assessment"]["verdict"] != "Likely: notify the owner", q["assessment"])
    ok("others with the same client signature", {r["ip"] for r in q["related"]} >= {ONE, THREE} and TWO not in {r["ip"] for r in q["related"]} and "Same client signature" in q["related"][0]["why"], q["related"])
    ok("resources with what they look like and how they were answered", q["resources"][0]["results"] == ["HTTP 404"] and any(r["words"] for r in q["resources"]), q["resources"])
    ok("a host that is not there: none", a.profile(C.parse({"host": "203.0.113.99"})) is None and a.profile(C.parse({})) is None)
    seq = next(x for x in ask(a)["patterns"]["rows"] if x["kind"] == "seq")
    p, keys = a.profile(C.parse({"pattern": seq["id"]}))
    ok("a pattern: all its hosts, the highest score, the median, at most five named", p["what"] == "pattern" and set(keys) == {ONE, TWO, THREE} and p["score"]["score"] == p["score"]["top"][0][1] >= p["score"]["median"] and p["score"]["top"][0][0] == ONE, p["score"])
    ok("…all events of these hosts, not only those of the pattern", p["events"] == 16 and p["pattern"]["events"] == 15 and p["exploits"][0]["n"] == 3, (p["events"], p["pattern"]["events"]))
    ok("…likely for some, and for how many", p["assessment"]["verdict"] == "Likely for some hosts" and p["assessment"]["signs"][0].startswith("1 of 3 hosts"), p["assessment"])
    def own(ip):
        o = a.profile(C.parse({"host": ip}))[0]
        return {"ip": ip, "net": o["networks"][0][0], "n": o["events"], "score": o["score"]["score"], "verdict": o["assessment"]["verdict"].split(":")[0], "exploits": len(o["exploits"]) + o["exploits_more"]}
    ok("each host of a pattern has the figures of its own profile", [x["ip"] for x in p["each"]] == p["pattern"]["ips"] and p["each"] == [own(x["ip"]) for x in p["each"]], p["each"])
    ok("…and they are not all alike", {x["verdict"] for x in p["each"]} == {"Likely", "Possible"} or {x["verdict"] for x in p["each"]} == {"Likely", "Inconclusive"}, p["each"])
    q, keys = a.profile(C.parse({"sig": "made-up/1"}))
    ok("a choice of several hosts: the same figures, no pattern and no claim that they behave alike", q["what"] == "choice" and set(keys) == {ONE, TWO, THREE} and q["each"] == [own(k) for k in keys] and "pattern" not in q
       and "constituent" not in q and not any("alike" in x for x in q["assessment"]["signs"]) and q["hosts_more"] == 0, q["each"])
    ok("…of a country; one with no host: none", a.profile(C.parse({"country": "Exampleland"}))[1] == [ONE] and a.profile(C.parse({"country": "Nowhere"})) is None)
    crowd = made([full(i + h * 4, f"2001:db8:{h:x}::1", x, 404, ua="made-up/1") for h in range(C.HOSTS_MAX + 3) for i, x in enumerate(LISTS[:4])])
    q = crowd.profile(C.parse({"sig": "made-up/1"}))[0]
    ok(f"…{C.HOSTS_MAX} hosts at most, as in the list, and 3 more", (len(q["each"]), q["hosts"], q["hosts_more"]) == (C.HOSTS_MAX, C.HOSTS_MAX, 3), (len(q["each"]), q["hosts_more"]))
    q = crowd.profile(C.parse({"pattern": next(x["id"] for x in ask(crowd)["patterns"]["rows"] if x["kind"] == "seq")}))[0]
    ok("…of a pattern as many as it names", [x["ip"] for x in q["each"]] == q["pattern"]["ips"] and len(q["each"]) == 50 and q["hosts"] == C.HOSTS_MAX + 3, len(q["each"]))
    ok("a pattern that is not there: none", a.profile(C.parse({"pattern": "seq-000000000000"})) is None)
    many = made([full(i * 0.3, f"192.0.2.{i % 200 + 1}", f"/made-up-{i // 200}.php", 404, ua="made-up/1") for i in range(9000)])
    p = many.profile(C.parse({"host": ONE}))[0]
    ok("the limits: 20 resources, 50 related hosts, and how many more", (len(p["resources"]), len(p["related"]), p["related_more"]) == (P.RESOURCES, P.RELATED, 199 - P.RELATED) and p["resources_more"] == 45 - P.RESOURCES, p["related_more"])
    n = P.REPORTS + 3
    many = P._listed([host(reports={(f"Report {i}", "2026-12-28"): 1 for i in range(n)})])
    ok(f"…{P.REPORTS} reports, and 3 more", len(many[0]) == P.REPORTS and many[1] == 3)


def choices():
    print("3. the choice")
    scanner = str(next(n for n in C.visitor_memory.SCANNERS_FROM if n.version == 4)[1])
    a = made([*attack(), full(10, "127.0.0.1", "/healthz"), full(11, scanner, "/", 200), full(12, scanner, "/", 200)])
    o = ask(a)
    ok("a network as 'Organisation (AS number)', without a name the number alone", {h["net"] for h in o["hosts"]} == {"Example Hosting (AS64496)", "AS64497", C.UNKNOWN}, {h["net"] for h in o["hosts"]})
    ok("…and its number is found in it again", [C.asn_of(n) for n in ("Example Hosting (AS64496)", "AS64497", C.UNKNOWN, "Example (AS1) made up")] == ["64496", "64497", "", ""])
    ok("own monitoring and Shadowserver's scanners are left out, and counted", o["left_out"] == {"own": 1, "scanners": 2} and o["numbers"]["events"] == 15, o["left_out"])
    ok("…asked for, they are there", ask(a, with_own=True)["numbers"]["events"] == 16 and ask(a, with_scanners=True, with_own=True)["numbers"]["events"] == 18)
    ok("…a chosen host is shown whoever it is", ask(a, host=scanner)["numbers"]["events"] == 2 and ask(a, host=scanner)["hosts"][0]["scanner"] is True)
    ok("a country", ask(a, country="Exampleland")["numbers"]["events"] == 5 and ask(a, country="Nowhere")["numbers"]["events"] == 0)
    seq = next(x for x in o["patterns"]["rows"] if x["kind"] == "seq")
    ok("a pattern: its hosts; one that is gone: nothing, and no error", ask(a, pattern=seq["id"])["numbers"]["events"] == 15 and ask(a, pattern="seq-0")["numbers"]["events"] == 0)
    ok("…with a country in it", ask(a, pattern=seq["id"], country="Otherland")["numbers"]["events"] == 5)
    for n in (12, 13, 40):                                       # as many hosts, each at an even pace: one pattern each and no other
        paced = made([full(i * 30, f"192.0.2.{h + 1}", "/.env", 404) for h in range(n) for i in range(10)])
        p = ask(paced)["patterns"]
        ok(f"{n} patterns: 12 on the page and {n - 12} more; the CSV has all", (len(p["rows"]), p["more"]) == (12, n - 12) and len({x["id"] for x in p["rows"]}) == 12 and paced.patterns_csv(C.parse({}))[1] == n, (len(p["rows"]), p["more"]))
    was = C.activity_story.stories
    C.activity_story.stories = lambda *_a, **_more: [story("a", [ONE, TWO])]
    a.answers.clear()
    try:
        ok("a story: its hosts and no other", {h["ip"] for h in ask(a, story="a")["hosts"]} == {ONE, TWO} and ask(a, story="a", country="Otherland")["numbers"]["events"] == 5)
        ok("a story that is gone: nothing", ask(a, story="gone")["numbers"]["events"] == 0)
        ok("open stories raise the level, and each is an open case", ask(a)["top"]["level_word"] == "High" and ask(a)["top"]["open_cases"] == 1, ask(a)["top"])
    finally:
        C.activity_story.stories = was
        a.answers.clear()
    ok("the map: every host with its country, the label, no place set", len(o["map"]["hosts"]) == 3 and o["map"]["label"] == "Looking Glass" and o["map"]["home"] is None and not o["map"]["city_file"], o["map"])
    a.ctx["organisation"] = lambda: "Example\nCSIRT " + "x" * 60
    ok("…the organisation's name in one line, cut", ask(a)["map"]["label"].startswith("Looking Glass (Example CSIRT xxx") and len(ask(a)["map"]["label"]) == len("Looking Glass ()") + C.ORG_SHOWN + 1, ask(a)["map"]["label"])
    R.with_city, R.status = lambda _ip: spot("NORTH", "North", "Exampletown", [1.5, 2.5]), lambda page=False: READY
    a.bases.clear()
    a.answers.clear()
    o = ask(a, country="Exampleland", region="North")
    ok("a region by its name", o["map"]["city_file"] and o["hosts"][0]["region"] == "North" and o["numbers"]["events"] == 5, o["map"]["hosts"])
    R.with_city, R.status = no_spot, lambda page=False: NO_FILE
    note = o["notes"]["signins_failed"]
    ok("the answer says which log each number of failed sign-ins comes from", "audit log" in note and "web server log" in note, o["notes"])
    ok("the headline and the strip", o["headline"]["text"].startswith("1 host targeted") and o["top"]["hostile"] == 5, (o["headline"], o["top"]))
    steady = [full(-h * 3600 + 60 * i, TWO, "/x.php", 404) for h in range(6) for i in range(h + 1)]
    m = {x["id"]: x for x in ask(made(steady), **{"from": T0, "to": T0 + 3600})["metrics"]}["file"]
    ok("a baseline from whole earlier periods of the same length alone", m["value"] == 1 and m["periods"] == 5 and m["usual"] == 4 and m["most"] == 6, m)
    ok("…without a start there is none", {x["id"]: x for x in ask(made(steady))["metrics"]}["file"]["usual"] is None)
    heard, was = [], C.activity_story.stories
    C.activity_story.stories = lambda events, f, now, **_more: heard.append(f["answered"]) or []
    try:
        for last in (T0 + 3000, T0 + 10):
            ask(made([full(0), full(last - T0, scanner)], answered=lambda _t: T0 + 3010))
    finally:
        C.activity_story.stories = was
    ok("a scanner that came last: the log has not ended, though the page leaves it out", heard == [None, T0 + 3010], heard)
    ok("the sources: each has its state in a word", {s["name"] for s in o["sources"]} >= {"Web server log", "Audit log", "Lock register", "Network lookup", "Shadowserver reports"} and all(s["state"] for s in o["sources"]), o["sources"])


def abuse():
    print("3b. the abuse protection")
    for name in ("ABUSE_LOCK", "ACTIVITY_BELL"):                 # whatever this computer's own settings file says
        os.environ.pop(name, None)
    calm = made([full(0)])
    ok("nobody can say whether it is on: not known, never off", [ask(calm)["abuse"][k] for k in ("rate", "lock")] == [None] * 2)
    off = ask(made([full(0)], gate=lambda: None))["abuse"]
    ok("no limit is set: off, and the preview says that it took the usual limits", (off["rate"], off["lock"], off["preview"]["own_limits"], off["preview"]["per_second"]) == (False, False, False, G.PER_SECOND), off)
    ok("...and the page does not offer the lock, with the reason the route gives", off["may"]["lock"] == [] and off["why"]["lock"] == C.activity_switches.NO_LIMIT, off["why"])
    ok("an empty log: no preview", ask(made([], gate=lambda: None))["abuse"]["preview"] is None)
    limits = {"per_second": 1, "burst": 1, "lock_over": 60}
    os.environ["ABUSE_LOCK"] = "1"
    gate = G.Gate(None, limits, clock=lambda: 1000.0)
    for i in range(600):
        gate.counter.ask(ONE, 420 + i * 0.3)                     # three whole minutes
    before = gate.state()
    memory = types.SimpleNamespace(read=lambda: {"by": {THREE: {"state": "watch", "until": 0, "why": [], "spared": f"exception: {NAME}"}}}, locked=lambda _r, _t: False)
    es = [full(i * 0.3, ip) for ip in (ONE, TWO, THREE) for i in range(600)]
    a = made(es, [{"t": T0 + 1, "event": "login", "user": NAME, "ip": TWO}], gate=gate.state, memory=memory)
    calls, replay = [], G.replay
    G.replay = lambda *x: calls.append(1) or replay(*x)
    try:
        now = ask(a)["abuse"]
        ask(a, kind="page")
        ask(a, host=ONE)
        a.live(C.parse({}))
        ok("the preview is worked out once for a reading, whatever is asked", len(calls) == 1, len(calls))
        a.seen.got = {**a.seen.got, "t": T0 + 3660}
        ask(a)
        ok("…and once more for the next reading", len(calls) == 2, len(calls))
    finally:
        G.replay = replay
    ok("limits and lock as they are set", [now[k] for k in ("rate", "lock", "per_second", "burst", "lock_over")] == [True, True, 1, 1, 60], now)
    ok("who went on all the same, with the organisation", [(f["ip"], f["net"], f["step"]) for f in now["floods"]] == [(ONE, "Example Hosting (AS64496)", 1)] and now["refused"] == before["refused"] > 0, now["floods"])
    p, plain = now["preview"], replay(es, **limits)
    ok("the preview has the numbers of abuse_gate.replay for the same log", [p[k] for k in ("asked", "refused", "slowed", "from", "to")] == [plain[k] for k in ("asked", "refused", "slowed", "from", "to")] and p["own_limits"], (p, plain))
    ok("…one would be locked; not the one somebody signed in from, nor an exception", p["locked"] == 1 and {r["ip"]: r["spared"] for r in p["rows"]} == {ONE: "", TWO: "somebody signed in from it", THREE: "covered by an exception"}, p["rows"])
    ok("…without what a person typed", NAME not in json.dumps(now))
    ok("the preview changes nothing in the gate", gate.state() == before, (gate.state(), before))
    del os.environ["ABUSE_LOCK"]
    ok("the lengths of a lock, and what the page may switch and why not: a value in the settings file leaves it nothing", now["steps"] == list(G.STEPS) and now["may"] == {"lock": [], "bell": [True, False]} and "ABUSE_LOCK" in now["why"]["lock"], now)
    was, told = C.activity_story.stories, [story(f"s-{i}", [ONE]) for i in range(C.activity_story.RINGS + 2)]
    C.activity_story.stories = lambda *_a, **_k: [{**s, "needs": ["in"], "person": i > 0} for i, s in enumerate(told)]
    try:
        b = ask(made(es, gate=gate.state, memory=memory, cases=activity_cases.Cases(tempfile.gettempdir() + "/lg-check-no-such-folder")), host=TWO)["abuse"]
    finally:
        C.activity_story.stories = was
    ok("of how many stories the bell would tell: each that needs a person, of the whole log", b["preview"]["alerts"] == len(told) - 1 and p["alerts"] is None, b["preview"]["alerts"])
    ok("...and without a value there: the lock on alone, the alerts both ways", b["may"] == {"lock": [True], "bell": [True, False]} and "on the server only" in b["why"]["lock"] and not b["why"]["bell"], b["why"])
    said = ask(a)["notes"]["abuse_preview"]
    ok("the answer says what the log does not cover", all(w in said for w in ("still holds", "another website", "firewall")) and p["gaps"] == 0, said)
    p = ask(made([full(0, f"192.0.2.{h + 1}") for h in range(C.PREVIEWED + 3) for _ in range(3)], gate=lambda: {**limits, "lock": False, "refused": 0, "slowed": 0, "floods": []}))["abuse"]["preview"]
    ok(f"{C.PREVIEWED} hosts are named, and 3 more", len(p["rows"]) == C.PREVIEWED and p["more"] == 3 and p["slowed"] == C.PREVIEWED + 3, (len(p["rows"]), p["more"]))


def places(tmp):
    print("4. the place")
    good = {"name": "  Exampletown,\n Exampleland ", "lon": 12.5, "lat": -41}
    p = L.Place(tmp)
    ok("not set: none", p.get() is None)
    p.set(L.checked(good))
    ok("a name in one line and two numbers", p.get() == {"name": "Exampletown, Exampleland", "at": [12.5, -41.0]}, p.get())
    ok("…the file is its owner's alone", os.stat(p.path).st_mode & 0o777 == 0o600)

    def wrong(**over):
        try:
            return L.checked({**good, **over}) and ""
        except ValueError as e:
            return str(e)
    ok("anything else is refused in words", all(wrong(**x) in L.WRONG for x in ({"name": ""}, {"name": 5}, {"lon": 181}, {"lat": "1"}, {"lat": None}, {"lon": True}, {"lat": float("nan")}, {"lat": 91})))
    for text in ("{", "[]", '{"name": "x"}', '{"name": "x", "at": [1]}', '{"name": "x", "at": [1, 999]}'):
        with open(p.path, "w") as f:
            f.write(text)
        ok(f"a damaged file is no place: {text}", p.get() is None)
    p.set(None)
    p.set(None)
    ok("removed, also twice", not os.path.exists(p.path))


def routes(tmp):
    print("5. the routes")
    joined = "activity" in A.FEATURES and all(auth.path_in(u, auth.AUDIT_PATHS) for u in ("/api/activity", "/api/activity/live"))      # before any stand-in below
    fetched = []

    def no_source(url, **_k):
        fetched.append(url)
        raise RuntimeError("no outside source in a check")
    A.cve_intel._get = no_source
    if "activity" not in A.FEATURES:                             # not joined yet; check_activity.py has the row that says so
        A.FEATURES["activity"] = C.install(A.app, {**A.FEATURES["visitors"], **{k: A.AUTH[k] for k in ("audit", "csrf_ok", "has_perm", "fresh", "old_session")}, "host_ref": A.host_refs.mark,
                                                   "public_demo": lambda: A.PUBLIC_DEMO, "data_dir": tmp, "names": lambda: A.AUTH["users"].all()})
    if not auth.path_in("/api/activity/live", auth.AUDIT_PATHS):
        auth.AUDIT_PATHS += ("/api/activity", "/api/activity/")
    roles, agent = lg_inproc.builtin_roles(auth), "lg-check-activity-profile"
    cl = lg_inproc.accounts(A, auth, tmp, f"lg-test-{random.randint(100000, 999999)}", agent, roles)
    logged = []
    A.AUTH["audit"].add = lambda ev, **k: logged.append((ev, k))
    A.AUTH["audit"].records = lambda *a, **k: []
    act, seen = A.FEATURES["activity"]["activity"], A.FEATURES["visitors"]["visitors"]
    act.ctx.setdefault("sessions", A.AUTH["sessions"])           # as features.py hands them over
    act.ctx["place"].set({"name": "Exampletown", "at": [1.0, 2.0]})
    stand = Seen(attack())
    seen.read, seen.got = stand.read, stand.got
    pattern = next(x["id"] for x in act.answer(C.parse({}))["patterns"]["rows"] if x["kind"] == "seq")
    page, live, profile, table, place = "/api/activity", "/api/activity/live", "/api/activity/profile", "/api/activity/patterns.csv", "/api/admin/activity/place"

    def post(who, url, body, token=True):
        head = {"User-Agent": agent, **({"X-CSRF-Token": cl[who][1]} if token and cl[who][1] else {})}
        logged.clear()
        r = cl[who][0].post(url, base_url="https://localhost", headers=head, json=body)
        return r.status_code, r.get_data(as_text=True)
    connect, asked = socket.socket.connect, []
    joining(joined, act, post, page, fetched)
    socket.socket.connect = lambda *a: asked.append(a) or connect(*a)
    no = {"signed out": (302, 401, 403)}
    try:
        for role in [*roles, "signed out"]:
            may = role in ("auditor", "admin")
            for url, body in ((live, {}), (profile, {"host": ONE}), (profile, {"pattern": pattern}), (profile, {"sig": "made-up/1"}), (table, {})):
                s, text = post(role, url, body)
                what = f"{role}: {url} {'' if not body else 'of a ' + next(iter(body))}"
                if may:
                    said = json.dumps([x[1] for x in logged])
                    ok(f"{what}: shown, one audit entry, no address and nothing of the choice in it", s == 200 and len(logged) == 1 and not ADDRESS.search(said) and "made-up" not in said, (s, text[:200], logged))
                    ok(f"{what}: …every host by its reference", all((A.host_refs.mark(ip) in said) is (ip in shown) for shown in ([ONE] if "host" in body else [ONE, TWO, THREE] if body else [],) for ip in (ONE, TWO, THREE)), said)
                else:
                    ok(f"{what}: refused, nothing told, no entry", s in no.get(role, (403,)) and not ADDRESS.search(text) and "Exampletown" not in text and not logged, (s, text[:200], logged))
        ok("nothing of it asked anybody outside", asked == [] and fetched == [], (asked, fetched))
    finally:
        socket.socket.connect = connect
    ok("the profile beside the host's own answer is the same look: one entry", (post("auditor", page, {"host": TWO})[0], len(logged)) == (200, 1) and post("auditor", profile, {"host": TWO})[0] == 200 and logged == [], logged)
    ok("…of another host it is another", post("auditor", profile, {"host": THREE})[0] == 200 and len(logged) == 1, logged)
    ok("a host or pattern that is not there: 404, no entry", post("admin", profile, {"host": "203.0.113.99"})[0] == 404 and not logged and post("admin", profile, {"pattern": "x"})[0] == 404 and not logged)
    text = post("admin", table, {})[1]
    head, *rows = csv.reader(io.StringIO(text.removeprefix("\ufeff"), newline=""))
    ok("the CSV of the patterns: all columns, and who took it and when, in every row", text.startswith("\ufeff\"Pattern\"") and head == [*C.activity_patterns.COLUMNS, *insider.STAMP_COLS]
       and rows and all(len(x) == len(head) and all(x) for x in rows), (head, rows[:1]))
    ok("…no formula in it", not any(v.startswith(("=", "+", "-", "@")) for x in rows for v in x), rows)
    ok("without the page's token: refused", all(post("admin", u, {}, token=False)[0] == 403 for u in (live, profile, table, place)) and not logged)
    old_signin(cl, act, post, table, place, logged)
    ok("in demo mode: refused", all(post(who, u + "?demo=1", {})[0] == 403 for who in ("auditor", "admin") for u in (live, profile, table)))
    for role in [*roles, "signed out"]:
        s, text = post(role, place, {"name": "Newtown", "lon": 3, "lat": 4})
        g = cl[role][0].get(place, base_url="https://localhost", headers={"User-Agent": agent})
        if role == "admin":
            ok("admin: the place is set, one entry, without the place in it", s == 200 and [x[0] for x in logged] == ["activity_place"] and "Newtown" not in json.dumps(logged[0][1]) and g.get_json()["place"]["at"] == [3.0, 4.0], (s, text[:200], logged))
        else:
            ok(f"{role}: the place is neither read nor set", s in no.get(role, (403,)) and g.status_code in no.get(role, (403,)) and "town" not in g.get_data(as_text=True) and not logged, (s, g.status_code))
    ok("…it stands on the map at once, for the auditor too", all(json.loads(post(who, page, {})[1])["map"]["home"]["name"] == "Newtown" for who in ("admin", "auditor")))
    s, text = post("admin", place, {"name": "x", "lon": 999, "lat": 0})
    ok("a wrong place is refused in words", s == 400 and json.loads(text)["error"] in L.WRONG and not logged)
    A.PUBLIC_DEMO, was = True, A.PUBLIC_DEMO
    try:
        ok("a public demo installation: no place, no live view", post("admin", place, {"remove": True})[0] == 403 and post("admin", live, {})[0] == 403)
    finally:
        A.PUBLIC_DEMO = was
    ending(cl, post, agent, (page, live))
    who_sees(act, post, (page, live, profile), roles)
    ours_alone(cl, act, seen, post, agent, pattern)
    alone(post, act, seen, live, page, logged)


def joining(joined, act, post, page, fetched):
    """The real application's own joining (features.py, app.py, auth.py). Without it part 5 goes on with a stand-in, and each row here is red."""
    said = "red until features.py, app.py and auth.py join LG Activity"
    for role, code in (("admin", 200), ("auditor", 200), ("researcher", 403)):
        s, text = post(role, page, {})
        ok(f"the application itself, {role}: {page} answers {code} ({said})", joined and s == code and ("numbers" in text) is (code == 200), (joined, s, text[:200]))
    if not joined:
        ok(f"what features.py hands over ({said})", False)
        return
    c = act.ctx
    ok("what features.py hands over is all there", {"fresh", "old_session", "names", "sessions", "memory", "settings", "organisation", "gate", "technique", "cve_card", "days", "host_ref", "public_demo", "data_dir"} <= c.keys(), sorted(c))
    ok("…each answers as activity.py takes it", isinstance(c["organisation"](), str) and isinstance(c["technique"]("T1190"), str) and "per_second" in (c["gate"]() or {"per_second": 0}) and isinstance(c["days"](), list)
       and isinstance(c["settings"].restricted, bool))
    ok("…a CVE this server holds nothing of: no record, and nobody is asked for it (red until cves.py's card(fetch=False) leaves CISA alone too)", c["cve_card"]("CVE-2099-0001") is None and fetched == [], fetched)
    fetched.clear()


def old_signin(cl, act, post, table, place, logged):
    """A "stay signed in" session from more than 12 hours ago may look on, but takes nothing away and changes nothing."""
    sessions, users, before = A.AUTH["sessions"].s, A.AUTH["users"], act.ctx["place"].get()
    for role, url, body in (*((who, url, {}) for who in ("auditor", "admin") for url in (table, "/api/activity/export.csv")), ("admin", place, {"name": "Newtown", "lon": 3, "lat": 4}), ("admin", place, {"remove": True})):
        mine = next(s for s in sessions.values() if (users.get(s["user"]) or {}).get("role") == role)
        was = {k: mine[k] for k in ("persist", "created")}
        mine.update(persist=True, created=auth._now() - 13 * 3600)
        try:
            s, text = post(role, url, body)
            told = json.loads(text) if s == 403 else {}
            ok(f"{role}, signed in 13 hours ago: {url} {'removed' if body.get('remove') else ''} is refused and asks for a new sign-in", s == 403 and told.get("reauth") is True and bool(told.get("error")), (s, text[:200]))
            ok("…nothing written, no entry that it was done", act.ctx["place"].get() == before and not logged, logged)
        finally:
            mine.update(was)
    ok("…signed in just now it is given", post("auditor", table, {})[0] == 200 and [x[0] for x in logged] == ["audit_export"], logged)


def who_sees(act, post, urls, roles):
    """Region and city, and how a host behaved: for administrators and the auditor, for nobody else."""
    R.with_city, R.status = lambda _ip: spot("NORTH", "Northern Part", "Citytown", [1.5, 2.5]), lambda page=False: READY
    act.bases.clear()
    act.answers.clear()
    act.profiles.clear()
    try:
        for url in urls:
            told = {role: post(role, url, {"host": ONE}) for role in [*roles, "signed out"]}
            ok(f"{url}: region and city for administrator and auditor alone", {role for role, (_s, text) in told.items() if "Citytown" in text or "Northern Part" in text} == {"admin", "auditor"}, {role: s for role, (s, _t) in told.items()})
            if url.endswith("/profile"):      # the page's own answer carries them, and nobody gets them twice
                ok(f"{url}: how a host behaved and what it is linked with: for nobody", not any(w in text for _s, text in told.values() for w in ('"behaviour"', '"link"', '"followed"')), {role: s for role, (s, _t) in told.items()})
                continue
            own = {role: json.loads(text)["host"] for role, (s, text) in told.items() if s == 200}
            ok(f"{url}: of the chosen host both, and whether another host followed it, for administrator and auditor alone, and the same for both", own.keys() == {"admin", "auditor"} and all({"behaviour", "link", "followed"} <= h.keys() and h["behaviour"]["name"] and "signs" in h["behaviour"] for h in own.values())
               and all(own["admin"][k] == own["auditor"][k] for k in ("behaviour", "link", "followed")), own)
            ok(f"{url}: how a host behaved, and what it is linked with, the same", {role for role, (_s, text) in told.items() if any(w in text for w in ('"behaviour"', '"behaviours"', '"link"', '"followed"', '"groups"', C.activity_names.NAMES["open"][0]))} == {"admin", "auditor"}, {role: s for role, (s, _t) in told.items()})
        ok("a wrong region is a wrong choice: 400", post("auditor", urls[0], {"area": "x"})[0] == 400)
    finally:
        R.with_city, R.status = no_spot, lambda page=False: NO_FILE
        act.bases.clear()
        act.answers.clear()
        act.profiles.clear()


def ours_alone(cl, act, seen, post, agent, pattern):
    """The auditor reads the same of a host whether it is a constituent's and stands in our own Shadowserver reports or is a stranger: every
    answer of the page, whole. The administrator still reads both, so the same comparison finds the difference there."""
    outside, sources, mine = A.FEATURES["outside"]["outside"], outside_sources.SOURCES, {"it": False}
    page, live, profile, looked = "/api/activity", "/api/activity/live", "/api/activity/profile", "/api/activity/outside"
    asks = {"page": (page, {}), "page, the host": (page, {"host": ONE}), "page, a story": (page, {"story": "a"}), "live": (live, {}), "live, the host": (live, {"host": ONE}),
            "profile, the host": (profile, {"host": ONE}), "profile, a pattern": (profile, {"pattern": pattern}), "profile, a choice": (profile, {"sig": "made-up/1"}),
            "payload": ("/api/activity/payload", {"t": T0, "ip": ONE}), "outside": (looked, {}), "outside, the host": (looked, {"ips": [ONE]}), "reported": ("/api/activity/reported", {"ips": [ONE]}),
            "visitors": ("/api/audit/visitors", None), "visitors, the host": ("/api/audit/visitors/requests", {"ip": ONE}), "memory": ("/api/audit/visitors/memory", None), "locks": ("/api/audit/visitors/locks", {"find": ONE})}
    tells = {"page", "page, the host", "page, a story", "live", "live, the host", "profile, the host", "profile, a pattern", "profile, a choice", "outside, the host"}
    words, public, stories = C.activity_story.LISTED, outside_sources.visitor_memory.public, C.activity_story.stories
    was, before_pair = {"act": dict(act.ctx), "outside": dict(outside.ctx)}, seen.got["by"]
    late = "203.0.113.77"                                        # it opened the sign-in page 3 seconds after ONE was sent there, two hours before the rest
    pair = [full(-7203, ONE)._replace(status=302, ua="made-up/9", tls="TLS 1.3", came="alone"), full(-7200, late, "/login")._replace(ua="made-up/9", tls="TLS 1.3", came="alone")]
    first_line = full(-3 * 86400, "203.0.113.78")                # so that the log begins three days earlier
    seen.got["by"] = {**before_pair, ONE: [pair[0], *before_pair[ONE]], late: pair[1:], first_line.ip: [first_line]}

    def told(_events, facts, *_a, **_more):
        return [{**story("a", [ONE, TWO]), "link": {"strength": "strong", "same": [{"key": "order", "text": "made up", "same": True}]},
                 "trace": {"list": ["GET /made-up"], "slow": False, "client": None, "began": dict.fromkeys((ONE, TWO), T0), "ended": dict.fromkeys((ONE, TWO), T0 + 60)}, "why": ["made up", *([f"1 of its hosts is {words}"] if ONE in facts["own"] else [])]}]

    def fresh():
        for kept in (act.bases, act.own, act.answers, act.profiles):
            kept.clear()
        seen.got.pop("view", None)

    def answers(who, constituent):
        mine["it"] = constituent
        fresh()
        out = {}
        for name, (url, body) in asks.items():
            if body is None:
                r = cl[who][0].get(url, base_url="https://localhost", headers={"User-Agent": agent})
                out[name] = r.status_code, r.get_data(as_text=True)
            else:
                out[name] = post(who, url, body)
        return {k: (s, json.loads(text) if s == 200 else text) for k, (s, text) in out.items()}

    def apart(who):
        stranger, constituent = answers(who, False), answers(who, True)
        return {k for k in asks if stranger[k] != constituent[k]}
    scope = types.SimpleNamespace(restricted=True, asns={"64496"}, data={"country": "GH"}, in_scope=lambda _asn, ip: mine["it"] and ip == ONE)
    now, scan = int(time.time()), {"ports": [3389], "cpes": [], "hostnames": [], "tags": [], "vulns": []}
    where = {"country": {"iso_code": "IS"}, "subdivisions": [{"iso_code": "1", "names": {"en": "Made-up Region"}}]}
    seen.got["read"] = V.when(T0)
    try:
        act.ctx.update(settings=scope, cases=types.SimpleNamespace(read=lambda: {}, update=lambda *_a: None), days=lambda: [day(*[ONE if mine["it"] else "203.0.113.99"] * 2)])
        outside.ctx.update(settings=scope)
        outside_sources.visitor_memory.public = lambda _ip: True      # the documentation's addresses stand for visitors
        C.activity_story.stories = told
        for name, body in (("internetdb", scan), ("geolite", where)):
            outside.store.put(name, ONE, {**outside_sources.answer(sources[name], 200, json.dumps(body).encode()), "at": now, "by": "Person 1"}, None, now)
        first = {who: answers(who, True) for who in ("auditor", "admin")}
        ok("…how the host behaved and its link are in what is compared", all(first[who][k][1]["host"]["behaviour"]["name"] and first[who][k][1]["host"]["link"]["story"] == "a" for who in first for k in ("page, the host", "live, the host"))
           and all(s["link"]["lanes"] for who in first for s in first[who]["page"][1]["stories"]), first["auditor"]["page, the host"])
        ok("…so is the host that followed it within seconds", all(first[who][k][1]["host"]["followed"] == {"ip": late, "after": 3, "first": True} for who in first for k in ("page, the host", "live, the host")), first["auditor"]["page, the host"][1]["host"]["followed"])
        ok("our own reports: every route answers both roles", all(s == 200 for x in first.values() for s, _d in x.values()), {who: {k: s for k, (s, _d) in x.items() if s != 200} for who, x in first.items()})
        ok("…the outside sources read them without naming a day", act._own() == {ONE}, act._own())
        both = {who: {k: d for k, (_s, d) in x.items()} for who, x in first.items()}
        for who, sees in (("admin", True), ("auditor", False)):
            x, p = both[who], both[who]["profile, the host"]
            o = x["outside, the host"]["hosts"][0]
            hosts = [h for k in ("page", "page, the host", "live") for h in [*x[k]["hosts"], *([x[k]["host"]] if "host" in x[k] else [])]]
            ok(f"{who}: whether a host stands in our own reports, in the lists: {'told' if sees else 'no word'}", hosts and all(("own" in h) is sees for h in hosts), hosts[:1])
            ok(f"{who}: …in a story, and among the sources", any(w.endswith(words) for s in x["page"]["stories"] for w in s["why"]) is sees and any(s["name"] == C.OUR_REPORTS for s in x["page"]["sources"]) is sees and x["page"]["stories"][0]["why"][0] == "made up", x["page"]["stories"][:1])
            ok(f"{who}: …in the profile: its fields, a reason of the score, the verdict", ({"reports", "reports_more", "likely", "constituent"} & p.keys() == ({"reports", "reports_more", "likely", "constituent"} if sees else set()))
               and (P.WEIGHTS["reports"] in [r["why"] for r in p["score"]["points"]]) is sees and (p["assessment"]["verdict"] == "Likely: notify the owner") is sees and "Shadowserver" not in p["assessment"]["said"], (p["score"], p["assessment"]))
            several = [x[k] for k in ("profile, a pattern", "profile, a choice")]
            ok(f"{who}: …and of several hosts", all(("reports" in q) is sees and any("Shadowserver" in w for w in [*q["assessment"]["signs"], q["assessment"]["said"]]) is sees and (next(h for h in q["each"] if h["ip"] == ONE)["verdict"] == "Likely") is sees for q in several), [q["assessment"] for q in several])
            ok(f"{who}: …in what outside sources said: the refusal, GeoLite's answer, the reports a port suggests", (o["refused"] == outside_sources.OURS) is sees and (o["refused"] == "") is not sees
               and ("constituency" in o["answers"]["geolite"]["said"]) is sees and bool(o["answers"]["internetdb"]["matches"]) is sees and o["answers"]["internetdb"]["values"]["ports"] == [3389], o)
        score = {who: both[who]["profile, the host"]["score"] for who in both}
        ok("the auditor's score is counted without our own reports, not merely told without them", score["auditor"]["score"] == min(100, sum(r["points"] for r in score["auditor"]["points"])) and [r for r in score["admin"]["points"] if r["why"] != P.WEIGHTS["reports"]] == score["auditor"]["points"], score)
        ok("the auditor: every answer is the same, whether the host is a constituent's in our own reports or a stranger", (found := apart("auditor")) == set(), found)
        files = []
        for mine["it"] in (False, True):
            fresh()
            files.append((act.csv(C.parse({}))[0], act.patterns_csv(C.parse({}))[0]))
        ok("…the CSV files too, for everybody", files[0] == files[1])
        ok("…the same comparison finds it in the administrator's answers", (found := apart("admin")) >= tells, tells - found)
        real = act.profile
        act.profile = lambda c, _ours=True: real(c)
        found = apart("auditor")
        del act.profile
        ok("planted: the auditor gets the administrator's profile and score: found", found == {k for k in asks if k.startswith("profile")}, found)
        behaved = act._behaviour
        act._behaviour = lambda b, asof, k: {**behaved(b, asof, k), "why": "made up" if k in b["own"] else ""}
        found = apart("auditor")
        del act._behaviour
        ok("planted: the name of a host's behaviour reads our own reports: found", found >= {"page, the host", "live, the host"} and not found & {"profile, the host", "payload", "outside", "locks"}, found)
        followed = C.activity_followed.followed
        C.activity_followed.followed = lambda b, asof, k, signed: None if k in b["own"] else followed(b, asof, k, signed)
        found = apart("auditor")
        C.activity_followed.followed = followed
        ok("planted: who followed within seconds reads our own reports: found", found == {"page, the host", "live, the host"}, found)
        C.activity_story.LISTED = "made up otherwise"
        found = apart("auditor")
        C.activity_story.LISTED = words
        ok("planted: the sentence of a story stays: found", found >= {"page", "live"} and not found & {"payload", "outside", "locks"}, found)
        hosts = outside.hosts
        outside.hosts = lambda ips, at, **_ours: hosts(ips, at)
        found = apart("auditor")
        del outside.hosts
        ok("planted: a refusal that names the constituency: found", found == {"outside, the host"}, found)
    finally:
        seen.got["by"] = before_pair
        C.activity_story.LISTED, C.activity_story.stories, outside_sources.visitor_memory.public = words, stories, public
        for ctx, before in ((act.ctx, was["act"]), (outside.ctx, was["outside"])):
            ctx.clear()
            ctx.update(before)
        fresh()


def ending(cl, post, agent, urls):
    """The id a session is ended by: for administrators alone, and never what somebody could sign in with."""
    sessions = A.AUTH["sessions"].s
    ids = {k[:16] for k in sessions}
    r = cl["admin"][0].get("/api/admin/sessions", base_url="https://localhost", headers={"User-Agent": agent})
    for url in urls:
        told = {role: post(role, url, {})[1] for role in ("admin", "auditor")}
        mine, theirs = (json.loads(told[role])["got"]["session_list"] for role in ("admin", "auditor"))
        ok(f"admin: {url} has the id of each open session, the one of Settings", {x.get("id") for x in mine} == ids == {x["id"] for x in r.get_json()["sessions"]}, len(mine))
        ok(f"auditor: {url} has the same sessions and no id", len(theirs) == len(ids) and all("id" not in x for x in theirs) and not any(i in told["auditor"] for i in ids), theirs[:1])
        for role, text in told.items():
            ok(f"{role}: {url}: no token, no key and no page token of a session", not {auth._h(w) for w in re.findall(r"[\w-]{20,}", text)} & sessions.keys() and not any(k in text or s["csrf"] in text for k, s in sessions.items()))


def bare(o):
    """An answer without anything of where its hosts are."""
    o = json.loads(json.dumps(o))
    del o["map"]
    o["sources"] = [s for s in o["sources"] if s["name"] != "Location lookup"]
    o["hosts"] = [{k: v for k, v in h.items() if k not in PLACED} for h in o["hosts"]]
    return o


def city_file(folder, hosts):
    """A small file of the form offline_regions.py reads: 192.0.2.0/24, a city of its own for each of so many addresses."""
    def packed(v):
        if isinstance(v, str):
            return bytes([2 << 5 | len(v)]) + v.encode()
        if isinstance(v, float):
            return bytes([3 << 5 | 8]) + struct.pack(">d", v)
        if isinstance(v, int):
            return bytes([8, 2]) + v.to_bytes(8, "big")
        if isinstance(v, list):
            return bytes([len(v), 4]) + b"".join(map(packed, v))
        return bytes([7 << 5 | len(v)]) + b"".join(packed(k) + packed(x) for k, x in v.items())
    data, places, nodes = b"", [], 24 + 255
    for i in range(256):
        places.append(nodes + 16 + len(data) if 0 < i <= hosts else nodes)
        data += packed({"city": {"names": {"en": f"Town {i}"}}, "country": {"iso_code": "GH"}, "location": {"latitude": 5.5, "longitude": i / 100},
                        "subdivisions": [{"names": {"en": "Ashanti"}}]})
    tree = [(i + 1, i + 1) for i in range(24)] + [tuple(23 + c if c < 256 else places[c - 256] for c in (2 * j, 2 * j + 1)) for j in range(1, 256)]
    about = {"binary_format_major_version": 2, "build_epoch": 1796083200, "database_type": "GeoLite2-City", "ip_version": 4, "node_count": nodes, "record_size": 24}
    os.makedirs(folder)
    with open(os.path.join(folder, "GeoLite2-City.mmdb"), "wb") as f:
        f.write(b"".join(x.to_bytes(3, "big") for pair in tree for x in pair) + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + packed(about))


def cities(tmp):
    print("7. region and city")
    a1, a2, a3, no_city, no_region, nothing, other = [*(f"192.0.2.{i}" for i in range(21, 27)), "198.51.100.27"]
    spots = {a1: spot("NORTH", "North", "Exampletown", [1.5, 2.5]), a2: spot("NORTH", "North", "Exampletown", [1.5, 2.5]), a3: spot("NORTH", "North", "Exampletown", [1.6, 2.6]),
             no_city: spot("NORTH", "North"), no_region: spot(city="Lonetown", at=[3.0, 4.0]), other: spot("NORTH", "North", "Exampletown", [50.0, 60.0])}
    lands = {**dict.fromkeys((a1, a2, a3, no_city, no_region, nothing), ("AS64496 Example Hosting", "Exampleland")), other: ("AS64497", "Otherland")}
    entries = [full(i * 60 + n, h, LISTS[i % len(LISTS)], 404) for n, h in enumerate(lands) for i in range(10)]
    cases = C.activity_cases.Cases(tmp)
    WHERE.update(lands)
    plain = ask(made(entries))
    ok("without a file: every host stays, region and city not known, the country as ever", {(h["country"], h["region_key"], h["region"], h["city"], h["city_at"]) for h in plain["hosts"]}
       == {("Exampleland", "", "", "", None), ("Otherland", "", "", "", None)} and [(p["country"], p["city"], p["hosts"]) for p in plain["map"]["cities"]] == [("Exampleland", "", 6), ("Otherland", "", 1)]
       and not plain["map"]["city_file"], plain["map"])
    whole_list = C.offline_networks.status
    C.offline_networks.status = lambda: {"on": True, "state": "ready", "fetched": "", "old": False, "entries": 1}
    try:
        ok("…and the data sources say so: no file, a damaged one, a good one, an old one", [(x["ok"], x["state"], x["said"]) for x in (C.Activity._lists(s)[1] for s in (NO_FILE, {**NO_FILE, "said": "x cannot be read"}, READY, {**READY, "old": True}))]
           == [(True, "Healthy", "Countries only: this server has no file of regions and cities."), (True, "Healthy", "Countries only: x cannot be read."), (True, "Healthy", ""), (True, "Outdated", "")])
    finally:
        C.offline_networks.status = whole_list
    asked = []
    R.with_city = lambda ip: asked.append(ip) or spots.get(ip, spot())
    R.status = lambda page=False: READY if page else NO_FILE
    a = made(entries, cases=cases)
    o = ask(a)
    by = {h["ip"]: h for h in o["map"]["hosts"]}
    ok("a host: country, region's key and name, city and the city's point", {k: by[a1][k] for k in PLACED} == {"country": "Exampleland", "region_key": "NORTH", "region": "North", "city": "Exampletown", "city_at": (1.5, 2.5)}
       and {k: next(h for h in o["hosts"] if h["ip"] == a1)[k] for k in PLACED} == {k: by[a1][k] for k in PLACED}, by[a1])
    ok("…the point is the city's: the same for all its hosts, and no field calls it the host's", {by[x]["city_at"] for x in (a1, a2, a3)} == {(1.5, 2.5)} and not any("at" in h for h in by.values()), by)
    ok("a city without a region is still said; nothing known is nothing", (by[no_region]["region"], by[no_region]["city"]) == ("", "Lonetown") and (by[nothing]["region"], by[nothing]["city"], by[nothing]["city_at"]) == ("", "", None))
    ok("regions and cities, those not known among them, each a group with its hosts", {(p["country"], p["region_key"]): p["hosts"] for p in o["map"]["places"]} == {("Exampleland", "NORTH"): 4, ("Exampleland", ""): 2, ("Otherland", "NORTH"): 1}
       and {(p["country"], p["region_key"], p["city"]): p["hosts"] for p in o["map"]["cities"]}
       == {("Exampleland", "NORTH", "Exampletown"): 3, ("Exampleland", "NORTH", ""): 1, ("Exampleland", "", "Lonetown"): 1, ("Exampleland", "", ""): 1, ("Otherland", "NORTH", "Exampletown"): 1}, o["map"])
    ok("source, date and credit once, not beside each host", o["map"]["located"] == READY and o["map"]["city_file"] and json.dumps(o).count(READY["credit"]["text"]) == 1)
    north, town = ["Exampleland", "NORTH"], ["Exampleland", "NORTH", "Exampletown"]

    def of(**choice):
        return {h["ip"] for h in ask(a, **choice)["hosts"]}
    ok("a region as a choice: its hosts, also without a city; not the region of that name elsewhere", of(area=north) == {a1, a2, a3, no_city} and of(area=["Otherland", "NORTH"]) == {other})
    ok("a city as a choice", of(town=town) == {a1, a2, a3} and of(town=["Otherland", "NORTH", "Exampletown"]) == {other})
    ok("“not known” is a choice too", of(area=["Exampleland", ""]) == {no_region, nothing} and of(town=["Exampleland", "NORTH", ""]) == {no_city} and of(town=["Exampleland", "", ""]) == {nothing})
    ok("one that is not there: empty, no error", of(area=["Exampleland", "SOUTH"]) == set() == of(town=["Nowhere", "", "x"]))
    n = {k: ask(a, town=town, **x)["numbers"]["events"] for k, x in (("alone", {}), ("country", {"country": "Exampleland"}), ("another country", {"country": "Otherland"}), ("area", {"area": north}), ("host", {"host": a1}),
         ("another host", {"host": other}), ("asked", {"asked": "/.env"}), ("kind", {"kind": "page"}), ("net", {"net": "Example Hosting (AS64496)"}), ("time", {"from": T0, "to": T0 + 120}))}
    ok("…together with every other choice", n == {"alone": 30, "country": 30, "another country": 0, "area": 30, "host": 10, "another host": 0, "asked": 6, "kind": 0, "net": 30, "time": 6}, n)
    seq = next(x["id"] for x in o["patterns"]["rows"] if x["kind"] == "seq")
    ok("…and with a pattern; the CSV and the profile follow it", of(pattern=seq, town=town) == {a1, a2, a3} and a.csv(C.parse({"town": town}))[2] == 30 and a.profile(C.parse({"town": town}))[1] == [a1, a2, a3])
    p = a.profile(C.parse({"host": a1}))[0]
    ok("the host's window: its place, and where that is from", p["place"] == {k: by[a1][k] for k in PLACED} and p["located"] == READY, p.get("place"))
    ok("looked up once for each host, however many events and choices", sorted(asked) == sorted(lands), asked)
    placed = ask(made(entries))
    for bad in ("x", [], ["Exampleland"], ["", "NORTH"], ["Exampleland", None], ["Exampleland", "x" * 201], {"0": "x"}):
        try:
            C.parse({"area": bad})
            refused = ""
        except ValueError as e:
            refused = str(e)
        ok(f"no region: {str(bad)[:40]} is refused in words", refused in C.WRONG and refused != "", refused)
    whole = a._kept(*a.chosen(C.parse({})))[1]
    ok("no story, no case and no line of the bell has a place", not any(w in t for w in ("Exampletown", "Lonetown", "NORTH") for t in (repr(whole["stories"]), repr(C.activity_story.bell(whole["stories"], {})), json.dumps(cases.read()))))
    ok("no file to take away has one", not any(w in t.decode("utf-8-sig") for w in ("Exampletown", "Lonetown", "North") for t in (a.csv(C.parse({}))[0], a.patterns_csv(C.parse({}))[0])))
    R.with_city, R.status = no_spot, lambda page=False: NO_FILE
    none = made(entries)
    before, after = (json.loads(json.dumps(x.profile(C.parse({"host": a1}))[0])) for x in (none, a))
    ok("no score, rule or lock knows of it: all else is the same without the file", bare(ask(none)) == bare(plain) == bare(placed) and placed["map"] != plain["map"] and {k for k in after if after[k] != before[k]} == {"place", "located"}, {k for k in after if after[k] != before[k]})
    crowd = [f"192.0.2.{i}" for i in range(1, 251)]
    WHERE.update(dict.fromkeys(crowd, ("AS64496 Example Hosting", "Exampleland")))
    R.with_city = lambda ip: spot("NORTH", "North", "Exampletown", [1.5, 2.5])
    o = ask(made([full(i, h) for i, h in enumerate(crowd)]))
    ok("200 hosts are drawn and 50 more are said; country, region and city count all 250", (len(o["map"]["hosts"]), o["more"]["map"]) == (200, 50) and [[p["hosts"] for p in o["map"][x]] for x in ("countries", "places", "cities")] == [[250]] * 3,
       (len(o["map"]["hosts"]), o["more"]["map"]))
    quick(tmp, crowd[:200])
    kept_places(tmp)
    became()


def kept_places(tmp):
    """The answers on a host stay between readings, and go when what they came from is another one."""
    folder, asked = os.path.join(tmp, "matches"), []
    os.makedirs(folder)
    hosts = [f"192.0.2.{i}" for i in range(1, 11)]
    was, C.offline_networks.of = C.offline_networks.of, lambda ip: asked.append(ip) or ("AS64496 Example Hosting", "Exampleland")
    R.with_city = lambda ip: spot("NORTH", "North", "Exampletown", [1.5, 2.5])
    listed, version, file, stamp = [1], C.offline_networks.version, [("made-up.mmdb", (1, 100, 7))], R.version
    R.version = lambda: tuple(file)
    C.offline_networks.version, R.status = lambda: listed[0], lambda page=False: READY
    a, later = made([], data_dir=folder), iter(range(60, 6000, 60))

    def reading(ips):
        """How many hosts a new reading with these looks up."""
        asked.clear()
        a.seen.got = {**a.seen.got, "by": {ip: [full(5, ip)] for ip in ips}, "t": T0 + 3600 + next(later)}
        o = ask(a)
        ok(f"…{len(ips)} hosts, each with its place", {(h["city"], h["net"]) for h in o["map"]["hosts"]} == {("Exampletown", "Example Hosting (AS64496)")} and o["numbers"]["hosts"] == len(ips), o["map"]["hosts"][:1])
        return len(asked)
    try:
        ok("the first reading looks each host up", reading(hosts) == 10)
        ok("a second one with the same hosts: none", reading(hosts) == 0)
        ok("one new host: that one alone", reading([*hosts, "198.51.100.1"]) == 1 and asked == ["198.51.100.1"], asked)
        listed[0] = 2
        ok("another country list: all of them anew, then none", (reading(hosts), reading(hosts)) == (10, 0))
        R.status = lambda page=False: {**READY, "date": "2027-01-01"}
        ok("another region file: all of them anew, then none", (reading(hosts), reading(hosts)) == (10, 0))
        file[0] = ("made-up.mmdb", (2, 100, 8))
        ok("a region file replaced by one of the same date: all of them anew, then none", (reading(hosts), reading(hosts)) == (10, 0))
        with open(os.path.join(folder, "region_matches.json"), "w") as f:
            f.write('{"GH": {"MADE UP": "ASHANTI"}}')
        ok("the administrator matched a name: all of them anew, then none", (reading(hosts), reading(hosts)) == (10, 0))
        a.places.size = 5
        reading(hosts)
        reading([f"203.0.113.{i}" for i in range(1, 9)])
        ok("never more than its most, the oldest out first", [k[1] for k in a.places.data] == [f"203.0.113.{i}" for i in range(4, 9)] and C.Activity(a.seen, {}).places.size == C.WHERE_KEPT == 20000, list(a.places.data))
    finally:
        C.offline_networks.of, C.offline_networks.version, R.version = was, version, stamp
        R.with_city, R.status = no_spot, lambda page=False: NO_FILE


def became():
    """A story that turned out to be part of another one."""
    was = C.activity_story.stories
    C.activity_story.stories = lambda *_a, **_more: [story("a", [ONE])]
    row = {"title": "made up", "level": "low", "needs": [], "case": None, "first": T0, "last": T0, "acted": T0, "keys": [ONE], "stage": 0, "worse": 0, "password": False}
    kept = {"a": row, "b": {**row, "into": "a"}, "c": {**row, "into": "b"}, "d": {**row, "into": "gone"}, "e": {**row, "into": "f"}, "f": {**row, "into": "e"}}
    a = made(attack(), cases=types.SimpleNamespace(read=lambda: kept, update=lambda *_a: None))
    try:
        got = {x: ask(a, story=x)["into"] for x in ("a", "b", "c", "d", "e", "no such")}
        ok("a chosen story that became part of another one: which, also over two steps; else nothing", got == {"a": "", "b": "a", "c": "a", "d": "", "e": "", "no such": ""} and ask(a)["into"] == "", got)
    finally:
        C.activity_story.stories = was


def quick(tmp, hosts):
    """With the real offline_regions.py on a file of its form: what the look-ups add to one reading."""
    city_file(os.path.join(tmp, "cities"), len(hosts))
    WHERE.update(dict.fromkeys(hosts, ("AS64496 Example Hosting", "Ghana")))
    a, real = made([full(i, h) for i, h in enumerate(hosts)]), R.Regions(os.path.join(tmp, "cities"))

    def fastest(look_up):
        R.with_city, times = look_up, []
        for _ in range(3):
            a.places.clear()                                     # as at the first reading
            t = time.perf_counter()
            base = a._base(a.seen.got)
            times.append(time.perf_counter() - t)
        return min(times), base
    without, _base = fastest(no_spot)
    with_file, base = fastest(real.with_city)
    w = base["where"][hosts[6]]
    ok("the real look-up: region by the map's name, city and its point", (w.region_key, w.region, w.city, w.city_at) == ("ASHANTI", "Ashanti Region", "Town 7", (0.07, 5.5)), w)
    ok(f"200 hosts add at most {MOST_S} s to a reading", with_file - without <= MOST_S, f"{with_file - without:.3f} s")


def alone(post, act, seen, live, page, logged):
    print("6. the live question")
    whole = json.loads(post("auditor", page, {})[1])
    told = json.loads(post("auditor", live, {})[1])
    ok("the same answer as the page's, and when to ask again", {k for k in whole if whole[k] != told[k]} == set() and set(told) - set(whole) == {"live"} and told["live"] == {"slowed": False, "next": C.LIVE_EVERY}, set(told) ^ set(whole))
    ok("one entry when the live view opens, none each time after", not logged and post("auditor", live, {})[0] == 200 and not logged, logged)
    ok("…and one for a host it is opened on", post("admin", live, {"host": THREE})[0] == 200 and len(logged) == 1 and post("admin", live, {"host": THREE})[0] == 200 and not logged, logged)
    read, seen.read = seen.read, lambda *a: 1 / 0
    try:
        ok("it never has the log read", post("auditor", live, {})[0] == 200 and post("auditor", live, {"kind": "file"})[0] == 200)
        got, seen.got = seen.got, None
        ok("…nothing was read yet: it waits, and says so", json.loads(post("auditor", live, {})[1]) == {"state": "waiting", "asof": None, "live": {"slowed": False, "next": C.LIVE_EVERY}})
        flood = Seen([full(3590 + i / 1000, ONE, "/", 429) for i in range(C.FLOOD)])
        seen.got = {**flood.got, "t": T0 + 3601}
        o = json.loads(post("auditor", live, {})[1])
        ok("in a flood: slower, said, and never an empty page", o["live"] == {"slowed": True, "next": C.LIVE_SLOWED} and o["numbers"]["events"] == C.FLOOD, o["live"])
        seen.got = got
    finally:
        seen.read = read
    sessions = A.AUTH["sessions"]
    mine = [s for s in sessions.s.values() if (A.AUTH["users"].get(s["user"]) or {}).get("role") == "auditor"]
    ok("the auditor has one session", len(mine) == 1, len(mine))
    was = mine[0]["seen"] = auth._now() - 100
    s = post("auditor", live, {})[0]
    ok("it is no activity: the session's last use stays where it was", s == 200 and mine[0]["seen"] == was, mine[0]["seen"] - was)
    ok("…opening the page is", post("auditor", page, {})[0] == 200 and mine[0]["seen"] > was)
    mine[0]["seen"] = auth._now() - sessions.limits(mine[0])[0] - 5
    ok("a session nobody used ends, however often the page asks: 401", post("auditor", live, {})[0] == 401 and post("auditor", live, {})[0] == 401)


def main():
    tmp = tempfile.mkdtemp(prefix="lg-activity-profile-")
    networks, C.offline_networks.of = C.offline_networks.of, lambda ip: WHERE.get(ip, ("", ""))
    R.with_city, R.status = no_spot, lambda page=False: NO_FILE
    try:
        scores(tmp)
        profiles()
        choices()
        abuse()
        places(tmp)
        routes(tmp)
        cities(tmp)
    finally:
        C.offline_networks.of = networks
        shutil.rmtree(tmp, ignore_errors=True)


main()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
