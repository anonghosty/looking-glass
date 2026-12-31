#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The answers that the browser checks of LG Activity, its reports and the incident assessment make up have the shape of the server's own.
A made-up answer in another shape hides a fault: a page that reads the server's answer wrongly stays green on it.
The platform's own routes answer here, on made-up log lines; then each made-up answer is held beside its route's, as deep as it goes:
  a key the server never sends; a key the server always sends and the made-up one lacks; a kind (text, number, list ...) the server never has there.
What these lines make no example of is said as "not compared". Planted: four differences, each is found. Only names of keys are printed.
In-process, on a temporary copy of the platform with made-up accounts and entries: no server, no browser, no database, nobody outside is asked.
Run: .venv/bin/python -B tests/check_stand_in_answers.py"""
import ast
import collections
import json
import os
import random
import shutil
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-stand-ins")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import abuse_gate  # noqa: E402
import activity_cases  # noqa: E402
import activity_made_up  # noqa: E402
import auth  # noqa: E402
import cves  # noqa: E402
import decoy_names  # noqa: E402
import incident  # noqa: E402
import incident_page  # noqa: E402
import narrow_pages_data as narrow  # noqa: E402
import offline_networks  # noqa: E402
import offline_regions  # noqa: E402
import outside_sources  # noqa: E402
import stepup  # noqa: E402
import tried_names  # noqa: E402
import visitor_memory  # noqa: E402
import visitors  # noqa: E402

checks, fails = 0, []
NOW, AGENT = int(time.time()), "lg-check-stand-ins"
ONE, TWO, SIX, LOCKED, STRANGE, SEARCHER, SENT, OPENED = "203.0.113.201", "203.0.113.202", "2001:db8:77::/64", "203.0.113.203", "203.0.113.66", "203.0.113.204", "203.0.113.205", "203.0.113.206"
FILES = ("/.env", "/.git/config", "/backup.zip", "/wp-login.php", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/_ignition/execute-solution", "/owa/auth/x.js")
KNOWN, LISTED = "CVE-2017-9841", "CVE-2021-3129"      # what two of FILES resemble (visitor_report.py); of the third one's number, the last, this server holds nothing: no card
BY_VALUE = {"kinds", "answers", "enabled", "results", "values", "would", "hours"}      # their keys are data (a kind, a source), not names of the shape
KIND = {bool: "yes or no", int: "number", float: "number", str: "text", list: "list", dict: "object", type(None): "nothing"}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:3000]}]" if info != "" and not cond else ""), flush=True)


class Shape:
    """The kinds and keys of several examples of one answer, each part with its own."""

    def __init__(self, *examples):
        self.kinds, self.objects, self.seen, self.keys, self.items = set(), 0, collections.Counter(), {}, None
        for x in examples:
            self.add(json.loads(json.dumps(x)))

    def add(self, v, name=""):
        self.kinds.add(KIND[type(v)])
        if isinstance(v, dict) and name not in BY_VALUE:
            self.objects += 1
            for k, x in v.items():
                self.seen[k] += 1
                self.keys.setdefault(k, Shape()).add(x, k)
        elif isinstance(v, (dict, list)):
            self.items = self.items or Shape()
            for x in v.values() if isinstance(v, dict) else v:
                self.items.add(x, name if name == "hours" else "")      # hours: [[time, {kind: how many}]]


def differences(server, ours, at="answer"):
    """(what differs, what the server's examples say nothing about)."""
    if not server.kinds - {"nothing"}:
        return [], [at] if ours.kinds - {"nothing"} else []
    odd, silent = ours.kinds - server.kinds, []
    if not server.kinds <= {"object", "list"}:
        odd -= {"nothing"}      # a value that is not there is no other kind of value
    found = [f"{at}: {', '.join(sorted(odd))}, the server sends {', '.join(sorted(server.kinds))}"] if odd else []
    if ours.objects and server.objects:
        found += [f"{at}.{k}: the server never sends it" for k in ours.keys.keys() - server.keys.keys()]
        found += [f"{at}.{k}: missing, the server always sends it" for k, n in server.seen.items() if n == server.objects and ours.seen[k] < ours.objects]
    parts = [(server.keys[k], ours.keys[k], f"{at}.{k}") for k in ours.keys.keys() & server.keys.keys()]
    if ours.items and ours.items.kinds and not odd:
        parts.append((server.items or Shape(), ours.items, f"{at}[]"))
    for x in parts:
        more, not_said = differences(*x)
        found += more
        silent += not_said
    return sorted(found), sorted(silent)


def made_up_in(name):
    """The made-up answers of a browser check, without starting it: its functions and constants, taken out of the file."""
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    keep = [n for n in tree.body if isinstance(n, (ast.Import, ast.FunctionDef)) or isinstance(n, ast.Assign) and all(x.id.isupper() for t in n.targets for x in ast.walk(t) if isinstance(x, ast.Name))]
    names = {"__name__": "made_up", "__file__": os.path.join(HERE, name)}
    exec(compile(ast.Module(keep, []), name, "exec"), names)      # noqa: S102  (the project's own test file)
    return types.SimpleNamespace(**names)


# ---- the server's side
class Server:
    """The platform's routes over one made-up log."""

    def __init__(self, tmp):
        prefix = f"lg-test-{random.randint(100000, 999999)}"
        self.clients, self.locked = lg_inproc.accounts(A, auth, tmp, prefix, AGENT, lg_inproc.builtin_roles(auth)), f"{prefix}-auditor"
        self.tmp, self.refused = tmp, []
        self.seen, self.act, self.memory = A.FEATURES["visitors"]["visitors"], A.FEATURES["activity"]["activity"], A.FEATURES["visitor_memory"]["memory"]
        stepup.harness_off()                         # as if the fresh check had been passed
        self._records()
        self._lists()
        self._log()
        self._around()
        self._earlier()

    def _records(self):
        """Two numbers this server holds something of, read by cves.py itself from made-up answers: one with the records of NVD and CVE.org,
        one that only CISA's list names. The copied installation's own records count for nothing."""
        held, made_up = A.cve_intel, {
            cves.NVD: {"vulnerabilities": [{"cve": {
                "descriptions": [{"lang": "en", "value": "Made up."}], "weaknesses": [{"description": [{"value": "CWE-94"}]}], "published": "2026-01-01T00:00", "lastModified": "2026-01-02T00:00",
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                "vulnStatus": "Analyzed", "references": [{"url": "https://example.org/made-up"}]}}]},
            cves.CVEORG.split("{")[0]: {"cveMetadata": {"state": "PUBLISHED", "datePublished": "2026-01-01T00:00"}, "containers": {"cna": {"title": "Made-up flaw", "descriptions": [{"lang": "en", "value": "Made up."}]}}},
            cves.EPSS: {"data": [{"cve": KNOWN, "epss": "0.9", "percentile": "0.99", "date": "2026-12-28"}]},
            cves.KEV: {"vulnerabilities": [{"cveID": LISTED, "vulnerabilityName": "Made-up flaw", "dateAdded": "2026-01-02"}]}}
        held.path, held.cache = os.path.join(self.tmp, "cve_cache.json"), {"nvd": {}, "epss": {}, "cveorg": {}, "kev": {"t": 0, "items": {}}}
        held._get = lambda url, **_k: next(x for start, x in made_up.items() if url.startswith(start))
        held.kev()
        held.epss([KNOWN])
        held.nvd(KNOWN)
        held.cveorg(KNOWN)
        A.ATTACK.kev = lambda: {"cves": {c: {"maps": [["T1190", "exploitation_technique", "", ""]]} for c in (KNOWN, LISTED)}}

    @staticmethod
    def _lists():
        def nobody(*_a, **_k):
            raise RuntimeError("nobody outside is asked in a check")
        A.cve_intel._get = nobody
        offline_networks.of = lambda _ip: ("AS64497 Example Hosting", "Iceland")
        offline_networks.status = lambda: {"on": True, "state": "ready", "fetched": "2026-12-28", "old": False, "entries": 5}
        known, not_known = offline_regions.Region("Capital Region", "CAPITAL", "", "", "", ""), offline_regions.Region(None, "", "", "", "", "no file")
        offline_regions.with_city = lambda ip: offline_regions.Place(known, "Exampletown", [-21.9, 64.1]) if ip.startswith("203.") else offline_regions.Place(not_known, None, None)
        offline_regions.status = lambda page=False: {"state": "ready", "said": "", "source": "Example City Lite", "date": "2026-12-01", "old": False,
                                                     "credit": {"text": "Made-up credit", "url": "https://example.org", "licence": "", "estimate": "An estimate."}}

    def _log(self):
        made = activity_made_up.make(per_day=60, days=3, now=NOW - 60)
        own = [visitors.Event(NOW - 7200 + 60 * i + n / 10, ip, "GET", path, 302, 5, 100, "made-up/1", "TLS 1.3", "a=1", "alone") for i, ip in enumerate((ONE, TWO, SIX.replace("/64", "1"), LOCKED)) for n, path in enumerate(FILES)]
        # one with a single sign, so that all its lines of one kind are that sign's
        own += [visitors.Event(NOW - 3600 + n, SEARCHER, "GET", f"/made-up-{n}", 302, 5, 100, "made-up/2", "", "", "alone") for n in range(9)]
        # two of which one opened the sign-in page the other one was sent to, at a moment when nobody else came
        at = next(t for t in range(NOW - 14 * 3600, NOW - 5 * 3600, 60) if not any(abs(e.t - t) < 30 for e in made.events))
        own += [visitors.Event(at + n, ip, "GET", path, status, 5, 100, "made-up/3", "TLS 1.3", "", "alone") for n, ip, path, status in ((0, SENT, "/", 302), (3, OPENED, "/login", 200))]
        by = {}
        for e in sorted([*made.events, *own], key=lambda e: e.t):
            by.setdefault(e.ip, []).append(e)
        self.sure, self.unsure = own[0], own[1]
        self.got = {"state": "ok", "by": by, "bad": 1, "older": False, "unread": [(NOW - 9000, NOW - 8900)], "unread_more": 0, "read": visitors.when(NOW), "t": NOW,
                    "unsure": {(own[1].ip, own[1].t, own[1].path): ["a=1", "a=2"]}, "not_kept": {}}
        self.seen.got, self.seen.read = self.got, lambda *_a: self.seen.got
        rows = [(t, "login" if fine else "login_failed", who, ip) for t, ip, fine, who in made.facts["signins"]] + made.facts["changes"]
        self.audit = [{"t": t, "event": what, "user": who, "ip": ip, "target": "", "detail": ""} for t, what, who, ip in sorted(rows)]
        A.AUTH["audit"].records = lambda *_a, **_k: self.audit

    def _around(self):
        """The limits, the memory of visitors and the door, with something in each; plain() empties the last two."""
        self.gate = abuse_gate.Gate(lambda _e, _s: [], {"per_second": 1, "burst": 2, "lock_over": 600})      # so low that the preview has a host in it
        self.gate.counter.floods["made up"] = {"ip": ONE, "step": 1, "at": self.gate.clock(), "until": self.gate.clock() + 1800}
        self.cases = activity_cases.Cases(self.tmp)
        self.act.ctx.update(gate=self.gate.state, restarts=lambda: [NOW - 5000], days=lambda: [], cases=self.cases)
        self.act.ctx["place"].set({"name": "Exampletown", "at": [1.0, 2.0]})
        row = {"last": NOW - 60, "signs": {"file": {"n": 5, "what": []}}, "step": 1, "why": ["file"], "spared": "", "since": NOW - 600}
        self.kept = {"by": {ONE: {**row, "ip": ONE, "state": "time", "until": NOW + 9000}, LOCKED: {**row, "ip": LOCKED, "state": "good", "until": 0},
                            TWO: {**row, "ip": TWO, "state": "watch", "until": 0, "why": []}},
                     "exceptions": [{"net": "192.0.2.50/32", "note": "made up", "at": NOW}], "early": {"n": 2, "at": NOW}, "new": {"a shape": {"n": 1, "from": [ONE], "first": NOW, "last": NOW}}, "new_rest": 0, "upto": 0}
        self.memory.read = lambda: self.kept
        self.door, real = os.path.join(self.tmp, "door.json"), visitor_memory.door
        visitor_memory.door = lambda now: real(now, path=self.door)
        with open(self.door, "w", encoding="utf-8") as f:
            json.dump({"at": NOW, "out": 3, "said": "", "sha256": ""}, f)

    def _earlier(self):
        """Two groups of hosts that went through the same list before this log began; the older one's case is gone, as after its time."""
        self.act.groups.secret = lambda: b"made-up"
        for days, hosts in ((40, ("198.51.100.211", "198.51.100.212")), (20, ("198.51.100.221", "198.51.100.222"))):
            t = NOW - days * 86400
            self.seen.got = {**self.got, "t": t, "unread": [], "unsure": {}, "by": {ip: [visitors.Event(t - 7200 + 600 * i + n, ip, "GET", path, 302, 5, 100, "made-up/1", "TLS 1.3", "", "alone") for n, path in enumerate(FILES)]
                                                                                   for i, ip in enumerate(hosts)}}
            self.act._whole(self.seen.got)
            if days == 40:
                os.remove(self.cases.path)
        self.seen.got = self.got

    def plain(self):
        self.kept = {"by": {}, "exceptions": [], "upto": 0}
        os.remove(self.door)

    def ask(self, url, body=None, who="admin"):
        client, csrf = self.clients[who]
        how = {"base_url": "https://localhost", "headers": {"User-Agent": AGENT, "X-CSRF-Token": csrf}}
        r = client.get(url, **how) if body is None else client.post(url, json=body, **how)
        if r.status_code != 200:
            self.refused.append((url, r.status_code))
            raise RuntimeError(f"{url} answered {r.status_code}")
        return r.get_json()

    def shape(self, url, *bodies, who="admin"):
        return Shape(*(self.ask(url, b, who) for b in bodies or (None,)))


def activity(s, page, prof):
    print("1. LG Activity: the answer, the live question, profiles")
    first = s.ask("/api/activity", {})
    pattern, story = next(p["id"] for p in first["patterns"]["rows"] if ONE in p["ips"] and p["kind"] == "seq"), next(x["id"] for x in first["stories"] if x["person"] and x["last"] > NOW - 7 * 86400)
    s.cases.decide(story, {"id": story, "do": "take"}, "Person 1", NOW)
    bodies = ({}, {"from": NOW - 86400, "to": NOW}, {"pattern": pattern}, {"story": story}, {"kind": "file"})
    server = {who: s.shape("/api/activity", *bodies, who=who) for who in ("admin", "auditor")}
    hosts = Shape(*(s.ask("/api/activity", {"host": h})["host"] for h in (ONE, LOCKED, SIX, SEARCHER, SENT, OPENED)))
    live = Shape(s.ask("/api/activity/live", {})["live"])
    profiles = {w: s.shape("/api/activity/profile", *b) for w, b in (("host", ({"host": ONE}, {"host": SIX}, {"host": SEARCHER}, {"host": "192.0.2.200"})), ("pattern", ({"pattern": pattern},)), ("choice", ({"country": "Iceland"}, {"story": story})))}
    read = s.shape("/api/activity/profile", {"host": ONE}, {"host": SIX}, {"host": SEARCHER}, who="auditor")
    told = [x["link"] for x in first["stories"] if x["link"]]
    ok("the server's examples have what the page tells of linked hosts: lanes, forgotten visitors, a kept story, a name with its signs", any(x["forgotten"] for x in told) and any(y["ip"] is None and y["story"] for x in told for y in x["lanes"])
       and any(y["ip"] for x in told for y in x["lanes"]) and hosts.keys["behaviour"].keys["signs"].items is not None and first["groups"]["from"], (told[:2], first["groups"]))
    ok("...and a host that another one followed within seconds, and one without", {"object", "nothing"} <= hosts.keys["followed"].kinds, hosts.keys["followed"].kinds)
    # the same without a file of regions, then with an empty log
    offline_regions.status = lambda page=False: {"state": "off", "said": "", "source": "", "date": "", "old": False, "credit": None}
    for got in ({**s.got, "t": NOW + 1}, {**s.got, "state": "empty", "by": {}, "unread": [], "unsure": {}, "t": NOW + 2}):
        s.seen.got = got
        for who, x in server.items():
            x.add(s.ask("/api/activity", {}, who))
    s.seen.got = s.got
    asked = ({}, {"from": NOW - 86400, "to": NOW}, {"story": page.PART})
    for who, x in server.items():
        yield f"the page's row, the whole answer, {who}", x, Shape(*(page.answer(a, NOW, who, cities) for a in asked for cities in (True, False)))
    yield "the page's row, the live question", live, Shape(page.LIVE)
    yield "the profiles' row, one host", hosts, Shape(prof.host({"host": ONE}), prof.host({"host": ONE, "kind": "file"}))
    yield "the profiles' row, abuse protection", server["admin"].keys["abuse"], Shape(prof.ABUSE)
    yield "the profiles' row, the sources", server["admin"].keys["sources"], Shape(prof.SOURCES)
    for w, x in profiles.items():
        yield f"the profiles' row, profile of a {w}", x, Shape(prof.profile({} if w == "choice" else {w: ONE}))
    cards = [x["card"] for x in prof.profile({"host": ONE})["exploits"]]
    ok("the profiles' row has a number without a card and one with a score", None in cards and any(c and c["cvss"]["score"] for c in cards), cards)
    yield "the profiles' row, profile of a host as the auditor gets it", read, Shape(prof.for_auditor(prof.profile({"host": ONE})))


def beside(s, page, prof):
    print("2. what the pages ask beside it")
    out, source = A.FEATURES["outside"]["outside"], outside_sources.SOURCES["internetdb"]
    known = {**outside_sources.answer(source, 200, json.dumps({"ports": [3389], "cpes": [], "hostnames": [], "tags": [], "vulns": []}).encode()), "at": NOW, "by": "Person 1"}
    whole = s.shape("/api/activity/outside", {})
    out.store.switch("internetdb", "on", True, "Person 1", NOW)
    out.store.put("internetdb", ONE, known, None, NOW)
    whole.add(s.ask("/api/activity/outside", {}))
    hosts = s.shape("/api/activity/outside", {"ips": [ONE, TWO]})
    yield "the page's row, external sources", whole, Shape(page.outside([], True))
    yield "the page's row, external sources of two hosts", hosts, Shape(page.outside([ONE, TWO], True))
    yield "the profiles' row, external sources of two hosts", hosts, Shape(prof.outside({"ips": [ONE, TWO]}))
    yield "the profiles' row, what is reported", s.shape("/api/activity/reported", {"ips": [ONE]}), Shape(prof.REPORTED)
    yield "the page's row, a payload", s.shape("/api/activity/payload", *({"t": e.t, "ip": e.ip} for e in (s.sure, s.unsure))), Shape(page.PAYLOAD)
    throttle = A.AUTH["throttle"]
    for ip in ("198.51.100.201", "198.51.100.202", "2001:db8:88::5"):      # an IPv6 one is locked with its range
        for n in range(throttle.address_fails + 1):
            throttle.failed(ip, f"made-up-{n}")
    for _ in range(throttle.code_fails):
        throttle.code_failed(s.locked)
    locks = s.shape("/api/admin/lockouts")
    lifted = s.shape("/api/admin/lockouts/unlock", {"ip": "198.51.100.201"})
    for who, x in (("page's", page.LOCKOUTS), ("profiles'", prof.READ["/api/admin/lockouts"]), ("narrow pages'", narrow.made_up("/api/admin/lockouts", "", {}))):
        yield f"the {who} row, locked sign-ins", locks, Shape(x)
    for who, x in (("page's", page.UNLOCKED), ("profiles'", prof.UNLOCKED)):
        yield f"the {who} row, a lock lifted", lifted, Shape(x)


def visitors_and_names(s, prof):
    print("3. the visitors' lists, decoys and tried names")
    folder = os.path.dirname(A.AUTH["audit"].chain.path)
    if not os.path.realpath(folder).startswith(os.path.realpath(PLAT) + os.sep):
        raise RuntimeError("the names would not go into the temporary copy")
    decoy_names.STORE.change("made-up-decoy", True)
    for n in range(tried_names.LEAST + 1):
        tried_names.STORE.note(ONE, f"made-up-{n}", now=NOW)
    with open(os.path.join(folder, tried_names.FILE), "w", encoding="utf-8") as f:
        json.dump({"lists": tried_names.STORE._ripe(NOW)}, f)
    memory, locks = "/api/audit/visitors/memory", prof.LOCKS
    server = {u: s.shape(u) for u in ("/api/admin/decoys", "/api/admin/tried-names", "/api/audit/visitors", memory)}
    server.update({locks: s.shape(locks, {}), prof.REQUESTS: s.shape(prof.REQUESTS, {"ip": ONE})})
    let_in = s.shape(prof.LET_IN, {"keys": [LOCKED]})
    s.plain()
    server[memory].add(s.ask(memory))
    server[locks].add(s.ask(locks, {}))
    ours = {**prof.READ, prof.REQUESTS: prof.requests_of({"ip": ONE}), locks: prof.locks_of({}, prof.VISITORS)}
    for u, x in server.items():
        yield f"the profiles' row, {u}", x, Shape(ours[u])
        yield f"the narrow pages' row, {u}", x, Shape(narrow.made_up(u, "", {}))
    yield "the profiles' row, a visitor unlocked", let_in, Shape(prof.let_in({"keys": [LOCKED]}))
    now = s.ask("/api/activity", {})["abuse"]
    bell = {"what": "bell", "to": not now["bell"]}
    if bell["to"] in now["may"]["bell"]:
        yield "the profiles' row, a switch", s.shape(prof.PROTECT, bell), Shape(prof.switched(bell))
    else:
        print("       not compared: the switch of the alerts, which this installation's settings file holds")


def of_an_incident(s):
    print("4. the incident assessment")
    t, page = NOW - 3 * 86400, "/api/incident"

    def entry(at, event, user="made-up-anna", ip=STRANGE, **more):
        return {"t": t + at, "event": event, "user": user, "target": "made up", "detail": "", "ip": ip, "location": "", "ua": "made up", **more}
    log = auth.Audit(os.path.join(s.tmp, "audit.log"))
    for r in (entry(-20 * 86400, "login", ip="192.0.2.10"), entry(-100, "login_failed"), entry(0, "login"), entry(30, "data_viewed"), entry(60, "data_exported"),
              entry(120, "user_role", incident.SERVER, "", target="made-up-ben", detail="viewer -> admin", ua="manage_users")):
        log.chain.append(r)
    facts = A.FEATURES["incident"]["facts"]
    facts.ctx.update(audit=log, visitors=types.SimpleNamespace(read=lambda: s.got), base_dir=PLAT, stories=lambda: {"a": {"title": "made up", "first": t - 60, "last": t, "keys": [STRANGE]}})
    facts.ctx.pop("copy", None)
    incident_page.code_integrity.state = lambda _base: {"at": NOW, "checked": True, "findings": []}
    start = {"kind": "address", "value": STRANGE}
    opened, assessed, lines = s.shape(page), s.shape(page, start), s.shape(f"{page}/lines", {**start, "key": "data"})
    yield "what opens it", opened, Shape({k: v for k, v in narrow.incident_case().items() if k not in ("answers", "asked", "alone")})
    yield "one case", assessed, Shape(narrow.incident_answer(), narrow.incident_answer(confirmed=True))
    yield "every line of one answer", lines, Shape(narrow.made_up(f"{page}/lines", "", {}))


def of_the_reports(s, reports):
    print("5. the reports' pages")
    yield "whom a finding can go to", s.shape("/api/findings/people?kind=management"), Shape(reports.people("management", ["made-up-max"]))


def planted():
    server = Shape({"patterns": {"rows": [{"id": "a", "ips": ["x"]}], "more": 0}, "at": None, "n": 1})
    top = differences(server, Shape({"patterns": [{"id": "a"}], "n": 1, "at": 5, "extra": 1}))
    deep = differences(server, Shape({"patterns": {"rows": [{"id": 1}], "more": 0}, "at": None, "n": None}))
    ok("planted: a list where the server has an object, and a key it never sends: found", top[0] == ["answer.extra: the server never sends it", "answer.patterns: list, the server sends object"], top)
    ok("planted, deeper: a number where the server has a text, and a missing key: found", deep[0] == ["answer.patterns.rows[].id: number, the server sends text", "answer.patterns.rows[].ips: missing, the server always sends it"], deep)
    ok("...what the server has no example of is said, not passed over", top[1] == ["answer.at"], top)


def compare(part):
    """One part: its made-up answers beside the server's. One that breaks off is a failure, the others still run."""
    try:
        for label, server, ours in part:
            found, silent = differences(server, ours)
            ok(f"{label}: the server's shape", server.kinds - {"nothing"} and not found, "; ".join(found) or "no answer of the server")
            if silent:
                print(f"       not compared, no example of it here: {', '.join(silent)}")
    except Exception as e:      # noqa: BLE001 - said below
        at, line = e.__traceback__, 0
        while at:
            line, at = at.tb_lineno if os.path.basename(at.tb_frame.f_code.co_filename) == os.path.basename(__file__) else line, at.tb_next
        ok(f"{part.__name__}: runs to its end", False, f"line {line}: {type(e).__name__}: {str(e)[:200]}")


planted()
folder = tempfile.mkdtemp(prefix="lg-test-stand-ins-")
try:
    asked, page_row, profile_row, report_row = Server(folder), *(made_up_in(f"check_{n}_browser.py") for n in ("activity_page", "activity_profile", "visitor_report_pages"))
    for one in (activity(asked, page_row, profile_row), beside(asked, page_row, profile_row), visitors_and_names(asked, profile_row), of_an_incident(asked), of_the_reports(asked, report_row)):
        compare(one)
finally:
    shutil.rmtree(folder, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
