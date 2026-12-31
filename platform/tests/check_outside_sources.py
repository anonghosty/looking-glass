#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The outside sources of LG Activity (outside_sources.py). The sources are stand-ins here: no name of theirs is looked up, no
address is asked about.
1 the way out: fixed servers, https, no setting that names another; a private address refused; the key only to its own source; the
  request's time counted from before the name is looked up
2 an answer is a stranger's text: named fields only, cut, plain, and how many more; a failure without the source's words; of
  AbuseIPDB's reports the category numbers and nothing else; a 404 of InternetDB is no clean host
3 whose address is never sent, each with its reason; what cannot be told is refused
4 the switches: off at the start, a key first, demo mode, a damaged file
5 the day's limits, counted before sending; an answer is kept 24 hours; a damaged count is never taken for none
6 by itself: only for a story with a probe, a decoy or a file scan, once for each host, a refusal ends the day;
  only with AS numbers or ranges set; the time between two questions holds across worker processes
7 a person's press: one story, at most 25 hosts, one run at a time, a refusal ends it
8 a report: nothing without the second switch, nothing of a constituent, plain values
9 the routes: by role, in demo mode, without the page's token; what the audit log gets, never an address
10 nothing of it in a score, a lock or an alert; its answers are in no backup
11 the Shadowserver reports a host may also appear in: by port, by version, each with its source, never without an answer, never from a broken table
12 the region: one rule for the server's file and GeoLite, the country list alone decides the country, never a town or a position;
  GeoLite's answer never leaves LG Activity
13 the page's script: no markup of a stranger's, nothing sent without a press
Run: .venv/bin/python -B tests/check_outside_sources.py"""
import ast
import base64
import io
import json
import os
import random
import re
import shutil
import ssl
import sys
import tempfile
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-outside")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
for _name in ("ABUSEIPDB_API_KEY", "GREYNOISE_API_KEY", "GEOLITE_ACCOUNT_ID", "GEOLITE_LICENSE_KEY", "ALLOWED_HOSTS"):
    os.environ.pop(_name, None)
import app as A  # noqa: E402
import audit_portal  # noqa: E402
import auth  # noqa: E402
import outside_sources as O  # noqa: E402
import stepup  # noqa: E402

checks, fails = 0, []
T = time.time()
ONE, TWO, THREE, OURS, SIX = "192.0.2.10", "198.51.100.11", "203.0.113.12", "203.0.113.99", "2001:db8::9"
SIX_HOST = "2001:db8::/64"
MADE_KEY = "made-up-key-0123456789"
MADE_ACCOUNT, MADE_LICENCE = "123456", "made_up_licence_0123456789"
HOSTILE = '<img src=x onerror=alert(1)>\x1b[31m\u202e=cmd|"'
BAD_IPS = ("192.168.0.1", "10.0.0.5", "127.0.0.1", "169.254.169.254", "::1", "fd00::1")
CONNECT = O.connector_net.request, O.connector_net.socket.getaddrinfo


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def shodan(**over):
    return {"ip": ONE, "ports": [22, 443], "cpes": ["cpe:/a:example:server:2.4"], "hostnames": ["host.example.org"], "tags": ["cloud"], "vulns": ["CVE-2021-41773"], **over}


def abuse(**over):
    return {"data": {"ipAddress": ONE, "abuseConfidenceScore": 100, "totalReports": 31, "numDistinctUsers": 7, "lastReportedAt": "2026-12-28T10:00:00+00:00",
                     "usageType": "Data Center", "isp": "Example Hosting", "isTor": False, "isWhitelisted": None, **over}}


def city(iso="XX", region="Northern", **over):
    """An answer of GeoLite City, with everything that is never to be read."""
    return {"country": {"iso_code": iso, "names": {"en": "PLANTED-COUNTRY"}}, "subdivisions": [{"iso_code": "NP", "names": {"en": region}}, {"iso_code": "ZZ", "names": {"en": "PLANTED-SECOND"}}],
            "city": {"names": {"en": "PLANTED-TOWN"}}, "postal": {"code": "PLANTED-POSTAL"}, "location": {"latitude": 12.3456, "longitude": 65.4321, "time_zone": "PLANTED-ZONE", "accuracy_radius": 50},
            "traits": {"ip_address": "PLANTED-ADDRESS"}, **over}


class Regions:
    """In the place of offline_regions.py: what its file says of an address, and the map's names."""
    MAP = {("XX", "Northern"): ("NORTH", "Northern Region"), ("XX", "Northern Region"): ("NORTH", "Northern Region"), ("XX", "Southern"): ("SOUTH", "Southern Region")}

    def __init__(self, name="", why=""):
        self.name, self.why = name, why

    def on_map(self, iso, name):
        return self.MAP.get((iso, name))

    def of(self, _ip):
        key, name = self.MAP.get(("XX", self.name), ("", None))
        return types.SimpleNamespace(name=name, key=key, iso="XX" if name else "", source="" if self.why == "no file" else "Made-up File", date="2026-12-01", why="" if name else self.why)

    def status(self):
        return {"credit": {"text": "Made-up credit", "url": "https://file.example/", "licence": "made-up licence", "also": ""}}


class Rows(list):
    unread = ""


class Audit:
    def __init__(self):
        self.rows, self.said = Rows(), []

    def records(self):
        return self.rows

    def add(self, event, **k):
        self.said.append((event, k))


class Seen:
    def __init__(self, by):
        self.by = by

    def exists(self, path):
        return path == "/"

    def read(self):
        return {"by": self.by}


class Act:
    """What outside_sources.py uses of activity.Activity."""

    def __init__(self, hosts, stories=()):
        self.seen, self.told, self.reports = Seen({ip: [(T - 60, ip, "GET", "/", 200)] for ip in hosts}), list(stories), set()

    def answer(self, _choice):
        return {"stories": self.told}

    def _own(self):
        return self.reports


class Memory:
    def __init__(self):
        self.by, self.ex, self.bad = {}, set(), False

    def read(self):
        if self.bad:
            raise O.visitor_memory.Damaged
        return {"by": self.by}

    def excepted(self, host, _d):
        return host in self.ex or None


class Settings:
    def __init__(self, asns=()):
        self.asns, self.restricted, self.data = set(asns), bool(asns), {"country": "GH"}

    def in_scope(self, asn, _ip):
        return asn in self.asns


class Wire:
    """In the place of connector_net.request: what was sent, and what comes back."""

    def __init__(self):
        self.sent, self.back = [], lambda url: (200, shodan() if "internetdb" in url else abuse() if "abuseipdb" in url else city() if "geolite" in url else {"noise": True, "riot": False, "classification": "malicious", "name": "unknown", "last_seen": "2026-12-28"})

    def __call__(self, method, url, headers=None, body=None, public=False, seconds=None):
        self.sent.append((method, url, dict(headers or {}), public, seconds))
        status, d = self.back(url)
        return status, d if isinstance(d, bytes) else json.dumps(d).encode(), {}


class Clock:
    """In the place of the module time: waiting takes no time, and the time goes on all the same."""

    def __init__(self):
        self.late = 0

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        return time.time() + self.late

    def monotonic(self):
        return time.monotonic() + self.late

    def wait(self, seconds):
        self.late += seconds


def story(ident, ips, *whats):
    return {"id": ident, "ips": list(ips), "steps": [{"what": w} for w in whats]}


wire, clock = Wire(), Clock()
folders = []


def made(hosts=(ONE, TWO, THREE), stories=(), on=(), attach=(), demo=False, settings=None):
    """An Outside of its own folder, with everything off but `on` and `attach`."""
    folder = tempfile.mkdtemp(prefix="lg-test-outside-")
    folders.append(folder)
    said, clock.late = [], 0
    log = types.SimpleNamespace(warning=lambda *a: said.append(str(a)), said=said)
    o = O.Outside({"activity": Act(hosts, stories), "audit": Audit(), "memory": Memory(), "sessions": None, "settings": settings or Settings(), "host_ref": lambda ip: "H-MADEUP",
                   "public_demo": lambda: demo, "data_dir": folder, "logger": log}, own_names=lambda: {"made-up", "198.51.100.200"}, wait=clock.wait)
    for what, sources in (("on", on), ("attach", attach)):
        for s in sources:
            o.store.switch(s, what, True, "Person 1", T)
    wire.sent.clear()
    return o


def refused(do):
    try:
        do()
    except O.Refused as e:
        return e.words
    return ""


def way_out():
    print("1. the way out")
    urls = {k: s.url(ONE) for k, s in O.SOURCES.items()}
    hosts = {k: re.match(r"https://([a-z.]+)/", u)[1] for k, u in urls.items()}
    ok("four sources, each with its own fixed server over https", hosts == {"internetdb": "internetdb.shodan.io", "abuseipdb": "api.abuseipdb.com", "greynoise": "api.greynoise.io", "geolite": "geolite.info"}, urls)
    with open(O.__file__, encoding="utf-8") as f:
        src = f.read()
    names = sorted(set(re.findall(r'environ(?:\.get\(|\[)([^)\]]+)', src)))
    ok("no setting is read here but this server's own names; the keys come from source_keys.py", names == ['"ALLOWED_HOSTS"'], names)
    os.environ["ABUSEIPDB_API_KEY"], os.environ["GREYNOISE_API_KEY"] = MADE_KEY, MADE_KEY + "-g"
    os.environ["GEOLITE_ACCOUNT_ID"], os.environ["GEOLITE_LICENSE_KEY"] = MADE_ACCOUNT, MADE_LICENCE
    wire.sent.clear()
    for s in O.SOURCES.values():
        O.send(s, ONE)
    heads = [x[2] for x in wire.sent]
    ok("a key goes to its own source only, in its header, never in the address", MADE_KEY not in json.dumps(heads[0]) and heads[1].get("Key") == MADE_KEY and heads[2].get("key") == MADE_KEY + "-g"
       and heads[3].get("Authorization") == "Basic " + base64.b64encode(f"{MADE_ACCOUNT}:{MADE_LICENCE}".encode()).decode() and MADE_LICENCE not in json.dumps([x[1:3] for x in wire.sent]) and not any("Authorization" in h for h in heads[:3])
       and not any(MADE_KEY in x[1] for x in wire.sent))
    ok("asked as a public server, with an end, and saying nothing of this product", all(x[3] is True and x[4] == O.SECONDS and "glass" not in json.dumps(x[2]).lower() for x in wire.sent), wire.sent)
    for bad in ("", "short", "with space in it", "line\nbreak-in-it", "k\u00e9y-with-an-accent"):
        os.environ["ABUSEIPDB_API_KEY"] = bad
        ok(f"no key: {bad!r}", not O.ready(O.SOURCES["abuseipdb"]))
    for account, licence in (("", MADE_LICENCE), (MADE_ACCOUNT, ""), ("12:34", MADE_LICENCE), ("account", MADE_LICENCE), (MADE_ACCOUNT, "too_short"), (MADE_ACCOUNT, MADE_LICENCE + ":x"), (MADE_ACCOUNT, MADE_LICENCE + "\nx")):
        os.environ["GEOLITE_ACCOUNT_ID"], os.environ["GEOLITE_LICENSE_KEY"] = account, licence
        ok(f"GeoLite needs both, each of its form: {account!r}, {len(licence)} letters", not O.ready(O.SOURCES["geolite"]))
    for k in ("ABUSEIPDB_API_KEY", "GREYNOISE_API_KEY", "GEOLITE_ACCOUNT_ID", "GEOLITE_LICENSE_KEY"):
        os.environ.pop(k)
    net = O.connector_net
    for bad in BAD_IPS:
        net.socket.getaddrinfo = lambda *_a, bad=bad, **_k: [(2, 1, 6, "", (bad, 443))]
        try:
            net.resolve("source.example", 443, True)
            ok(f"a source's name that leads to {bad}: refused", False)
        except net.Refused:
            ok(f"a source's name that leads to {bad}: refused", True)
    net.socket.getaddrinfo = lambda *_a, **_k: [(2, 1, 6, "", ("10.0.0.5", 443))]
    ok("the connectors still reach a platform inside the network", net.resolve("source.example", 443) == "10.0.0.5")
    net.socket.getaddrinfo = CONNECT[1]
    whole_time(net)


def whole_time(net):
    """The time of a whole request, with a connection that is none: which step takes long, and what was done after it."""
    was, done, slow = (net.time, net.resolve, net.context, net.socket.create_connection), [], {}

    def step(name, *what):
        done.append((name, *what))
        clock.wait(slow.get(name, 0))

    class Sock:
        def settimeout(self, seconds):
            pass

        def shutdown(self, _how):
            pass

        def close(self):
            done.append(("closed",))

        def sendall(self, data):
            step("sent")

        def makefile(self, *_a, **_k):
            return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")

    def looked_up(*a):
        step("name", *a)
        return "192.0.2.1"

    def connected(_to, seconds):
        step("connected", seconds)
        return Sock()

    def secured(sock, server_hostname):
        step("secured", server_hostname)
        return sock

    def certificates(*a):
        done.append(("certificates", *a))
        return types.SimpleNamespace(wrap_socket=secured, verify_mode=ssl.CERT_REQUIRED, check_hostname=True, post_handshake_auth=False)

    def asked(which, **more):
        """(the status or the words of the refusal, the names of the steps) when the step `which` takes 16 seconds."""
        done.clear(), slow.clear()
        slow[which] = 16
        try:
            got = CONNECT[0]("GET", "https://source.example/x", **more)[0]
        except net.Refused as e:
            got = str(e)
        return got, [d[0] for d in done]
    net.time, net.resolve, net.context, net.socket.create_connection = clock, looked_up, certificates, connected
    try:
        got, steps = asked("name", public=True, seconds=15)
        ok("the time runs from before the name is looked up: over by then, no connection is opened", "within 15 s" in str(got) and "connected" not in steps, (got, steps))
        got, steps = asked("connected", public=True, seconds=15)
        ok("...over once connected: not secured, and closed", "within 15 s" in str(got) and "secured" not in steps and "closed" in steps, (got, steps))
        got, steps = asked("secured", public=True, seconds=15)
        ok("...over once secured: nothing is sent, and closed", "within 15 s" in str(got) and "sent" not in steps and "closed" in steps, (got, steps))
        got, steps = asked("nothing", public=True, seconds=15)
        ok("in time: answered", got == 200 and steps[:5] == ["name", "certificates", "connected", "secured", "sent"], (got, steps))
        ok("...with this computer's own list of certificate authorities, never CONNECTOR_CA_FILE", ("certificates", True) in done, done)
        for which in ("name", "connected", "secured"):
            got, steps = asked(which)
            ok(f"the connectors as before: no time for the whole, 20 seconds for a step ({which} slow)", got == 200 and done[:4] == [("name", "source.example", 443), ("certificates", False), ("connected", 20), ("secured", "source.example")], (got, done))
        ok("no clock is left running", not any(isinstance(t, threading.Timer) and not t.finished.is_set() for t in threading.enumerate()))
    finally:
        net.time, net.resolve, net.context, net.socket.create_connection = was
        clock.late = 0


def hostile():
    print("2. an answer is a stranger's text")
    s = O.SOURCES["internetdb"]

    def read(d, source=s, status=200):
        return O.answer(source, status, d if isinstance(d, bytes) else json.dumps(d).encode())
    a = read(shodan(cpes=[HOSTILE], hostnames=["x" * 5000], extra="dropped", vulns=["CVE-2021-41773", "CVE-2021-41773", "CVE-2021-41773\n", "cve-1", "CVE-\u0662021-41773", 5],
                    ports=[22, 70000, -1, True, "80", 443]))
    text = json.dumps(a, ensure_ascii=False)
    ok("plain printable text, cut, no field that is not named", a["state"] == "ok" and text.replace("…", "").isascii() and "\x1b" not in a["values"]["software"][0] and len(a["values"]["names"][0]) <= 130 and "dropped" not in text, text)
    ok("only exact CVE numbers, each once", a["values"]["cves"] == ["CVE-2021-41773"], a["values"]["cves"])
    ok("only port numbers", a["values"]["ports"] == [22, 443], a["values"]["ports"])
    a = read(shodan(ports=list(range(1, 200)), vulns=[f"CVE-2021-{n}" for n in range(10000, 10200)]))
    ok("each list at its most, and how many more", len(a["values"]["ports"]) == 50 and a["values"]["more"] == {"ports": 149, "cves": 150} and "and 149 more" in a["facts"][0][1] and a["said"].startswith("199 open ports"), a["said"])
    for name, d in (("no JSON", b"<html>"), ("a list", []), ("too deep", b"[" * 100000), ("too large", b'{"a":"' + b"x" * O.MOST_BYTES + b'"}')):
        ok(f"{name}: failed, said", read(d)["state"] == "failed")
    a = read(shodan(ports=None, cpes="x", hostnames={}, tags=5, vulns=None))
    ok("fields of another kind: none reported", a["state"] == "ok" and all(v == "None reported" for _k, v in a["facts"]), a)
    ab = O.SOURCES["abuseipdb"]
    a = read(abuse(isp=HOSTILE, lastReportedAt="soon", usageType=5), ab)
    ok("AbuseIPDB: named fields, plain", a["values"] == {"score": 100, "reports": 31, "categories": [], "more": {}} and json.dumps(a, ensure_ascii=False).replace("…", "").isascii() and "Last report" not in dict(a["facts"]) and "On its whitelist" not in dict(a["facts"]), a)
    ok("AbuseIPDB: without its two numbers no answer", read(abuse(totalReports="31"), ab)["state"] == "failed" and read({"data": []}, ab)["state"] == "failed")
    ok("404: no record at GreyNoise, whose page says so; a failure at AbuseIPDB", [read({}, x, 404)["state"] for x in O.SOURCES.values()] == ["no answer", "failed", "none", "no answer"])
    a = read({"detail": "No information available"}, s, 404)
    ok("404 at InternetDB: no answer for this host, never a clean one", a["said"] == "No answer for this host (404)" and not a["facts"] and not a["values"], a)
    a = read({"detail": "secret words of the source"}, s, 429)
    ok("a refusal is told by its number, never in the source's words", a["state"] == "failed" and "429" in a["said"] and "secret" not in json.dumps(a), a)


def categories():
    s, mark = O.SOURCES["abuseipdb"], "COMMENT-MARK"

    def reports(*lists):
        return [{"reportedAt": "2026-12-28T10:00:00+00:00", "comment": f"{mark} {HOSTILE}", "categories": c, "reporterId": 987654321, "reporterCountryCode": "MADE-COUNTRY", "reporterCountryName": mark} for c in lists]

    def read(d):
        return O.answer(s, 200, d if isinstance(d, bytes) else json.dumps(d).encode())
    ok("asked with the option that names the categories", s.url(ONE).endswith("&verbose"), s.url(ONE))
    ok("the table is whole: 1 to 23", list(O.CATEGORIES) == list(range(1, 24)) and len(set(O.CATEGORIES.values())) == 23)
    d = abuse(reports=reports([22, 18], [22, 18, 22], [22, 14], [15], [21]))
    a = read(d)
    ok("the three most frequent, each once for a report, and how many more", a["values"]["categories"] == [["SSH", 3], ["Brute-Force", 2], ["Port Scan", 1]] and a["values"]["more"] == {"categories": 2}
       and dict(a["facts"])["Reported for"] == "SSH (3 reports), Brute-Force (2 reports), Port Scan (1 report) and 2 more", a)
    a = read(abuse(reports=[*reports([0, 24, -1, True, "22", 22.0, None, [22], {}], "22", None, {"22": 1}), "x", None, 5]))
    ok("only whole numbers of the table", a["state"] == "ok" and a["values"]["categories"] == [] and "Reported for" not in dict(a["facts"]), a)
    os.environ["ABUSEIPDB_API_KEY"] = MADE_KEY
    o = made(on=["abuseipdb"], attach=["abuseipdb"])
    was, wire.back = wire.back, lambda _url: (200, d)
    asked, _said = o.run("abuseipdb", {ONE: ONE}, "made-up")
    kept = {"the store": _text(o.store.kept), "the page's data": json.dumps([o.view(time.time()), o.hosts([ONE], time.time())]), "a report": json.dumps(o.frozen("abuseipdb", [ONE])),
            "the logs": json.dumps([o.ctx["logger"].said, o.ctx["audit"].said]) + _text(os.path.join(o.ctx["data_dir"], O.SENT))}
    for where, text in kept.items():
        ok(f"no comment, reporter or country of a report in {where}", asked == 1 and not any(x in text for x in (mark, "onerror", "987654321", "MADE-COUNTRY", "reporter\"")), text[:300])
    ok("...but the categories are", all("Brute-Force" in kept[x] for x in ("the store", "the page's data", "a report")))
    wire.back = was
    os.environ.pop("ABUSEIPDB_API_KEY")
    trick = abuse(isp=',"reports":[', reports=[{**reports([22])[0], "comment": mark * 40000}])
    a = read(trick)
    ok("a too large answer: the figures without the categories, and said", a["state"] == "ok" and a["values"]["reports"] == 31 and a["values"]["categories"] == [] and dict(a["facts"])["Reported for"].startswith("Not read") and mark not in json.dumps(a), a)
    ok("...also when it was cut on the way", read(json.dumps(trick).encode()[:O.MOST_BYTES + 5])["values"].get("score") == 100)
    a = read({"data": {"reports": trick["data"]["reports"], **{k: v for k, v in trick["data"].items() if k != "reports"}}})
    ok("...when its figures cannot be read either: not queried, with the reason", a["state"] == "failed" and a["said"].startswith("Not queried") and "too large" in a["said"] and mark not in json.dumps(a), a)


def never():
    print("3. never sent")
    now = time.time()

    def why(ip, prepare=lambda o: None, **k):
        o = made(**k)
        prepare(o)
        return o.refusals(now)(ip)
    ok("a stranger: may be asked about", why(ONE) == "", why(ONE))
    ok("not public", all(REAL_PUBLIC(ip) is False and bool(_with_public(lambda ip=ip: why(ip))) for ip in BAD_IPS))
    ok("this server's own", "own" in why("198.51.100.200"))
    ok("of our constituency by country", "constituency" in why(OURS))
    ok("…by its network", "constituency" in why(ONE, settings=Settings({"64500"})) and why(TWO, settings=Settings({"64500"})) == "")
    ok("…because it stands in our reports", "constituency" in why(ONE, lambda o: o.act.reports.add(ONE)))
    ok("network and country not known: refused, and said", "cannot be told" in why(THREE, lambda o: UNKNOWN.add(THREE)))
    UNKNOWN.clear()
    ok("an exception", "exception" in why(ONE, lambda o: o.ctx["memory"].ex.add(ONE)))
    ok("a scanner of Shadowserver, from its network or from memory", "Shadowserver" in _with_public(lambda: why(str(O.visitor_memory.SCANNERS_FROM[0][1]))) and "Shadowserver" in why(ONE, lambda o: o.ctx["memory"].by.update({ONE: {"spared": "a scanner of Shadowserver"}})))
    ok("somebody signed in from it 29 days ago", "signed in" in why(ONE, lambda o: o.ctx["audit"].rows.append({"event": "login", "ip": ONE, "t": now - 29 * O.DAY})))
    ok("…from the same IPv6 network", "signed in" in why(SIX, lambda o: o.ctx["audit"].rows.append({"event": "login", "ip": "2001:db8::1", "t": now - 60})))
    ok("…31 days ago, or a failed sign-in: no reason", why(ONE, lambda o: o.ctx["audit"].rows.extend([{"event": "login", "ip": ONE, "t": now - 31 * O.DAY}, {"event": "login_failed", "ip": ONE, "t": now}])) == "")
    ok("somebody signed in now", "signed in" in why(ONE, lambda o: o.ctx.update(sessions=types.SimpleNamespace(list=lambda: [{"ip": ONE}]))))
    ok("what cannot be read is refused: the exceptions, the sign-ins", "cannot be read" in why(ONE, lambda o: setattr(o.ctx["memory"], "bad", True)) and "cannot be read" in why(ONE, lambda o: setattr(o.ctx["audit"].rows, "unread", "x")))
    o = made(on=["internetdb"])
    o.ctx["memory"].ex.add(ONE)
    asked, said = o.run("internetdb", {ONE: ONE, TWO: TWO}, "made-up")
    ok("in a press such a host is left out and said, the other is asked", asked == 1 and "1 host not sent" in said and not any(ONE in x[1] for x in wire.sent), (said, wire.sent))


def switches():
    print("4. the switches")
    o = made()
    ok("at the start every source is off, for asking and for reports", not any(r["on"] or r["attach"] for r in o.view(T)["sources"]) and o.may_attach() == [])
    ok("…and nothing is asked", all("disabled" in refused(lambda k=k: o.run(k, {ONE: ONE}, "x")) for k in O.SOURCES) and o.round_() == 0 and not wire.sent)
    o = made(on=O.SOURCES, attach=O.SOURCES)
    ok("switched on without a key: still off", [k for k in O.SOURCES if o.on(k)] == ["internetdb"])
    os.environ["ABUSEIPDB_API_KEY"] = MADE_KEY
    ok("with its key: on; the key itself is never in the page's answer", o.on("abuseipdb") and MADE_KEY not in json.dumps(o.view(T)) and next(r for r in o.view(T)["sources"] if r["key"] == "abuseipdb")["has_key"])
    os.environ.pop("ABUSEIPDB_API_KEY")
    ok("in demo mode everything is off", not any(made(on=O.SOURCES, demo=True).on(k) for k in O.SOURCES))
    with open(o.store.settings, "w", encoding="utf-8") as f:
        f.write("{")
    was = O.offline_networks.status
    try:
        for name, on, entries, settings, words, link in (("the lists off", False, 0, Settings(), "location data is off", "/settings#cardLocation"), ("the lists off, AS numbers set", False, 0, Settings({"64500"}), "location data is off", "/settings#cardLocation"),
                                                         ("the lists not loaded yet", True, 0, Settings(), "not loaded yet", "/settings#cardLocation"), ("no AS numbers or ranges set", True, 5, Settings(), "whole country", "/settings#cardScope")):
            O.offline_networks.status = lambda on=on, entries=entries: {"on": on, "entries": entries}
            v = made(settings=settings).view(T)
            ok(f"{name}: said on the page while every source is still off, with the setting's place", words in v["constituency"]["said"] and v["constituency"]["link"] == link and not v["problem"] and not any(r["on"] for r in v["sources"]), v["constituency"])
        ok("all set: nothing to say", made(settings=Settings({"64500"})).view(T)["constituency"]["said"] == "")
    finally:
        O.offline_networks.status = was
    ok("damaged switches: everything off, and said", not o.on("internetdb") and "damaged" in o.view(T)["problem"])


def limits():
    print("5. the day's limits")
    ok("the limits: 100, 500, 7 and 500; by itself 70 and none", [(s.cap, s.alone) for s in O.SOURCES.values()] == [(100, 70), (500, 0), (7, 0), (500, 0)])
    o = made(on=["internetdb"])
    order = []
    was, O.connector_net.request = O.connector_net.request, lambda *a, **k: order.append(o.store.read(time.time())["used"]["internetdb"]["all"]) or was(*a, **k)
    o.run("internetdb", {ONE: ONE}, "made-up")
    O.connector_net.request = was
    ok("counted before it is sent", order == [1], order)
    n = len(wire.sent)
    asked, said = o.run("internetdb", {ONE: ONE}, "made-up")
    ok("a second press within 24 hours: the kept answer, nothing sent", asked == 0 and len(wire.sent) == n and "kept from before" in said, said)
    got = o.hosts([ONE], time.time())[0]["answers"]["internetdb"]
    ok("…shown with its time and who asked", abs(got["at"] - time.time()) < 60 and got["by"] and got["note"] == O.EXPOSED)
    ok("after 24 hours it is gone, also from the file", o.hosts([ONE], time.time() + O.KEEP + 5)[0]["answers"] == {} and (o.store.tidy(time.time() + O.KEEP + 5), "internetdb " not in _text(o.store.kept))[1])
    o = made(on=["internetdb"])
    got = [o.store.take("internetdb", True, T) for _ in range(71)]
    ok("by itself: 70, then no more", got == [True] * 70 + [False])
    got = [o.store.take("internetdb", False, T) for _ in range(31)]
    ok("…and 30 are left for a person", got == [True] * 30 + [False] and o.left(o.store.read(T), "internetdb") == 0)
    ok("tomorrow it starts again; a clock set back does not", o.store.read(T + O.DAY)["used"] == {} and o.store.read(T - O.DAY)["used"]["internetdb"]["all"] == 100)
    ok("the limit reached: said, nothing sent", "limit is reached" in o.run("internetdb", {ONE: ONE}, "x")[1] and not wire.sent)
    with open(o.store.kept, "w", encoding="utf-8") as f:
        f.write("not JSON")
    try:
        o.run("internetdb", {ONE: ONE}, "x")
        ok("a damaged count: nothing is asked", False)
    except O.Damaged:
        ok("a damaged count: nothing is asked", not wire.sent)
    ok("…said on the page", O.DAMAGED in o.view(time.time())["problem"])
    os.utime(o.store.kept, (T - 2 * O.DAY, T - 2 * O.DAY))
    ok("…and the next day starts anew", o.run("internetdb", {ONE: ONE}, "x")[0] == 1)
    ok("the files are the owner's alone", all(os.stat(p).st_mode & 0o077 == 0 for p in (o.store.kept, o.store.settings)))


def alone():
    print("6. by itself")
    set_ = Settings({"64502"})                                   # AS numbers set, none of them of a host here
    o = made(stories=[story("a", [ONE], "guess"), story("b", [TWO, OURS], "family")], on=["internetdb", "abuseipdb"], settings=Settings({"64500"}))
    ok("a story with a file scan: its hosts, but no constituent; none of failed sign-ins only", o.round_() == 1 and [x[1].rsplit("/", 1)[1] for x in wire.sent] == [TWO], wire.sent)
    ok("one audit entry for each question, by nobody, with the reference and no address", [e for e, _k in o.ctx["audit"].said] == ["outside_asked_alone"] and "H-MADEUP" in str(o.ctx["audit"].said) and TWO not in str(o.ctx["audit"].said), o.ctx["audit"].said)
    ok("…and a line in Data sent out, without an address", '"asked"' in _text(os.path.join(o.ctx["data_dir"], O.SENT)) and TWO not in _text(os.path.join(o.ctx["data_dir"], O.SENT)))
    ok("the next round asks nothing twice", o.round_() == 0 and len(wire.sent) == 1)
    ok("a decoy is reason enough", made(stories=[story("a", [ONE], "decoy")], on=["internetdb"], settings=set_).round_() == 1)
    o = made(stories=[story("a", [ONE], "guess")], on=["internetdb"], settings=set_)
    o.act.seen.by[ONE].append((T, ONE, "GET", "/.env", 302))
    ok("a file of another system asked for: reason enough", o.round_() == 1)
    o = made(stories=[story("a", [ONE], "decoy")], settings=set_)
    ok("switched off: nothing", o.round_() == 0 and not wire.sent)
    o = made(hosts=[ONE, TWO, THREE], stories=[story("a", [ONE, TWO, THREE], "decoy")], on=["internetdb"], settings=set_)
    was, wire.back = wire.back, lambda _url: (429, {})
    ok("a refusal ends it at once", o.round_() == 1 and len(wire.sent) == 1)
    wire.back = was
    ok("…for the day, and the page says so", o.round_() == 0 and "429" in o.view(time.time())["sources"][0]["stopped"])
    many = [f"192.0.2.{n}" for n in range(1, 41)]
    o = made(hosts=many, stories=[story("a", many, "decoy")], on=["internetdb"], settings=set_)
    ok("a round has its most", o.round_() == O.ROUND and len(wire.sent) == O.ROUND)
    for _ in range(80):
        if not o.store.take("internetdb", True, clock.time()):
            break
    lines = _text(os.path.join(o.ctx["data_dir"], O.SENT)).count("\n")
    ok("its limit reached: nothing sent, and no line in Data sent out that says so", (clock.wait(O.RUN), o.round_())[1] == 0 and len(wire.sent) == O.ROUND and _text(os.path.join(o.ctx["data_dir"], O.SENT)).count("\n") == lines == O.ROUND, lines)
    workers(many, set_)
    o = made(stories=[story("a", [ONE], "decoy")], on=["internetdb"])
    row = o.view(time.time())["sources"][0]
    ok("no AS numbers or ranges set: nothing by itself, and the page says why", o.round_() == 0 and not wire.sent and row["not_alone"] == O.NOT_ALONE and "not asked by itself" in row["not_alone"], row)
    ok("...a person's press is possible, with the sentence of what that rests on", o.run("internetdb", {ONE: ONE}, "x")[0] == 1 and all(r["estimate"] == O.ESTIMATE for r in o.view(time.time())["sources"])
       and "rests on the country estimate" in O.ESTIMATE and "places abroad could be sent" in O.ESTIMATE and O.ESTIMATE in o.view(time.time())["constituency"]["said"])
    row = made(on=["internetdb"], settings=set_).view(time.time())["sources"][0]
    ok("...with them set: neither sentence", row["not_alone"] == row["estimate"] == "", row)
    o = made(hosts=many, stories=[story("a", many, "decoy")], on=["internetdb"], settings=Settings({"64502"}))
    was, wire.back = wire.back, lambda url: (setattr(o.ctx["settings"], "restricted", False), was(url))[1]
    ok("...taken away during a round: it ends", o.round_() == 1 and len(wire.sent) == 1)
    wire.back = was
    o = made(stories=[story("a", [ONE], "decoy")], on=["internetdb"], settings=set_)
    o.view(time.time()), o.hosts([ONE], time.time())
    ok("looking at the page asks nothing", not wire.sent)


def workers(many, settings):
    """Every worker process has a round of its own; they share the file and its lock and nothing else."""
    one = made(hosts=many, stories=[story("a", many, "decoy")], on=["internetdb"], settings=settings)
    two = O.Outside(one.ctx, own_names=one.own_names, wait=clock.wait)
    times, was = [], wire.back

    def back(url):
        times.append(clock.time())
        if len(times) == 1:                                      # the other worker's round begins while the first one's question is on its way
            two.round_()
        return was(url)
    wire.back = back
    try:
        one.round_()
    finally:
        wire.back = was
    asked = [x[1] for x in wire.sent]
    ok("two workers' rounds at once: no host twice", len(asked) == len(set(asked)) == O.ROUND, asked)
    ok("...and the time between two questions holds across them", len(times) == O.ROUND and all(b - a >= O.APART - 0.5 for a, b in zip(times, times[1:])), times)
    stores, got, gate = [O.Store(made().ctx["data_dir"])], [], threading.Barrier(4)
    stores += [O.Store(os.path.dirname(stores[0].kept)) for _ in range(3)]

    def go(n):
        gate.wait()
        got.append(stores[n].turn("internetdb", many[n], T))
    threads = [threading.Thread(target=go, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ok("four at the same moment: one asks, three wait", sorted(got) == [0, O.APART, O.APART, O.APART], got)
    with stores[0].lock:
        free = stores[1].lock.acquire(timeout=0)
        if free:
            stores[1].lock.release()
        ok("the place is taken under the lock of the day's count, held against another process", not free)
    midnight = (int(T // O.DAY) + 1) * O.DAY
    s = O.Store(made().ctx["data_dir"])
    ok("over midnight too", s.turn("internetdb", ONE, midnight - 1) == 0 and s.turn("internetdb", TWO, midnight + 1) == O.APART - 2)
    ok("a clock set back does not hold it up", s.turn("internetdb", TWO, midnight - 100) == 0)


def press():
    print("7. a person's press")
    many = [f"192.0.2.{n}" for n in range(1, 41)]
    o = made(hosts=[*many, TWO, SIX], stories=[story("a", many, "guess")], on=["internetdb", "greynoise"])
    ok("one host needs no story", o.chosen([TWO], None) == {TWO: TWO})
    ok("an IPv6 host: the last full address seen", o.chosen([SIX_HOST], None) == {SIX_HOST: SIX})
    ok("25 of one story", len(o.chosen(many[:25], "a")) == 25)
    for name, hosts, ident in (("26", many[:26], "a"), ("none", [], "a"), ("of two stories", [ONE, TWO], "a"), ("without a story", many[:2], None), ("of a story that is not there", many[:2], "b"), ("not in the log", [THREE], None)):
        ok(f"{name}: refused", bool(refused(lambda hosts=hosts, ident=ident: o.chosen(hosts, ident))))
    was, wire.back = wire.back, lambda _url: (429, {})
    asked, said = o.run("internetdb", {h: h for h in many[:5]}, "made-up")
    wire.back = was
    ok("a refusal ends the press; the rest is said to be not asked", asked == 1 and len(wire.sent) == 1 and "The rest was not asked" in said, said)
    told = [json.loads(x)["objects"] for x in _text(os.path.join(o.ctx["data_dir"], O.SENT)).splitlines()]
    ok("…and Data sent out names the one address that was sent, not the five of the press", sum(told) == len(wire.sent) == 1, told)
    ok("…that host may be asked again by a person", o.run("internetdb", {many[0]: many[0]}, "made-up")[0] == 1)
    o.busy.acquire()
    ok("one run at a time", "running" in refused(lambda: o.run("internetdb", {TWO: TWO}, "x")))
    o.busy.release()

    def broken(*_a, **_k):
        raise ValueError(f"Invalid header value {MADE_KEY} {TWO}")
    was, O.connector_net.request = O.connector_net.request, broken
    o.run("internetdb", {TWO: TWO}, "x")
    O.connector_net.request = was
    ok("a failed connection: said, and neither key nor address in the words", o.hosts([TWO], time.time())[0]["answers"]["internetdb"]["said"] == "The source could not be reached.")
    os.environ["GREYNOISE_API_KEY"] = MADE_KEY
    n = len(wire.sent)
    ok("GreyNoise knows IPv4 only: an IPv6 host is not sent, and that is said", "IPv4 only" in o.run("greynoise", {SIX_HOST: SIX}, "x")[1] and len(wire.sent) == n)
    ok("...nothing is counted against the day's limit", o.left(o.store.read(time.time()), "greynoise") == 7)
    ok("...the page knows it before a press", [r["key"] for r in o.view(time.time())["sources"] if r["ipv4_only"]] == ["greynoise"])
    o.store.switch("greynoise", "attach", True, "Person 1", T)
    ok("...and a report says it", o.frozen("greynoise", [SIX_HOST], by="x")[0]["said"] == "Not queried: IPv4 only." and len(wire.sent) == n)
    was, wire.back = wire.back, lambda _url: (404, {})
    o = made(hosts=[TWO], on=["internetdb"])
    o.run("internetdb", {TWO: TWO}, "x")
    wire.back = was
    ok("a 404 of InternetDB is kept as no answer for 24 hours: a second press sends nothing", o.hosts([TWO], time.time())[0]["answers"]["internetdb"]["state"] == "no answer" and o.run("internetdb", {TWO: TWO}, "x")[0] == 0 and len(wire.sent) == 1)
    ok("...and does not stop the source", o.view(time.time())["sources"][0]["stopped"] == "")
    os.environ.pop("GREYNOISE_API_KEY")


def report():
    print("8. a report")
    was = O.offline_networks.of
    named = {"AS64500 Example Net": "Example Net (AS64500)", "AS64500": "AS64500", "Example Net": "Example Net", "": ""}
    got = {}
    for net in named:
        O.offline_networks.of = lambda _ip, net=net: (net, "")
        got[net] = O.organisation(ONE)
    O.offline_networks.of = was
    ok("a network is the organisation with its AS number; a text without a number stays as it is", got == named, got)
    os.environ["ABUSEIPDB_API_KEY"] = MADE_KEY
    o = made(hosts=[ONE, TWO, OURS], on=O.SOURCES)
    for k in O.SOURCES:
        o.store.put(k, ONE, {"state": "ok", "said": "kept", "facts": [["Reports", "31"]], "values": {}, "more": {}, "at": int(time.time()), "by": "x"}, None, time.time())
        got = o.frozen(k, [ONE, TWO], by="made-up")
        ok(f"{k}: second switch off: nothing sent, nothing kept given", all(e["state"] == "not enabled" and not e["facts"] and e["at"] is None for e in got) and not wire.sent, got)
    ok("no question at the creation either", o.may_attach() == [])
    o.store.switch("abuseipdb", "attach", True, "Person 1", T)
    ok("switched on: the question for this source and no other", [x["key"] for x in o.may_attach()] == ["abuseipdb"])
    got = o.frozen("abuseipdb", [ONE, TWO, OURS])
    ok("without an administrator only what is kept", [e["state"] for e in got] == ["ok", "not queried", "refused"] and not wire.sent, got)
    got = o.frozen("abuseipdb", [TWO, OURS], by="made-up")
    ok("an administrator: asked and frozen, a constituent never", [e["state"] for e in got] == ["ok", "refused"] and len(wire.sent) == 1 and not any(OURS in x[1] for x in wire.sent), got)
    ok("named fields, source, moment and the sentence beside it", set(got[0]) == {"ip", "source", "state", "said", "at", "facts", "cves", "ports", "software", "matches", "matches_said", "note"} and got[0]["source"] == "AbuseIPDB" and got[0]["at"] and got[0]["note"] == O.THIRD)
    for _ in range(600):
        o.store.take("abuseipdb", False, time.time())
    o.act.seen.by[THREE] = [(T, THREE, "GET", "/", 200)]
    got = o.frozen("abuseipdb", [THREE], by="made-up")
    ok("the day's limit reached: not queried", got[0]["state"] == "not queried" and "limit" in got[0]["said"], got)
    o.store.switch("abuseipdb", "on", False, "Person 1", T)
    ok("the source itself off: nothing of it, kept or not", o.frozen("abuseipdb", [ONE], by="x")[0]["state"] == "not enabled")
    os.environ.pop("ABUSEIPDB_API_KEY")


def routes(tmp):
    print("9. the routes")
    ok("features.py installs it", "outside" in A.FEATURES)
    ok("the auditor's paths let the one through that only reads", auth.path_in("/api/activity/outside", auth.AUDIT_PATHS) and not auth.path_in("/api/admin/activity/outside/ask", auth.AUDIT_PATHS))
    if "outside" not in A.FEATURES:                              # not joined yet (the rows above are red): the rest is checked all the same
        A.FEATURES["outside"] = O.install(A.app, {**{k: A.AUTH[k] for k in ("audit", "csrf_ok", "has_perm", "fresh", "sessions")}, "refused": A.FEATURES["visitors"]["refused"], "activity": Act([ONE, TWO]),
                                                  "memory": Memory(), "settings": Settings(), "host_ref": A.host_refs.mark, "public_demo": lambda: A.PUBLIC_DEMO,
                                                  "data_dir": tmp, "logger": A.app.logger, "serving": False})
    if not auth.path_in("/api/activity/outside", auth.AUDIT_PATHS):
        auth.AUDIT_PATHS += ("/api/activity/",)
    o = A.FEATURES["outside"]["outside"]
    fresh = made(hosts=[ONE, TWO], stories=[story("a", [ONE, TWO], "decoy")])
    o.act, o.store, o.own_names, o.own = fresh.act, fresh.store, fresh.own_names, (None, frozenset())
    o.ctx.update(memory=Memory(), settings=Settings(), sessions=None, cves=None, data_dir=fresh.ctx["data_dir"])
    roles, agent = lg_inproc.builtin_roles(auth), "lg-check-outside"
    cl = lg_inproc.accounts(A, auth, tmp, f"lg-test-{random.randint(100000, 999999)}", agent, roles)
    logged = []
    A.AUTH["audit"].add = lambda ev, **k: logged.append((ev, k))
    A.AUTH["audit"].records = lambda *a, **k: Rows()
    look, ask, switch = "/api/activity/outside", "/api/admin/activity/outside/ask", "/api/admin/activity/outside/switch"

    def post(who, url, body, token=True, **more):
        logged.clear()
        r = cl[who][0].post(url, base_url="https://localhost", headers={"User-Agent": agent, **({"X-CSRF-Token": cl[who][1]} if token and cl[who][1] else {})}, **(more or {"json": body}))
        return r.status_code, r.get_data(as_text=True)
    on = {"source": "internetdb", "what": "on", "to": True}
    stepup.harness_off(False)                                    # the fresh check on, as in the service
    for name, body in (("a source", on), ("attaching", {**on, "what": "attach", "agreed": True}), ("a switch that does not exist", {**on, "source": "geolite", "what": "attach"})):
        s, text = post("admin", switch, body)
        ok(f"{name}: the administrator is asked first to confirm it is them, nothing changed", s == 403 and json.loads(text).get("kind") == "settings" and [e for e, _k in logged] == ["stepup_asked"] and o.store.switches() == ({}, True), (s, text[:200], logged))
    stepup.harness_off()                                         # the gate itself: check_stepup.py
    for role in [*roles, "signed out"]:
        no = (302, 401, 403) if role == "signed out" else (403,)
        s, text = post(role, look, {})
        ok(f"{role}: the page's data: {'shown' if role in ('admin', 'auditor') else 'refused'}", s == 200 and json.loads(text)["may_change"] is (role == "admin") if role in ("admin", "auditor") else s in no, (s, text[:200]))
        if role != "admin":
            for name, url, body in (("a query", ask, {"source": "internetdb", "ips": [ONE]}), ("a switch", switch, on)):
                s, text = post(role, url, body)
                ok(f"{role}: {name}: refused, nothing sent or written, no address in it", s in no and not wire.sent and not logged and not o.on("internetdb") and ONE not in text, s)
        if role not in ("admin", "auditor"):
            s, text = post(role, look, {"ips": [ONE]})
            ok(f"{role}: a host's answers: refused, no address in the refusal", s in no and ONE not in text and not logged, (s, text[:200]))
    ok("without the page's token, not as JSON, in demo mode: refused", post("admin", switch, on, token=False)[0] == 403 and post("admin", switch, None, data="source=internetdb")[0] in (403, 415) and post("admin", switch + "?demo=1", on)[0] == 403
       and post("admin", look + "?demo=1", {})[0] == 403 and not o.on("internetdb"))
    ok("an address in the page's address is no way in", cl["admin"][0].get(f"{look}?ips={ONE}", base_url="https://localhost", headers={"User-Agent": agent}).status_code in (404, 405))
    ok("a keyed source without its key: refused", post("admin", switch, {**on, "source": "abuseipdb"})[0] == 400)
    ok("attaching without the confirmed agreement: refused", post("admin", switch, {**on, "what": "attach"})[0] == 400 and not logged)
    s, text = post("admin", switch, {**on, "what": "attach", "agreed": True})
    ok("…with it: on, and audited", s == 200 and [e for e, _k in logged] == ["outside_source_changed"] and "agreement confirmed" in str(logged), (s, text[:200], logged))
    s, text = post("admin", switch, {"source": "geolite", "what": "attach", "to": True, "agreed": True})
    ok("attaching GeoLite's answers: no such switch", s == 400 and "never attached" in text and not logged, (s, text[:200]))
    s, text = post("admin", switch, on)
    ok("a source enabled: audited", s == 200 and o.on("internetdb") and "enabled" in str(logged), (s, text[:200]))
    s, text = post("admin", ask, {"source": "internetdb", "ips": [ONE, TWO], "story": "a"})
    ok("a query of two hosts of one story: answered", s == 200 and json.loads(text)["sent"] == 2 and len(wire.sent) == 2, (s, text[:300]))
    ok("one audit entry for each, by reference, no address", [e for e, _k in logged] == ["outside_asked"] * 2 and A.host_refs.mark(ONE) in str(logged) and ONE not in str(logged) and TWO not in str(logged), logged)
    for bad in ({}, {"source": "https://example.org/", "ips": [ONE]}, {"source": ["internetdb"], "ips": [ONE]}, {"source": "internetdb", "ips": ONE}, {"source": "internetdb", "ips": ["made up"]}, {"source": "internetdb", "ips": [5]}, {"source": "internetdb", "ips": [ONE] * 60}):
        ok(f"a wrong request: refused {str(bad)[:60]}", post("admin", ask, bad)[0] == 400 and len(wire.sent) == 2)
    s, text = post("auditor", look, {"ips": [ONE]})
    h = json.loads(text)["hosts"][0]
    ok("the auditor reads the answer, without a link; the look is audited by reference", s == 200 and h["answers"].get("internetdb", {}).get("state") == "ok" and h["link"] == "" and [e for e, _k in logged] == ["outside_viewed"] and ONE not in str(logged), (h, logged))
    ok("…once an hour, not at each refresh", post("auditor", look, {"ips": [ONE]})[0] == 200 and not logged)
    s, text = post("admin", look, {"ips": [ONE]})
    ok("an administrator without a GreyNoise key: the link to its page, audited", json.loads(text)["hosts"][0]["link"] == f"https://viz.greynoise.io/ip/{ONE}" and "link to GreyNoise" in str(logged) and len(wire.sent) == 2, (text[:200], logged))
    o.ctx["memory"].ex.add(ONE)
    ok("…never for a host whose address is never sent", json.loads(post("admin", look, {"ips": [ONE]})[1])["hosts"][0]["link"] == "")


def apart():
    print("10. apart from everything that decides")
    may, importers = {"features.py", "key_box.py", "outside_sources.py", "visitor_report.py", "visitor_reports.py", "visitor_report_pdf.py"}, set()
    for name in sorted(os.listdir(os.path.dirname(O.__file__))):
        if name.endswith(".py"):
            with open(os.path.join(os.path.dirname(O.__file__), name), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                if (isinstance(n, ast.Import) and any(a.name == "outside_sources" for a in n.names)) or (isinstance(n, ast.ImportFrom) and n.module == "outside_sources"):
                    importers.add(name)
    ok("only the join, the keys and the reports import it: no score, lock or alert does", importers <= may, importers)
    with open(os.path.join(os.path.dirname(O.__file__), "manage", "backup.sh"), encoding="utf-8") as f:
        ok("the answers are in no backup", "data/outside_sources.json*" in f.read())
    ok("each of its audit entries has a name on the Audit portal", all(e in audit_portal.LABEL for e in ("outside_asked", "outside_asked_alone", "outside_viewed", "outside_source_changed")))


def sourced(name, line, known):
    """Whether a line of VERSIONS has its source: the report's definition holds the words, and they name maker and product."""
    if len(line) != 4 or line[2] != "definition" or not line[3]:
        return False
    return line[3] in known.get(line[0], {}).get("def", "") and all(w.split("_")[0] in line[3].lower() for w in name)


def matches(folder):
    print("11. the reports a host may also appear in")
    file, real = os.path.join(folder, "port_reports.json"), O.reference_data.path

    def table(text):
        with open(file, "w", encoding="utf-8") as f:
            f.write(text if isinstance(text, str) else json.dumps(text))
    good = {"sign": "port only, a weak sign", "ports": [{"port": 3389, "report": "scan_rdp"}, {"port": 143, "report": "scan_imap"}, {"port": 993, "report": "scan_imap"}]}
    mail, words = "cpe:/a:microsoft:exchange_server:15.2", {"title": "CVE-2021-26855", "description": "A flaw was found in Microsoft Exchange Server."}
    cards = types.SimpleNamespace(card=lambda _c, fetch: words, cards=lambda *a, **k: {})

    def got(d, status=200):
        """(as the page gets it, as a report gets it) of one answer of InternetDB."""
        o = made(on=["internetdb"], attach=["internetdb"])
        o.ctx["cves"] = cards
        was, wire.back = wire.back, lambda _url: (status, d)
        o.run("internetdb", {ONE: ONE}, "made-up")
        wire.back = was
        return o.hosts([ONE], time.time())[0]["answers"]["internetdb"], o.frozen("internetdb", [ONE])[0]
    O.reference_data.path = lambda _base, name: file if name == "port_reports.json" else real(_base, name)
    try:
        table(good)
        a, frozen = got(shodan(ports=[3389, 65000], cpes=[], vulns=[]))
        rdp = O.services.report_info("scan_rdp")
        ok("by port: title, severity, why, page and the weak sign; an unknown port gives nothing", a["matches"] == [{"title": rdp["title"], "severity": rdp["severity"], "why": "port 3389", "by": "port",
           "sign": "port only, a weak sign", "url": rdp["url"]}] and rdp["url"].startswith("https://www.shadowserver.org/"), a["matches"])
        ok("the words: may also appear in, never that Shadowserver reported it", "may also appear in" in a["matches_said"] and "does not say that Shadowserver reported it" in a["matches_said"])
        ok("a report to another team gets the same from the same function", (frozen["matches"], frozen["matches_said"]) == (a["matches"], a["matches_said"]), frozen)
        table({**good, "ports": [{"port": 123, "report": "scan_ntp"}, {"port": 123, "report": "scan_ntpmonitor"}]})
        ok("one port in two reports: both", [(m["title"], m["why"]) for m in got(shodan(ports=[123], cpes=[], vulns=[]))[0]["matches"]] == [("NTP Version Report", "port 123"), ("NTP Monitor Report", "port 123")])
        table(good)
        ok("two ports of one report: one entry", [m["why"] for m in got(shodan(ports=[143, 993], cpes=[], vulns=[]))[0]["matches"]] == ["port 143, port 993"])
        with open(real(os.path.dirname(O.__file__), "service_reports.json"), encoding="utf-8") as f:
            known = json.load(f)["reports"]
        good_row = ("scan_exchange", "exchange server", "definition", "Microsoft Exchange mail servers")
        for name, line in O.VERSIONS.items():
            ok(f"software: {' '.join(name)}: a source names it", sourced(name, line, known), line)
        ok("software: the report's definition itself names Microsoft Exchange", "microsoft exchange" in known["scan_exchange"]["def"].lower() and O.VERSIONS[("microsoft", "exchange_server")][0] == "scan_exchange", known["scan_exchange"])
        ok("...the check passes a right line", sourced(("microsoft", "exchange_server"), good_row, known))
        for label, name, line in (("no source", ("microsoft", "exchange_server"), good_row[:2]), ("an empty source", ("microsoft", "exchange_server"), (*good_row[:2], "", "")), ("another kind of source", ("microsoft", "exchange_server"), (*good_row[:2], "usual", good_row[3])),
                                  ("words the definition does not hold", ("microsoft", "exchange_server"), (*good_row[:3], "Microsoft Exchange Server 2019")), ("words that do not name the product", ("microsoft", "exchange_server"), (*good_row[:3], "mail servers")),
                                  ("a report whose definition does not name it", ("apache", "http_server"), ("scan_http_vulnerable", "apache http server", "definition", "Web services")), ("a report nobody knows", ("microsoft", "exchange_server"), ("scan_made_up", *good_row[1:]))):
            ok(f"...and refuses {label}", not sourced(name, line, known))
        a, frozen = got(shodan(ports=[65000], cpes=[mail]))
        ok("by version: the report, and that it is one", [(m["title"], m["why"], m["by"]) for m in a["matches"]] == [("Vulnerable Exchange Server Report", "software version", "version")] and frozen["matches"] == a["matches"], a["matches"])
        ok("...the longer CPE form too", [m["by"] for m in got(shodan(ports=[], cpes=["cpe:2.3:a:microsoft:exchange_server:15.2:*:*:*:*:*:*:*"]))[0]["matches"]] == ["version"])
        for name, d in (("no version in it", shodan(ports=[], cpes=["cpe:/a:microsoft:exchange_server"])), ("no known vulnerability", shodan(ports=[], cpes=[mail], vulns=[])), ("other software", shodan(ports=[], cpes=["cpe:/a:example:server:2.4"])), ("software without a source for its report", shodan(ports=[], cpes=["cpe:/a:apache:http_server:2.4.49"])),
                        ("no CPE at all", shodan(ports=[], cpes=["", ":", "x"])), ("only an unknown port", shodan(ports=[65000], cpes=[]))):
            a = got(d)[0]
            ok(f"{name}: no match and no sentence", a["matches"] == [] and a["matches_said"] == "", a["matches"])
        lines, O.VERSIONS = O.VERSIONS, {}
        a = got(shodan(ports=[3389], cpes=[mail]))[0]
        O.VERSIONS = lines
        ok("no line left in the table of software: nothing by version, the ports as before", [m["by"] for m in a["matches"]] == ["port"], a["matches"])
        words["description"] = "A flaw in another product."
        ok("a vulnerability that is, by our record, of another product: no match by version", got(shodan(ports=[], cpes=[mail]))[0]["matches"] == [])
        for status in (404, 500):
            a, frozen = got(shodan(ports=[3389]), status)
            ok(f"status {status}: no match, no sentence", a["state"] != "ok" and a["matches"] == frozen["matches"] == [] and a["matches_said"] == frozen["matches_said"] == "", a)
        for name, text in (("no JSON", "{"), ("a list", []), ("no ports", {"sign": "x"}), ("empty", {**good, "ports": []}), ("a port as text", {**good, "ports": [{"port": "3389", "report": "scan_rdp"}]}),
                           ("a report nobody knows", {**good, "ports": [{"port": 3389, "report": "scan_made_up"}]}), ("missing", None)):
            if text is None:
                os.remove(file)
            else:
                table(text)
            a, frozen = got(shodan(ports=[3389]))
            ok(f"the table is broken ({name}): the part is left out and says so, the rest of the answer stays", a["matches"] == [] and a["matches_said"] == frozen["matches_said"] == O.NO_TABLE and a["values"]["ports"] == [3389], a)
    finally:
        O.reference_data.path = real


def place():
    print("12. the region")
    s, was = O.SOURCES["geolite"], (O.country_name, wire.back)
    O.country_name = lambda code: {"XX": "Exampleland", "GH": "Ghana"}.get(code, "")
    unread = re.compile(r"PLANTED|12\.34|65\.43|Basic |" + MADE_LICENCE)

    def read(d):
        return O.answer(s, 200, json.dumps(d).encode())
    a = read(city())
    ok("read: country, code and name of the first subdivision, how exact; no town, postal code, position or anything else",
       a["values"] == {"iso": "XX", "code": "NP", "region": "Northern", "within_km": 50, "more": {}} and a["facts"] == [] and not unread.search(json.dumps(a)), a)
    ok("its words, which the list of queries shows, name no region", a["said"] == "A region was named" and read(city(subdivisions=[]))["said"] == "Region not given")
    ok("no accuracy given, or no number: none", all(read(city(location=x))["values"]["within_km"] is None for x in ({}, None, {"accuracy_radius": "50"}, {"accuracy_radius": -1}, {"accuracy_radius": True})))
    for name, d in (("no country", city(country={})), ("a country that is no code", city(iso="Exampleland")), ("another form", {"country": ["XX"]}), ("empty", {})):
        ok(f"{name}: could not be read", read(d)["state"] == "failed", read(d))
    for name, subs in (("no list", {"0": "x"}), ("an empty one", []), ("no names", [{"iso_code": "NP"}]), ("names of another form", [{"names": ["x"]}]), ("a number", [{"names": {"en": 5}}]), ("text", ["x"])):
        ok(f"subdivisions, {name}: no region, no error", read(city(subdivisions=subs))["values"]["region"] == "")
    ok("a name with marks, a sign that turns the writing direction, or too long: not taken", all(read(city(region=x))["values"]["region"] == "" for x in (HOSTILE, "North\u202eern", "North\x1bern", "x" * 81, "x" * 5000, "a\nb")))
    ok("letters of every script stay as they are, for the map's names", all(read(city(region=x))["values"]["region"] == x for x in ("\u00cele-de-Made-up", "Pa\u00eds d'Example (North)", "\u5317\u90e8")))
    for status, state, words in ((404, "no answer", "404"), (400, "no answer", "does not take this address"), (401, "failed", "did not accept"), (402, "failed", "limit for the day"), (429, "failed", "wait"), (500, "failed", "500")):
        a = O.answer(s, status, b'{"error": "PLANTED"}')
        ok(f"status {status}: said in our own words", a["state"] == state and words in a["said"] and "PLANTED" not in a["said"], a)

    file, on_map = Regions, Regions().on_map
    north, south, none = read(city())["values"], read(city(region="Southern"))["values"], read(city(subdivisions=[]))["values"]
    abroad, unmapped = read(city(iso="GH"))["values"], read(city(region="Nowhere"))["values"]
    for label, country, f, online, name, by in (
            ("both, the same region", "Exampleland", file("Northern"), north, "Northern Region", ("file", "online")), ("both, two regions", "Exampleland", file("Southern"), north, "", ()),
            ("the file alone", "Exampleland", file("Southern"), None, "Southern Region", ("file",)), ("GeoLite alone", "Exampleland", None, south, "Southern Region", ("online",)),
            ("GeoLite alone, no file on the server", "Exampleland", file(why="no file"), north, "Northern Region", ("online",)), ("the file names none", "Exampleland", file(why="no region named"), north, "Northern Region", ("online",)),
            ("GeoLite names none", "Exampleland", file("Northern"), none, "Northern Region", ("file",)), ("neither names one", "Exampleland", file(why="no region named"), none, "", ()), ("no source at all", "Exampleland", None, None, "", ()),
            ("the file names another country", "Exampleland", file(why="another country"), north, "", ()), ("GeoLite names another country", "Exampleland", file("Northern"), abroad, "", ()),
            ("GeoLite names another country and no region", "Exampleland", file("Northern"), {**none, "iso": "GH"}, "", ()), ("a region that is not on the map, by the file", "Exampleland", file(why="not on the map"), north, "", ()),
            ("...by GeoLite", "Exampleland", file("Northern"), unmapped, "", ()), ("the country list knows no country", "", file("Northern"), north, "", ())):
        got = O.one_region(country, f and f.of(ONE), online, on_map)
        ok(f"{label}: {name or 'region not known'}", (got.name, got.by) == (name, by) and bool(got.why) is not bool(name), got)
    os.environ["GEOLITE_ACCOUNT_ID"], os.environ["GEOLITE_LICENSE_KEY"] = MADE_ACCOUNT, MADE_LICENCE
    try:
        o = made(stories=[story("a", [ONE, TWO], "decoy")], on=["geolite"], attach=["geolite"], settings=Settings({"64502"}))
        o.ctx["regions"] = Regions("Northern")
        o.view(time.time()), o.hosts([ONE], time.time()), o.locator()(ONE), o.locator(report=True)(ONE), o.frozen("geolite", [ONE], by="made-up"), o.round_()
        ok("asked by a press only: not by a page, a region, a report or by itself", not wire.sent and s.alone == 0)
        ok("a press of two hosts of one story", o.run("geolite", o.chosen([ONE, TWO], "a"), "made-up")[0] == 2 and [x[1] for x in wire.sent] == [f"https://geolite.info/geoip/v2.1/city/{ip}" for ip in (ONE, TWO)])
        a = o.hosts([ONE], time.time())[0]["answers"]["geolite"]
        ok("both agree: the region, each source with its date, how exact, MaxMind's credit and that it is an estimate", a["said"] == "Northern Region" and [f[0].split(" of ")[0] for f in a["facts"]] == ["Made-up File", "MaxMind GeoLite", "Accuracy, by MaxMind"]
           and a["facts"][2][1] == "within about 50 km" and O.MAXMIND in a["note"] and "estimates" in a["note"], a)
        kept = [_text(o.store.kept), json.dumps(o.view(time.time())), json.dumps(a), str(o.ctx["audit"].said), str(o.ctx["logger"].said), _text(os.path.join(o.ctx["data_dir"], O.SENT))]
        ok("no town, postal code or position in the file, the page, the log or the audit log; no key either", not any(unread.search(x) for x in kept))
        r, f = o.locator(report=True)(ONE), o.frozen("geolite", [ONE], by="made-up")[0]
        ok("a report: the region of the file alone, nothing of MaxMind", (r["region"], r["source"], r["day"], r["online"]) == ("Northern Region", "Made-up File", "2026-12-01", False) and "MaxMind" not in json.dumps(r), r)
        ok("...no answer of GeoLite, not even with an attach switch planted in the file; it is never offered", f["state"] == "not enabled" and not f["facts"] and f["at"] is None and "Northern" not in json.dumps(f)
           and o.may_attach() == [] and not next(x for x in o.view(time.time())["sources"] if x["key"] == "geolite")["attachable"], f)
        o.ctx["regions"] = Regions("Southern")
        a = o.hosts([ONE], time.time())[0]["answers"]["geolite"]
        ok("they disagree: region not known, and on opening what each one says", o.locator()(ONE)["region"] == "" and a["said"] == "Region not known: the sources disagree" and [f[1] for f in a["facts"][:2]] == ["Southern Region", "Northern (XX)"], a)
        ok("...a report keeps to the file", o.locator(report=True)(ONE)["region"] == "Southern Region")
        o.ctx["regions"] = Regions(why="no file")
        ok("GeoLite alone: its region, named as the source; none in a report", (o.locator()(ONE)["region"], o.locator()(ONE)["source"]) == ("Northern Region", "MaxMind GeoLite") and o.locator(report=True)(ONE)["region"] == "")
        o.act.reports.add(ONE)
        a = o.hosts([ONE], time.time())[0]["answers"]["geolite"]
        ok("a host of the constituency: GeoLite's answer does not count and is not shown", o.locator()(ONE)["region"] == "" and "Not shown" in a["said"] and "Northern" not in json.dumps(a), a)
        o = made(hosts=[OURS], on=["geolite"])
        ok("...and it is never asked about one", o.run("geolite", {OURS: OURS}, "x")[0] == 0 and not wire.sent)
        o = made(on=["geolite"])
        o.run("geolite", {ONE: ONE}, "x")
        ok("without the maps (no offline_regions.py): not known, no error", o.locator()(ONE)["region"] == "")
        for status, again in ((402, False), (429, True), (401, True)):
            o, wire.back = made(on=["geolite"]), lambda _url, status=status: (status, {})
            ok(f"{status} ends the press", o.run("geolite", {ONE: ONE, TWO: TWO}, "x")[0] == 1 and len(wire.sent) == 1)
            wire.back = was[1]
            words = refused(lambda o=o: o.run("geolite", {TWO: TWO}, "x"))
            ok("...a person may ask again" if again else "...and the source is not asked again that day, and the page says so", (words == "" and len(wire.sent) == 2) if again else
               "today" in words and len(wire.sent) == 1 and "402" in next(x for x in o.view(time.time())["sources"] if x["key"] == "geolite")["stopped"], words)
        o = made(on=["geolite"])
        o.store.put("geolite", ONE, {"state": "failed", "said": "x", "facts": [], "values": {}, "at": int(T), "by": "x"}, {"until": (int(T // O.DAY) + 1) * O.DAY, "why": "x", "all": True}, T)
        clock.wait(O.DAY)
        ok("the next day it is asked again", o.run("geolite", {TWO: TWO}, "x")[0] == 1)
    finally:
        O.country_name, wire.back, clock.late = *was, 0
        for k in ("GEOLITE_ACCOUNT_ID", "GEOLITE_LICENSE_KEY"):
            os.environ.pop(k, None)


def page():
    print("13. the page's script, as text (its drawing needs a browser)")
    js = _text(os.path.join(os.path.dirname(O.__file__), "static", "js", "outside-sources.js"))
    ok("a stranger's text is never read as markup", not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser", js))
    ok("a query is sent from two places only: after the question of one host, and by the window's own button", js.count("api(ASK") == 2 and js.index("LGConfirmList.ask({ title: `Query") < js.index("api(ASK"))
    ok("a link to outside tells the other side nothing", js.count('target = "_blank"') == js.count('rel = "noopener noreferrer"') == 1)
    ok("a box is changed in one place only, part by part, and the focus is put back without moving the page", js.count("box.replaceChildren(") == 0 and js.count("preventScroll: true") == js.count(".focus(") >= 2
       and not re.search(r"scrollTo\(|scrollIntoView|location\.(reload|href)|LGActivity\??\.refresh", js))
    ok("what the source learns is said before each press", js.count("discloses(") == 2 and "this server's own address, the time, and that somebody is interested" in js and "that we saw these addresses together" in js)
    ok("...and, without AS numbers or ranges, what 'constituents are never sent' rests on; why it is not asked by itself, on its card and before it is enabled", js.count("${s.estimate}") == 1 and js.count("s.not_alone") >= 4)


def _text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _with_public(do):
    was, O.visitor_memory.public = O.visitor_memory.public, REAL_PUBLIC
    try:
        return do()
    finally:
        O.visitor_memory.public = was


UNKNOWN = set()
REAL_PUBLIC = O.visitor_memory.public
O.visitor_memory.public = lambda ip: True                        # the addresses of the documentation ranges stand for strangers
O.offline_networks.of = lambda ip: ("", "") if ip in UNKNOWN else ("AS64500 Example Net", "Ghana" if ip == OURS else "Exampleland") if ip in (ONE, OURS) else ("AS64501 Other Net", "Exampleland")
O.connector_net.request, O.time = wire, clock
tmp = tempfile.mkdtemp(prefix="lg-test-outside-")
O.source_keys.BOX = O.source_keys.Box(os.path.join(tmp, "source_keys.enc"))      # none saved: the rows here set them in the environment
try:
    for part in (way_out, hostile, categories, never, switches, limits, alone, press, report):
        part()
    routes(tmp)
    apart()
    matches(tmp)
    place()
    page()
finally:
    for folder in (tmp, *folders):
        shutil.rmtree(folder, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
