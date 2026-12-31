# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A made-up attack for the checks of the activity report (check_visitor_reports.py, check_visitor_report_pdf.py): five addresses
for examples, one receiver for each of two countries, a constituent and a network of unknown country. The real visitor_reports.py and
findings.py run in a temporary folder; everything around them is made up here. Any connection raises and is counted."""
import collections
import importlib.util
import os
import shutil
import socket
import sys
import tempfile
import time
import types
from urllib.parse import unquote

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
os.environ.setdefault("LG_QUIET", "1")
from flask import Flask, g, request  # noqa: E402

import findings as F  # noqa: E402
import offline_networks  # noqa: E402
import pdf_refs  # noqa: E402
import person_code  # noqa: E402
import template_names
import visitor_reports as D  # noqa: E402
import visitors  # noqa: E402

BR1, BR2, DE, HOME, SIX = "203.0.113.9", "203.0.113.2", "198.51.100.20", "192.0.2.10", "2001:db8:9::1"
SIX_KEY, STRANGER = "2001:db8:9::/64", "192.0.2.77"
HOSTS = (HOME, DE, BR2, BR1, SIX_KEY)                            # as the page sends them: not the order of the numbers
NUMBERS = {BR1: "Host 1", BR2: "Host 2", SIX_KEY: "Host 3", DE: "Host 4", HOME: "Host 5"}
NETS = {BR1: ("AS64497 Example Hosting", "Brazil"), BR2: ("AS64498 Sample Net", "Brazil"), DE: ("AS64497 Example Hosting", "Germany"), HOME: ("AS64496 Home Net", "Ghana"),
        "2001:db8:9::": ("AS64500 Far Net", ""), SIX: ("AS64500 Far Net", "")}
# what only one receiver may read: its addresses, country, network and reference
OF = {"BR": (BR1, BR2, "Brazil", "Sample Net", "AS64498", "Tocantins"), "DE": (DE, "Germany", "Hessen"), "AS64496": (HOME, "Ghana", "Home Net", "AS64496"), "AS64500": ("2001:db8:9:", "Far Net", "AS64500")}
ADA, ANA, ANN, MAX, ADE, AUD, RIT, EXT = (f"lg-test-{n}" for n in ("ada", "ana", "ann", "max", "ade", "aud", "rita", "ext"))
ROLES = {ADA: ("admin", {"settings", "audit", "view", "unmasked", "export", "management", "advisory", "definitions"}), ANA: ("analyst", {"view", "unmasked", "export"}),
         ANN: ("analyst", {"view", "unmasked", "export"}), MAX: ("management", {"view", "management"}), ADE: ("advisor", {"view", "advisory"}), AUD: ("auditor", {"view", "audit"}),
         RIT: ("researcher", {"view", "definitions"}), EXT: ("external", {"view"})}
KINDS = {"analyst": (ANA, ANN), "management": (MAX,), "advisor": (ADE,)}
SOURCES = {"abuseipdb": "AbuseIPDB", "greynoise": "GreyNoise", "internetdb": "Shodan InternetDB"}
MARK, SCAN_CVE = "outside-words-of-", "CVE-2023-1389"            # MARK stands in each answer of an outside source
# where a location source places them. Two it places in another country than the list does: not believed. TOWN: never taken over
LOCATED = {BR1: ("BR", "Tocantins"), BR2: ("BR", "Tocantins"), DE: ("DE", "Hessen"), HOME: ("NG", "Elsewhereregion"), "2001:db8:9::": ("BR", "Elsewhereregion")}
# POINT: that town's, as the file has it
TOWN, POINT, LOCATOR = "Madeuptown", [-48.3336, -10.1844], D.LOCATIONS
CREDIT = {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com", "licence": "CC BY 4.0", "estimate": "Regions are estimates."}     # as offline_regions.status() has it
CREDITED = ["IP Geolocation by DB-IP (CC BY 4.0)", "https://db-ip.com"]                 # as it stands in a report
Region = collections.namedtuple("Region", "name key iso source date why city at")       # offline_regions.Region, and what its file knows beyond it
ALL = ("abuseipdb", "greynoise", "internetdb")
WORDS = {"title": "Report on hosts of yours", "text": "Seen here.\n- One **bold** word", "actions": "1. Look at them", "insights": True, "look": "designed", "brand": "organisation", "reports": []}
connections = []


def _no_connection(*a, **_kw):
    connections.append(a[-1:])
    raise OSError("no connection in this check")


for _name in ("connect", "connect_ex", "sendto"):
    setattr(socket.socket, _name, _no_connection)
socket.getaddrinfo = socket.gethostbyname = socket.create_connection = _no_connection


class People:
    def name(self, u, default=None):
        return f"Person {u[-3:].upper()}" if u else default or ""

    full_name = name


class Audit:
    def __init__(self):
        self.rows, self.old = [], []

    def add(self, event, user="", target="", detail="", **_kw):
        self.rows.append((event, user, target, detail))

    def records(self):
        return self.old

    @staticmethod
    def is_selftest(_r):
        return False


def line(ip, t, path, status=404, method="GET", query="", ua="made-up/1"):
    return visitors.Event(t, ip, method, path, status, 5, 100, ua, "TLS 1.3", query)


# what must not leave, planted behind a "?": a host name of ours, a sign-in name, an address of the constituency (plain, and behind percent
# signs put on three times), an address of nobody here, a token by its name
OUR_HOST, TOKEN, THRICE = "portal.example.org", "lgtestvalue0123456789abcdef", HOME.replace(".", "%25252E")
APART = bool(importlib.util.find_spec("activity_payload"))      # is that part in the tree: then its own rules clean what is planted


def kept(query):
    """What Looking Glass keeps of it: by activity_payload.py's rules; as long as the tree has none, the token is taken out by hand."""
    if APART:
        import activity_payload
        return visitors.plain(activity_payload.without_secrets(query), visitors.KEPT)
    return visitors.plain(query.replace(TOKEN, "(removed)"), visitors.KEPT)


def bare(text):
    """A text as it stands and after each turn of taking its percent signs off, one below the other: what a check searches, by its own hands."""
    out = [text]
    while (t := unquote(out[-1])) != out[-1]:
        out.append(t)
    return "\n".join(out)


def behind(t):
    """Requests for pages that do not exist, before anybody signed in from there; the first is the example that stands in the PDF."""
    exploit = f"form=country&country=$(id)&next=http://{OUR_HOST}/in&user={ANA}&at={HOME}&access_token={TOKEN}&more=https://link.example/x&z=" + "z" * 600
    asked = [("/cgi-bin/luci/;stok=/locale", exploit), ("/one", f"at={THRICE}"), ("/two", f"by={STRANGER}&of={BR1}"), ("/three", "=cmd|x"), ("/four", "@SUM(1)"), ("/five", "to=ger%256Dany")]
    return [line(BR1, t + n / 10, path, query=kept(query)) for n, (path, query) in enumerate(asked, 1)] + [line(HOME, t + 9, "/six", query="q=of-the-constituent")]


class Scene:
    """may: the outside sources whose answers may be attached. logo, org: the organisation's own."""

    def __init__(self, may=ALL, org="Example CSIRT", logo=None, located=None, country="", locator=LOCATOR, credit=CREDIT):
        self.tmp = tempfile.mkdtemp(prefix="lg-test-activity-report-")
        self.may, self.asked, self.org = list(may), [], {"name": org, "logo": logo, "pdf_look": "designed", "pdf_brand": "looking-glass"}
        self.audit, self.code, self.fresh, self.demo, self.csrf = Audit(), "", True, False, True
        self.side = ""                                           # whose part an administrator opens
        self.locked = False                                      # is the asking address locked
        self.throttle = types.SimpleNamespace(address_locked=lambda _ip: self.locked)
        self.now = t = float(int(time.time()) - 5 * 86400)
        person_code.configure(self.tmp)
        pdf_refs.KNOWN["path"], pdf_refs.SEEN["path"] = (os.path.join(self.tmp, n) for n in ("name_levels.json", "name_kinds.json"))     # never the installation's own
        offline_networks.of = lambda ip: NETS.get(ip, ("", ""))
        offline_networks.status = lambda: {"fetched": "2026-12-28"}
        # texts of a stranger that name another receiver, in the ways a program or a person writes them
        foreign = f"/x/{DE}/Germany"
        self.events = [line(BR1, t, "/.env"), line(BR1, t + 1, foreign), line(BR1, t + 2, "/cgi-bin/luci/;stok=/locale", query="form=country&country=$(id)"), line(BR1, t + 60, "/login", 302, "POST"),
                       line(BR1, t + 7300, "/after-the-sign-in", ua=f"seen at {HOME}"), line(BR2, t + 10, "/.env", ua="for Brazil"), line(BR2, t + 11, "=cmd|x", ua="@SUM(1)"),
                       line(SIX, t + 3, "/_ignition/execute-solution"), line(SIX, t + 4, f"/{BR1.replace('.', '%2E')}/"), line(DE, t + 5, "/.git/config", ua=f"proxy for {SIX} and {BR2}"),
                       line(DE, t + 6, "/cgi-bin/luci/;stok=/locale", query="form=country&country=$(id)"), line(HOME, t + 7, "/.env"), line(HOME, t + 8, "/wp-login.php"), line(STRANGER, t + 9, "/stranger")]
        self.audit.old = [{"event": "login", "t": t + 60, "ip": BR1, "user": ANA}]
        self.findings = F.Findings(os.path.join(self.tmp, "findings.json"), People())
        self.findings.people_of = lambda kind: [{"user": u, "name": u} for u in KINDS.get(kind, ())]
        app = Flask(__name__, template_folder=os.path.join(PLAT, "templates"), static_folder=os.path.join(PLAT, "static"))
        app.route("/login", methods=["GET", "POST"])(lambda: "")

        template_names.give(app, lambda: {**g.user, "perms": g.perms, "csrf": "made-up"})

        @app.before_request
        def who():
            user = request.headers.get("X-Test-User") or request.cookies.get("test_user", "")
            role, perms = ROLES.get(user, ("", set()))
            g.user, g.perms = {"user": user, "role": role}, perms

        reader = type("V", (), {"read": lambda _s: {"by": self.by()}, "exists": staticmethod(lambda p: p == "/login")})()
        self.app = app
        self.made = D.install(app, {
            "has_perm": lambda p: p in g.perms, "csrf_ok": lambda: self.csrf, "fresh": lambda: self.fresh, "throttle": self.throttle, "public_demo": lambda: self.demo, "audit": self.audit,
            "host_ref": lambda ip: f"h-{sum(map(ord, ip)):04x}", "people": People(), "data_dir": self.tmp, "logger": app.logger, "findings": self.findings,
            "org": lambda: self.org, "visitors": reader, "names": lambda: [ANA, ADA, OUR_HOST], "accounts": lambda: set(ROLES), "ours": lambda asn, _ip, _iso: asn == "64496",
            "own": lambda hosts: {h: {"reports": [{"kind": "infected", "report": "Sinkhole Events Report", "first": "2026-12-20", "last": "2026-12-21", "n": 2}] if h == HOME else [],
                                      "ports": [22] if h == HOME else [], "cves": []} for h in hosts},
            "score": lambda h: 65 if h == BR1 else 20, "technique": lambda i: f"Technique {i}", "cve": {"title": lambda c: f"Title of {c}", "score": lambda _c: 9.8, "card": lambda c: {"title": c}},
            "region": lambda ip: self.locate((LOCATED if located is None else located).get(ip), locator), "region_credit": lambda: credit, "whole_country": lambda: country, "may_attach": lambda: [{"key": k, "name": SOURCES[k], "question": "?"} for k in self.may], "frozen": self.frozen})
        self.desk = self.made["desk"]

    def by(self):
        """visitors.Visitors.read(): {address: its entries}, with what followed the "?" only of a page that does not exist."""
        out = collections.defaultdict(list)
        for e in self.events:
            out[e.ip].append(e if e.status == 404 else e._replace(query=""))
        return out

    @staticmethod
    def locate(at, source):
        iso, name = at or ("", None)
        return Region(name, name, iso, source, "2026-12-01", "" if at else "no region named", TOWN, POINT)

    def frozen(self, source, hosts, _story=""):
        self.asked += [(source, h) for h in hosts]
        net = source == "internetdb"
        match = {"title": "Accessible SSH Report", "severity": "medium", "why": "port 22", "by": "port", "sign": "port only, a weak sign", "url": "https://www.shadowserver.org/what-we-do/network-reporting/accessible-ssh-report/"}
        return [{"ip": h, "source": SOURCES[source], "state": "ok", "said": f"{MARK}{source}", "at": self.now, "facts": [["Reports", f"{MARK}{source}"]], "note": "",
                 "cves": [SCAN_CVE] if net else [], "ports": [22] if net else [], "matches": [match] if net else [], "software": [f"{MARK}{source}"] if net else []} for h in hosts]

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- the routes
    def ask(self, user, path, body=None, **kw):
        """The response itself. path: after /api/activity/report, or a whole one."""
        body = body if body is None or "as" in body or user != ADA else {**body, "as": self.side}
        path = path if path.startswith("/") else f"/api/activity/report{'/' if path else ''}{path}"
        return self.app.test_client().post(path, headers={"X-Test-User": user}, **({"json": body if body is not None else {}} | kw))

    def show(self, user, path):
        """A page."""
        return self.app.test_client().get(path, headers={"X-Test-User": user})

    def do(self, user, path, body=None):
        """(status, JSON) of a question on this scene's finding; the record's rev, or the part's, is put in."""
        body = {"code": self.code, **(body or {})}
        rec = self.record() if self.code else None
        if rec and "rev" not in body:
            body["rev"] = next((p["rev"] for p in rec["parts"] if p["id"] == body.get("part")), rec["rev"])
        r = self.ask(user, path, body)
        return r.status_code, r.get_json(silent=True)

    def record(self):
        return self.desk.store.read(self.code)

    def part(self, suffix):
        return next(p for p in self.record()["parts"] if p["suffix"] == suffix)

    def id(self, suffix):
        return self.part(suffix)["id"]

    # ---- the steps, each as its person makes it
    def create(self, comment="Same pattern.", attach=None, user=ADA, ips=HOSTS):
        body = {"ips": list(ips), "pattern": "seq", "to": ANA, "comment": comment, "attach": dict.fromkeys(self.may, True) if attach is None else attach}
        r = self.ask(user, "/api/admin/activity/report", body)
        out = r.get_json(silent=True)
        if r.status_code == 200:
            self.code = out["report"]["code"]
        return r.status_code, out

    def confirm(self, comment="", **more):
        rec = self.record()
        waiting = [h for p in rec["parts"] if p["state"] == "analyst" for h in p["hosts"]]
        reports = [c["title"] for c in D.checks_of(rec, waiting, list(rec["outside"]))]
        return self.do(ANA, "confirm", {"to": MAX, "comment": comment, "choices": dict.fromkeys(D.suggested(rec, waiting), "confirm"), "reports": reports, **more})

    def rows(self, **do):
        """Management's rows: every waiting part is sent, but for those named: rows(DE="leave")."""
        return [{"part": p["id"], "do": do.get(p["suffix"], "send"), "recipient": p["recipient"], "tlp": "TLP:AMBER", "attach": p["attach"]} for p in self.record()["parts"] if p["state"] == "management"]

    def decide(self, comment="Go ahead.", **do):
        return self.do(MAX, "decide", {"to": ADE, "comment": comment, "rows": self.rows(**do)})

    def save(self, suffix, **words):
        part = self.part(suffix)
        return self.do(ADE, "save", {"part": part["id"], **WORDS, "reports": part["reports"], **words})

    def step(self, suffix, *paths):
        """The advisor's steps on one part; the last answer."""
        out = None
        for path in paths:
            out = self.save(suffix) if path == "save" else self.file(suffix, path) if path == "preview" else self.do(ADE, path, {"part": self.id(suffix)})
        return out

    def to_advisor(self):
        """Everything up to management's yes; the first answer that is not 200, else None."""
        return next((r for r in (self.create(), self.confirm(), self.decide()) if r[0] != 200), None)

    def file(self, suffix, path="file", user=ADE):
        if path == "preview":
            return self.show(user, f"/advisory/activity/{self.code}/preview/{self.id(suffix)}")
        return self.ask(user, path, {"code": self.code, "part": self.id(suffix)})
