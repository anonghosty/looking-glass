#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What one network or organisation gets holds nothing of another's, by markers and by figures, on every route.

Two made-up networks. Example Marker Net has a report, an issue, an infection, a region and a day of its own, and other
numbers of devices and records. The search is sent for Alpha Net through the review route; every answer (findings,
review, findings over time, the summary), every file (each member of the ZIP, the text the PDF is built from, the plain
fallback) and the advisory with its preview, saved report and JSON are searched as whole texts, whatever their keys are
called. The same for a finding an earlier version stored, an analyst code, and AS numbers alone. Alpha Net's own
numbers are above and below 4. NEGATIVE rows: the whole search does hold every marker and figure, and each route does
name Alpha Net's own. DB-free, made-up people and documentation addresses.
Run: tests/check_one_network_outputs.py (its own #! line keeps byte code out of the tree)"""
import copy
import io
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
import time
import types
import zipfile
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="lg-one-network-")
os.environ["LG_PERSON_CODE_DIR"] = TMP                    # never the installation's own key
from flask import Flask, g  # noqa: E402

import acodes  # noqa: E402
import advisory  # noqa: E402
import combo_pdf  # noqa: E402
import combo_review  # noqa: E402
import combos  # noqa: E402
import finding_watch  # noqa: E402
import findings  # noqa: E402
import services_intel  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


ANA, MAN, ADV, RES = "lg-test-one-analyst", "lg-test-one-manager", "lg-test-one-advisor", "lg-test-one-researcher"
PEOPLE = {RES: ("researcher", {"view", "definitions"}), ANA: ("analyst", {"view", "unmasked", "export"}), MAN: ("management", {"management"}), ADV: ("advisor", {"advisory"})}
D20 = datetime(2026, 12, 20, tzinfo=timezone.utc)
D18 = D20 - timedelta(days=2)
OWN, OTHER = "Example Alpha Net", "Example Marker Net"
TITLES = {"scan_ssh": "Accessible SSH", "scan_http": "Accessible HTTP", "scan_telnet": "Accessible Telnet"}
LABELS = {"event4_sinkhole_http": "Sinkhole HTTP", "event4_sinkhole_dns": "Sinkhole DNS"}
CODE, SSH = "LG-C-0A0B0C0D", "LG-C-0A0B0C0E"
MINE = [f"192.0.2.{n}" for n in range(1, 15)]                                                            # 14 devices
THEIRS = [f"198.51.100.{n}" for n in range(1, 201)] + [f"203.0.113.{n}" for n in range(1, 34)]           # 233 devices
# 7 more of the other network's, in exactly the reports four of Alpha Net's are in: one pattern holds devices of both
SHARED = [f"203.0.113.{n}" for n in range(101, 108)]
MARKERS = ("Accessible Telnet", "scan_telnet", "marker-issue", "markerbot", "Markershire", "2026-12-18", OTHER, "64500")


def made_up():
    """(the network communications, the services records): {day: [records]} each."""
    comms, svc, n = {D18: [], D20: []}, {D18: [], D20: []}, [0]

    def base(h, day):
        n[0] += 1
        mine = h in MINE
        return {"id": f"r{n[0]}", "extracted_date": day.date().isoformat(), "timestamp": (day + timedelta(hours=3)).isoformat(),
                "_t": day.timestamp()}, "64501" if mine else "64500", "Alphaland" if mine else "Markershire"

    def call(hosts, name, source, day=D20):
        for h in hosts:
            b, asn, region = base(h, day)
            comms[day].append(dict(b, src_ip=h, infection=name, source=source, src_asn=asn, src_region=region, src_city="Town",
                                   src_geo="KE", dst_port=80, protocol="tcp"))

    def service(hosts, report, issues=()):
        for h in hosts:
            b, asn, region = base(h, D20)
            svc[D20].append(dict(b, ip=h, report=report, report_label=TITLES[report], asn=asn, region=region, city="Town", geo="KE",
                                 port=80, protocol="tcp", issues=list(issues), product=""))
    call(MINE + THEIRS + SHARED, "examplebot", "event4_sinkhole_http")
    call(THEIRS[:211], "examplebot", "event4_sinkhole_http", D18)                     # the day only the other network has
    call(MINE[:5] + THEIRS[:40], "otherbot", "event4_sinkhole_dns")
    call(THEIRS[:60], "markerbot", "event4_sinkhole_dns")
    service(MINE[:9] + THEIRS[:120] + SHARED, "scan_ssh")
    service(MINE[:3] + THEIRS[:30], "scan_http", ["open-http"])
    service(THEIRS, "scan_telnet", ["open-http", "marker-issue"])                     # one shared issue, one of its own
    return comms, svc


COMMS, SVC = made_up()
# the figures that are the whole search's or the other network's, never Alpha Net's: devices, and records of the code
ALL = len(MINE + THEIRS + SHARED)
WHOLE = {len(THEIRS), len(THEIRS + SHARED), ALL, len(THEIRS + SHARED) + 211, ALL + 211, 211, 127, 136, 60, 45, 40, 11}


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d: Day(d, evs) for d, evs in days.items()}

    def get(self, _t):
        return self.days[max(self.days)]


class Patterns:
    def fields_for(self, base):
        return []

    def items(self, base, e, fields):
        return []


class People:
    def name(self, u, default=None):
        return f"Check {PEOPLE.get(u, ('person',))[0]}"
    full_name = name


class Audit:
    def __init__(self):
        self.rows = []

    def add(self, *a, **k):
        self.rows.append([a, k])


class Org:
    def get(self):
        return {"name": "Example CSIRT", "logo": "", "pdf_look": "designed", "pdf_brand": "looking-glass"}


class Install:
    """One installation with these records: the routes, and what the two PDF builders are given."""

    def __init__(self, comms=None, svc=None):
        self.base = tempfile.mkdtemp(dir=TMP)
        os.makedirs(os.path.join(self.base, "data"))
        os.symlink(os.path.join(ROOT, "reference"), os.path.join(self.base, "reference"))
        self.names = {"64501": OWN, "64500": OTHER}
        self.who, self.drawn, self.plain, self.pdf_fails = ANA, [], [], False
        net = lambda a: self.names.get(str(a), "")  # noqa: E731
        self.app = app = Flask("one-network", template_folder=os.path.join(ROOT, "templates"))
        self.stores = stores = {"comms": Store(comms or COMMS), "services": Store(svc or SVC)}
        self.audit = Audit()
        now = lambda: D20 + timedelta(hours=7)  # noqa: E731
        self.sv = sv = services_intel.ServicesIntel({"svc_store": stores["services"], "comms_store": stores["comms"], "patterns": Patterns(),
                                                     "labels": lambda: LABELS, "replay_now": now})
        sv.title_of = lambda r: TITLES.get(r, r)
        sv.kind_of = lambda r: "Services reports"
        combo_pdf.build = self.draw
        people = {"has_perm": lambda p: p in g.user["perms"], "csrf_ok": lambda: True, "fresh": lambda: True, "is_demo": lambda: False,
                  "audit": self.audit, "base_dir": self.base, "network": net, "people_name": People().name, "logger": None}
        notes = types.SimpleNamespace(list=lambda *a: [], with_code=lambda c: [])
        self.book = book = combos.install(app, dict(
            people, intel=types.SimpleNamespace(index=lambda scope=None: {"by": {}, "xcombos": {}}), store=stores["comms"], svc_matcher=sv.matcher,
            svc_store=stores["services"], labels=lambda: LABELS, fetch=lambda *a: [], notes=notes, scope_text=lambda: "made-up",
            explain=lambda s, n: {"name": n}, build_pdf=lambda spec: self.plain.append(copy.deepcopy(spec)) or b"%PDF-plain",
            can_note=lambda: False, shapes=lambda: None, country=lambda: "Kenya", title_of=lambda n: TITLES.get(n, n), replay_now=now,
            impact_of=lambda reps: [{"label": "made-up impact", "reports": list(reps)}],
            host_flags=lambda hosts, day=None, load=True: sv.host_flags(hosts, "memory", load),
            cross=lambda hosts, scope="memory": sv.for_hosts(hosts, scope=scope)))
        self.F = F = findings.install(app, dict(people, people=People(), describe=book.describe, known=lambda c: True))
        F.people_of = lambda kind: [{"user": u, "name": "Check", "role": r} for u, (r, _) in PEOPLE.items() if r == kind]

        def day(platform, iso):
            every = {**getattr(stores[platform], "kept", {}), **stores[platform].days}
            return next((d for d in every.values() if d.start.date().isoformat() == iso), None)
        self.acodes = acodes.install(app, dict(people, book=book, findings=F, day=day, slice=lambda *a: (None, [], []), kinds=set(),
                                               svc_scope=lambda q, d: [], labels=lambda: LABELS, cross=lambda hosts, **k: {}, defined=dict))
        book.acode_records, book.acode_allowed = self.acodes.records, self.acodes.allowed              # as app.py joins them
        combo_review.install(app, dict(people, book=book, findings=F, notes=notes, describe=book.describe, day=day, acodes=self.acodes,
                                       svc_matcher=sv.matcher,
                                       cross=lambda hosts, with_hosts=False, scope=None: sv.for_hosts(hosts, with_hosts=with_hosts, scope=scope)))
        self.watching = dict(people, findings=F, book=book, acodes=self.acodes, stores=stores, replay_now=now, no_loop=True,
                             svc_matcher=lambda e: None, comms_matcher=lambda e: combos.Matcher(e, LABELS))
        self.watch = finding_watch.install(app, self.watching)
        advisory.install(app, dict(people, findings=F, book=book, org=Org(), title_of=lambda n: TITLES.get(n, n), describe=book.describe,
                                   scope_text=lambda: "made-up", attack=None))
        book.put(SSH, {"code": SSH, "kind": "r", "section": "services", "name": "scan_ssh", "report": "scan_ssh", "items": []})
        book.put(CODE, {"code": CODE, "kind": "r", "section": "infections", "name": "examplebot", "report": "Sinkhole HTTP", "items": []})

        @app.before_request
        def _who():
            role, perms = PEOPLE[self.who]
            g.user = {"user": self.who, "role": role, "perms": set(perms), "automation": True}
        self.client = app.test_client()

    def draw(self, data, meta):
        if self.pdf_fails:
            raise RuntimeError("made up: the designed report cannot be drawn")
        self.drawn.append(copy.deepcopy([data, meta]))
        return b"%PDF-made-up"

    def call(self, who, path, body=None):
        """(status, the answer as bytes)."""
        self.who = who
        r = self.client.post(path, json=body) if body is not None else self.client.get(path)
        return r.status_code, r.get_data()

    def js(self, who, path, body=None):
        st, d = self.call(who, path, body)
        return dict(json.loads(d.decode("utf-8")), _status=st)

    def search(self, code, **where):
        """(the search's number, what its page gets). where: a range of days; else the days in memory."""
        r = self.js(ANA, "/api/combos/search", dict(where or {"where": "memory"}, code=code))
        jid, s = r.get("id"), r
        for _ in range(600):
            s = self.js(ANA, f"/api/combos/search/{jid}")
            if s.get("state") != "running":
                break
            time.sleep(0.02)
        return jid, s

    def send(self, networks=(OWN,), tick=lambda name: True, code=CODE, **where):
        """The search sent to management through the route; what the search's page held."""
        self.jid, s = self.search(code, **where)
        self.whole = pv = s["preview"]
        r = self.js(ANA, f"/api/combos/search/{self.jid}/review", {
            "networks": list(networks), "title": "Made-up title", "text": "Made-up text", "to": MAN,
            "codes": [x["code"] for x in pv["cross"] if tick("pattern")], "infections": [x["name"] for x in pv["infections"] if tick(x["name"])],
            "issues": [x["name"] for x in pv["issues"] if tick(x["name"])]})
        if r["_status"] != 200:
            raise RuntimeError(f"not sent: {r}")
        return self

    def files(self, label, got):
        """{name: text} of a made report: every member of the ZIP, and what the PDF was built from."""
        out = {}
        for n in zipfile.ZipFile(io.BytesIO(got)).namelist():
            data = zipfile.ZipFile(io.BytesIO(got)).read(n)
            out[f"{label}: {n}"] = n + "\n" + data.decode("utf-8-sig", "replace")
        out[f"{label}: the PDF's text"] = json.dumps([self.drawn[-1:], self.plain[-1:]], default=str)
        self.drawn.clear()
        self.plain.clear()
        return out

    def pages(self, label, fid="1"):
        """The answers of the finding's pages, for each role that opens them; findings over time once it has counted."""
        out = {}
        for who in (MAN, ANA, ADV):
            out[f"{label}: /api/findings, {PEOPLE[who][0]}"] = self.call(who, "/api/findings?state=all")[1].decode()
        out[f"{label}: /api/review"] = self.call(MAN, f"/api/review/{fid}")[1].decode()
        for _ in range(400):
            w = self.js(MAN, "/api/findings/watch")["findings"][fid]
            if w.get("state") == "ready" and not w.get("stale"):
                break
            time.sleep(0.02)
        out[f"{label}: /api/findings/watch"] = json.dumps(w)
        return out

    def decide(self, choice="both", fid="1"):
        r = self.js(MAN, f"/api/findings/{fid}/review-decision", {"choice": choice, "text": "Made-up comment", "to": ADV})
        if r["_status"] != 200:
            raise RuntimeError(f"not decided: {r}")

    def report(self, fid="1"):
        """The decided review's report, with the PDF drawn and with the plain fallback."""
        out = self.files("report", self.zip(ADV, f"/review/{fid}/report"))
        self.pdf_fails = True
        out.update({k.replace("report:", "report, plain fallback:"): v for k, v in self.files("report", self.zip(ADV, f"/review/{fid}/report")).items()})
        self.pdf_fails = False
        return out

    def zip(self, who, path):
        st, d = self.call(who, path)
        if st != 200:
            raise RuntimeError(f"{path}: {st} {d[:200]}")
        return d

    def advisory(self, fid="1", lists=True):
        """The advisory for Alpha Net: its page, preview, saved form, generated file (never a plain fallback) and JSON export. lists: the page
        that lists the finding's organisations too (a finding for no single organisation names them all there)."""
        out, q = {}, f"?network={OWN.replace(' ', '%20')}"
        if lists:
            out["advisory: its organisations"] = self.zip(ADV, f"/api/advisory/{fid}").decode()
        out["advisory: page"] = self.zip(ADV, f"/api/advisory/{fid}/net{q}").decode()
        self.drawn.clear()
        self.zip(ADV, f"/advisory/{fid}/preview{q}")
        out["advisory: preview, the PDF's text"] = json.dumps(self.drawn, default=str)
        saved = self.js(ADV, f"/api/advisory/{fid}/net", {"network": OWN, "subject": "Made-up subject", "description": "Made-up words",
                                                          "actions": "Made-up actions", "recipients": ["desk@example.org"]})
        self.drawn.clear()
        made = self.js(ADV, f"/api/advisory/{fid}/generate", {"network": OWN})
        if made["_status"] != 200:
            raise RuntimeError(f"not generated: {made} after {saved}")
        out["advisory: saved"], out["advisory: generated"] = json.dumps(saved), json.dumps(made)
        out.update(self.files("advisory file", self.zip(ADV, f"/advisory/{fid}/file/{made['advisory']['ref']}/{made['file']['n']}")))
        out["advisory: JSON export"] = self.zip(ADV, f"/api/advisory/{fid}/export{q}").decode()
        return out


# a number of its own: not part of an address, a day, a time, a code, a percentage or a longer word
NUMBER = re.compile(r"(?<![\w.:/#+-])\d[\d,]*(?![\w:%/-]|\.\d)")


def figures(text):
    """Every number in it; "1,233" is read as 1233 and, as two cells of a CSV row, as 1 and 233."""
    return {int(p) for n in NUMBER.findall(text) for p in [n.replace(",", ""), *n.split(",")] if p}


# the days the analyst searched are named as the period, and a searched day without a record as 0: said of the search,
# not of the other network. Any other mention of its day is a marker
PERIOD = re.compile(r'2026-12-18(?: to |_)2026-12-20|between 2026-12-18 and 2026-12-20|\(2026-12-18, 2026-12-20\)|\["2026-12-18", "2026-12-20"\]'
                    r'|\["2026-12-18", 0\]|\["2026-12-18", "0", "0%"\]|"label": "2026-12-18", "value": "2026-12-18", "count": 0,')


def foreign(text, period=PERIOD):
    """What of the other network a text holds: its markers, its addresses, and the figures only it or the whole search has.
    period: the mentions of its day that say what was searched; None for a selection, whose days are its records' own."""
    try:
        text = json.dumps(json.loads(text), ensure_ascii=False)      # an answer's JSON has no space after a colon or a comma
    except ValueError:
        pass
    text = period.sub(" ", text) if period else text
    bad = [m for m in MARKERS if m in text] + sorted({a for a in re.findall(r"\b(?:198\.51\.100|203\.0\.113)\.\d+", text)})[:3]
    return bad + sorted(str(n) for n in figures(text) & WHOLE)


def clean(label, texts, period=PERIOD):
    """One row: none of these outputs holds anything of the other network."""
    bad = {k: foreign(t, period) for k, t in texts.items()}
    bad = {k: b for k, b in bad.items() if b}
    ok(f"{label} ({len(texts)} outputs)", texts and not bad, "; ".join(f"{k}: {', '.join(b)}" for k, b in bad.items()))


def rows(label, texts):
    return {k: v for k, v in texts.items() if k.startswith(label)}


def as_stored_before(inst, fid="1"):
    """The finding as the version before this one stored it for one organisation (combo_review.for_net then): devices and
    their number narrowed; the reports' names, the researcher's other figures and the totals still the whole search's."""
    pv, job = inst.whole, inst.js(ANA, f"/api/combos/search/{inst.jid}")
    s = job["summary"]

    def part(items, keys):
        out = []
        for x in items:
            devs = [d for d in x["devices"] if d["ip"] in MINE]
            if devs:
                out.append(dict({k: x[k] for k in keys if k in x}, devices=devs, hosts=len(devs)))
        return out
    seen_in = [{"title": s_["title"], "hosts": s_["hosts"]} for g_ in pv["sources"] for s_ in g_["reports"]]
    sent = part(pv["cross"], ("code", "parts"))
    inf, iss = ([dict(x, seen_in=seen_in) for x in part(pv[k], ("name", "reports"))] for k in ("infections", "issues"))
    words = lambda xs: [{"name": x["name"], "hosts": x["hosts"], "reports": [r["title"] for r in x["reports"]][:6]} for x in xs]  # noqa: E731
    F = inst.F
    with F.lock:
        F._load()
        rv = F.data["items"][fid]["review"]
        rv.update(sent=sent, sent_infections=inf, sent_issues=iss, codes=[x["code"] for x in sent])
        rv["researcher"].update({k: s.get(k) for k in ("repeat", "multi_day", "same_day", "per_day", "kinds", "ports")}, cities=[], networks=1,
                                regions=[{"label": r["label"], "devices": r["devices"]} for r in s["regions"]], regions_total=len(s["regions"]))
        rv["analyst"] = {"patterns": [{"code": x["code"], "hosts": x["hosts"], "parts": x["parts"]} for x in sent], "sources": pv["sources"],
                         "multi_hosts": sum(x["hosts"] for x in sent), "patterns_total": pv["cross_total"], "infections": words(inf), "issues": words(iss)}
        F._save()


TODAY = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
ago = lambda n: TODAY - timedelta(days=n)  # noqa: E731
iso = lambda n: ago(n).date().isoformat()  # noqa: E731


def seen_on(hosts, day, name="examplebot"):
    """Records of these devices on one day, for the rows about time to act (their days count back from today)."""
    return [{"id": f"d{day:%m%d}-{h}", "extracted_date": day.date().isoformat(), "timestamp": (day + timedelta(hours=3)).isoformat(),
             "_t": day.timestamp(), "src_ip": h, "infection": name, "source": "event4_sinkhole_http", "src_asn": "64501" if h in MINE else "64500",
             "src_region": "Alphaland", "src_city": "Town", "src_geo": "KE", "dst_port": 80, "protocol": "tcp"} for h in hosts]


def earlier():
    """An installation whose search ends 20 days ago; Alpha Net's own devices were last reported 35 days ago."""
    return Install({ago(35): seen_on(MINE + THEIRS[:9], ago(35)), ago(20): seen_on(THEIRS[:9], ago(20))}, {ago(20): []})


def opened(inst, days, **reported):
    """The finding as if opened that many days ago (so it is counted again), with these reported days kept."""
    with inst.F.lock:
        inst.F._load()
        x = inst.F.data["items"]["1"]
        x["at"] = x["history"][-1]["at"] = time.time() - days * 86400
        if reported:
            x["reported"] = dict(reported)
        inst.F._save()


def new_report(inst, day, events):
    inst.stores["comms"].days[day] = Day(day, events)


EVERY = MINE + THEIRS + SHARED
SPELLED = {s: h for h in EVERY for s in (h, str(int(ipaddress.ip_address(h))))}     # each address, dotted and as a decimal number


def addresses(text):
    """The devices whose address a text holds, in either spelling."""
    return sorted({SPELLED[n.strip(".")] for n in re.findall(r"\d[\d.]*", text) if n.strip(".") in SPELLED})


def keys_of(x):
    """Every key of an answer, at any depth."""
    if isinstance(x, dict):
        return set(x) | {k for v in x.values() for k in keys_of(v)}
    return {k for v in x for k in keys_of(v)} if isinstance(x, list) else set()


def without_hosts(inst, label, fid="1"):
    """{answer: (status, text)} of every route about a sent search, asked as the two roles that never see an address."""
    x = inst.F.get(fid)
    rv = x["review"]
    codes = [rv["source"], *(rv.get("codes") or []), *(c for c in [rv.get("drill_code")] if c)]
    paths = ["/api/findings?state=all", "/api/findings", f"/api/review/{fid}", f"/review/{fid}/report", "/api/findings/watch",
             f"/api/findings/{fid}/again", "/api/analyst-codes",
             *(f"/api/combos/search/{inst.jid}{p}" for p in ("", "/summary", f"/summary?network={OWN.replace(' ', '%20')}", "/download")),
             *(f"/api/combo-codes/{c}" for c in codes), *(f"/api/intel/acode/{c}{p}" for c in codes if c.startswith("LG-A-") for p in ("", "/devices"))]
    out = {}
    for who in (RES, MAN):
        for p in paths:
            st, d = inst.call(who, p)
            out[f"{label}, {PEOPLE[who][0]}: {p}"] = (st, d.decode("utf-8", "replace"))
    return out


def through(inst, choice="both", lists=True):
    """Everything the finding gives, before and after management's decision, its report and its advisory."""
    out = inst.pages("sent")
    inst.decide(choice)
    out.update(inst.pages("decided"))
    out.update(inst.report())
    out.update(inst.advisory(lists=lists))
    return out


try:
    print("1. NEGATIVE: the whole search holds every marker and figure, so a row below can fail")
    whole = Install().send()
    page = json.dumps(whole.js(ANA, f"/api/combos/search/{whole.jid}"))
    ok("every marker of the other network is in the whole search", [m for m in MARKERS if m not in page] == [], [m for m in MARKERS if m not in page])
    ok("... and figures of the whole search, and an address of the other network", {"233", "240", "254", "451", "465", "211"} <= set(foreign(page))
       and any(b.startswith("198.51.100.") for b in foreign(page)), foreign(page))
    ok("the figures searched for are none of Alpha Net's own", not WHOLE & {14, 9, 5, 3, 28, 1, 2}, WHOLE)

    print("2. A finding for Alpha Net, everything ticked, through the review route")
    t = through(whole)
    clean("M3: the researcher's view, as sent", {k: v for k, v in rows("sent", t).items() if "watch" not in k})
    clean("M3: the researcher's view, decided", {k: v for k, v in rows("decided", t).items() if "watch" not in k})
    clean("S3: findings over time: its own days", {k: v for k, v in t.items() if "watch" in k})
    clean("the report: each file of the ZIP, the PDF's text, the plain fallback", rows("report", t))
    clean("the advisory: page, preview, saved, generated file, JSON export", rows("advisory", t))
    f = whole.js(MAN, "/api/findings?state=all")["findings"][0]["review"]
    ok("its own figures are there: 14 devices, 5 with otherbot, 3 with open-http, 9 in Accessible SSH",
       f["researcher"]["devices"] == 14 and f["drill"]["devices"] == 14 and [r["label"] for r in f["researcher"]["regions"]] == ["Alphaland"]
       and {x["name"]: x["hosts"] for x in f["analyst"]["infections"] + f["analyst"]["issues"]} == {"examplebot": 14, "otherbot": 5, "open-http": 3}
       and {r["title"]: r["hosts"] for g_ in f["analyst"]["sources"] for r in g_["reports"]}["Accessible SSH"] == 9, f)
    ok("... and in its report and its advisory", all("Accessible SSH" in t[k] and "otherbot" in t[k] for k in t if k.endswith("the PDF's text"))
       and "Accessible HTTP" in t["report: the PDF's text"])

    print("3. Nothing ticked: the organisation alone")
    one = Install().send(tick=lambda name: False)
    f = one.js(MAN, "/api/findings")["findings"][0]
    ok("S2: the finding has figures and a code of its own devices", f["review"].get("drill", {}).get("devices") == 14 and f["review"].get("drill_code", "").startswith("LG-A-"),
       f["review"].get("drill"))
    t = through(one)
    clean("nothing ticked: findings, review, over time, report, advisory", t)

    after = Install().send(networks=())
    after.decide()
    _, s = after.search(CODE)
    ok("a search over several days, once decided: its page still gets the days that 'on any of these days' is said of",
       s["review"]["decision"] in ("both", "analyst") and s["review"].get("any_of") == after.whole["any_of"] == ["2026-12-18", "2026-12-20"], (s["review"].get("decision"), s["review"].get("any_of"), after.whole.get("any_of")))

    print("4. One infection ticked: 5 of Alpha Net's 14 devices")
    five = Install().send(tick=lambda name: name == "otherbot")
    five.decide()
    t = five.report()
    clean("one infection ticked: the report", t)
    data = json.loads(t["report: the PDF's text"])[0][0][0]
    said = " ".join(data["findings"])
    ok("S1: the report covers the 5 and counts where they were seen for the 5, never for all 14", data["kpis"]["devices"] == 5
       and "5 devices" in said and not re.search(r"(?<![\w.])(14|9) (devices|in )", said), said)

    print("5. A finding for no single organisation: the advisory for Alpha Net")
    every = Install().send(networks=())
    every.decide()
    t = every.advisory(lists=False)
    clean("M1: the advisory's page, preview, saved form and JSON export: no report or impact of the other network's",
          {k: v for k, v in t.items() if not k.startswith("advisory file")})
    clean("M1: the advisory's generated file", rows("advisory file", t))
    ok("... its own report and names are there", "Accessible HTTP" in t["advisory: page"] and "open-http" in t["advisory: page"] and "Accessible SSH" in t["advisory: page"])

    both = [x["code"] for x in every.whole["cross"] if {"64500", "64501"} <= {"64501" if d["ip"] in MINE else "64500" for d in x["devices"]}]
    sent = every.F.get("1")["review"]["sent"]
    ok("NEGATIVE: a pattern sent holds devices of both networks", len(both) == 1 and [len(x["devices"]) for x in sent if x["code"] in both] == [11], both)
    for what, inst, texts in (("no single organisation", every, t), ("Alpha Net", whole, None)):
        page = json.loads((texts or inst.advisory())["advisory: page"])
        named = {a for a in re.findall(r"\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+\b", json.dumps(page))}
        ok(f"a pattern of both networks, finding for {what}: the advisory names Alpha Net's devices of it and no other",
           set(MINE[5:9]) <= named and named <= set(MINE), sorted(named - set(MINE))[:5])
        carried = {h: {TITLES.get(e["report"]) for e in SVC[D20] if e["ip"] == h} | {LABELS[e["source"]] for e in COMMS[D20] if e["src_ip"] == h}
                   for h in MINE}
        shared = [x for x in inst.F.get("1")["review"]["sent"] if x["code"] in both]
        mine = [d["ip"] for x in shared for d in x["devices"] if d["ip"] in MINE]
        parts = {p["title"] for x in shared for p in x["parts"]}
        ok(f"... and every part of that pattern is reported of each of them (finding for {what})", mine and sorted(mine) == sorted(MINE[5:9]) and parts
           and all(parts <= carried[h] for h in mine), (parts, mine, carried[MINE[5]]))

    print("6. A finding an earlier version stored for Alpha Net")
    old = Install().send()
    as_stored_before(old)
    t = through(old)
    clean("M2: the review and findings pages: no report named that none of its devices are in",
          {k: v for k, v in t.items() if k.startswith(("sent", "decided")) and "watch" not in k})
    clean("M2: the report's files and texts", rows("report", t))
    clean("M1: the old finding's advisory", rows("advisory", t))
    f = old.js(MAN, "/api/findings?state=all")["findings"][0]["review"]
    ok("M3: figures it was never counted for are left out, never 0",
       not {"repeat", "same_day", "regions", "per_day"} & set(f["researcher"]) and f["researcher"]["devices"] == 14, f["researcher"])
    ok("... it still opens with its names and numbers", {x["name"]: x["hosts"] for x in f["analyst"]["infections"] + f["analyst"]["issues"]}
       == {"examplebot": 14, "otherbot": 5, "open-http": 3}, f["analyst"])

    print("7. An analyst code over both networks, for one of them")
    lga = Install()
    code = lga.acodes.make_selection("comms", COMMS[D20], CODE, f"Network: {OTHER} (AS64500), {OWN} (AS64501)")
    jid, s = lga.search(code)
    ok("NEGATIVE: the whole selection's own report does name the other network's infection",
       s["state"] == "done" and "markerbot" in json.dumps(lga.drawn), s)
    q = f"/api/combos/search/{jid}/download?network={OWN.replace(' ', '%20')}"
    clean("M4: LG-A with network=", lga.files("LG-A", lga.zip(ANA, q)))
    lga.pdf_fails = True
    clean("M4: LG-A with network=, plain fallback", lga.files("LG-A", lga.zip(ANA, q)))
    lga.pdf_fails = False
    entry = dict(lga.book.get(code), section="infections", name="the analyst's selection")
    for what, kw in (("asns= alone", {"asns": ["64501"]}), ("asns= and its name", {"asns": ["64501"], "network": OWN})):
        with lga.app.app_context():
            res = lga.book.package({"id": "x", "user": ANA, "log": []}, entry, COMMS[D20], [("2026-12-20", len(COMMS[D20]))], None, (),
                                   combos.AMatcher(entry, LABELS), **kw)
        t = lga.files("LG-A", res["bytes"])
        clean(f"M4: LG-A with {what}", t)
        ok(f"... with {what} it names Alpha Net's own two infections", all(n in t["LG-A: the PDF's text"] for n in ("examplebot", "otherbot")))
    r = lga.call(ANA, f"/api/combos/search/{jid}/summary?network={OWN.replace(' ', '%20')}")[1].decode()
    clean("the summary with network=", {"summary": r})
    long = Install()
    code = long.acodes.make_selection("comms", COMMS[D18] + COMMS[D20], CODE, "two days, the first of them only the other network's")
    jid, s = long.search(code)
    said = json.dumps(long.drawn)
    ok("NEGATIVE: the report of a selection of two days says both of them", s["state"] == "done" and "2026-12-18" in foreign(said, None)
       and "in the analyst's selection between 2026-12-18 and 2026-12-20" in said, re.findall(r"[^\"]*in the analyst's selection[^\"]*", said))
    q = f"/api/combos/search/{jid}/download?network={OWN.replace(' ', '%20')}"
    t = long.files("LG-A of two days", long.zip(ANA, q))
    clean("one network's report on it: no day, name, address or figure of the other network", t, None)
    ok("... its own day instead", "14 devices in the analyst's selection on 2026-12-20" in t["LG-A of two days: the PDF's text"], t["LG-A of two days: the PDF's text"][:600])
    r = long.call(ANA, f"/api/combos/search/{jid}/summary?network={OWN.replace(' ', '%20')}")[1].decode()
    clean("... and its figures on the page", {"summary": r}, None)

    print("8. The network is renamed after the finding was sent, and a finding with nothing of Alpha Net's in what was ticked")
    new = Install().send()
    new.names["64501"] = "Example Alpha Net Renamed"
    w = json.loads(new.pages("renamed")["renamed: /api/findings/watch"])
    ok("N1: findings over time still finds its 14 devices", w.get("devices") == 14 and w.get("reported_last") == "2026-12-20", w)
    none = Install().send(tick=lambda name: name in ("markerbot", "marker-issue"))
    t = none.pages("sent")
    clean("only the other network's names ticked: the pages", t)
    # such a finding has no analyst's view; one an earlier version stored and decided so still has its report made
    with none.F.lock:
        none.F._load()
        x = none.F.data["items"]["1"]
        x["review"].update(decision="both", by=MAN, at=time.time(), comment="Made-up comment")
        x["review"]["analyst"].update(sources=[], multi_hosts=0)
        x["review"]["analyst"].pop("tally", None)
        x.update(status="advisor", assignee=ADV)
        x["participants"].append(ADV)
        none.F._save()
    t = none.report()
    clean("N3: its report", t)
    ok("N3: the report says that none of the views sent are about it, not a count of 0",
       "None of the views sent are about this network's devices." in t["report: the PDF's text"], t["report: the PDF's text"][:600])

    print("9. Time to act of a finding for one organisation: a kept date never moves earlier, and the kept day is never named")
    os.environ.update(FINDING_ACT_DAYS="30", FINDING_GRACE_DAYS="7")
    new = earlier().send()
    new.pages("new")
    opened(new, 40)
    x = new.F.get("1")
    ok("a new finding counts from its own days (35 days ago), not from the search's last day (20 days ago)",
       x["reported"] == {"first": iso(35), "last": iso(35), "seen": iso(35)} and new.watch.act_until(x) == iso(5), (x["reported"], new.watch.act_until(x)))
    upd = earlier().send()
    new_report(upd, ago(1), seen_on(THEIRS[:9], ago(1), "otherbot"))
    opened(upd, 40, first=iso(35), last=iso(20), seen=iso(20))                         # as the version before this one kept it
    before = upd.watch.act_until(upd.F.get("1"))
    early = upd.watch.expire_due()
    out = upd.pages("updated")
    x = upd.F.get("1")
    ok("the day of the update: counted from its own devices, its act-by date is unchanged", x["reported"]["last"] == iso(35)
       and before == upd.watch.act_until(x) == json.loads(out["updated: /api/findings/watch"])["act_until"] == iso(-10), (x["reported"], before, upd.watch.act_until(x)))
    ok("... it stays open and its review undecided", early == [] == upd.watch.expire_due() and upd.F.get("1")["status"] == "management"
       and not upd.F.get("1")["review"].get("decision"), upd.F.get("1")["status"])
    shown = {k: json.loads(v) for k, v in upd.pages("updated").items()}                # asked again, now that it is counted
    given = [f["reported"] for k, v in shown.items() if "/api/findings," in k for f in v["findings"]]
    ok("... no page is given the kept day: findings, over time", given and all(r == {"first": iso(35), "last": iso(35)} for r in given)
       and shown["updated: /api/findings/watch"]["reported_last"] == iso(35), given)
    os.environ["FINDING_ACT_DAYS"] = "15"
    closed = upd.watch.expire_due()
    said = [upd.F.get("1")["history"][-1]["comment"], json.dumps(upd.audit.rows[-1])]
    ok("... closed in the end, the history and the audit log name its own last day, never the kept one", closed == ["1"]
       and all(iso(35) in s and iso(20) not in s for s in said), said)
    opened(new, 40, first=iso(35), last=iso(20), seen=iso(20))
    closed = finding_watch.install(Flask("restarted"), new.watching).expire_due()
    said = new.F.get("1")["history"][-1]["comment"]
    ok("... closed before anything is counted after a restart, no day is named", closed == ["1"] and not re.search(r"\d{4}-\d\d-\d\d", said), said)
    os.environ["FINDING_ACT_DAYS"] = "30"
    off = earlier().send()
    new_report(off, ago(10), seen_on(MINE[:2], ago(10)))
    off.pages("again")
    had = off.F.get("1")["reported"]
    new_report(off, ago(1), seen_on(THEIRS[:9], ago(1)))
    w = json.loads(off.pages("gone")["gone: /api/findings/watch"])
    ok("the first report without its devices after one that had them: last seen does not fall back", had["seen"] == iso(10) and w["latest"] == iso(1)
       and w["again"] == 0 and off.F.get("1")["reported"] == {"first": iso(35), "last": iso(35), "seen": iso(10)}, (had, w, off.F.get("1")["reported"]))

    print("10. A services search: the sinkhole reports beside its devices are kept with the review as they were at the search")
    ssh = Install().send(code=SSH)
    ssh.decide()
    ssh.stores["comms"].days = {D20: Day(D20, [])}                                     # the calls have left memory since
    t = ssh.report()
    data = json.loads(t["report: the PDF's text"])[0][0][0]
    ok("its report still counts Alpha Net's 9 devices in two or more reports, by its own sinkhole calls", data["kpis"]["devices"] == 9 == data["kpis"]["also"]
       and "Sinkhole HTTP" in " ".join(data["findings"]), data["findings"])
    clean("... and holds nothing of the other network", t)

    print("10b. The addresses in those entries stay in the kept file: no answer to a researcher or to management holds one")
    for what, networks in (("one organisation", (OWN,)), ("no single organisation", ())):
        inst = Install().send(code=SSH, networks=networks)
        entries = combos.sink_calls(inst.sv.matcher(inst.book.get(SSH), "2026-12-20"), {e["ip"] for e in SVC[D20] if e["report"] == "scan_ssh"}, "2026-12-20", True)
        kept = os.path.join(inst.book.review_paths["store"], "1.json")
        with open(kept, encoding="utf-8") as fh:
            stored = json.load(fh)
        calls = [c for d in stored["by_day"].values() for c in d.get("calls") or []]
        ok(f"NEGATIVE, finding for {what}: the entries hold the devices' addresses, are in the kept file, and the analyst's page does show addresses",
           entries and len(addresses(json.dumps(entries))) == 136 and sorted(c["ip"] for c in calls if c["extracted_date"] == "2026-12-20") == sorted(e["ip"] for e in entries)
           and addresses(inst.call(ANA, f"/api/combos/search/{inst.jid}")[1].decode()), (len(entries), len(calls)))
        ok("... no device is in it for the first time: each has its infections, issues and ports kept there already", {c["ip"] for c in calls} <= set(stored["flags"]),
           sorted({c["ip"] for c in calls} - set(stored["flags"]))[:3])
        ok("... that file is its owner's only: 0600 in a folder of 0700", (os.stat(kept).st_mode & 0o777, os.stat(os.path.dirname(kept)).st_mode & 0o777) == (0o600, 0o700),
           (oct(os.stat(kept).st_mode), oct(os.stat(os.path.dirname(kept)).st_mode)))
        with inst.F.lock:                                     # the researcher follows it, as one who answered with its code does
            inst.F._load()
            inst.F.data["items"]["1"]["participants"].append(RES)
            inst.F._save()
        got = without_hosts(inst, "sent")
        inst.pages("sent")                                    # findings over time has counted
        inst.decide()
        got.update(without_hosts(inst, "decided"))
        held = {k: addresses(t) for k, (_, t) in got.items() if addresses(t)}
        ok(f"finding for {what}: no address, dotted or decimal, in any of the {len(got)} answers to a researcher or management", not held, {k: v[:2] for k, v in held.items()})
        told = {k: t for k, (st, t) in got.items() if st == 200}
        drilled = inst.F.get("1")["review"]["drill_code"]
        due = [(who, p) for who in ("researcher", "management") for p in ("/api/findings?state=all", "/api/findings/watch", f"/api/combo-codes/{SSH}", f"/api/intel/acode/{drilled}")]
        missing = [(when, who, p) for when in ("sent", "decided") for who, p in [*due, ("management", "/api/review/1")] if len(told.get(f"{when}, {who}: {p}", "")) < 60]
        ok("... the finding, its days, its codes and (management) its review were really answered, before and after the decision", not missing
           and all(json.loads(told[f"{when}, {who}: /api/findings?state=all"])["findings"][0]["review"]["researcher"]["devices"] == (9 if networks else 136)
                   for when in ("sent", "decided") for who in ("researcher", "management")), missing)
        shut = {k: st for k, (st, _) in got.items() if "/api/combos/search/" in k or k.endswith("/report")}
        ok("... the search itself and the report were refused to both", set(shut.values()) == {403}, {k: st for k, st in shut.items() if st != 403})
        inner = {k: sorted(keys_of(json.loads(t)) & {"of", "_seen_in", "ips", "calls", "sent", "all_patterns"}) for k, t in told.items() if t.startswith("{")}
        ok("... none carries a map or a list of devices", not any(inner.values()), {k: v for k, v in inner.items() if v})

    print("11. The report of a search over a range of days names those days, whatever is in memory when it is made")
    for what, where in (("a stored range", {"from": "2026-12-18", "to": "2026-12-20"}), ("the days in memory", {})):
        past = Install().send(**where)
        past.decide()
        later = {D20 + timedelta(days=n): Day(D20 + timedelta(days=n), []) for n in (5, 7)}
        for store in past.stores.values():
            store.kept, store.days = dict(store.days), later                           # the database still has the days searched
        out = past.files("report", past.zip(ADV, "/review/1/report"))
        text = out["report: the PDF's text"]
        ok(f"{what}: the period of the report is the searched one, never the days in memory now", "2026-12-18 to 2026-12-20" in json.loads(text)[0][0][0]["headline"]
           and not any(d in t for d in ("2026-12-25", "2026-12-27") for t in out.values()), re.findall(r"[^.\"]*2026-12-2[57][^.\"]*", text)[:3])
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
