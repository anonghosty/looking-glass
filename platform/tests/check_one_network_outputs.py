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
name Alpha Net's own. And what is said of a device is of the day searched, in memory or not. DB-free, made-up people and documentation addresses.
Run: tests/check_one_network_outputs.py (its own #! line keeps byte code out of the tree)"""
import collections
import copy
import csv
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

import across_tally  # noqa: E402
import acodes  # noqa: E402
import advisory  # noqa: E402
import combo_pdf  # noqa: E402
import combo_review  # noqa: E402
import combos  # noqa: E402
import combos_pattern  # noqa: E402
import counting_keys  # noqa: E402
import finding_watch  # noqa: E402
import findings  # noqa: E402
import intel  # noqa: E402
import services_intel  # noqa: E402

REAL_PDF = combo_pdf.build                                # the drawing itself: Install puts its own in its place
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
    """One pattern field, Product: the made-up record's "product" (none in most rows)."""

    def fields_for(self, base):
        return [{"label": "Product", "kind": "product", "field": "product"}]

    def items(self, base, e, fields):
        return [("Product", e["product"])] if e.get("product") else []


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
        self.flags_by_day = False                          # True: a device's names are of the day asked for, as app.py gives them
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
            people, intel=types.SimpleNamespace(index=lambda scope=None: {"by": {}, "xcombos": {}}), store=stores["comms"], svc_matcher=sv.matcher, svc=lambda: sv,
            collections=lambda section: list(LABELS if section == "infections" else TITLES), svc_store=stores["services"], labels=lambda: {**LABELS, **TITLES}, fetch=self.stored, notes=notes, scope_text=lambda: "made-up",
            explain=lambda s, n: {"name": n}, build_pdf=lambda spec: self.plain.append(copy.deepcopy(spec)) or b"%PDF-plain",
            can_note=lambda: False, shapes=lambda: None, country=lambda: "Kenya", title_of=lambda n: TITLES.get(n, n), replay_now=now,
            impact_of=advisory.Impact(ROOT).of_names,      # as app.py gives it: 10a really draws the report, with every word of a flag
            host_flags=lambda hosts, day=None, load=True: sv.host_flags(hosts, day if self.flags_by_day else "memory", load),
            cross=lambda hosts, scope="memory", data=None: sv.for_hosts(hosts, scope=scope, data=data)))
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
                                       cross=lambda hosts, with_hosts=False, scope=None, data=None: sv.for_hosts(hosts, with_hosts=with_hosts, scope=scope, data=data)))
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

    def stored(self, section, cols, day):
        """The records of a day no longer in memory, of the collections asked for only (intel_match_api._combo_fetch)."""
        comms = section == "infections"
        kept = getattr(self.stores["comms" if comms else "services"], "kept", {}).get(day)
        return [e for e in kept.events if e["source" if comms else "report"] in cols] if kept else []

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


def kept_before(inst, fid="1"):
    """The review and its kept search as the version before 2026-12-21 kept them: no sinkhole calls, no tally, no word on the
    days looked at. The calls it had."""
    kept = os.path.join(inst.book.review_paths["store"], f"{fid}.json")
    with open(kept, encoding="utf-8") as fh:
        stored = json.load(fh)
    had = [c for d in stored["by_day"].values() for c in d.pop("calls", [])]
    stored.pop("elsewhere", None)
    with open(kept, "w", encoding="utf-8") as fh:
        json.dump(stored, fh)
    with inst.F.lock:
        inst.F._load()
        inst.F.data["items"][fid]["review"]["analyst"].pop("tally", None)
        inst.F._save()
    return had


def drawn_figures(inst, who=ADV, path="/review/1/report"):
    """The really drawn report (of the review): ({tile: its number} of page 1, (number, words) of the Across reports page)."""
    inst.zip(who, path)
    data, meta = inst.drawn[-1]
    doc, tiles, heroes = combo_pdf.AnalystDoc, [], []
    kpis, hero = doc.kpis, doc.hero                        # the parent class's: put on this one for the moment, then taken off
    doc.kpis = lambda self, y, t, *a, **k: tiles.extend(t) or kpis(self, y, t, *a, **k)
    doc.hero = lambda self, x, y, w, items: heroes.append(items[0][:2]) or hero(self, x, y, w, items)
    try:
        REAL_PDF(data, meta)
    finally:
        del doc.kpis, doc.hero
    return {t[1]: t[0] for t in tiles}, heroes[0] if heroes else None


def drawn_words(inst, path="/review/1/report", who=ADV):
    """Every line the really drawn PDF at this address (the report of the review) writes as text."""
    inst.zip(who, path)
    doc, said, text = combo_pdf.AnalystDoc, [], combo_pdf.AnalystDoc.text
    doc.text = lambda self, x, y, t, *a, **k: said.append(str(t)) or text(self, x, y, t, *a, **k)
    try:
        REAL_PDF(*inst.drawn[-1])
    finally:
        del doc.text
    return said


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


D10, D19 = D20 - timedelta(days=10), D20 - timedelta(days=1)
ON10 = {"from": "2026-12-10", "to": "2026-12-10"}
CALLS = (services_intel.SINK, ["Infection: examplebot"])


def service_on(hosts, day, report="scan_ssh", port=22, issues=(), severity=""):
    """Services records of these devices on one day."""
    return [{"id": f"{report}{day:%m%d}-{h}", "extracted_date": day.date().isoformat(), "timestamp": (day + timedelta(hours=3)).isoformat(),
             "_t": day.timestamp(), "ip": h, "report": report, "report_label": TITLES[report], "asn": "64501", "region": "Alphaland",
             "city": "Town", "geo": "KE", "port": port, "protocol": "tcp", "issues": list(issues), "product": "", "severity": severity} for h in hosts]


class NoDatabase(dict):
    """The days a store's database holds, when it does not answer."""

    def get(self, *a):
        raise OSError("made up: the database does not answer")


def leave(inst, day):
    """That day is no longer in memory: the database still has it."""
    for store in inst.stores.values():
        store.kept = {**getattr(store, "kept", {}), day: store.days.pop(day)}


def two_days(in_memory):
    """Three devices in the codes' own reports on the 10th and the 20th; each day says other things of them in their other reports."""
    def on(day, name, issue, cve, port, severity):
        other = [dict(e, id=f"n{e['id']}", source="event4_sinkhole_dns") for e in seen_on(MINE[:3], day, name)]
        return seen_on(MINE[:3], day) + other, service_on(MINE[:3], day, issues=["open-issue"]) + service_on(MINE[:3], day, "scan_http", port, [issue, cve], severity)
    (c10, s10), (c20, s20) = on(D10, "daybot", "day-issue", "CVE-2099-0001", 8443, "high"), on(D20, "laterbot", "later-issue", "CVE-2099-0002", 9443, "critical")
    inst = Install({D10: c10, D20: c20}, {D10: s10, D20: s20})
    inst.flags_by_day = True
    if not in_memory:
        leave(inst, D10)
    return inst


def put_across(inst, code, part):
    """A code across reports, known here: the devices in SSH that also carry this part."""
    inst.book.put(code, {"code": code, "kind": "x", "section": "services", "name": "scan_ssh", "parts": [("scan_ssh", []), part]})
    return code


def code_for(inst, kind):
    if kind == "a services report":
        return SSH
    if kind == "an infection":
        return CODE
    if kind == "a services code across reports":
        return put_across(inst, inst.sv.sink_code("scan_ssh", "examplebot"), CALLS)
    if kind == "an issue":
        inst.book.record("issues", "open-issue", TITLES["scan_ssh"], [()])
        return intel.combo_code("issues", "open-issue", TITLES["scan_ssh"], ())
    if kind == "an analyst's selection":
        inst.book.acode_allowed = lambda c: True           # whose channel it is, is not asked here
        return inst.acodes.make_selection("services", service_on(MINE[:3], D10), SSH, "made-up selection")
    items = ["inf:examplebot", "rep:scan_ssh"]
    combos_pattern.HOOKS.update(days=lambda: [{"day": "2026-12-10", "items_of": {h: items for h in MINE[:3]}}], find=lambda c, ds, _q: (ds[0], {"items": items}, [], "KP"))
    return "LG-KP-0A0B0C0D0E"


def said_of(label, text, ports=True):
    """What two_days() says of the devices on the 10th is in the text, and nothing it says of them on the 20th."""
    lacks = [w for w in ("daybot", "day-issue", "CVE-2099-0001", *(["8443/tcp"] if ports else [])) if w not in text]
    other = [w for w in ("laterbot", "later-issue", "CVE-2099-0002", "9443") if w in text]
    ok(label, not lacks and not other, {"not there": lacks, "of the 20th": other})


def files_of(label, texts, start):
    """said_of the devices file (its columns about each device) and of the PDF's devices table, with the severities."""
    rows_ = list(csv.DictReader(io.StringIO(next(t for n, t in texts.items() if n.startswith(start) and n.endswith("_devices.csv")).split("\n", 1)[1])))
    said_of(f"{label} devices file (CSV)", json.dumps([[r[c] for c in ("infections", "issues", "cves", "all_ports_and_services")] for r in rows_]))
    data = json.loads(texts[f"{start}: the PDF's text"])[0][0][0]
    said_of(f"{label} devices table (PDF), with the severities", json.dumps([[d["flags"] for d in data["devices"]], data["ref_levels"]]))
    ok(f"{label} severity of that day's issue (PDF)", data["ref_levels"].get("day-issue") == "high", data["ref_levels"])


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
       x["reported"] == {"first": iso(35), "last": iso(35), "seen": iso(35), "own": True} and new.watch.act_until(x) == iso(5), (x["reported"], new.watch.act_until(x)))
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
       and w["again"] == 0 and off.F.get("1")["reported"] == {"first": iso(35), "last": iso(35), "seen": iso(10), "own": True}, (had, w, off.F.get("1")["reported"]))
    lost = earlier().send()
    opened(lost, 40, first=iso(35), last=iso(20), seen=iso(20))                        # as the version before kept it
    lost.stores["comms"].days = {ago(1): Day(ago(1), [])}                              # and its records are gone since
    for _ in range(400):
        w = lost.js(MAN, "/api/findings/watch")["findings"]["1"]
        if w["state"] != "counting" and not w.get("stale"):
            break
        time.sleep(0.02)
    f = lost.js(MAN, "/api/findings?state=all")["findings"][0]
    ok("records that can no longer be read: no page is given the kept days, and its act-by date stays", w["state"] == "none"
       and w["reported_first"] == w["reported_last"] == "" and f["reported"] == {} and w["act_until"] == iso(-10), (w, f["reported"]))
    lost.F.set_reported("1", iso(35), iso(20), iso(20))                                # days nobody counted from its own devices
    ok("... days given without that word are not shown either", "own" not in lost.F.get("1")["reported"]
       and lost.js(MAN, "/api/findings?state=all")["findings"][0]["reported"] == {}, lost.F.get("1")["reported"])
    gone = earlier().send()
    both = gone.acodes.make_selection("comms", [e for d in gone.stores["comms"].days.values() for e in d.events], CODE, "the whole selection")
    os.remove(os.path.join(gone.book.review_paths["store"], "1.json"))                 # its kept search is gone, a code of every network is left
    with gone.F.lock:
        gone.F._load()
        gone.F.data["items"]["1"].update(codes=[CODE, both])
        gone.F._save()
    opened(gone, 40, first=iso(35), last=iso(20), seen=iso(20))
    w = json.loads(gone.pages("gone")["gone: /api/findings/watch"])
    f = gone.js(MAN, "/api/findings?state=all")["findings"][0]
    ok("its kept search gone, counted from a code of the whole selection: its own 14 devices and their day, never the kept one", w["devices"] == 14
       and w["reported_last"] == iso(35) and f["reported"] == {"first": iso(35), "last": iso(35)} and w["act_until"] == iso(-10), (w, f["reported"]))

    print("10. A services search: the sinkhole reports beside its devices are kept with the review as they were at the search")
    ssh = Install().send(code=SSH)
    ssh.decide()
    ssh.stores["comms"].days = {D20: Day(D20, [])}                                     # the calls have left memory since
    t = ssh.report()
    data = json.loads(t["report: the PDF's text"])[0][0][0]
    ok("its report still counts Alpha Net's 9 devices in two or more reports, by its own sinkhole calls", data["kpis"]["devices"] == 9 == data["kpis"]["also"]
       and "Sinkhole HTTP" in " ".join(data["findings"]), data["findings"])
    clean("... and holds nothing of the other network", t)

    print("10a. A services review an earlier version kept, without its devices' sinkhole calls")
    only_ssh = {D18: [], D20: [e for e in SVC[D20] if e["report"] == "scan_ssh"]}
    uncalled = {d: [e for e in evs if e["src_ip"] not in MINE] for d, evs in COMMS.items()}
    none_said, looked = "None of these devices was seen in another report", "the network communications reports looked at are those of the days that were in memory at the search"
    for what, comms, svc, n in (("in no other services report", None, only_ssh, 9), ("3 of them in Accessible HTTP too", None, None, 9),
                                ("NEGATIVE: none of its devices called a sinkhole", uncalled, only_ssh, 0)):
        inst = Install(comms, svc).send(code=SSH, tick=lambda name: False)
        had = kept_before(inst)
        inst.decide()
        t = inst.report()
        data = json.loads(t["report: the PDF's text"])[0][0][0]
        said = " ".join(data["findings"])
        ok(f"{what}: {n} of 9 devices in other reports, and the words agree", had and data["kpis"]["devices"] == 9 and data["kpis"]["also"] == n
           and none_said not in said and looked in said and ("9 of these devices were also seen in the network communications reports." in said) == (n == 9) and "sinkhole" not in said, (data["kpis"], said))
        clean("... and nothing of the other network", t)
    for what, before, figure in (("an earlier version's review", True, ("3", "devices also in other services reports")),
                                 ("NEGATIVE: a review of this version", False, ("9", "devices also in other reports"))):
        inst = Install().send(code=SSH, tick=lambda name: False)
        if before:
            kept_before(inst)
        inst.decide()
        tiles, across_page = drawn_figures(inst)
        ok(f"{what}: page 1 says 9 in other reports, and the Across reports page of the same PDF says of what its own number is",
           tiles.get("In other reports") == "9" and across_page == figure, (tiles, across_page))
    ssh_on = lambda hosts, day: [dict(e, id=f"{e['id']}-{day:%d}", extracted_date=day.date().isoformat(), _t=day.timestamp(),  # noqa: E731
                                      timestamp=(day + timedelta(hours=3)).isoformat()) for e in only_ssh[D20] if e["ip"] in hosts]
    inst = Install({D18: [], D20: seen_on(MINE[:2], D20)}, {D18: ssh_on(MINE[:1], D18), D20: ssh_on(MINE[1:3], D20)})
    inst.flags_by_day = True
    inst.send(code=SSH, tick=lambda name: False)
    new = inst.js(ANA, f"/api/combos/search/{inst.jid}")["summary"]["across"]["multi"]
    kept_before(inst)
    inst.decide()
    data = json.loads(inst.report()["report: the PDF's text"])[0][0][0]
    ok("a call of the 20th is not counted for a device seen in SSH on the 18th alone, in an earlier version's review as in a new search",
       data["kpis"]["devices"] == 3 and data["kpis"]["also"] == new == 1
       and "1 of these devices was also seen in the network communications reports." in data["findings"], (new, data["kpis"], data["findings"]))
    inst = Install({D18: seen_on(MINE[:1], D18), D20: []}, only_ssh).send(code=SSH, tick=lambda name: False)
    with open(os.path.join(inst.book.review_paths["store"], "1.json"), encoding="utf-8") as fh:
        stored = json.load(fh)
    inst.decide()
    data = json.loads(inst.report()["report: the PDF's text"])[0][0][0]
    said = " ".join(data["findings"])
    ok("a review of this version, no device in a sinkhole report that day and one with an infection of another day: that infection is not said of it",
       stored["flags"][MINE[0]]["infections"] == [] and not any("calls" in d for d in stored["by_day"].values())
       and data["kpis"]["also"] == 0 and none_said in said and looked not in said and "also seen in the network communications reports" not in said, (data["kpis"], said))
    inst = Install({D18: seen_on(THEIRS[:5], D18)}, {D20: only_ssh[D20]}).send(code=SSH, tick=lambda name: False)
    kept = os.path.join(inst.book.review_paths["store"], "1.json")
    with open(kept, encoding="utf-8") as fh:
        stored = json.load(fh)
    inst.decide()
    ok("a review of this version keeps that every searched day's own network communications were looked at", stored["elsewhere"] is False, stored["elsewhere"])
    for what, had in (("an earlier version, which kept that they were not", True), ("a version that did not keep it", False)):
        stored.pop("elsewhere", None)
        with open(kept, "w", encoding="utf-8") as fh:
            json.dump(dict(stored, elsewhere=True) if had else stored, fh)
        data = json.loads(inst.report()["report: the PDF's text"])[0][0][0]
        said = " ".join(data["findings"])
        ok(f"a review of {what}: the searched day's network communications were not in memory and no call was found: it says so, never that there was none",
           data["kpis"]["also"] == 0 and looked in said and none_said not in said, said)

    for what, where, want in (("the report day, its devices' calls of another day", {"where": "report"}, True), ("that day chosen by its date", {"from": "2026-12-20", "to": "2026-12-20"}, False)):
        inst = Install({D18: seen_on(MINE[:2], D18)}, {D20: only_ssh[D20]})
        inst.stores["comms"].kept = {D20: Day(D20, seen_on(THEIRS[200:205], D20))}         # the database has the day, with other devices
        inst.send(code=SSH, tick=lambda name: False, **where)
        with open(os.path.join(inst.book.review_paths["store"], "1.json"), encoding="utf-8") as fh:
            stored = json.load(fh)
        inst.decide()
        said = " ".join(json.loads(inst.report()["report: the PDF's text"])[0][0][0]["findings"])
        ok(f"a review of {what}: it keeps {'that they were not of the searched day' if want else 'that the day itself was looked at'}, and its report {'says it' if want else 'does not say otherwise'}",
           stored["elsewhere"] is want and (looked in said) is want, (stored["elsewhere"], said))
    inst = Install({D18: seen_on(MINE[:2], D18)}, {D20: only_ssh[D20]})
    code = inst.acodes.make_selection("services", only_ssh[D20], SSH, "the report day's selection")
    for store in inst.stores.values():
        store.kept = NoDatabase()
    _, s = inst.search(code)
    ok("an analyst's selection of the report day, the other platform's report day before it, the database not answering: it is answered from memory",
       s["state"] == "done" and s["summary"]["devices"] == len(only_ssh[D20]), (s["state"], s["error"]))

    print("10a2. A code for a set of network communications reports only: its devices are kept with the review, and reported")
    inst = Install({D20: [e for e in COMMS[D20] if e["src_ip"] in MINE[:5]]}, {D18: [], D20: [e for e in SVC[D20] if e["ip"] not in MINE]})
    of_, made_ = services_intel.set_codes([services_intel.EVERY], (), True)
    set_ = of_(("Sinkhole DNS", "Sinkhole HTTP"), 5)["code"]
    services_intel.record_sets(inst.book.record, made_)
    inst.send(code=set_)
    inst.decide()
    got = inst.report()
    data = json.loads(got["report: the PDF's text"])[0][0][0]
    ok("its 5 devices are in the report made from the kept review (their records are of the other platform)",
       data["kpis"]["devices"] == 5 and all(any(h in t for n, t in got.items() if n.endswith("_devices.csv")) for h in MINE[:5]), data["kpis"])
    ok("... and no day is said to be left out: the day in memory for one platform only was searched too", not any("Not searched" in p for p in data["findings"]), data["findings"])

    print("10aa. The advisory lists the network communications reports that named the infection, each with its own impact, and no other")
    HONEY, BRUTE = "event4_honeypot_brute_force", "ssh-brute-force"
    honey = lambda hosts: [dict(e, id=f"h-{e['id']}", source=HONEY) for e in seen_on(hosts, D20, BRUTE)]  # noqa: E731

    def named_reports(inst):
        """(the keys of its reports that are not services reports, its impact flags) of Alpha Net's advisory."""
        a = inst.js(ADV, f"/api/advisory/1/net?network={OWN.replace(' ', '%20')}")["advisory"]
        return sorted(r["key"] for r in a["reports"] if not r["key"].startswith("scan_")), {i["flag"] for r in [a["impact"]] for i in r}

    def stored_sent(inst, change):
        with inst.F.lock:
            inst.F._load()
            change(inst.F.data["items"]["1"]["review"])
            inst.F._save()

    apart = {D18: [], D20: honey(MINE[:3]) + seen_on(MINE[3:5], D20) + seen_on(THEIRS[:5], D20)}
    both_on = {D18: [], D20: honey(MINE[:3]) + seen_on(MINE[:5] + THEIRS[:5], D20)}
    every_sink = sorted(k for k, _ in advisory.Impact(ROOT).sinkhole_reports())
    # a label the report list does not have is the collection's own name: both ways a search can name the report
    for how in ("by its collection's name", "by its label"):
        if how == "by its label":
            LABELS[HONEY] = "Honeypot Brute Force"
        inst = Install(apart).send(code=SSH, tick=lambda name: name == BRUTE)
        inst.decide()
        got, flags = named_reports(inst)
        ok(f"a name only a honeypot report gave, {how}: that report and attacking, no sinkhole report and not compromised", got == [HONEY] and "attacking" in flags
           and not flags & {"infected", "botnet"}, (got, flags))
    part_of = {"code": "LG-X-0A0B0C0F", "hosts": 3, "parts": [{"report": services_intel.SINK, "title": "", "items": [f"Infection: {BRUTE}"]}], "devices": [{"ip": h} for h in MINE[:3]]}
    stored_sent(inst, lambda rv: rv.update(sent=[part_of], sent_infections=[]))
    got, flags = named_reports(inst)
    ok("... and so for a pattern's part that names it, from the calls kept with the review", got == [HONEY] and "infected" not in flags, (got, flags))
    inst = Install(apart).send(code=SSH, tick=lambda name: name == "examplebot")
    inst.decide()
    got, flags = named_reports(inst)
    ok("NEGATIVE: a name a sinkhole report gave: that sinkhole report, compromised, no honeypot", got == ["event4_sinkhole_http"] and "infected" in flags and "attacking" not in flags, (got, flags))
    inst = Install(both_on).send(tick=lambda name: name == BRUTE)
    inst.decide()
    got, _ = named_reports(inst)
    ok("an infection's search with a honeypot's name ticked beside it: its own sinkhole report and the honeypot's, no third", got == [HONEY, "event4_sinkhole_http"], got)
    inst = Install(apart).send(code=SSH, tick=lambda name: name == BRUTE)
    kept_before(inst)
    stored_sent(inst, lambda rv: [d.pop("named_in", None) for i in rv["sent_infections"] for d in i["devices"]])
    inst.decide()
    got, _ = named_reports(inst)
    ok("a finding an earlier version sent, which did not keep the reports: its list is as it was", got == every_sink, got)
    del LABELS[HONEY]

    print("10b. The addresses in those entries stay in the kept file: no answer to a researcher or to management holds one")
    for what, networks in (("one organisation", (OWN,)), ("no single organisation", ())):
        inst = Install().send(code=SSH, networks=networks)
        entries = combos.sink_calls(inst.sv.matcher(inst.book.get(SSH), "2026-12-20"), {e["ip"] for e in SVC[D20] if e["report"] == "scan_ssh"}, "2026-12-20")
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
        says = combos.FACTS_DAY.format("with this combination")
        ok(f"{what}: the report made later says of which day a device's row is, as the search did: its data, and under the drawn table", past.whole and
           json.loads(text)[0][0][0].get("facts_day") == says == past.js(ANA, f"/api/combos/search/{past.jid}")["summary"].get("facts_day")
           and says in drawn_words(past), json.loads(text)[0][0][0].get("facts_day"))
        kept = os.path.join(past.book.review_paths["store"], "1.json")
        with open(kept, encoding="utf-8") as fh:
            stored = json.load(fh)
        stored.pop("facts_day", None)
        with open(kept, "w", encoding="utf-8") as fh:
            json.dump(stored, fh)
        ok(f"{what}: a finding kept without it: its report does not say it", says not in " ".join(past.files("report", past.zip(ADV, "/review/1/report")).values()))
    print("11a. The advisory's own table has the records of every searched day: it says so, in its own words")
    analysts, own = combos.FACTS_DAY.format("with this combination"), combos.advisory_days({"kind": "r"})
    for what, where, several in (("several days", {"from": "2026-12-18", "to": "2026-12-20"}, True), ("one day", {"from": "2026-12-20", "to": "2026-12-20"}, False)):
        inst = Install().send(code=SSH, **where)
        inst.decide()
        q = f"?network={OWN.replace(' ', '%20')}"
        said = " ".join(drawn_words(inst, f"/advisory/1/preview{q}"))
        ok(f"a search of {what}: the drawn PDF {'holds' if several else 'does not hold'} the advisory's sentence, and not the analysts'", (own in said) is several and analysts not in said
           and MINE[0] in said, said[:1500])
        page = json.loads(inst.zip(ADV, f"/api/advisory/1/net{q}"))["advisory"]
        ok("... and so does its page", page.get("days_line") == (own if several else "") and analysts not in json.dumps(page), page.get("days_line"))
    inst = Install({D19: seen_on(MINE[:3], D19), D20: seen_on(MINE[:3], D20)}, {D19: [], D20: []}).send(code=CODE, **{"from": "2026-12-19", "to": "2026-12-20"})
    inst.decide()
    said = " ".join(drawn_words(inst, f"/advisory/1/preview{q}"))
    ok("an infection's code: the same sentence, which keeps the last day apart from what was chosen of any searched day",
       own in said and own.startswith("Ports, issues, CVEs and infections: of every searched day with this combination, ")
       and 0 < own.find("other reports showed on its last day") < own.find("chosen for this advisory from any searched day"), said[:1500])
    r = inst.js(ADV, "/api/advisory/1/net", {"network": OWN, "subject": "Made-up subject", "recipients": ["desk@example.org"], "insights": True})
    said = " ".join(drawn_words(inst, f"/advisory/1/preview{q}"))
    at = [said.find(x) for x in ("Affected IP addresses (3)", own, "The IP addresses with the most records", analysts)]
    ok("with the insights added both sentences are in one document, each once and under its own table", r["_status"] == 200 and -1 not in at and at == sorted(at)
       and said.count(own) == said.count(analysts) == 1 and all(h in said[a:b] for h in MINE[:3] for a, b in (at[:2], at[2:])), (at, said[:1500]))
    with open(os.path.join(ROOT, "static", "js", "advisory.js"), encoding="utf-8") as fh:
        script = fh.read()
    ok("... which writes it under the table", 0 < script.find('w.append(t); dc.append(w);') < script.find('if (a.days_line) dc.append(el("p", "av-sub", a.days_line));'))

    print("11b. What the advisory names under Affected is on the devices it was ticked for: its page, its PDF and its devices file say the same")
    KINDS, DAYS = ("cves", "issues", "infections"), {"from": "2026-12-19", "to": "2026-12-20"}
    FIRST = {"cves": "CVE-2099-0001", "issues": "first-day-issue", "infections": "firstbot"}

    def first_day_only(n, theirs=()):
        """n of Alpha Net's devices over two days: what FIRST says is of the first two (and of theirs), on the first day only."""
        hosts, found = MINE[:n], [FIRST["issues"], FIRST["cves"]]
        other = lambda day, **k: [dict(e, asn="64500", region="Markershire") for e in service_on(theirs, day, **k)]  # noqa: E731
        inst = Install({D19: seen_on([*MINE[:2], *theirs], D19, FIRST["infections"]), D20: seen_on(MINE[2:4], D20, "lastbot")},
                       {D19: service_on(hosts, D19, issues=["open-issue"]) + service_on(MINE[:2], D19, "scan_http", 8080, found) + other(D19)
                        + other(D19, report="scan_http", port=8080, issues=[*found, "marker-issue"]),
                        D20: service_on(hosts, D20, issues=["open-issue"]) + service_on(MINE[2:4], D20, "scan_http", 80, ["last-day-issue"]) + other(D20)})
        inst.flags_by_day = True
        return inst

    def told(inst):
        """({where: {device: {kind: [names]}}} of the advisory's page, PDF and devices file, what is under Affected, the file's rows, all three as text)."""
        t = inst.advisory(lists=False)
        page, pdf = json.loads(t["advisory: page"])["advisory"], json.loads(t["advisory file: the PDF's text"])[0][0][1]["advisory"]
        text = next(v for k, v in t.items() if k.startswith("advisory file") and k.endswith("_devices.csv")).split("\n", 1)[1]
        rows_ = list(csv.DictReader(io.StringIO(text)))
        by = {w: {d["ip"]: {k: d[k] for k in KINDS} for d in ds} for w, ds in (("page", page["devices"]), ("PDF", pdf["devices"]))}
        by["devices file"] = {r["ip"]: {k: [v for v in r[k].split(", ") if v] for k in KINDS} for r in rows_}
        return by, {"cves": pdf["cves"], "issues": pdf["issues"], "infections": pdf["categories"]}, rows_, json.dumps([page, pdf]) + text

    on = lambda devices, kind, name: sorted(h for h, d in devices.items() if name in d[kind])  # noqa: E731
    pattern_of = {"code": "LG-X-0A0B0C0F", "hosts": 2, "devices": [{"ip": h} for h in MINE[:2]],
                  "parts": [{"report": services_intel.SINK, "title": "Network communications", "items": [f"Infection: {FIRST['infections']}"]},
                            {"report": services_intel.ISSUE, "title": "Issues found", "items": [f"Issue: {FIRST['issues']}", FIRST["cves"]]}]}
    for what, n, pattern in (("4 devices", 4, False), ("12 devices, listed in the file only", 12, False), ("ticked through an across-report pattern", 4, True)):
        inst = first_day_only(n).send(code=SSH, **DAYS)
        inst.decide()
        if pattern:
            stored_sent(inst, lambda rv: rv.update(sent=[pattern_of], sent_infections=[], sent_issues=[]))
        by, affected, rows_, _ = told(inst)
        ok(f"{what}: the page, the PDF and the devices file name the same on every device", by["page"] == by["PDF"] == by["devices file"] and len(by["PDF"]) == (2 if pattern else n), by)
        ok("... what was of the first day only is under Affected and on exactly its two devices",
           all(FIRST[k] in affected[k] and on(d, k, FIRST[k]) == sorted(MINE[:2]) for k in KINDS for d in by.values()), (affected, by))
        ok("... every name under Affected is on a device", not [v for k in KINDS for v in affected[k] if not all(on(d, k, v) for d in by.values())], (affected, by))
        said = " ".join(drawn_words(inst, f"/advisory/1/preview{q}"))
        ok("... and the days are said in the PDF, once, for the file too: it has no column of one day", said.count(own) == 1 and "facts_day" not in rows_[0]
           and ("attached CSV file" in said) is (n > 10), (said[:1500], list(rows_[0])))
        if not pattern:
            ticks = {("infections" if k == "infections" else "cves" if x["name"].startswith("CVE-") else "issues", x["name"]): x["hosts"]
                     for k in ("infections", "issues") for x in inst.whole[k]}
            ok("... as many devices each as the list it was ticked in said", len(ticks) == 6 and all(len(on(by["PDF"], *t_)) == n_ for t_, n_ in ticks.items()), ticks)
    for what, tick, choice in (("nothing ticked", lambda name: False, "both"), ("ticked, and management took the researcher's view only", lambda name: True, "researcher")):
        inst = first_day_only(4).send(code=SSH, tick=tick, **DAYS)
        inst.decide(choice)
        by, affected, _, text = told(inst)
        ok(f"NEGATIVE, {what}: nothing of the first day only, under Affected, on a device or in the file; the last day's is there",
           not [v for v in FIRST.values() if v in text] and all(on(d, "issues", "last-day-issue") == sorted(MINE[2:4]) for d in by.values()), (affected, by))
    inst = first_day_only(4, THEIRS[:3]).send(code=SSH, networks=(), **DAYS)
    inst.decide()
    held = {x["name"]: {d["ip"] for d in x["devices"]} for x in inst.F.get("1")["review"]["sent_issues"]}
    by, affected, _, text = told(inst)
    ok("NEGATIVE: the same issue ticked for another organisation's devices too: the finding holds them, this advisory only its own",
       held[FIRST["issues"]] == {*MINE[:2], *THEIRS[:3]} and all(on(d, "issues", FIRST["issues"]) == sorted(MINE[:2]) for d in by.values())
       and set(addresses(text)) == set(MINE[:4]) and not [m for m in ("marker-issue", OTHER, "64500") if m in text], (held, addresses(text), affected))
    inst = first_day_only(4).send(code=SSH, **DAYS)
    inst.decide()
    stored_sent(inst, lambda rv: [x.pop("devices") for x in rv["sent_issues"]])
    by, affected, _, _ = told(inst)
    ok("an older finding that kept no devices with its ticks: no device is guessed, and the name is not under Affected",
       not [k for k in ("cves", "issues") if FIRST[k] in affected[k] or any(on(d, k, FIRST[k]) for d in by.values())], (affected, by))
    # one day, the only one in memory, 4 and 12 devices: written out as v2026.12.21 gives it
    released = {**{h: ("", "open-issue", "") for h in MINE[:12]}, **{h: ("", "last-day-issue, open-issue", "lastbot") for h in MINE[2:4]}}
    for n in (4, 12):
        inst = first_day_only(n)
        leave(inst, D19)
        inst.send(code=SSH, **{"from": "2026-12-20", "to": "2026-12-20"}).decide()
        by, affected, rows_, _ = told(inst)
        want = {h: released[h] for h in MINE[:n]}
        ok(f"a search of one day, {n} devices: the advisory's page, PDF and devices file are the released version's",
           {r["ip"]: tuple(r[k] for k in KINDS) for r in rows_} == want and all({h: tuple(", ".join(d[k]) for k in KINDS) for h, d in by[w].items()} == want for w in ("page", "PDF"))
           and affected["cves"] == [] and sorted(affected["issues"]) == ["last-day-issue", "open-issue"] and affected["infections"] == ["lastbot"]
           and list(rows_[0])[:19] == ["ip", "host_name", "ports", "all_ports_and_services", "asn", "network", "country", "region", "city", "records", "days", "first_seen",
                                       "last_seen", "reports", "also_seen_in", "infections", "issues", "cves", "other_days"], (affected, by, list(rows_[0])))
        ok("... and its PDF says nothing of several days", "searched day" not in " ".join(drawn_words(inst, f"/advisory/1/preview{q}")))

    print("12. A search of a day that is no longer in memory: what is said of each device is of that day, for every kind of code")
    for kind in ("a services report", "a services code across reports", "an infection", "an issue"):
        for where, in_memory in (("in memory", True), ("in the database only", False)):
            inst = two_days(in_memory)
            inst.send(code=code_for(inst, kind), tick=lambda name: False, **ON10)
            with open(os.path.join(inst.book.review_paths["store"], "1.json"), encoding="utf-8") as fh:
                said_of(f"code of {kind}, the day {where}: kept with the finding", json.dumps(json.load(fh)["flags"]))
            inst.decide()
            t = inst.advisory()
            said_of(f"code of {kind}, the day {where}: the advisory's Affected", t["advisory: page"], ports=False)
            files_of(f"code of {kind}, the day {where}: the advisory's", t, "advisory file")
    for kind in ("an analyst's selection", "a known pattern"):
        for where, in_memory in (("in memory", True), ("in the database only", False)):
            inst = two_days(in_memory)
            jid, _ = inst.search(code_for(inst, kind), **ON10)
            files_of(f"code of {kind}, the day {where}: the search's", inst.files("search", inst.zip(ANA, f"/api/combos/search/{jid}/download")), "search")
    print("12aa. An analyst's selection of the report day, two days in memory on both platforms: the analysis counts them together, and says so")
    inst = Install({D10: seen_on(MINE[1:2], D10, "daybot"), D20: seen_on(MINE[:1], D20, "laterbot")},
                   {D10: service_on(MINE[:3], D10, "scan_http"), D20: service_on(MINE[:3], D20)})
    inst.book.acode_allowed = lambda c: True               # whose channel it is, is not asked here
    jid, s = inst.search(inst.acodes.make_selection("services", service_on(MINE[:3], D20), SSH, "made-up selection"))
    more = inst.js(ANA, f"/api/combos/search/{jid}/enrich", {}).get("enrich") or {}
    text = inst.files("search", inst.zip(ANA, f"/api/combos/search/{jid}/download"))
    points = " ".join(json.loads(text["search: the PDF's text"])[0][0][0]["findings"])
    codes_of = lambda x: sorted(c["code"] for c in x.get("cross") or [])  # noqa: E731
    both, one = (inst.sv.for_hosts(set(MINE[:3]), scope=scope) for scope in ("memory", "2026-12-20"))
    ok("the 3 devices of the selection, each in two or more reports over the two days, and the two days are given with them", s["summary"]["devices"] == more.get("multi_hosts") == more.get("cross_total") == 3
       and more.get("any_of") == ["2026-12-10", "2026-12-20"], {k: more.get(k) for k in ("multi_hosts", "cross_total", "any_of")})
    ok("... the infections of both days", sorted(x["name"] for x in more.get("infections") or []) == ["daybot", "laterbot"], more.get("infections"))
    ok("... the LG-X codes are those of the two days together", len(codes_of(both)) == 3 and codes_of(more) == codes_of(both), (codes_of(more), codes_of(both)))
    ok("NEGATIVE: the report day alone gives other codes, for one device", len(codes_of(one)) == 1 and codes_of(one)[0] not in codes_of(both), (codes_of(one), codes_of(both)))
    ok("... its report says of which days both sentences are", "Where these devices were seen, on any of these days (2026-12-10, 2026-12-20): " in points
       and "Across reports: 3 of these devices are in two or more reports on any of these days, in 3 exact patterns; " in points, points)
    ok("... and so does the file of the other categories", any("in both on any of these days (2026-12-10, 2026-12-20)" in t for n, t in text.items() if n.endswith("_other_categories.csv")), sorted(text))
    print("12b. A day that one platform does not have: a pattern's search and an analyst's selection say it too, and so does the report made later")
    none_on10 = "No network communications reports are stored for: 2026-12-10."
    ssh = lambda day, hosts: service_on(hosts, day)  # noqa: E731
    late = lambda: Install({D18: seen_on(MINE[:3], D18)}, {D18: ssh(D18, MINE[:3]), D20: ssh(D20, MINE[3:5])})  # noqa: E731
    inst = late()
    code = code_for(inst, "a known pattern")
    have = {"2026-12-18": MINE[:3], "2026-12-20": MINE[3:5], "2026-12-10": []}
    combos_pattern.HOOKS["days"] = lambda: [{"day": d, "items_of": {h: ["inf:examplebot", "rep:scan_ssh"] for h in hs}} for d, hs in have.items()]
    _, s = inst.search(code, **{"from": "2026-12-20", "to": "2026-12-20"})
    ok("a pattern, that day chosen by its date: stopped, not loaded yet", s["state"] == "failed" and "network communications reports of 2026-12-20 are not loaded yet" in s["error"], (s["state"], s["error"]))
    combos_pattern.HOOKS["days"] = lambda: [{"day": d, "items_of": {h: ["inf:examplebot", "rep:scan_ssh"] for h in have.get(d, [])}} for d in ("2026-12-18", "2026-12-19", "2026-12-20")]
    _, s = inst.search(code, **{"from": "2026-12-18", "to": "2026-12-20"})
    # the network communications in memory end on the 18th: the 19th is later than them too
    ok("... in a range: its other day is searched, the two later than the newest network communications are named", s["state"] == "done" and s["summary"]["devices"] == 3
       and s["summary"].get("days_said") == ["Not searched: 2026-12-19, 2026-12-20. The network communications reports of these days are not loaded yet."], (s["state"], s["error"], (s["summary"] or {}).get("days_said")))

    class Asked(Install):
        """An installation that keeps which reports the database was asked for."""

        def stored(self, section, cols, day):
            self.__dict__.setdefault("asked", []).extend((section, c, day) for c in cols)
            return super().stored(section, cols, day)
    none_on20 = none_on10.replace("2026-12-10", "2026-12-20")
    for where, calls20 in (("the newest day later than the network communications", {}), ("NEGATIVE: both platforms have it", {D20: seen_on(MINE[3:5], D20)})):
        inst = Asked({D18: seen_on(MINE[:3], D18), **calls20}, {D18: ssh(D18, MINE[:3]), D20: ssh(D20, MINE[3:5])})
        jid, s = inst.search(code)
        got = inst.files("search", inst.zip(ANA, f"/api/combos/search/{jid}/download")) if s["state"] == "done" else {}
        table, pdf = next((t for n, t in got.items() if n.endswith("_devices.csv")), ""), got.get("search: the PDF's text", "")
        said = (none_on20 in ((s["summary"] or {}).get("days_said") or []), none_on20 in pdf, "days_without_network_communications" in table)
        ok(f"a pattern on the days in memory, {where}: every day is searched, 5 devices", s["state"] == "done" and s["summary"]["devices"] == 5, (s["state"], s["error"], (s["summary"] or {}).get("devices")))
        ok(f"... {'nothing is said of a day' if calls20 else 'that day is named on the page, in the PDF and in the devices file'}",
           said == ((False,) * 3 if calls20 else (True,) * 3) and bool(table and pdf) and (bool(calls20) or "None of these devices was seen in another report" not in pdf), (said, pdf[:600]))
        ok(f"... {'nothing is read' if calls20 else 'each report that day lacks is read once, and nothing else'}",
           sorted(getattr(inst, "asked", [])) == ([] if calls20 else sorted(("infections", c, D20) for c in LABELS)), getattr(inst, "asked", []))
    combos_pattern.HOOKS["days"] = lambda: [{"day": "2026-12-10", "items_of": {}}]
    inst = Install({D20: seen_on(MINE[:3], D20)}, {D10: ssh(D10, MINE[:3]), D20: ssh(D20, MINE[:3])})
    leave_services = inst.stores["services"]
    leave_services.kept = {D10: leave_services.days.pop(D10)}
    _, s = inst.search(code, **ON10)
    ok("... a day on which no device has it, without one platform's records: that is said beside the 0", s["state"] == "done" and s["summary"]["devices"] == 0
       and none_on10 in (s["summary"].get("days_said") or []), (s["state"], s["error"], (s["summary"] or {}).get("days_said")))
    _, s = inst.search(code_for(inst, "an analyst's selection"))
    ok("an analyst's selection of that day: the same sentence", s["state"] == "done" and none_on10 in (s["summary"].get("days_said") or []), (s["state"], s["error"], (s["summary"] or {}).get("days_said")))
    inst.send(code=SSH, **ON10)
    inst.decide()
    said = json.loads(inst.report()["report: the PDF's text"])[0][0][0]["findings"]
    ok("the report made later from the finding says it, and not that no device was seen in another report", none_on10 in said and not any("seen in another report" in t for t in said), said)
    combos_pattern.HOOKS.update(days=None, find=None)

    print("12a. ... the values it may be named with too: the report made from the kept search, and a value few devices carry in no output")
    six, two = MINE[:6], MINE[6:8]
    with_ = lambda hosts, product: [dict(e, product=product) for e in service_on(hosts, D10, "scan_http")]  # noqa: E731
    for where, in_memory in (("in memory", True), ("in the database only", False)):
        inst = Install({D10: [], D20: []}, {D10: service_on(six + two, D10) + with_(six, "ExampleServer") + with_(two, "OnlyTwoHaveThis"), D20: service_on(two, D20)})
        if not in_memory:
            leave(inst, D10)
        inst.send(tick=lambda name: False, code=SSH, **ON10)
        listed = lambda x: sorted((p["devices"], p["code"]) for p in x["patterns"])  # noqa: E731
        search = inst.js(ANA, f"/api/combos/search/{inst.jid}")
        own = listed(search["summary"]["across"])
        with open(os.path.join(inst.book.review_paths["store"], "1.json"), encoding="utf-8") as fh:
            texts = {"the kept search": fh.read(), "the page": json.dumps(search)}
        if in_memory:                                      # the day leaves memory before the report is made
            leave(inst, D10)
        inst.decide()
        rep = inst.report()
        ok(f"the day {where}: the search names the value 6 devices share, and the report made later has the same patterns and codes",
           "ExampleServer" in json.dumps(search["summary"]["across"]) and listed(json.loads(rep["report: the PDF's text"])[0][0][0]["across"]) == own,
           (own, json.loads(rep["report: the PDF's text"])[0][0][0]["across"]))
        texts.update({**rep, **inst.advisory()})
        ok(f"the day {where}: the value 2 devices carry is in no page, file, kept search, PDF or advisory", len(texts) > 9 and not [k for k, t in texts.items() if "OnlyTwoHaveThis" in t],
           [k for k, t in texts.items() if "OnlyTwoHaveThis" in t])

    print("13. ... and the lists across every category: what can be ticked for management, and what the analyst adds to the report")
    ssh10 = service_on(MINE[:3], D10, issues=["day-issue"])
    for what, others, in_memory in (("in memory, the devices on no other day", MINE[5:8], True), ("in the database only", MINE[5:8], False),
                                    ("in memory, the devices on the 20th too", MINE[:3], True)):
        inst = Install({D10: [], D20: []}, {D10: ssh10, D20: service_on(others, D20, issues=["later-issue"])})
        if not in_memory:
            leave(inst, D10)
        jid, s = inst.search(SSH, **ON10)
        names = [x["name"] for x in (s.get("preview") or {}).get("issues") or []]
        ok(f"the day {what}: the issue to tick is that day's", names == ["day-issue"], names)
        r = inst.js(ANA, f"/api/combos/search/{jid}/enrich", {})
        names = [x["name"] for x in (r.get("enrich") or {}).get("issues") or []]
        ok(f"the day {what}: the issue added to the report is that day's", names == ["day-issue"], (r["_status"], names))

    print("14. ... and the check of a closed finding: still affected, or dropped out")
    of_, combos.FINDING_STATE["of"] = combos.FINDING_STATE["of"], lambda c: [{"status": "closed"}]
    for where, in_memory in (("in memory", True), ("in the database only", False)):
        inst = Install({D10: [], D18: [], D20: []}, {D10: service_on(MINE[:5], D10), D20: service_on(MINE[5:8], D20),
                                                     D18: service_on(MINE[:3], D18, issues=["day-issue"]) + service_on(MINE[3:5], D18)})
        inst.book.acode_allowed = lambda c: True           # whose channel it is, is not asked here
        chosen = inst.acodes.make_selection("services", inst.stores["services"].days[D10].events, SSH, "made-up selection")
        if not in_memory:
            leave(inst, D18)
        code = put_across(inst, inst.sv.issue_code("scan_ssh", "day-issue"), (services_intel.ISSUE, ["Issue: day-issue"]))
        _, s = inst.search(code, **{"within": chosen, "from": "2026-12-18", "to": "2026-12-18"})
        line = next((ln for ln in s["log"] if ln.startswith("Of the selection's")), "")
        ok(f"the day {where}: 3 of the 5 devices carried it, 2 did not", "5 devices: 3 still affected" in line and ", 2 dropped out" in line, line or s["log"])
    combos.FINDING_STATE["of"] = of_

    print("15. ... and 'seen again in the latest report': the latest day's calls, not those of another day in memory")
    for what, calls19, calls20, want in (("no other day in memory", None, [], 0), ("the 19th in memory, when they did call", seen_on(MINE[:3], D19), [], 0),
                                         ("NEGATIVE: they called on the latest day", None, seen_on(MINE[:3], D20), 3)):
        inst = Install({D10: seen_on(MINE[:3], D10), D20: calls20, **({D19: calls19} if calls19 else {})},
                       {D10: service_on(MINE[:3], D10), D20: service_on(MINE[:3], D20)})
        inst.watching["svc_matcher"] = inst.sv.matcher
        inst.send(code=put_across(inst, inst.sv.sink_code("scan_ssh", "examplebot"), CALLS), tick=lambda name: False, **ON10)
        leave(inst, D10)
        w = json.loads(inst.pages("later")["later: /api/findings/watch"])
        ok(f"{what}: {want} of the 3 devices again", w.get("state") == "ready" and w.get("again") == want, w)

    print("16. The page's list across reports names each report by its title; its codes, its numbers, the CSV and the PDF are as before")
    ssh, http = service_on(MINE[:5], D20), service_on(MINE[:3], D20, "scan_http")
    new = [dict(e, id=f"n{e['id']}", report="scan_made_up", report_label="scan_made_up") for e in service_on(MINE[3:5], D20)]
    inst = Install({D20: []}, {D20: ssh + http + new})
    inst.send(tick=lambda name: False, code=SSH, where="memory")
    x = inst.js(ANA, f"/api/combos/search/{inst.jid}")["summary"]["across"]
    named = {q["report"]: q.get("title") for p in x["patterns"] for q in p["parts"]}
    ok("each report has its title beside its name", (named.get("scan_ssh"), named.get("scan_http")) == ("Accessible SSH", "Accessible HTTP"), named)
    ok("a report without a title is named by its own name", named.get("scan_made_up") == "scan_made_up", named)
    ok("the page's patterns carry counts, not their devices' addresses", len(x["patterns"]) == 2 and not any("ips" in p for p in x["patterns"]), [sorted(p) for p in x["patterns"]])
    ok("the codes are made of the reports' names, never of their titles, and the numbers are the devices'",
       sorted((p["devices"], p["code"] == intel.cross_code("services", "scan_ssh", [(q["report"], tuple(q["items"])) for q in p["parts"]])) for p in x["patterns"])
       == [(2, True), (3, True)] and (x["multi"], x["patterns_total"]) == (5, 2), x)
    inst.decide()
    texts = inst.report()
    drawn = json.loads(texts["report: the PDF's text"])[0][0][0]["across"]["patterns"]
    ok("the PDF is given the same codes, numbers and titles", [(p["code"], p["devices"], p["parts"]) for p in drawn] == [(p["code"], p["devices"], p["parts"]) for p in x["patterns"]], drawn)
    lines = list(csv.DictReader(io.StringIO(next(t for n, t in texts.items() if n.startswith("report:") and n.endswith("_patterns.csv")).split("\n", 1)[1])))
    ok("the patterns CSV has the same columns, codes and numbers", [(r["cross_report_code"], int(r["devices"]), int(r["reports"])) for r in lines]
       == [(p["code"], p["devices"], 2) for p in x["patterns"]] and list(lines[0]) == ["cross_report_code", "devices", "reports", "pattern", "ip_addresses", "devices_split"], lines)

    print("17. One search sent to several organisations: each gets what it gets alone, cut once, and nothing of another's")
    THIRD, NONE = "Example Third Net", "Unknown"
    both, third, none = MINE[0], [f"203.0.113.{n}" for n in range(201, 206)], ["203.0.113.250"]     # both: a device seen in two networks
    more = [dict(e, id=f"m{e['id']}", src_asn=a) for hosts, a in (([both], "64500"), (third, "64502"), (none, "")) for e in seen_on(hosts, D20)]
    beside = [dict(e, src_asn="64502") for e in seen_on(third[:3], D20, "otherbot")] + [dict(e, id=f"o{e['id']}", source="event4_sinkhole_dns") for e in more[:4]]

    def in_network(inst, entry, found, net):
        """The records themselves of one organisation, "Unknown" for those without a network, and the devices' field."""
        comms = entry["section"] == "infections"
        return [e for e in found if (inst.names.get(str(e["src_asn" if comms else "asn"])) or NONE) == net], "src_ip" if comms else "ip", "dst_port" if comms else "port"

    def not_its_own(inst, entry, found, subs):
        """{organisation: (what its stored finding says, what its records say)} where the two differ, or there is no record."""
        wrong = {}
        for sub in subs:
            evs, host, port = in_network(inst, entry, found, sub["network"])
            res = inst.F.data["items"][sub["finding"][1:]]["review"]["researcher"]
            says = (res["devices"], res["records"], {d: n for d, n in res["per_day"] if n}, sum(r["devices"] for r in res["regions"]), {p["label"].split("/")[0]: p["records"] for p in res["ports"]})
            own_ = (len({e[host] for e in evs}), len(evs), dict(collections.Counter(across_tally.day_of(e) for e in evs)), len({e[host] for e in evs}),
                    dict(collections.Counter(str(e[port]) for e in evs if e.get(port))))
            if says != own_ or not evs:
                wrong[sub["network"]] = (says, own_)
        return wrong

    def counted_send(inst, jid, nets):
        """The search sent through the route: (its answer, the records given to the report for all organisations, the texts made)."""
        given, texts_, whole, pv = [], [], inst.book.package, inst.book.jobs[jid]["preview"]

        def counted(f):
            """json's own f, each text it makes counted."""
            return lambda x, *a, **k: texts_.append(1) or getattr(json, f)(x, *a, **k)
        inst.book.package = lambda *a, **k: given.append(len(a[2])) or whole(*a, **k)
        combo_review.json = types.SimpleNamespace(load=json.load, **{f: counted(f) for f in ("dump", "dumps")})
        try:
            r = inst.js(ANA, f"/api/combos/search/{jid}/review", {"networks": nets, "title": "Made-up title", "text": "", "to": MAN, "codes": [x["code"] for x in pv["cross"]],
                                                                  "infections": [x["name"] for x in pv["infections"]], "issues": [x["name"] for x in pv["issues"]]})
        finally:
            combo_review.json, inst.book.package = json, whole
        return r, sum(given), len(texts_)
    for kind in ("an infection", "a services report", "a services code across reports", "an issue", "a known pattern"):
        days_ = [D20] if kind == "a known pattern" else [D18, D20]      # the made-up pattern is of one day
        inst = Install({d: COMMS[d] + (more + beside if d == D20 else []) for d in days_}, {**{d: [] for d in days_}, D20: [dict(e, issues=[*e["issues"], "open-issue"]) for e in SVC[D20]]
                                                                      + [dict(e, asn="64502") for e in service_on(third, D20, issues=["open-issue"])]
                                                                      + [dict(e, asn="") for e in service_on(none, D20, issues=["open-issue"])]})
        inst.names["64502"] = THIRD
        code = code_for(inst, kind)
        if kind == "a known pattern":
            hosts_ = {h: ["inf:examplebot", "rep:scan_ssh"] for h in MINE[:9] + THEIRS[:20] + third + none}
            combos_pattern.HOOKS.update(days=lambda hosts_=hosts_: [{"day": "2026-12-20", "items_of": hosts_}], find=lambda c, ds, _q: (ds[0], {"items": ["inf:examplebot", "rep:scan_ssh"]}, [], "KP"))
        jid, _ = inst.search(code, where="memory")
        j = inst.book.jobs[jid]
        nets, (entry, found, per_day, days, around, m) = [n["network"] for n in j["networks"]], j["inputs"]
        cut = getattr(inst.book, "cut_by_network", lambda _j: {})(j)
        own = {n: [json.dumps(inst.book.package(j, entry, evs, per_day, days, ar, m=m, network=n, summary_only=True), default=sorted)
                   for evs, ar in ((found, around), cut.get(n, ((), ())))] for n in nets}
        ok(f"{kind}: {len(nets)} networks, each one's figures are the same, byte for byte, from its own records and from the whole search's",
           len(nets) > 2 and all(a == b for a, b in own.values()), {n: [len(x) for x in v] for n, v in own.items()})
        before = len(inst.F.data["items"]) if inst.F.data else 0
        r, given, _t = counted_send(inst, jid, [*nets, counting_keys.UNKNOWN_NET])
        ok("...asked with the page's other name for those without a network: refused, nothing sent", NONE in nets and (r["_status"], r["error"]) == (400, f"Not a network of this search: {counting_keys.UNKNOWN_NET}.")
           and len((inst.F.data or {"items": {}})["items"]) == before and not given, r)
        r, given, texts_ = counted_send(inst, jid, nets)
        ok(f"...the records are read once for all of them, and the kept search is written out once ({len(found)} records)",
           r["_status"] == 200 and given == len(found) and texts_ == 1, (r["_status"], given, texts_))
        wrong = not_its_own(inst, entry, found, r["subs"])
        ok("...every organisation's stored finding, those without a network too, has the devices, records, days, regions and ports its own records have", not wrong and {s_["network"] for s_ in r["subs"]} == set(nets), wrong)
        kept = [open(os.path.join(inst.book.review_paths["store"], f"{sub['finding'][1:]}.json"), "rb").read() for sub in r["subs"]]
        ok("...every finding's kept search is the same file", len(kept) == len(nets) and len(set(kept)) == 1 and json.loads(kept[0])["by_day"], len(kept))
        host = "src_ip" if entry["section"] == "infections" else "ip"
        asn = "src_asn" if entry["section"] == "infections" else "asn"
        ips = {n: {e[host] for e in found if (inst.names.get(str(e[asn])) or NONE) == n} for n in nets}
        others = {sub["network"]: sorted(set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", json.dumps(inst.F.data["items"][sub["finding"][1:]]["review"]))) - ips[sub["network"]]) for sub in r["subs"]}
        drills, foreign_ = {sub["network"]: inst.F.data["items"][sub["finding"][1:]]["review"] for sub in r["subs"]}, {}
        for net_, rv_ in drills.items():
            own_ids = {e["id"] for e in in_network(inst, entry, found, net_)[0]}
            path_ = os.path.join(inst.acodes.paths["ids"], f"{rv_.get('drill_code')}.json")
            ids_ = set(json.load(open(path_))) if os.path.exists(path_) else set()
            if rv_["drill"]["networks"] != 1 or ids_ - own_ids:
                foreign_[net_] = (rv_["drill"]["networks"], sorted(ids_ - own_ids))
        ok("...each one's code holds its own records only, also of a device that two of them report", set(drills) == set(nets) and not foreign_, foreign_)
        ok("...and no organisation's finding holds a device of another's", set(others) == set(nets) and not any(others.values()), others)

    print("18. Sent to many organisations, the report reads each record once and one text is kept: counted, not timed")

    def sixty():
        """A finished search of 60 organisations, one device each: (the installation, its number, its job)."""
        inst = Install({D20: [dict(e, id=f"w{i}-{e['id']}", src_asn=str(65000 + i)) for i in range(60) for e in seen_on([f"198.51.100.{i + 1}"], D20)]}, {D20: []})
        inst.names.update({str(65000 + i): f"Example Net {i}" for i in range(60)})
        jid, _ = inst.search(CODE, where="memory")
        return inst, jid, inst.book.jobs[jid]

    WORK = {}
    for n_ in (10, 60):
        inst, jid, j = sixty()
        r, given, texts_ = counted_send(inst, jid, [n["network"] for n in j["networks"]][:n_])
        WORK[n_] = (r["_status"], len(r.get("subs") or []), given // (len(j["inputs"][1]) // 60), texts_)
    ok("10 and 60 organisations: each organisation's own records read once for the report, one text kept", WORK == {10: (200, 10, 10, 1), 60: (200, 60, 60, 1)}, WORK)
    inst, jid, j = sixty()
    inst.book.cut_by_network = lambda job, cut=inst.book.cut_by_network: {n: x for n, x in cut(job).items() if n != "Example Net 7"}
    r, _g, _t = counted_send(inst, jid, ["Example Net 6", "Example Net 7"])
    ok("NEGATIVE: an organisation the cut leaves out is seen", list(not_its_own(inst, j["inputs"][0], j["inputs"][1], r["subs"])) == ["Example Net 7"], r)

    print("19. A finding sent before the days were counted one by one says how its number was counted; records without a day name none")
    COUNTED = "Counted when it was sent, over all the days in memory together (2026-12-18, 2026-12-20): two reports can be of two different days."
    for what, networks, days_, old, said_ in (("two days, an earlier version", (OWN,), ["2026-12-18", "2026-12-20"], True, True), ("no single organisation", (), ["2026-12-18", "2026-12-20"], True, True),
                                              ("NEGATIVE: one day, an earlier version", (OWN,), ["2026-12-20"], True, False), ("NEGATIVE: this version", (OWN,), None, False, False)):
        inst = Install().send(networks=networks)
        if old:
            with inst.F.lock:
                inst.F._load()
                an = inst.F.data["items"]["1"]["review"]["analyst"]
                an.pop("tally"), an.pop("any_of")
                an.update(days=days_)
                inst.F._save()
        inst.decide()
        kept = json.dumps(inst.F.get("1")["review"]["analyst"], sort_keys=True)
        t = inst.report()
        line = next(p for p in json.loads(t["report: the PDF's text"])[0][0][0]["findings"] if p.startswith("Across reports:"))
        rows_ = [r for r in csv.reader(io.StringIO(next(x for n, x in t.items() if n.startswith("report:") and "_other_categories" in n).split("\n", 1)[1])) if "Counted when" in " ".join(r)]
        adv = inst.advisory(lists=not networks)
        ok(f"{what}: the sentence is {'' if said_ else 'not '}in the report's line and one row of its CSV, and the advisory's line has it as the report has",
           (line.endswith(COUNTED), [r[2] for r in rows_]) == (said_, [COUNTED] if said_ else []) and (COUNTED in adv["advisory: preview, the PDF's text"]) == said_, (line, rows_))
        ok("... no figure and nothing kept changes", json.dumps(inst.F.get("1")["review"]["analyst"], sort_keys=True) == kept and re.search(r"Across reports: (\d+)", line).group(1) == str(json.loads(kept)["multi_hosts"]), line)
        page = inst.js(ANA, "/api/combos/search/" + inst.search(CODE)[0])["review"]
        ok("... and the search's page gets the same words", page.get("counted") == (COUNTED if said_ else ""), page.get("counted"))
    inst = Install()
    jid, _ = inst.search(inst.acodes.make_selection("comms", COMMS[D18] + COMMS[D20], CODE, "two days"))
    for blank in (True, False):
        for e in inst.book.jobs[jid]["inputs"][1]:
            if blank and e["src_ip"] in MINE:
                e.update(extracted_date="", timestamp="")
            elif not blank:
                e.update(extracted_date="2026-12-20")
        q = f"?network={OWN.replace(' ', '%20')}"
        s = inst.js(ANA, f"/api/combos/search/{jid}/summary{q}")["summary"]
        inst.drawn.clear()
        t = inst.files("undated", inst.zip(ANA, f"/api/combos/search/{jid}/download{q}"))
        said = " ".join(t.values())
        real = " ".join(drawn_words(inst, f"/api/combos/search/{jid}/download{q}", ANA)) if blank else ""
        dev = next(csv.DictReader(io.StringIO(next(x for n, x in t.items() if "_devices" in n).split("\n", 1)[1])))
        no = "The day of these records is not known."
        ok(f"{'' if blank else 'NEGATIVE, the same with their day: '}records without a day: the page, the report and the devices file {'' if blank else 'do not '}say so, and no day is named as theirs",
           ((no in (s.get("days_said") or [])), no in said, dev.get("days_not_known") == "all", not re.search(r"2026-12-(?:18|20)", said + real + json.dumps(s))) == (blank,) * 4 and s["devices"] == 14
           and (no in real or not blank), (s.get("days_said"), re.findall(r".{60}2026-12-(?:18|20).{20}", said + real + json.dumps(s))[:4], dev))

    print("20. 'In other reports' counts the others: never a code's own reports")
    pair, trio = [("scan_http", []), ("scan_ssh", [])], service_on(MINE[:3], D20) + service_on(MINE[:3], D20, "scan_http")
    of_set = [*pair, (services_intel.MARK, [services_intel.EVERY])]
    set_code = intel.cross_code("services", "scan_http", of_set)
    for what, code, svc, (also, multi, words) in (
            ("a code across two reports", None, trio, (0, 3, "devices in two or more reports")),
            ("a code of one exact set of reports", set_code, trio, (0, 3, "devices in two or more reports")),
            ("NEGATIVE: one report's code, the devices are in another too", SSH, trio, (3, 3, "devices also in other reports"))):
        inst = Install({D20: []}, {D20: svc})
        if code is None:
            code = inst.js(ANA, f"/api/combos/search/{inst.search(SSH)[0]}")["summary"]["across"]["patterns"][0]["code"]
        elif code == set_code:
            inst.book.put(code, {"code": code, "kind": "x", "section": "services", "name": "scan_http", "parts": of_set})
        inst.send(tick=lambda name: False, code=code)
        x = inst.js(ANA, f"/api/combos/search/{inst.jid}")["summary"]["across"]
        inst.decide()
        tiles, page = drawn_figures(inst)
        found_ = " ".join(inst.drawn[-1][0]["findings"])
        ok(f"{what}: {also} of 3 in other reports, page 1, its Across reports page, its findings and the web page alike",
           (tiles.get("In other reports"), page) == (str(also), (str(multi), words)) and (x.get("also", x["multi"]), x["multi"]) == (also, multi)
           and ("also seen in" in found_) == bool(also) and "listed under Across reports" in found_, (tiles, page, x.get("also"), x["multi"], found_))
    # some of the devices are in a third report too: the list holds patterns of the code's own reports only beside one that reaches further
    both = [e for r in ("scan_ssh", "scan_http") for e in service_on(MINE[:3], D20, r, issues=["day-issue"])]
    inst = Install({D20: []}, {D20: both + service_on(MINE[:1], D20, "scan_telnet", 23)})
    code = inst.sv.issue_code("scan_http", "day-issue", ["scan_http", "scan_ssh"])
    inst.book.put(code, {"code": code, "kind": "x", "section": "services", "name": "scan_http", "parts": [*pair, (services_intel.ISSUE, ["Issue: day-issue"])]})
    inst.send(tick=lambda name: False, code=code)
    x = inst.js(ANA, f"/api/combos/search/{inst.jid}")["summary"]["across"]
    inst.decide()
    drawn_figures(inst)
    data = inst.drawn[-1][0]
    line = next((p for p in data["findings"] if "listed under Across reports" in p), "")
    said_ = re.findall(r"(\d+) exact patterns?, listed under Across reports", line)
    ok("one device of three is in another report too: the sentence's number of patterns is the number listed there, and the patterns are never all said of that device",
       (x["also"], x["multi"], x["patterns_total"], len(data["across"]["patterns"])) == (1, 3, 2, 2) and said_ == ["2"] and "also seen in" in line + " ".join(data["findings"])
       and not re.search(r"also seen in[^.]*exact pattern", line), (x["also"], x["multi"], x["patterns_total"], line))
    told_ = json.dumps(inst.advisory())
    ok("... and its advisory lists them by IP address: no code of ours is spoken of", "listed under Across reports with their devices by IP address" in told_
       and "for a follow-up search" not in told_, re.findall(r"[^.\"]*listed under Across reports[^.\"]*", told_)[:2])
    names_ = [w for _n, w in json.loads(inst.report()["report, plain fallback: the PDF's text"])[1][0]["kpis"]]
    ok("the plain report counts the devices seen on more than one day once", "devices repeating it" in names_ and "devices on several days" not in names_, names_)
    # several other reports, each device in one of them at most: never read as if every device was in all of them. After the last row on
    # inst: a new Install takes the PDF builder over, and inst.drawn stays empty from then on
    for what, more, in_, words in (
            ("two other reports", service_on(MINE[:1], D20, "scan_http", 80) + service_on(MINE[1:2], D20, "scan_telnet", 23), ("scan_http", "scan_telnet", ""),
             "2 of these devices were also seen in at least one of these reports: Accessible HTTP, Accessible Telnet, in "),
            ("NEGATIVE: one other report", service_on(MINE[:1], D20, "scan_http", 80), ("scan_http", "", ""), "1 of these devices was also seen in Accessible HTTP, in ")):
        far = Install({D20: []}, {D20: service_on(MINE[:3], D20) + more}).send(tick=lambda name: False, code=SSH)
        far.decide()
        made = far.report()
        told_far = next((p for p in json.loads(made["report: the PDF's text"])[0][0][0]["findings"] if "also seen in" in p), "")
        file_ = next(x for n, x in made.items() if n.startswith("report: ") and n.endswith("_devices.csv"))
        in_file = {r["ip"]: r["also_seen_in"] for r in csv.DictReader(io.StringIO(file_.split("\n", 1)[1]))}
        ok(f"{what}, no device in more than one of them: the devices file names each one's own, the sentence says what is true of all counted",
           in_file == dict(zip(MINE, in_)) and told_far.startswith(words), (in_file, told_far))
    inst = Install({D20: []}, {D20: trio})
    inst.book.acode_allowed = lambda c: True
    jid, s = inst.search(inst.acodes.make_selection("services", trio, SSH, "made-up selection"))
    x = s["summary"]["across"]
    tiles, _page = drawn_figures(inst, ANA, f"/api/combos/search/{jid}/download")
    ok("the PDF's Regions tile counts the cities as the page does: these devices are in one", inst.drawn[-1][0]["kpis"]["cities"] == s["summary"]["cities"] == 1,
       (inst.drawn[-1][0]["kpis"]["cities"], s["summary"]["cities"]))
    ok("an analyst's selection has several names, so it is not counted: a dash, never a 0 that reads as none",
       tiles.get("In other reports") == "–" and x.get("also", 0) is None, (tiles, x))
    with open(os.path.join(ROOT, "static", "js", "combos.js"), encoding="utf-8") as fh:
        page_js = fh.read()
    ok("the web page's tile and its Across reports heading read the same figures", "[across.also === undefined ? across.multi : across.also, " in page_js
       and "${x.multi === 1 ? \"was\" : \"were\"} seen in two or more reports`" in page_js)
    # the entry sentence of the review and the gate before it: true too when a code's own reports are the only ones
    inst = Install({D20: []}, {D20: trio})
    inst.book.put(set_code, {"code": set_code, "kind": "x", "section": "services", "name": "scan_http", "parts": of_set})
    jid, s = inst.search(set_code)
    seen_in = {r for x_ in s["preview"]["cross"] for p in x_["parts"] for r in [p["report"]]}
    refused = [inst.call(ANA, f"/api/combos/search/{jid}/{what}", body) for what, body in (("download", None), ("enrich", {}))]
    ok("a code whose devices are in its own two reports alone: the review asked for says two or more reports, never other reports",
       seen_in == {"scan_http", "scan_ssh"} and all(st == 409 and b"in two or more reports" in d and b"other reports" not in d for st, d in refused), (seen_in, refused))
    with open(os.path.join(ROOT, "static", "js", "combos-enrich.js"), encoding="utf-8") as fh:
        ok("... and the web page beside it", "These devices turn up in two or more reports (" in (js_ := fh.read()) and "turn up in other reports" not in js_)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
