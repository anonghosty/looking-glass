#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""lgolink2: an organisational pattern in the Intel gathered window (hostpat_intel.py) and the whole pattern sent on as
one finding (notes.py accepts its LG-O code). On made-up day files and a made-up Intel gathered index in a temporary
folder; DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_intel.py
1. L3 first: hostpat's host addresses (unusual_detect.device_of) and the index's host keys (intel.py: src_ip, ip) are
   the same strings; a pattern whose hosts are not in the index answers "not_in_memory", never zero counts.
2. Who: researchers, analysts, administrators 200; management, advisor, auditor, external 403; bad input refused.
3. The counts are the pattern's hosts only (a brute-force count over the fixture), hosts outside it never counted.
4. L2: the floor exactly as the Intel gathered window has it per role (intel.held): a services (issues) value on
   fewer than 5 hosts held for every role; a decoded beacon value on fewer than 5 held only for a viewer who does not
   see hosts; an infection's other values never held. F1 / F2 for researchers.
5. No address in any answer; no POST in the module; features.py installs it.
6. L1: notes.py accepts an LG-O code only for a kept pattern at the floor; under the floor, a day no longer kept, a
   malformed code, no hook: refused with today's words; LG-C/X/B/A handling as today. Every reader of a finding's
   codes, with a finding that carries an LG-O code: none fails, none shows a host.
"""
import collections
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g, request  # noqa: E402

import acodes  # noqa: E402
import combos  # noqa: E402
import findings as F  # noqa: E402
import hostpat  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_intel  # noqa: E402
import intel as I  # noqa: E402
import notes as N  # noqa: E402
import unusual_detect as ud  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory", "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"},
         "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"}, "external": {"view"}}
CFG = hp.config()
DAY, OLD = "2026-12-03", "2026-12-02"


class Settings:
    restricted = False


P = [f"203.0.113.{i}" for i in range(1, 11)]          # pattern P: mirai + scan_telnet + CVE-2023-1389, in 64501
Q = [f"198.51.100.{i}" for i in range(1, 9)]          # pattern Q: qbot + scan_ftp (none of its hosts in the index)
S = [f"203.0.113.{i}" for i in range(31, 37)]         # pattern S: emotet + scan_rdp (2 of its hosts in the index)
R = [f"203.0.113.{i}" for i in range(41, 44)]         # pattern R: 3 hosts, under the floor
OUT = [f"192.0.2.{i}" for i in range(1, 21)]          # not in any pattern: carries mirai and the CVE in the index
Z = [f"203.0.113.{i}" for i in range(51, 57)]         # pattern Z: only on the old day (zeus + scan_smb)
X1 = [f"203.0.113.{i}" for i in range(61, 67)]        # lgolink3: sality + scan_mysql, 6 hosts in 64506 ...
X2 = [f"203.0.113.{i}" for i in range(71, 77)]        # ... and 6 in 64507: one cross-organisation match (LG-XO)
RECORDS = []                                          # every made-up record, for the L3 check


def add(d, rec, report):
    ip, asn, plat = ud.device_of(rec, Settings())
    RECORDS.append(rec)
    d.add(ip, asn, plat, report, rec)


def build(day, groups):
    d = hp.Day(day)
    for hosts, asn, inf, rep, tag in groups:
        for a in hosts:
            add(d, {"src_ip": a, "src_asn": asn, "infection": inf, "timestamp": f"{day} 10:00:00", "src_port": 1}, "botnet_drone")
            add(d, {"ip": a, "asn": asn, "tag": tag, "timestamp": f"{day} 03:00:00"}, rep)
    return hp.analyse(d, [], CFG)


tmp = tempfile.mkdtemp(prefix="hostpat-intel-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    res = build(DAY, [(P, "64501", "mirai", "scan_telnet", "CVE-2023-1389"), (Q, "64502", "qbot", "scan_ftp", ""),
                      (S, "64503", "emotet", "scan_rdp", ""), (R, "64504", "lonely", "scan_vnc", ""),
                      (X1, "64506", "sality", "scan_mysql", ""), (X2, "64507", "sality", "scan_mysql", "")])
    old = build(OLD, [(Z, "64505", "zeus", "scan_smb", "")])
    json.dump(res, open(os.path.join(data, "days", f"{DAY}.json"), "w"))
    store = {}
    hp.update_findings(store, res, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    json.dump({"made": 1, "day": DAY, "alarms": [], "counts": res["counts"]}, open(os.path.join(data, "status.json"), "w"))
    # lgolink3: abnormal-count addresses on the latest day (hostpat_detect shared rows: ip, asn, names), planted after
    # the findings: combination AB (mirai + gafgyt) on the 10 hosts of P (in the index), combination LOW on 3 addresses
    AB, LOW = ["gafgyt", "mirai"], ["lonely", "zeus"]
    # lgolink3c (the user: "if it has cve and services issues cves it should be stated"): AB's rows carry their full set
    ABK = ["cve:CVE-2023-1389", "inf:gafgyt", "inf:mirai", "rep:scan_telnet"]
    res["shared"] = list(res.get("shared") or []) + [{"ip": a, "asn": "64501", "names": {n: 3 for n in AB}, "items": ABK} for a in P] \
        + [{"ip": a, "asn": "64504", "names": {n: 2 for n in LOW}} for a in R]
    json.dump(res, open(os.path.join(data, "days", f"{DAY}.json"), "w"))
    kAB, kLOW = hp.combination_key(ABK), hp.combination_key(["inf:" + n for n in LOW])

    def pat(rows, inf):
        p = next((p for p in rows["patterns"] if f"inf:{inf}" in p["items"]), None)
        return p, (p.get("code") or hp.pattern_code(p["items"])) if p else None
    pP, cP = pat(res, "mirai")
    pQ, cQ = pat(res, "qbot")
    pS, cS = pat(res, "emotet")
    pR, cR = pat(res, "lonely")
    pZ, cZ = pat(old, "zeus")
    ok("the fixture has its five patterns (P, Q, S at 5+ hosts; R under the floor; Z on the old day)",
       all([pP, pQ, pS, pR, pZ]) and pP["n"] == 10 and pR["n"] == 3, [x and x["n"] for x in (pP, pQ, pS, pR, pZ)])

    # ------------------------------------------------------------ the made-up Intel gathered index (intel.py's shape)
    by = collections.defaultdict(dict)
    BEACON = sorted(I.BEACON_KINDS)[0]

    def rec(section, name, rep, rec_, vals, together):
        host = rec_.get("src_ip") or rec_.get("ip") or ""       # intel.py:429 (src_ip) and :449 (ip)
        s = by[(section, name)].setdefault(rep, {"records": 0, "kinds": collections.defaultdict(collections.Counter),
                                                 "combos": collections.Counter(), "vh": collections.defaultdict(collections.Counter),
                                                 "ch": collections.defaultdict(collections.Counter)})
        s["records"] += 1
        for k, v in vals:
            s["kinds"][k][v] += 1
            s["vh"][(k, v)][host] += 1
        items = tuple(sorted(together))
        s["combos"][items] += 1
        s["ch"][items][host] += 1
    for a in P:
        for _ in range(2):
            rec("infections", "mirai", "Botnet drone", {"src_ip": a}, [("C2 domain", "c2.example"), ("User agent", "UA-1")], ["c2.example", "UA-1"])
    rec("infections", "mirai", "Botnet drone", {"src_ip": P[0]}, [("C2 domain", "rare.example")], ["rare.example"])
    for a in P[:3]:
        rec("infections", "mirai", "Botnet drone", {"src_ip": a}, [(BEACON, "OP1")], [])
    for a in OUT:
        rec("infections", "mirai", "Botnet drone", {"src_ip": a}, [("C2 domain", "c2.example"), ("C2 domain", "other.example")], ["c2.example", "other.example"])
        rec("issues", "CVE-2023-1389", "Telnet", {"ip": a}, [("Server software", "apache")], ["iot"])
    for a in P[:6]:
        rec("issues", "CVE-2023-1389", "Telnet", {"ip": a}, [("Server software", "nginx")], ["iot"])
    for a in P[:2]:
        rec("issues", "CVE-2023-1389", "Telnet", {"ip": a}, [("Product", "rareprod")], ["iot"])
    for a in S[:2]:
        rec("infections", "emotet", "Botnet drone", {"src_ip": a}, [("C2 domain", "em.example")], ["em.example"])

    class Intel:
        shown_calls = []

        def index(self, scope=None):
            return {"by": by, "days": [DAY]}

        def _shown(self, section, name, report, combos_):
            self.shown_calls.append((section, name, report, [list(c) for c in combos_]))

    # lgolink3: a made-up services index (services_intel.ServicesIntel.index's shape) for scan_telnet and scan_ssh on
    # pattern P's hosts: nginx on 6, rareprod on 2 (held: under MIN_HOSTS), a banner in scan_ssh on 6; apache on the
    # 20 OUT hosts (never counted)
    import services_intel as SI
    sv_vals = {"scan_telnet": collections.defaultdict(collections.Counter), "scan_ssh": collections.defaultdict(collections.Counter)}
    sv_ch = {"scan_telnet": collections.defaultdict(collections.Counter), "scan_ssh": collections.defaultdict(collections.Counter)}
    host_items, host_reports = collections.defaultdict(lambda: collections.defaultdict(set)), collections.defaultdict(set)
    NGX, RARE, BAN, APA = ("Server software", "nginx"), ("Product", "rareprod"), ("Banner", "OpenSSH"), ("Server software", "apache")

    def svc(base, ip, items):
        for it in items:
            sv_vals[base][it][ip] += 1
            host_items[ip][base].add(it)
        sv_ch[base][tuple(sorted(items))][ip] += 1
        host_reports[ip].add(base)
    for i, a in enumerate(P):
        svc("scan_telnet", a, [NGX] if i < 6 else [RARE] if i < 8 else [])
        if i < 6:
            svc("scan_ssh", a, [BAN])
    for a in OUT:
        svc("scan_telnet", a, [APA])
    svc_data = {"hosts": {b: {h for c in sv_ch[b].values() for h in c} for b in sv_ch}, "vals": sv_vals, "combo_hosts": sv_ch,
                "showable": {b: {it for it, c in sv_vals[b].items() if len(c) >= SI.MIN_HOSTS} for b in sv_vals},
                "fields": {b: [{"label": "Server software", "field": "server", "kind": "value"}, {"label": "Product", "field": "product", "kind": "value"},
                               {"label": "Banner", "field": "banner", "kind": "value"}] for b in sv_vals},
                "host_items": host_items, "host_reports": host_reports, "sink_rep": {}, "days": [DAY]}
    hooked = []

    class Services:
        ctx = {"on_codes": lambda *a: hooked.append(a)}
        title_of = staticmethod(lambda n: {"scan_telnet": "Accessible Telnet Service"}.get(n, n))

        def index(self, scope=None, load=True):
            return svc_data

        def carried(self, hosts, data=None, top=10):
            return {"cves": {"names": [], "total": 0}, "issues": {"names": [], "total": 0}, "infections": {"names": [{"name": "mirai", "hosts": len(hosts)}], "total": 1}}

    print("1. L3: host keys")
    same = all(ud.device_of(r, Settings())[0] == str(r.get("src_ip") or r.get("ip")) for r in RECORDS)
    ok("hostpat's address of every made-up record (device_of) = the index's key for it (src_ip, ip), as strings", same)
    keys = {str(h) for reps in by.values() for s in reps.values() for per in s["ch"].values() for h in per}
    ok("every host of pattern P is a key of the made-up index", set(P) <= keys, sorted(set(P) - keys))

    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"lg-test-{role}-check", "role": role, "perms": set(ROLES.get(role, ())), "persist": False}

    hpa = hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda a: f"Net {a}"})
    api = hostpat_intel.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "days": hpa["days"], "intel": Intel(), "services": Services()})
    # the notes route, installed before the first request (Flask), with made-up people, audit, codes and findings
    class People:
        def full_name(self, u):
            return "Test person"

        def name(self, u, fallback=""):
            return "Test person"

    class Audit:
        rows = []

        def add(self, *a, **k):
            self.rows.append((a, k))

    class Book:
        def resolve(self, c):
            return {"kind": "r"} if c == "LG-C-0000AAAA" else None

        def describe(self, c):
            return "a set of tags" if c == "LG-C-0000AAAA" else ""

    nctx = {"people": People(), "audit": Audit(), "base_dir": tmp, "allowed": lambda: "definitions" in g.user["perms"],
            "change_allowed": lambda: "definitions" in g.user["perms"], "fresh": lambda: True}
    nobj = N.install(app, nctx)
    nobj.codes = Book()
    fnd = F.Findings(os.path.join(tmp, "findings_store.json"), People())
    fnd.people_of = lambda kind: [{"user": "mgr1"}] if kind == "management" else []
    nobj.findings = fnd
    c = app.test_client()
    texts = []

    def get(role, code, item=None, extra=""):
        q = "" if item is None else "item=" + __import__("urllib.parse").parse.quote(item)
        r = c.get(f"/api/intel/patterns/{code}/intel?{q}{extra}", headers={"X-Role": role})
        texts.append(r.get_data(as_text=True))
        return r.status_code, (r.get_json(silent=True) or {})

    code, j = get("analyst", cQ, "inf:qbot")
    ok("a pattern none of whose hosts is in the index: state not_in_memory with its words, no zero counts",
       code == 200 and j.get("state") == "not_in_memory" and j.get("text") and "records" not in j and "indicators" not in j, j)

    print("2. Who, and bad input")
    for role, want in (("researcher", 200), ("analyst", 200), ("admin", 200), ("management", 403), ("advisor", 403),
                       ("auditor", 403), ("external", 403), ("", 403)):
        ok(f"{role or 'nobody'}: {want}", get(role, cP, "inf:mirai")[0] == want)
    ok("a malformed code: 404", get("analyst", "LG-O-XYZ", "inf:mirai")[0] == 404)
    ok("no item: 400", get("analyst", cP)[0] == 400)
    ok("two items: 400", c.get(f"/api/intel/patterns/{cP}/intel?item=inf:mirai&item=rep:scan_telnet", headers={"X-Role": "analyst"}).status_code == 400)
    ok("an item that is not an item: 400", get("analyst", cP, "host:203.0.113.1")[0] == 400)
    ok("a researcher asking for an item the pattern does not list: 400 (F2)", get("researcher", cP, "inf:nothere")[0] == 400)
    ok("a pattern under the floor: 404", get("analyst", cR, "inf:lonely")[0] == 404)
    ok("a pattern no kept day has: 404", get("analyst", cZ, "inf:zeus")[0] == 404)
    ok("the P-id opens the same pattern", get("analyst", pP["id"], "inf:mirai")[1].get("records") == get("analyst", cP, "inf:mirai")[1].get("records"))

    print("3. The pattern's hosts only")
    _, a = get("analyst", cP, "inf:mirai")
    vals = {(k["kind"], v["value"]): v for k in a.get("indicators") or [] for v in k["values"]}
    want_records = sum(n for s in by[("infections", "mirai")].values() for per in s["ch"].values() for h, n in per.items() if h in P)
    ok("records = a brute-force count over the pattern's hosts", a.get("state") == "ok" and a.get("records") == want_records == 24, (a.get("records"), want_records))
    ok("devices = the pattern's hosts that carry it (10)", a.get("devices") == 10, a.get("devices"))
    v = vals.get(("C2 domain", "c2.example")) or {}
    ok("c2.example: 20 records, 10 devices, 10 repeating (the 20 hosts outside the pattern not counted)",
       (v.get("count"), v.get("hosts"), v.get("repeat_hosts")) == (20, 10, 10), v)
    ok("other.example (only on hosts outside the pattern): not there", ("C2 domain", "other.example") not in vals)
    ok("the answer has the window's shape (indicators, combinations or single, combinations_total)",
       all(k in a for k in ("indicators", "combinations", "single", "combinations_total", "combo_of")))
    # lgolink3 (the lead's point (b)): per report, Intel gathered's own entries and codes on the pattern's hosts
    reps = a.get("reports") or []
    allsets = [c for r in reps for c in (r.get("combinations") or []) + ([r["single"]] if r.get("single") else [])]
    ok("per report, as Intel gathered: one entry (Botnet drone) with its sets", len(reps) == 1 and reps[0]["report"] == "Botnet drone"
       and reps[0]["name"] == "mirai" and reps[0]["section"] == "infections" and allsets, reps)
    ok("each set carries Intel gathered's own LG-C code (intel.combo_code for the name, report and set)",
       allsets and all(c.get("code") == I.combo_code("infections", "mirai", "Botnet drone", tuple(c["items"])) for c in allsets), allsets)
    ok("the codes are registered as shown (intel.Intel._shown), so an analyst can resolve them",
       any(x[:3] == ("infections", "mirai", "Botnet drone") for x in Intel.shown_calls), Intel.shown_calls[-2:])
    print("3b. lgolink3 (point (a)): a services report item from the services index, on the pattern's hosts")
    _, rp = get("analyst", cP, "rep:scan_telnet")
    rv = {(k["kind"], v["value"]): v for k in rp.get("indicators") or [] for v in k["values"]}
    ok("a report item: state ok, its readable title, records and devices of the pattern's hosts only (10 records, 10 devices)",
       rp.get("state") == "ok" and rp.get("title") == "Accessible Telnet Service" and rp.get("records") == 10 and rp.get("devices") == 10, rp)
    ok("...nginx on 6 of its hosts shown (count 6, hosts 6); apache (outside the pattern) not there",
       (rv.get(NGX) or {}).get("hosts") == 6 and APA not in rv, list(rv))
    ok("...rareprod on 2 hosts held, counted as hidden", RARE not in rv and any(k["kind"] == "Product" and k["hidden"] == 1 for k in rp.get("indicators") or []), rp.get("indicators"))
    sets = (rp.get("combinations") or []) + ([rp["single"]] if rp.get("single") else [])
    want = I.combo_code("services", "scan_telnet", "scan_telnet", ["Server software: nginx"])
    ok("...its exact set (nginx) with the LG-C code Intel gathered gives that set of the report", any(c.get("code") == want and c.get("hosts") == 6 for c in sets), sets)
    ok("...the code registered through the services index's on_codes", any(h[:3] == ("services", "scan_telnet", "scan_telnet") for h in hooked), hooked[-1:])
    _, rr_ = get("researcher", cP, "rep:scan_telnet")
    ok("researcher: the same report item, the same counts and code", rr_.get("state") == "ok" and rr_.get("records") == 10
       and any(c.get("code") == want for c in (rr_.get("combinations") or []) + ([rr_["single"]] if rr_.get("single") else [])), rr_)
    _, rq = get("analyst", cQ, "rep:scan_ftp")
    ok("a report none of whose pattern hosts is in the services index: not_in_memory with its words", rq.get("state") == "not_in_memory" and rq.get("text"), rq)
    print("3c. lgolink3 (point (c)): Across reports for the pattern's hosts")
    for role, want_s in (("researcher", 200), ("analyst", 200), ("management", 403), ("external", 403)):
        ok(f"across {role}: {want_s}", c.get(f"/api/intel/patterns/{cP}/across", headers={"X-Role": role}).status_code == want_s)
    xr_ = c.get(f"/api/intel/patterns/{cP}/across", headers={"X-Role": "analyst"})
    texts.append(xr_.get_data(as_text=True))
    ac = (xr_.get_json() or {}).get("across") or {}
    xc = ac.get("cross_combos") or []
    parts = [("scan_ssh", ["Banner: OpenSSH"]), ("scan_telnet", ["Server software: nginx"])]
    ok("across: 6 of the pattern's hosts in 2 reports, one exact pattern (scan_ssh banner + scan_telnet nginx) on 6, with its LG-X code",
       ac.get("multi_devices") == 6 and len(xc) == 1 and xc[0]["devices"] == 6 and xc[0].get("code") == I.cross_code("services", "scan_ssh", parts)
       and xc[0].get("carries"), ac)
    ok("across: the sets of reports, each at 5 or more hosts", any(s["reports"] == ["scan_ssh", "scan_telnet"] and s["devices"] == 6 for s in ac.get("report_sets") or []), ac.get("report_sets"))

    # lgolink3c (the lead: "Never a raw report id: use title_of"): every report the answer names has its readable
    # title in "labels" (intel.js rn() shows it); a report with a title never reads as its raw id
    def raw_ids(a):
        named = {r for s in a.get("report_sets") or [] for r in s["reports"]} | {p["report"] for x in a.get("cross_combos") or [] for p in x["parts"]}
        lab = a.get("labels") or {}
        return sorted(r for r in named if lab.get(r, r) == r and Services.title_of(r) != r)
    ok("across: each report named by its title (labels: scan_telnet = \"Accessible Telnet Service\"), no raw id with a title",
       (ac.get("labels") or {}).get("scan_telnet") == "Accessible Telnet Service" and raw_ids(ac) == [], (ac.get("labels"), raw_ids(ac)))
    ok("NEGATIVE: the same answer without its labels is caught (scan_telnet would show as its raw id)",
       raw_ids({k: v for k, v in ac.items() if k != "labels"}) == ["scan_telnet"])
    xr2 = c.get(f"/api/intel/patterns/{cP}/across", headers={"X-Role": "researcher"})
    texts.append(xr2.get_data(as_text=True))
    ok("across researcher: the same pattern and code (6 hosts: at the floor)", ((xr2.get_json() or {}).get("across") or {}).get("cross_combos", [{}])[0].get("code") == xc[0].get("code") if xc else False)
    ok("across: an unknown pattern 404, a malformed code 404", c.get("/api/intel/patterns/LG-O-00000000/across", headers={"X-Role": "analyst"}).status_code == 404
       and c.get("/api/intel/patterns/LG-O-XYZ/across", headers={"X-Role": "analyst"}).status_code == 404)
    ok("across for a combination (A-): 200", c.get(f"/api/intel/patterns/{kAB}/across", headers={"X-Role": "researcher"}).status_code == 200)

    print("4. L2: the floor as the window has it, per role")
    _, rr = get("researcher", cP, "inf:mirai")
    rv = {(k["kind"], v["value"]) for k in rr.get("indicators") or [] for v in k["values"]}
    ok("an infection's value on 1 host (rare.example): shown to the analyst, as today", ("C2 domain", "rare.example") in vals)
    rc2 = next((k for k in rr.get("indicators") or [] if k["kind"] == "C2 domain"), {})
    ok("an infection's value on 1 host (rare.example): shown to the researcher too, as today (intel.held: no new hiding; "
       "its text masked for researchers as hostpat.py does)", len(rc2.get("values") or []) == 2 and not rc2.get("hidden"), rc2)
    ok("a decoded beacon value on 3 hosts: shown to the analyst (sees hosts)", (BEACON, "OP1") in vals)
    ok("a decoded beacon value on 3 hosts: held for the researcher, counted as hidden",
       (BEACON, "OP1") not in rv and any(k["kind"] == BEACON and k["hidden"] == 1 for k in rr.get("indicators") or []), rr.get("indicators"))
    for role in ("analyst", "researcher"):
        _, cv = get(role, cP, "cve:CVE-2023-1389")
        cvv = {(k["kind"], v["value"]) for k in cv.get("indicators") or [] for v in k["values"]}
        ok(f"{role}: a services value on 6 hosts (nginx) shown; apache (outside the pattern) not there",
           ("Server software", "nginx") in cvv and ("Server software", "apache") not in cvv, cvv)
        ok(f"{role}: a services value on 2 hosts (rareprod) held, counted as hidden (intel.held, every role)",
           ("Product", "rareprod") not in cvv and any(k["kind"] == "Product" and k["hidden"] == 1 for k in cv.get("indicators") or []), cv.get("indicators"))
    _, sr = get("researcher", cS, "inf:emotet")
    ok("researcher: 6 pattern hosts carry it but 2 are in memory: fewer than 5, nothing else (F1)",
       sr.get("state") == "fewer" and "indicators" not in sr and "records" not in sr, sr)
    _, sa = get("analyst", cS, "inf:emotet")
    ok("analyst: the same item counted (no new hiding for analysts)", sa.get("state") == "ok" and sa.get("devices") == 2, sa)
    _, adm = get("admin", cP, "inf:mirai", "&view=researcher")
    ok("?view=researcher narrows an administrator to the researcher's rules (F2: an unlisted item refused)",
       get("admin", cP, "inf:nothere", "&view=researcher")[0] == 400 and adm.get("analyst") is False, adm.get("analyst"))

    print("4b. lgolink3: an infection combination (A- key) of Abnormal issue counts")
    for role, want in (("researcher", 200), ("analyst", 200), ("management", 403), ("external", 403), ("", 403)):
        ok(f"A- {role or 'nobody'}: {want}", get(role, kAB, "inf:mirai")[0] == want)
    _, ca = get("analyst", kAB, "inf:mirai")
    ok("A- analyst: the combination's 10 addresses narrow mirai as pattern P does (24 records, 10 devices)",
       ca.get("state") == "ok" and ca.get("records") == 24 and ca.get("devices") == 10 and ca.get("total") == 10, ca)
    _, cr = get("researcher", kAB, "inf:mirai")
    ok("A- researcher: the same counts, the beacon value held (floor as the window has it)",
       cr.get("state") == "ok" and cr.get("records") == 24 and (BEACON, "OP1") not in {(k["kind"], v["value"]) for k in cr.get("indicators") or [] for v in k["values"]}, cr)
    _, cg = get("analyst", kAB, "inf:gafgyt")
    ok("A- an infection of the combination with no host in memory: not_in_memory with its words", cg.get("state") == "not_in_memory" and cg.get("text"), cg)
    ok("A- lower case is the same key", get("analyst", kAB.lower(), "inf:mirai")[1].get("records") == 24)
    ok("A- an infection not in the combination: 400", get("researcher", kAB, "inf:qbot")[0] == 400)
    # lgolink3c (the user: "carry all of it only the intel window cant also dissect like how it already does?"): the
    # full set's services issue and CVE are items of the window too; an item outside the set is refused
    ok("A- the set's services issue and CVE are its items (200 for both roles)",
       all(get(role, kAB, it)[0] == 200 for role in ("analyst", "researcher") for it in ("rep:scan_telnet", "cve:CVE-2023-1389")))
    ok("A- an issue or CVE outside the set: 400", get("analyst", kAB, "rep:scan_rdp")[0] == 400 and get("analyst", kAB, "cve:CVE-2020-0001")[0] == 400)
    ok("A- the old key (infections only) of a full-set row: 404", get("analyst", hp.combination_key(["inf:" + n for n in AB]), "inf:mirai")[0] == 404)
    # lgolink3c (the user: "i said that 5 or more should be lifted for the two ..."): a combination on 3 addresses is a
    # row and its window answers, exactly, for a researcher too
    _, cl = get("researcher", kLOW, "inf:lonely")
    ok("A- a combination on 3 addresses: 200 with its exact total (3), no \"fewer than 5\"",
       get("analyst", kLOW, "inf:lonely")[0] == 200 and cl.get("total") == 3 and "fewer" not in json.dumps(cl), cl)
    ok("A- an unknown key: 404", get("researcher", "A-0000000000", "inf:mirai")[0] == 404)
    ok("A- a malformed key: 404", get("analyst", "A-XYZ", "inf:mirai")[0] == 404 and get("analyst", "A-0123456789A", "inf:mirai")[0] == 404)
    # lgolink3d (the user: "thats not LG standard it should be LG-AB"): the key is made as LG-AB- and the same 10 hex;
    # an old A- key (a note, finding, link or bookmark) opens the same row; a malformed one is 404
    hexAB = kAB[-10:]
    ok("LG-AB: the combination key is MADE as LG-AB- and 10 hex", re.fullmatch(r"LG-AB-[0-9A-F]{10}", kAB) is not None, kAB)
    ok("LG-AB: the hash input is unchanged (the same 10 hex as the old A- rule)",
       hexAB == hashlib.sha256(json.dumps(sorted(ABK)).encode()).hexdigest()[:10].upper())
    _, nAB = get("analyst", kAB, "inf:mirai")
    _, oAB = get("analyst", "A-" + hexAB, "inf:mirai")
    ok("LG-AB: opened (200, 24 records)", nAB.get("records") == 24, nAB)
    ok("LG-AB: the old A- form opens the same row, and the answer shows the LG-AB code",
       oAB == nAB and oAB.get("records") == 24 and not re.search(r"(?<!LG-AB-)(?<![\w-])A-" + hexAB, json.dumps(oAB)), sorted(oAB)[:8])
    ok("LG-AB: the old A- form in lower case too", get("researcher", ("a-" + hexAB).lower(), "inf:mirai")[1].get("records") == 24)
    for bad in ("LG-AB-", "LG-AB-" + hexAB[:9], "LG-AB-" + hexAB + "0", "LG-AB-" + hexAB[:9] + "G", "LG-AB-0000000000", "LGAB" + hexAB, "LG-A-" + hexAB):
        ok(f"LG-AB malformed or unknown {bad!r}: 404", get("analyst", bad, "inf:mirai")[0] == 404)
    ok("NEGATIVE: canon_code leaves every other code as it is (an LG-O, an LG-A, a bare hex)",
       hp.canon_code("lg-o-0000aaaa") == "LG-O-0000AAAA" and hp.canon_code("LG-A-0000AAAA") == "LG-A-0000AAAA" and hp.canon_code(hexAB) == hexAB)

    print("5. No address; no write; installed")
    hits = sorted({x for t in texts for x in IPV4.findall(t)})
    ok("no IPv4 address in any answer", not hits, hits[:5])
    src = open(os.path.join(ROOT, "hostpat_intel.py"), encoding="utf-8").read()
    ok("hostpat_intel.py adds no route that writes (no POST, PUT, DELETE)", not re.search(r"methods\s*=", src))
    ok("hostpat_intel.py keeps its answers out of the data-access log (counts only)", "g.data_access_skip = True" in src)
    feats = open(os.path.join(ROOT, "features.py"), encoding="utf-8").read()
    ok("features.py installs hostpat_intel with hostpat's days", "hostpat_intel.install(app" in feats and '"days": out["hostpat"]["days"]' in feats)

    print("6. L1: the LG-O code on a note, and every reader of a finding's codes")

    def note(codes, finding=None):
        b = {"section": "infections", "name": "mirai", "text": "the whole pattern", "codes": codes}
        if finding:
            b["finding"] = finding
        r = c.post("/api/notes", json=b, headers={"X-Role": "researcher"})
        return r.status_code, (r.get_json(silent=True) or {})
    REFUSED = "is not a combination code known here."
    ok("the hook is set by hostpat_intel.install", N.PATTERN_KEPT is api["kept"])
    code, j = note([cP], {"to": "mgr1", "title": "Pattern P"})
    item = next((x for x in fnd.data["items"].values() if cP in (x.get("codes") or [])), None) if code == 200 else None
    ok("a kept pattern's LG-O code: the note and ONE finding carrying it", code == 200 and item is not None, (code, j))
    for what, cc in (("a pattern under the floor", cR), ("a malformed code (7 hex)", "LG-O-1234567"), ("a malformed code (letters)", "LG-O-XYZXYZXY"),
                     ("a code no kept day has", cZ)):
        code, j = note([cc])
        ok(f"{what}: refused with today's words", code == 400 and REFUSED in (j.get("error") or ""), (code, j))
    json.dump(old, open(os.path.join(data, "days", f"{OLD}.json"), "w"))
    ok("the old day's pattern while its day is kept: accepted", note([cZ])[0] == 200)
    os.remove(os.path.join(data, "days", f"{OLD}.json"))
    ok("the same code once its day is no longer kept: refused", note([cZ])[0] == 400)
    keep = N.PATTERN_KEPT
    N.PATTERN_KEPT = None
    ok("no hook (patterns not installed): an LG-O code refused", note([cP])[0] == 400)
    N.PATTERN_KEPT = lambda c_: 1 / 0
    ok("a hook that fails: refused (fails closed)", note([cP])[0] == 400)
    N.PATTERN_KEPT = keep
    ok("LG-C known: accepted, as today", note(["LG-C-0000AAAA"])[0] == 200)
    code, j = note(["LG-C-00000000"])
    ok("LG-C unknown: refused with today's words", code == 400 and j.get("error") == f"LG-C-00000000 {REFUSED}", j)
    ok("LG-A on a note: refused, as today", note(["LG-A-0000AAAA"])[0] == 400)
    ok("an LG-O and an LG-C together: accepted", note([cP, "LG-C-0000AAAA"])[0] == 200)
    # 2026-12-11: a Known pattern's LG-KP joins the pattern codes (the user: "Yes, build it")
    ok("notes.CODE_RX unchanged (LG-C/X/B only); the LG-O, LG-XO, LG-AB and LG-KP pattern codes their own",
       N.CODE_RX.pattern == r"^LG-[CXB]-[0-9A-F]{8}$" and N.PATTERN_RX.pattern == r"^(?:LG-(?:O|XO)-[0-9A-F]{8}|LG-(?:AB|KP)-[0-9A-F]{10})$")
    # lgolink3c (the lead's decision): kept() accepts an A- key when its abnormal row is on a kept day
    ok("an abnormal row's A- key (on the kept latest day): the note accepted", note([kAB])[0] == 200 and api["kept"](kAB))
    ok("the A- key of the 3-address row too (the lift: every abnormal row)", api["kept"](kLOW))
    ok("NEGATIVE: an A- key no kept day has: refused with today's words",
       note(["A-0000000000"])[0] == 400 and REFUSED in (note(["A-0000000000"])[1].get("error") or ""))
    ok("NEGATIVE: the old key (infections only) of a full-set row: refused",
       note([hp.combination_key(["inf:" + n for n in AB])])[0] == 400)
    ok("NEGATIVE: a malformed A- (9 hex): refused", note(["A-012345678"])[0] == 400)
    ok("LG-AB: the old A- form on a note is accepted (its LG-AB row is kept)", note(["A-" + kAB[-10:]])[0] == 200 and api["kept"]("A-" + kAB[-10:]))
    ok("LG-AB: a malformed LG-AB- (alone, 9 hex): refused", note(["LG-AB-"])[0] == 400 and note(["LG-AB-" + kAB[-10:-1]])[0] == 400)
    print("6b. lgolink3: the cross-organisation match's own code LG-XO (the user's \"yes\", 2026-12-09)")
    desc = lambda code_: combos.described(Book(), code_, None)          # noqa: E731
    xr = hp.cross_rows(res)
    xo = xr[0]["xo_code"] if xr else ""
    ok("the fixture's one cross match (sality + scan_mysql, 6 and 6) carries its LG-XO code, made from the set and the organisations",
       len(xr) == 1 and hp.CROSS_CODE_RX.match(xo) and xo == hp.cross_code(xr[0]["item_keys"], ["64506", "64507"]) and xr[0]["match"] == 6, xr)
    ok("no other code family matches LG-XO, and LG-XO matches none of them",
       not N.CODE_RX.match(xo) and not combos.CODE_RX.match(xo) and not combos.ANY_RX.match(xo) and not acodes.ACODE_RX.match(xo)
       and not hp.PATTERN_CODE_RX.match(xo) and not hp.CROSS_CODE_RX.match(cP))
    ok("the window's routes open it: an item (200) and Across reports (200)", get("researcher", xo, "inf:sality")[0] == 200
       and c.get(f"/api/intel/patterns/{xo}/across", headers={"X-Role": "researcher"}).status_code == 200)
    code, j = note([xo], {"to": "mgr1", "title": "Cross match"})
    xitem = next((x for x in fnd.data["items"].values() if xo in (x.get("codes") or [])), None) if code == 200 else None
    ok("a kept cross match's LG-XO code: the note and ONE finding carrying it (L1, as LG-O)", code == 200 and xitem is not None, (code, j))
    for what, cc in (("NEGATIVE: an LG-XO of a set in ONE organisation (not a match, under the 2-organisation floor)", hp.cross_code(pP["items"], ["64501"])),
                     ("NEGATIVE: an LG-XO no kept day has", "LG-XO-00000000"), ("a malformed LG-XO (7 hex)", "LG-XO-1234567")):
        code, j = note([cc])
        ok(f"{what}: refused with today's words", code == 400 and REFUSED in (j.get("error") or ""), (code, j))
    with app.test_request_context(headers={"X-Role": "researcher"}):
        g.user = {"user": "lg-test-researcher-check", "role": "researcher", "perms": ROLES["researcher"]}
        try:
            xshown, xlisted, xerr = fnd.shown(xitem, desc), fnd.list(False, desc, "lg-test-researcher-check", True), ""
        except Exception as e:  # noqa: BLE001
            xshown, xlisted, xerr = {}, [], repr(e)
    ok("findings.py shown() and list() with an LG-XO finding: no error, the code with empty words, listed",
       not xerr and any(x["code"] == xo for x in xshown.get("codes") or []) and any(x.get("id") == xitem["id"] for x in xlisted), xerr)
    ok("combos.py describe: no entry for LG-XO; acodes / findings ACODE_RX: not an analyst code; finding_watch reads LG-A only",
       desc(xo) == "" and not F.ACODE_RX.match(xo) and not xo.startswith("LG-A-"))
    xn = [x for n_ in nobj.list("infections", "mirai") for x in n_.get("codes") or [] if x["code"] == xo]
    ok("notes.py shown (the PDFs read these {code, text}): the LG-XO code with its words, no host",
       xn and all(set(x) == {"code", "text"} and not IPV4.search(x["text"]) for x in xn), xn)
    ok("no IPv4 address in what the Findings page gets for the LG-XO finding", not IPV4.search(json.dumps([xshown, xlisted], default=str)))
    # the readers of a finding's codes, with the finding carrying the LG-O code
    desc = lambda code_: combos.described(Book(), code_, None)          # noqa: E731  (combos.py:1696: no entry for LG-O)
    with app.test_request_context(headers={"X-Role": "researcher"}):
        g.user = {"user": "lg-test-researcher-check", "role": "researcher", "perms": ROLES["researcher"]}
        try:
            shown = fnd.shown(item, desc)
            listed = fnd.list(False, desc, "lg-test-researcher-check", True)
            err = ""
        except Exception as e:  # noqa: BLE001
            shown, listed, err = {}, [], repr(e)
    ok("findings.py shown() (:875, codes at :910) with an LG-O finding: no error, the code with empty words", not err and any(x["code"] == cP for x in shown.get("codes") or []), err or shown.get("codes"))
    ok("findings.py list() (:946; first-code links :980-994) with it: no error, it is listed", not err and any(x.get("id") == item["id"] for x in listed), err)
    ok("findings.py name_of (:852): the stored name (only an LG-A first code is looked up)", fnd.name_of(item, desc) == item.get("name"))
    ok("no IPv4 address in what the Findings page gets for it", not IPV4.search(json.dumps([shown, listed], default=str)))
    ok("combos.py describe / resolve_any (:1696-1698; advisory.py:524, :662): LG-O matches neither CODE_RX nor ANY_RX, so no entry",
       not combos.CODE_RX.match(cP) and not combos.ANY_RX.match(cP) and desc(cP) == "")
    ok("acodes.py pattern_of (:899; hostpat_more.py:449) and :913: LG-O is not an analyst code", not acodes.ACODE_RX.match(cP) and not F.ACODE_RX.match(cP))
    ok("finding_watch.py:105: only LG-A codes are read", not cP.startswith("LG-A-"))
    nl = nobj.list("infections", "mirai")
    nc = [x for n_ in nl for x in n_.get("codes") or [] if x["code"] == cP]
    ok("notes.py shown (:99; the PDFs reports_pdf.py:260/:349, executive_pdf.py:806, combo_pdf.py:382, combos.py:1060 read "
       "these {code, text}): the LG-O code with its words, no host", nc and all(set(x) == {"code", "text"} and not IPV4.search(x["text"]) for x in nc), nc)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} pattern-window checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
