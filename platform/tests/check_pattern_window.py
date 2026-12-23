#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""lgolink3c: a pattern window's host base, the kind names and the readable report names. On made-up day files, a
made-up Intel gathered index and a made-up services index in a temporary folder; DB-free. Run from the platform's
folder: .venv/bin/python tests/check_pattern_window.py

1. The host base (the user, 2026-12-09: "the amount that matches in every organisation"; "strange very strange how come
   we have another infection in there in across reports"): an LG-XO window counts and lists only the hosts whose set
   EQUALS the matched set (the row's rule, hostpat_detect.exact_networks), in the MATCHED organisations, on the row's
   day. Planted: a superset host, an organisation under the floor, and three shapes that miss an item of the set
   (badbox2 + vo1d2 + m0yv, badbox2 + hummer + vo1d2, badbox2 + vo1d2 + expiro + m0yv) whose hosts held the set on an
   earlier kept day. None of them is counted, none appears in Across reports; every Across reports combination holds
   every infection of the set; the window's Match and per-organisation counts equal the row's. An LG-O window with the
   row's organisation: the row's own hosts and count.
2. Kind names (the user: "smh warned you about the masking bit"): a dotted infection name that the value masking reads
   as a host name is shown as named to a researcher (privacy.kept_name, the platform's threat-name rule), in the
   patterns answer, the drill and the window's label; an address planted in a name is still masked.
3. Readable report names: the patterns answer carries each report's title from the one name map
   (services_kb.title_of through ServicesIntel.title_of); the chip row groups by Infections, Issues, CVEs.
"""
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g, request  # noqa: E402

import hostpat  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_intel  # noqa: E402
import privacy  # noqa: E402
import services_intel as SI  # noqa: E402
import small_codes  # noqa: E402
import unusual_detect as ud  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


ROLES = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"}}
CFG = hp.config()
FLOOR = CFG["floor"]
NEW, OLD = "2026-12-08", "2026-12-07"
B2, MM, V2, M0, HU, EX = "android.badbox2", "android.midnight-mimosa", "android.vo1d2", "m0yv", "android.hummer", "expiro"
SET = [B2, MM, V2]


class Settings:
    restricted = False


def ips(prefix, n, start=1):
    return [f"{prefix}.{i}" for i in range(start, start + n)]


A_EX, B_EX, C_EX = ips("203.0.113", 8), ips("203.0.113", 6, 21), ips("203.0.113", 2, 41)   # exactly the set
SUP = ips("203.0.113", 1, 51)                                                             # the set + expiro (A)
M1, M2, M3 = ips("198.51.100", 5), ips("198.51.100", 5, 21), ips("198.51.100", 5, 41)    # shapes missing an item
O_HOSTS = ips("192.0.2", 7)                                                               # an LG-O, one organisation
ASN = {"A": "64601", "B": "64602", "C": "64603", "O": "64604"}

# 2: a dotted infection name the value masking reads as a host name (privacy.mask_text -> "<host>") while the
# platform's threat-name rule keeps it (privacy.kept_name); the first of these that does (printed, a made-up name)
CANDIDATES = ["qsnatch.co", "dridex.top", "mylobot.info", "trickbot.net", "loader.io", "backdoor.win32.agent.example"]
DOTTED = next((c for c in CANDIDATES if privacy.mask_text(c, role="researcher") != c
               and privacy.kept_name(c, viewer={"perms": {"definitions"}, "role": "researcher"}) == c), None)
ADDR_NAME = "drop-198.51.100.200"                                                         # a name holding an address

# 4 (S9, the lead's precise rule: "A row = the exact set in 2 or more organisations at ANY count. 3 and 2 qualifies";
# the Architect: no exact 1-4 may be had by a researcher by subtraction): planted cross rows 3+2, 1+7, 4+4+12, each set
# its own (disjoint names); 5 (D2): 6 in one organisation and 2 in another, on BOTH tabs
S9 = {"3+2": (["nine_a1", "nine_a2"], [("64611", 3), ("64612", 2)]),
      "1+7": (["nine_b1", "nine_b2"], [("64613", 1), ("64614", 7)]),
      "4+4+12": (["nine_c1", "nine_c2", "nine_c3"], [("64615", 4), ("64616", 4), ("64617", 12)]),
      "6+2": (["nine_d1", "nine_d2"], [("64618", 6), ("64619", 2)]),
      # the lift (the user: "... so it can show one host in each organisation ..."): 3 and 1, Match 1, both named
      "3+1": (["nine_e1", "nine_e2"], [("64622", 3), ("64623", 1)])}
# the Organisational tab keeps the floor: a set on 4 hosts of one organisation is no row
ORG4 = (["100.66.0.%d" % k for k in range(1, 5)], "64624", ["four_a", "four_b"], "")
S9_GROUPS, _o = [], 1
for _name, (_set, _orgs) in S9.items():
    for _asn, _n in _orgs:
        S9_GROUPS.append(([f"100.64.{k // 250}.{k % 250 + 1}" for k in range(_o, _o + _n)], _asn, _set, ""))
        _o += _n


def build(day, groups, extra=()):
    d = hp.Day(day)
    for hosts, asn, infs, rep in groups:
        for a in hosts:
            for inf in infs:
                d.add(*ud.device_of({"src_ip": a, "src_asn": asn, "infection": inf, "timestamp": f"{day} 10:00:00",
                                     "src_port": 1}, Settings()), "botnet_drone",
                      {"src_ip": a, "src_asn": asn, "infection": inf, "timestamp": f"{day} 10:00:00", "src_port": 1})
            if rep:
                d.add(*ud.device_of({"ip": a, "asn": asn, "timestamp": f"{day} 03:00:00"}, Settings()), rep,
                      {"ip": a, "asn": asn, "timestamp": f"{day} 03:00:00"})
    return hp.analyse(d, [], CFG)


tmp = tempfile.mkdtemp(prefix="pattern-window-")
try:
    if DOTTED is None:
        ok("a made-up dotted infection name the value masking reads as a host name (for item 2)", False, CANDIDATES)
        DOTTED = CANDIDATES[0]
    print(f"(the planted dotted infection name: {DOTTED!r}, made up)")
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    new = build(NEW, [(A_EX, ASN["A"], SET, ""), (B_EX, ASN["B"], SET, ""), (C_EX, ASN["C"], SET, ""),
                      (SUP, ASN["A"], SET + [EX], ""),
                      (M1, ASN["A"], [B2, V2, M0], ""), (M2, ASN["B"], [B2, HU, V2], ""), (M3, ASN["A"], [B2, V2, EX, M0], ""),
                      (O_HOSTS, ASN["O"], [DOTTED, ADDR_NAME, "zeus"], "scan_cwmp"), ORG4] + S9_GROUPS)
    # an earlier kept day: the three shapes' hosts then held exactly the set (the window's old base took them in)
    old = build(OLD, [(M1 + M2 + M3, ASN["A"], SET, ""), (A_EX, ASN["A"], SET, "")])
    for r in (old, new):
        json.dump(r, open(os.path.join(data, "days", f"{r['day']}.json"), "w"))
    store = {}
    for r in (old, new):
        hp.update_findings(store, r, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    json.dump({"made": 1, "day": NEW, "alarms": [], "counts": new["counts"]}, open(os.path.join(data, "status.json"), "w"))

    xr = hp.cross_rows(new)
    row = next((x for x in xr if sorted(x["item_keys"]) == sorted("inf:" + n for n in SET)), None)
    ok("the fixture: one cross row for the set, Match 2 (A 8, B 6, C 2: every organisation at any count, S9)", row is not None and row["match"] == 2, xr)
    XO = row["xo_code"] if row else "LG-XO-00000000"
    matched = {str(o["asn"]): o["hosts"] for o in (row or {}).get("organisations_affected") or [] if not o.get("other")}
    ok("S1: the row's listed organisations = the ones its Match counts: A 8, B 6, C 2 (the superset host not counted)",
       matched == {ASN["A"]: 8, ASN["B"]: 6, ASN["C"]: 2} and row["match"] == min(matched.values()), matched)
    named = {k: v for k, v in matched.items() if v >= FLOOR}

    # ------------------------------------------------ the made-up indexes: Intel gathered (empty) and services
    class Intel:
        def index(self, scope=None):
            return {"by": {}, "days": [NEW]}

        def _shown(self, *a):
            pass

    sink = {}
    for hosts, infs in ((A_EX + B_EX + C_EX, SET), (SUP, SET + [EX]), (M1, [B2, V2, M0]), (M2, [B2, HU, V2]),
                        (M3, [B2, V2, EX, M0])):
        for a in hosts:
            sink[a] = {"sinkhole": [n for n in infs if n == V2], "sinkhole_http": sorted(n for n in infs if n != V2)}
    # the risk the lead asked to measure: one exactly-the-set host whose index entry is of another day (no midnight-mimosa)
    for a in A_EX[:5]:
        sink[a] = {"sinkhole": [V2], "sinkhole_http": [B2, M0]}
    svc_data = {"hosts": {}, "vals": {}, "combo_hosts": {}, "showable": {}, "fields": {}, "host_items": {},
                "host_reports": {}, "sink_rep": sink, "days": [NEW]}

    class Services:
        ctx = {}
        TITLES = {"scan_cwmp": "Accessible CWMP", "device_id": "Device Identification"}
        title_of = staticmethod(lambda n: Services.TITLES.get(n, n))

        def index(self, scope=None, load=True):
            return svc_data

        def carried(self, hosts, data=None, top=10):
            return {}

    sv = Services()
    SI._INSTANCE["svc"] = sv

    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"lg-test-{role}-check", "role": role, "perms": set(ROLES.get(role, ())), "persist": False}

    hpa = hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda a: f"Net {a}"})
    hostpat_intel.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "days": hpa["days"],
                                "intel": Intel(), "services": sv})
    import hostpat_more  # noqa: E402
    hmore = hostpat_more.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"]})
    c = app.test_client()

    def get(role, url):
        r = c.get(url, headers={"X-Role": role})
        return r.status_code, (r.get_json(silent=True) or {}), r.get_data(as_text=True)

    BAD = set(SUP) | set(M1) | set(M2) | set(M3)
    print("1. the host base of an LG-XO window")
    import hostpat_intel as HI
    for role in ("analyst", "researcher"):
        for it in SET:
            code, j, _t = get(role, f"/api/intel/patterns/{XO}/intel?item=inf:{it}")
            # lgolink3c (the user: "i said that 5 or more should be lifted for the two so it can show one host in each
            # organisation that has that category for both"): the same exact figures for a researcher
            wm, wo = 2, matched
            ok(f"{role}: {it}: 200, the window's Match and organisations equal the row's, exact, every organisation ({wm}; {wo})",
               code == 200 and j.get("match") == wm and {str(k): v for k, v in (j.get("organisations") or {}).items()} == wo
               and "other_organisations" not in j, (code, j.get("match"), j.get("organisations")))
            want = 16
            ok(f"{role}: {it}: its count is the matched hosts with exactly the set ({want}, every organisation), never the superset host or a missing-item shape",
               j.get("total") == want and j.get("base") == want, (j.get("total"), j.get("base")))
        code, j, t = get(role, f"/api/intel/patterns/{XO}/across")
        ax = j.get("across") or {}
        combos = ax.get("cross_combos") or []
        names = [{v[len("Infection: "):] for p in x.get("parts") or [] for v in p.get("items") or [] if v.startswith("Infection: ")} for x in combos]
        want = 16
        ok(f"{role}: Across reports 200, its devices only the matched hosts with exactly the set ({want})", code == 200 and ax.get("devices") == want, (code, ax.get("devices")))
        ok(f"{role}: Across reports: every combination holds every infection of the set (badbox2 + midnight-mimosa + vo1d2)",
           bool(combos) and all(set(SET) <= n for n in names), names)
        for shape in ({B2, V2, M0}, {B2, HU, V2}, {B2, V2, EX, M0}):
            ok(f"{role}: Across reports: no {' + '.join(sorted(shape))} combination", shape not in names, names)
        # the lead (researcher_4 showed "0 combinations"): with report data in the index, Across reports is NOT empty on
        # the exact-set base: the set's own combination (sinkhole: vo1d2; sinkhole_http: badbox2 + midnight-mimosa) with
        # its device count: the base minus A's 5 hosts whose index entry is of another day (16 - 5 = 11, every role)
        own_combo = [x for x in combos if sorted((p["report"], tuple(p["items"])) for p in x.get("parts") or [])
                     == [("sinkhole", (f"Infection: {V2}",)), ("sinkhole_http", (f"Infection: {B2}", f"Infection: {MM}"))]]
        cwant = 11
        ok(f"{role}: Across reports shows the set's combination (Sinkhole + Sinkhole HTTP) with {cwant} devices, {cwant} in 2+ reports",
           len(own_combo) == 1 and own_combo[0].get("devices") == cwant and ax.get("multi_devices") == want
           and ax.get("cross_combos_total", 0) >= 1, (own_combo, ax.get("multi_devices"), ax.get("cross_combos_total")))
        ok(f"{role}: no address in the window's answers", not IPV4.findall(t), IPV4.findall(t)[:3])
    # the walk's "0 combinations" (researcher_4): its made-up index had no report data (sink_rep empty); the same route
    # on that index is empty, so the empty card was the fixture, not the base
    keep = svc_data["sink_rep"]
    svc_data["sink_rep"] = {}
    code, j, _t = get("researcher", f"/api/intel/patterns/{XO}/across")
    svc_data["sink_rep"] = keep
    ok("an index without report data (the walk's) gives 0 combinations and 0 devices: the walk's empty Across reports",
       code == 200 and not (j.get("across") or {}).get("cross_combos") and (j.get("across") or {}).get("devices") == 0, j.get("across"))
    # the measurement the lead asked for: without the set filter, would the index's other day give an extra combination?
    b = None
    with app.test_request_context("/", headers={"X-Role": "analyst"}):
        g.user = {"user": "lg-test-a", "role": "analyst", "perms": ROLES["analyst"], "persist": False}
    base = set(A_EX + B_EX)
    raw = HI.across(sv, base, True, carried=False)
    raw_names = [{v[len("Infection: "):] for p in x.get("parts") or [] for v in p.get("items") or [] if v.startswith("Infection: ")} for x in raw.get("cross_combos") or []]
    print(f"  (measured: on the exact base alone, without the set filter, the index's other-day entry gives "
          f"{sum(1 for n in raw_names if not set(SET) <= n)} combination(s) without the set)")
    ok("measured: the exact base alone can still bring a combination without the set (an index entry of another day), so the window filters",
       any(not set(SET) <= n for n in raw_names), raw_names)

    print("1a. the codes of its sets of reports: the row's number is what the code finds, in every organisation or in one")
    import combos
    made, day_data = [], dict(svc_data, infected={}, host_issues={}, comms_days=[NEW])
    of_day = type("OfDay", (), {"ctx": {}, "index": lambda self, scope=None: day_data, "_slot": lambda self, scope: ([], [], None, "report", None)})()
    sv.ctx["on_codes"] = lambda section, name, report, rows: made.extend({"kind": "x", "section": section, "name": name, "parts": p} for p in rows
                                                                                    if SI.is_set({"parts": p}))     # the window's other cards record theirs too
    codes_ = {}
    for org, want in (("", A_EX + B_EX + C_EX), (ASN["A"], A_EX)):
        made.clear()
        code, j, t = get("researcher", f"/api/intel/patterns/{XO}/across" + (f"?org={org}" if org else ""))
        groups = ((j.get("across") or {}).get("tally") or {}).get("groups") or []
        found = [SI.Matcher(of_day, e, None).devices for e in made]
        ok(f"{'AS' + org if org else 'every organisation'}: one set of two reports, {len(want)} devices, and its code finds exactly those",
           code == 200 and [x_["devices"] for x_ in groups] == [len(want)] and found == [set(want)] and groups[0]["code"], (groups, found))
        ok("... no address in the code or its words", not IPV4.findall(json.dumps(made) + t), made)
        codes_[org] = (groups[0]["code"] if groups else "", combos.describe(made[0]) if made else "", groups[0].get("note") if groups else None)
    ok("NEGATIVE: one organisation's code is not the whole match's", codes_[""][0] != codes_[ASN["A"]][0], codes_)
    ok("the words say one organisation, or all three, by AS number", f"in one organisation only: AS{ASN['A']}" in codes_[ASN["A"]][1]
       and "in 3 organisations: " in codes_[""][1], codes_)
    ok("the pattern's day is the report day: no sentence about days", [c_[2] for c_ in codes_.values()] == ["", ""], codes_)
    svc_data["days"] = ["2026-12-09"]
    code, j, _t = get("researcher", f"/api/intel/patterns/{XO}/across")
    svc_data["days"] = [NEW]
    said = [x_.get("note") for x_ in ((j.get("across") or {}).get("tally") or {}).get("groups") or []]
    ok("the reports of another day: the row names both days", said == [f"The pattern's devices are those of {NEW}, their reports those of 2026-12-09."], said)
    del sv.ctx["on_codes"]

    print("1b. an LG-O window with the row's organisation")
    orow = next((x for x in hp.org_rows(new) if x["organisation"] == ASN["O"]), None)
    ok("the fixture: an Organisational row of 7 hosts in 64604", orow is not None and orow["hosts"] == 7, orow)
    if orow:
        for role in ("analyst", "researcher"):
            code, j, _t = get(role, f"/api/intel/patterns/{orow['code']}/intel?item=inf:zeus&org={ASN['O']}")
            ok(f"{role}: LG-O, inf:zeus: the row's own hosts (7), on the row's day", code == 200 and j.get("total") == 7 and j.get("day") == NEW, (code, j.get("total"), j.get("day")))

    p_id = next(p["id"] for p in new["patterns"] if sorted(p["items"]) == sorted("inf:" + n for n in SET))
    held_ = {k: ((get("researcher", f"/api/intel/patterns/{k}/across")[1].get("across") or {}).get("held")) for k in (XO, (orow or {}).get("code"), p_id)}
    ok("a match, an organisation's pattern and an older P- link: each sends the sentence for a row without a code", set(held_.values()) == {small_codes.HELD}, held_)

    print("2. kind names are not values")
    code, j, t = get("researcher", "/api/intel/patterns")
    keys = sorted({k for r in (j.get("view") or {}).get("org_rows") or [] for k in r.get("item_keys") or []})
    ok(f"researcher: the dotted infection name shown as named in the patterns answer (inf:{DOTTED})", f"inf:{DOTTED}" in keys, keys)
    ok("researcher: no \"<host>\" in the patterns answer", "<host>" not in t, re.findall(r".{20}<host>.{20}", t)[:3])
    ok("researcher: a name holding an address is still masked (no 198.51.100.200 in the answer)", "198.51.100.200" not in t)
    if orow:
        code, j, t = get("researcher", f"/api/intel/patterns/{orow['code']}")
        ok("researcher: the drill lists the dotted name as named", any(DOTTED in k for k in (j.get("item_keys") or []) + list((j.get("items") or {}).keys())), j)
        code, j, t = get("researcher", f"/api/intel/patterns/{orow['code']}/intel?item=inf:{DOTTED}&org={ASN['O']}")
        ok("researcher: the window's label of the dotted name is the name", j.get("label") == DOTTED, j.get("label"))

    print("3. readable report names, the one name map")
    for role in ("analyst", "researcher"):
        code, j, t = get(role, "/api/intel/patterns")
        ok(f"{role}: the answer carries scan_cwmp's title from the name map (Accessible CWMP)", (j.get("titles") or {}).get("scan_cwmp") == "Accessible CWMP", j.get("titles"))
    src = open(os.path.join(ROOT, "static", "js", "org-patterns.js"), encoding="utf-8").read()
    ok("org-patterns.js: the chip row reads the server's titles (j.titles) into the one title map", "Object.entries(j.titles || {})" in src)
    ok("org-patterns.js: the chip row grouped under the kinds (KIND_PILL: Infections, Issues, CVEs, in that order)",
       'box.append(el("span", "op-klabel op-fgrp", label))' in src
       and src.index('"infections", "Infections"') < src.index('"issues", "Issues"') < src.index('"cves", "CVEs"'))
    ok("org-patterns.js: the Issues chips are red (dz-pill bad; ack1217, the user: \"red will be fine\")",
       '["issues", "Issues", "bad", "iss"]' in src)
    ok("org-patterns.js: a cross window lists every matched organisation, no other-networks figure",
       "orgs: matched, other: 0 } : null" in src)
    ok("org-patterns.js: the page line on the Cross-organisation and Abnormal tabs says exact counts; the other tabs keep \"5 or more or 'fewer than 5'\"",
       'tab === "cross" || tab === "shared" ? " · counts only, exact, every organisation named"' in src
       and '" · counts only, each 5 or more or \\"fewer than 5\\""' in src)
    ok("org-patterns.js: the Abnormal tab's count is its rows (a researcher's combinations), not the banded total",
       '$g("patN2").textContent = combos ? fmt(combos.length) : count(sh.total);' in src)
    ok("org-patterns.js: a combination's window groups its items as Infections, Issues and CVEs (the full set)",
       "acrossUrl: across, keys: () => r.keys, itemText: shortItem, count, openHosts: null," in src
       and 'groupOf: () => "Infections"' not in src)
    ok("org-patterns.js: a row's window asks the routes with the row's organisation", "org=${encodeURIComponent(r.org)}" in src)
    isrc = open(os.path.join(ROOT, "static", "js", "intel.js"), encoding="utf-8").read()
    ok("intel.js: each issue's count on the row's base (fromParts); no whole-pattern analyst code on a cross window",
       "o.fromParts ?" in isrc and "o.acode && !o.cross" in isrc)
    isrc = open(os.path.join(ROOT, "static", "js", "intel.js"), encoding="utf-8").read()
    print("4. S9 and the lift: any count per organisation; a researcher sees every organisation named, exact")
    # the user: "i said that 5 or more should be lifted for the two so it can show one host in each organisation that
    # has that category for both" (supersedes the unnamed "fewer than 5" design)
    code_r, jr, tr_ = get("researcher", "/api/intel/patterns")
    vrows = (jr.get("view") or {}).get("cross_rows") or []
    for name, (iset, orgs) in S9.items():
        keys = sorted("inf:" + n for n in iset)
        arow = next((x for x in hp.cross_rows(new) if x["item_keys"] == keys), None)
        rrow = next((x for x in vrows if sorted(x.get("item_keys") or []) == keys), None)
        exact = {a: n for a, n in orgs}
        ok(f"{name}: a cross row (the analyst's): every organisation listed with its exact count, Match {min(exact.values())}",
           arow is not None and {str(o["asn"]): o["hosts"] for o in arow["organisations_affected"]} == exact
           and arow["match"] == min(exact.values()), arow)
        if name == "6+2":
            ok("D2: 6+2 also has its Organisational row (6 in 64618): on BOTH tabs (the lead's D2 (b))",
               any(x["organisation"] == "64618" and x["item_keys"] == keys for x in hp.org_rows(new)), hp.org_rows(new)[:3])
        ok(f"{name}: a researcher's row: every organisation NAMED with its exact count {exact}, the exact Match {min(exact.values())}",
           rrow is not None and {str(o.get("asn")): o["hosts"] for o in rrow["organisations_affected"]} == exact
           and not any(o.get("other") or o.get("asn") is None for o in rrow["organisations_affected"])
           and rrow["match"] == min(exact.values()), rrow)
        if not rrow:
            continue
        xo = rrow["xo_code"]
        for it in iset:
            c2, jw, tw = get("researcher", f"/api/intel/patterns/{xo}/intel?item=inf:{it}")
            ok(f"{name}: researcher window {it}: every organisation in its base ({sum(exact.values())}), the exact Match and organisations",
               c2 == 200 and jw.get("base") == sum(exact.values()) and jw.get("match") == min(exact.values())
               and {str(k): v for k, v in (jw.get("organisations") or {}).items()} == exact and "fewer" not in tw,
               (c2, jw.get("base"), jw.get("match"), jw.get("organisations")))
            ok(f"{name}: researcher window {it}: no address", not IPV4.findall(tw), IPV4.findall(tw)[:3])
    ok("researcher: no \"An organisation not named\", no \"fewer than 5\" on the Cross-organisation rows",
       "fewer than 5" not in json.dumps(vrows) and not any(o.get("other") for x in vrows for o in x["organisations_affected"]))
    ok("researcher and analyst: the planted set on 4 hosts of one organisation has no Organisational row (the floor kept)",
       not any(x["item_keys"] == ["inf:four_a", "inf:four_b"] for x in hp.org_rows(new) + ((jr.get("view") or {}).get("org_rows") or [])))
    ok("researcher: the Organisational tab keeps its floor: no row under 5 hosts (\"ill keep 5 to reduce noise\")",
       all(isinstance(x["hosts"], int) and x["hosts"] >= FLOOR for x in (jr.get("view") or {}).get("org_rows") or []),
       (jr.get("view") or {}).get("org_rows"))

    print("5. a set is 2 or more items (the user: \"that is a pattern\"); D3 (b)")
    one6 = ips("100.69.0", 6)                       # E1: the row's count is its hosts with exactly the shown (seed) set
    synth = {"day": NEW, "config": CFG, "items_of": {a: ["inf:one_a", "inf:one_b"] for a in one6}, "asn_of": {a: "64620" for a in one6},
             "patterns": [{"id": "P-SINGLECORE", "code": hp.pattern_code(["inf:one_a", "inf:one_b"]), "items": ["inf:one_a", "inf:one_b"],
                           "core": ["inf:one_a"], "sets": 2, "hosts": one6, "n": 6, "networks": {"64620": 6}, "big_networks": ["64620"]}]}
    srow = hp.org_rows(synth)
    ok("a pattern whose core is one item: its Organisational row shows the seed set (2 items), its LG-O code unchanged",
       len(srow) == 1 and srow[0]["item_keys"] == ["inf:one_a", "inf:one_b"] and srow[0]["code"] == synth["patterns"][0]["code"], srow)
    ok("every row of every tab on the made-up day has 2 or more items",
       all(len(x["item_keys"]) >= 2 for x in hp.org_rows(new) + hp.cross_rows(new) + hp.org_rows(new, floor_view=True)))
    single = build(NEW, [(ips("100.65.0", 9), "64621", ["only_one"], ""), (ips("100.65.1", 6), "64621", ["two_a", "two_b"], "")])
    ok("a planted single-item set (9 hosts) makes no pattern and no row; a planted 2-item set (6 hosts) does",
       not any("inf:only_one" in x["item_keys"] for x in hp.org_rows(single) + hp.cross_rows(single))
       and any(x["item_keys"] == ["inf:two_a", "inf:two_b"] for x in hp.org_rows(single)), hp.org_rows(single))

    print("6. S8: Move to notes from each tab carries a code notes.py accepts")
    import notes
    ok("Organisational (LG-O) and Cross-organisation (LG-XO) codes: notes.PATTERN_RX and PATTERN_KEPT accept them",
       bool(orow) and notes.PATTERN_RX.match(orow["code"]) and notes.PATTERN_RX.match(XO)
       and notes.PATTERN_KEPT(orow["code"]) and notes.PATTERN_KEPT(XO))
    s32 = next((x["xo_code"] for x in vrows if sorted(x.get("item_keys") or []) == ["inf:nine_a1", "inf:nine_a2"]), "")
    ok("S9: the LG-XO of a 3+2 row (no organisation at 5) is accepted on a note too", bool(s32) and notes.PATTERN_KEPT(s32), s32)
    ok("an LG-XO of a set in one organisation is refused (the negative kept)",
       not notes.PATTERN_KEPT(hp.cross_code(orow["item_keys"] if orow else [], [ASN["O"]])))
    seen = []
    sv.ctx = {"on_codes": lambda *a: seen.append(a)}
    code, j, _t = get("researcher", f"/api/intel/patterns/{XO}/across")
    xcodes = [x.get("code") for x in (j.get("across") or {}).get("cross_combos") or []]
    sv.ctx = {}
    ok("an Abnormal combination's code is the LG-X Across reports gives: notes.CODE_RX shape, recorded in the code book (on_codes)",
       bool(xcodes) and all(c and notes.CODE_RX.match(c) for c in xcodes) and len(seen) >= len(xcodes), (xcodes, len(seen)))
    ok("intel.js: an A- combination's Move to notes attaches that LG-X (comboCode: the Across reports code whose infections are exactly the combination's)",
       "comboCode(p))" in isrc and "infs(x) === want" in isrc)
    ok("intel.js: a Known pattern's Move to notes attaches its own LG-KP (o.patternCode from the server, 2026-12-11)",
       "p.o.patternCode" in isrc and "/^LG-KP-[0-9A-F]{10}$/" in isrc)

    print("7. Abnormal issue counts: from 5 names, the full set, the tile = the tab's rows, the A- window dissects")
    # the user: "ten it should start from 5 infections and if it has cve and services issues cves it should be stated";
    # "but abnormal is not 5 or more im confused"; "carry all of it only the intel window cant also dissect like how it
    # already does?"
    day_file = os.path.join(data, "days", f"{NEW}.json")
    keep_day = open(day_file, encoding="utf-8").read()

    def plant_abnormal(n):
        """n abnormal-count addresses on the latest day, each its own full set (5 infections + an issue + a CVE),
        in 3 organisations (n = 1: one organisation, one address)."""
        d = json.loads(keep_day)
        rows = []
        for k in range(n):
            infs = [f"abn{k}_{m}" for m in range(5)]
            rows.append({"ip": f"198.18.0.{k + 1}", "asn": str(64630 + k % 3), "names": {x: 2 for x in infs},
                         "items": sorted(["inf:" + x for x in infs] + ["rep:scan_cwmp", "cve:CVE-2023-1389"])})
        d["shared"] = rows
        open(day_file, "w", encoding="utf-8").write(json.dumps(d))
        return rows

    for n in (1, 3, 21):
        plant_abnormal(n)
        for role in ("analyst", "researcher"):
            cc, jc, _t = get(role, "/api/intel/patterns/counts")
            cp, jp, tp = get(role, "/api/intel/patterns")
            shown = len((jp.get("result") or {}).get("shared") or []) if role == "analyst" else \
                len(((jp.get("view") or {}).get("shared_combinations") or {}).get("rows") or [])
            ok(f"{role}: {n} abnormal combination(s): the tile is the exact number of rows on the tab ({shown})",
               cc == 200 and jc.get("shared") == shown == n and isinstance(jc.get("shared"), int), (jc.get("shared"), shown))
            ok(f"{role}: the tile's words carry the cut-off (5 names)", jc.get("shared_names") == 5, jc.get("shared_names"))
    rows1 = plant_abnormal(1)
    cp, jp, tp = get("researcher", "/api/intel/patterns")
    crow = (((jp.get("view") or {}).get("shared_combinations") or {}).get("rows") or [None])[0] or {}
    full = rows1[0]["items"]
    ok("researcher: one address: its row reads 1, its organisation named (64630: 1), no \"5 or more\" / \"fewer than 5\"",
       crow.get("hosts") == 1 and crow.get("organisations_affected") == [{"asn": "64630", "hosts": 1}]
       and "5 or more" not in json.dumps(crow) and "fewer than 5" not in json.dumps(crow), crow)
    ok("researcher: the row states the full set: its infections, the services report and the CVE (grouped by kind; op1217: a report is 'services')",
       crow.get("item_keys") == full and (crow.get("kinds") or {}).get("services") == ["scan_cwmp"]
       and (crow.get("kinds") or {}).get("cves") == ["CVE-2023-1389"] and len((crow.get("kinds") or {}).get("infections") or []) == 5, crow)
    ok("the A- key is of the full set (not of the infections alone)",
       crow.get("key") == hp.combination_key(full) != hp.combination_key([k for k in full if k.startswith("inf:")]), crow.get("key"))
    ak = crow.get("key") or "A-0000000000"
    for role in ("analyst", "researcher"):
        for it in full:
            ci, ji, ti = get(role, f"/api/intel/patterns/{ak}/intel?item={it}")
            ok(f"{role}: the A- window answers {it} as its own item, on the row's 1 address, exact (no \"fewer\")",
               ci == 200 and ji.get("total") == 1 and ji.get("state") != "fewer" and not IPV4.findall(ti), (ci, ji.get("state"), ji.get("total")))
        ca, ja, ta = get(role, f"/api/intel/patterns/{ak}/across")
        ok(f"{role}: the A- window's Across reports answers (200), no address, with the sentence for a row without a code",
           ca == 200 and not IPV4.findall(ta) and ja["across"].get("held") == small_codes.HELD, ca)
        ok(f"{role}: an item outside the set is refused (400)", get(role, f"/api/intel/patterns/{ak}/intel?item=rep:scan_rdp")[0] == 400)
    open(day_file, "w", encoding="utf-8").write(keep_day)

    print("8. pick(): the host table and analyst code take the exact-set base (the lead's decision (b))")
    # the lead: "(b): fix pick() to the exact-set base in 3c too, so no code ever holds more hosts than shown"
    p_set = next(p for p in new["patterns"] if sorted(p["items"]) == sorted("inf:" + n for n in SET))
    lgo = p_set.get("code") or hp.pattern_code(p_set["items"])
    ok("the fixture: the set's group also holds a similar host (the superset in A)", set(SUP) <= set(p_set["hosts"]), p_set["n"])
    with app.test_request_context("/"):
        g.user = {"user": "lg-test-a", "role": "analyst", "perms": ROLES["analyst"], "persist": False}
        for org, want_h in ((ASN["A"], A_EX), (ASN["B"], B_EX), (ASN["C"], C_EX)):
            sel, err = hmore["pattern_hosts"](lgo, [], org)
            ok(f"an organisation item's analyst code ({org}) holds exactly the hosts its count shows ({matched.get(org)})",
               err is None and sel and sorted(sel["hosts"]) == sorted(want_h) and len(sel["hosts"]) == matched.get(org), (err, sel and len(sel["hosts"])))
        sel, err = hmore["pattern_hosts"](lgo, [], "")
        ok("an LG-O code holds the exact-set hosts (16), never the similar superset host",
           err is None and sorted(sel["hosts"]) == sorted(A_EX + B_EX + C_EX) and not set(SUP) & set(sel["hosts"]), (err, sel and len(sel["hosts"])))
    # the lead's decision (1): "drill() uses the exact-set base, so the header, table, code and CSV agree. The tick boxes
    # show only the set's own items."
    dd = hp.drill([new], p_set["id"])
    ok("drill(): the header's count is the exact-set hosts (16); NEGATIVE: the similar superset host is not in it",
       dd["total"] == 16 and sorted(dd["days"].get(NEW) or []) == sorted(A_EX + B_EX + C_EX) and not set(SUP) & set(dd["days"].get(NEW) or []),
       (dd["total"], len(dd["days"].get(NEW) or [])))
    ok("drill(): the tick boxes are the set's own items only (the superset host's extra item not offered)",
       set(dd["items"]) == set(p_set["items"]), sorted(set(dd["items"]) - set(p_set["items"])))
    with app.test_request_context("/"):
        g.user = {"user": "lg-test-a", "role": "analyst", "perms": ROLES["analyst"], "persist": False}
        sel, err = hmore["pattern_hosts"](lgo, [], "")
    ok("header = code: drill() total == the analyst code's hosts (16)", err is None and dd["total"] == len(sel["hosts"]), (dd["total"], err))
    ch, jh, th = get("analyst", f"/api/intel/patterns/{lgo}/hosts?asn={ASN['A']}")
    ok("the host table of the same selection shows the same 8 hosts (the code holds what the table shows)",
       ch == 200 and jh.get("total") == 8 and (jh.get("acode") or {}).get("hosts") == 8, (ch, jh.get("total"), jh.get("acode")))

    msrc = open(os.path.join(ROOT, "hostpat_more.py"), encoding="utf-8").read()
    ok("hostpat_more.py: the asks and the finding's pattern panel (LG-O and LG-XO) use hostpat.researcher_masked (kind names kept)",
       msrc.count("hostpat.researcher_masked(") == 3)

    print("9. E1: every Organisational figure on the set the row SHOWS; (d): each window's analyst code; E4")
    # the user: "Counts use only hosts with exactly the matched set"; the lead: "the exact count, the window, the table,
    # the code and the CSV all use the set the row SHOWS (the core when 2+ items, else the seed)"; the lead's (d): "the
    # Cross window's organisation item sends LG-XO plus the AS number; the Org window sends LG-O (the core)"
    E9 = "2026-12-09"
    d9 = json.loads(open(os.path.join(data, "days", f"{NEW}.json"), encoding="utf-8").read())
    d9["day"] = E9
    d9["config"] = dict(d9.get("config") or CFG, shared_names=7)              # E4: the cut-off set to 7
    SEED, CORE = ["inf:e1a", "inf:e1b", "inf:e1c"], ["inf:e1a", "inf:e1b"]
    CORE_P, SEED_P = ips("100.70.0", 6), ips("100.70.1", 2)                   # organisation P (64640)
    SEED_Q, SUPER = ips("100.70.2", 3), ips("100.70.3", 1)                    # Q (64641); a superset host in P
    FOUR, FOUR_SUP = ips("100.71.0", 4), ips("100.71.1", 3)                   # a 7-host group, 4 exact (64643)
    for hs, asn, it in ((CORE_P, "64640", CORE), (SEED_P, "64640", SEED), (SEED_Q, "64641", SEED),
                        (SUPER, "64640", SEED + ["inf:e1d"]), (FOUR, "64643", ["inf:e2a", "inf:e2b"]),
                        (FOUR_SUP, "64643", ["inf:e2a", "inf:e2b", "inf:e2c"])):
        for a in hs:
            d9["items_of"][a], d9["asn_of"][a] = sorted(it), asn
    pe1 = {"id": "P-E1CORESEED", "code": hp.pattern_code(SEED), "items": SEED, "core": CORE, "sets": 3, "set_ids": [],
           "hosts": CORE_P + SEED_P + SEED_Q + SUPER, "n": 12, "networks": {"64640": 9, "64641": 3}, "big_networks": ["64640"]}
    pe2 = {"id": "P-E1FOURHOST", "code": hp.pattern_code(["inf:e2a", "inf:e2b"]), "items": ["inf:e2a", "inf:e2b"],
           "core": ["inf:e2a", "inf:e2b"], "sets": 2, "set_ids": [], "hosts": FOUR + FOUR_SUP, "n": 7,
           "networks": {"64643": 7}, "big_networks": ["64643"]}
    d9["patterns"] = d9["patterns"] + [pe1, pe2]
    f9 = os.path.join(data, "days", f"{E9}.json")
    open(f9, "w", encoding="utf-8").write(json.dumps(d9))
    try:
        orows9 = hp.org_rows(d9)
        r1 = [x for x in orows9 if x["pattern"] == "P-E1CORESEED"]
        ok("E1: the Organisational row shows the core and counts its organisation's hosts with exactly the core (6), not the group (9)",
           len(r1) == 1 and r1[0]["organisation"] == "64640" and r1[0]["hosts"] == 6 and r1[0]["item_keys"] == CORE, r1)
        ok("E1 NEGATIVE: a group of 7 with only 4 hosts on exactly its set has no Organisational row (the floor on the exact count)",
           not any(x["pattern"] == "P-E1FOURHOST" for x in orows9), [x for x in orows9 if x["pattern"] == "P-E1FOURHOST"])
        x9 = next((x for x in hp.cross_rows(d9) if x["pattern"] == "P-E1CORESEED"), None)
        ok("the fixture: the same pattern is a Cross row on its seed (P 2, Q 3, Match 2)",
           x9 is not None and x9["item_keys"] == SEED and x9["match"] == 2, x9)
        xo9 = (x9 or {}).get("xo_code", "LG-XO-00000000")
        lgo9 = pe1["code"]
        for role in ("analyst", "researcher"):
            cw, jw, _t = get(role, f"/api/intel/patterns/{lgo9}/intel?item=inf:e1a&org=64640")
            ok(f"{role}: E1: the LG-O window's base = the row's 6 (window = row)", cw == 200 and jw.get("base") == 6 and jw.get("total") == 6,
               (cw, jw.get("base"), jw.get("total")))
            cw, jw, _t = get(role, f"/api/intel/patterns/{lgo9}/intel?item=inf:e1c&org=64640")
            ok(f"{role}: E1: an item outside the shown set has no host in the LG-O window's base (the seed-only item: 0 or refused)",
               cw == 400 or (cw == 200 and not jw.get("total")), (cw, jw.get("total"), jw.get("state")))
        dd9 = hp.drill([d9], "P-E1CORESEED")
        ok("E1: drill() (the host view's header) = the row: 6 hosts, the core's items only",
           dd9["total"] == 6 and sorted(dd9["days"][E9]) == sorted(CORE_P) and set(dd9["items"]) == set(CORE), (dd9["total"], dd9["items"]))
        ch, jh, _t = get("analyst", f"/api/intel/patterns/{lgo9}/hosts?asn=64640")
        ok("E1: the Org window's host table (LG-O + its organisation) = 6, and its code = 6 (table = code)",
           ch == 200 and jh.get("total") == 6 and (jh.get("acode") or {}).get("hosts") == 6
           and sorted(x["ip"] for x in jh.get("rows") or []) == sorted(CORE_P), (ch, jh.get("total"), jh.get("acode")))
        ch, jh, _t = get("analyst", f"/api/intel/patterns/{xo9}/hosts?asn=64641")
        ok("(d): the Cross window's organisation item (LG-XO + Q) = Q's 3 hosts with exactly the seed; its code is the LG-XO",
           ch == 200 and jh.get("total") == 3 and (jh.get("acode") or {}).get("pattern") == xo9, (ch, jh.get("total"), jh.get("acode")))
        with app.test_request_context("/"):
            g.user = {"user": "lg-test-a", "role": "analyst", "perms": ROLES["analyst"], "persist": False}
            so, eo = hmore["pattern_hosts"](lgo9, [], "64640")
            sx, ex = hmore["pattern_hosts"](xo9, [], "64640")
            sq, eq = hmore["pattern_hosts"](xo9, [], "64641")
            sn, en = hmore["pattern_hosts"](xo9, [], "64642")
        ok("(d): Make analyst code from the Org window (LG-O, P) holds exactly the row's 6 core hosts",
           eo is None and sorted(so["hosts"]) == sorted(CORE_P) and so["code"] == lgo9, (eo, so and len(so["hosts"])))
        ok("(d) NEGATIVE: the Org window's code holds none of the Cross set's hosts, nor the superset host",
           eo is None and not (set(so["hosts"]) & set(SEED_P + SEED_Q + SUPER)), eo)
        ok("(d): Make analyst code from the Cross window's organisation item (LG-XO, P) holds exactly P's 2 seed hosts, code LG-XO",
           ex is None and sorted(sx["hosts"]) == sorted(SEED_P) and sx["code"] == xo9 and sx["asn"] == "64640", (ex, sx and len(sx["hosts"])))
        ok("(d) NEGATIVE: the Cross item's code holds none of the Org row's core hosts, nor the superset host",
           ex is None and not (set(sx["hosts"]) & set(CORE_P + SUPER)), ex)
        ok("(d): LG-XO with Q holds Q's 3; with an organisation not matched: refused",
           eq is None and sorted(sq["hosts"]) == sorted(SEED_Q) and en is not None and sn is None, (eq, en))
        # E4: the cut-off comes from the day's HOSTPAT_SHARED_NAMES (7 here), never fixed text
        for role in ("analyst", "researcher"):
            cc, jc, _t = get(role, "/api/intel/patterns/counts")
            cp, jp, _t = get(role, "/api/intel/patterns")
            got = (jp.get("result" if role == "analyst" else "view") or {}).get("shared_names")
            ok(f"{role}: E4: the tile and the patterns answer carry the cut-off 7 (set on the day)", jc.get("shared_names") == 7 and got == 7,
               (jc.get("shared_names"), got))
    finally:
        os.remove(f9)
    tsrc = open(os.path.join(ROOT, "templates", "_patterns_card.html"), encoding="utf-8").read()
    osrc = open(os.path.join(ROOT, "static", "js", "org-patterns.js"), encoding="utf-8").read()
    gsrc = open(os.path.join(ROOT, "static", "js", "glossary.js"), encoding="utf-8").read()
    ok("E4: no fixed \"5 or more infection names\" in the card template, the tab note or the glossary",
       "5 or more infection names" not in tsrc + osrc + gsrc)
    ok("E4: the tile's words and the tab note read the cut-off from the answer (sharedNames)",
       '$g("patN2Words").textContent = `${sharedNames(data)} or more infection names' in osrc
       and "One address with ${names} or more infection names" in osrc and 'id="patN2Words"' in tsrc)
    ok("E3: no unnamed leftovers in org-patterns.js (affectedUnnamed, \"An organisation not named\", \"fewer than 5 each\")",
       not any(s in osrc for s in ("affectedUnnamed", "An organisation not named", "fewer than 5 each", "x.matched")))
    ok("(d): intel.js: the Cross window's organisation item sends the LG-XO (p.code); the Org window's code its own organisation (ac.asn)",
       "detail: { slot, code: p.code, ticks: [], asn: String(x.asn)" in isrc and "if (ac.asn) sel.append(" in isrc
       and "acode: analyst && HOSTS_PAGE ? (own ? () => ({ target: card, day: rowDay, total: r.total, asn: r.org || \"\" })" in osrc)
    asrc = open(os.path.join(ROOT, "acodes.py"), encoding="utf-8").read()
    ok("(d): acodes.py labels a code made from an LG-XO (Cross-organisation pattern … · one organisation)",
       'return f"Cross-organisation pattern {pat[\'code\']} · one organisation · "' in asrc)
finally:
    SI._INSTANCE.pop("svc", None)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed")
sys.exit(1 if fails else 0)
