#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The patterns card's tabs on the server (orgx; the user's confirmed spec, 2026-12-09), on a made-up day whose
expected numbers are worked out by hand (below), in a temporary folder:
- Organisational: single-organisation patterns only, one row per organisation, never one row over several;
- Cross-organisation: the same EXACT set in 2+ organisations, ONE match count (cross_tally: the smallest
  per-organisation count; the user: "13: the amount that matches in every organisation, the most that both share"),
  Organisations affected with each organisation's own exact count; for analysts AND researchers;
- every row: Organisations affected, the items grouped as Infections, Issues, CVEs, the item keys for ticking;
- Abnormal issue counts for a researcher: one row per infection combination, its host count, Organisations
  affected, a key, no address; the analysts' answer keeps its address rows, unchanged.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_orgx.py

The day, by hand (floor 5):
  S  = mirai + scan_telnet + scan_ssh + CVE-2023-1389: exactly S on 9 hosts in 64501, 6 in 64502, 2 in 64503;
  S' = S + gafgyt on 3 hosts in 64502 (Jaccard 4/5 = 0.8: joins S's pattern). Pattern n = 20, networks 9 / 9 / 2.
       Exactly S: 64501 9, 64502 6, 64503 2. Matched in all three (lgolink3c S9: any count): CROSS, match min = 2.
  R  = andromeda + scan_rdp + scan_vnc + CVE-2020-0001 exactly on 8 hosts in 64506; R + emotet on 6 in 64507.
       Pattern n = 14, networks 8 / 6; exactly R only in 64506: NOT cross: one Organisational row, 64506 8 (E1: 64507's 6 carry R + emotet, not exactly R: no row).
  Q  = qbot + scan_smb on 7 hosts in 64504 and 2 in 64505: one Organisational row, 64504 7 (64505 under the floor),
       AND (S9; the lead's D2 (b): the Organisational tab keeps its rows) a Cross row, match 2, 64504 7 and 64505 2.
  Abnormal-count addresses: combination A (COMBO_A, 11 names) on 6 in 64501 and 2 in 64502 (8, both
  organisations named, exact: the lgolink3c lift); combination B (COMBO_B) on 3: its own row, exact.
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

import auth  # noqa: E402
import hostpat  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_more  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def safe(name, fn):
    """A check whose code may not exist yet (live before orgx): an exception is a FAIL, never a crash."""
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        ok(name, False, f"{type(e).__name__}: {e}")
        return None


ROLES = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"}}
CFG = hp.config()
DAY = "2026-12-01"
planted = []
K = [0]


def addr():
    K[0] += 1
    a = f"203.0.{K[0] // 250}.{K[0] % 250 + 1}"
    planted.append(a)
    return a


def host(d, net, infs, reps, cves=()):
    a = addr()
    for i in infs:
        d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{DAY} 10:00:00", "src_port": 1, "infection": i})
    for j, r in enumerate(reps):
        d.add(a, net, "services", r, {"timestamp": f"{DAY} 03:00:00", "tag": ",".join(cves) if j == 0 else ""})


COMBO_A = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo"]
COMBO_B = ["lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform", "victor"]


def build():
    d = hp.Day(DAY)
    for net, n, fam in (("64501", 6, COMBO_A), ("64502", 2, COMBO_A), ("64501", 3, COMBO_B)):
        for _ in range(n):
            a = addr()
            for h in range(13):
                for j in range(2):
                    d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{DAY} {h:02d}:10:00",
                                                           "src_port": 30000 + h * 10 + j,
                                                           "infection": fam[(h * 2 + j) % 11]})
    S = (["mirai"], ["scan_telnet", "scan_ssh"], ["CVE-2023-1389"])
    for net, n in (("64501", 9), ("64502", 6), ("64503", 2)):
        for _ in range(n):
            host(d, net, *S)
    for _ in range(3):
        host(d, "64502", ["mirai", "gafgyt"], S[1], S[2])
    R = (["andromeda"], ["scan_rdp", "scan_vnc"], ["CVE-2020-0001"])
    for _ in range(8):
        host(d, "64506", *R)
    for _ in range(6):
        host(d, "64507", ["andromeda", "emotet"], R[1], R[2])
    for net, n in (("64504", 7), ("64505", 2)):
        for _ in range(n):
            host(d, net, ["qbot"], ["scan_smb"])
    return hp.analyse(d, [], CFG)


res = build()
SKEYS = sorted(["inf:mirai", "rep:scan_telnet", "rep:scan_ssh", "cve:CVE-2023-1389"])
RKEYS = sorted(["inf:andromeda", "rep:scan_rdp", "rep:scan_vnc", "cve:CVE-2020-0001"])
pS = next(p for p in res["patterns"] if sorted(p["items"]) == SKEYS)
pR = next(p for p in res["patterns"] if sorted(p["items"]) == RKEYS)
pQ = next(p for p in res["patterns"] if sorted(p["items"]) == ["inf:qbot", "rep:scan_smb"])
print("== the made-up day is the one worked out by hand")
ok("S's pattern: 20 hosts, 64501 9, 64502 9, 64503 2 (S' joined)", pS["n"] == 20 and pS["networks"] == {"64501": 9, "64502": 9, "64503": 2},
   (pS["n"], pS["networks"]))
ok("R's pattern: 14 hosts, 64506 8, 64507 6", pR["n"] == 14 and pR["networks"] == {"64506": 8, "64507": 6}, (pR["n"], pR["networks"]))
ok("Q's pattern: 9 hosts, 64504 7, 64505 2", pQ["n"] == 9 and pQ["networks"] == {"64504": 7, "64505": 2}, (pQ["n"], pQ["networks"]))
ok("11 abnormal-count addresses", len(res["shared"]) == 11, len(res["shared"]))

print("== cross_tally: the smallest per-organisation count (the user's option 3)")
t = safe("cross_tally exists", lambda: hp.cross_tally({"A": 5530, "B": 13}))
ok("A 5,530 / B 13 gives 13 (not the sum 5,543, not the largest 5,530)", t == 13, t)
t3 = safe("cross_tally, three organisations", lambda: hp.cross_tally({"a": 40, "b": 7, "c": 12}))
ok("40 / 7 / 12 gives 7", t3 == 7, t3)

S_ORG = [{"asn": "64501", "hosts": 9}, {"asn": "64502", "hosts": 6}, {"asn": "64503", "hosts": 2}]
Q_ORG = [{"asn": "64504", "hosts": 7}, {"asn": "64505", "hosts": 2}]
QKEYS = ["inf:qbot", "rep:scan_smb"]
# lgolink3c E1 (the user: "Counts use only hosts with exactly the matched set"): 64507's hosts carry R + emotet: no row
ORG = [("64506", 8, RKEYS), ("64504", 7, ["inf:qbot", "rep:scan_smb"])]
S_KINDS = {"infections": ["mirai"], "services": ["scan_ssh", "scan_telnet"], "cves": ["CVE-2023-1389"]}

tmp = tempfile.mkdtemp(prefix="hostpat-orgx-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    json.dump(res, open(os.path.join(data, "days", f"{DAY}.json"), "w"))
    store = hp.update_findings({}, res, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    json.dump({"made": 1, "day": DAY, "alarms": [], "counts": res["counts"]}, open(os.path.join(data, "status.json"), "w"))
    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check", "role": role, "perms": set(ROLES.get(role, ()))}

    ctx = {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}"}
    hostpat.install(app, ctx)
    hostpat_more.install(app, ctx)
    c = app.test_client()

    def get(role, url):
        r = c.get(url, headers={"X-Role": role})
        return r.status_code, r.get_json()

    sa, ja = get("analyst", "/api/intel/patterns")
    sr, jr = get("researcher", "/api/intel/patterns")
    resA = (ja or {}).get("result") or {}
    v = (jr or {}).get("view") or {}
    ok("analyst and researcher: 200", sa == 200 and sr == 200, (sa, sr))

    for who, org, cross, oth, qth, m in (("analyst", resA.get("org_rows"), resA.get("cross_rows"), S_ORG, Q_ORG, 2),
                                         ("researcher", v.get("org_rows"), v.get("cross_rows"), S_ORG, Q_ORG, 2)):
        print(f"== {who}: Organisational = single-organisation rows, Cross = the exact set, ONE match count")
        got = [(r.get("organisation"), r.get("hosts"), r.get("item_keys")) for r in org or []]
        ok(f"{who}: Organisational rows exactly R 64506 8, Q 64504 7; NEGATIVE: no R row in 64507 (E1; S: 5+ in two organisations, not here; Q stays, D2)", got == ORG, got)
        ok(f"{who}: each Organisational row's Organisations affected is its one organisation and count",
           bool(org) and all([(o.get("asn"), o.get("hosts")) for o in r.get("organisations_affected") or []]
                             == [(r.get("organisation"), r.get("hosts"))] for r in org), org)
        ok(f"{who}: TWO Cross rows, S and Q (S9: any count per organisation)", isinstance(cross, list)
           and sorted(r.get("item_keys") for r in cross) == sorted([SKEYS, QKEYS]), cross)
        for keys, want in ((SKEYS, oth), (QKEYS, qth)):
            x = next((r for r in cross or [] if r.get("item_keys") == keys), {})
            ok(f"{who}: {keys[0]}: the match count is {m!r} (the smallest of every listed organisation's exact count: 2)", x.get("match") == m, x)
            ok(f"{who}: {keys[0]}: Organisations affected, every matched organisation named with its exact count (lgolink3c: the lift, every role)",
               [{k: o.get(k) for k in o if k != "name"} for o in x.get("organisations_affected") or []] == want, x)
        if cross:
            x = next((r for r in cross if r.get("item_keys") == SKEYS), {})
            ok(f"{who}: grouped as Infections, Services and reports, CVEs", x.get("kinds") == S_KINDS, x.get("kinds"))
    ok("analyst: Organisations affected carry the network's name",
       all(o.get("name") == f"AS{o.get('asn')} Net {o.get('asn')}" for r in (resA.get("org_rows") or [{}]) + (resA.get("cross_rows") or [])
           for o in r.get("organisations_affected") or [{}]))

    sc, jc = get("researcher", "/api/intel/patterns/counts")
    sc2, jc2 = get("analyst", "/api/intel/patterns/counts")
    ok("counts route: researcher cross 2, Organisational rows 2 (E1)", (jc or {}).get("cross") == 2 and (jc or {}).get("org_rows") == 2, jc)
    ok("counts route: analyst cross 2, Organisational rows 2 (E1)", (jc2 or {}).get("cross") == 2 and (jc2 or {}).get("org_rows") == 2, jc2)

    print("== Abnormal issue counts: combinations for a researcher, address rows for an analyst")
    comb = v.get("shared_combinations") or {}
    rows = comb.get("rows")
    fams = sorted(COMBO_A)
    # lgolink3c (the user: "i said that 5 or more should be lifted for the two ..."): every combination a row, exact
    ok("researcher: two combination rows (A on 8, B on 3), no \"other combinations\"",
       isinstance(rows, list) and [r.get("hosts") for r in rows] == [8, 3] and comb.get("other_combinations") == 0, comb)
    if rows:
        r0 = rows[0]
        ok("researcher: the row's infections and kinds", r0.get("names") == fams and r0.get("kinds") == {"infections": fams, "services": [], "cves": []}, r0)
        ok("researcher: host count exact (8)", r0.get("hosts") == 8, r0)
        ok("researcher: Organisations affected 64501 6 and 64502 2, both named",
           r0.get("organisations_affected") == [{"asn": "64501", "hosts": 6}, {"asn": "64502", "hosts": 2}], r0)
        ok("researcher: the key that opens it (A- and 10 hex) and its item keys",
           re.match(r"^LG-AB-[0-9A-F]{10}$", r0.get("key") or "") is not None and r0.get("item_keys") == ["inf:" + n for n in fams], r0)
    flat = json.dumps(jr)
    ok("researcher: no address anywhere in the answer", not [a for a in planted if a in flat] and not IPV4.findall(flat))
    # lgolink3d: each row also names its infection combination (the key the researchers' row opens), so an analyst's
    # Abnormal row opens its whole combination in the analysis window
    want = json.loads(json.dumps([dict(s, network=f"AS{s['asn']} Net {s['asn']}",
                                       combination=hp.combination_key(hp.abnormal_keys(s))
                                       if any(k.startswith("inf:") for k in hp.abnormal_keys(s)) else "")
                           for s in res["shared"]]))
    ok("analyst: the shared address rows unchanged but for the combination key (the day's 11 rows with the network's name)",
       len(want) == 11 and resA.get("shared") == want, (len(resA.get("shared") or []), len(want)))
    ok("analyst: no combination rows in the analysts' answer", "shared_combinations" not in json.dumps(ja))

    print("== the match count is one function")

    def one_place():
        real = hp.cross_tally
        hp.cross_tally = lambda counts: 999
        try:
            return ([x["match"] for x in hp.cross_rows(res)], [x["match"] for x in hp.researcher_view(res)["cross_rows"]],
                    [x.get("match") for x in (get("analyst", "/api/intel/patterns")[1]["result"]["cross_rows"])])
        finally:
            hp.cross_tally = real
    got = safe("cross_tally drives every cross row", one_place)
    ok("cross_tally drives the analysts' rows, the researchers' rows and the route", got == ([999, 999], [999, 999], [999, 999]), got)
    src = open(os.path.join(ROOT, "hostpat_detect.py"), encoding="utf-8").read()
    ok("cross_tally defined once, in hostpat_detect.py", src.count("def cross_tally(") == 1)
    for f in ("hostpat.py", "hostpat_more.py"):
        s = open(os.path.join(ROOT, f), encoding="utf-8").read()
        ok(f"{f}: no cross rule of its own (hp.cross_rows used; no big_networks length test)",
           "hp.cross_rows(" in s and "big_networks\") or []) >= 2" not in s, f)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} organisational tab checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
