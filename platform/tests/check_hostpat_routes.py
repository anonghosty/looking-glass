#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Organisational patterns' routes (hostpat.py), on made-up day files in a temporary folder:
- who opens them: analysts and administrators in full, researchers counts only, every other role refused; the
  addresses are under /api/intel/ (a researcher's list, closed in Peace of mind), in no other portal's list;
- the researcher's answers, the latest day and every single and pair tick of a pattern: no address, no host field,
  no per-address label, no count from 1 to 4 anywhere; shared addresses as counts per network at the floor (the
  maintainer, 2026-12-08: "a count like how the device principle is");
- the analyst's answer: the shared addresses themselves, with names, hours and ports, and no other address;
- a bad id, too many ticks, a tick that is not an item: refused; an LG-O code opens its pattern.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_routes.py
"""
import itertools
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

HOST_FIELDS = {"src_ip", "ip", "src_ref", "ip_ref", "hostname", "src_hostname", "dst_ip", "dst_hostname"}
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory",
                   "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"},
         "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"}, "external": {"view"}}

# ---------------------------------------------------------------- made-up days: shared addresses, patterns, thin cells
CFG = hp.config()
DAYS = ["2026-12-01", "2026-12-02", "2026-12-03"]
planted = []


def addr(k):
    a = f"203.0.113.{k}" if k < 250 else f"198.51.100.{k - 249}"
    planted.append(a)
    return a


def build(day, shift):
    d = hp.Day(day)
    k = shift
    # shared addresses: 6 in 64501, 2 in 64502, 1 in 64503 (all three signs)
    for net, n in (("64501", 6), ("64502", 2), ("64503", 1)):
        for _ in range(n):
            k += 1
            a = addr(k)
            for h in range(13):
                for j in range(2):
                    d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} {h:02d}:10:00", "src_port": 30000 + h * 10 + j,
                                                           "infection": f"fam{(h * 2 + j) % 11}"})
    # a pattern: 9 hosts in 64501, 6 in 64502, 3 in 64503; 4 in each carry scan_ssh too
    for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):
        for j in range(n):
            k += 1
            a = addr(k)
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
            if j < 4:
                d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
    # a thin pattern: 6 hosts over 3 networks
    for j in range(6):
        k += 1
        a = addr(k)
        d.add(a, f"6452{j % 3}", "comms", "sinkhole_http", {"timestamp": f"{day} 09:00:00", "src_port": 2, "infection": "andromeda"})
        d.add(a, f"6452{j % 3}", "services", "scan_rdp", {"timestamp": f"{day} 03:00:00"})
    # a second pattern, 12 hosts in 64504 (the Architect, 2026-12-08, F1/F2): hosts 0-3 also carry alpha, hosts 3-6
    # beta (so alpha AND beta: one host a day), host 9 alone carries scan_rare (3 hosts over 3 days, under the floor)
    for j in range(12):
        k += 1
        a = addr(k)
        d.add(a, "64504", "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 3, "infection": "qbot"})
        for rep in ("scan_smb", "scan_ftp", "scan_vnc", "scan_x"):
            d.add(a, "64504", "services", rep, {"timestamp": f"{day} 03:00:00"})
        extra = (["alpha"] if j <= 3 else []) + (["beta"] if 3 <= j <= 6 else [])
        for inf in extra:
            d.add(a, "64504", "comms", "botnet_drone", {"timestamp": f"{day} 11:00:00", "src_port": 4, "infection": inf})
        if j == 9:
            d.add(a, "64504", "services", "scan_rare", {"timestamp": f"{day} 03:00:00"})
    return hp.analyse(d, [], CFG)


tmp = tempfile.mkdtemp(prefix="hostpat-routes-")
data = os.path.join(tmp, "data", "hostpat")
os.makedirs(os.path.join(data, "days"))
store = {}
for i, day in enumerate(DAYS):
    res = build(day, i * 60)
    json.dump(res, open(os.path.join(data, "days", f"{day}.json"), "w"))
    hp.update_findings(store, res, CFG)
json.dump(store, open(os.path.join(data, "findings.json"), "w"))
json.dump({"made": 1, "day": DAYS[-1], "alarms": [], "counts": res["counts"]}, open(os.path.join(data, "status.json"), "w"))

app = Flask(__name__)


@app.before_request
def _who():
    role = request.headers.get("X-Role", "")
    g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check", "role": role, "perms": set(ROLES.get(role, ()))}


hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}"})
c = app.test_client()


def get(role, url):
    return c.get(url, headers={"X-Role": role})


def small(o):
    bad = []

    def walk(x, key=""):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
        elif isinstance(x, int) and not isinstance(x, bool) and key not in ("floor", "made") and 0 < x < 5:
            bad.append((key, x))
    walk(o)
    return bad


def leaks(o):
    flat = json.dumps(o)
    return ([a for a in set(planted) if a in flat] + IPV4.findall(flat)
            + [k for k in HOST_FIELDS if f'"{k}"' in flat] + (["S:/H: key"] if re.search(r'"[SH]:', flat) else []))


print("== who opens it")
for role in ROLES:
    want = 200 if role in ("admin", "analyst", "researcher") else 403
    a = get(role, "/api/intel/patterns").status_code
    pid = store["findings"] and next(k for k, f in store["findings"].items() if f["kind"] == "pattern")
    b = get(role, f"/api/intel/patterns/{pid}").status_code
    ok(f"{role}: the day {a}, a pattern {b} (expected {want})", a == want and b == want, (a, b))
ok("the addresses are in the researchers' list", auth.path_in("/api/intel/patterns", auth.DEFINITIONS_PATHS)
   and auth.path_in("/api/intel/patterns/P-0123456789", auth.DEFINITIONS_PATHS))
ok("...closed in Peace of mind (auth checks PEACE_CLOSED by prefix)", "/api/intel/patterns".startswith(auth.PEACE_CLOSED))
ok("...in no other portal's list", not any(auth.path_in("/api/intel/patterns", L) for L in
                                         (auth.MANAGEMENT_PATHS, auth.ADVISORY_PATHS, auth.AUDIT_PATHS, auth.PEACE_PATHS)))

print("== the researcher's day: counts only")
j = get("researcher", "/api/intel/patterns").get_json()
v = j["view"]
ok("no address, host field or per-address key anywhere", not leaks(j), leaks(j))
# lgolink3c (the user: "i said that 5 or more should be lifted for the two so it can show one host in each organisation
# that has that category for both"): the Cross-organisation and Abnormal issue counts tabs are exact; the floor stays elsewhere
LIFTED = ("shared_addresses", "shared_combinations", "cross_rows")
outside = {k: x for k, x in v.items() if k not in LIFTED}
ok("outside the two lifted tabs: no count from 1 to 4 anywhere", not small(outside), small(outside))
sa = v["shared_addresses"]
ok("shared addresses (lifted): the exact total 9, every network named with its count (6, 2, 1)",
   sa == {"total": 9, "networks": {"64501": 6, "64502": 2, "64503": 1}, "other_networks": 0}, sa)
pat = next(p for p in v["patterns"] if not p["thin"] and "64501" in p["networks"])
ok("the pattern: 18 hosts read \"15 or more\" (D1), 64501 and 64502 named, 64503's 3 as \"fewer than 5\"",
   pat["total"] == "15 or more" and pat["networks"] == {"64501": 9, "64502": 6} and pat["other_networks"] == "fewer than 5", pat)
ok("the thin pattern: a total only", any(p["thin"] and "networks" not in p for p in v["patterns"]))

print("== the researcher's drill-down: every single and pair tick")
pr = get("researcher", f"/api/intel/patterns/{pat['pattern']}").get_json()
keys = pr["item_keys"]
# the lead's decision (1): "drill() uses the exact-set base, so the header, table, code and CSV agree. The tick boxes
# show only the set's own items." E1 (the lead: "the exact count, the window, the table, the code and the CSV all use the
# set the row SHOWS (the core when 2+ items, else the seed)"): the row shows the core (mirai + scan_telnet + the CVE),
# which 7 hosts a day carry exactly (5 + 2 + 0); the 11 a day with scan_ssh carry more
ok("nothing ticked: the hosts with exactly the shown set over 3 days (21; not the seed's 33, not the group's 54)",
   pr["total"] == 21 and len(pr["per_day"]) == 3 and "In report scan_ssh" not in json.dumps(pr), pr)
bad, seen = [], 0
for n in (1, 2):
    for t in itertools.combinations(keys, n):
        q = "&".join("tick=" + __import__("urllib.parse").parse.quote(x) for x in t)
        r = get("researcher", f"/api/intel/patterns/{pat['pattern']}?{q}")
        seen += 1
        jj = r.get_json()
        bad += [(t, "status", r.status_code)] if r.status_code != 200 else []
        bad += [(t, x) for x in small(jj)] + [(t, x) for x in leaks(jj)]
ok(f"{seen} tick sets: no count from 1 to 4, no address", not bad and seen >= 6, bad[:5])
code = pat["code"]
ok("its LG-O code opens the same pattern", get("researcher", f"/api/intel/patterns/{code}").get_json().get("total") == 21)

print("== the researcher's drill-down under the floor (the Architect, 2026-12-08, F1/F2)")
p2 = next((p for p in v["patterns"] if "64504" in (p.get("networks") or {})), None)
ok("the second pattern: 12 hosts a day in 64504", p2 is not None and p2["total"] == 12, v["patterns"])
p2id = p2["pattern"] if p2 else "P-0000000000"
u = get("researcher", f"/api/intel/patterns/{p2id}").get_json()
# the exact-set base (the lead's decision (1)): 4 hosts a day carry exactly the set (hosts 7, 8, 10, 11); alpha, beta and
# scan_rare are issues of similar hosts, so they are no tick box at all
ok("unticked: 12 exact-set hosts over 3 days (not the group's 36); only the set's own items listed (12 each)",
   u.get("total") == 12 and set(u.get("items", {})) == {"qbot", "In report scan_smb", "In report scan_ftp", "In report scan_vnc", "In report scan_x"}
   and all(c == 12 for c in u.get("items", {}).values()), u)
ok("NEGATIVE: the similar hosts' issues (alpha, beta, scan_rare) are neither in items nor in item_keys",
   not any(x in json.dumps(u) for x in ("alpha", "beta", "scan_rare")), u.get("item_keys"))
r_rare = get("researcher", f"/api/intel/patterns/{p2id}?tick=rep%3Ascan_rare")
ok("ticking a similar host's item: 400, as a tick that is not an item", r_rare.status_code == 400, (r_rare.status_code, r_rare.get_json()))
r_none = get("researcher", f"/api/intel/patterns/{p2id}?tick=inf%3Anever_seen")
ok("an item the pattern does not have: the same 400 (no yes/no on an item)", r_none.status_code == 400, r_none.status_code)
an = get("analyst", f"/api/intel/patterns/{p2id}?tick=inf%3Aalpha&tick=inf%3Abeta")
ok("...the analyst: alpha AND beta, no exact-set host carries them (0)", an.status_code == 200 and an.get_json().get("total") == 0, an.get_json())
an_own = get("analyst", f"/api/intel/patterns/{p2id}?tick=inf%3Aqbot").get_json()
ok("...the analyst's tick of the set's own item keeps the 12", an_own.get("total") == 12, an_own)
print("== the data-access log: analysts' views recorded, researchers' not")
import data_access  # noqa: E402
ok("both routes are in the data-access log's list (data_viewed)",
   data_access.SENSITIVE.get("/api/intel/patterns", ("",))[0] == "data_viewed"
   and data_access.SENSITIVE.get("/api/intel/patterns/<pid>", ("",))[0] == "data_viewed")
logged = []
app2 = Flask("hp-log")


@app2.before_request
def _who2():
    role = request.headers.get("X-Role", "")
    g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check", "role": role, "perms": set(ROLES.get(role, ()))}


hostpat.install(app2, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}"})
data_access.register(app2, lambda ev, **kw: logged.append((ev, kw)), lambda: g.user["user"], lambda ip: "ref")
c2 = app2.test_client()
for role in ("analyst", "researcher"):
    for url in ("/api/intel/patterns", f"/api/intel/patterns/{pat['pattern']}"):
        logged.clear()
        r = c2.get(url, headers={"X-Role": role})
        ev = [e for e, _ in logged]
        want = ["data_viewed"] if role == "analyst" else []
        ok(f"{role} {url.split('/api/intel/')[1][:20]}: {r.status_code}, logged {ev or 'nothing'}",
           r.status_code == 200 and (ev == want if data_access.enabled() or role == "researcher" else True), logged)

print("== the analyst's day: everything")
ja = get("analyst", "/api/intel/patterns").get_json()
sh = ja["result"]["shared"]
ok("the shared addresses themselves, with names, hours and ports",
   len(sh) == 9 and all(s["ip"] in planted and len(s["names"]) == 11 and s["hours"] == 13 and s["top_ports"] for s in sh), sh[:1])
ok("...and their network's name", all(s["network"].startswith("AS") for s in sh))
pa = get("analyst", f"/api/intel/patterns/{pat['pattern']}?tick=rep%3Ascan_ssh").get_json()
ok("NEGATIVE (E1): scan_ssh, not in the shown set, keeps no host", pa["total"] == 0, pa)
pt = get("analyst", f"/api/intel/patterns/{pat['pattern']}?tick=rep%3Ascan_telnet").get_json()
ok("a tick of a shown issue keeps the analyst's 7 a day (5 + 2)", pt["total"] == 21 and list(pt["days"].values()) == [7] * 3, pt)
sent = set(IPV4.findall(json.dumps(ja)))
ok("no address but the abnormal issue counts' own, as the page shows no other", sent == {s["ip"] for s in sh}, f"{len(sent)} sent, {len(sh)} shown")
ok("...and none in one pattern's answer", not IPV4.findall(json.dumps(pt)), len(set(IPV4.findall(json.dumps(pt)))))
ok("the findings, one per pattern at the floor, persistent first", [f["kind"] for f in ja["findings"]["pattern"]] == ["pattern"] * 3
   and all(len(f["days"]) == 3 for f in ja["findings"]["pattern"]), ja["findings"]["pattern"])

print("== past the 31 days: the count and \"host list no longer kept\" (the maintainer, 2026-12-08)")
fpath = os.path.join(data, "findings.json")
saved = open(fpath).read()
old_st = json.loads(saved)
pkey = next(k for k, f in old_st["findings"].items() if f["kind"] == "pattern")
n_before = len(old_st["findings"][pkey]["ticked"])
for f in old_st["findings"].values():
    f["first"] = "2026-10-01"
hp.drop_hosts(old_st, DAYS[-1], CFG, lambda k: k[0] + "#" + __import__("hmac").new(b"k" * 32, k[2:].encode(), "sha256").hexdigest()[:24])
json.dump(old_st, open(fpath, "w"))
jd = get("analyst", "/api/intel/patterns").get_json()
fp = next(f for f in jd["findings"]["pattern"] if f["key"] == pkey)
ok("the analyst's finding: no host list, its count, the words",
   "ticked" not in fp and fp.get("hosts") is None and fp.get("hosts_count") == n_before and fp.get("hosts_note") == "host list no longer kept", fp)
ok("...no address left in any finding the analyst gets (the day files, kept 8 days, still list them)",
   not IPV4.findall(json.dumps(jd["findings"])), IPV4.findall(json.dumps(jd["findings"]))[:3])
jp = get("analyst", f"/api/intel/patterns/{pkey}").get_json()
ok("...and in one pattern's view", (jp.get("finding") or {}).get("hosts_note") == "host list no longer kept", jp.get("finding"))
open(fpath, "w").write(saved)

print("== refused")
ok("an id that is not one: 404", get("analyst", "/api/intel/patterns/x").status_code == 404
   and get("researcher", "/api/intel/patterns/P-ZZZZZZZZZZ").status_code == 404)
ok("a pattern not kept: 404", get("researcher", "/api/intel/patterns/P-0000000000").status_code == 404)
ok("21 ticks: 400", get("analyst", f"/api/intel/patterns/{pat['pattern']}?" + "&".join(f"tick=inf:x{i}" for i in range(21))).status_code == 400)
ok("a tick that is not an item: 400", get("researcher", f"/api/intel/patterns/{pat['pattern']}?tick=ip:203.0.113.5").status_code == 400)

print("== being worked out (svcwarm4's contract, lgolink3d)")
# a poller (X-LG-Poll: 1) gets the answer when ready within 2 s, else 202 {working} at once and the answer on a later
# poll, byte-equal to the plain answer; without the header the route answers as before (never a 202)
import time  # noqa: E402
for role in ("analyst", "researcher"):
    plain = get(role, "/api/intel/patterns")
    fast = c.get("/api/intel/patterns", headers={"X-Role": role, "X-LG-Poll": "1"})
    ok(f"{role}: a poller with the answer ready in time gets it (200, byte-equal to the plain answer)",
       fast.status_code == 200 and fast.get_data() == plain.get_data(), fast.status_code)
real_read = hostpat._read
hostpat._read = lambda p: (time.sleep(0.6), real_read(p))[1]          # a slow disk: the day files take seconds
os.utime(os.path.join(tmp, "data", "hostpat", "status.json"))         # a new answer is needed (the files changed)
t0 = time.time()
w = c.get("/api/intel/patterns", headers={"X-Role": "researcher", "X-LG-Poll": "1"})
took = time.time() - t0
wj = w.get_json() or {}
ok("slow: 202 within about 2 s, {working, what, retry_after: 3}, Retry-After: 3, no data in it",
   w.status_code == 202 and took < 3.5 and wj.get("working") is True and wj.get("retry_after") == 3 and w.headers.get("Retry-After") == "3"
   and set(wj) == {"working", "what", "retry_after"}, (w.status_code, round(took, 2), wj))
for _ in range(40):
    time.sleep(0.5)
    r2 = c.get("/api/intel/patterns", headers={"X-Role": "researcher", "X-LG-Poll": "1"})
    if r2.status_code != 202:
        break
hostpat._read = real_read
ok("slow: a later poll gets the answer, byte-equal to the plain answer", r2.status_code == 200 and r2.get_data() == get("researcher", "/api/intel/patterns").get_data(), r2.status_code)
hostpat._read = lambda p: (time.sleep(0.6), real_read(p))[1]
os.utime(os.path.join(tmp, "data", "hostpat", "status.json"))
np_ = get("researcher", "/api/intel/patterns")
hostpat._read = real_read
ok("NEGATIVE: without the header the route waits and answers (never a 202)", np_.status_code == 200 and "working" not in (np_.get_json() or {}))
ok("refused stays refused for a poller (403 before any work)", c.get("/api/intel/patterns", headers={"X-Role": "management", "X-LG-Poll": "1"}).status_code == 403)

shutil.rmtree(tmp)
print(f"\n{checks - len(fails)}/{checks} organisational pattern route checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
