#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Issues on the organisational patterns, apart from the services reports (op1217; the user: "split it properly",
"Keep the codes"; "cves that are kev should show and should come first"), on a made-up day in a temporary folder:
- a record's tags give its issues by the platform's one rule (issue_tags); a product tag or a CVE gives none;
- GOLDEN: the same day with and without issue tags has byte-equal pattern codes, ids, items, Abnormal keys, floors and
  counts: the issues never enter a code;
- Organisational rows count the issues on the row's own hosts, floored for a researcher; Cross-organisation and
  Abnormal issue counts rows count them exactly (each tab's own rule);
- a day file made before (no issues_of, no "issues" on its abnormal rows) reads as no issues, no error;
- an issue by the device's type (AI attack framework) is read from the services records only, beside the items: codes, ids,
  keys and counts as without it; the worker counts its kept days again once, and a run that was stopped goes on in the next;
- kinds() names "rep:" items "services";
- the routes: no issues_of, items_of or address in any role's answer; the KEV CVEs of the rows in "kev" (none without
  the KEV copy); external refused.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_pattern_issues.py"""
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

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


ROLES = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"}, "external": {"view"}}
CFG = hp.config()
DAY = "2026-12-01"
ADMIN = "exposed-admin-panel"
COMBO = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo"]


def build(issues=True, kind=None):
    """The day, by hand (floor 5):
      Q = qbot + scan_smb + CVE-2023-1389 exactly on 7 hosts in 64504 (4 tagged exposed-admin-panel, 1 also eol and
          eol-php) and 2 in 64505 (1 tagged): one Organisational row (64504 7) and one Cross row (64504 7, 64505 2);
      W = mirai + scan_telnet on 6 hosts in 64501, tagged with a product only (mikrotik): no issue;
      abnormal-count addresses: COMBO + device_id on 3 in 64501, 2 of them tagged device-implant (one combination);
      Z = zeus + scan_rdp + CVE-2021-9999 on 3 hosts in 64509: under the floor, no researcher row (the KEV leak test).
    issues=False: the same records with the issue tags left out (the CVE and the product tags kept). kind: the device type of
    every record, of both platforms."""
    d = hp.Day(DAY)
    if kind:
        d.add = lambda ip, asn, platform, report, rec, add=d.add: add(ip, asn, platform, report, dict(rec, device_type=kind))
    k = [0]

    def addr():
        k[0] += 1
        return f"203.0.113.{k[0]}"

    def tag(*xs):
        return ";".join(x for x in xs if issues or x.upper().startswith("CVE-") or x == "mikrotik")

    for net, n, tagged in (("64504", 7, 4), ("64505", 2, 1)):
        for j in range(n):
            a = addr()
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{DAY} 10:00:00", "src_port": 1, "infection": "qbot"})
            extra = (ADMIN,) if j < tagged else ()
            extra += ("eol", "eol-php") if (net == "64504" and j == 0) else ()
            d.add(a, net, "services", "scan_smb", {"timestamp": f"{DAY} 03:00:00", "tag": tag("CVE-2023-1389", *extra)})
    for _ in range(6):
        a = addr()
        d.add(a, "64501", "comms", "botnet_drone", {"timestamp": f"{DAY} 10:00:00", "src_port": 1, "infection": "mirai"})
        d.add(a, "64501", "services", "scan_telnet", {"timestamp": f"{DAY} 03:00:00", "tag": tag("mikrotik")})
    for j in range(3):
        a = addr()
        for h in range(13):
            for i in range(2):
                d.add(a, "64501", "comms", "botnet_drone", {"timestamp": f"{DAY} {h:02d}:10:00", "src_port": 30000 + h * 10 + i,
                                                            "infection": COMBO[(h * 2 + i) % 11]})
        d.add(a, "64501", "services", "device_id", {"timestamp": f"{DAY} 03:00:00", "tag": tag("device-implant") if j < 2 else ""})
    for _ in range(3):                      # Z: under the floor, one organisation: no researcher row carries it
        a = addr()
        d.add(a, "64509", "comms", "botnet_drone", {"timestamp": f"{DAY} 10:00:00", "src_port": 1, "infection": "zeus"})
        d.add(a, "64509", "services", "scan_rdp", {"timestamp": f"{DAY} 03:00:00", "tag": "CVE-2021-9999"})
    return d, hp.analyse(d, [], CFG)


day, res = build()
_, plain = build(issues=False)
QKEYS = ["cve:CVE-2023-1389", "inf:qbot", "rep:scan_smb"]

print("== Shadowserver's mapping (the user's table, 2026-12-17): page-named weaknesses are issues, protocol words labels")
import issue_tags as it  # noqa: E402
import services as svc  # noqa: E402
ISSUE = {"git-config-file": "Exposed Git config", "basic-auth": "Basic auth over HTTP", "vulnerable-plex": "Vulnerable Plex",
         "badsecret": "Bad secret", "openresolver": "Open resolver", "bogusresolver": "Bogus resolver",
         "socks4-open": "Open SOCKS proxy", "socks5-open": "Open SOCKS proxy", "vnc-unauth": "VNC without login",
         "mqtt-anon": "Anonymous MQTT", "isakmp-vulnerable": "Vulnerable ISAKMP", "ssl-freak": "FREAK",
         "ddos-middlebox": "DDoS middlebox", "sorry-ransomware": "Sorry ransomware", "freepbx-compromised": "FreePBX compromised",
         "honeypot-http-scan": "Honeypot HTTP scan", "eos-iis": "End of security updates (iis)",
         "possible-cve-2026-73570": "Possible CVE-2026-73570", "possible-2024-21410": "Possible CVE-2024-21410",
         "eol-php": "End of life (php)", "ssl-poodle": "POODLE (SSLv3)", "badcandy": "Badcandy", "device-implant": "Device implant",
         "exposed-admin-panel": "Exposed admin panel", "cpanel-compromised": "Cpanel compromised"}
ok("every tag of the table is the issue the table names", all(it.issue_of(t) == n for t, n in ISSUE.items()),
   [t for t, n in ISSUE.items() if it.issue_of(t) != n])
LABEL = ["http", "iot", "ssl", "vpn", "rdp", "smb", "mikrotik", "ssh", "snmp", "socks5", "vnc", "mongodb", "isakmp",
         "http-connect-proxy-closed", "exchange", "vmware-esxi", "android.badbox2", "residential-proxy",
         # on no page: they keep their place from before (labels)
         "exposed-phpinfo", "default_credentials", "rce", "login-panel", "bluekeep", "open-directory", "forticloud-sso-enabled"]
ok("NEGATIVE: protocol, product, family words and the words no page names stay labels", not any(it.issue_of(t) for t in LABEL),
   [t for t in LABEL if it.issue_of(t)])
ok("NEGATIVE: a CVE is kept apart, not an issue; possible-cve-… is", it.split(["cve-2024-3400", "possible-cve-2026-73570"])
   == (["Possible CVE-2026-73570"], []), it.split(["cve-2024-3400", "possible-cve-2026-73570"]))
row = svc.normalise_service({"tag": "vnc;vnc-unauth;eol;eol-php", "ip": "192.0.2.1"},
                            {"family": "Exposed service", "name": "scan_vnc", "label": "VNC"})
ok("the Services page reads the same rule: vnc-unauth and End of life (php), the bare eol dropped, vnc a label",
   row["issues"] == ["VNC without login", "End of life (php)"] and row["vulnerable"], row["issues"])
row = svc.normalise_service({"tag": "ssl;ssl-poodle", "ssl_poodle": "Y", "ip": "192.0.2.1"},
                            {"family": "Exposed service", "name": "scan_ssl_poodle", "label": "SSL POODLE"})
ok("NEGATIVE: the POODLE field and the ssl-poodle tag give one issue, not two", row["issues"] == ["POODLE (SSLv3)"], row["issues"])

pd = hp.Day(DAY)
pd.add("192.0.2.9", "64501", "services", "scan_http_vulnerable", {"timestamp": f"{DAY} 03:00:00", "tag": "http;possible-cve-2026-73570"})
pa = pd.addr["192.0.2.9"]
ok("possible-cve-…: the CVE stays an item, as before (codes unchanged), and the issue \"Possible CVE-…\" sits beside it "
   "(the user: \"possible cve should be a tag on that cve also\", \"Yes, both\")",
   "cve:CVE-2026-73570" in pa["items"] and sorted(pa["issues"]) == ["Possible CVE-2026-73570"], (sorted(pa["items"]), sorted(pa["issues"])))

print("== a record's tags give its issues by issue_tags; a product tag or a CVE gives none")
own = {ip: sorted(a["issues"]) for ip, a in day.addr.items()}
ok("exposed-admin-panel gives Exposed admin panel", own["203.0.113.2"] == ["Exposed admin panel"], own["203.0.113.2"])
ok("eol with eol-php gives End of life (php) only (the bare one dropped, as on the Services page)",
   own["203.0.113.1"] == ["End of life (php)", "Exposed admin panel"], own["203.0.113.1"])
ok("NEGATIVE: a CVE alone gives no issue", own["203.0.113.5"] == [], own["203.0.113.5"])
ok("NEGATIVE: a product tag (mikrotik) gives no issue", all(own[f"203.0.113.{i}"] == [] for i in range(10, 16)))
ok("the issues stay out of the items (no new item kind)", all(not str(i).startswith(("iss:", "Exposed", "End of"))
                                                              for a in day.addr.values() for i in a["items"]))

print("== GOLDEN: codes, ids, items, Abnormal keys, floors and counts byte-equal with and without issue tags")


def golden(r):
    return json.dumps({"patterns": [{k: p[k] for k in ("id", "code", "core_id", "set_ids", "items", "core", "n", "networks",
                                                       "big_networks", "hosts")} for p in r["patterns"]],
                       "items_of": r["items_of"], "item_n": r["item_n"], "counts": r["counts"], "leads": r["leads"],
                       "shared_keys": [hp.combination_key(hp.abnormal_keys(s)) for s in r["shared"]],
                       "combos": [c["key"] for c in hp.shared_combinations(r)["rows"]],
                       "org": [(x["code"], x["organisation"], x["hosts"], x["item_keys"]) for x in hp.org_rows(r)],
                       "cross": [(x["code"], x["xo_code"], x["match"], x["item_keys"]) for x in hp.cross_rows(r)]},
                      sort_keys=True)


ok("byte-equal", golden(res) == golden(plain), (len(golden(res)), len(golden(plain))))
ok("...and the tagged day does carry issues (the comparison is not empty)", bool(res.get("issues_of")))
ok("NEGATIVE: the untagged day carries none", not plain.get("issues_of"), plain.get("issues_of"))

print("== an issue by the device's type, from the services records only")
AI = "AI attack framework"
typed_day, typed = build(kind="AI-Attack-Framework")
ok("byte-equal: patterns, set ids, codes, combination keys, floors and counts with the type on every record", golden(typed) == golden(res), (len(golden(typed)), len(golden(res))))
ok("...and it is among the issues of every pattern host and every abnormal address with a services record",
   all(AI in v for v in typed["issues_of"].values()) and set(typed["issues_of"]) == set(typed["items_of"]) and all(AI in s["issues"] for s in typed["shared"]) and typed["shared"], typed["issues_of"])
org = [x for x in hp.org_rows(typed) if x["item_keys"] == QKEYS]
ok("...the Organisational row counts it on its 7 hosts, the tags' own issues as before", org and {i["name"]: i["hosts"] for i in org[0]["issues"]} == {AI: 7, "Exposed admin panel": 4, "End of life (php)": 1}, org)
ok("NEGATIVE: an ordinary type (router) is none", build(kind="router")[1]["issues_of"] == res["issues_of"])
cd = hp.Day(DAY)
cd.add("192.0.2.8", "64501", "comms", "botnet_drone", {"timestamp": f"{DAY} 03:00:00", "infection": "qbot", "device_type": "ai-attack-framework"})
ok("NEGATIVE: a network communications record's device type is not read as an issue", cd.addr["192.0.2.8"]["issues"] == set(), cd.addr)

print("== the worker: the kept days counted again once, a stopped run goes on in the next (a stand-in for the database)")
import datetime as dt  # noqa: E402
import types  # noqa: E402

import hostpat_read as hr  # noqa: E402
import hostpat_worker as hw  # noqa: E402
TODAY = dt.datetime(2026, 12, 20, 6, tzinfo=dt.timezone.utc)
ISOS = [(TODAY.date() - dt.timedelta(days=i)).isoformat() for i in range(15, 0, -1)]
RECS = {"botnet_drone": [{"filename": f"{d}-botnet_drone.csv", "src_ip": f"203.0.113.{n}", "src_asn": 64501, "src_port": 1, "timestamp": f"{d} 10:00:00", "infection": "qbot",
                          "device_type": "ai-attack-framework"} for d in ISOS for n in range(1, 8)],
        "device_id": [{"filename": f"{d}-device_id.csv", "ip": f"203.0.113.{n}", "asn": 64501, "timestamp": f"{d} 03:00:00", "tag": "", "device_type": "ai-attack-framework", "sector": "never asked for"}
                      for d in ISOS for n in range(1, 7)]}
clock, reads = [0.0], []


class Reports(dict):
    """The report collections: a record comes with the asked fields only; each day read takes 100 s on the clock."""

    def __missing__(self, name):
        def of(q):
            return [r for r in RECS[name] if re.match(q["filename"]["$regex"], r["filename"])]

        def find(q, fields):
            if name == "botnet_drone":
                reads.append(q["filename"]["$regex"].replace("\\", "").lstrip("^"))
                clock[0] += 100
            return [{k: v for k, v in r.items() if k in fields} for r in of(q)]
        return types.SimpleNamespace(count_documents=lambda q: len(of(q)), find=find)

    def list_collection_names(self):
        return list(RECS)


tmp = tempfile.mkdtemp(prefix="pattern-worker-")
import pymongo  # noqa: E402
real = pymongo.MongoClient
try:
    pymongo.MongoClient = lambda **_k: {os.environ.get("MONGO_DB", "shadowserver"): Reports()}
    hw.time = hr.time = types.SimpleNamespace(time=lambda: clock[0])

    def worker(limit, fmt="5"):
        """One run: (the days read, the status, {day: how many of its hosts have the issue}, the findings' keys)."""
        reads.clear()
        os.environ["HOSTPAT_MAX_SECONDS"], hw.FORMAT = str(limit), fmt
        hw.run(tmp, now=TODAY, log=lambda *_a: None)
        base = os.path.join(tmp, "data", "hostpat")
        load = lambda *p: json.load(open(os.path.join(base, *p), encoding="utf-8"))  # noqa: E731
        days_ = {d[:10]: load("days", d) for d in sorted(os.listdir(os.path.join(base, "days")))}
        return list(reads), load("status.json"), {d: sum(AI in v for v in x["issues_of"].values()) for d, x in days_.items()}, sorted(load("findings.json")["findings"])

    fields = dict(hr.FIELDS)
    hr.FIELDS.pop("device_type", None)
    before = worker(6000, "4")
    hr.FIELDS.update(fields)
    ok("(set-up) before the update: 8 kept days, no such issue, a finding", len(before[2]) == 8 and not any(before[2].values()) and len(before[3]) >= 1, before)
    same = worker(6000, "4")
    ok("NEGATIVE: the days kept in the old format are not read again on their own; the 7 before them are read at every run", same[0] == ISOS[:7] and not any(same[2].values()), same)
    cut = worker(1100)
    ok("the first run after the update, stopped by its limit: what it read has the issue, the other days stay as they were and are named", sum(v == 6 for v in cut[2].values()) == 4
       and cut[1]["partial_days"] and len(cut[2]) == 8, cut[1:3])
    then = worker(6000)
    ok("the next run goes on with those days and reads none of the finished ones again", not then[1]["partial_days"] and then[2] == {d: 6 for d in ISOS[7:]} and not {d for d, v in cut[2].items() if v == 6 and d not in cut[1]["partial_days"]} & set(then[0]), then)
    ok("...and the findings are the same ones, by the same keys", then[3] == cut[3] == before[3], then[3])
    after = worker(6000)
    ok("...after that a run costs what it did before the update", after[0] == same[0], after[0])
finally:
    pymongo.MongoClient = real
    shutil.rmtree(tmp, ignore_errors=True)

print("== each tab's own count rule")
org = [x for x in hp.org_rows(res) if x["item_keys"] == QKEYS]
ok("Organisational: one Q row, 64504 7 hosts", [(x["organisation"], x["hosts"]) for x in org] == [("64504", 7)], org)
ok("...its issues on its own 7 hosts: Exposed admin panel 4, End of life (php) 1",
   org and org[0]["issues"] == [{"name": "Exposed admin panel", "hosts": 4}, {"name": "End of life (php)", "hosts": 1}], org)
rorg = [x for x in hp.org_rows(res, floor_view=True) if x["item_keys"] == QKEYS]
FEW = hp.FEWER.format(floor=CFG["floor"])
ok(f"...for a researcher (floor_view): each under the floor as \"{FEW}\"",
   rorg and rorg[0]["issues"] == [{"name": "Exposed admin panel", "hosts": FEW}, {"name": "End of life (php)", "hosts": FEW}], rorg)
cross = [x for x in hp.cross_rows(res) if x["item_keys"] == QKEYS]
ok("Cross-organisation: the Q row's issues over both organisations, exact: Exposed admin panel 5, End of life (php) 1",
   cross and cross[0]["issues"] == [{"name": "Exposed admin panel", "hosts": 5}, {"name": "End of life (php)", "hosts": 1}], cross)
sc = hp.shared_combinations(res)["rows"]
ok("Abnormal issue counts: the combination's issues, exact: Device implant on 2 of its 3 addresses",
   len(sc) == 1 and sc[0]["hosts"] == 3 and sc[0]["issues"] == [{"name": "Device implant", "hosts": 2}], sc)
w = [x for x in hp.org_rows(res) if "inf:mirai" in x["item_keys"]]
ok("NEGATIVE: the product-tag row lists no issue", w and w[0]["issues"] == [], w)

print("== a day file made before (no issues_of, no issues on its abnormal rows): no issues, no error")
old = json.loads(json.dumps(res))
old.pop("issues_of")
for s in old["shared"]:
    s.pop("issues")
try:
    o_org, o_cross, o_sc = hp.org_rows(old), hp.cross_rows(old), hp.shared_combinations(old)["rows"]
    ok("every row's issues empty", all(x["issues"] == [] for x in o_org + o_cross + o_sc), (o_org, o_cross, o_sc))
    ok("...and the same rows otherwise", [x["code"] for x in o_org] == [x["code"] for x in hp.org_rows(res)]
       and [x["key"] for x in o_sc] == [x["key"] for x in sc])
except Exception as e:  # noqa: BLE001
    ok("an older day file reads without an error", False, f"{type(e).__name__}: {e}")

print("== kinds(): \"rep:\" is a services report")
ok("kinds groups infections, services, cves", hp.kinds(QKEYS) == {"infections": ["qbot"], "services": ["scan_smb"], "cves": ["CVE-2023-1389"]},
   hp.kinds(QKEYS))

print("== the routes, per role")
tmp = tempfile.mkdtemp(prefix="pattern-issues-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    with open(os.path.join(data, "days", f"{DAY}.json"), "w") as f:
        json.dump(res, f)
    with open(os.path.join(data, "findings.json"), "w") as f:
        json.dump(hp.update_findings({}, res, CFG), f)
    with open(os.path.join(data, "status.json"), "w") as f:
        json.dump({"made": 1, "day": DAY, "alarms": [], "counts": res["counts"]}, f)
    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check", "role": role, "perms": set(ROLES.get(role, ()))}

    hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}"})
    c = app.test_client()

    def get(role):
        r = c.get("/api/intel/patterns", headers={"X-Role": role})
        return r.status_code, r.get_json() or {}, r.get_data(as_text=True)

    sa, ja, ta = get("analyst")
    sr, jr, tr = get("researcher")
    se, _, _ = get("external")
    ok("analyst and researcher 200, external refused (403)", (sa, sr, se) == (200, 200, 403), (sa, sr, se))
    ok("no KEV copy: kev is empty for both", ja.get("kev") == [] and jr.get("kev") == [], (ja.get("kev"), jr.get("kev")))
    for who, text in (("analyst", ta), ("researcher", tr)):
        ok(f"{who}: no issues_of and no items_of in the answer", '"issues_of"' not in text and '"items_of"' not in text)
    ok("researcher: no address anywhere in the answer", not IPV4.search(tr), IPV4.findall(tr)[:3])
    v = jr.get("view") or {}
    rq = [x for x in v.get("org_rows") or [] if x["item_keys"] == QKEYS]
    ok("researcher: the Organisational row's issues floored", rq and all(i["hosts"] == FEW for i in rq[0]["issues"]), rq)
    rx = [x for x in v.get("cross_rows") or [] if x["item_keys"] == QKEYS]
    ok("researcher: the Cross row's issues exact", rx and rx[0]["issues"][0] == {"name": "Exposed admin panel", "hosts": 5}, rx)
    with open(os.path.join(tmp, "data", "attack_kev.json"), "w") as f:
        json.dump({"cves": {"CVE-2023-1389": {}, "CVE-2021-9999": {}, "CVE-1999-0001": {}}}, f)
    _, ja, _ = get("analyst")
    _, jr, _ = get("researcher")
    ok("with the KEV copy: an analyst's kev names the KEV CVEs of the rows they get (Z's too), never one of no row",
       ja.get("kev") == ["CVE-2021-9999", "CVE-2023-1389"], ja.get("kev"))
    ok("NEGATIVE: a researcher's kev holds only their rows' KEV CVEs: Z's, on a row their floor removes, is not there",
       jr.get("kev") == ["CVE-2023-1389"] and "CVE-2021-9999" not in json.dumps(jr), jr.get("kev"))
    with open(os.path.join(tmp, "data", "attack_kev.json"), "w") as f:
        f.write("{not json")
    sa2, ja2, _ = get("analyst")
    ok("an unreadable KEV copy: no marks, no error", sa2 == 200 and ja2.get("kev") == [], (sa2, ja2.get("kev")))
    print("== the Known tab (/api/intel/patterns/asks): a KEV CVE only there is marked for every role it reaches")
    import hostpat_more  # noqa: E402
    os.makedirs(os.path.join(data, "asks"))
    kp = lambda items, hosts: {"key": "|".join(items), "items": items, "labels": [hp.item_label(i) for i in items], "hosts": hosts,  # noqa: E731
                               "expected": 1.0, "lift": 6.0, "p": 0.001, "z": None, "usual": None, "history_days": 7, "label": "known",
                               "concentration": None, "kind": "pattern"}
    with open(os.path.join(data, "asks", f"{DAY}.json"), "w") as f:
        json.dump({"day": DAY, "asks": [], "important": [], "history_days": 7, "config": {"shown": 10},
                   "known": [kp(["cve:CVE-2020-1111", "inf:gamut"], 6), kp(["cve:CVE-2019-2222", "inf:necurs"], 2)]}, f)
    with open(os.path.join(tmp, "data", "attack_kev.json"), "w") as f:
        json.dump({"cves": {"CVE-2020-1111": {}, "CVE-2019-2222": {}}}, f)
    app2 = Flask("asks")
    app2.before_request(_who)
    hostpat_more.install(app2, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"]})
    c2 = app2.test_client()
    aa = c2.get("/api/intel/patterns/asks", headers={"X-Role": "analyst"})
    ar = c2.get("/api/intel/patterns/asks", headers={"X-Role": "researcher"})
    ja3, jr3, tr3 = aa.get_json() or {}, ar.get_json() or {}, ar.get_data(as_text=True)
    ok("analyst: both Known rows, each with its KEV CVE", aa.status_code == 200 and ja3.get("kev") == ["CVE-2019-2222", "CVE-2020-1111"]
       and [r.get("kev") for r in ja3.get("known") or []] == [["CVE-2020-1111"], ["CVE-2019-2222"]], (aa.status_code, ja3.get("kev")))
    rk = jr3.get("known") or []
    ok("researcher: the Known row at the floor is marked KEV (no items of its own: the mark from its stored pair)",
       ar.status_code == 200 and len(rk) == 1 and rk[0].get("kev") == ["CVE-2020-1111"] and jr3.get("kev") == ["CVE-2020-1111"]
       and "items" not in rk[0], (ar.status_code, rk, jr3.get("kev")))
    ok("the mark says no more than the row: each kev id of a researcher's row is readable in that row's key or labels",
       bool(rk) and all(all(c in str(r.get("key") or "") or c in [str(x) for x in r.get("labels") or []] for c in r.get("kev") or [])
                         for r in rk), [(r.get("key"), r.get("labels"), r.get("kev")) for r in rk])
    ok("NEGATIVE: the under-floor Known row's CVE is nowhere in the researcher's answer, not as a row and not in kev",
       "CVE-2019-2222" not in tr3, tr3.count("CVE-2019-2222"))
    ok("NEGATIVE: no address in the researcher's asks answer", not IPV4.search(tr3), IPV4.findall(tr3)[:3])
    with open(os.path.join(data, "asks", f"{DAY}.json")) as f:
        ok("the asks file on disk is not rewritten by an answer", "\"kev\"" not in f.read())
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
