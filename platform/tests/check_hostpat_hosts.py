#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Organisational patterns, P2 routes (hostpat_more.py) and the one shared host-table function (host_table.py), on
made-up day files in a temporary folder and made-up events in memory:
- the analysts' host table of a pattern (GET /api/intel/patterns/<id>/hosts): analysts and administrators only, every
  other role refused (403), researchers above all; its rows from host_table.rows (events, city, first and last seen,
  both platforms merged per host); ticks narrow it, a network filters it, an LG-O code opens it; bad input refused;
- it is in the data-access log as a view, and as an export with download=1;
- the "Abnormal issue count" / "Raised issue count" label: only for a viewer with the unmasked permission;
- Looking Glass asks (GET /api/intel/patterns/asks): analysts in full, researchers counts only (no address, no count
  from 1 to 4), management, advisors, auditors and external accounts refused; GET /api/mgmt/asks is gone (lgolink3b,
  the user: management gets NO Looking Glass asks): 404 for every role; a download is
  one audit line ("pattern_export"), every time; a researcher's patterns download too (hostpat.py);
- the map's "Most active source hosts" rows from host_table.rows equal the rows the old code built.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_hosts.py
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
import data_access  # noqa: E402
import host_table  # noqa: E402
import hostpat  # noqa: E402
import hostpat_asks as ha  # noqa: E402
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


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory",
                   "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"},
         "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"}, "external": {"view"}}

CFG = hp.config()
DAYS = ["2026-12-01", "2026-12-02", "2026-12-03"]


def addr(k):
    return f"203.0.113.{k}" if k < 250 else f"198.51.100.{k - 249}"


def build(day, shift):
    d = hp.Day(day)
    k = shift
    for net, n in (("64501", 6), ("64502", 2)):           # shared addresses (13 hours, a new port each time)
        for _ in range(n):
            k += 1
            a = addr(k)
            for h in range(13):
                for j in range(2):
                    d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} {h:02d}:10:00", "src_port": 30000 + h * 10 + j,
                                                           "infection": f"fam{(h * 2 + j) % 11}"})
    for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):   # the pattern: mirai + scan_telnet + a CVE; 4 per network scan_ssh
        for j in range(n):
            k += 1
            a = addr(k)
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
            if j < 4:
                d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
    return hp.analyse(d, [], CFG)


tmp = tempfile.mkdtemp(prefix="hostpat-hosts-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    store = {}
    results = []
    for i, day in enumerate(DAYS):
        res = build(day, 0)                 # the same hosts every day
        results.append(res)
        json.dump(res, open(os.path.join(data, "days", f"{day}.json"), "w"))
        hp.update_findings(store, res, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    json.dump({"made": 1, "day": DAYS[-1], "alarms": [], "counts": res["counts"]}, open(os.path.join(data, "status.json"), "w"))
    latest = results[-1]
    pat = max(latest["patterns"], key=lambda p: p["n"])
    pid, code = pat["id"], pat["code"]
    # lgolink3c (the lead's decision (b): "fix pick() to the exact-set base in 3c too, so no code ever holds more hosts
    # than shown"): the table's hosts are the group's hosts with exactly the pattern's set (its similar hosts left out)
    group = sorted(pat["hosts"])
    hosts = sorted(hp.exact_hosts(latest, pat, keys=hp.shown_keys(pat)))     # E1: the set the row shows
    per = {a: sum(1 for ip in hosts if latest["asn_of"][ip] == a) for a in ("64501", "64502", "64503")}
    shared_ip = latest["shared"][0]["ip"]
    # a pattern host marked "possibly shared" (as the day file would hold it)
    possible_ip = hosts[0]
    latest["possibly_shared"] = [possible_ip]
    json.dump(latest, open(os.path.join(data, "days", f"{DAYS[-1]}.json"), "w"))

    # the day's events in memory: comms for every pattern host (3 events, one city), services for half of them
    import datetime as dt
    t0 = dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc).timestamp()
    comms, svc = [], []
    for n, ip in enumerate(hosts + [x for x in group if x not in hosts]):
        for j in range(3):
            comms.append({"src_ip": ip, "src_city": "Port Louis", "src_asn": latest["asn_of"][ip], "src_ref": f"r{n}",
                          "infection": "mirai", "_t": t0 + 3600 * (j + 1)})
        if n % 2 == 0:
            svc.append({"ip": ip, "city": "Port Louis", "asn": latest["asn_of"][ip], "ip_ref": f"r{n}",
                        "report_label": "Open Telnet", "_t": t0 + 60})
    comms.sort(key=lambda e: e["_t"])
    svc.sort(key=lambda e: e["_t"])

    def in_memory(day):
        return [(comms, host_table.COMMS), (svc, host_table.SERVICES)] if day == DAYS[-1] else []

    audit_lines = []

    class Audit:
        @staticmethod
        def add(event, user="", detail="", target=""):
            audit_lines.append((event, user, target, detail))

    app = Flask(__name__)
    logged = []

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check", "role": role, "perms": set(ROLES.get(role, ()))}

    has_perm = lambda p: p in g.user["perms"]  # noqa: E731
    hostpat.install(app, {"base_dir": tmp, "has_perm": has_perm, "network": lambda asn: f"Net {asn}", "audit": Audit})
    hostpat_more.install(app, {"base_dir": tmp, "has_perm": has_perm, "network": lambda asn: f"Net {asn}", "audit": Audit,
                               "in_memory": in_memory})
    data_access.register(app, lambda event, **kw: logged.append((event, kw)), lambda: g.user["user"], lambda ip: ip)
    c = app.test_client()

    def get(role, url):
        return c.get(url, headers={"X-Role": role})

    def negative_mgmt_asks(src, route):
        """live's /api/mgmt/asks put back into this hostpat_more.py (a copy in memory, its own Flask app): the status
        management gets (live: 200), so the 404 check above is shown to be able to fail."""
        import types
        mark = "    # ---------------------------------------------------------------- the day panel's figures (tiles)"
        if mark not in src:
            return None
        mod = types.ModuleType("hostpat_more_live_neg")
        mod.__file__ = os.path.join(ROOT, "hostpat_more.py")
        exec(compile(src.replace(mark, route + mark, 1), mod.__file__, "exec"), mod.__dict__)
        app2 = Flask("neg")
        app2.before_request(_who)
        mod.install(app2, {"base_dir": tmp, "has_perm": has_perm, "network": lambda asn: f"Net {asn}", "audit": Audit,
                           "in_memory": in_memory})
        return app2.test_client().get("/api/mgmt/asks", headers={"X-Role": "management"}).status_code

    # ------------------------------------------------------------ the host table: who opens it
    url = f"/api/intel/patterns/{pid}/hosts"
    for role in ("analyst", "admin"):
        r = get(role, url)
        ok(f"host table: {role} opens it", r.status_code == 200, r.status_code)
    for role in ("researcher", "management", "advisor", "auditor", "external", "nobody"):
        r = get(role, url)
        ok(f"host table: {role} refused (403) and no address in the answer", r.status_code == 403 and not IPV4.search(r.get_data(as_text=True)),
           r.status_code)
    j = get("analyst", url).get_json()
    ok(f"host table: every exact-set host of the pattern ({len(hosts)} of the group's {pat['n']}), one row each", len(hosts) < pat["n"] and sorted(x["ip"] for x in j["rows"]) == hosts, [x["ip"] for x in j["rows"]][:5])
    ok("host table: total and networks", j["total"] == len(hosts) and set(j["networks"]) == {a for a, n in per.items() if n}
       and j["networks"]["64501"]["hosts"] == per["64501"], j.get("networks"))
    row = next(x for x in j["rows"] if x["ip"] == hosts[0])
    ok("host table: both platforms merged per host (3 + 1 events), city, first and last seen at request time",
       row["events"] == 4 and row["city"] == "Port Louis" and row["first"] == "2026-12-03 00:01:00"
       and row["last"] == "2026-12-03 03:00:00", row)
    ok("host table: the pattern's own issues first and marked", row["own"] and set(row["own"]) <= set(row["issues"])
       and row["issues"][:len(row["own"])] == row["own"], row)
    ok("host table: 'Raised issue count' on the host the day file marks", row.get("label") == "Raised issue count", row)
    ok("host table: no label on the other hosts", not any(x.get("label") for x in j["rows"] if x["ip"] != possible_ip))
    ok("host table: busiest first", j["rows"][0]["events"] >= j["rows"][-1]["events"])
    # ticks (E1: the table is the hosts with exactly the shown set): a shown issue keeps them all; scan_ssh, a seed item
    # the shown core lacks, keeps none (NEGATIVE: the hosts with scan_ssh carry more than the shown set)
    own_t = next(i for i in hp.shown_keys(pat) if i.startswith("rep:"))
    jt = get("analyst", f"{url}?tick={own_t}").get_json()
    ok(f"host table: a tick of a shown issue ({own_t}) keeps every exact host ({len(hosts)})", jt.get("total") == len(hosts), jt.get("total"))
    if "rep:scan_ssh" not in hp.shown_keys(pat):
        js_ = get("analyst", f"{url}?tick=rep:scan_ssh").get_json()
        ok("host table NEGATIVE: scan_ssh (the seed's, not the shown set's) keeps no host", js_.get("total") == 0, js_.get("total"))
    jn = get("analyst", f"{url}?asn=64502").get_json()
    ok("host table: a network filter keeps that network's hosts, the totals stay",
       jn.get("total") == per["64502"] and jn.get("all_total") == len(hosts) and {x["asn"] for x in jn["rows"]} == {"64502"}, (jn.get("total"), jn.get("all_total")))
    jc = get("analyst", f"/api/intel/patterns/{code}/hosts").get_json()
    ok("host table: the LG-O code opens the same pattern", jc.get("pattern") == pid and len(jc.get("rows", [])) == len(hosts), jc.get("pattern"))
    jd = get("analyst", f"{url}?day={DAYS[0]}").get_json()
    ok("host table: an earlier kept day by ?day=", jd.get("day") == DAYS[0] and len(jd.get("rows", [])) == len(hosts), jd.get("day"))
    ok("host table: a day not in memory says so (no event count)", all(not x["in_memory"] for x in jd["rows"]), jd["rows"][:1])
    for bad, want in (("/api/intel/patterns/P-XYZ/hosts", 404), (f"{url}?tick=nonsense", 400), (f"{url}?day=yesterday", 400),
                      (f"{url}?asn=Net", 400), (f"{url}?day=2020-01-01", 404), ("/api/intel/patterns/P-0000000000/hosts", 404),
                      ("/api/intel/patterns/" + pid + "/hosts?" + "&".join(f"tick=rep:x{i}" for i in range(21)), 400)):
        ok(f"host table: refused {bad[-40:]} ({want})", get("analyst", bad).status_code == want, get("analyst", bad).status_code)

    # ------------------------------------------------------------ the data-access log
    logged.clear()
    get("analyst", url + "?asn=64503")          # a selection not opened before (a view is logged once per 10 minutes)
    ok("data-access log: a view of the host table", any(e == "data_viewed" for e, _ in logged), logged)
    logged.clear()
    get("analyst", url + "?download=1")
    ok("data-access log: a download of the host table is an export", any(e == "data_exported" for e, _ in logged), logged)
    ok("data_access lists the host table route as a view and a download",
       "/api/intel/patterns/<pid>/hosts" in data_access.SENSITIVE and "/api/intel/patterns/<pid>/hosts" in data_access.DOWNLOADS)
    logged.clear()
    get("analyst", "/api/intel/patterns?download=1")
    ok("data-access log: an analyst's patterns download is an export", any(e == "data_exported" for e, _ in logged), logged)

    # ------------------------------------------------------------ the label
    with app.test_request_context("/", headers={"X-Role": "analyst"}):
        _who()
        ok("label: a shared address reads 'Abnormal issue count' for an analyst", host_table.LABEL_OF(shared_ip) == "Abnormal issue count")
        ok("label: a possibly shared one 'Raised issue count'", host_table.LABEL_OF(possible_ip) == "Raised issue count")
        ok("label: any other address none", host_table.LABEL_OF("192.0.2.1") is None)
        lab = host_table.rows([{"src_ip": shared_ip, "src_city": "", "src_asn": "64501", "src_ref": "x", "infection": "a", "_t": 1}])
        ok("label: the shared function adds it to the row", lab and lab[0].get("label") == "Abnormal issue count", lab)
    for role in ("researcher", "management", "external", "advisor"):
        with app.test_request_context("/", headers={"X-Role": role}):
            _who()
            ok(f"label: none for {role}", host_table.LABEL_OF(shared_ip) is None)
    with app.app_context():
        ok("label: none outside a request (never raises)", host_table.LABEL_OF(shared_ip) is None)

    # ------------------------------------------------------------ Looking Glass asks
    hist = {}
    asks, known, imp, today = ha.score(latest, hist, {"CVE-2023-1389"}, set(), ha.config())
    json.dump({"day": DAYS[-1], "made": 1, "asks": asks, "known": known, "important": imp, "trend": {pid: "growing"},
               "config": ha.config(), "history_days": 0}, open(os.path.join(data, "asks.json"), "w"))
    ok("asks (made-up): the KEV CVE and infection + CVE are always important, new, in the asks",
       {"kev", "infection_cve"} <= {a["kind"] for a in asks if a.get("important")}, [a["kind"] for a in asks])
    for path in ("/api/intel/patterns/asks",):
        for role in ("analyst", "admin"):
            r = get(role, path)
            ok(f"asks {path}: {role} in full", r.status_code == 200 and r.get_json().get("analyst") is True
               and r.get_json().get("trend") == {pid: "growing"}, r.status_code)
        for role in ("management", "advisor", "auditor", "external", "nobody"):
            ok(f"asks {path}: {role} refused", get(role, path).status_code == 403)
    masked_roles = (("researcher", "/api/intel/patterns/asks"),)
    for role, path in masked_roles:
        r = get(role, path)
        body = r.get_data(as_text=True)
        jj = r.get_json() or {}
        smalls = [x for a in (jj.get("asks") or []) + (jj.get("known") or []) + (jj.get("important") or [])
                  for x in [a.get("hosts")] if isinstance(x, int) and 0 < x < 5]
        ok(f"asks: {role} counts only (no address, no host field, no count 1-4, no trend)",
           r.status_code == 200 and not IPV4.search(body) and '"ip"' not in body and not smalls and "trend" not in jj
           and jj.get("analyst") is False, (r.status_code, smalls, body[:200]))
    # lgolink3b: the Today card's route is removed (the user, 2026-12-09: management gets NO Looking Glass asks)
    gone = {role: (get(role, "/api/mgmt/asks").status_code, get(role, "/api/mgmt/asks?download=1").status_code)
            for role in ("analyst", "admin", "researcher", "management", "advisor", "auditor", "external", "nobody")}
    ok("asks: GET /api/mgmt/asks (and ?download=1) answers 404 for every role", all(v == (404, 404) for v in gone.values()), gone)
    ok("asks: no route named /api/mgmt/asks in the app", not [r for r in app.url_map.iter_rules() if r.rule == "/api/mgmt/asks"])
    src_more = open(os.path.join(ROOT, "hostpat_more.py"), encoding="utf-8").read()
    LIVE_ROUTE = '    @app.route("/api/mgmt/asks")\n    def api_mgmt_asks():\n        if not (has_perm("management") or analyst()):\n            abort(403)\n        j = asks_answer("analyst" if analyst() else "management")\n        g.data_access_skip = True\n        return jsonify(j)\n\n'
    ok("NEGATIVE: live's route (put back) answers management 200, and the 404 check would see it",
       negative_mgmt_asks(src_more, LIVE_ROUTE) == 200)
    ok("asks: management refused on the researchers' route", get("management", "/api/intel/patterns/asks").status_code == 403)
    audit_lines.clear()
    get("researcher", "/api/intel/patterns/asks?download=1")
    get("analyst", "/api/intel/patterns/asks?download=1")
    ok("asks: every download is one audit line (pattern_export)", [e for e, *_ in audit_lines] == ["pattern_export"] * 2, audit_lines)
    audit_lines.clear()
    get("researcher", "/api/intel/patterns/asks")
    ok("asks: a view without download=1 writes no audit line", not audit_lines, audit_lines)
    audit_lines.clear()
    get("researcher", "/api/intel/patterns?download=1")
    get("researcher", f"/api/intel/patterns/{pid}?download=1")
    ok("patterns: a researcher's two counts downloads, two audit lines", [e for e, *_ in audit_lines] == ["pattern_export"] * 2, audit_lines)
    os.remove(os.path.join(data, "asks.json"))
    ok("asks: no asks file yet answers ready false", get("analyst", "/api/intel/patterns/asks").get_json().get("ready") is False)

    # ------------------------------------------------------------ roles in auth.py, the audit tab, the install
    ok("auth: the host table route is not in management's or the advisors' list",
       not auth.path_in(url, auth.MANAGEMENT_PATHS) and not auth.path_in(url, auth.ADVISORY_PATHS))
    src = open(os.path.join(ROOT, "audit_portal.py"), encoding="utf-8").read()
    ok("audit portal: pattern_export has a label in the data tab", '("pattern_export", "Organisational patterns downloaded (counts)", "data")' in src)
    feats = open(os.path.join(ROOT, "features.py"), encoding="utf-8").read()
    ok("features.py installs hostpat_more with the audit and the days in memory", "hostpat_more.install(app" in feats and '"in_memory": _in_memory' in feats)

    # ------------------------------------------------------------ host_table.rows = the old top-hosts rows
    host_table.LABEL_OF = None
    ev = []
    for n in range(30):
        ip = f"198.51.100.{n}"
        for j in range(n % 7 + 1):
            ev.append({"src_ip": ip, "src_city": f"C{n}", "src_asn": str(64500 + n % 3), "src_ref": f"r{n}",
                       "infection": None if j == 2 else f"fam{j % 3}", "_t": 1000 + 37 * n + 500 * j})
    ev.sort(key=lambda e: e["_t"])
    by_host, host_inf = {}, {}
    for e in ev:
        by_host.setdefault(e["src_ip"], []).append(e["_t"])
        host_inf.setdefault(e["src_ip"], set()).add(e["infection"] or "unknown")
    old = []
    for ip, ts in sorted(by_host.items(), key=lambda kv: -len(kv[1]))[:10]:
        s = next(e for e in ev if e["src_ip"] == ip)
        old.append({"ip": "m" + ip, "ref": s["src_ref"], "count": len(ts), "city": s["src_city"], "asn": "AS" + s["src_asn"],
                    "infections": sorted(host_inf.get(ip, [])), "first": f"t{ts[0]}", "last": f"t{ts[-1]}"})
    new = host_table.rows(ev, host_table.COMMS, limit=10, asn_label=lambda a: "AS" + a, mip=lambda ip: "m" + ip, iso=lambda t: f"t{t}")
    ok("host_table.rows: the same ten rows as the old top-hosts code", new == old, (new[:1], old[:1]))
    rd = open(os.path.join(ROOT, "report_downloads.py"), encoding="utf-8").read()
    ok("report_downloads builds its top hosts with host_table.rows", "host_table.rows(ev, host_table.COMMS, limit=10" in rd)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
