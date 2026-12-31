#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""lgolink3d: an analyst's pattern in the analysis window (hostpat_table.py) and "Make analyst code" from it.

On made-up days in a temp folder (documentation addresses only, no live data, no database):
 1. the table: LG-O, LG-XO (S9: every organisation carrying exactly the set, at any count; match = the smallest), an
    Abnormal row's combination (A-) and a Looking Glass asks pair; the hosts are the EXACT-set base, never the
    similar hosts the pattern group also holds (the data is checked to have such hosts);
 2. every section of every code: the analyst code's hosts (acodes.PATTERN_HOSTS / PAIR_HOSTS with the section) are
    exactly the section's rows of the table (the lead, 2026-12-09: "Make analyst code holds exactly the hosts of the
    section shown, with the server using the same exact-set base");
 3. NEGATIVE: the same check run on the code before lgolink3d (LIVE_DIR's hostpat_more.py, read only) fails;
 4. refusals: roles without the unmasked permission, demo mode, bad codes and sections, a section with ticks;
 5. the section's report (PDF + CSV) and the data-access log entries (data_access.SENSITIVE / DOWNLOADS);
 6. the name cards moved to static/js/mp-cards.js: app.js takes every one from window.LGMp, both pages load it.
Run: python3 tests/check_pattern_table.py   (LIVE_DIR=<the code before lgolink3d> for part 3)
"""
import datetime
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402
import hostpat  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import host_table  # noqa: E402

FAILS = []


def ok(label, cond, detail=""):
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{str(detail)[:300]}]"))
    if not cond:
        FAILS.append(label)


DAY = "2026-12-08"
T0 = int(datetime.datetime(2026, 12, 8, tzinfo=datetime.timezone.utc).timestamp())
XO_SET = ["inf:android.badbox2", "inf:android.midnight-mimosa", "inf:android.vo1d2"]
PLAN = [
    (XO_SET, {"64511": 9, "64512": 7, "64513": 2}),                       # LG-XO; 64513 under the floor (S9: listed)
    (XO_SET + ["inf:mirai"], {"64511": 3}),                               # similar hosts: in the group, not the base
    (["rep:device_id", "rep:scan_http_proxy"], {"9304": 14, "401783": 3}),    # LG-O in 9304
    (["inf:android.vo1d2", "rep:scan_telnet", "cve:CVE-2023-1389"], {"64514": 11}),
]
n_addr = [0]


def addr():
    n_addr[0] += 1
    k = n_addr[0]
    return f"203.0.113.{k}" if k <= 250 else f"198.51.100.{k - 250}"


def build():
    d = hp.Day(DAY)
    comms, svc, seq = [], [], 0
    for items, nets in PLAN:
        for asn, n in nets.items():
            for j in range(n):
                ip = addr()
                seq += 1
                for it in items:
                    kind, _, name = it.partition(":")
                    if kind == "inf":
                        for s_i, src in enumerate(["sinkhole_http"] + (["honeypot_http_scan"] if j % 3 == 0 else [])):
                            for r in range(2 + j % 3):
                                t = T0 + (seq * 37 + r * 600 + s_i * 1800) % 86000
                                d.add(ip, asn, "comms", src, {"timestamp": datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                                                              "src_port": 40000 + r, "infection": name})
                                comms.append({"src_ip": ip, "src_city": "Accra", "src_asn": asn, "src_ref": f"r{seq}", "infection": name,
                                              "source": src, "attack_class": "Botnet C2" if s_i == 0 else "Scanning", "_t": t, "tag": "",
                                              "severity": "high"})
                    elif kind == "rep":
                        tag = "CVE-2023-1389" if "cve:CVE-2023-1389" in items and name == "scan_telnet" else ""
                        t = T0 + 3 * 3600 + seq
                        d.add(ip, asn, "services", name, {"timestamp": f"{DAY} 03:00:00", "tag": tag})
                        svc.append({"ip": ip, "city": "Tema", "asn": asn, "ip_ref": f"s{seq}", "report": name, "report_label": name,
                                    "family": "Vulnerable" if tag else "Exposed service", "tags": [tag] if tag else [], "_t": t})
    # abnormal issue counts: 13 hours, a new source port each time, 11 names; two addresses share one combination
    fams = ["android.badbox2", "android.vo1d2", "android.midnight-mimosa", "mirai", "qbot", "emotet", "andromeda", "expiro",
            "m0yv", "http-scan", "gozi", "conficker"]
    for asn, names in (("64512", fams[:11]), ("64511", fams[:11]), ("64514", fams[1:12])):
        ip = addr()
        seq += 1
        for h in range(13):
            for k in range(2):
                name = names[(h * 2 + k) % len(names)]
                t = T0 + h * 3600 + 600 + k * 120
                d.add(ip, asn, "comms", "sinkhole_http", {"timestamp": f"{DAY} {h:02d}:10:00", "src_port": 30000 + h * 10 + k, "infection": name})
                comms.append({"src_ip": ip, "src_city": "Kumasi", "src_asn": asn, "src_ref": f"r{seq}", "infection": name,
                              "source": "sinkhole_http", "attack_class": "Botnet C2", "_t": t, "tag": "", "severity": "high"})
    comms.sort(key=lambda e: e["_t"]); svc.sort(key=lambda e: e["_t"])
    return d, comms, svc


def load_live_more(live_dir):
    """The code before lgolink3d: LIVE_DIR's hostpat_more.py as its own module (read only; the rest from ROOT)."""
    spec = importlib.util.spec_from_file_location("hostpat_more_live", os.path.join(live_dir, "hostpat_more.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    cfg = hp.config()
    tmp = tempfile.mkdtemp(prefix="lg-check-pattern-table-")
    try:
        data = os.path.join(tmp, "data", "hostpat")
        os.makedirs(os.path.join(data, "days"))
        d, comms, svc = build()
        res = hp.analyse(d, [], cfg)
        with open(os.path.join(data, "days", f"{DAY}.json"), "w") as f:
            json.dump(res, f)
        store = {}
        hp.update_findings(store, res, cfg)
        with open(os.path.join(data, "findings.json"), "w") as f:
            json.dump(store, f)
        with open(os.path.join(data, "status.json"), "w") as f:
            json.dump({"made": 1, "day": DAY, "alarms": [], "counts": res["counts"]}, f)
        own = res["items_of"]
        pair_items = ["rep:device_id", "rep:scan_http_proxy"]
        pair_n = sum(1 for its in own.values() if set(pair_items) <= set(its))
        with open(os.path.join(data, "asks.json"), "w") as f:
            json.dump({"day": DAY, "made": 1, "asks": [{"key": "rep:device_id|rep:scan_http_proxy", "kind": "pattern", "items": pair_items,
                                                        "hosts": pair_n}], "known": [], "important": [], "trend": {}, "history_days": 0}, f)

        who = {"perms": {"view", "unmasked", "export"}, "demo": False}
        app = Flask("check-pattern-table")
        app.config["TESTING"] = True

        @app.before_request
        def _who():
            g.user = {"user": "lg-test-analyst", "role": "analyst", "perms": set(who["perms"])}

        def has(p):
            return p in (getattr(g, "user", None) or {"perms": who["perms"]})["perms"]
        mem = lambda day: [(comms, host_table.COMMS), (svc, host_table.SERVICES)] if day == DAY else []  # noqa: E731
        hpa = hostpat.install(app, {"base_dir": tmp, "has_perm": has, "network": lambda a: f"Net {a}"})
        import acodes
        live_dir = os.environ.get("LIVE_DIR", "")
        live_pattern_hosts = None
        if live_dir:
            live = load_live_more(live_dir)
            app_live = Flask("check-pattern-table-live")
            live.install(app_live, {"base_dir": tmp, "has_perm": has, "network": lambda a: f"Net {a}", "in_memory": mem})
            live_pattern_hosts = acodes.PATTERN_HOSTS
        import hostpat_more
        import hostpat_table
        hostpat_more.install(app, {"base_dir": tmp, "has_perm": has, "network": lambda a: f"Net {a}", "in_memory": mem})
        hostpat_table.install(app, {"has_perm": has, "days": hpa["days"], "in_memory": mem, "network": lambda a: f"Net {a}",
                                    "is_demo": lambda: who["demo"]})
        c = app.test_client()
        floor = cfg["floor"]

        print("1. The table: the exact-set base")
        p_xo = next(p for p in res["patterns"] if sorted(p["items"]) == sorted(XO_SET))
        xo_code = next(r["xo_code"] for r in hp.cross_rows(res) if r["pattern"] == p_xo["id"])
        exact = [ip for ip in p_xo["hosts"] if sorted(own.get(ip) or ()) == sorted(XO_SET)]
        ok("the data has similar hosts in the pattern's group that are not in its exact set (the case is exercised)",
           len(p_xo["hosts"]) > len(exact), (len(p_xo["hosts"]), len(exact)))
        j = c.get(f"/api/intel/patterns/{xo_code}/table").get_json()
        ok("LG-XO: the rows are exactly the exact-set hosts (18), never the similar ones", sorted(r["ip"] for r in j["rows"]) == sorted(exact), j.get("total"))
        ok("LG-XO S9: every organisation carrying exactly the set, at any count (Starlink's 2 included)",
           {o["asn"]: o["hosts"] for o in j["orgs"]} == {"64511": 9, "64512": 7, "64513": 2}, j["orgs"])
        ok("LG-XO: the match is the smallest organisation (2)", j["match"] == 2, j["match"])
        lgo_code = next(r["code"] for r in hp.org_rows(res) if r["organisation"] == "9304")
        j9 = c.get(f"/api/intel/patterns/{lgo_code}/table?org=9304").get_json()
        ok("LG-O with its organisation: that organisation's exact-set hosts only (14)", j9["total"] == 14 and {r["asn"] for r in j9["rows"]} == {"9304"}, j9.get("total"))
        a_code = hp.combination_key(hp.abnormal_keys(next(s for s in res["shared"] if s["asn"] == "64512")))   # 3c's key
        ja = c.get(f"/api/intel/patterns/{a_code}/table").get_json()
        ok("an Abnormal row's combination: every address with exactly that full set (2, in 2 organisations)",
           ja["total"] == 2 and len(ja["orgs"]) == 2, (ja.get("total"), ja.get("orgs")))
        jp = c.get("/api/intel/pattern-pairs/table?key=rep:device_id|rep:scan_http_proxy").get_json()
        ok("a Looking Glass asks pair: the hosts carrying both items (its host table's rule)", jp.get("total") == pair_n, jp)

        called = {e["src_ip"] for e in comms}
        scanned = next((r["ip"] for r in jp.get("rows") or [] if r["ip"] not in called), None)
        like = next((e for e in svc if e["ip"] == scanned), None)
        extra = [dict(like, _t=like["_t"] + 3600 * n) for n in range(1, 7)] if like else []
        svc.extend(extra)
        try:
            scan_row = next((r for r in c.get("/api/intel/pattern-pairs/table?key=rep:device_id|rep:scan_http_proxy").get_json()["rows"] if r["ip"] == scanned), {})
        finally:
            del svc[len(svc) - len(extra):]
        ok("a host scanned every hour, that never called out, is not said to beacon", scan_row.get("events", 0) >= 7 and "Regular beaconing" not in scan_row["followup"], scan_row)
        # the rhythm is that of the infections' records: one host scanned every hour with ONE such record, one with a
        # record every hour between its scans. Both have the same other signs; the first has more events
        one, beats = [r["ip"] for r in jp.get("rows") or [] if r["ip"] not in called][:2]
        base_ = {ip: next(e for e in svc if e["ip"] == ip) for ip in (one, beats)}
        scans = [dict(base_[one], _t=base_[one]["_t"] + 3600 * n) for n in range(1, 21)] + \
                [dict(base_[beats], _t=base_[beats]["_t"] + 1860 + 3600 * n) for n in range(6)]
        calls = [dict(comms[0], src_ip=one, _t=base_[one]["_t"] + 1800)] + \
                [dict(comms[0], src_ip=beats, _t=base_[beats]["_t"] + 1800 + 3600 * n) for n in range(6)]
        svc.extend(scans); comms.extend(calls)
        try:
            both = c.get("/api/intel/pattern-pairs/table?key=rep:device_id|rep:scan_http_proxy").get_json()["rows"]
        finally:
            del svc[len(svc) - len(scans):], comms[len(comms) - len(calls):]
        r1, r2 = (next(r for r in both if r["ip"] == ip) for ip in (one, beats))
        ok("many scans every hour and one infection record: not called regular", "Regular beaconing" not in r1["followup"] and r1["events"] > 20, r1)
        ok("an infection record every hour, scans between them: still called regular", "Regular beaconing" in r2["followup"], r2)
        ok("...and that one sign is the whole difference: one more in the score, so it stands first, with fewer events",
           [x for x in r2["followup"] if x != "Regular beaconing"] == r1["followup"] and r2["score"] == r1["score"] + 1
           and [r["ip"] for r in both[:2]] == [beats, one] and r2["events"] < r1["events"], [(r["score"], r["events"], r["followup"]) for r in both[:3]])

        print("1b. Readable organisation names: \"Name (AS64515)\" wherever a name is known, never a bare AS number")
        bare = re.compile(r"(?<!\()\bAS\d+\b(?!\))")

        def names_in(j):
            for o in j.get("orgs") or []:
                yield o.get("asn"), o.get("name")
            for r in j.get("rows") or []:
                if "network" in r:
                    yield r.get("asn"), r.get("network")
                for o in r.get("organisations") or []:
                    yield o.get("asn"), o.get("name")
        seen = 0
        for q in (f"/api/intel/patterns/{xo_code}/table", f"/api/intel/patterns/{lgo_code}/table?org=9304",
                  f"/api/intel/patterns/{a_code}/table", "/api/intel/pattern-pairs/table?key=rep:device_id|rep:scan_http_proxy",
                  "/api/intel/pattern-lists/patterns", "/api/intel/pattern-lists/shared", "/api/intel/pattern-lists/cross"):
            jj = c.get(q).get_json() or {}
            got = list(names_in(jj))
            wrong = [(a, n) for a, n in got if a and n != f"Net {a} (AS{a})"]
            ok(f"{q[:60]}: {len(got)} organisation names, each \"Name (ASn)\"", got and not wrong, wrong[:3])
            ok(f"{q[:60]}: no bare AS number anywhere in the answer", not bare.search(json.dumps(jj)), bare.findall(json.dumps(jj))[:3])
            seen += len(got)
        ok("organisation names checked (at least 20)", seen >= 20, seen)
        js = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "pattern-table.js"), encoding="utf-8").read()
        ok("pattern-table.js never writes an AS number itself (graph, filter buttons, Network column use the server's name)",
           "AS${" not in js and '"AS" +' not in js)
        ok("the filter row always has its Organisations group (the user-confirmed design), not only with several organisations",
           'grp("Organisations")' in js and "if (D.orgs.length > 1) {" not in js)

        print("1c. The list behind a pattern tile: its own Download CSV, Download report and Explain the names")
        import data_access
        for tab in ("patterns", "shared", "cross"):
            lj = c.get(f"/api/intel/pattern-lists/{tab}").get_json()
            ok(f"{tab}: the list names its columns (the CSV's headings) and every row has its infection names",
               [h for _k, h in lj.get("columns") or []] and all(isinstance(x.get("infections"), list) for x in lj["rows"]), lj.get("columns"))
            want_inf = {"cross": {n.partition(":")[2] for n in XO_SET if n.startswith("inf:")}}.get(tab)
            if want_inf is not None:
                ok(f"{tab}: the LG-XO row's infection names are its set's infections",
                   any(set(x["infections"]) == want_inf for x in lj["rows"]), [x["infections"] for x in lj["rows"]])
            rp = c.get(f"/api/intel/pattern-lists/{tab}/report?format=pdf")
            ok(f"{tab}: the list's report downloads (a PDF)", rp.status_code == 200 and rp.data[:5] == b"%PDF-", rp.status_code)
        import reports_pdf
        drawn, pdf_of = {}, reports_pdf.build
        reports_pdf.build = lambda spec: drawn.setdefault(spec["title"], spec) and pdf_of(spec)
        try:
            for tab in ("patterns", "shared", "cross"):
                c.get(f"/api/intel/pattern-lists/{tab}/report?format=pdf")
        finally:
            reports_pdf.build = pdf_of
        ok("each list's report: its Selection row is not its title again", len(drawn) == 3 and all(s["selection"] not in (t, "") for t, s in drawn.items()),
           {t: s["selection"] for t, s in drawn.items()})
        shared_ = [w for _n, w in drawn["Abnormal issue counts"]["kpis"]]
        ok("…the addresses of Abnormal issue counts are one figure, not a second time as hosts", shared_ == ["addresses", "organisations"], shared_)
        ok("an unknown list: 404 (list and report)", c.get("/api/intel/pattern-lists/nope").status_code == 404
           and c.get("/api/intel/pattern-lists/nope/report").status_code == 404)
        keep = set(who["perms"])
        who["perms"] = {"view", "unmasked"}
        ok("the list's report without 'export': 403", c.get("/api/intel/pattern-lists/cross/report").status_code == 403)
        who["perms"] = keep
        ok("the list is logged when viewed, its report as an export, its CSV as a download (data_access)",
           data_access.SENSITIVE.get("/api/intel/pattern-lists/<tab>", ("",))[0] == "data_viewed"
           and data_access.SENSITIVE.get("/api/intel/pattern-lists/<tab>/report", ("",))[0] == "data_exported"
           and "/api/intel/pattern-lists/<tab>" in data_access.DOWNLOADS)
        ok("pattern-table.js: the list has Download CSV (download=1), Download report and Explain the names",
           "pattern-lists/${encodeURIComponent(tab)}?download=1" in js and "pattern-lists/${encodeURIComponent(tab)}/report" in js
           and js.count('"Explain the names"') >= 4)

        print("1e. The lists scoped to Services (D1) and to one Intelligence report (D2); the tiles' counts")
        has_rep = lambda keys: any(k.startswith("rep:") for k in keys)  # noqa: E731
        want = {"patterns": [r["code"] for r in hp.org_rows(res)], "cross": [r["xo_code"] for r in hp.cross_rows(res)]}
        want_svc = {"patterns": [r["code"] for r in hp.org_rows(res) if has_rep(r["item_keys"])],
                    "cross": [r["xo_code"] for r in hp.cross_rows(res) if has_rep(r["item_keys"])]}
        want_dev = {"patterns": [r["code"] for r in hp.org_rows(res) if "rep:device_id" in r["item_keys"]],
                    "cross": [r["xo_code"] for r in hp.cross_rows(res) if "rep:device_id" in r["item_keys"]]}
        ok("the data has rows with and without a services report (both cases exercised)",
           any(want_svc[t] for t in want) and any(len(want_svc[t]) < len(want[t]) for t in want), (want, want_svc))
        for q, w in (("", want), ("scope=services", want_svc), ("report=device_id", want_dev)):
            cj = c.get("/api/intel/pattern-lists/counts" + (f"?{q}" if q else "")).get_json() or {}
            for tab in ("patterns", "cross"):
                lj = c.get(f"/api/intel/pattern-lists/{tab}" + (f"?{q}" if q else "")).get_json() or {}
                got = [x["code"] for x in lj.get("rows") or []]
                ok(f"{q or 'no scope'}, {tab}: exactly the rows with it ({len(w[tab])}), and the tile's figure is that count",
                   got == w[tab] and cj.get(tab) == len(got), (got, w[tab], cj.get(tab)))
            sh = [hostpat_table.a_combination(s)[0] for s in res.get("shared") or []]
            want_sh = sum(1 for k in sh if k and (not q or (any(x.startswith("rep:") for x in k) if q == "scope=services"
                                                            else "rep:device_id" in k)))
            ok(f"{q or 'no scope'}: the abnormal rows by 3c's full set, in the scope when the set holds its item ({want_sh})",
               cj.get("shared") == want_sh, (cj, want_sh))
            ok(f"{q or 'no scope'}: the counts answer holds counts only (no code, no address)",
               set(cj) <= {"day", "ready", "patterns", "shared", "cross"} and not re.search(r"\d+\.\d+\.\d+\.\d+", json.dumps(cj)), cj)
        for bad in ("scope=map", "report=a%20b", "scope=services&report=device_id", "report=" + "x" * 81):
            ok(f"refused with words: {bad[:40]}", c.get(f"/api/intel/pattern-lists/counts?{bad}").status_code == 400
               and c.get(f"/api/intel/pattern-lists/cross?{bad}").status_code == 400)
        keep = set(who["perms"])
        who["perms"] = {"definitions"}
        ok("a researcher (no 'unmasked'): the counts refused (403)", c.get("/api/intel/pattern-lists/counts?scope=services").status_code == 403)
        who["perms"] = keep
        who["demo"] = True
        ok("demo mode: the counts refused (403)", c.get("/api/intel/pattern-lists/counts?scope=services").status_code == 403)
        who["demo"] = False
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        svcj = open(os.path.join(root, "static", "js", "services.js"), encoding="utf-8").read()
        intj = open(os.path.join(root, "static", "js", "intelligence.js"), encoding="utf-8").read()
        ok("services.js: the whole day only, the three tiles scoped to Services, after the window (lazy)",
           'if (!pairs.length && window.LGPatternTable?.tiles) window.LGPatternTable.tiles(kpis, drill, { scope: "services" });' in svcj)
        ok("intelligence.js: a report with addresses gets the tiles scoped to it; one without gets the line instead",
           "window.LGPatternTable.tiles(kpis, pdrill, { report: view.name });" in intj
           and '"This report has no addresses, so it is never part of a pattern."' in intj and "if (d.no_ip)" in intj)
        ok("pattern-table.js tiles(): drawn after their own counts request, nothing on a refusal",
           "/api/intel/pattern-lists/counts?" in js and "if (!r.ok) return;" in js and "showList(drill, tab, { onClose: shut, scope });" in js and "window.LGLoader.later(list(box, tab, o)," in js)
        for tpl in ("services.html", "intelligence.html"):
            t = open(os.path.join(root, "templates", tpl), encoding="utf-8").read()
            blk = t[t.find('{% if "unmasked" in lg_perms %}<link href="{{ url_for(\'static\', filename=\'css/pattern-table.css\')'):]
            ok(f"{tpl}: pattern-table.js only for analysts and administrators ('unmasked')",
               blk and "js/pattern-table.js" in blk[:900] and "{% endif %}" in blk[:900] and t.count("js/pattern-table.js") == 1)

        print("1d. The replay-paused notice never over a window's tiles (app.css .toast was fixed at the top centre)")
        jsd = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")
        for f in ("app.js", "services.js"):
            s = open(os.path.join(jsd, "js", f), encoding="utf-8").read()
            body = s[s.index("function toast(msg)"):][:400]
            ok(f"{f}: toast() puts the notice in the open window (placeToast), else on the page",
               "placeToast(t)" in body and 'querySelectorAll("section.modal")' in s and "open.prepend(t)" in s)
        css = open(os.path.join(jsd, "css", "app.css"), encoding="utf-8").read()
        ok("app.css: inside a window the notice is in the flow (position: static), not fixed over it",
           re.search(r"\.modal > \.toast \{[^}]*position: static", css) is not None)

        print("2. Every section: the analyst code holds exactly the section's hosts")

        def sections(j):
            yield "all"
            yield "across"
            for it in j["items"]:
                yield "item:" + it["key"]
            for o in j["orgs"]:
                yield "org:" + o["asn"]
            for cb in j.get("combos") or []:               # each Across reports combination (lgolink3d item 2)
                yield "across:" + cb["key"]

        def code_hosts(fn, code, org, section, pair=False):
            with app.test_request_context("/"):
                g.user = {"user": "lg-test-analyst", "role": "analyst", "perms": {"view", "unmasked", "export"}}
                out, err = (acodes.PAIR_HOSTS(code, "", section=section) if pair else fn(code, [], org, section=section))
            return (sorted(out["hosts"]) if out else None), err

        checked = 0
        for code, org, pair in ((xo_code, "", False), (lgo_code, "9304", False), (a_code, "", False), ("rep:device_id|rep:scan_http_proxy", "", True)):
            base = c.get(("/api/intel/pattern-pairs/table?key=" + code) if pair else f"/api/intel/patterns/{code}/table" + (f"?org={org}" if org else "")).get_json()
            for s in sections(base):
                q = (f"/api/intel/pattern-pairs/table?key={code}&section={s}" if pair
                     else f"/api/intel/patterns/{code}/table?section={s}" + (f"&org={org}" if org else ""))
                shown = sorted(r["ip"] for r in c.get(q).get_json()["rows"])
                got, err = code_hosts(acodes.PATTERN_HOSTS, code, org, s, pair)
                if not shown:
                    ok(f"{code[:14]} {s[:40]}: empty section refused with words", got is None and "No host" in (err or ""), err)
                    continue
                ok(f"{code[:14]} {s[:40]}: the code's {len(got or [])} hosts == the section's {len(shown)}", got == shown, err)
                checked += 1
        ok("sections checked (at least 12)", checked >= 12, checked)
        with app.test_request_context("/"):
            g.user = {"user": "lg-test-analyst", "role": "analyst", "perms": {"view", "unmasked", "export"}}
            _o, e1 = acodes.PATTERN_HOSTS(xo_code, ["inf:mirai"], "", section="all")
            _o, e2 = acodes.PATTERN_HOSTS(xo_code, [], "", section="item:inf:nonsense")
            _o, e3 = acodes.PATTERN_HOSTS(xo_code, [], "", section="drop table")
            # the old route keeps working: an LG-O code with ticks and no section, now on the exact-set base
            o4, e4 = acodes.PATTERN_HOSTS(lgo_code, [], "9304")
        ok("a section with ticks is refused", e1 == "A section has nothing to tick.", e1)
        ok("an item the pattern does not have is refused", e2 == "No such section.", e2)
        ok("a section in no known shape is refused", e3 == "No such section.", e3)
        ok("an LG-O code without a section (the card's old button): the exact-set hosts of its organisation",
           o4 is not None and sorted(o4["hosts"]) == sorted(r["ip"] for r in j9["rows"]), e4)

        print("3. NEGATIVE: the code before lgolink3d")
        if live_pattern_hosts is None:
            # no code before lgolink3d beside this one (a release, the suite's throwaway build): the lasting form, read
            # from the code here; the review-time comparison runs with LIVE_DIR (it did on HQ before the freeze)
            import inspect
            ok("the analyst code of a pattern takes the window's section (acodes.PATTERN_HOSTS(code, ticks, section)); "
               "part 2 holds its hosts to the section's rows",
               "section" in inspect.signature(acodes.PATTERN_HOSTS).parameters, str(inspect.signature(acodes.PATTERN_HOSTS)))
        else:
            with app.test_request_context("/"):
                g.user = {"user": "lg-test-analyst", "role": "analyst", "perms": {"view", "unmasked", "export"}}
                o_xo, e_xo = live_pattern_hosts(xo_code, [], "")
                o_lgo, _e = live_pattern_hosts(p_xo.get("code") or hp.pattern_code(p_xo["items"]), [], "")
            # live is lgolink3c now: its pick() is on the exact-set base and an LG-XO code (the Cross window's
            # organisation item) makes a code; what lgolink3d adds is the analysis window's SECTION codes
            import inspect
            ok("NEGATIVE: live (lgolink3c) takes no section: a code of one section of the window is new in lgolink3d",
               "section" not in inspect.signature(live_pattern_hosts).parameters, str(inspect.signature(live_pattern_hosts)))
            ok("live (lgolink3c) and lgolink3d agree on the pattern's code without a section: the exact-set hosts",
               o_lgo is not None and sorted(o_lgo["hosts"]) == sorted(exact), (o_lgo or {}).get("hosts") and len(o_lgo["hosts"]))
        print("4. Refusals")
        who["perms"] = {"view"}
        ok("a role without the unmasked permission: 403", c.get(f"/api/intel/patterns/{xo_code}/table").status_code == 403)
        ok("... and its report: 403", c.get(f"/api/intel/patterns/{xo_code}/table/report").status_code == 403)
        ok("... and the pair: 403", c.get("/api/intel/pattern-pairs/table?key=rep:device_id|rep:scan_http_proxy").status_code == 403)
        who["perms"] = {"view", "unmasked"}
        ok("the report without the export permission: 403 with words",
           c.get(f"/api/intel/patterns/{xo_code}/table/report").status_code == 403)
        who["perms"] = {"view", "unmasked", "export"}
        who["demo"] = True
        r = c.get(f"/api/intel/patterns/{xo_code}/table")
        ok("demo mode: 403 with words", r.status_code == 403 and "Demo mode" in (r.get_json() or {}).get("error", ""))
        who["demo"] = False
        ok("a bad code: 404", c.get("/api/intel/patterns/LG-Z-1/table").status_code == 404)
        ok("a bad section: 400", c.get(f"/api/intel/patterns/{xo_code}/table?section=x").status_code == 400)
        ok("an organisation that is not an AS number: 400", c.get(f"/api/intel/patterns/{lgo_code}/table?org=abc").status_code == 400)

        print("5. The report and the log")
        r = c.get(f"/api/intel/patterns/{xo_code}/table/report?section=across&format=pdf")
        ok("the section's report alone: a PDF", r.status_code == 200 and r.data[:5] == b"%PDF-", r.status_code)
        r = c.get("/api/intel/pattern-pairs/table/report?key=rep:device_id|rep:scan_http_proxy&format=pdf")
        ok("a pair's report: a PDF", r.status_code == 200 and r.data[:5] == b"%PDF-", r.status_code)
        # the names to explain, and the file's infections column, are infections only: a services report has its own column
        cap = {"names": []}
        ex = Flask("check-pattern-explain")
        ex.before_request(_who)
        hostpat_table.install(ex, {"has_perm": has, "days": hpa["days"], "in_memory": mem, "network": lambda a: f"Net {a}",
                                   "is_demo": lambda: who["demo"], "title_of": lambda n: f"Title of {n}",
                                   "enrich_names": lambda ordered: (cap["names"].extend(n for n, _ in ordered), ({}, {}, ""))[1],
                                   "report_response": lambda pdf, base, cols, prow: (cap.update(rows=prow), {"ok": True})[1]})
        ec = ex.test_client()
        mixed = next(r["code"] for r in hp.org_rows(res) if r["organisation"] == "64514")
        for label, code, asn, want in (("services reports only", lgo_code, "9304", []), ("an infection and a services report", mixed, "64514", ["android.vo1d2"])):
            cap.update(names=[], rows=[])
            tj = ec.get(f"/api/intel/patterns/{code}/table?org={asn}").get_json()
            ok(f"{label}: the page's names to explain are the infections alone",
               tj["rows"] and sorted({n for r in tj["rows"] for n in r["infections"]}) == want, tj["rows"][:1])
            ok(f"{label}: ... and the report column names the services report", all(r["reports"] for r in tj["rows"]), tj["rows"][:1])
            ec.get(f"/api/intel/patterns/{code}/table/report?org={asn}")
            ok(f"{label}: the PDF explains no report name", cap["names"] == want, cap["names"])
            ok(f"{label}: nor does the CSV's infections column hold one",
               cap["rows"] and {str(r["infections"]) for r in cap["rows"]} == {", ".join(want)}, cap["rows"][:1])
        cap.update(names=[])
        ec.get("/api/intel/pattern-lists/patterns/report")
        ok("the list's PDF explains infections only", cap["names"] and not [n for n in cap["names"] if n.startswith(("Title of", "scan_", "device_"))], cap["names"])
        import data_access
        for rule in ("/api/intel/patterns/<code>/table", "/api/intel/pattern-pairs/table"):
            ok(f"{rule}: a view in the data-access log, download=1 an export", rule in data_access.SENSITIVE and rule in data_access.DOWNLOADS)
        for rule in ("/api/intel/patterns/<code>/table/report", "/api/intel/pattern-pairs/table/report"):
            ok(f"{rule}: an export every time", data_access.SENSITIVE.get(rule, ("",))[0] == "data_exported")
        rules = {x.rule for x in app.url_map.iter_rules()}
        ok("the four routes are the rules the log names", {"/api/intel/patterns/<code>/table", "/api/intel/pattern-pairs/table",
                                                           "/api/intel/patterns/<code>/table/report", "/api/intel/pattern-pairs/table/report"} <= rules)

        print("6. The name cards in their own file")
        js = lambda n: open(os.path.join(ROOT, "static", "js", n), encoding="utf-8").read()  # noqa: E731
        app_js, cards = js("app.js"), js("mp-cards.js")
        moved = ["mpSummary", "attackTip", "attackLink", "mpAttack", "mpAlso", "kbRefs", "mpCard", "mpCardBody", "mpShort", "mpSources", "renderMpList", "httpUrl", "extLink"]
        ok("every name card function is defined in mp-cards.js only", all(re.search(rf"function {n}\(|const {n} = ", cards) and not re.search(rf"function {n}\(|const {n} = \(", app_js) for n in moved))
        used = [n for n in moved if n != "httpUrl"]        # app.js makes no link of its own any more: extLink does
        ok("app.js takes every one it uses from window.LGMp", not re.search(r"\bhttpUrl\(", app_js)
           and all(re.search(rf"const \{{[^}}]*\b{n}\b[^}}]*\}} = window\.LGMp", app_js) for n in used))
        tpl = lambda n: open(os.path.join(ROOT, "templates", n), encoding="utf-8").read()  # noqa: E731
        idx, unu = tpl("index.html"), tpl("unusual.html")
        ok("the map page loads mp-cards.js before app.js", 0 <= idx.find("js/mp-cards.js") < idx.find("js/app.js"))
        ok("Unusual activity loads pdf.js and mp-cards.js before pattern-table.js",
           0 <= unu.find("js/pdf.js") < unu.find("js/pattern-table.js") and 0 <= unu.find("js/mp-cards.js") < unu.find("js/pattern-table.js"))

        print("7. The follow-up signs: ONE shared function, the same answer in both windows")
        import followup_signs
        src = lambda n: open(os.path.join(ROOT, n), encoding="utf-8").read()  # noqa: E731
        # both windows call it (suitefix2, item 11: analytics_api.py's own copy of the rules replaced); with LIVE_DIR
        # set to a tree from before that change, its copy is run beside the shared function below, 3000 cases
        for mod in ("hostpat_table.py", "analytics_api.py"):
            s = src(mod)
            ok(f"{mod} calls followup_signs.signs and has no copy of the words", "followup_signs.signs(" in s and "Several kinds of activity" not in s)
            ok(f"{mod} takes the rhythm from followup_signs.rhythm", "followup_signs.rhythm(" in s)
        if live_dir:
            # the map window's rules as they were before lgolink3d (live's analytics_api.py), run beside the shared one
            ls = open(os.path.join(live_dir, "analytics_api.py"), encoding="utf-8").read()
            m = re.search(r"\n( +)reasons, score = \[\], 0\n(.*?)\n +return \{", ls, re.S)
            mr = re.search(r"\ndef _rhythm\(ts\):\n(.*?)\n\n\n", ls, re.S)
            mm = re.search(r"\ndef _median\(xs\):\n(.*?)\n\n\n", ls, re.S)
            ok("live's follow-up rules, rhythm and median found (the comparison runs)", bool(m and mr and mm))
            if m and mr and mm:
                import textwrap
                import types
                body = textwrap.indent(textwrap.dedent(m.group(2)), "    ")
                ns = {}
                exec("def _median(xs):\n" + mm.group(1) + "\n", ns)  # noqa: S102 (live's own source, read-only)
                ns["_A"] = types.SimpleNamespace(_median=ns["_median"])
                exec("def old_rhythm(ts):\n" + mr.group(1) + "\n", ns)  # noqa: S102
                exec("def old_signs(kinds, srcs, infs, cv, h):\n    reasons, score = [], 0\n" + body + "\n    return reasons, score\n", ns)  # noqa: S102
                import random
                rnd = random.Random(20261209)
                same_s = same_r = 0
                for _ in range(3000):
                    kinds = set(rnd.sample(["a", "b", "c", "d"], rnd.randint(0, 3)))
                    srcs = set(rnd.sample(["r1", "r2", "r3", "r4"], rnd.randint(0, 4)))
                    infs = set(rnd.sample(["i1", "i2", "i3"], rnd.randint(0, 3)))
                    cv = rnd.choice([None, 0.0, 0.2, 0.4999, 0.5, 0.9, 2.0])
                    crit = rnd.choice([0, 0, 1, 3])
                    same_s += ns["old_signs"](kinds, srcs, infs, cv, {"crit": crit}) == followup_signs.signs(kinds, srcs, infs, cv, crit)
                    ts = sorted(rnd.choice([rnd.randint(0, 86400), 100]) for _ in range(rnd.randint(0, 9)))
                    same_r += ns["old_rhythm"](ts) == followup_signs.rhythm(ts)
                ok("3000 hosts: the shared signs give the map window's words and score exactly", same_s == 3000, same_s)
                ok("3000 hosts: the shared rhythm gives the map window's median and variation exactly", same_r == 3000, same_r)
        # the pattern window's rows carry the shared function's answer for each host
        jx = c.get(f"/api/intel/patterns/{xo_code}/table").get_json()
        ok("the pattern window's rows rank by the shared score (score present, sorted)",
           all("score" in r for r in jx["rows"]) and [r["score"] for r in jx["rows"]] == sorted((r["score"] for r in jx["rows"]), reverse=True))

        print("8. The heavy-request limits cover the four new routes")
        import request_limits
        rl_src = src("request_limits.py")
        ok("request_limits.py matched exact paths only before (request.path not in heavy); now also the rules heavy_rule() adds",
           "request.url_rule.rule in rules" in rl_src)
        ok("app.py is not changed for it (hostpat_table.py adds the rules)", "heavy_rule" not in src("app.py") and "heavy_rule" in src("hostpat_table.py"))
        old_env = {k: os.environ.get(k) for k in ("HEAVY_PER_MINUTE", "HEAVY_PER_USER")}
        os.environ["HEAVY_PER_MINUTE"], os.environ["HEAVY_PER_USER"] = "3", "3"

        def burst_app(limits_mod, name):
            a = Flask(name)
            a.config["TESTING"] = True

            @a.before_request
            def _w():
                g.user = {"user": "lg-test-analyst", "role": "analyst", "perms": set(who["perms"])}

            @a.route("/api/not-heavy")
            def _nh():
                return "ok"
            hostpat_table.install(a, {"has_perm": has, "days": hpa["days"], "in_memory": mem, "network": lambda x: f"Net {x}",
                                      "is_demo": lambda: who["demo"]})
            limits_mod.install(a, ("/api/insight/report",), lambda: "lg-test-analyst")
            return a.test_client()
        try:
            cb = burst_app(request_limits, "check-burst")
            codes = [cb.get(f"/api/intel/patterns/{xo_code}/table").status_code for _ in range(3)]
            codes.append(cb.get(f"/api/intel/patterns/{xo_code}/table/report?format=pdf").status_code)
            codes.append(cb.get("/api/intel/pattern-pairs/table?key=rep:device_id|rep:scan_http_proxy").status_code)
            ok("a burst of 5 at a limit of 3 a minute: 3 answered, then 429 (the report and the pair counted in the same books)",
               codes == [200, 200, 200, 429, 429], codes)
            r = cb.get("/api/intel/pattern-pairs/table/report?key=rep:device_id|rep:scan_http_proxy&format=pdf")
            ok("... the pair's report too: 429 with Retry-After", r.status_code == 429 and r.headers.get("Retry-After"), r.status_code)
            ok("a route that is not heavy is not counted", all(cb.get("/api/not-heavy").status_code == 200 for _ in range(6)))
            if live_dir:
                spec = importlib.util.spec_from_file_location("live_request_limits", os.path.join(live_dir, "request_limits.py"))
                live_rl = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(live_rl)
                cl = burst_app(live_rl, "check-burst-live")
                lc = [cl.get(f"/api/intel/patterns/{xo_code}/table").status_code for _ in range(5)]
                ok("NEGATIVE: live's request_limits (exact paths only) lets the same burst through: the check above catches it",
                   lc == [200] * 5, lc)
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        print("9. The pattern panel on a finding: LG-O, LG-XO and A- codes alike")
        ok("PANEL_CODE_RX: LG-O, LG-XO and A- codes", all(acodes.PANEL_CODE_RX.fullmatch(x) for x in (lgo_code, xo_code, a_code)))
        ok("PANEL_CODE_RX: a malformed code or another kind: none",
           not any(acodes.PANEL_CODE_RX.fullmatch(x) for x in ("LG-O-1234", "LG-XO-ZZZZZZZZ", "A-123", "LG-B-0123ABCD", "lg-o-0123abcd", "", "LG-O-0123ABCD ")))
        made = {"AC-1": lgo_code, "AC-2": xo_code, "AC-3": a_code, "AC-4": "LG-O-1234", "AC-5": "LG-B-0123ABCD"}
        fnd = {str(i): {"id": i, "codes": [f"AC-{i}"]} for i in range(1, 6)}
        made_asn = {"AC-1": "9304"}                          # an LG-O code is made on its organisation (pattern_hosts' asn)

        class FindingsStub:
            def get(self, fid):
                return fnd.get(fid)

            def sees(self, *_a, **_k):
                return True

            def visible(self, *_a, **_k):
                return list(fnd.values())

        class AcodesStub:
            @staticmethod
            def pattern_of(code):                       # acodes.pattern_of's rule, over this book
                p = {"code": made.get(code, ""), "ticks": [], "asn": made_asn.get(code, ""), "day": DAY}
                return p if acodes.PANEL_CODE_RX.fullmatch(p["code"]) else None
        a3 = Flask("check-panel")
        a3.config["TESTING"] = True

        @a3.before_request
        def _w3():
            g.user = {"user": "lg-test-analyst", "role": "analyst", "perms": set(who["perms"])}
        hostpat_more.install(a3, {"base_dir": tmp, "has_perm": has, "network": lambda x: f"Net {x}", "in_memory": mem,
                                  "findings": FindingsStub(), "acodes": AcodesStub()})
        c3 = a3.test_client()
        listed = (c3.get("/api/findings/patterns").get_json() or {}).get("patterns", {})
        ok("the findings list: the LG-O, LG-XO and A- findings have a panel; the malformed and other codes none",
           listed == {"1": lgo_code, "2": xo_code, "3": a_code}, listed)
        for fid, kind in (("1", "LG-O"), ("2", "LG-XO"), ("3", "A-")):
            jj = c3.get(f"/api/findings/{fid}/pattern").get_json() or {}
            ok(f"{kind} finding: its panel is kept with the researchers' counts", jj.get("kept") is True and "total" in jj, jj)
            ok(f"{kind} finding: no address in the panel", not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", json.dumps(jj)))
        jx2 = c3.get("/api/findings/2/pattern").get_json()
        # (this client is an analyst: the exact panel, the lead's "(b)"); 18 exact-set hosts, the similar ones would make it larger
        ok("LG-XO panel (analyst): the exact-set base, exact (18; 9, 7 and Starlink's 2 named)",
           jx2.get("total") == len(exact) and jx2.get("networks") == {"64511": 9, "64512": 7, "64513": 2},
           (jx2.get("total"), jx2.get("networks"), jx2.get("other_networks")))
        ok("A- panel (analyst): 2 addresses, exact", c3.get("/api/findings/3/pattern").get_json().get("total") == 2)
        for fid in ("4", "5"):
            ok(f"finding {fid} (malformed or other code): no panel (404)", c3.get(f"/api/findings/{fid}/pattern").status_code == 404)
        made["AC-6"], fnd["6"] = "LG-XO-00000000", {"id": 6, "codes": ["AC-6"]}
        j6 = c3.get("/api/findings/6/pattern").get_json() or {}
        ok("a well-formed code on no kept day: the panel says so (kept false, with words), as for LG-O",
           j6.get("kept") is False and "kept days" in j6.get("note", ""), j6)
        fp = open(os.path.join(ROOT, "static", "js", "finding-pattern.js"), encoding="utf-8").read()
        ok("finding-pattern.js names each kind in the panel ('Abnormal issue count', never the old phrase)",
           "Cross-organisation pattern: its counts" in fp and "Abnormal issue count: its counts" in fp)
        old_phrase = re.compile(r"abnormal infection combination", re.I)
        mine = ["static/js/finding-pattern.js", "static/js/pattern-table.js", "acodes.py", "hostpat_table.py", "hostpat_more.py",
                "docs/USER_GUIDE.md", "docs/TECHNICAL_REFERENCE.md", "static/js/org-patterns.js", "static/js/glossary.js", "static/js/tour.js"]
        def guide(f):
            # a release ships the guides once, beside the platform (looking-glass/docs/); a working copy has docs/ here
            for p in (os.path.join(ROOT, f), os.path.join(ROOT, "..", f), os.path.join(ROOT, "tools", "release_root", f)):
                if os.path.isfile(p):
                    return p
            raise FileNotFoundError(f)
        hits = [f for f in mine if old_phrase.search(open(guide(f), encoding="utf-8").read())]
        ok("the lead: 'Name it \"Abnormal issue count\" everywhere': the old phrase in none of this bundle's files", not hits, hits)
        ok("the analyst code's label for an A- code reads 'Abnormal issue count <code>'",
           'return f"Abnormal issue count {code}{part} · "' in src("acodes.py") if "src" in dir() else
           'return f"Abnormal issue count {code}{part} · "' in open(os.path.join(ROOT, "acodes.py"), encoding="utf-8").read())

        print("11. The finding panel per role: researchers exact for LG-XO / A-, every other answer as before")
        all_perms = {"view", "unmasked", "export", "malpedia", "definitions", "networks", "management", "advisory", "audit", "settings", "users"}
        ROLE_PERMS = {"researcher": {"definitions", "networks"}, "analyst": {"view", "unmasked", "export", "malpedia"},
                      "admin": all_perms, "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"},
                      "external": {"view"}}
        auth_src = src("auth.py")
        ok("the role permissions used here are auth.py's defaults",
           '"external": ["view"], "analyst": ["view", "unmasked", "export", "malpedia"], "researcher": ["definitions", "networks"], "management": ["management"]' in auth_src
           and '"advisor": ["advisory"], "auditor": ["audit"], "admin": list(PERMS)' in auth_src)
        role_now = {"r": "researcher"}

        def role_app(mod, name, stub):
            a = Flask(name)
            a.config["TESTING"] = True

            @a.before_request
            def _wr():
                g.user = {"user": "lg-test-" + role_now["r"], "role": role_now["r"], "perms": set(ROLE_PERMS[role_now["r"]])}

            def hasr(p):
                return p in (getattr(g, "user", None) or {"perms": set()})["perms"]
            mod.install(a, {"base_dir": tmp, "has_perm": hasr, "network": lambda x: f"Net {x}", "in_memory": mem,
                            "findings": FindingsStub(), "acodes": stub})
            return a.test_client()
        # the LG-O code of the cross-organisation set in 64511: its pattern's group holds similar hosts (the set plus
        # mirai), which hp.drill counted (the lead's "it said 12 where the exact search finds 11")
        # (the set's LG-O code: pattern_code of its items, the code an analyst code of it carries)
        lgo_xo = p_xo.get("code") or hp.pattern_code(p_xo["items"])
        made["AC-7"], fnd["7"] = lgo_xo, {"id": 7, "codes": ["AC-7"]}
        # a second kept day (the same results a day earlier): every kept day is in each panel
        DAY2 = "2026-12-07"
        day2_path = os.path.join(data, "days", f"{DAY2}.json")
        with open(day2_path, "w") as f:
            json.dump(dict(res, day=DAY2), f)
        TITLES = {"device_id": "Device Identification", "scan_http_proxy": "Open HTTP Proxy", "scan_telnet": "Accessible Telnet Service"}
        cn = role_app(hostpat_more, "check-roles-new", AcodesStub())
        hostpat_table.install(Flask("check-roles-table"), {"has_perm": has, "days": hpa["days"], "in_memory": mem,
                                                           "network": lambda x: f"Net {x}", "is_demo": lambda: who["demo"],
                                                           "title_of": lambda n: TITLES.get(n, n)})
        ok("the second kept day is read", DAY2 in {r["day"] for r in hpa["days"]()}, [r["day"] for r in hpa["days"]()])
        FIDS = ("1", "2", "3", "7")
        got = {}
        for role in ROLE_PERMS:
            role_now["r"] = role
            got[role] = {fid: cn.get(f"/api/findings/{fid}/pattern") for fid in FIDS}
        team_roles = ("researcher", "analyst", "admin", "management", "advisor")
        for fid, kind in (("1", "LG-O"), ("7", "LG-O (set plus extras)"), ("2", "LG-XO"), ("3", "A-")):
            for role in team_roles:
                jr = got[role][fid].get_json() or {}
                if "fewer than" in str(jr.get("total")):     # under the floor: no day at all (researcher_drill, F1)
                    ok(f"{role}, {kind}: under the floor, no day and no item (the existing rule)", set(jr) & {"per_day", "items"} == set(), sorted(jr))
                    continue
                ok(f"{role}, {kind}: every kept day listed ({DAY2} and {DAY})", set(jr.get("per_day") or {}) == {DAY, DAY2}, jr.get("per_day"))
        exact_64511 = sorted(ip for ip in exact if res["asn_of"].get(ip) == "64511")
        group_64511 = [ip for ip in p_xo["hosts"] if res["asn_of"].get(ip) == "64511"]
        ok("the 64511 group holds similar hosts beyond the exact set (the case of the lead's 12 vs 11 is exercised)",
           len(group_64511) > len(exact_64511) >= floor, (len(group_64511), len(exact_64511)))
        # the LG-O panel's networks on the exact base: 9 and 7 named, Starlink's 2 folded (the floor kept for LG-O)
        want7 = {"64511": len(exact_64511), "64512": sum(1 for ip in exact if res["asn_of"].get(ip) == "64512")}
        p_1 = next(p for p in res["patterns"] if (p.get("code") or hp.pattern_code(p["items"])) == lgo_code)
        rep_keys = [k for k in p_1["items"] if k.startswith("rep:")]
        for role in team_roles:
            j7 = got[role]["7"].get_json() or {}
            ok(f"{role}, LG-O: the exact base ({len(exact_64511)} hosts in 64511), not the pattern's group ({len(group_64511)}); floored",
               j7.get("networks") == want7 and not j7.get("lifted") and "64513" not in json.dumps(j7.get("networks")),
               (j7.get("total"), j7.get("networks"), j7.get("other_networks")))
            j1 = got[role]["1"].get_json() or {}
            ok(f"{role}, LG-O: readable report names ({', '.join(TITLES.get(k[4:], k[4:]) for k in rep_keys)}), never 'In report ...'",
               rep_keys and all(TITLES.get(k[4:], k[4:]) in (j1.get("items") or {}) for k in rep_keys) and "In report" not in json.dumps(j1),
               j1.get("items"))
            for fid in ("2", "3", "7"):
                ok(f"{role}, finding {fid}: no 'In report' in the panel", "In report" not in got[role][fid].data.decode())
        b1 = {got[r_]["1"].data for r_ in team_roles}
        ok("LG-O: the same panel for every role of the team (the floor kept for all, no role sees more)", len(b1) == 1)
        rj = {f: (got["researcher"][f].get_json() or {}) for f in ("1", "2", "3")}
        ok("researcher, LG-O: floored (the floor kept)", rj["1"].get("kept") and not rj["1"].get("lifted") and "floor" in rj["1"], rj["1"].get("total"))
        # the user's "yes" via the lead: "management sees every organisation NAMED with its EXACT count on LG-XO and A-
        # finding panels ... the same as researchers. No address or host identity is added."
        ok("hostpat_more: management in the exact rule, the advisor not",
           'has_perm("unmasked") or has_perm("definitions") or has_perm("management")' in src("hostpat_more.py")
           and 'has_perm("advisory")' not in src("hostpat_more.py").split("lgo = pat[\"code\"]")[1].split("view =")[0])
        for role in ("researcher", "analyst", "admin", "management"):
            x2, x3 = got[role]["2"].get_json() or {}, got[role]["3"].get_json() or {}
            ok(f"{role}, LG-XO: exact total 18, every organisation named with its exact count (Starlink's 2 too)",
               x2.get("total") == len(exact) and x2.get("networks") == {"64511": 9, "64512": 7, "64513": 2} and x2.get("lifted") is True,
               (x2.get("total"), x2.get("networks")))
            ok(f"{role}, A-: exact count 2, both organisations named", x3.get("total") == 2 and len(x3.get("networks") or {}) == 2,
               (x3.get("total"), x3.get("networks")))
            ok(f"{role}: the exact panels carry no address", not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", json.dumps([x2, x3])))
            ok(f"{role}: no host identity in the exact panels (no hostname, city, row or host field; only counts and networks)",
               all(set(x) <= {"code", "kept", "floor", "ticked", "total", "per_day", "items", "item_keys", "networks",
                              "other_networks", "lifted"} for x in (x2, x3))
               and not any(ip in json.dumps([x2, x3]) for ip in list(own)[:5000]), sorted(set(x2) | set(x3)))
        for role in ("advisor",):
            x2, x3 = got[role]["2"].get_json() or {}, got[role]["3"].get_json() or {}
            ok(f"NEGATIVE {role}, LG-XO / A-: still the existing floored rule ('15 or more', 'fewer than 5'), not exact",
               x2.get("total") == "15 or more" and "fewer than" in str(x3.get("total")) and not x2.get("lifted") and "64513" not in (x2.get("networks") or {}),
               (x2.get("total"), x3.get("total")))
        for role in ("auditor", "external"):
            ok(f"{role}: no panel at all (403, not in the findings team)", all(got[role][f].status_code == 403 for f in ("1", "2", "3")))
        # the old flip switch: one place; off gives the floored view to researchers too
        hostpat_table.PANEL_LIFTED = False
        role_now["r"] = "researcher"
        off = cn.get("/api/findings/2/pattern").get_json() or {}
        hostpat_table.PANEL_LIFTED = True
        ok("the one switch (hostpat_table.PANEL_LIFTED): off, a researcher's LG-XO panel is floored again", off.get("total") == "15 or more", off.get("total"))
        if live_dir:
            live_m = load_live_more(live_dir)
            live_acodes_src = open(os.path.join(live_dir, "acodes.py"), encoding="utf-8").read()
            ok("live's acodes.pattern_of allows LG-O only (the stub below mirrors it)", 'r"LG-O-[0-9A-F]{8}"' in live_acodes_src or "LG-O-[0-9A-F]{8}" in live_acodes_src)

            class LiveAcodesStub:
                @staticmethod
                def pattern_of(code):
                    p = {"code": made.get(code, ""), "ticks": [], "asn": made_asn.get(code, ""), "day": DAY}
                    return p if re.fullmatch(r"LG-O-[0-9A-F]{8}", p["code"]) else None
            cl = role_app(live_m, "check-roles-live", LiveAcodesStub())
            for role in ROLE_PERMS:
                role_now["r"] = role
                rl = cl.get("/api/findings/7/pattern")
                rn = got[role]["7"]
                ok(f"NEGATIVE {role}, LG-O: the same status as live ({rl.status_code})", rl.status_code == rn.status_code)
                if rl.status_code == 200:
                    # the lead: "The LG-O finding PANEL uses the exact base"; live is lgolink3c now, whose drill() is on
                    # the exact base too (3c's NOTE: "drill() uses the exact-set base"): both count the exact hosts,
                    # never the group (the group is larger: the case is exercised)
                    lj, nj = rl.get_json(), rn.get_json()
                    ok(f"{role}, LG-O: live (lgolink3c) and lgolink3d count the exact base in 64511 ({len(exact_64511)}), not the group ({len(group_64511)})",
                       len(group_64511) > len(exact_64511) and (lj.get("networks") or {}).get("64511") == len(exact_64511)
                       == (nj.get("networks") or {}).get("64511"),
                       ((lj.get("networks") or {}).get("64511"), (nj.get("networks") or {}).get("64511")))
                rl1, rn1 = cl.get("/api/findings/1/pattern"), got[role]["1"]
                if role not in team_roles:
                    continue
                ok(f"NEGATIVE {role}, LG-O {lgo_code}: live's panel named reports as 'In report ...', now never",
                   "In report" in rl1.data.decode() and "In report" not in rn1.data.decode(), (rl1.status_code, rn1.status_code))
                for fid in ("2", "3"):
                    rl = cl.get(f"/api/findings/{fid}/pattern")
                    ok(f"{role}, finding {fid}: live answers {rl.status_code} (no LG-XO / A- panel before lgolink3d)",
                       rl.status_code == (403 if role in ("auditor", "external") else 404), rl.status_code)

        if os.path.exists(day2_path):                       # back to the one kept day for the sections below
            os.remove(day2_path)
        print("13. Across reports: the combinations above the host table")
        # section 11 installed live's hostpat_more (its hooks into acodes): this code's hooks again, on an app of their own
        hostpat_more.install(Flask("check-13"), {"base_dir": tmp, "has_perm": has, "network": lambda x: f"Net {x}", "in_memory": mem})
        import intel as I
        import combos as CB
        lgo37 = next(r["code"] for r in hp.org_rows(res) if r["organisation"] == "64514")
        for code, org in ((xo_code, ""), (lgo37, "64514")):
            jj = c.get(f"/api/intel/patterns/{code}/table" + (f"?org={org}" if org else "")).get_json()
            across_rows = [r for r in jj["rows"] if len(r["reports"]) > 1]
            cbs = jj.get("combos") or []
            ok(f"{code}: combinations listed ({len(cbs)}), their devices add up to the cross-report hosts ({len(across_rows)})",
               cbs and sum(x["devices"] for x in cbs) == len(across_rows), [(x["devices"], x["parts"]) for x in cbs])
            for x in cbs:
                q = f"/api/intel/patterns/{code}/table?section=across:{x['key']}" + (f"&org={org}" if org else "")
                rows_c = c.get(q).get_json()["rows"]
                ok(f"{code} combination {x['key']}: the filtered table has exactly its {x['devices']} devices, each with that combination",
                   len(rows_c) == x["devices"] and all(r["combo"] == x["parts"] and len(r["reports"]) > 1 for r in rows_c), len(rows_c))
                got, err = code_hosts(acodes.PATTERN_HOSTS, code, org, "across:" + x["key"])
                ok(f"{code} combination {x['key']}: Make analyst code takes exactly those {x['devices']} hosts",
                   got == sorted(r["ip"] for r in rows_c), err)
                ok(f"{code} combination {x['key']}: no host of another combination or of one report only",
                   not ({r["ip"] for r in jj["rows"]} - {r["ip"] for r in rows_c}) & set(got or []))
            if code == lgo37:
                ok("LG-O 64514: a combination names the services report and its CVE beside the infection's reports",
                   any(any(r == "scan_telnet" and "cve:CVE-2023-1389" in its for r, its in x["parts"]) for x in cbs), [x["parts"] for x in cbs])
            # the LG-X codes: the Combinations page's own rule (combos.Matcher) finds each host under its code
            labels_id = {}
            for r in across_rows:
                for nm in sorted({k[4:] for k in (i["key"] for i in jj["items"]) if k.startswith("inf:")}):
                    per = {}
                    for e in comms:
                        if e["src_ip"] == r["ip"] and e["infection"] == nm:
                            per.setdefault(e["source"], set()).update(I.record_items("infections", e, I._norm(nm.lower())))
                    if len(per) < 2:
                        continue
                    parts = [(rp, tuple(sorted(i))) for rp, i in sorted(per.items())]
                    xc = I.cross_code("infections", nm.lower(), parts)
                    entry = {"kind": "x", "section": "infections", "name": nm.lower(), "parts": [[rp, list(i)] for rp, i in parts], "code": xc}
                    found = {CB.Matcher(entry, labels_id).host(e) for e in CB.Matcher(entry, labels_id).match(comms)}
                    ok(f"{r['ip']} {nm}: its LG-X {xc} is listed and the Combinations page's rule finds the host under it",
                       xc in r["xcodes"] and r["ip"] in found, (r["xcodes"], xc))
                    single = [q_["ip"] for q_ in jj["rows"] if len(q_["reports"]) == 1]
                    ok(f"NEGATIVE {xc}: no host seen in one report only is found under it", not (found & set(single)))
        ok("a combination key that does not exist: an empty table, and Make analyst code refused with words",
           c.get(f"/api/intel/patterns/{xo_code}/table?section=across:000000000000").get_json()["rows"] == []
           and "No host" in (code_hosts(acodes.PATTERN_HOSTS, xo_code, "", "across:000000000000")[1] or ""))
        ok("a combination key in no known shape: 400", c.get(f"/api/intel/patterns/{xo_code}/table?section=across:XYZ").status_code == 400)
        fsrc = src("features.py")
        ok("features.py gives the window the reports' readable names (source_label from the registry, title_of from SVC_KB)",
           '"source_label": lambda s:' in fsrc and 'core["registry"]' in fsrc and '"SVC_KB"' in fsrc
           and 'core.get("services_kb")' not in fsrc)
        ptj = js("pattern-table.js")
        ok("pattern-table.js: the same rule as the server (across + combo_key) and the section key across:<key>",
           "r.combo_key === sec.combo" in ptj and "`across:${sec.combo}`" in ptj and "combosBox()" in ptj)

        print("12. The A- key: 3c's full set (hp.abnormal_keys, hp.combination_key), one place, sections per kind")
        # two callers (find() and the pattern-lists route), one rule: every A- key in the file comes from a_combination
        tsrc = src("hostpat_table.py")
        ok("find() and the pattern lists key an Abnormal row only through a_combination, which is 3c's rule",
           tsrc.count("= a_combination(s)") == 2 and tsrc.count("combination_key(") == 1 and "hp.abnormal_keys(s)" in tsrc
           and "A_FULL_SET" not in tsrc and "shared_combination(" not in tsrc)
        s0 = next(s for s in res["shared"] if s["asn"] == "64512")
        ok("a_combination = the Abnormal tab's own key (hp.shared_combinations' row for the same address)",
           hostpat_table.a_combination(s0)[1] == a_code
           and a_code in {r["key"] for r in hp.shared_combinations(res)["rows"]}, (a_code,))
        jf = c.get(f"/api/intel/patterns/{a_code}/table").get_json() or {}
        groups = {i["group"] for i in jf.get("items") or []}
        want_g = {{"inf": "Infections", "rep": "Issues", "cve": "CVEs"}[k[:3]] for k in hp.abnormal_keys(s0)}
        ok("the full-set A- code opens, a section per kind its set holds", groups == want_g and jf.get("total") == 2, (groups, want_g, jf.get("total")))
        ok("every organisation named with its exact count (2 organisations, 1 each)",
           sorted(o["hosts"] for o in jf.get("orgs") or []) == [1, 1], jf.get("orgs"))
        old = hp.combination_key(["inf:" + n for n in (s0.get("names") or {})])
        ok("the old names-only code no longer matches (when the set holds more than infections)",
           old == a_code or c.get(f"/api/intel/patterns/{old}/table").status_code == 404)
        nb = {"asn": "1", "names": {}, "items": ["rep:device_id"]}
        ok("an address with no infection has no A- row", hostpat_table.a_combination(nb) == ((), ""))

        print("10. The window follows the page (administrators too)")
        op = js("org-patterns.js")
        ok("on the analysts' page an address-seeing role opens the analysis window, with no Intel fallback",
           re.search(r"if \(analyst && HOSTS_PAGE && !r\.combo\) \{\s*if \(!window\.LGPatternTable\) \{[^}]*return; \}", op) is not None)
        ok("off the analysts' page the routes are asked for the researcher's view (Definitions: the Intel window)",
           'const pv = (u) => (HOSTS_PAGE ? u : `${u}${u.includes("?") ? "&" : "?"}view=researcher`);' in op)
        ok("Definitions has no data-hosts flag; Unusual activity has it",
           "pat_hosts" not in tpl("definitions.html") and "with pat_hosts=True" in tpl("unusual.html"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{'FAILED: ' + str(len(FAILS)) + ': ' + '; '.join(FAILS) if FAILS else 'All checks passed.'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
