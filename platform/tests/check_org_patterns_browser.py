#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Organisational patterns card (templates/_patterns_card.html, static/js/org-patterns.js) in a real browser, on
made-up day files in a temporary folder: no account, no database, no live data. This folder's hostpat.py routes, the
card and its scripts are served by a small Flask app on 127.0.0.1 (a free port, stopped at the end), the role chosen
per browser context (researcher, analyst, management), under a script policy without inline scripts.
- researcher: the card shows; its pattern count is the route's; network names as "Name (AS number)" from the
  registry, report titles from the services list; NO address anywhere in the page; a pattern's tick boxes are exactly
  the items the route lists (no item under 5); ticking alpha AND beta (3 hosts) shows "fewer than 5" and nothing more
  (no networks, no days); no count from 1 to 4 drawn; shared addresses as counts per network, the rest "fewer than 5";
  the asks tab counts only; no host table, its route never asked;
- analyst: the card shows with Days seen and the Growing label; the same ticks give "3 hosts, 1 network"; the
  pattern's host table (P2, its own route): the ticked hosts with city and events from memory, a network filter, its
  CSV download through the route with download=1; the shared addresses listed (analysts only, spec section 1); the
  cross-organisation tab; the asks tab;
- management: the patterns route refuses, the card stays hidden; NO Looking Glass asks (lgolink3b, the user): the
  asks route refuses (403) and the Today card's /api/mgmt/asks is gone (404); the asks tab and its CSV work for
  researchers and analysts on their own pages, through /api/intel/patterns/asks;
- every role: only the routes the card may ask (/api/intel/patterns..., /api/networks,
  /api/kb/services), no script error, no policy violation.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/check_arrive_cover_browser.py does, and the Flask side still runs with this platform's
Python; without either it is skipped (exit 77), which a release run (LG_NO_SKIP=1) counts as a failure.
Run from the platform's folder: .venv/bin/python tests/check_org_patterns_browser.py"""
import json
import os
import csv
import re
import subprocess
import sys

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVE = len(sys.argv) > 1 and sys.argv[1] == "--serve"
# the reports the shipped report map gives a readable title (reference/report_map_snapshot.json)
TITLED = {k for k, v in (json.load(open(os.path.join(PLAT, "reference", "report_map_snapshot.json"), encoding="utf-8")).get("reports") or {}).items()
          if isinstance(v, dict) and v.get("title")}


def raw_report_ids(text):
    """The report ids that show raw in a page's text although the map titles them (sorted, each once)."""
    return sorted({w for w in re.findall(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b", text or "") if w in TITLED})


def serve():
    """The Flask side (this platform's Python): made-up days, hostpat.py's routes, the card's page, two stubs."""
    import shutil
    import tempfile
    import threading
    sys.path.insert(0, PLAT)
    from flask import Flask, abort, g, jsonify, make_response, render_template_string, request
    from werkzeug.serving import make_server
    import hostpat
    import hostpat_detect as hp

    roles = {"researcher": {"definitions", "networks"}, "analyst": {"view", "unmasked", "export"}, "management": {"management"},
             "admin": {"definitions", "networks", "view", "unmasked", "export", "users"}}
    cfg = hp.config()
    planted = []

    def addr(k):
        a = f"203.0.113.{k}" if k < 250 else f"198.51.100.{k - 249}"
        planted.append(a)
        return a

    def build(day, shift):
        # the same shapes as tests/check_hostpat_routes.py: shared addresses 6/2/1 per network, a pattern 9/6/3 with
        # scan_ssh on 4 per network, a thin pattern, and a pattern of 12 in 64504 with alpha (4), beta (4), both (1)
        d = hp.Day(day)
        k = shift
        for net, n in (("64501", 6), ("64502", 2), ("64503", 1)):
            for _ in range(n):
                k += 1
                a = addr(k)
                for h in range(13):
                    for j in range(2):
                        d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} {h:02d}:10:00", "src_port": 30000 + h * 10 + j,
                                                               "infection": f"fam{(h * 2 + j) % 11}"})
        for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):
            for j in range(n):
                k += 1
                a = addr(k)
                d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
                d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
                if j < 4:
                    d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
        for j in range(6):
            k += 1
            a = addr(k)
            d.add(a, f"6452{j % 3}", "comms", "sinkhole_http", {"timestamp": f"{day} 09:00:00", "src_port": 2, "infection": "andromeda"})
            d.add(a, f"6452{j % 3}", "services", "scan_rdp", {"timestamp": f"{day} 03:00:00"})
        # lgolink3c E1 (the Organisational row counts only hosts with exactly its set, floor 5): 14 hosts, 6 a day exact
        for j in range(14):
            k += 1
            a = addr(k)
            d.add(a, "64504", "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 3, "infection": "qbot"})
            for rep in ("scan_smb", "scan_ftp", "scan_vnc", "scan_x"):
                d.add(a, "64504", "services", rep, {"timestamp": f"{day} 03:00:00"})
            for inf in (["alpha"] if j <= 3 else []) + (["beta"] if 3 <= j <= 6 else []):
                d.add(a, "64504", "comms", "botnet_drone", {"timestamp": f"{day} 11:00:00", "src_port": 4, "infection": inf})
            if j == 9:
                d.add(a, "64504", "services", "scan_rare", {"timestamp": f"{day} 03:00:00"})
        # lgolink3: an exact cross-organisation set (orgx cross_rows): emotet + scan_mssql on 7 hosts of 64501 and 5 of
        # 64502, no other item on them: one Cross row, Match 5 (the smaller organisation)
        for net, n in (("64501", 7), ("64502", 5)):
            for _ in range(n):
                k += 1
                a = addr(k)
                d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 5, "infection": "emotet"})
                d.add(a, net, "services", "scan_mssql", {"timestamp": f"{day} 03:00:00"})
        # lgolink3d (the user on live, LG-XO-4F44499F: 2 organisations, 2 hosts each, Across reports empty): zloader +
        # scan_ssl + scan_http on 2 hosts of 64505 and 2 of 64506: a Cross row of 4 devices in two reports each
        for net in ("64505", "64506"):
            for _ in range(2):
                k += 1
                a = addr(k)
                d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 6, "infection": "zloader"})
                for rep in ("scan_ssl", "scan_http"):
                    d.add(a, net, "services", rep, {"timestamp": f"{day} 03:00:00"})
        # lgolink3d (the user: "cross organisation should sort by infection,issues cve first"): an issues-only exact set
        # (scan_pop + scan_imap) on 6 hosts of 64507 and 6 of 64508, the largest match, so today's order would put it first
        for net in ("64507", "64508"):
            for _ in range(6):
                k += 1
                a = addr(k)
                for rep in ("scan_pop", "scan_imap"):
                    # op1217: an issue tag (issue_tags) on 64507's hosts: the row's Issues, 6 hosts; its codes unchanged
                    d.add(a, net, "services", rep, {"timestamp": f"{day} 03:00:00", "tag": "exposed-admin-panel" if net == "64507" else ""})
        # op1217 (the user: "possible cve should be a tag on that cve also", "Yes, both"): Shadowserver's possible-cve-… tag
        # on 6 hosts of 64512 and 6 of 64513: the CVE stays a CVE (marked "possible") and "Possible CVE-…" is its issue
        for net in ("64512", "64513"):
            for _ in range(6):
                k += 1
                a = addr(k)
                d.add(a, net, "services", "scan_http_vulnerable", {"timestamp": f"{day} 03:00:00", "tag": "http;possible-cve-2026-73570"})
        # ...and a possible CVE that IS in the KEV copy (mirai's): its chip says both, and its row sorts with the KEV rows
        # (the user: "Yes, KEV first")
        for net in ("64514", "64515"):
            for _ in range(6):
                k += 1
                a = addr(k)
                d.add(a, net, "services", "scan_http_vulnerable", {"timestamp": f"{day} 03:00:00", "tag": "http;possible-cve-2023-1389"})
        # op1217 (the user: reports last): a reports-only exact set (scan_ldap + scan_ntp), no issue, no CVE, on 8 hosts of 64507
        # and 8 of 64508, larger than every other match, so only the group rule puts it last
        for net in ("64507", "64508"):
            for _ in range(8):
                k += 1
                a = addr(k)
                for rep in ("scan_ldap", "scan_ntp"):
                    d.add(a, net, "services", rep, {"timestamp": f"{day} 03:00:00"})
        return hp.analyse(d, [], cfg)

    tmp = tempfile.mkdtemp(prefix="org-patterns-browser-")
    try:
        data = os.path.join(tmp, "data", "hostpat")
        os.makedirs(os.path.join(data, "days"))
        store, res, results = {}, None, []
        # op1217: the KEV copy Looking Glass keeps (hostpat_asks.kev_ids), made up: mirai's CVE is known-exploited
        with open(os.path.join(tmp, "data", "attack_kev.json"), "w") as f:
            json.dump({"cves": {"CVE-2023-1389": {}}}, f)
        for i, day in enumerate(["2026-12-01", "2026-12-02", "2026-12-03"]):
            res = build(day, i * 60)
            results.append(res)
            with open(os.path.join(data, "days", f"{day}.json"), "w") as f:
                json.dump(res, f)
            hp.update_findings(store, res, cfg)
        with open(os.path.join(data, "findings.json"), "w") as f:
            json.dump(store, f)
        with open(os.path.join(data, "status.json"), "w") as f:
            json.dump({"made": 1, "day": "2026-12-03", "alarms": [], "counts": res["counts"]}, f)

        app = Flask("org-patterns-check", template_folder=os.path.join(PLAT, "templates"),
                    static_folder=os.path.join(PLAT, "static"), static_url_path="/static")

        @app.before_request
        def _who():
            role = request.cookies.get("role", "")
            g.user = {"user": f"lg-test-check-{role}", "role": role, "perms": set(roles.get(role, ()))}

        # lgolink3d: one slow item (the lead on live: /intel?item=cve:... PENDING over a minute) and svcwarm4's "being
        # worked out" contract (202 + Retry-After for a poller, X-LG-Poll: 1), switched on per test by /check/* below
        SLOW, POLL = {"item": "", "secs": 0.0}, {"n": 0, "seen": []}
        import being_worked as BW
        BW.install(app)                  # svcwarm4b: already installed by response_cache (idempotent); the real handler

        @app.before_request
        def _slow_and_working():
            import time
            if SLOW["item"] and request.path.endswith("/intel") and request.args.get("item") == SLOW["item"]:
                time.sleep(SLOW["secs"])
            if POLL["n"] > 0 and request.path == "/api/intel/patterns":
                # svcwarm4b landed: the REAL contract answers, not a stand-in. being_worked.Working raised here is
                # turned into its 202 (X-LG-Poll: 1) or 503 (no header) by the handler being_worked.install registered
                POLL["seen"].append(request.headers.get("X-LG-Poll", ""))
                if request.headers.get("X-LG-Poll") == "1":
                    POLL["n"] -= 1
                raise BW.Working("the organisational patterns of the day")

        @app.route("/check/slow")
        def check_slow():
            SLOW.update(item=request.args.get("item", ""), secs=float(request.args.get("secs", "0")))
            return jsonify(SLOW)

        @app.route("/check/poll202")
        def check_poll202():
            POLL.update(n=int(request.args.get("n", "0")), seen=[])
            return jsonify(n=POLL["n"])

        @app.route("/check/poll202/seen")
        def check_poll202_seen():
            return jsonify(POLL)

        @app.after_request
        def _csp(r):
            # the platform's script rule (security.CSP) without the nonce: no inline script at all
            r.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                    "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'")
            r.headers["Cache-Control"] = "no-store"
            return r

        hpa = hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}"})
        # lgolink2: the pattern in the Intel gathered window (hostpat_intel.py) over a made-up index whose host keys are
        # the day files' own addresses (L3), and the notes route with made-up people, so the whole pattern goes on as a
        # finding; the analyst code route only records what the page posts (pattern-acode.js), never makes one
        import collections
        import findings as F
        import hostpat_intel
        import notes as N
        # lgolink3 (the lead, 2026-12-09: the pattern window must be the normal Intel gathered page with the pattern's
        # hosts as the scope): the REAL Intel gathered (intel.Intel) over made-up network communications records of the
        # latest day: every infection host, 2 records each with a C2 domain and a user agent; /api/intel answers from it
        # (intel.Intel.gathered), and the pattern window's routes read the same index
        import datetime
        import intel as I
        evs = []
        both = {ip: list(items) for ip, items in res["items_of"].items()}
        for s in res.get("shared") or []:
            both.setdefault(s["ip"], []).extend(f"inf:{n}" for n in (s.get("names") or {}))
        for ip, items in both.items():
            for it in items:
                if str(it).startswith("inf:"):
                    for _ in range(2):
                        # lgolink3b: a constituency host name (the device's own src_hostname, looked up in DNS) and
                        # an address inside a URL: masked by intel's value path in BOTH windows, as in Intel gathered
                        evs.append({"infection": it[4:], "src_ip": ip, "source": "botnet_drone", "http_host": f"c2.{it[4:]}.example",
                                    "http_agent": "LG-check/1.0", "timestamp": "2026-12-03 10:00:00",
                                    "src_hostname": "gw1.constit-check.example", "x:query": "gw1.constit-check.example",
                                    "http_url": "http://198.51.100.77/gate.php"})

        class _Day:
            def __init__(self, events):
                self.start, self.serial, self.events = datetime.datetime(2026, 12, 3), 1, events
        INTEL = I.Intel({"store": type("S", (), {"days": {0: _Day(evs)}})(), "svc_store": type("S", (), {"days": {}})(),
                         "labels": lambda: {"botnet_drone": "Botnet drone"}, "defined": lambda: {}, "allowed": lambda: True})

        @app.route("/api/intel")
        def api_intel_check():
            if not ({"definitions", "unmasked"} & g.user["perms"]):
                return jsonify(error="refused"), 403
            return jsonify(INTEL.gathered(request.args.get("section") or "infections", request.args.get("name") or ""))
        # lgolink3: a made-up services index (services_intel.ServicesIntel.index's shape) from the latest day: every host
        # of a services report carries "Server software: check-<report>" there, so a report item has values, an exact set
        # with its LG-C code, and the hosts in two or more reports give Across reports with LG-X codes
        import services_intel as SI
        sv = {"vals": collections.defaultdict(lambda: collections.defaultdict(collections.Counter)),
              "combo_hosts": collections.defaultdict(lambda: collections.defaultdict(collections.Counter)),
              "hosts": collections.defaultdict(set), "host_reports": collections.defaultdict(set),
              "host_items": collections.defaultdict(lambda: collections.defaultdict(set)), "sink_rep": {}, "days": ["2026-12-03"]}
        for ip, items in res["items_of"].items():
            for it in items:
                if str(it).startswith("rep:"):
                    base, v = it[4:], ("Server software", f"check-{it[4:]}")
                    sv["vals"][base][v][ip] += 2
                    sv["combo_hosts"][base][(v,)][ip] += 2
                    sv["hosts"][base].add(ip)
                    sv["host_reports"][ip].add(base)
                    sv["host_items"][ip][base].add(v)
            # lgolink3d (the lead: "Infections 1: qbot 4" beside a zloader set): the sinkhole side of the index as
            # services_intel builds it (host -> sinkhole report -> the host's own infections), so a combination carries
            # exactly its hosts' infections and the need filter has something to hold to
            infs = {str(it)[4:] for it in items if str(it).startswith("inf:")}
            if infs:
                sv["sink_rep"].setdefault(ip, {})["Botnet drone"] = infs
        sv["showable"] = {b: {it for it, c in v.items() if len(c) >= SI.MIN_HOSTS} for b, v in sv["vals"].items()}
        sv["fields"] = {b: [{"label": "Server software", "field": "server", "kind": "value"}] for b in sv["vals"]}

        # lgolink3d (the lead read the 2 + 2 shot: raw "scan_http" / "scan_ssl"): the readable titles from the platform's
        # own shipped report map (reference/report_map_snapshot.json, what services_kb.title_of falls back to), never a
        # hand-written subset; a made-up report with no entry keeps its key, as title_of does
        _snap_reports = (json.load(open(os.path.join(PLAT, "reference", "report_map_snapshot.json"), encoding="utf-8")).get("reports") or {})
        MAP_TITLES = {k: re.sub(r"^IPv6 ", "", v["title"]) for k, v in _snap_reports.items() if isinstance(v, dict) and v.get("title")}

        class ServicesStub:
            ctx = {}
            title_of = staticmethod(lambda n: MAP_TITLES.get(n, n))

            def index(self, scope=None, load=True):
                return sv

            def carried(self, hosts, data=None, top=10):
                return {"cves": {"names": [], "total": 0}, "issues": {"names": [], "total": 0},
                        # the hosts' own infections (lgolink3d: a fixed "qbot" read wrong in the 2 + 2 shot)
                        "infections": (lambda c: {"names": [{"name": n, "hosts": k} for n, k in c.most_common(top)], "total": len(c)})(
                            collections.Counter(it[4:] for h in hosts for it in set(res["items_of"].get(h, ())) if str(it).startswith("inf:")))}
        hostpat_intel.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "days": hpa["days"], "intel": INTEL,
                                    "services": ServicesStub()})

        class People:
            def full_name(self, u):
                return "Check person"

            def name(self, u, fallback=""):
                return "Check person"

        class Audit:
            def add(self, *a, **k):
                pass
        nobj = N.install(app, {"people": People(), "audit": Audit(), "base_dir": tmp, "allowed": lambda: "definitions" in g.user["perms"],
                               "change_allowed": lambda: "definitions" in g.user["perms"], "fresh": lambda: True})
        nobj.findings = F.Findings(os.path.join(tmp, "findings_store.json"), People())
        nobj.findings.people_of = lambda kind: [{"user": "mgr1"}] if kind == "management" else [{"user": "res1"}] if kind == "researcher" else []
        posted = []

        @app.route("/api/findings/people")
        def people():
            kind = request.args.get("kind", "")
            return jsonify(people=[{"code": {"management": "mgr1", "researcher": "res1"}.get(kind, ""), "name": f"Check {kind}", "role": kind}])

        @app.route("/api/analyst-codes", methods=["POST"])
        def acode_post():
            if "unmasked" not in g.user["perms"]:
                return jsonify(error="refused"), 403
            posted.append(request.get_json(silent=True) or {})
            return jsonify(code="LG-A-0000BEEF")

        @app.route("/api/check/posted")
        def check_posted():
            return jsonify(posted=posted, findings=[{"codes": x.get("codes"), "to": x.get("to")} for x in nobj.findings.data["items"].values()])

        @app.route("/api/intel/summary")
        def summary():
            return jsonify({})
        # P2: the analysts' host table (the day's events in memory, made up) and the asks (scored from the made-up days)
        import host_table
        import hostpat_asks as ha
        import hostpat_more
        t0 = 1796256000                                   # 2026-12-03 00:00 UTC
        comms = sorted(({"src_ip": ip, "src_city": "Port Louis", "src_asn": res["asn_of"][ip], "src_ref": f"r{n}",
                         "infection": "qbot", "_t": t0 + 600 * (n % 5) + 60 * j}
                        for n, ip in enumerate(sorted(res["items_of"])) for j in range(2)), key=lambda e: e["_t"])
        hostpat_more.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}",
                                   "in_memory": lambda day: [(comms, host_table.COMMS)] if day == "2026-12-03" else []})
        # lgolink3d: the analysis window's routes (hostpat_table.py) over the same days and memory, and the REAL Unusual
        # activity page (unusual.py + templates/unusual.html) with one made-up suggestion (network 64500)
        import hostpat_table
        import unusual
        hostpat_table.install(app, {"has_perm": lambda p: p in g.user["perms"], "days": hpa["days"], "network": lambda asn: f"Net {asn}",
                                    "in_memory": lambda day: [(comms, host_table.COMMS)] if day == "2026-12-03" else [],
                                    "is_demo": lambda: False})
        udir = os.path.join(tmp, "data", "unusual")
        os.makedirs(os.path.join(udir, "days"))
        usug = [{"id": "0123456789ab", "kind": "network", "key": "64500|sinkhole", "asn": "64500", "reports": ["sinkhole"],
                 "day": "2026-12-03", "value": 40, "normal": 10, "ratio": 4.0, "z": 5.0, "new": False, "history": [["2026-12-03", 40]]}]
        with open(os.path.join(udir, "suggestions.json"), "w") as f:
            json.dump({"day": "2026-12-03", "made": 1, "config": {}, "suggestions": usug, "week": {"2026-12-03": usug}}, f)
        unusual.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "csrf_ok": lambda: True, "audit": Audit(),
                              "db": None, "settings": None, "network": lambda a: f"Net {a}", "svc_label": lambda n: n})

        @app.context_processor
        def _lg():
            return {"lg_perms": g.user["perms"] if getattr(g, "user", None) else set(), "lg_csrf": "check", "lg_name": "Check person",
                    "lg_peace": False, "lg_findings_team": lambda perms: "unmasked" in perms or "definitions" in perms,
                    "lg_role": g.user.get("role", "") if getattr(g, "user", None) else "",
                    "lg_role_name": g.user.get("role", "") if getattr(g, "user", None) else ""}

        @app.route("/w/<role>")
        def page_window(role):
            # the analysis window alone, as Services and Intelligence load it (#itMain: pattern-acode.js mounts there)
            return render_template_string(
                '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>check</title><meta name="csrf-token" content="check">'
                '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/pattern-table.css"></head>'
                '<body><main id="itMain"><div id="ptHost" data-metric="check"></div></main><script src="/static/js/loader.js"></script><script src="/static/js/lg-select.js"></script>'
                '<script src="/static/js/people-pick.js"></script><script src="/static/js/pattern-acode.js"></script><script src="/static/js/pdf.js"></script>'
                '<script src="/static/js/mp-cards.js"></script><script src="/static/js/pattern-table.js"></script></body></html>')
        asks, known, imp, _ = ha.score(res, {}, {"CVE-2023-1389"}, set())
        trend = {p["id"]: ("growing" if "inf:mirai" in p["items"] else "known") for p in res["patterns"]}
        with open(os.path.join(data, "asks.json"), "w") as f:
            json.dump({"day": "2026-12-03", "made": 1, "asks": asks, "known": known, "important": imp, "trend": trend,
                       "config": ha.config(), "history_days": 0}, f)


        @app.route("/p/<role>")
        def page(role):
            html = render_template_string(
                '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>check</title>'
                '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/settings.css">'
                '<link rel="stylesheet" href="/static/css/org-patterns.css"><link rel="stylesheet" href="/static/css/intel.css"></head>'
                '<body class="settings-page"><main class="st-main">{% with pat_hosts=True %}{% include "_patterns_card.html" %}{% endwith %}</main>'
                '<script src="/static/js/loader.js"></script><script src="/static/js/across-tally.js"></script><script src="/static/js/intel.js"></script><script src="/static/js/people-pick.js"></script>'
                '<script src="/static/js/pattern-acode.js"></script><script src="/static/js/org-patterns.js"></script></body></html>')
            r = make_response(html)
            r.set_cookie("role", role, samesite="Strict")
            return r

        # lgolink3d (the lead, 2026-12-10, on live: a running server still serving an older cached card template, without
        # #patN2Words, while the new org-patterns.js wrote to it, left an EMPTY table): the card as an older template,
        # the element taken out, with this tree's script (/old) or the same script unguarded (/oldneg, the NEGATIVE)
        def old_card(script):
            html = render_template_string(
                '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>check</title>'
                '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/org-patterns.css"></head>'
                '<body class="settings-page"><main class="st-main">{% include "_patterns_card.html" %}</main>'
                '<script src="/static/js/loader.js"></script><script src="/static/js/across-tally.js"></script><script src="/static/js/intel.js"></script>'
                f'<script src="{script}"></script></body></html>')
            html, n = re.subn(r'<[a-z]+ [^>]*id="patN2Words"[^>]*>.*?</[a-z]+>', "", html, count=1, flags=re.S)
            assert n == 1 and "patN2Words" not in html, "the card template has no #patN2Words to take out"
            return html

        @app.route("/old/<role>")
        def page_old(role):
            r = make_response(old_card("/static/js/org-patterns.js"))
            r.set_cookie("role", role, samesite="Strict")
            return r

        @app.route("/oldneg/<role>")
        def page_old_neg(role):
            r = make_response(old_card("/check-unguarded/org-patterns.js"))
            r.set_cookie("role", role, samesite="Strict")
            return r

        @app.route("/check-unguarded/org-patterns.js")
        def unguarded_js():
            src = open(os.path.join(PLAT, "static", "js", "org-patterns.js"), encoding="utf-8").read()
            r = make_response(src.replace('$g("', '$("'))
            r.headers["Content-Type"] = "text/javascript; charset=utf-8"
            return r

        @app.route("/pp/<role>")
        def page_low(role):
            # the card under 1,300 px of other content, as on Unusual activity: a link to a tab must still show its table
            html = render_template_string(
                '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>check</title>'
                '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/settings.css">'
                '<link rel="stylesheet" href="/static/css/org-patterns.css"></head>'
                '<body class="settings-page"><main class="st-main"><div id="above" style="height:1300px"></div>'
                '{% with pat_hosts=True %}{% include "_patterns_card.html" %}{% endwith %}</main>'
                '<script src="/static/js/loader.js"></script><script src="/static/js/org-patterns.js"></script></body></html>')
            r = make_response(html)
            r.set_cookie("role", role, samesite="Strict")
            return r

        @app.route("/d/<role>")
        def page_defs(role):
            # as Definitions includes the card (templates/definitions.html): no pat_hosts, so never the host table
            html = render_template_string(
                '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>check</title>'
                '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/settings.css">'
                '<link rel="stylesheet" href="/static/css/org-patterns.css"><link rel="stylesheet" href="/static/css/intel.css">'
                '<link rel="stylesheet" href="/static/css/services-kb.css"></head>'
                '<body class="settings-page"><main class="st-main">{% include "_patterns_card.html" %}</main>'
                '<script src="/static/js/loader.js"></script><script src="/static/js/across-tally.js"></script><script src="/static/js/intel.js"></script><script src="/static/js/people-pick.js"></script>'
                '<script src="/static/js/kb-notes.js"></script><script src="/static/js/org-patterns.js"></script></body></html>')
            r = make_response(html)
            r.set_cookie("role", role, samesite="Strict")
            return r

        @app.route("/api/networks")
        def networks():
            if "networks" not in g.user["perms"]:
                return jsonify(error="refused"), 403
            return jsonify(networks=[{"asn": "64501", "name": "Alpha Telecom"}, {"asn": "64502", "name": "Beta Net"},
                                     {"asn": "64504", "name": "Delta Fibre"}])

        @app.route("/api/kb/services")
        def services():
            if "definitions" not in g.user["perms"]:
                abort(403)
            return jsonify(reports=[{"name": "scan_telnet", "names": ["scan_telnet"], "title": "Accessible Telnet Service"}])

        srv = make_server("127.0.0.1", 0, app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print("READY " + json.dumps({"port": srv.server_port, "planted": sorted(set(planted))}), flush=True)
        sys.stdin.read()                                  # until the browser side closes the pipe
        srv.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if SERVE:
    serve()
    sys.exit(0)

# ---------------------------------------------------------------- the browser side
PLATFORM_PY = os.environ.get("LG_PLATFORM_PY") or sys.executable
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    _tools = os.path.expanduser("~/lg-shots")
    _shots = os.path.join(_tools, "venv", "bin", "python")
    if os.path.exists(_shots) and not os.environ.get("LG_BROWSER_REEXEC"):
        import glob
        _env = dict(os.environ, LG_BROWSER_REEXEC="1", LG_PLATFORM_PY=sys.executable)
        _libs = glob.glob(os.path.join(_tools, "libs", "usr", "lib", "*-linux-gnu"))
        if _libs:
            _env["LD_LIBRARY_PATH"] = os.pathsep.join(_libs + [p for p in [os.environ.get("LD_LIBRARY_PATH", "")] if p])
        os.execve(_shots, [_shots, "-B", os.path.abspath(__file__)] + sys.argv[1:], _env)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the patterns card's browser check")
    sys.exit(77)

IPV4_RX = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


def addresses(s):
    """every address-shaped text but this check's own server (127.0.0.1, in the page's own resource addresses)"""
    return [a for a in IPV4_RX.findall(s) if a != "127.0.0.1"]


ALLOWED = re.compile(r"^/(static/|p/|pp/|d/|t/|favicon\.ico$|api/intel/patterns(/|$)|api/intel$|api/intel/pattern-pairs/hosts$|api/intel/summary$|api/notes$|api/findings/people$|api/analyst-codes$|api/check/posted$|api/networks$|api/kb/services$)")
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


CSP_SPY = "window.__csp = []; document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));"


def settle(pg):
    """the card's own loading lines gone (LGLoader.pane: at least ~0.45 s)"""
    pg.wait_for_function("() => !document.querySelector('#cardPat .lg-pane-loading') && !document.querySelector('#patDrill .lg-pane-loading')",
                         timeout=15000)
    pg.wait_for_timeout(150)


def open_role(b, origin, role, page="p", hash_=""):
    ctx = b.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
    ctx.add_init_script(CSP_SPY)
    pg = ctx.new_page()
    errs, asked = [], []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.errs = errs
    pg.on("request", lambda r: asked.append(r.url[len(origin):].split("?")[0]))
    pg.full_urls = []
    pg.on("request", lambda r: pg.full_urls.append(r.url[len(origin):]))
    pg.goto(f"{origin}/{page}/{role}{hash_}", wait_until="load")
    pg.wait_for_timeout(300)
    return ctx, pg, errs, asked


def shot(pg, name):
    """LG_SHOTS_DIR set (a developer's evidence run, never in the suite): the card as the reader sees it, as a PNG"""
    d = os.environ.get("LG_SHOTS_DIR")
    if d:
        pg.locator("#cardPat").screenshot(path=os.path.join(d, f"after_{name}.png"))


def drill_texts(pg):
    return pg.evaluate("() => [...document.querySelectorAll('#patDrill .op-n')].map((x) => x.textContent)")


def open_qbot(pg):
    row = pg.locator("#patTable tbody tr", has_text="qbot")
    row.locator("button.op-openbtn").click()
    settle(pg)


def tick(pg, name, check=True):
    """a tick narrows at once (no loading screen: the user, 2026-12-09), then one quiet fetch updates the counts"""
    li = pg.locator("#patDrill .op-ticks li", has_text=re.compile(rf"^{name}")).locator("input")
    li.check() if check else li.uncheck()
    pg.wait_for_timeout(60)
    flash = pg.locator("#patDrill .lg-pane-loading").count()
    pg.wait_for_function("() => !document.querySelector('#patDrill')?.textContent.includes('the counts follow in a moment')", timeout=15000)
    pg.wait_for_timeout(150)
    return flash


# intellink: the match count is gone from these pages (the user's decision); the words it was shown with
MATCH_WORDS = re.compile(r"\bthe match\b|\bMatch\b|\bmatched ·|smallest per-organisation|smallest organisation")


def no_match_text(text):
    """The match-count wordings found in a page's text (empty: none)."""
    return MATCH_WORDS.findall(text or "")


def pill_shape(pg, who):
    """intellink (the user's screenshot: "GARNET (Ghana research & education network) (AS327992) · 1" wrapped to 4 lines
    in a 999px-radius pill, an oval): one organisation chip gets that long name in a cell held to 200px, so it wraps;
    it must stay a rounded rectangle (radius well under half its height), keep its full text (nothing cut), and no two
    chips in the cell may overlap. NEGATIVE: the same chip with the old 999px radius is an oval (caught)."""
    long = "GARNET (Ghana research & education network) (AS327992) · 1"
    r = pg.evaluate("""(long) => {
      const td = document.querySelector('#patTable tbody td.op-nets'); if (!td) return null;
      td.style.width = '200px'; td.style.maxWidth = '200px';
      const p = td.querySelector('.op-net'); p.textContent = long;
      const box = (e) => e.getBoundingClientRect();
      const pills = [...td.querySelectorAll('.op-net')].map(box);
      let overlap = false;
      for (let i = 0; i < pills.length; i++) for (let j = i + 1; j < pills.length; j++) {
        const a = pills[i], b = pills[j];
        if (a.left < b.right - 0.5 && b.left < a.right - 0.5 && a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5) overlap = true;
      }
      const cs = getComputedStyle(p), h = box(p).height, rad = parseFloat(cs.borderTopLeftRadius);
      const lh = parseFloat(cs.lineHeight) || 16;
      const shape = { h, rad, lines: Math.round((h - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom)) / lh), text: p.textContent,
                      cut: p.scrollWidth > p.clientWidth + 1 || p.scrollHeight > p.clientHeight + 1, overlap,
                      inCell: box(p).right <= box(td).right + 1 };
      p.style.borderRadius = '999px';
      const old = parseFloat(getComputedStyle(p).borderTopLeftRadius); p.style.borderRadius = '';
      return { ...shape, oldOval: Math.min(old, h / 2) >= h / 2 - 0.5 };
    }""", long)
    ok(f"{who}: a long organisation name wraps inside its chip, which stays a rounded rectangle (radius under a quarter of its height)",
       bool(r) and r["lines"] >= 2 and r["rad"] <= 10 and r["rad"] < r["h"] / 4, r)
    ok(f"{who}: ...its full text kept (nothing cut), inside the cell, no chip overlapping another",
       bool(r) and r["text"] == long and not r["cut"] and r["inCell"] and not r["overlap"], r)
    ok(f"{who}: NEGATIVE: the old 999px radius makes the same wrapped chip an oval (caught)", bool(r) and r["oldOval"], r)
    d = os.environ.get("LG_SHOTS_DIR")
    if d:
        pg.locator("#patTable tbody td.op-nets").first.screenshot(path=os.path.join(d, f"after_{who}_long_org_pill.png"))
    pg.evaluate("() => { const td = document.querySelector('#patTable tbody td.op-nets'); if (td) { td.style.width = ''; td.style.maxWidth = ''; } }")


SEC_STATE = """(sel) => [...document.querySelectorAll(sel)].map((b) => ({
    label: (b.querySelector('span') || b).textContent, n: Number(((b.querySelector('b') || {}).textContent || '-1').replace(/[^0-9]/g, '')),
    disabled: b.disabled, aria: b.getAttribute('aria-disabled'), tab: b.tabIndex, pressed: b.getAttribute('aria-pressed'),
    color: getComputedStyle(b).color, bg: getComputedStyle(document.querySelector('#ptHost') || document.body).backgroundColor }))"""


def greyed_wrong(states):
    """intellink (the user: "grey them out"): the section buttons that break the rule (empty: none). A 0 section is
    disabled, aria-disabled="true" and out of the Tab order; any other section is none of those."""
    return [s for s in states if (s["n"] == 0) != (bool(s["disabled"]) and s["aria"] == "true" and s["tab"] == -1)]


def greyed_sections(pg, what):
    """The analysis window's section bar: a section with no host is greyed (its 0 still shown) and cannot be picked by a
    click, Tab or Enter; a section with hosts can. NEGATIVE: a 0 button made clickable again (as before intellink) is
    caught by the same rule."""
    st = pg.evaluate(SEC_STATE, "#ptHost button.pt-sec")
    zero = [s for s in st if s["n"] == 0]
    ok(f"window ({what}): at least one section has no host (the Across reports of a one-report pattern) and still shows its 0",
       bool(zero) and all(s["label"] for s in zero), st)
    ok(f"window ({what}): every 0 section greyed (disabled, aria-disabled, out of the Tab order), every other one not",
       not greyed_wrong(st), greyed_wrong(st) or st)
    before = pg.evaluate("() => [...document.querySelectorAll('#ptHost button.pt-sec')].map((b) => b.getAttribute('aria-pressed'))")
    # a click (dispatched, as a user's would be: a disabled button gets none) and Enter on it pick nothing
    pg.evaluate("() => { const b = [...document.querySelectorAll('#ptHost button.pt-sec')].find((x) => x.disabled); b.click(); b.dispatchEvent(new MouseEvent('click', {bubbles: true})); }")
    pg.locator("#ptHost button.pt-sec[disabled]").first.click(force=True)
    pg.wait_for_timeout(200)
    after = pg.evaluate("() => [...document.querySelectorAll('#ptHost button.pt-sec')].map((b) => b.getAttribute('aria-pressed'))")
    ok(f"window ({what}): a click on a 0 section picks nothing (the pressed section stays)", before == after and after.count("true") == 1, (before, after))
    # Tab walks the bar: focus never lands on a 0 section
    pg.locator("#ptHost button.pt-sec:not([disabled])").first.focus()
    seen = []
    for _ in range(len(st) + 2):
        seen.append(pg.evaluate("() => { const a = document.activeElement; return a && a.classList.contains('pt-sec') ? {n: (a.querySelector('b') || {}).textContent, d: a.disabled} : null; }"))
        pg.keyboard.press("Tab")
    ok(f"window ({what}): Tab never focuses a 0 section (so Enter cannot pick it)", all(not (x and x["d"]) for x in seen), seen)
    # contrast: the greyed text still readable against the window (WCAG 3:1 for a disabled control's text, measured)
    ratio = pg.evaluate("""() => {
      const b = document.querySelector('#ptHost button.pt-sec[disabled]'); if (!b) return 0;
      const rgb = (s) => (s.match(/[0-9.]+/g) || [0, 0, 0]).slice(0, 3).map(Number);
      let el = b, bg = 'rgba(0, 0, 0, 0)';
      while (el && /rgba\\(.*, 0\\)|transparent/.test(bg)) { bg = getComputedStyle(el).backgroundColor; el = el.parentElement; }
      if (/rgba\\(.*, 0\\)|transparent/.test(bg)) bg = 'rgb(255, 255, 255)';
      const L = (c) => { const v = rgb(c).map((x) => { x /= 255; return x <= .03928 ? x / 12.92 : ((x + .055) / 1.055) ** 2.4; }); return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]; };
      const a = L(getComputedStyle(b).color), c = L(bg); return (Math.max(a, c) + .05) / (Math.min(a, c) + .05);
    }""")
    ok(f"window ({what}): a greyed section's text still readable (contrast {ratio:.2f}, at least 3:1)", ratio >= 3, ratio)
    # a section with hosts can be picked
    live = pg.locator("#ptHost button.pt-sec:not([disabled])").nth(1)
    live.click()
    pg.wait_for_timeout(250)
    ok(f"window ({what}): a section with hosts is picked by a click", live.get_attribute("aria-pressed") == "true")
    pg.locator("#ptHost button.pt-sec:not([disabled])").first.click()
    pg.wait_for_timeout(250)
    bad = [dict(s, disabled=False, aria=None, tab=0) for s in zero[:1]]
    ok(f"window ({what}): NEGATIVE: a 0 section left clickable (before intellink) breaks the rule (caught)", len(greyed_wrong(bad)) == 1, bad)


def shot_page(pg, name):
    d = os.environ.get("LG_SHOTS_DIR")
    if d:
        pg.screenshot(path=os.path.join(d, f"after_{name}.png"))


def close_window(pg):
    for _ in range(3):
        if pg.locator(".ig-modal:not([hidden])").count() == 0:
            break
        pg.locator(".ig-modal .ig-close").click()
        pg.wait_for_timeout(150)


def the_window(pg, who, code, analyst, planted):
    """Open the pattern = the Intel gathered window (as 354.png): its eyebrow, the code as title, the rail grouped by the
    universal kinds with the Organisational pattern on top, the counts cards, the drill-down into an issue, no host"""
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rail .ig-rep-org", timeout=15000)
    pg.wait_for_timeout(300)
    m = pg.locator(".ig-modal")
    ok(f"{who}: Open the pattern opens the Intel gathered window, the code as its title",
       "Intel gathered" in m.locator(".ig-eyebrow").text_content() and "organisational pattern" in m.locator(".ig-eyebrow").text_content()
       and pg.text_content("#igName") == code, (m.locator(".ig-eyebrow").text_content(), pg.text_content("#igName")))
    groups = pg.evaluate("() => [...document.querySelectorAll('.ig-modal .ig-rail-g')].map((x) => x.textContent)")
    ok(f"{who}: the rail grouped by the universal kinds (Infections, Issues, CVEs, Services and reports; op1217: a report is not an issue)",
       groups and set(groups) <= set(["Infections", "Issues", "CVEs", "Services and reports"]) and "Services and reports" in groups and groups == sorted(groups, key=["Infections", "Issues", "CVEs", "Services and reports"].index)
       and "In report " not in m.locator(".ig-rail").text_content(), groups)
    ok(f"{who}: the Organisational pattern item first in the rail, selected, its breadcrumb and the LG-O chip",
       pg.locator(".ig-rail .ig-rep-btn").first.get_attribute("data-i") == "-4" and "Organisational pattern" in m.locator(".ig-path").first.text_content()
       and m.locator(".ig-pane .ig-code code").first.text_content() == code, m.locator(".ig-pane").text_content()[:200])
    cards = pg.evaluate("() => [...document.querySelectorAll('.ig-modal .ig-pane .ig-card-t b')].map((x) => x.textContent)")
    ok(f"{who}: the counts as the window's cards (Infections, Networks, Days seen)",
       "Infections" in cards and "Networks" in cards and "Days seen" in cards, cards)
    ok(f"{who}: no table and no address in the window", m.locator("table").count() == 0 and not addresses(m.inner_html())
       and not [a for a in planted if a in m.inner_html()], addresses(m.inner_html())[:3])
    # every count says what it counts (lgolink2b; lgolink3c E1: the window base is the row's 6 hosts with exactly its set): 6 hosts, 2 records
    # each, with 3 kinds (C2 domain, User agent, URL; the DNS lookup names a constituency host: left out, as in Intel gathered)
    qb = m.locator(".ig-rail .ig-rep-btn", has_text="qbot").first.locator(".ig-rep-m").text_content()
    ok(f"{who}: the rail says what it counts: \"12 records · 6 hosts in memory · 3 kinds\" (the row's 6 exact hosts)", qb == "12 records · 6 hosts in memory · 3 kinds", qb)
    shot_page(pg, f"{who}_window_pattern")
    # lgolink3 (the lead's points (a)-(c)): a services report item opens real values with Intel gathered's code, and
    # Across reports is Intel gathered's own card (combinations across reports, each with its LG-X code)
    svc = m.locator(".ig-rail .ig-rep-btn", has_text="Accessible FTP Service").first      # scan_ftp by its map title
    ok(f"{who}: a services report item in the rail has records and hosts, not \"a report\"",
       re.match(r"^\d+ records · \d+ hosts in memory · 1 kind$", svc.locator(".ig-rep-m").text_content() or "") is not None, svc.locator(".ig-rep-m").text_content())
    svc.click()
    pg.wait_for_timeout(300)
    ok(f"{who}: ...opening it shows its values and the set's LG-C code (Intel gathered's code selection)",
       m.locator(".ig-pane li.ig-v", has_text="check-scan_ftp").count() >= 1 and re.match(r"^LG-C-[0-9A-F]{8}$", m.locator(".ig-pane .ig-code code").first.text_content() or "") is not None,
       m.locator(".ig-pane").text_content()[:300])
    shot_page(pg, f"{who}_window_services_item")
    m.locator(".ig-rail .ig-rep-x").click()
    pg.wait_for_timeout(300)
    ok(f"{who}: Across reports = Intel gathered's \"Combinations across reports\" card, each pattern with devices and an LG-X code",
       "Combinations across reports" in m.locator(".ig-pane").text_content() and m.locator(".ig-pane .ig-xcombos li").count() >= 1
       and re.match(r"^LG-X-[0-9A-F]{8}$", m.locator(".ig-pane .ig-xcombos .ig-code code").first.text_content() or "") is not None,
       m.locator(".ig-pane").text_content()[:300])
    shot_page(pg, f"{who}_window_across")
    pg.locator(".ig-rail .ig-rep-org").click()
    pg.wait_for_timeout(200)
    pg.locator(".ig-modal .ig-pane .ig-card.g-net li.ig-go", has_text="qbot").first.click()
    pg.wait_for_timeout(300)
    ok(f"{who}: an issue row drills down into that issue (its values, as the window shows any name)",
       "Organisational pattern" not in m.locator(".ig-path").first.text_content() and m.locator(".ig-pane li.ig-v").count() > 0,
       m.locator(".ig-pane").text_content()[:300])
    shot_page(pg, f"{who}_window_issue")
    pg.keyboard.press("]")
    pg.wait_for_timeout(200)
    pg.locator(".ig-rail .ig-rep-org").click()
    pg.wait_for_timeout(200)
    ok(f"{who}: ] switches issue, the Organisational pattern item brings the pattern back",
       "Organisational pattern" in m.locator(".ig-path").first.text_content())


KIND_CLASS = {"Infections": "bad", "Issues": "bad", "CVEs": "warn", "Services and reports": "info"}   # settings.css:174-176; op1217: a KEV CVE "bad"


def spec_common(pg, who):
    """lgolink3, the confirmed spec for every tab: Organisations affected column; items grouped Infections, Issues,
    CVEs as the platforms' pills; ticking narrows at once with no request"""
    heads = [x.strip() for x in pg.evaluate("() => [...document.querySelectorAll('#patTable thead th')].filter((x) => !x.hidden).map((x) => x.textContent)")]
    ok(f"{who}: an Organisations affected column", "Organisations affected" in heads and "Networks" not in heads, heads)
    groups = pg.evaluate("() => [...document.querySelectorAll('#patTable tbody tr')].map((tr) => [...tr.querySelectorAll('.op-kgrp')].map((g) =>"
                         " [g.querySelector('.op-klabel').textContent, [...g.querySelectorAll('.dz-pill')].map((p) => (p.textContent.endsWith(' · KEV') ? 'KEV ' : '') + p.className)]))")
    flat = [g for row in groups for g in row]
    ok(f"{who}: items grouped Infections, Issues, CVEs, Services and reports in that order, each in its platform colour (a KEV CVE red)",
       flat and all([g[0] for g in row] == sorted([g[0] for g in row], key=list(KIND_CLASS).index) for row in groups)
       and all(all(("dz-pill bad" if c.startswith("KEV ") else f"dz-pill {KIND_CLASS[g[0]]}") in c for c in g[1]) for g in flat), groups[:2])
    n0, before = pg.locator("#patTable tbody tr").count(), len(pg.full_urls)
    box = pg.locator("#patFilter label", has_text=re.compile(r"^qbot$")).locator("input")
    ok(f"{who}: a tick filter above the table, one box per item of the tab's rows", pg.is_visible("#patFilter") and box.count() == 1)
    box.check()
    pg.wait_for_timeout(50)
    n1 = pg.locator("#patTable tbody tr").count()
    ok(f"{who}: ticking qbot narrows at once to its one row, no request, no loading screen",
       n1 == 1 and "qbot" in pg.locator("#patTable tbody tr").first.text_content() and len(pg.full_urls) == before
       and pg.locator("#cardPat .lg-pane-loading").count() == 0, (n0, n1, pg.full_urls[before:]))
    shot_page(pg, f"{who}_ticked_filter")
    pg.locator("#patFilter label", has_text=re.compile(r"^mirai$")).locator("input").check()
    ok(f"{who}: qbot AND mirai: no row carries both, the words say so", pg.locator("#patTable tbody tr.dz-empty").count() == 1
       and "No row carries every ticked item." in pg.text_content("#patTable"))
    for nm in ("mirai", "qbot"):
        pg.locator("#patFilter label", has_text=re.compile(rf"^{nm}$")).locator("input").uncheck()
    ok(f"{who}: unticked, every row back, still no request", pg.locator("#patTable tbody tr").count() == n0 and len(pg.full_urls) == before)


def cross_tab(pg, v, who, net1, net2, window=True):
    """the Cross-organisation tab (both roles): one row per exact set, ONE Match count, Organisations affected; window:
    the Intel window behind a row (researchers; an analyst's pattern opens in the analysis window, lgolink3d)"""
    pg.click('[data-pat="cross"]')
    pg.wait_for_timeout(150)
    # lgolink3c (S9, the user's "yes": any count per organisation): the made-up day's other exact sets in 2 or more
    # organisations are cross rows too; this check follows the emotet row (7 and 5)
    allx = v["cross_rows"]
    xp = [x for x in allx if "inf:emotet" in (x.get("item_keys") or [])]
    xr = pg.locator("#patTable tbody tr", has_text="emotet")
    ok(f"{who}: the Cross-organisation tab shown, its count the route's cross_rows, the emotet row (7 and 5) among them",
       pg.is_visible("#patCrossTab") and pg.text_content("#patN4") == str(len(allx)) and pg.locator("#patTable tbody tr").count() == len(allx)
       and len(xp) == 1 and xr.count() == 1, (pg.text_content("#patN4"), len(allx)))
    # lgolink3c (the coordinator: "Organisation NAMES everywhere, never a bare ASN"): every organisation pill of the
    # Cross-organisation rows is "<name> (ASn)", never a bare "ASn" (NEGATIVE: a pill that starts with "AS" and a digit)
    pills = [t.strip() for t in pg.locator("#patTable tbody td.op-nets .op-net:not(.op-other)").all_text_contents()]
    ok(f"{who}: every organisation on the Cross-organisation tab is named (\"<name> (ASn) · count\"), never a bare AS number",
       bool(pills) and all(re.match(r"^\S.* \(AS\d+\) · ", t) and not re.match(r"^AS\d", t) for t in pills), pills[:4])
    # intellink (the user: "take out the match counts its not needed organiation affected is fine"): no count column
    # on this tab, no match count anywhere on it; Organisations affected unchanged
    ok(f"{who}: no Match column on the Cross-organisation tab (its heading hidden, no count cell in a row)",
       pg.locator("#patCountH").is_hidden() and xr.first.locator("td.num").count() == 0
       and "Match" not in [x.strip() for x in pg.locator("#patTable thead th:visible").all_text_contents()],
       (pg.locator("#patTable thead th:visible").all_text_contents(), xr.first.locator("td.num").count()))
    ok(f"{who}: no match count anywhere on the card", not no_match_text(pg.text_content("#cardPat")), no_match_text(pg.text_content("#cardPat")))
    ok(f"{who}: NEGATIVE: the old wordings (\"Match\" heading, \"1 the match (shared)\", \"5 matched · send it on\", \"the match is 5\") are caught",
       all(no_match_text(s) for s in ("Match", "1 the match (shared)", "5 matched · send it on as one finding", "7 hosts carrying exactly the set · the match is 5")))
    t = xr.first.text_content()
    ok(f"{who}: Organisations affected, each with its own count", f"{net1} · 7" in t and f"{net2} · 5" in t, t[:300])
    pill_shape(pg, who)
    shot_page(pg, f"{who}_cross")
    if not window:
        return
    xr.first.locator("button.op-openbtn").click()
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rep-org", timeout=15000)
    m = pg.locator(".ig-modal")
    pg.wait_for_timeout(300)
    ok(f"{who}: a Cross row opens the window on its OWN code (LG-XO), \"2 organisations matched\" in its header and no match count",
       pg.text_content("#igName") == xp[0]["xo_code"] and re.match(r"^LG-XO-[0-9A-F]{8}$", xp[0]["xo_code"])
       and "2 organisations matched" in pg.text_content("#igMeta") and not no_match_text(pg.text_content("#igMeta")), (pg.text_content("#igName"), pg.text_content("#igMeta")))
    orgs = pg.evaluate("() => [...document.querySelectorAll('.ig-modal .ig-rail .ig-rep-orgx')].map((x) => x.textContent)")
    ok(f"{who}: the rail: the whole pattern first (\"Cross-organisation pattern\", its organisations, no match), then one item per organisation with its own count",
       "Cross-organisation pattern" in m.locator(".ig-rail .ig-rep-org").text_content() and "2 organisations" in m.locator(".ig-rail .ig-rep-org").text_content()
       and len(orgs) == 2 and f"{net1}" in orgs[0] and "7 hosts" in orgs[0] and "5 hosts" in orgs[1], (m.locator(".ig-rail .ig-rep-org").text_content(), orgs))
    ok(f"{who}: the whole pattern: an Organisations affected card (each organisation's count), \"matched in 2 organisations\", no match count",
       "Organisations affected" in m.locator(".ig-pane").text_content() and "matched in 2 organisations" in m.locator(".ig-path").first.text_content()
       and not no_match_text(m.text_content()), no_match_text(m.text_content()) or m.locator(".ig-path").first.text_content())
    # lgolink3c (the lead: "Every figure in the window must equal the hosts behind it"): the window's host base is every
    # matched organisation's exact hosts (7 + 5 = 12); the Days seen figure and each infection's figure are that base,
    # never the Match (5, the smallest per-organisation count) (NEGATIVE)
    cards = pg.evaluate("""() => Object.fromEntries([...document.querySelectorAll('.ig-modal .ig-pane article.ig-card')].map((c) =>
        [(c.querySelector('.ig-card-t b') || {}).textContent, [...c.querySelectorAll('.ig-f-rec b')].map((b) => Number(b.textContent.replace(/[^0-9]/g, '')))]))""")
    base = sum(cards.get("Organisations affected") or [])
    ok(f"{who}: the Cross window's per-day figure (Days seen) = each issue's figure = the organisations' exact hosts summed (12), not the Match (5)",
       base == 12 and cards.get("Days seen") == [base]
       and [v for g_ in ("Infections", "Issues", "CVEs", "Services and reports") for v in cards.get(g_) or []] != []
       and all(v == base for g_ in ("Infections", "Issues", "CVEs", "Services and reports") for v in cards.get(g_) or [])
       and 5 not in (cards.get("Days seen") or []), cards)
    shot_page(pg, f"{who}_cross_window")
    m.locator(".ig-rail .ig-rep-orgx").nth(1).click()
    pg.wait_for_timeout(250)
    ok(f"{who}: an organisation item shows that organisation's part (its own count, no match)",
       net2 in m.locator(".ig-path").first.text_content() and "5 hosts carrying exactly the set" in m.locator(".ig-path").first.text_content()
       and not no_match_text(m.locator(".ig-path").first.text_content()), m.locator(".ig-path").first.text_content())
    shot_page(pg, f"{who}_cross_window_organisation")
    pg.locator(".ig-rail .ig-rep-org").click()
    pg.wait_for_timeout(200)
    close_window(pg)


def side_by_side(pg, who):
    """the lead (2026-12-09): one pattern item and the same name in the normal Intel gathered, side by side, same role:
    the same cards, the same values and the same LG-C code (every qbot host of the latest day is in the pattern)"""
    m = pg.locator(".ig-modal")
    ok(f"{who}: the organisational window's header: its LG-O code, the organisation's name, hosts, days seen",
       re.match(r"^LG-O-", pg.text_content("#igName")) and re.search(r"\(AS\d+\)", pg.text_content("#igMeta"))
       and " hosts" in pg.text_content("#igMeta") and re.search(r"\d+ days? seen", pg.text_content("#igMeta")), pg.text_content("#igMeta"))
    m.locator(".ig-rail .ig-rep-btn", has_text="qbot").first.click()
    pg.wait_for_timeout(300)
    read = "() => ({cards: [...document.querySelectorAll('.ig-modal .ig-pane .ig-card-t b')].map((x) => x.textContent),"\
           " vals: [...document.querySelectorAll('.ig-modal .ig-pane li.ig-v')].map((x) => x.textContent.replace(/\\s+/g, ' ').trim()),"\
           " code: (document.querySelector('.ig-modal .ig-pane .ig-code code') || {}).textContent || ''})"
    a = pg.evaluate(read)
    shot_page(pg, f"{who}_side_pattern_qbot")
    close_window(pg)
    pg.evaluate("window.LGIntel.open('qbot', 'infections')")
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rail .ig-rep-btn", timeout=15000)
    pg.wait_for_timeout(400)
    b_ = pg.evaluate(read)
    shot_page(pg, f"{who}_side_intel_qbot")
    ok(f"{who}: side by side, the pattern's qbot and Intel gathered's qbot: the same cards and the same LG-C code",
       a["cards"] == b_["cards"] and a["code"] == b_["code"] and a["code"].startswith("LG-C-"), (a, b_))
    # lgolink3b (the lead: not a new masking decision; the window shows exactly what Intel gathered gives the role)
    # lgolink3c E1: the pattern's base is its 6 exact-set hosts, Intel gathered's every qbot host (14): the same values,
    # the pattern's counts its own hosts'
    nm = lambda vs: [re.sub(r"[\d%]+$", "", v) for v in vs]  # noqa: E731
    ok(f"{who}: ...and the SAME values in the same order (the C2 domain as reported in both); counted on the pattern's own hosts",
       nm(a["vals"]) == nm(b_["vals"]) and any(v.startswith("c2.qbot.example") for v in a["vals"]), (a["vals"], b_["vals"]))
    if who != "analyst":
        both = " ".join(a["vals"] + b_["vals"])
        ok(f"{who}: a constituency host name and an address in a URL stay masked, the same in both windows",
           "constit-check" not in both and "198.51.100.77" not in both and len(a["vals"]) >= 3, both)
    close_window(pg)


def asks_csv(pg, who):
    """lgolink3b: the asks tab's CSV on the research / TI analyst page, through the role's own route
    (/api/intel/patterns/asks?download=1), never /api/mgmt/asks."""
    with pg.expect_download() as dl:
        pg.click("#patDownload")
    path = dl.value.path()
    body = open(path, encoding="utf-8").read() if path else ""
    ok(f"{who}: the asks tab's CSV (Kind column), through /api/intel/patterns/asks, no address",
       body.startswith("\"Kind\",\"Seen together\"") and not addresses(body)
       and any("/api/intel/patterns/asks" in u and "download=1" in u for u in pg.full_urls)
       and not any("/api/mgmt/asks" in u for u in pg.full_urls), (body[:120], pg.full_urls[-3:]))


def common(pg, errs, asked, role):
    ok(f"{role}: no script error", not errs, errs)
    ok(f"{role}: no policy violation", not pg.evaluate("window.__csp"), pg.evaluate("window.__csp"))
    bad = sorted({u for u in asked if not ALLOWED.match(u)})
    ok(f"{role}: asks only the card's routes", not bad, bad)


def role_page(b, origin, role, path):
    """a page served under the role's cookie set before the first request (the real /unusual sets no cookie itself)"""
    ctx = b.new_context(viewport={"width": 1280, "height": 900})
    ctx.add_init_script(CSP_SPY)
    ctx.add_cookies([{"name": "role", "value": role, "url": origin}])
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.full_urls = []
    pg.on("request", lambda r: pg.full_urls.append(r.url[len(origin):]))
    pg.goto(f"{origin}{path}", wait_until="load")
    pg.wait_for_timeout(800)
    return ctx, pg, errs


PATTERN_ROUTES = re.compile(r"^/api/intel(/|$|\?)|^/static/js/(org-patterns|intel|pattern-table|pattern-acode|people-pick)\.js")


def live_findings(b, origin, planted):
    """lgolink3d, the lead's findings on live (2026-12-10) and the user's: Across reports at 2 + 2 hosts filled; one slow
    item never holds the window; the Cross tab sorted infection, issues, CVEs; a code searched on the Cross tab; the
    "being worked out" answer (202) shown, then the table"""
    print("\n== the live findings (researcher)")
    ctx, pg, errs, asked = open_role(b, origin, "researcher")
    pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
    settle(pg)
    api = ctx.request.get(f"{origin}/api/intel/patterns").json()
    xs = api["view"]["cross_rows"]
    pg.click('[data-pat="cross"]')
    pg.wait_for_timeout(200)
    # the user: "cross organisation should sort by infection,issues cve first"
    # op1217 (the user: "cves that are kev should show and should come first"): a KEV CVE, an infection, an issue,
    # other CVEs, then services reports only (the user: reports last)
    kev = set(api.get("kev") or [])
    ks = lambda x: [str(k) for k in x.get("item_keys") or []]  # noqa: E731
    grp = lambda x: (0 if any(k.startswith("cve:") and k[4:] in kev for k in ks(x)) else 1 if any(k.startswith("inf:") for k in ks(x))  # noqa: E731
                     else 2 if x.get("issues") else 3 if any(k.startswith("cve:") for k in ks(x)) else 4)   # the user: reports last
    # intellink (the Match count gone, the user: "take out the match counts its not needed"): inside each group the
    # sets in the most organisations first, then the most hosts in them together (a researcher has no trend rank)
    nets_of = lambda x: [o for o in x.get("organisations_affected") or [] if not o.get("other")]  # noqa: E731
    want = [x["xo_code"] for x in sorted(xs, key=lambda x: (grp(x), -len(nets_of(x)), -sum(int(o.get("hosts") or 0) for o in nets_of(x)), x.get("code") or ""))]
    shown = [t.strip() for t in pg.locator("#patTable tbody tr button.op-codelink").all_text_contents()]
    groups = [grp(next(x for x in xs if x["xo_code"] == c)) for c in shown]
    ok("Cross tab: the rows in groups, a KEV CVE first, then an infection, then issues, then CVEs only (each group by its organisations, then their hosts)",
       shown == want and groups == sorted(groups) and len(set(groups)) >= 3 and groups[-1] == 4 and groups[0] == 0, (shown, want, groups))
    today = [x["xo_code"] for x in sorted(xs, key=lambda x: -int(x.get("match") or 0))]
    tg = [grp(next(x for x in xs if x["xo_code"] == c)) for c in today]
    ok("NEGATIVE: today's order (by match alone) is caught by the group rule on this data", tg != sorted(tg), tg)
    # the lead: "441D1A76" on the Cross tab found nothing; a part of the LG-XO code, with and without its prefix
    z = next(x for x in xs if "inf:zloader" in (x.get("item_keys") or []))
    for q in (z["xo_code"][-8:], z["xo_code"][-5:].lower(), z["xo_code"]):
        pg.fill("#patSearch", q)
        pg.wait_for_timeout(150)
        rows = pg.locator("#patTable tbody tr", has_text=z["xo_code"]).count()
        ok(f"Cross tab: searching {q!r} finds the row {z['xo_code']}", rows == 1, pg.text_content("#patTable")[:200])
    pg.fill("#patSearch", "")
    pg.wait_for_timeout(150)
    # the user: LG-XO-4F44499F, 2 organisations of 2 hosts: "3 exact patterns", then "No exact pattern to show"
    pg.locator("#patTable tbody tr", has_text=z["xo_code"]).locator("button.op-openbtn").click()
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rep-x", timeout=15000)
    pg.wait_for_timeout(500)
    m = pg.locator(".ig-modal")
    meta = m.locator(".ig-rep-x .ig-rep-m").text_content()
    m.locator(".ig-rep-x").click()
    pg.wait_for_timeout(400)
    pane = m.locator(".ig-pane").text_content()
    n = int((re.search(r"(\d+) combination", meta) or [0, 0])[1])
    figures = lambda sel: [int(t.replace(",", "")) for t in m.locator(f".ig-pane {sel}").all_text_contents()]   # noqa: E731
    xrows, xend = figures(".ig-xcombos .ig-xc > li .ig-xc-num b"), figures(".ig-xcombos .ig-sets > li .ig-mbar b")
    ok("Across reports at 2 + 2 hosts: every combination it counts has its row (8 at most), and the rows add up to the total of 4 devices",
       n >= 1 and len(xrows) == min(n, 8) and min(xrows) >= 1 and xend[-1:] == [4] and sum(xrows) + sum(xend[:-1]) == 4
       and "4 devices" in meta, (meta, xrows, xend, pane[:400]))
    srows, sets = figures(".ig-combos .ig-sets > li .ig-mbar b"), m.locator(".ig-pane .ig-combos .ig-sets > li.multi").count()
    ok("Across reports at 2 + 2 hosts: the sets of reports are shown, and their rows add up to the total of 4 devices",
       sets >= 1 and srows[-1:] == [4] and sum(srows[:-1]) == 4, (sets, srows, pane[:400]))
    ok("Across reports at 2 + 2 hosts: no address, no planted value", not addresses(m.inner_html()) and not [a for a in planted if a in m.inner_html()])
    # lgolink3d (the lead read the shot: raw "scan_http" / "scan_ssl" chips and ISSUES list; "Infections 1: qbot 4"
    # beside a zloader set): every report shows its readable title, and the combination carries the set's infection
    txt = m.text_content()
    ok("Across reports at 2 + 2 hosts: the chips and the ISSUES list read \"Accessible HTTP\" and \"Accessible SSL\"",
       "Accessible HTTP" in txt and "Accessible SSL" in txt, txt[:400])
    raw = raw_report_ids(txt)
    ok("Across reports at 2 + 2 hosts: no raw report id anywhere in the window (every report the map titles shows its title)", not raw, raw)
    ok("NEGATIVE: the raw-id guard flags the old stub's chips", raw_report_ids(txt + " Same in both reports scan_http scan_ssl") == ["scan_http", "scan_ssl"])
    ok("Across reports at 2 + 2 hosts: the combination carries the set's infection (zloader), no other",
       re.search(r"Infections?\s*1\s*:?\s*zloader\s*4", pane) is not None and "qbot" not in pane, pane[:400])
    ok("NEGATIVE: the infection guard flags the old stub's line (\"Infections 1 qbot 4\")",
       re.search(r"Infections?\s*1\s*:?\s*zloader\s*4", "Infections 1qbot4") is None)
    shot_page(pg, "researcher_cross_2plus2_across_reports")
    close_window(pg)
    # intellink (the user: "grey them out"; live's LG-AB-28EEB1062D: every item in one report, Across reports 0): the
    # same window with the route's Across answer at 0 devices: the entry still shows its 0, greyed, and cannot be
    # picked by a click, Tab, Enter or the [ ] keys; the 4-device entry above was picked by a click (the non-zero side)
    def zero_across(route):
        r = route.fetch()
        j = r.json()
        if isinstance(j.get("across"), dict):
            j["across"].update(multi_devices=0, cross_combos_total=0)
        route.fulfill(response=r, json=j)
    pg.route(re.compile(r"/api/intel/patterns/LG-XO-[0-9A-F]{8}/across"), zero_across)
    pg.locator("#patTable tbody tr", has_text=z["xo_code"]).locator("button.op-openbtn").click()
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rep-x", timeout=15000)
    pg.wait_for_timeout(500)
    x = pg.evaluate("""() => { const b = document.querySelector('.ig-modal .ig-rep-x'); return { text: b.textContent, disabled: b.disabled,
        aria: b.getAttribute('aria-disabled'), tab: b.tabIndex, none: b.classList.contains('ig-rep-none'), sel: b.getAttribute('aria-selected') }; }""")
    ok("Intel window rail: an Across reports entry with 0 devices still shows its 0, greyed (disabled, aria-disabled, out of the Tab order)",
       ("0 devices" in x["text"] or "in one report only" in x["text"]) and x["disabled"] and x["aria"] == "true" and x["tab"] == -1 and x["none"], x)
    pg.evaluate("() => document.querySelector('.ig-modal .ig-rep-x').click()")
    m.locator(".ig-rep-x").click(force=True)
    for k in ("[", "[", "["):
        pg.keyboard.press(k)
    pg.wait_for_timeout(300)
    # the pattern's own entry, selected when the window opened, is still the one selected and the pane is still its own
    picked = m.locator('.ig-rep-btn[aria-selected="true"]').evaluate_all("(bs) => bs.map((b) => b.dataset.i)")
    drawn = m.locator(".ig-pane .ig-xcombos").count()
    ok("Intel window rail: a click and the [ key never select the 0 entry, and its view is not drawn", picked == ["-4"] and drawn == 0
       and m.locator(".ig-pane").text_content().strip() != "", (picked, drawn))
    ok("Intel window rail: NEGATIVE: the 4-device entry of the same window was enabled and picked (the rule only greys a 0)",
       "4 devices" in meta and n >= 1, meta)
    pg.unroute(re.compile(r"/api/intel/patterns/LG-XO-[0-9A-F]{8}/across"))
    shot_page(pg, "researcher_cross_across_zero_greyed")
    close_window(pg)
    # one slow item: the other items are drawn at once, the slow one says so on its own line, then fills in
    item = next(k for k in z["item_keys"] if k.startswith("rep:"))
    ctx.request.get(f"{origin}/check/slow?item={item}&secs=6")
    pg.locator("#patTable tbody tr", has_text=z["xo_code"]).locator("button.op-openbtn").click()
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rail .ig-rep-org", timeout=4000)
    pg.wait_for_timeout(1200)
    rail = m.locator(".ig-rail").text_content()
    ok("one slow item: the window is drawn within seconds, the other items with their records, the slow one \"being gathered…\"",
       "being gathered…" in rail and re.search(r"\d+ records? · ", rail) is not None, rail[:400])
    shot_page(pg, "researcher_window_one_slow_item")
    pg.wait_for_function("() => !document.querySelector('.ig-modal .ig-rail').textContent.includes('being gathered')", timeout=15000)
    ok("one slow item: it fills in when it arrives, the window kept open, no script error", m.is_visible() and not errs, errs[:2])
    ctx.request.get(f"{origin}/check/slow?item=&secs=0")
    close_window(pg)
    ctx.close()
    # svcwarm4's contract: 202 "being worked out" for a poller, then the answer
    ctx, pg, errs, asked = open_role(b, origin, "researcher", page="p")
    ctx.request.get(f"{origin}/check/poll202?n=2")
    pg.reload()
    pg.wait_for_function("() => (document.querySelector('#patStatus') || {}).textContent?.includes('being worked out')", timeout=8000)
    ok("202 working: the card says the patterns are being worked out", "being worked out" in pg.text_content("#patStatus"))
    pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
    seen = ctx.request.get(f"{origin}/check/poll202/seen").json()
    ok("202 working, then the table: asked with X-LG-Poll: 1, asked again, drawn, no script error (being_worked.py itself answers)",
       seen["n"] == 0 and seen["seen"] == ["1", "1"] and pg.locator("#patTable tbody tr").count() >= 2 and not errs, (seen, errs[:2]))
    # the real answer, read directly: 202 + Retry-After 3 + the JSON for a poller; 503 with the same JSON without the header
    # (this driver runs without Flask: the constant is read from being_worked.py itself)
    RETRY_AFTER = int(re.search(r"^RETRY_AFTER = (\d+)", open(os.path.join(PLAT, "being_worked.py"), encoding="utf-8").read(), re.M).group(1))
    ctx.request.get(f"{origin}/check/poll202?n=1")
    r1 = ctx.request.get(f"{origin}/api/intel/patterns", headers={"X-LG-Poll": "1"})
    j1 = r1.json() if r1.status == 202 else {}
    ok("being_worked.py's own answer to a poller: 202, Retry-After as RETRY_AFTER, {working, what, retry_after}",
       r1.status == 202 and r1.headers.get("retry-after") == str(RETRY_AFTER) and j1.get("working") is True and j1.get("retry_after") == RETRY_AFTER,
       (r1.status, r1.headers.get("retry-after"), j1))
    ctx.request.get(f"{origin}/check/poll202?n=1")
    r2 = ctx.request.get(f"{origin}/api/intel/patterns")
    ok("NEGATIVE: without X-LG-Poll the same state answers 503 (never a 202 the page did not ask for)",
       r2.status == 503 and (r2.json() or {}).get("working") is True, r2.status)
    ctx.request.get(f"{origin}/check/poll202?n=0")
    ctx.close()


def old_template(b, origin):
    """lgolink3d (the lead, 2026-12-10): the new org-patterns.js with an older card template (no #patN2Words) still draws
    its table with no script error; NEGATIVE: the same script with the guards taken out throws and draws nothing"""
    print("\n== the new script with an older card template")
    src = open(os.path.join(PLAT, "static", "js", "org-patterns.js"), encoding="utf-8").read()
    raw = [ln for ln in src.splitlines() if re.search(r'\$\("', ln)]
    ok("static: org-patterns.js reads every element it writes through $g (a stand-in when the page lacks it); $ only "
       "where it asks whether an element is there", len(raw) == 3 and all(re.search(r'const (card|box|bar) = \$\("', ln) for ln in raw), raw)
    for path, guarded in (("/old/researcher", True), ("/oldneg/researcher", False)):
        ctx, pg, errs = role_page(b, origin, "researcher", path)
        try:
            pg.wait_for_selector("#patTable tbody tr", timeout=6000 if guarded else 3000)
        except Exception:  # noqa: BLE001
            pass
        pg.wait_for_timeout(300)
        rows = pg.locator("#patTable tbody tr").count()
        if guarded:
            ok("older template: the table draws (its rows), no script error, the missing element never asked for",
               rows >= 2 and not errs and pg.locator("#patN2Words").count() == 0, (rows, errs))
        else:
            ok("NEGATIVE older template, guards taken out: the script throws (TypeError on textContent) and the table stays empty",
               rows == 0 and any("textContent" in e for e in errs), (rows, errs[:2]))
        ctx.close()


def unusual_analyst(b, origin, planted):
    """(a) lgolink3d, the user's decision (relayed by the lead, 2026-12-10): "on Unusual activity the ANALYST sees ONLY
    the suggestions, with Show the devices / Confirm / Dismiss. NO analysis window and NO Patterns section for analysts
    on /unusual." The REAL templates/unusual.html through the REAL unusual.py route"""
    print("\n== analyst, Unusual activity (the real page): the suggestions only")
    ctx, pg, errs = role_page(b, origin, "analyst", "/unusual")
    pg.wait_for_function("() => document.body.textContent.includes('64500')", timeout=15000)
    pg.wait_for_timeout(400)
    html = pg.content()
    ok("analyst /unusual: the suggestions are shown (the made-up suggestion, network 64500)", "64500" in pg.text_content("body"))
    ok("analyst /unusual: NEGATIVE no Patterns section (#cardPat absent from the page)", pg.locator("#cardPat").count() == 0
       and "Organisational patterns" not in pg.text_content("body"), pg.locator("#cardPat").count())
    ok("analyst /unusual: NEGATIVE no analysis window, no Intel window, no Make analyst code (their scripts not loaded)",
       pg.locator("#ptWin").count() == 0 and pg.locator(".ig-modal").count() == 0 and pg.locator(".ac-modal").count() == 0
       and not pg.evaluate("() => !!(window.LGPatternTable || window.LGIntel)"), pg.evaluate("() => Object.keys(window).filter((k) => /^LG/.test(k))"))
    asked = [u for u in pg.full_urls if PATTERN_ROUTES.match(u)]
    ok("analyst /unusual: NEGATIVE no pattern route data asked (no /api/intel..., no pattern script)", not asked, asked)
    j = ctx.request.get(f"{origin}/api/unusual").json()
    ok("analyst /unusual: the page's own data carries no pattern (no patterns key, no LG-O / LG-XO / A- code)",
       not [k for k in j if "pattern" in k] and not re.search(r"\b(LG-O|LG-XO|A)-[0-9A-F]{6,}", json.dumps(j)), list(j)[:12])
    ok("analyst /unusual: no address of the patterns' day files on the page", not [a for a in planted if a in html])
    ok("analyst /unusual: no script error, no policy violation", not errs and not pg.evaluate("window.__csp"), (errs, pg.evaluate("window.__csp")))
    shot_page(pg, "unusual_analyst_suggestions_only")
    ctx.close()
    # the positive control: the same page as an administrator keeps the Patterns section ("admins are unchanged")
    ctx, pg, errs = role_page(b, origin, "admin", "/unusual")
    pg.wait_for_selector("#cardPat", state="attached", timeout=15000)
    ok("admin /unusual: the Patterns section and its scripts are still there (admins unchanged)",
       pg.locator("#cardPat").count() == 1 and pg.evaluate("() => !!window.LGPatternTable") and any(PATTERN_ROUTES.match(u) for u in pg.full_urls))
    ctx.close()


def analysis_window_analyst(b, origin, planted):
    """(b) what 3c gave analysts on /unusual works in the analysis window (pattern-table.js; the map's All events,
    Services, Intelligence): Make analyst code per organisation, the Networks drill to hosts, a Cross-organisation
    pattern's organisation code"""
    print("\n== analyst, the analysis window: the same actions")
    ctx, pg, errs = role_page(b, origin, "analyst", "/w/analyst")
    api = ctx.request.get(f"{origin}/api/intel/patterns").json()["result"]
    qcode = next(x["code"] for x in api["patterns"] if "inf:qbot" in x["items"])
    xp = next(x for x in api["cross_rows"] if "inf:emotet" in (x.get("item_keys") or []))
    xorgs = [str(o["asn"]) for o in xp["organisations_affected"] if not o.get("other")]

    def posted():
        return ctx.request.get(f"{origin}/api/check/posted").json()["posted"]
    picks = []

    def make_code(title):
        pg.wait_for_selector("#ptHost .pt-acode button", timeout=8000)
        pg.locator("#ptHost .pt-acode button").click()
        pg.wait_for_selector(".ac-modal:not([hidden])", timeout=5000)
        sel = pg.text_content(".ac-modal .ac-sel")
        # the researcher picker as the pages draw it (lg-select.js, select_enhancer): its button, its list, a pick
        pg.wait_for_function("() => [...document.querySelectorAll('.ac-modal select.pp-sel option')].some((o) => o.value === 'res1')", timeout=8000)
        pg.locator(".ac-modal .lgs-pp-sel .lgs-btn").click()
        pg.wait_for_selector(".lgs-pop .lgs-opt[data-value='res1']", timeout=5000)
        picks.append(pg.locator(".lgs-pop .lgs-opt").count())
        shot_page(pg, f"researcher_picker_{len(picks)}")
        pg.locator(".lgs-pop .lgs-opt[data-value='res1']").click()
        picks.append(pg.eval_on_selector(".ac-modal select.pp-sel", "(s) => s.value"))
        pg.locator(".ac-modal input.ac-in").first.fill(title)
        n = len(posted())
        pg.locator(".ac-modal .ac-go").click()
        pg.wait_for_function("() => document.querySelector('.ac-modal .ac-code')", timeout=8000)
        pg.locator(".ac-modal").press("Escape")
        pg.wait_for_timeout(150)
        got = posted()
        return sel, (got[-1] if len(got) == n + 1 else {})

    def open_code(code):
        # mounted, as the map's All events and the Services / Intelligence tiles open it (their drill panel)
        pg.evaluate("(c) => window.LGPatternTable.open(c, {into: document.getElementById('ptHost')})", code)
        pg.wait_for_selector("#ptHost .pt-secbar", timeout=15000)
        pg.wait_for_timeout(200)

    def org_buttons():
        return pg.locator("#ptHost .pt-secgrp", has_text="Organisations").locator("button.pt-sec")

    open_code(qcode)
    greyed_sections(pg, "LG-O")
    ob = org_buttons()
    ok("window (LG-O): the Organisations group lists the pattern's organisation (64504)", ob.count() == 1 and "64504" in ob.first.text_content(),
       [ob.nth(i).text_content() for i in range(ob.count())])
    ob.first.click()
    pg.wait_for_timeout(200)
    rows = pg.locator("#ptHost table.drill-table tbody tr")
    texts = [rows.nth(i).text_content() for i in range(rows.count())]
    ok("window: the Networks drill to hosts: the organisation's section shows its hosts, with their addresses (analyst)",
       rows.count() >= 1 and all(addresses(t) for t in texts) and "Hosts in" in pg.text_content("#ptHost .i-drill h3"), (rows.count(), texts[:1]))
    sel, sent = make_code("The qbot pattern, one organisation")
    ok("window: Make analyst code per organisation: the form names the section, the code holds exactly it (org:64504), no address posted",
       "64504" in sel and sent.get("pattern") == qcode and sent.get("section") == "org:64504" and not addresses(json.dumps(sent)), (sel, sent))
    shot_page(pg, "analysis_window_org_code")
    open_code(xp["xo_code"])
    ob = org_buttons()
    ok("window (LG-XO): every matched organisation is a section button", ob.count() == len(xorgs) >= 2
       and all(any(a in ob.nth(i).text_content() for i in range(ob.count())) for a in xorgs), ([ob.nth(i).text_content() for i in range(ob.count())], xorgs))
    ob.first.click()
    pg.wait_for_timeout(200)
    a0 = next(a for a in xorgs if a in ob.first.text_content())
    sel, sent = make_code("The emotet cross-organisation pattern, one organisation")
    ok("window: the Cross-organisation item code: Make analyst code on one organisation of an LG-XO (its section)",
       sent.get("pattern") == xp["xo_code"] and sent.get("section") == f"org:{a0}" and not addresses(json.dumps(sent)), (sel, sent))
    shot_page(pg, "analysis_window_cross_org_code")
    ok("the researcher picker is the Looking Glass drop-down (select_enhancer): its list opened, the researcher picked",
       picks[1::2] == ["res1", "res1"] and all(x >= 1 for x in picks[0::2]), picks)
    ok("analysis window: no script error, no policy violation", not errs and not pg.evaluate("window.__csp"), (errs, pg.evaluate("window.__csp")))
    ctx.close()


def issues_kev(b, origin):
    """op1217 (the user: "split it properly", "Keep the codes"; "cves that are kev should show and should come first"):
    on the Cross tab, for a researcher and an analyst: the issues-only set's row lists its issue under Issues with its
    host count (exact on this tab), its reports under Services and reports; mirai's CVE is marked KEV, red, and its rows
    come first; the filter offers the issue and ticking it narrows to its row; the answer holds no issues_of."""
    for role in ("researcher", "analyst"):
        print(f"\n== issues and KEV ({role})")
        ctx, pg, errs, asked = open_role(b, origin, role, hash_="#cross")
        pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
        settle(pg)
        api = ctx.request.get(f"{origin}/api/intel/patterns").json()
        res = api.get("result") or api.get("view") or {}
        ok(f"{role}: the answer names the KEV CVEs of its rows, and holds no issues_of or items_of",
           api.get("kev") == ["CVE-2023-1389"] and "issues_of" not in json.dumps(api) and "items_of" not in json.dumps(api), api.get("kev"))
        pop = next((x for x in res.get("cross_rows") or [] if "rep:scan_pop" in (x.get("item_keys") or [])), {})
        ok(f"{role}: the issues-only row's issues: Exposed admin panel on 6 hosts (exact), its codes as before",
           pop.get("issues") == [{"name": "Exposed admin panel", "hosts": 6}]
           and pop.get("item_keys") == ["rep:scan_imap", "rep:scan_pop"], pop.get("issues"))
        pg.click('[data-pat="cross"]')
        pg.wait_for_timeout(200)
        row = pg.locator("#patTable tbody tr", has_text="Exposed admin panel")
        grp = [g.strip() for g in row.locator(".op-klabel").all_text_contents()] if row.count() == 1 else []
        ok(f"{role}: its row shows Issues (the issue with its count), then Services and reports",
           grp == ["Issues", "Services and reports"] and "Exposed admin panel · 6" in row.text_content(), grp)
        kev = pg.locator("#patTable tbody tr .dz-pill", has_text="CVE-2023-1389 · KEV")
        ok(f"{role}: mirai's CVE marked KEV, red, on the first row", kev.count() >= 1
           and "bad" in (kev.first.get_attribute("class") or "")
           and "CVE-2023-1389 · KEV" in pg.locator("#patTable tbody tr").first.text_content())
        maybe = pg.locator("#patTable tbody tr", has_text="Possible CVE-2026-73570")
        mtext = maybe.first.text_content() if maybe.count() else ""
        ok(f"{role}: a possible-cve row: the CVE under CVEs tagged \"possible\" (not KEV) and \"Possible CVE-…\" under Issues",
           maybe.count() == 1 and "CVE-2026-73570 · possible" in mtext and "CVE-2026-73570 · KEV" not in mtext
           and [g.strip() for g in maybe.locator(".op-klabel").all_text_contents()] == ["Issues", "CVEs", "Services and reports"], mtext)
        pk = pg.locator("#patTable tbody tr", has_text="Possible CVE-2023-1389")
        ptext = pk.first.text_content() if pk.count() else ""
        rows_ = pg.locator("#patTable tbody tr")
        kev_rows = [i for i in range(rows_.count()) if " · KEV" in (rows_.nth(i).text_content() or "")]
        pk_at = next((i for i in range(rows_.count()) if "Possible CVE-2023-1389" in (rows_.nth(i).text_content() or "")), -1)
        ok(f"{role}: a possible CVE in the KEV list: the chip says both (\"· KEV · possible\"), never KEV alone, and the row "
           "sorts with the KEV rows (the user: \"Yes, KEV first\")",
           pk.count() == 1 and "CVE-2023-1389 · KEV · possible" in ptext and pk_at in kev_rows and kev_rows == list(range(len(kev_rows))),
           (ptext, pk_at, kev_rows))
        n0 = pg.locator("#patTable tbody tr").count()
        box = pg.locator("#patFilter label", has_text=re.compile(r"^Exposed admin panel$")).locator("input")
        ok(f"{role}: the filter offers the issue under Issues", box.count() == 1)
        if box.count() == 1:
            box.check()
            pg.wait_for_timeout(50)
            ok(f"{role}: ticking it narrows to its one row", pg.locator("#patTable tbody tr").count() == 1 < n0
               and "Exposed admin panel" in pg.locator("#patTable tbody tr").first.text_content())
            box.uncheck()
        ok(f"{role}: no address in the page", not addresses(pg.content()) or role == "analyst")
        common(pg, errs, asked, role)
        ctx.close()


def run(p, origin, planted):
    b = p.chromium.launch()

    print("\n== researcher")
    ctx, pg, errs, asked = open_role(b, origin, "researcher")
    pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
    settle(pg)
    api = ctx.request.get(f"{origin}/api/intel/patterns").json()
    # lgolink3 (the confirmed spec): the Organisational tab is the route's org_rows, one row per organisation
    want = len((api.get("view") or {}).get("org_rows") or [])
    ok("the card shows, its count is the route's org_rows (one per organisation)", pg.text_content("#patN1") == str(want) and want >= 2
       and pg.locator("#patTable tbody tr").count() == want, (pg.text_content("#patN1"), want))
    spec_common(pg, "researcher")
    shot_page(pg, "researcher_organisational")
    html = pg.content()
    ok("no address anywhere in the page", not [a for a in planted if a in html] and not addresses(html), addresses(html)[:3])
    pg.wait_for_function("() => document.querySelector('#patTable').textContent.includes('(AS64501)')", timeout=8000)
    ok("network names as \"Name (AS number)\" from the registry", "Alpha Telecom (AS64501)" in pg.text_content("#patTable"), pg.text_content("#patTable")[:300])
    # lgolink (the user, 2026-12-09): the title alone in the table, without "In report " (the column says it)
    ok("report names as their titles, without \"In report \"", "Accessible Telnet Service" in pg.text_content("#patTable")
       and "In report " not in pg.text_content("#patTable"))
    # lgolink3c: the Organisational tab keeps its floor (the Cross-organisation and Abnormal tabs are exact, the lift)
    ok("Organisational tab: a network under 5 is never named (AS64503: 3 hosts)", "AS64503" not in pg.text_content("#patTable"))
    ok("Days seen is an analysts' column", pg.is_hidden("#patDaysH"))
    qcode = next(x["code"] for x in api["view"]["patterns"] if "qbot" in x["items"])
    ok("no Hosts button for a researcher (analysts' host view only)", pg.locator("button.op-hostsbtn").count() == 0)
    open_qbot(pg)
    the_window(pg, "researcher", qcode, analyst=False, planted=planted)
    close_window(pg)
    cross_tab(pg, api["view"], "researcher", "Alpha Telecom (AS64501)", "Beta Net (AS64502)")
    pg.click('[data-pat="shared"]')
    sh = pg.text_content("#patShared")
    # lgolink3 (the confirmed spec; orgx PAGE_PATCH 3): one row per infection combination, its hosts, Organisations affected
    combos = api["view"]["shared_combinations"]["rows"]
    crow = pg.locator("#patShared tbody tr", has_text=combos[0]["key"]) if combos else None
    # lgolink3c (the user: "i said that 5 or more should be lifted for the two ..."): every organisation named, exact
    ok("Abnormal (researcher): one row per full set, its key, its infections as chips, exact hosts, every organisation named",
       len(combos) == 1 and crow.count() == 1 and crow.locator(".op-kgrp .dz-pill.bad").count() == len(combos[0]["names"])
       and "Alpha Telecom (AS64501)" in sh and "AS64502" in sh and "Other networks" not in sh and "fewer than 5" not in sh,
       (len(combos), sh[:300]))
    ok("Abnormal (researcher): the headers say what each column is", [x.strip() for x in pg.evaluate(
       "() => [...document.querySelectorAll('#patSharedHead th')].map((x) => x.textContent)")][:3] == ["Infections, issues and CVEs seen together", "Addresses", "Organisations affected"])
    shot_page(pg, "researcher_abnormal_combinations")
    before = len(pg.full_urls)
    crow.locator("button.op-openbtn").click()
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rail .ig-rep-org", timeout=15000)
    pg.wait_for_timeout(600)
    m = pg.locator(".ig-modal")
    asked_now = [u for u in pg.full_urls[before:] if u.startswith("/api/intel/patterns/") and "/intel?" in u]
    ok("Abnormal (researcher): a row opens the Intel gathered window on the combination (its A- key, every infection asked)",
       pg.text_content("#igName") == combos[0]["key"] and "Abnormal issue count" in m.locator(".ig-path").first.text_content()
       and len(asked_now) == len(combos[0]["item_keys"]) and all(u.startswith(f"/api/intel/patterns/{combos[0]['key']}/intel?item=inf") for u in asked_now),
       (pg.text_content("#igName"), asked_now[:3]))
    fam = m.locator(".ig-rail .ig-rep-btn", has_text="fam1").first
    ok("Abnormal (researcher): an infection of the combination has its values (records, hosts in memory)",
       re.match(r"^\d+ records · \d+ hosts in memory · 3 kinds$", fam.locator(".ig-rep-m").text_content() or "") is not None, fam.locator(".ig-rep-m").text_content())
    ok("Abnormal (researcher): no table and no address in the window", m.locator("table").count() == 0 and not addresses(m.inner_html())
       and not [a for a in planted if a in m.inner_html()])
    shot_page(pg, "researcher_combination_window")
    close_window(pg)
    common(pg, errs, asked, "researcher")
    ctx.close()
    # the combination sent on as a finding where researchers work with notes (Definitions: kb-notes.js)
    ctx, pg, errs, asked = open_role(b, origin, "researcher", page="d")
    pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
    settle(pg)
    pg.click('[data-pat="shared"]')
    pg.locator("#patShared tbody tr", has_text=combos[0]["key"]).locator("button.op-openbtn").click()
    pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rail .ig-rep-org", timeout=15000)
    pg.wait_for_timeout(400)
    m = pg.locator(".ig-modal")
    mv = m.locator(".ig-pane .ig-one-code .ig-tonote", has_text="Move to notes").first
    ok("Abnormal (researcher): Move to notes on the combination", mv.is_visible())
    mv.click()
    pg.wait_for_selector(".kbn-modal:not([hidden])", timeout=5000)
    pg.locator(".kbn-modal textarea.kbn-text").fill("This infection combination across the organisation")
    pg.locator(".kbn-modal .kbn-track-l input").check()
    pg.locator(".kbn-modal .kbn-track-t").fill(f"Combination {combos[0]['key']}")
    pg.locator(".kbn-modal select.pp-sel").select_option("mgr1")
    nf = len(ctx.request.get(f"{origin}/api/check/posted").json()["findings"])
    pg.locator(".kbn-modal .kbn-row button.primary").click()
    pg.wait_for_function("() => /sent as finding/.test(document.querySelector('.kbn-modal .kbn-msg')?.textContent || '')", timeout=8000)
    ok("Abnormal (researcher): the combination sent on as one finding", len(ctx.request.get(f"{origin}/api/check/posted").json()["findings"]) == nf + 1)
    shot_page(pg, "researcher_combination_finding_sent")
    pg.locator(".kbn-modal").press("Escape")
    pg.wait_for_timeout(200)
    close_window(pg)
    pg.click('[data-pat="asks"]')
    at = pg.text_content("#patAsks")
    small = [t for t in pg.evaluate("() => [...document.querySelectorAll('#patAsks td.num')].map((x) => x.textContent)") if re.match(r"^[1-4]$", t.strip())]
    ok("asks tab: the always-important entries, counts only (no count from 1 to 4)", "Always important" in at and not small, (at[:200], small))
    asks_csv(pg, "researcher")
    html = pg.content()
    ok("still no address anywhere in the page", not [a for a in planted if a in html] and not addresses(html))
    ok("no host table for a researcher, its route never asked", "Its hosts" not in pg.text_content("#cardPat")
       and not [u for u in asked if u.endswith("/hosts")], [u for u in asked if u.endswith("/hosts")])
    common(pg, errs, asked, "researcher")
    ctx.close()

    old_template(b, origin)
    live_findings(b, origin, planted)
    issues_kev(b, origin)
    unusual_analyst(b, origin, planted)
    analysis_window_analyst(b, origin, planted)

    # the card's analysts' behaviour (host view, ticks, CSV, pairs): on the real pages administrators keep it on
    # Unusual activity (unusual.py patterns_card); the harness serves it on its own page for the unmasked role
    print("\n== analyst (the card's unmasked behaviour)")
    ctx, pg, errs, asked = open_role(b, origin, "analyst")
    pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
    settle(pg)
    api = ctx.request.get(f"{origin}/api/intel/patterns").json()
    raw = json.dumps(api)
    ok("(the analyst's answer carries addresses)", any(a in raw for a in planted))
    want = len(api["result"]["org_rows"])
    ok("the card shows, its count is the route's org_rows (one per organisation)", pg.text_content("#patN1") == str(want)
       and pg.locator("#patTable tbody tr").count() == want, (pg.text_content("#patN1"), want))
    spec_common(pg, "analyst")
    ok("Days seen shown", pg.is_visible("#patDaysH") and "3 days (persistent)" in pg.text_content("#patTable"), pg.text_content("#patTable")[:300])
    ok("network names from the route's own names (no registry for this role)", "Net 64501 (AS64501)" in pg.text_content("#patTable"))
    rows_n = pg.locator("#patTable tbody tr").count()
    ok("analyst, Unusual activity: a Hosts button beside Open the pattern on every row (L4)",
       rows_n > 0 and pg.locator("#patTable tbody tr button.op-hostsbtn").count() == rows_n, rows_n)
    qcode = next(x["code"] for x in api["result"]["patterns"] if "inf:qbot" in x["items"] or "qbot" in x["items"])
    # lgolink3d: the Intel window, its Make analyst code and its Networks drill are no longer an analyst's on /unusual
    # (the user's decision, below: unusual_analyst); the same actions in the analysis window: analysis_window_analyst
    pg.locator("#patTable tbody tr", has_text="qbot").locator("button.op-hostsbtn").click()
    settle(pg)
    ok("analyst: the Hosts button opens the analysts' host view", pg.locator("#patDrill table.op-hosts").count() == 1)
    # lgolink3c, the lead's decision (1): "drill() uses the exact-set base, so the header, table, code and CSV agree. The
    # tick boxes show only the set's own items. Narrowing by other issues stays in the Intel window's ticks and in 3d's
    # section buttons." The qbot group is 14 hosts; 6 carry exactly its set (alpha 4, beta 4 and scan_rare 1 are similar)
    ticks_text = pg.text_content("#patDrill .op-ticks") or ""
    ok("the tick boxes show only the set's own items (no alpha, no beta, no scan_rare: issues of similar hosts)",
       "qbot" in ticks_text and "alpha" not in ticks_text and "beta" not in ticks_text and "rare" not in ticks_text, ticks_text[:300])
    rows = pg.locator("#patDrill table.op-hosts tbody tr")
    head_txt = pg.text_content("#patDrill") or ""
    # the header counts over every kept day (3 made-up days, new addresses each day: 4 exact-set hosts a day); the
    # table, its CSV and the code are the latest day's 6
    ok("header: \"18 hosts, 1 network, over every kept day\" (6 exact-set hosts on each of 3 days), never the group's 42",
       "18 hosts, 1 network, over every kept day" in head_txt and "42 hosts" not in head_txt, head_txt[:300])
    ok("NEGATIVE: the similar host with one extra issue (scan_rare, one a day) is not in the header (18, not 21) nor in the table",
       "21 hosts" not in head_txt and rows.count() == 6, rows.count())
    flashes = [tick(pg, "qbot")]
    ok("a tick never shows the loading screen (narrowed at once, one quiet fetch after)", flashes == [0], flashes)
    shot_page(pg, "analyst_hosts_ticked")
    ok("a tick of the set's own item keeps the 6 (every exact-set host carries it)",
       rows.count() == 6 and "18 hosts, 1 network" in pg.text_content("#patDrill"), rows.count())
    ok("host table: its rows show city and events from memory", "Port Louis" in rows.first.text_content()
       and addresses(rows.first.locator("td").first.text_content()), rows.first.text_content()[:200])
    ok("host table: the ticks sent to its own route", any("/hosts?" in u and "tick=" in u for u in pg.full_urls), pg.full_urls[-3:])
    tick(pg, "qbot", False)
    ok("host table: untick, the pattern's 6 exact-set hosts", rows.count() == 6, rows.count())
    ok("host table: the pattern's own issues in bold", pg.locator("#patDrill table.op-hosts tbody tr td b").count() >= 4)
    opts = pg.evaluate("() => [...document.querySelectorAll('#patNetFilter option')].map((o) => o.value)")
    ok("host table: a network filter (every network, 64504)", opts == ["", "64504"], opts)
    with pg.expect_download() as dl:
        pg.locator("#patDrill button", has_text="Download the hosts (CSV)").click()
    path = dl.value.path()
    body = open(path, encoding="utf-8").read() if path else ""
    ok("host table download: a CSV of the 6 hosts, asked through the route with download=1",
       dl.value.suggested_filename.endswith("-hosts.csv") and body.count("\n") == 7 and addresses(body)
       and any("/hosts?" in u and "download=1" in u for u in pg.full_urls), (dl.value.suggested_filename, body[:200]))
    hj = pg.evaluate("async (u) => (await fetch(u, {credentials: 'same-origin'})).json()",
                     f"/api/intel/patterns/{qcode}/hosts")
    ok("header = table = code = CSV: the latest day's 6 in the table, the CSV and the analyst code; the header 3 days x 6",
       (hj.get("acode") or {}).get("hosts") == 6 == rows.count() == body.count("\n") - 1
       and "18 hosts, 1 network, over every kept day" in head_txt, (hj.get("acode"), rows.count()))
    pg.click('[data-pat="shared"]')
    sh = pg.text_content("#patShared")
    ok("shared addresses listed for the analyst, each labelled, 9", pg.locator("#patShared tbody tr").count() == 9
       and "Abnormal issue count" in sh and "Net 64501 (AS64501)" in sh, sh[:300])
    shot(pg, "abnormal_issue_counts_tab")
    pg.click('[data-pat="patterns"]')
    ok("the Growing label from the asks file", "Growing" in pg.text_content("#patTable"))
    # lgolink3 (the confirmed spec): the Cross tab = orgx cross_rows, ONE Match count, Organisations affected
    xp = [x for x in api["result"]["cross_rows"] if "inf:emotet" in (x.get("item_keys") or [])]
    nets = [(str(x["asn"]), x["hosts"]) for x in (xp[0]["organisations_affected"] if xp else []) if not x.get("other")]
    cross_tab(pg, api["result"], "analyst", "Net 64501 (AS64501)", "Net 64502 (AS64502)", window=False)
    xr = pg.locator("#patTable tbody tr", has_text="emotet")
    chips = pg.evaluate("() => [...[...document.querySelectorAll('#patTable tbody tr')].find((r) => r.textContent.includes('emotet')).querySelectorAll('.op-net')].map((x) => x.textContent)")
    ok("...Organisations affected as chips, every one, the busiest first",
       [re.search(r"\(AS(\d+)\)", c).group(1) for c in chips] == [a for a, _n in nets] and "more networks" not in pg.text_content("#patTable"), (chips, nets))
    ok("...a tick box, the code as a button, and Open the pattern on the row",
       xr.first.locator("td.op-tick input[type=checkbox]").count() == 1 and xr.first.locator("button.op-codelink").text_content() == xp[0]["xo_code"]
       and xr.first.locator("button.op-openbtn").count() == 1)
    ok("...no \"In report \" in the table's issue names", "In report " not in pg.text_content("#patTable"))
    ok("selection bar: shown for the analyst, nothing ticked, Open disabled", pg.is_visible("#patSelBar") and pg.text_content("#patSelN") == "0 selected"
       and pg.is_disabled("#patSelOpen") and pg.is_disabled("#patSelAcode"))
    xr.first.locator("td.op-tick input").check()
    ok("...one row ticked: \"1 selected\", Open the pattern and Make analyst code enabled",
       pg.text_content("#patSelN") == "1 selected" and pg.is_enabled("#patSelOpen") and pg.is_enabled("#patSelAcode"))
    shot(pg, "unusual_analyst_ticked_row_bar")
    xr.first.locator("td.op-tick input").uncheck()
    with pg.expect_download() as dl:
        pg.click("#patDownload")
    path = dl.value.path()
    body = open(path, encoding="utf-8").read() if path else ""
    lines = [x for x in body.splitlines() if x]          # text mode reads the file's \r\n as \n
    ok("...its CSV: the same rows (a header, then one per pattern per network), logged through the route",
       dl.value.suggested_filename == "looking-glass-cross-organisation-patterns.csv"
       and lines[0] == "\"Pattern code\",\"Seen together\",\"Issues\",\"Organisation\",\"Hosts in this organisation\",\"Days seen\""
       and len(lines) == 1 + sum(len([o for o in x["organisations_affected"] if not o.get("other")]) for x in api["result"]["cross_rows"])
       and len([x for x in lines[1:] if x.startswith(f'"{xp[0]["xo_code"]}",')]) == len(nets)
       and all(len(next(csv.reader([x]))) == 6 for x in lines[1:]) and "Match" not in body
       and any(u.startswith("/api/intel/patterns?download=1") for u in pg.full_urls), (dl.value.suggested_filename, lines[:3]))
    pg.click('[data-pat="asks"]')
    ok("asks tab: the always-important entries listed", "Always important" in pg.text_content("#patAsks"))
    asks_csv(pg, "analyst")
    # G1 (the Architect, lgolink2): a pair row (an asks row without a pattern code) opens ITS host table, never the
    # window with an empty code: by Open the pattern, by a click on the row, by Hosts, and by Make analyst code
    pg.click("#patKinds [data-kind='']") if pg.locator("#patKinds [data-kind='']").count() else None
    prow = pg.locator("#patAsks tbody tr").filter(has=pg.locator("button.op-openbtn:enabled")).filter(has_not=pg.locator("button.op-codelink"))
    ok("asks tab: the fixture has a pair row (no code, Open enabled) for analysts", prow.count() >= 1, prow.count())
    if prow.count():
        pname = prow.first.locator(".op-items").text_content()
        for how in ("open", "row", "hosts", "acode"):
            pg.locator("#patAsks tbody tr", has_text=pname).first.scroll_into_view_if_needed()
            pr = pg.locator("#patAsks tbody tr", has_text=pname).first
            if how == "open":
                pr.locator("button.op-openbtn").click()
            elif how == "row":
                pr.locator(".op-items").click()
            elif how == "hosts":
                pr.locator("button.op-hostsbtn").click()
            else:
                pr.locator("td.op-tick input").check()
                pg.click("#patSelAcode")
            settle(pg)
            pg.wait_for_timeout(300)
            got = (pg.locator(".ig-modal:not([hidden])").count(), pg.locator("#patDrill table.op-hosts").count(),
                   "Pair from Looking Glass asks" in (pg.text_content("#patDrill") or ""))
            ok(f"pair row, {how}: its host table (the pair's own route), never the window", got == (0, 1, True)
               and not [u for u in pg.full_urls if u.startswith("/api/intel/patterns//")], (got, pg.full_urls[-3:]))
            if how == "acode":
                ok("pair row, Make analyst code: its form opens on the pair", pg.locator(".ac-modal:not([hidden])").count() == 1
                   and "a pair from Looking Glass asks" in pg.text_content(".ac-modal .ac-sel"))
                pg.locator(".ac-modal").press("Escape")
                pr.locator("td.op-tick input").uncheck()
            pg.locator("#patDrill button", has_text="Close the pattern").click()
            pg.wait_for_timeout(150)
    common(pg, errs, asked, "analyst")
    ctx.close()

    # A: a link to one tab opens that tab (the map's figures: #patterns, #shared, #cross; the Today card: #asks)
    for hash_, pane in (("cross", "#patListWrap"), ("shared", "#patSharedWrap"), ("patterns", "#patListWrap")):
        ctx, pg, errs, asked = open_role(b, origin, "analyst", hash_=f"#{hash_}")
        pg.wait_for_selector("#cardPat:not([hidden])", timeout=15000)
        settle(pg)
        ok(f"analyst, a link to #{hash_}: that tab selected and shown at once",
           pg.get_attribute(f'[data-pat="{hash_}"]', "aria-selected") == "true" and pg.is_visible(pane), hash_)
        common(pg, errs, asked, f"analyst #{hash_}")
        ctx.close()
    # the card low on a long page: the link brings the card into view once it is drawn, its tab's table on screen
    # (2026-12-09: scrolled while the loading pane showed, the scroll stopped at the short page's end)
    ctx, pg, errs, asked = open_role(b, origin, "analyst", page="pp", hash_="#cross")
    pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
    settle(pg)
    pg.wait_for_timeout(600)
    box = pg.evaluate("() => { const r = document.getElementById('patListWrap').getBoundingClientRect(),"
                      " c = document.getElementById('cardPat').getBoundingClientRect();"
                      " return {cardTop: Math.round(c.top), top: Math.round(r.top), bottom: Math.round(r.bottom), vh: innerHeight, y: Math.round(scrollY)}; }")
    ok("analyst, #cross on a long page: the card brought into view after it is drawn, its table on screen",
       # op1217 (the Architect): what it protects is that the person sees the table: its TOP on screen and the card's top
       # at the screen top (2px); the bottom no longer matters (the filter chips can make the table taller than the room)
       box["y"] > 0 and -2 <= box["cardTop"] <= 2 and 0 <= box["top"] < box["vh"], box)
    common(pg, errs, asked, "analyst #cross, long page")
    ctx.close()
    ctx, pg, errs, asked = open_role(b, origin, "researcher", hash_="#cross")
    pg.wait_for_selector("#cardPat:not([hidden])", timeout=15000)
    settle(pg)
    ok("researcher, a link to #cross: the Cross-organisation tab (researchers too, the confirmed spec), selected and shown",
       pg.is_visible("#patCrossTab") and pg.get_attribute('[data-pat="cross"]', "aria-selected") == "true"
       and pg.locator("#patCross").count() == 0 and pg.is_visible("#patListWrap"))
    common(pg, errs, asked, "researcher #cross")
    ctx.close()

    # lgolink (the user, 2026-12-09): never the analysts' host table on Definitions, for any role, administrators too
    for role in ("researcher", "admin"):
        print(f"\n== Definitions, {role}")
        ctx, pg, errs, asked = open_role(b, origin, role, page="d")
        pg.wait_for_selector("#cardPat:not([hidden]) #patTable tbody tr", timeout=15000)
        settle(pg)
        ok(f"Definitions ({role}): no Hosts button (L4: Unusual activity only)", pg.locator("button.op-hostsbtn").count() == 0)
        api = ctx.request.get(f"{origin}/api/intel/patterns?view=researcher").json()
        qcode = next(x["code"] for x in api["view"]["patterns"] if "qbot" in x["items"])
        pg.locator("#patTable tbody tr", has_text="qbot").locator("button.op-openbtn").click()
        the_window(pg, f"definitions_{role}", qcode, analyst=False, planted=planted)
        if role == "researcher":
            side_by_side(pg, "definitions_researcher")
            pg.locator("#patTable tbody tr", has_text="qbot").locator("button.op-openbtn").click()
            pg.wait_for_selector(".ig-modal:not([hidden]) .ig-rail .ig-rep-org", timeout=15000)
            pg.wait_for_timeout(300)
        pat_urls = [u for u in pg.full_urls if u.startswith("/api/intel/patterns")]
        ok(f"Definitions ({role}): no host table, no network filter, no Make analyst code",
           pg.locator("table.op-hosts").count() == 0 and pg.locator("#patNetFilter").count() == 0 and pg.locator(".ig-modal .op-acode").count() == 0)
        # the researcher acts: the Organisational pattern + Move to notes, sent on as ONE finding with its LG-O code
        mv = pg.locator(".ig-modal .ig-pane .ig-one-code .ig-tonote", has_text="Move to notes").first
        ok(f"Definitions ({role}): Move to notes shown on the Organisational pattern", mv.is_visible())
        mv.click()
        pg.wait_for_selector(".kbn-modal:not([hidden])", timeout=5000)
        ok(f"Definitions ({role}): the note opens with the pattern's code attached", qcode in pg.text_content(".kbn-modal .kbn-picked"),
           pg.text_content(".kbn-modal .kbn-picked")[:200])
        pg.locator(".kbn-modal textarea.kbn-text").fill("The qbot pattern across the organisation")
        pg.locator(".kbn-modal .kbn-track-l input").check()
        pg.locator(".kbn-modal .kbn-track-t").fill(f"Pattern {qcode}")
        pg.locator(".kbn-modal select.pp-sel").select_option("mgr1")
        shot_page(pg, f"definitions_{role}_send_finding")
        before = sum(qcode in (x.get("codes") or []) for x in ctx.request.get(f"{origin}/api/check/posted").json()["findings"])
        pg.locator(".kbn-modal .kbn-row button.primary").click()
        pg.wait_for_function("() => /sent as finding/.test(document.querySelector('.kbn-modal .kbn-msg')?.textContent || '')", timeout=8000)
        fs = ctx.request.get(f"{origin}/api/check/posted").json()["findings"]
        ok(f"Definitions ({role}): the whole pattern sent on as one finding carrying {qcode}",
           sum(qcode in (x.get("codes") or []) for x in fs) == before + 1, fs)
        shot_page(pg, f"definitions_{role}_finding_sent")
        pg.locator(".kbn-modal").press("Escape")
        pg.wait_for_timeout(200)
        ok(f"Definitions ({role}): the host route never asked, every patterns request asks for the researcher's view",
           not any("/hosts" in u for u in pg.full_urls) and pat_urls and all("view=researcher" in u for u in pat_urls), pat_urls)
        ok(f"Definitions ({role}): no address on the page, no tick column, no selection bar",
           not addresses(pg.content()) and pg.is_hidden("#patSelBar") and pg.locator("td.op-tick").count() == 0)
        shot(pg, f"definitions_{role}_open_pattern")
        common(pg, errs, asked, f"Definitions {role}")
        ctx.close()

    print("\n== management")
    ctx, pg, errs, asked = open_role(b, origin, "management")
    pg.wait_for_timeout(1500)
    ok("the route refuses: the card stays hidden", pg.is_hidden("#cardPat") and ctx.request.get(f"{origin}/api/intel/patterns").status == 403)
    common(pg, errs, asked, "management")
    # lgolink3b (the user, 2026-12-09: management gets NO Looking Glass asks): no route answers management's asks
    st = {r: (ctx.request.get(f"{origin}/api/intel/patterns/asks").status, ctx.request.get(f"{origin}/api/mgmt/asks").status)
          for r in ("management",)}
    ok("management: the asks route refuses (403) and /api/mgmt/asks is gone (404)", st["management"] == (403, 404), st)
    ctx.close()
    b.close()


srv = subprocess.Popen([PLATFORM_PY, "-B", os.path.abspath(__file__), "--serve"], cwd=PLAT, stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE, text=True)
try:
    line = srv.stdout.readline()
    if not line.startswith("READY "):
        print(f"FAIL the check's server did not start: {line.strip()[:300]}")
        sys.exit(1)
    info = json.loads(line[6:])
    with sync_playwright() as p:
        run(p, f"http://127.0.0.1:{info['port']}", info["planted"])
finally:
    try:
        srv.stdin.close()
        srv.wait(timeout=10)
    except Exception:  # noqa: BLE001
        srv.kill()
print(f"\n{checks - len(fails)}/{checks} organisational patterns card browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
