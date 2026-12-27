# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""lgolink3d: an analyst's organisational pattern in the ANALYSIS WINDOW (the user, 2026-12-09: "it should be a table
like this ... its sections will be some buttons ... it can look like filter buttons so tables and values just like the
other so simple"). Read only, except the audit lines of its downloads.

  GET /api/intel/patterns/<LG-O | LG-XO | A->/table[?org=<asn>][&section=..][&download=1]
  GET /api/intel/pattern-pairs/table?key=<asks pair key>[&section=..][&download=1]
  GET /api/intel/patterns/<code>/table/report[?org=..&section=..][&format=pdf]     (ZIP: PDF + CSV, or the PDF alone)
  GET /api/intel/pattern-pairs/table/report?key=..[&section=..][&format=pdf]

The pattern's hosts as the analysis window's host table ("Hosts seen in more than one report", analytics_api.py
api_insight_drill metric "cross"): Host IP, Reports, Kinds of activity, Follow-up, Events, Infections / categories,
City, Network, First seen, Last seen. Without section: every host row, each carrying per item its own events, first /
last seen and reports, so the page switches sections at once on the rows it has. With section: that section's rows
only (the downloads), worked out by section_rows, the same rule as the page's.

Sections: "all"; "across" (hosts in more than one report that day); "across:<12 hex>" (one combination of Across
reports: the hosts with exactly that report-by-report set, combo_key); "item:<inf:|rep:|cve:...>" (that item's events,
times and reports); "org:<asn>" (one organisation).

Across reports, combinations (lgolink3d, the coordinator's item 2): each cross-report host's combination is, report by
report, the pattern's items it carried there (a report with none of them: its own activity only). The answer lists
them ("combos": the combination, its devices, the LG-X codes of its hosts) above the host table; a click filters the
table to that combination ("across:<key>") and Make analyst code takes exactly those hosts. An LG-X code is the real
cross-report code of one infection name (intel.cross_code, the rule combos.Matcher matches with: per report, every
indicator the host's records of that name carried), so the Combinations page finds the same devices; a combination of
services reports only has none (a services cross-report code is per report, not per name).

- Who: the unmasked permission (analysts, administrators), as GET /api/intel/patterns/<pid>/hosts (hostpat_more.py);
  every other role 403; demo mode 403 with words. Nothing those roles do not already get from the pattern host route
  plus the follow-up signs the map's window gives them for any host. A view is in the data-access log; download=1 and
  the report are exports (data_access: DOWNLOADS, and SENSITIVE "data_exported" for the report), one entry each.
- select() is THE one selection: the table, its downloads, its report and "Make analyst code" (hostpat_more.pick and
  pattern_hosts call it through hostpat_more.TABLE_SELECT), so a code holds exactly the hosts of the section shown
  (the lead, 2026-12-09: "Make analyst code holds exactly the hosts of the section shown, with the server using the
  same exact-set base").
- The host base: 3c's one function, hp.exact_hosts (base_keys: an Organisational row's shown set, hp.shown_keys): the
  match day's hosts whose item set EQUALS the row's set; LG-XO: in every matched organisation (S9: the exact set in
  2 or more organisations at any count; match = the smallest); LG-O: the row's own organisation (?org=); A-: the
  abnormal-count addresses carrying exactly the combination's names; a pair: the hosts carrying both items (its asks
  row). Never hp.drill over every kept day.
"""
import re

from flask import abort, g, jsonify, request

import hostpat_detect as hp
import much_viewed
import shares

CODE_RX = re.compile(r"^(?:LG-(?:O|XO)-[0-9A-F]{8}|LG-AB-[0-9A-F]{10})$")
SECTION_RX = re.compile(r"^(?:all|across|across:[0-9a-f]{12}|org:\d{1,10}|item:(?:inf|rep|cve):[^\x00-\x1f]{1,200})$")
MAX_ROWS = 5000
DEMO_REFUSED = "Demo mode is on: a pattern's host table (addresses) is not shown in demo mode. Switch demo mode off first."
COLUMNS = [["ip", "Host IP"], ["reports", "Reports"], ["kinds", "Kinds of activity"], ["followup", "Follow-up"],
           ["events", "Events"], ["infections", "Infections / categories"], ["city", "City"], ["network", "Network"],
           ["first", "First seen"], ["last", "Last seen"]]


def exact_orgs(res, p, keys=None):
    """Per organisation, the hosts of p carrying exactly the set keys (default the seed set), any count (S9): 3c's
    hp.exact_networks."""
    return {str(a): c for a, c in hp.exact_networks(res, p, keys).items()}


def base_keys(p, kind):
    """The set a row SHOWS and its hosts carry exactly: an Organisational row hp.shown_keys (lgolink3c E1), a
    Cross-organisation row its seed set (None: hp.exact_hosts' default)."""
    return hp.shown_keys(p) if kind == "LG-O" else None

# the follow-up signs: the ONE shared function the map's analysis window also calls (followup_signs.py)
import followup_signs  # noqa: E402

# The finding panel of an LG-XO / A- code as a researcher sees it: THE one switch. The user: "i said that 5 or more
# should be lifted for the two so it can show one host in each organisation that has that category for both"; the
# lead, 2026-12-09: "YES. LG-XO and A- finding panels follow the lifted rule for researchers (every organisation named
# with its exact count). It follows from the user's "for both". LG-O panels keep the floor." True: exact counts through
# LIFTED_VIEW; False: the floor of 5 (researcher_drill). Who gets it is decided in hostpat_more.py (unmasked or
# definitions; management and advisor keep the floored rule).
PANEL_LIFTED = True


def LIFTED_VIEW(d, floor):
    """Exact counts, no floor: 3c's own rule for the Cross-organisation and Abnormal tabs (researcher_view: "a floor of
    1: every network named, every count exact"), so the same function with a floor of 1."""
    return dict(hp.researcher_drill(d, 1), lifted=True)


# What an Abnormal row (A-) is keyed by and which items (sections) its window has: 3c's rule, the address's FULL set
# (hp.abnormal_keys: infections, services issues and CVEs) keyed by hp.combination_key; a row needs an infection (as
# hp.shared_combinations). The window shows one section per infection, issue and CVE (pattern-table.js groups them by
# prefix), Across reports and Organisations.
def a_combination(s):
    """(item keys, A- key) of one abnormal-count address, or ((), "") when it has no infection (no Abnormal row)."""
    keys = hp.abnormal_keys(s)
    if not any(k.startswith("inf:") for k in keys):
        return (), ""
    return keys, hp.combination_key(keys)

def xo_a_panel(d, floor):
    """The researchers' view of an LG-XO / A- finding panel: the one place PANEL_LIFTED is read."""
    return LIFTED_VIEW(d, floor) if PANEL_LIFTED else hp.researcher_drill(d, floor)


def section_rows(rows, section):
    """One section's rows: the same rule as pattern-table.js sectionRows (a check compares the two)."""
    if section.startswith("item:"):
        key = section[5:]
        out = [dict(r, events=r["per"][key]["events"], first=r["per"][key]["first"], last=r["per"][key]["last"],
                    reports=r["per"][key]["reports"]) for r in rows if key in r["per"]]
        return sorted(out, key=lambda r: (-r["score"], -r["events"], r["ip"]))
    if section == "across":
        return [r for r in rows if len(r["reports"]) > 1]
    if section.startswith("across:"):
        return [r for r in rows if len(r["reports"]) > 1 and r.get("combo_key") == section[7:]]
    if section.startswith("org:"):
        return [r for r in rows if r["asn"] == section[4:]]
    return list(rows)


def combo_of(per, reports):
    """A host's Across reports combination: [[report, [item keys of the pattern it carried there]]] for each report it
    was in, sorted; and its key (12 hex), "" for a host in one report only."""
    combo = [[r, sorted(it for it, x in per.items() if r in x)] for r in sorted(reports)]
    if len(combo) < 2:
        return combo, ""
    import hashlib
    import json
    return combo, hashlib.sha256(json.dumps(combo, separators=(",", ":")).encode()).hexdigest()[:12]


def combos_of(rows):
    """The Across reports combinations of the rows: one entry per combination, its devices and the LG-X codes of its
    hosts, the most devices first (ties by the key, so the order is the same every time)."""
    out = {}
    for r in rows:
        k = r.get("combo_key")
        if not k:
            continue
        c = out.setdefault(k, {"key": k, "parts": r["combo"], "devices": 0, "xcodes": set()})
        c["devices"] += 1
        c["xcodes"].update(r.get("xcodes") or ())
    return [dict(c, xcodes=sorted(c["xcodes"])) for c in sorted(out.values(), key=lambda c: (-c["devices"], c["key"]))]


def install(app, ctx):
    has_perm = ctx["has_perm"]
    days = ctx["days"]                                     # hostpat's kept day files (complete ones used)
    in_memory = ctx.get("in_memory") or (lambda day: [])
    title_of = ctx.get("title_of") or (lambda n: n)        # services_kb.title_of: a services report's readable title
    source_label = ctx.get("source_label") or (lambda n: n)
    network = ctx.get("network") or (lambda asn: None)
    # suitefix2 (the lead's live check 2026-12-10 10:34Z: the pair table answered the same with demo=1): features.py
    # hands in core["AUTH"].get("is_demo"), which auth.install never sets (None), and the old fallback was "never demo",
    # so guard() never refused. Demo mode as hostpat_more and hostpat read it (PUBLIC_DEMO or the request's demo=1).
    import hostpat_more as _hpm
    is_demo = ctx.get("is_demo") or _hpm._demo
    me = ctx.get("user") or (lambda: (getattr(g, "user", None) or {}).get("user", ""))

    def net_name(asn):
        if asn in (None, "", "unknown"):
            return "Unknown network"
        n = network(asn)
        return f"{n} (AS{asn})" if n and n != f"AS{asn}" else f"AS{asn}"

    def item_text(key):
        kind, _, name = str(key).partition(":")
        return title_of(name) if kind == "rep" else name

    def combo_text(combo):
        """A combination in words: "Report: item + item | Report: its own activity only"."""
        return " | ".join(f"{r}: {' + '.join(item_text(i) for i in its) or 'its own activity only'}" for r, its in combo)

    def find(code, ds, org):
        """(day result, pattern, {organisation: hosts}, kind) or None."""
        floor = hp.config()["floor"]
        if code.startswith("LG-KP-"):
            # a Known pattern's code (2026-12-11): the asks row it stands for (hostpat_more.KP_KEY, the report day's list),
            # then its hosts as the pair route selects them (find_pair); every network, as the row counts them
            import hostpat_more
            key = hostpat_more.KP_KEY(code) if hostpat_more.KP_KEY else None
            hit = find_pair(key, ds) if key else None
            if not hit:
                return None
            res, p, orgs, _kind = hit
            return res, dict(p, code=code), orgs, "KP"
        if code.startswith("LG-AB-"):
            # an Abnormal issue counts row (analysts; the lead: "An Abnormal row opens its whole infection combination
            # (every address with exactly those names)"): on the latest kept day, no floor (analysts see every address)
            res = ds[-1] if ds else {}
            items, hosts, orgs, places = None, [], {}, []
            for i, s in enumerate(res.get("shared") or []):
                its, key = a_combination(s)                     # the one A- key rule (3c's full set)
                if key and key == code:
                    items = its
                    hosts.append(str(s["ip"]))
                    places.append(i)
                    a = str(s.get("asn") or "unknown")
                    orgs[a] = orgs.get(a, 0) + 1
            if not items:
                return None
            import hostpat_more
            # the abnormal issue count addresses are out of the day's asn_of (they are in no pattern): their network from the list itself
            asn_of = {str(s["ip"]): str(s.get("asn") or "unknown") for s in res.get("shared") or []}
            return res, {"items": list(items), "hosts": hosts, "fixed": True, "code": code, "asn_of": asn_of,
                         "places": places, "digest": hostpat_more.shared_digest(res.get("shared"))}, orgs, "A"
        for res in reversed(ds):
            if code.startswith("LG-XO-"):
                for row in hp.cross_rows(res):
                    if row.get("xo_code") == code:
                        p = next(x for x in res["patterns"] if x["id"] == row["pattern"])
                        # S9 (the lead: "every matched organisation is listed and counted"): any count
                        return res, p, exact_orgs(res, p), "LG-XO"
            else:
                for p in res["patterns"]:
                    if (p.get("code") or hp.pattern_code(p["items"])) != code or p["n"] < floor:
                        continue
                    nets = {a: c for a, c in exact_orgs(res, p, hp.shown_keys(p)).items() if c >= floor}
                    if org and org not in nets:
                        return None
                    return res, p, ({org: nets[org]} if org else nets), "LG-O"
        return None

    def find_pair(key, ds):
        """An asks pair row without a code (the lead: "analysts' asks pair rows open this window too"): its hosts as
        hostpat_more.pick_pair selects them (the row the server listed itself), through hostpat_more.PAIR_PICK."""
        import hostpat_more
        if hostpat_more.PAIR_PICK is None:
            return None
        err, sel = hostpat_more.PAIR_PICK(key, "", "", ds)
        if err:
            return None
        res, p = sel["res"], sel["p"]
        orgs = {}
        for ip in sel["hosts"]:
            a = str((res.get("asn_of") or {}).get(ip) or "unknown")
            orgs[a] = orgs.get(a, 0) + 1
        return res, {"items": list(p["items"]), "hosts": list(sel["hosts"]), "fixed": True, "code": "", "pair": key,
                     "kind": p.get("kind")}, orgs, "pair"

    def item_of(e, comms):
        """The pattern items one event stands for (hostpat_detect.Day.add's rule)."""
        if comms:
            out = ["inf:" + str(e.get("infection")).strip()] if e.get("infection") else []
        else:
            out = ["rep:" + str(e.get("report"))]
        tags = e.get("tags") if not comms else [e.get("tag")]
        for t in tags or []:
            out += ["cve:" + c.upper() for c in hp.CVE_RX.findall(str(t or ""))]
        return out

    recorded = set()

    def rows_of(res, p, hosts):
        only = set(hosts)
        H = {ip: {"ts": [], "rep": set(), "kinds": set(), "infs": set(), "crit": 0, "city": "", "per": {},
                  "x": {}, "calls": []} for ip in hosts}
        # the pattern's infection names: their cross-report codes (LG-X) per host, as combos.Matcher matches them
        inf_names = {it[4:] for it in p["items"] if it.startswith("inf:")}
        import intel as I
        for events, fields in in_memory(res["day"]):
            comms = fields.get("ip") == "src_ip"
            for e in events:
                ip = e.get(fields["ip"])
                if ip not in only:
                    continue
                h = H[ip]
                rep = source_label(e.get("source")) if comms else (e.get("report_label") or title_of(e.get("report")))
                h["ts"].append(e["_t"]); h["rep"].add(rep)
                nm = str(e.get("infection") or "").strip() if comms else ""
                if nm and nm in inf_names:                 # per name, per report: every indicator its records carried
                    h["x"].setdefault(nm, {}).setdefault(rep, set()).update(I.record_items("infections", e, I._norm(nm.lower())))
                k = e.get("attack_class") if comms else e.get("family")
                if k:
                    h["kinds"].add(k)
                if comms:                                  # infections only: a services report is no name to explain, a scan no beacon
                    h["calls"].append(e["_t"])
                    h["infs"].add(e.get("infection") or "unknown")
                h["crit"] += e.get("severity") == "critical"
                h["city"] = h["city"] or e.get(fields["city"]) or ""
                for it in item_of(e, comms):
                    if it in p["items"]:
                        x = h["per"].setdefault(it, {"events": 0, "t0": e["_t"], "t1": e["_t"], "rep": set()})
                        x["events"] += 1; x["t0"] = min(x["t0"], e["_t"]); x["t1"] = max(x["t1"], e["_t"]); x["rep"].add(rep)
        import datetime as _dt
        hm = lambda t: _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%H:%M") if t else ""  # noqa: E731
        asn_of = p.get("asn_of") or res.get("asn_of") or {}
        rows, xseen = [], {}
        for ip in hosts:
            h = H[ip]
            ts = sorted(h["ts"])
            reasons, score = followup_signs.signs(h["kinds"], h["rep"], h["infs"], followup_signs.rhythm(sorted(h["calls"]))[1], h["crit"])
            a = str(asn_of.get(ip) or "unknown")
            combo, ckey = combo_of({it: x["rep"] for it, x in h["per"].items()}, h["rep"])
            xcodes = []
            for nm, reps in sorted(h["x"].items()):
                if len(reps) > 1:                          # a cross-report code needs two reports or more
                    parts = [(r, tuple(sorted(i))) for r, i in sorted(reps.items())]
                    xcodes.append(I.cross_code("infections", nm.lower(), parts))
                    xseen.setdefault(xcodes[-1], (nm.lower(), parts))
            rows.append({"combo": combo, "combo_key": ckey, "xcodes": xcodes,
                         "ip": ip, "asn": a, "network": net_name(a), "city": h["city"], "events": len(ts),
                         "reports": sorted(h["rep"]), "kinds": sorted(h["kinds"]), "infections": sorted(h["infs"]),
                         "followup": reasons, "score": score, "first": hm(ts[0] if ts else 0), "last": hm(ts[-1] if ts else 0),
                         "in_memory": bool(ts),
                         "per": {it: {"events": x["events"], "first": hm(x["t0"]), "last": hm(x["t1"]), "reports": sorted(x["rep"])}
                                 for it, x in h["per"].items()}})
        rows.sort(key=lambda r: (-r["score"], -r["events"], r["ip"]))
        # the LG-X codes shown are written to the combination code book (combos.CodeBook, as Intel gathered and the
        # Combinations page do), once per code per process, so each resolves when an analyst pastes it there
        book = I.CODE_BOOK.get("book")
        if book is not None:
            for code, (nm, parts) in xseen.items():
                if code not in recorded:
                    book.record("infections", nm, None, [parts])
                    recorded.add(code)
        return rows

    def select(code="", org="", section="all", pair="", ds=None):
        """THE selection: (error words, status) or (None, {...}) with the base rows and the section's rows. The table,
        its downloads and report, and Make analyst code (hostpat_more.TABLE_SELECT) all call it."""
        code, org, section = hp.canon_code(code), str(org or "").strip(), str(section or "all")   # lgolink3d: A- = LG-AB
        if not pair and not CODE_RX.match(code):
            return "That is not a pattern's code.", 404
        if org and not re.fullmatch(r"\d{1,10}", org):
            return "An organisation is its AS number.", 400
        if not SECTION_RX.match(section):
            return "No such section.", 400
        ds = [r for r in (days() if ds is None else ds) if not r.get("partial")]
        hit = find_pair(pair, ds) if pair else find(code, ds, org)
        if not hit:
            return "No such pattern on a kept day.", 404
        res, p, orgs, kind = hit
        hosts = sorted(p["hosts"]) if p.get("fixed") else sorted(hp.exact_hosts(res, p, set(orgs), keys=base_keys(p, kind)))
        rows = rows_of(res, p, hosts)
        if section.startswith("item:") and section[5:] not in p["items"]:
            return "No such section.", 400
        return None, {"res": res, "p": p, "orgs": orgs, "kind": kind, "rows": rows, "section": section,
                      "shown": section_rows(rows, section), "latest": bool(ds) and res["day"] == ds[-1]["day"]}

    def counts(code, ds=None):
        """The pattern panel on a finding made from an LG-O, LG-XO or A- code, over EVERY kept day (the lead: "The
        LG-XO and A- panels list EVERY kept day, like LG-O"), each day on the window's exact-set base (the lead: "The
        LG-O finding PANEL uses the exact base"; hp.drill counted the pattern's group, the set plus extras):
        hostpat_detect.drill's shape, {"days": {day: hosts}, "items": {item: hosts}, "networks": {asn: hosts},
        "total": distinct hosts}, from the kept days' results only (no event is read). An LG-O code: the pattern's
        hosts in every organisation, as hp.drill took them, only narrowed to the exact set (the one change the lead
        named). None when the code is on no kept day. The caller floors it or not."""
        code = hp.canon_code(code)                    # lgolink3d: an old A- key is its LG-AB row
        if not CODE_RX.match(code):
            return None
        ds = [r for r in (days() if ds is None else ds) if not r.get("partial")]
        out_days, asn_by = {}, {}
        items_of_p = None
        for res in ds:
            if code.startswith("LG-O-"):
                p = next((x for x in res.get("patterns") or [] if (x.get("code") or hp.pattern_code(x["items"])) == code), None)
                if not p:
                    continue
                res_, orgs, _kind = res, {str((res.get("asn_of") or {}).get(ip) or "unknown") for ip in p["hosts"]}, "LG-O"
            else:
                hit = find(code, [res], "")
                if not hit:
                    continue
                res_, p, orgs, _kind = hit
            hosts = sorted(p["hosts"]) if p.get("fixed") else sorted(hp.exact_hosts(res_, p, set(orgs), keys=base_keys(p, _kind)))
            if not hosts:
                continue
            asn_of = p.get("asn_of") or res_.get("asn_of") or {}
            out_days[res_["day"]] = hosts
            for ip in hosts:
                asn_by.setdefault(ip, str(asn_of.get(ip) or "unknown"))
            items_of_p = items_of_p or list(p["items"])
        if not out_days:
            return None
        nets = {}
        for a in asn_by.values():
            nets[a] = nets.get(a, 0) + 1
        # every host of the base carries exactly the pattern's items (the exact-set rule), so each item counts them all
        return {"days": out_days, "items": {it: len(asn_by) for it in items_of_p}, "networks": nets, "total": len(asn_by)}

    def panel(code, ds, floor, exact):
        """The finding panel's figures: counts() over every kept day, then exact (xo_a_panel; LG-XO / A- for the roles
        the lead named) or floored (researcher_drill), with readable item names (the lead: "Readable names (title_of)
        in the panel, never "In report scan_telnet""). None when the code is on no kept day."""
        d = counts(code, ds)
        if not d:
            return None
        rv = xo_a_panel(d, floor) if exact else hp.researcher_drill(d, floor)
        if rv.get("item_keys") is not None:
            rv = dict(rv, items={item_text(k): rv["items"][hp.item_label(k)] for k in rv["item_keys"] if hp.item_label(k) in rv["items"]})
        return rv

    def answer(sel, code, org, want_section):
        res, p, orgs, kind, rows = sel["res"], sel["p"], sel["orgs"], sel["kind"], sel["rows"]
        items = sorted(p["items"], key=lambda k: ({"inf": 0, "rep": 1, "cve": 2}.get(k.split(":")[0], 3), item_text(k).lower()))
        out_rows = sel["shown"] if want_section else rows
        much_viewed.saw_ips((r["ip"] for r in out_rows[:MAX_ROWS]), False)
        lgo = "" if kind in ("A", "pair") else (p.get("code") or hp.pattern_code(p["items"]))
        return dict(code=code or p.get("code") or "", pair=p.get("pair") or "", kind=kind, lgo=lgo, org=org, day=res["day"],
                    section=sel["section"],
                    items=[{"key": k, "label": item_text(k), "group": {"inf": "Infections", "rep": "Issues", "cve": "CVEs"}.get(k.split(":")[0], "Issues")} for k in items],
                    orgs=[{"asn": a, "name": net_name(a), "hosts": c} for a, c in sorted(orgs.items(), key=lambda kv: (-kv[1], kv[0]))],
                    match=hp.cross_tally(orgs) if kind == "LG-XO" else None,
                    combos=combos_of(rows),                # Across reports: the combinations above the host table
                    columns=COLUMNS, rows=out_rows[:MAX_ROWS], total=len(out_rows), cut=max(0, len(out_rows) - MAX_ROWS),
                    # Make analyst code: the existing POST /api/analyst-codes with this code (or pair), the network and
                    # the section; the server selects the same hosts (select) on the latest kept day only
                    acode={"code": code, "pair": p.get("pair") or "", "org": org, "day": res["day"], "max": 5000} if sel["latest"] else None)

    def guard():
        if not has_perm("unmasked"):
            abort(403)
        if is_demo():
            return jsonify(error=DEMO_REFUSED), 403
        return None

    @app.route("/api/intel/patterns/<code>/table")
    def api_pattern_table(code):
        r = guard()
        if r is not None:
            return r
        section = request.args.get("section")
        err, sel = select(code, request.args.get("org"), section or "all")
        if err:
            return jsonify(error=err), sel
        return jsonify(answer(sel, (code or "").strip().upper(), str(request.args.get("org") or ""), bool(section)))

    @app.route("/api/intel/pattern-pairs/table")
    def api_pair_table():
        r = guard()
        if r is not None:
            return r
        section = request.args.get("section")
        err, sel = select(pair=str(request.args.get("key") or "")[:420], section=section or "all")
        if err:
            return jsonify(error=err), sel
        return jsonify(answer(sel, "", "", bool(section)))

    # ---------------------------------------------------------------- the list behind a pattern tile (All events)
    LIST_TABS = ("patterns", "shared", "cross")

    @app.route("/api/intel/pattern-lists/<tab>")
    def api_pattern_list(tab):
        """The rows behind one pattern tile of the All events window (the user: "This is the analyst window ... It's a
        uniform thing"): the Organisational, Abnormal issue count and Cross-organisation rows of the same latest day as
        GET /api/intel/patterns/counts (so the tile's figure is this list's row count), each with its code and its set in
        readable names (title_of). Unmasked only, as the tables; no event is read."""
        r = guard()
        if r is not None:
            return r
        if tab not in LIST_TABS:
            return jsonify(error="unknown list"), 404
        err, scope = list_scope()
        if err:
            return jsonify(error=err), 400
        latest, rows = list_rows(tab, scope)
        if not latest:
            return jsonify(day=None, rows=[], total=0)
        much_viewed.saw_ips((r.get("ip") for r in rows), False)
        return jsonify(day=latest["day"], tab=tab, rows=rows, total=len(rows), columns=LIST_COLUMNS[tab])

    # ---------------------------------------------------------------- the same lists scoped to another page's data
    # The lead (D1/D2, 2026-12-10): Services' whole-day window and each Intelligence report's panel get the same three
    # tiles, scoped: ?scope=services keeps the rows whose set has a services report;
    # ?report=<name> the rows whose set has that report. No scope: the map's lists, unchanged.
    REPORT_RX = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")

    def list_scope():
        """(error words, scope): scope is None, ("services",) or ("report", name)."""
        sc, rep = request.args.get("scope"), request.args.get("report")
        if sc and rep:
            return "Give scope or report, not both.", None
        if sc:
            return (None, ("services",)) if sc == "services" else ("Unknown scope.", None)
        if rep:
            return (None, ("report", rep)) if REPORT_RX.match(rep) else ("Unknown report.", None)
        return None, None

    def in_scope(keys, scope):
        if scope is None:
            return True
        if scope[0] == "report":
            return "rep:" + scope[1] in keys
        # a services report: "rep:" keys come only from the services platform's records (hostpat_detect.Day.add:
        # communications give "inf:"; a "cve:" can come from either, and a services record always adds its "rep:" too)
        return any(k.startswith("rep:") for k in keys)

    @app.route("/api/intel/pattern-lists/counts")
    def api_pattern_list_counts():
        """The three tiles' figures for a scope, drawn after the window (lazy): row counts of the three lists, the same
        rows the lists answer. Counts only (no code, no address)."""
        r = guard()
        if r is not None:
            return r
        err, scope = list_scope()
        if err:
            return jsonify(error=err), 400
        out, day = {}, None
        for tab in LIST_TABS:
            latest, rows = list_rows(tab, scope)
            day = latest["day"] if latest else None
            out[tab] = len(rows)
        return jsonify(day=day, ready=day is not None, **out)

    def list_rows(tab, scope=None):
        """(the latest complete day, its rows of one pattern list); each row also carries its infection names
        ("infections", for Explain the names) and its organisations as one readable text ("orgs_text", the files).
        scope: list_scope()'s, the rows of another page's data."""
        ds = days()
        latest = next((x for x in reversed(ds) if not x.get("partial")), ds[-1] if ds else None)
        if not latest:
            return None, []
        named = lambda keys: " + ".join(item_text(k) for k in keys)  # noqa: E731
        infs = lambda keys: [k.partition(":")[2] for k in keys if k.startswith("inf:")]  # noqa: E731
        if tab == "cross":
            rows = [{"code": x["xo_code"], "set": named(x["item_keys"]), "infections": infs(x["item_keys"]),
                     "organisations": [{"asn": o["asn"], "name": net_name(o["asn"]), "hosts": o["hosts"]} for o in x["organisations_affected"]],
                     "hosts": sum(o["hosts"] for o in x["organisations_affected"])} for x in hp.cross_rows(latest)
                    if in_scope(x["item_keys"], scope)]
        elif tab == "patterns":
            rows = [{"code": x["code"], "set": named(x["item_keys"]), "org": x["organisation"], "infections": infs(x["item_keys"]),
                     "organisations": [{"asn": x["organisation"], "name": net_name(x["organisation"]), "hosts": x["hosts"]}],
                     "hosts": x["hosts"]} for x in hp.org_rows(latest) if in_scope(x["item_keys"], scope)]
        else:
            rows = []
            for s in latest.get("shared") or []:
                _its, key = a_combination(s)
                if not key or not in_scope(_its, scope):   # 3c's full set: a scope counts the rows holding its item
                    continue
                rows.append({"code": key, "ip": str(s.get("ip") or ""), "set": named(_its), "infections": infs(_its),
                             "organisations": [{"asn": str(s.get("asn") or ""), "name": net_name(s.get("asn")), "hosts": 1}], "hosts": 1})
        for x in rows:
            x["orgs_text"] = "; ".join(f"{o['name']} {o['hosts']}" for o in x["organisations"])
        return latest, rows

    # the list's columns, as the window shows them and the CSV and the report hold them (key, heading)
    LIST_COLUMNS = {"patterns": [["code", "Pattern code"], ["set", "Exact set"], ["orgs_text", "Organisations"], ["hosts", "Hosts"]],
                    "cross": [["code", "Pattern code"], ["set", "Exact set"], ["orgs_text", "Organisations"], ["hosts", "Hosts"]],
                    "shared": [["ip", "Address"], ["set", "Exact set"], ["orgs_text", "Organisation"], ["code", "Combination"]]}
    LIST_TITLES = {"patterns": "Organisational patterns", "shared": "Abnormal issue counts", "cross": "Cross-organisation patterns"}

    @app.route("/api/intel/pattern-lists/<tab>/report")
    def api_pattern_list_report(tab):
        """The list behind a pattern tile as a report (PDF + CSV), as a pattern's section report (report() above)."""
        r = guard()
        if r is not None:
            return r
        if tab not in LIST_TABS:
            return jsonify(error="unknown list"), 404
        if not has_perm("export"):
            return jsonify(error="Your role cannot download reports (permission 'export')."), 403
        err, scope = list_scope()
        if err:
            return jsonify(error=err), 400
        latest, rows = list_rows(tab, scope)
        if not latest:
            return jsonify(error="No report day yet."), 404
        import reports_pdf
        names = sorted({n for x in rows for n in x["infections"] if n})
        enrich = ctx.get("enrich_names")
        enr, stats, note = enrich([(n, "") for n in names]) if enrich else ({}, {}, "")
        cols0 = [tuple(c) for c in LIST_COLUMNS[tab]]
        pdf_rows = ctx.get("pdf_rows") or (lambda cols, rs, e: (cols, rs))
        cols, prow = pdf_rows(cols0, [{k: x.get(k, "") for k, _ in cols0} for x in rows], enr)
        title = LIST_TITLES[tab] + ("" if scope is None else " with a services report" if scope[0] == "services"
                                    else f" with {item_text('rep:' + scope[1])}")
        file_base = ctx.get("file_base") or (lambda parts: "looking-glass_" + "_".join(re.sub(r"[^\w.-]+", "-", str(x)).strip("-")[:40] for x in parts if x))
        base = file_base([latest["day"], title])
        alone = request.args.get("format") == "pdf"
        one, many = ("pattern", "patterns") if tab in ("patterns", "cross") else ("address", "addresses")
        what = one if len(rows) == 1 else many
        spec = {"platform_label": "Organisational patterns", "csv_name": None if alone else f"{base}.csv", "title": title,
                "selection": "The whole list", "day": latest["day"], "generated_by": (ctx.get("signed_by") or (lambda u: u))(me()),
                "scope": (ctx.get("scope_text") or (lambda: ""))(), "demo": False,
                "intro": f"{len(rows):,} {what} in the list {title} on {latest['day']}.", "summary_points": [],
                "kpis": [(f"{len(rows):,}", "addresses" if tab == "shared" else "patterns"),
                         (f"{len({o['asn'] for x in rows for o in x['organisations']}):,}", "organisations"),
                         *([] if tab == "shared" else [(f"{sum(x['hosts'] for x in rows):,}", "hosts")])],     # shared: its addresses again
                "priorities": None, "enrichment": enr, "enrichment_stats": stats, "enrichment_note": note,
                "columns": cols, "rows": prow, "total": len(rows), "breakdowns": [], "charts": [], "glossary": [], "sources": []}
        pdf = reports_pdf.build(spec)
        respond = ctx.get("report_response")           # the one log entry of this download (data_access, by the rule)
        if respond:
            return respond(pdf, base, cols, prow)
        from flask import Response
        return Response(pdf, mimetype="application/pdf", headers={"Content-Disposition": f'attachment; filename="{base}.pdf"', "Cache-Control": "no-store"})

    # ---------------------------------------------------------------- the section's report (PDF + CSV), a download
    def report(sel, label):
        """reports_pdf.build on the section's rows, as report_downloads.api_insight_report_pdf builds a figure's report;
        the PDF and CSV helpers of report_downloads through ctx (pdf_rows, report_response, file_base, enrich_names)."""
        import reports_pdf
        rows = sel["shown"]
        names = sorted({n for r in rows for n in r.get("infections") or [] if n})
        enrich = ctx.get("enrich_names")
        enr, stats, note = enrich([(n, "") for n in names]) if enrich else ({}, {}, "")
        pdf_rows = ctx.get("pdf_rows") or (lambda cols, rs, e: (cols, [{k: ("; ".join(v) if isinstance(v, list) else v) for k, v in r.items()} for r in rs]))
        # the table's columns only (a row's per-item figures and its Across reports combination are not cells)
        cols, prow = pdf_rows(COLUMNS, [{k: r.get(k, "") for k, _ in COLUMNS} for r in rows], enr)
        prio = [r for r in rows if r["score"] >= 2][:15] or rows[:10]
        title = {"all": "The pattern's hosts", "across": "Hosts seen in more than one report"}.get(
            sel["section"], f"Hosts with {item_text(sel['section'][5:])}" if sel["section"].startswith("item:")
            else "Hosts with one combination across reports: " + combo_text(rows[0]["combo"]) if sel["section"].startswith("across:") and rows
            else "Hosts with one combination across reports" if sel["section"].startswith("across:")
            else f"Hosts in {net_name(sel['section'][4:])}")
        file_base = ctx.get("file_base") or (lambda parts: "looking-glass_" + "_".join(re.sub(r"[^\w.-]+", "-", str(x)).strip("-")[:40] for x in parts if x))
        base = file_base([sel["res"]["day"], label, sel["section"].replace(":", "-")])
        alone = request.args.get("format") == "pdf"
        spec = {"platform_label": "Organisational patterns", "csv_name": None if alone else f"{base}.csv", "title": title,
                "selection": label, "day": sel["res"]["day"], "generated_by": (ctx.get("signed_by") or (lambda u: u))(me()),
                "scope": (ctx.get("scope_text") or (lambda: ""))(), "demo": False,
                "intro": f"{shares.count(len(rows), 'host')} of {label} on {sel['res']['day']}.", "summary_points": [],
                "kpis": [(f"{len(rows):,}", "hosts"), (f"{sum(r['events'] for r in rows):,}", "events"),
                         (f"{len({x for r in rows for x in r['reports']}):,}", "reports"),
                         (f"{len({r['asn'] for r in rows}):,}", "networks"), (f"{sum(1 for r in rows if len(r['reports']) > 1):,}", "hosts in several reports")],
                "priorities": (["Host IP", "Follow-up", "Events", "Infections / categories", "Reports", "Network"],
                               [[r["ip"], "; ".join(r["followup"]) or "Monitor", f"{r['events']:,}", ", ".join(r["infections"]),
                                 ", ".join(r["reports"]), r["network"]] for r in prio], [0.12, 0.2, 0.07, 0.23, 0.23, 0.15]) if rows else None,
                "enrichment": enr, "enrichment_stats": stats, "enrichment_note": note,
                "columns": cols, "rows": prow, "total": len(rows), "breakdowns": [], "charts": [], "glossary": [], "sources": []}
        pdf = reports_pdf.build(spec)
        # the one log entry of this download: data_access (SENSITIVE, data_exported, by the route's rule), no second one
        respond = ctx.get("report_response")
        if respond:
            return respond(pdf, base, cols, prow)
        from flask import Response
        return Response(pdf, mimetype="application/pdf", headers={"Content-Disposition": f'attachment; filename="{base}.pdf"', "Cache-Control": "no-store"})

    @app.route("/api/intel/patterns/<code>/table/report")
    def api_pattern_table_report(code):
        r = guard()
        if r is not None:
            return r
        if not has_perm("export"):
            return jsonify(error="Your role cannot download reports (permission 'export')."), 403
        err, sel = select(code, request.args.get("org"), request.args.get("section") or "all")
        if err:
            return jsonify(error=err), sel
        return report(sel, (code or "").strip().upper() + (f" in {net_name(request.args.get('org'))}" if request.args.get("org") else ""))

    @app.route("/api/intel/pattern-pairs/table/report")
    def api_pair_table_report():
        r = guard()
        if r is not None:
            return r
        if not has_perm("export"):
            return jsonify(error="Your role cannot download reports (permission 'export')."), 403
        err, sel = select(pair=str(request.args.get("key") or "")[:420], section=request.args.get("section") or "all")
        if err:
            return jsonify(error=err), sel
        return report(sel, "a pair from Looking Glass asks")

    # the heavy-request limits (request_limits.py: app.py lists exact paths only, request_limits.py:51); these four
    # read a day's events in memory and the reports build a PDF, so they count in the same per-person books
    import request_limits
    for rule in ("/api/intel/patterns/<code>/table", "/api/intel/pattern-pairs/table",
                 "/api/intel/patterns/<code>/table/report", "/api/intel/pattern-pairs/table/report",
                 "/api/intel/pattern-lists/<tab>", "/api/intel/pattern-lists/<tab>/report",
                 "/api/intel/pattern-lists/counts"):
        request_limits.heavy_rule(app, rule)

    # Make analyst code holds exactly the section's hosts: hostpat_more.pattern_hosts asks this selection
    import hostpat_more
    hostpat_more.TABLE_SELECT = select
    hostpat_more.TABLE_COUNTS = counts                   # the finding's pattern panel: its counts, every kept day
    hostpat_more.TABLE_PANEL = panel                     # ... and as each role sees them, with readable names
    return {"select": select, "section_rows": section_rows, "counts": counts, "find": find}
