# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One issue of an organisational pattern in the Intel gathered window (lgolink2; the user, 2026-12-09: "Open the
pattern" opens the Intel gathered window). Read only, one route, no new data read:

  GET /api/intel/patterns/<P-id or LG-O>/intel?item=<inf:...|cve:...|rep:...>

The values come from the Intel gathered index already in memory (intel.Intel.index, the same counts /api/intel
gives), narrowed to the pattern's hosts that carry the item (hostpat_detect.drill over the kept days). The hosts are
used on the server to narrow the counts and never leave it: the answer has the shape of one entry of /api/intel's
reports (indicators, single / combinations, records) so the window draws it with the same cards.

- Who: as GET /api/intel/patterns/<pid> (hostpat.py): analysts and administrators (unmasked), researchers
  (definitions); every other role 403. ?view=researcher asks for the researcher's view (it can only narrow).
- The floor: per role exactly as the Intel gathered window does today (intel.held): a services (issues) value is shown
  only when 5 or more hosts carry it, for every role; a decoded beacon value only when 5 or more do, for a viewer who
  does not see hosts; no other value is held back. On top, the pattern routes' rules for a researcher (hostpat.py,
  F1 / F2): only an item the unticked pattern lists may be asked (else 400), and an item fewer than 5 of the pattern's
  hosts carry answers "fewer than 5" and nothing else.
- Host keys (the Architect's L3): hostpat's addresses (unusual_detect.device_of: str(src_ip) or str(ip)) and the
  index's hosts (intel.py: src_ip, ip) are compared as strings. A pattern none of whose hosts is in the index answers
  state "not_in_memory" with its words, never zero counts.
- lgolink3 (the user, 2026-12-09: "so we will have the normal intel page for researchers how the intel pattern
  analysis and code selection is"): every item is answered as Intel gathered answers it, with the pattern's hosts as
  the scope and the SAME functions: an infection or CVE per report (intel.Intel.gathered's shape: indicators,
  combinations or single, each set with its LG-C code from intel.combo_code through small_codes.code_for, registered
  with intel.Intel._shown); a services report item (rep:...) from the services index (services_intel.ServicesIntel:
  its pattern fields as the indicator kinds, its exact sets with intel.combo_code("services", ...) as gathered() does,
  values and sets shown at MIN_HOSTS of the pattern's hosts). An item none of whose pattern hosts is in memory:
  not_in_memory, as before.
- lgolink3: GET /api/intel/patterns/<code>/across: "Across reports" for the pattern's hosts, in /api/intel's across
  shape: each host's exact cross-report pattern (services_intel.host_pattern), the patterns at MIN_HOSTS hosts with
  their LG-X code (intel.cross_code through small_codes.code_for) and what those hosts carry (ServicesIntel.carried),
  and the sets of reports.
- lgolink3: <A- key> is an infection combination of the Abnormal issue counts tab (hostpat_detect.combination_key),
  on the latest kept day: the abnormal-count addresses carrying exactly those infection names; only one of its inf:
  items may be asked; under the floor (or unknown) 404; then the same states and floor as a pattern.
- Counts only, no host-level data: not in the data-access log (g.data_access_skip). Researcher answers through the
  researchers' text masking only for its own words (label, title, state text); the values are Intel gathered's own,
  already masked by intel's value path for the role (lgolink3b), never masked twice. The pattern's own code is its
  LG-O; the sets in it carry Intel gathered's own LG-C / LG-X codes (lgolink3, the lead's point (b)).
"""
import collections
import json
import os
import re

from flask import abort, g, jsonify, request

import across_tally
import hostpat_detect as hp

# A-: an infection combination; LG-XO: a cross-organisation match (lgolink3)
# LG-KP (2026-12-11, the user: a Known pattern's issues "0 records", no drill-down): a Known pattern, its hosts on the
# report day that carry every item (combos_pattern.hosts_on), as its row on the asks list (hostpat_more.KP_KEY)
PID_RX = re.compile(r"^(?:P-[0-9A-F]{10}|LG-O-[0-9A-F]{8}|LG-XO-[0-9A-F]{8}|LG-(?:AB|KP)-[0-9A-F]{10})$")
ITEM_RX = re.compile(r"^(?:inf|rep|cve):[^\x00-\x1f]{1,200}$")
COMBOS_SHOWN = 12                     # as intel.Intel.gathered
NOT_IN_MEMORY = ("None of the pattern's hosts that carry it is in the report days held in memory, so there is "
                 "nothing to gather for it right now. The Organisational pattern item counts them over the kept days.")
REPORT_WORDS = ("A report, not a name with indicators: its hosts are counted here, its values are in the issues of "
                "the pattern.")


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def slots_for(by, item):
    """The index slots ({report: slot}) of one pattern item: inf:<name> -> ("infections", name lower case);
    cve:<id> -> ("issues", <id>), the name compared without case (hostpat upper-cases a CVE). [] when not in memory."""
    kind, _, name = item.partition(":")
    if kind == "inf":
        return [("infections", name.strip().lower(), by.get(("infections", name.strip().lower())) or {})]
    if kind == "cve":
        want = name.strip().upper()
        return [(sec, n, reps) for (sec, n), reps in by.items() if sec == "issues" and str(n).upper() == want]
    return []


def narrow(found, hosts, full):
    """found: [(section, name, {report: slot})]; hosts: the pattern's hosts carrying the item (strings). The counts of
    only those hosts, merged over the reports, in the shape of one /api/intel report entry. The floor as intel.held."""
    import intel as I
    vh = collections.defaultdict(collections.Counter)       # (kind, value) -> host -> records
    ch = collections.defaultdict(collections.Counter)       # items -> host -> records
    section, me = (found[0][0], I._norm(found[0][1])) if found else ("issues", "")
    for _sec, _n, reps in found:
        for slot in reps.values():
            for key, per in slot["vh"].items():
                for h, n in per.items():
                    if str(h) in hosts:
                        vh[key][str(h)] += n
            for items, per in slot["ch"].items():
                for h, n in per.items():
                    if str(h) in hosts:
                        ch[items][str(h)] += n
    records = sum(sum(per.values()) for per in ch.values())
    devices = len({h for per in ch.values() for h in per})
    total = records or 1
    by_kind = collections.defaultdict(collections.Counter)
    for (kind, v), per in vh.items():
        if I._norm(v) != me:                                 # not itself, as gathered()
            by_kind[kind][v] = sum(per.values())
    kinds = []
    for k, c in by_kind.items():
        rare = I.held(section, k, c, {"vh": vh}, full)       # the window's own rule, per role (L2)
        hidden = len(rare)
        if rare:
            c = collections.Counter({v: n for v, n in c.items() if v not in rare})
        if c or hidden:
            kinds.append({"kind": k, "distinct": len(c), "hidden": hidden,
                          "values": [{"value": v, "count": n, "share": round(n / total, 4), **I.hosts(vh.get((k, v)))}
                                     for v, n in c.most_common(I.TOP)]})
    kinds.sort(key=lambda k: (k["kind"] in I.NO_LEADS, -k["distinct"]))
    combo_n = collections.Counter({items: sum(per.values()) for items, per in ch.items()})
    combos = [{"items": list(items), "count": n, "share": round(n / total, 4), **I.hosts(ch.get(items))}
              for items, n in combo_n.most_common(COMBOS_SHOWN)]
    single = None
    if len(combo_n) < 2:
        single, combos = (combos[0] if combos else None), []
    return {"records": records, "devices": devices, "indicators": kinds, "combinations": combos, "single": single,
            "combinations_total": len(combo_n),
            "combo_of": "C2 domain, DNS lookup, TLS name, user agent and tags" if section == "infections"
            else "associated tags and CVEs"}


def per_report(found, hosts, full, sees):
    """Intel gathered's gathered() per report (intel.py :497-532), each report's slot narrowed to the pattern's hosts:
    the same held() rule, the same combination codes (intel.combo_code, small_codes.code_for counted on the whole
    report as gathered() counts them), registered as shown (intel.Intel._shown) so an analyst can resolve them."""
    import intel as I
    import small_codes
    out, shown = [], []
    for sec, name, reps in found:
        for rep, slot in reps.items():
            part = narrow([(sec, name, {rep: slot})], hosts, sees)
            if not part["records"]:
                continue
            for c in part["combinations"] + ([part["single"]] if part["single"] else []):
                items = tuple(c["items"])
                c["code"] = small_codes.code_for(I.combo_code(sec, name, rep, items), len(slot["ch"].get(items) or ()), sees)
            shown.append((sec, name, rep, [c["items"] for c in part["combinations"] + ([part["single"]] if part["single"] else [])]))
            out.append({"report": rep, "name": name, "section": sec, **part})
    out.sort(key=lambda r: -r["records"])
    return out, shown


def services_item(sv, base, hosts, sees, min_hosts=None):
    """One services report on the pattern's hosts, as ServicesIntel.gathered / intel_view (services_intel.py :280-390)
    give it, with the pattern's hosts as the scope: its pattern fields as indicator kinds (a value shown when MIN_HOSTS
    of these hosts share it and the report's own showable rule allows it), its exact sets (projected on the shown
    items, at MIN_HOSTS hosts) with intel.combo_code("services", base, base, labels). None when none of the hosts is
    in it.
    min_hosts (lgolink3d, the lead's spec 2026-12-10): the fewest of these hosts an exact set needs to be listed;
    SI.MIN_HOSTS unless the window is exact (1), so combinations_total and the rows come from one rule. Lifted, a value
    under the floor is shown only when it is a CVE name (never any other value: items and counts only, never a host)."""
    import intel as I
    import services_intel as SI
    import small_codes
    least = SI.MIN_HOSTS if min_hosts is None else max(1, int(min_hosts))
    data = sv.index()
    base = SI.sibling(base)
    matched = {str(h) for h in data["hosts"].get(base, set())} & hosts
    if not matched:
        return None
    allowed = data["showable"].get(base, set())
    vals = {it: collections.Counter({str(h): n for h, n in per.items() if str(h) in matched})
            for it, per in data["vals"].get(base, {}).items()}
    vals = {it: c for it, c in vals.items() if c}
    lifted = least < SI.MIN_HOSTS
    show = {it for it, c in vals.items() if (it in allowed and len(c) >= SI.MIN_HOSTS)
            or (lifted and bool(SI.CVE_NAME.match(str(it[1]))))}
    combo_h = collections.defaultdict(collections.Counter)
    for items, per in data["combo_hosts"].get(base, {}).items():
        p = tuple(i for i in items if i in show)
        for h, n in per.items():
            if str(h) in matched:
                combo_h[p][str(h)] += n
    records = sum(sum(c.values()) for c in combo_h.values())
    total = records or 1
    fields = data["fields"].get(base) or []
    by, hidden = collections.defaultdict(list), collections.Counter()
    for (lbl, v), c in vals.items():
        if (lbl, v) in show:
            by[lbl].append({"value": v, "count": sum(c.values()), "share": round(sum(c.values()) / total, 4),
                            "hosts": len(c), "repeat_hosts": SI._repeat(c)})
        else:
            hidden[lbl] += 1
    kinds, seen = [], set()
    for f in fields:
        lbl = f["label"] if f["kind"] != "tags" else "Tag"
        if lbl in seen or not (by.get(lbl) or hidden.get(lbl)):
            continue
        seen.add(lbl)
        rows = sorted(by.get(lbl, []), key=lambda r: -r["hosts"])
        kinds.append({"kind": lbl, "distinct": len(rows), "hidden": hidden.get(lbl, 0), "field": f["field"], "how": f["kind"],
                      "values": rows[:I.TOP]})
    combos, small = [], 0
    for items, ch in sorted(combo_h.items(), key=lambda kv: -sum(kv[1].values())):
        if not items:
            continue
        if len(ch) < least:
            small += 1
            continue
        labels = [SI._label(i) for i in items]
        n = sum(ch.values())
        combos.append({"items": labels, "count": n, "share": round(n / total, 4), "hosts": len(ch), "repeat_hosts": SI._repeat(ch),
                       "code": small_codes.code_for(I.combo_code(SI.SECTION, base, base, labels), len(ch), sees)})
        if len(combos) >= COMBOS_SHOWN:
            break
    hook = sv.ctx.get("on_codes")
    if hook and combos:
        try:
            hook(SI.SECTION, base, base, [c["items"] for c in combos])
        except Exception:                                  # noqa: BLE001  (bookkeeping never breaks the window)
            pass
    single = None
    if len(combos) == 1 and not small:
        single, combos = combos[0], []
    title = getattr(sv, "title_of", lambda n: n)(base)          # the report's readable title (services_kb.py sets it)
    return {"report": base, "name": base, "title": title, "section": SI.SECTION, "records": records, "devices": len(matched),
            "indicators": kinds, "combinations": combos, "single": single, "combinations_total": len(combos) + small,
            "combinations_small": small, "combo_of": "pattern items"}


def holds_set(pattern, need):
    """lgolink3c: a host's cross-report pattern (services_intel.host_pattern) holds every infection of need."""
    names = {str(v)[len("Infection: "):].lower() for _r, items in pattern for v in items if str(v).startswith("Infection: ")}
    return need <= names


def across(sv, hosts, sees, carried=True, need=None, min_hosts=None, base=None):
    """"Across reports" for the pattern's hosts in /api/intel's across shape (intel.js acrossView): each host's exact
    cross-report pattern (services_intel.host_pattern: per services report its shown items, per sinkhole report it
    calls its infections), the patterns at MIN_HOSTS hosts with intel.cross_code through small_codes.code_for, what
    those hosts carry (ServicesIntel.carried), and the sets of reports at MIN_HOSTS hosts.
    need (lgolink3c, a pattern window): the set's infection names; a combination counted only when it holds every one
    (a superset of the set's infections, as matched). The index may hold another day of a host than the row's day, and
    a combination of such a day without the set is not the pattern's (the user's 364-366.png).
    min_hosts (lgolink3d, the lead's spec 2026-12-10): the fewest devices a combination or a set of reports needs to be
    listed; SI.MIN_HOSTS unless the window is exact (1), so the totals and the rows come from one rule (LG-XO-4F44499F:
    "3 exact patterns", none shown); lifted, an item under the floor is named only when it is a CVE name (host_pattern).
    Items and counts only: never a host.
    lgolink3d (the user: "5 host rule for across reports should also be lifted its across reports"): EVERY pattern
    window's Across (LG-O and P- too) lists from svc_patterns.ACROSS_MIN_DEVICES devices unless min_hosts says
    otherwise, and names each host's items by svc_patterns.across_shows (host_pattern lifted).
    base: the row the hosts are of (set_base, with its "code"): each set of two or more reports then has its code."""
    need = {str(n).lower() for n in need or ()}
    import intel as I
    import services_intel as SI
    import small_codes
    import svc_patterns as SP
    least = SP.ACROSS_MIN_DEVICES if min_hosts is None else max(1, int(min_hosts))
    data = sv.index()
    known = {str(h): h for h in data["host_reports"]} | {str(h): h for h in data["sink_rep"]}
    hs = [known[h] for h in hosts if h in known]
    if need:      # only the set's infections a sinkhole report of the index names for these hosts can be asked of it
        seen = {str(n).lower() for h in hs for names in (data["sink_rep"].get(h) or {}).values() for n in names}
        need = need & seen
    sets = collections.Counter(tuple(sorted(set(data["host_reports"].get(h, ())) | set(data["sink_rep"].get(h, {})))) for h in hs)
    multi = sum(n for s, n in sets.items() if len(s) > 1)
    set_rows, sets_total, _ = across_tally.split(sets, least, 10)
    report_sets = [{"reports": list(s), "devices": n, "share": n / max(1, len(hs))} for s, n in set_rows]
    xp, xph = collections.Counter(), collections.defaultdict(list)
    for h in hs:
        pat = SI.host_pattern(data, h, lifted=True)
        if need and not holds_set(pat, need):
            continue
        if len(pat) > 1:
            xp[pat] += 1
            xph[pat].append(h)
    cross = []
    rows, cross_total, smaller = across_tally.split(xp, least, 8)       # the 8 largest, and what is not listed
    notes = SI.group_notes(data, xph)
    for pattern, n in rows:
        parts = [{"report": r, "items": list(items)} for r, items in pattern]
        x = {"parts": parts, "devices": n, "share": n / max(1, multi), "note": notes.get(pattern, ""),
             "code": small_codes.code_for(I.cross_code(SI.SECTION, parts[0]["report"], [(p["report"], p["items"]) for p in parts]), n, sees)}
        if carried:
            try:
                x["carries"] = sv.carried(xph[pattern], data)
            except Exception:                              # noqa: BLE001  (the card shows without its summary line)
                pass
        cross.append(x)
    hook = sv.ctx.get("on_codes")
    if hook and cross:
        try:
            for x in cross:
                hook(SI.SECTION, x["parts"][0]["report"], None, [[(p["report"], p["items"]) for p in x["parts"]]])
        except Exception:                                  # noqa: BLE001
            pass
    # every report named here by its readable title (the lead, lgolink3c: never a raw report id; intel.js rn() reads
    # labels): a services report by sv.title_of, a sinkhole report as named
    title = getattr(sv, "title_of", lambda n: n)
    named = {r for s in report_sets for r in s["reports"]} | {p["report"] for x in cross for p in x["parts"]}
    kind, svc = getattr(sv, "kind_of", lambda n: ""), {r for h in hs for r in data["host_reports"].get(h, ())}
    # the groups over EVERY host of the pattern; one the index does not hold is in no report of that day (their number
    # says so), and of the devices in two or more reports, "without" carried no row's set (need)
    gone = len({str(h) for h in hosts}) - len(hs)
    code_of, made = None, []
    if base:
        days = sorted({*(data.get("days") or ()), *(data.get("comms_days") or ())})
        note = "" if days in ([], [base["day"]]) else f"The pattern's devices are those of {base['day']}, their reports those of {', '.join(days)}."
        code_of, made = SI.set_codes([SI.PATTERN + base["code"], *base["items"]], base["orgs"], sees, note)
    tally = across_tally.of_sets({**sets, (): gone + sets.get((), 0)}, lambda r: title(r) or r if r in svc else r,
                                 lambda r: kind(r) if r in svc else "Sinkhole reports", least, code_of=code_of)
    SI.record_sets(hook, made)
    return {"held": small_codes.HELD, "devices": len(hs), "multi_devices": multi, "cross_combos": cross, "cross_combos_total": cross_total,
            "cross_combos_smaller": smaller, "cross_combos_without": max(0, multi - sum(xp.values())), "tally": tally,
            "report_sets": report_sets, "report_sets_total": sets_total,
            "labels": {r: title(r) or r for r in sorted(named)},
            "shared": [], "shared_total": 0, "days": data.get("days") or []}


def install(app, ctx):
    """ctx: base_dir, has_perm, days (hostpat.install's: the kept day results), intel (optional: the Intel; else the
    running one, intel._INSTANCE)."""
    has_perm = ctx["has_perm"]
    data = os.path.join(ctx["base_dir"], "data", "hostpat")

    def the_intel():
        if ctx.get("intel") is not None:
            return ctx["intel"]
        import intel as I
        return I._INSTANCE["intel"]

    def the_services():
        """The running services index (services_intel._INSTANCE, set by ServicesIntel.__init__), or ctx "services"."""
        if ctx.get("services") is not None:
            return ctx["services"]
        import services_intel as SI
        return getattr(SI, "_INSTANCE", {}).get("svc")

    def analyst():
        return has_perm("unmasked")

    def researcher():
        return has_perm("definitions")

    def full_view():
        return analyst() and request.args.get("view") != "researcher"

    def sees_hosts():
        import small_codes
        return small_codes.viewer_sees_hosts()

    def masked(obj):
        """lgolink3b (the lead, 2026-12-09: the window shows exactly the values Intel gathered gives the role): the
        values, sets, per-report entries and Across reports come from intel's and services_intel's own value paths,
        already masked there for every role (intel.py:243-264: C2 domains as reported, constituency names masked,
        the rest hostmask'ed), so they are NOT masked again. Only this route's own words are passed through the
        researchers' text masking: the report title and the state text (no host is in them; a guard). The item label
        is a kind name (an infection, issue or CVE name): through privacy.kept_name (hostpat.kind_name, lgolink3c; the
        user: "smh warned you about the masking bit"), never the value masking."""
        import hostpat
        import privacy
        out = dict(obj)
        for k in ("title", "text"):
            if isinstance(out.get(k), str):
                out[k] = privacy.mask_text(out[k], role="researcher")
        if isinstance(out.get("label"), str):
            out["label"] = hostpat.kind_name(out["label"])
        return out

    def cross_match(code, ds):
        """(pattern id, its matched organisations, the day) of an LG-XO code on the latest kept day that has it
        (hp.cross_rows), else ("", set(), None). The organisations are the MATCHED ones (hp.cross_orgs: 1 or more
        hosts with exactly the set, every one named; the lift, lgolink3c)."""
        for r in reversed(ds):
            for row in hp.cross_rows(r):
                if row.get("xo_code") == code:
                    p = next(x for x in r["patterns"] if x["id"] == row["pattern"])
                    floor = (r.get("config") or hp.config())["floor"]
                    return row["pattern"], set(hp.cross_orgs(r, p, floor)), r
        return "", set(), None

    def lifted(code):
        """lgolink3c (the user: "i said that 5 or more should be lifted for the two so it can show one host in each
        organisation that has that category for both"): a Cross-organisation (LG-XO) or Abnormal issue counts (LG-AB)
        window: its counts exact for every role, every organisation named. An LG-O or P- window keeps the floor."""
        return code.startswith(("LG-XO-", "LG-AB-"))

    def window_base(code, ds, org=""):
        """lgolink3c (the user: "the amount that matches in every organisation"; "strange very strange how come we have
        another infection in there in across reports"): the ONE host base of a pattern window, as its row counts it,
        on the row's own day (never every kept day, never an alias's hosts):
        - LG-XO: the hosts whose set EQUALS the matched set (the row's own rule, hostpat_detect.exact_networks :578), in
          the MATCHED organisations only (hp.cross_orgs); per organisation and the Match = hp.cross_tally, as the row.
        - LG-O: that day's hosts with exactly the set the Organisational row shows (hp.shown_keys, hp.exact_hosts; E1),
          in the row's organisation when the page names it (org), else in every organisation that day.
        The same base for every role (the floor is lifted on the Cross-organisation tab, lifted()).
        - LG-KP (2026-12-11): the report day's hosts that carry EVERY item of the Known pattern (combos_pattern.hosts_on,
          the Executive's and the search's own rule), when its row is listed (hostpat_more.KP_KEY).
        org (2026-12-11, the user: "the organisations listed are also useless"): one organisation's part of an LG-XO or
        LG-KP window too, as an LG-O row's: the base's hosts in that organisation only (an LG-XO's figures then that
        organisation's, no Match).
        Returns {"pattern", "day", "hosts" (strings), "orgs" {asn: n}, "match" (LG-XO) or None, "items" (the set or
        core)}, or None when no kept day has the code."""
        if code.startswith("LG-KP-"):
            import combos_pattern as CP
            import hostpat_more
            if not (hostpat_more.KP_KEY and hostpat_more.KP_KEY(code)):
                return None
            entry = CP.entry_of(code, ds)
            res = next((r for r in ds if entry and r.get("day") == entry.get("row_day")), None)
            if res is None:
                return None
            asn = res.get("asn_of") or {}
            hosts = {h for h in CP.hosts_on(res, entry) if not org or str(asn.get(h) or "unknown") == org}
            orgs = collections.Counter(str(asn.get(h) or "unknown") for h in hosts)
            return {"pattern": code, "day": res["day"], "hosts": hosts, "orgs": dict(orgs), "match": None,
                    "items": list(entry["items"])}
        for r in reversed(ds):
            asn = r.get("asn_of") or {}
            net = lambda ip, asn=asn: str(asn.get(ip) or "unknown")  # noqa: E731
            if code.startswith("LG-XO-"):
                row = next((x for x in hp.cross_rows(r) if x.get("xo_code") == code), None)
                if row is None:
                    continue
                p = next(x for x in r["patterns"] if x["id"] == row["pattern"])
                floor = (r.get("config") or hp.config())["floor"]
                orgs = hp.cross_orgs(r, p, floor)
                want = sorted(p["items"])
                hosts = {str(ip) for ip in hp.exact_hosts(r, p, orgs)}       # the one shared base (pick() too)
                if org:                                    # one matched organisation's part (its own figures)
                    if org not in {str(a) for a in orgs}:
                        return None
                    hosts = {h for h in hosts if net(h) == org}
                    return {"pattern": p["id"], "day": r["day"], "hosts": hosts, "orgs": {org: len(hosts)},
                            "match": None, "items": want}
                return {"pattern": p["id"], "day": r["day"], "hosts": hosts, "orgs": dict(orgs),
                        "match": hp.cross_tally(orgs), "items": want}
            p = next((x for x in r["patterns"] if (x.get("code") or hp.pattern_code(x["items"])) == code), None)
            if p is None:
                continue
            # E1 (the user: "Counts use only hosts with exactly the matched set"; the lead: "the exact count, the
            # window, the table, the code and the CSV all use the set the row SHOWS (the core when 2+ items, else the
            # seed)"): the hosts with exactly the shown set, in the row's organisation when named (hp.exact_hosts)
            keys = hp.shown_keys(p)
            hosts = {str(ip) for ip in hp.exact_hosts(r, p, [org] if org else None, keys=keys)}
            orgs = {}
            for ip in hosts:
                orgs[net(ip)] = orgs.get(net(ip), 0) + 1
            return {"pattern": p["id"], "day": r["day"], "hosts": hosts, "orgs": orgs, "match": None, "items": keys}
        return None

    def org_arg():
        """The row's organisation the page names (?org=<AS number>), or ""."""
        o = str(request.args.get("org") or "").strip()
        return o if re.fullmatch(r"\d{1,10}", o) else ""

    def resolve(code, ds):
        """(pattern id, its finding key, alias) of a P-id or an LG-O code; ("", "", alias) when no kept day has it."""
        alias = (_read(os.path.join(data, "findings.json")) or {}).get("alias") or {}
        pid = code
        if code.startswith("LG-XO-"):
            pid = cross_match(code, ds)[0]
        elif code.startswith("LG-O-"):
            pid = next((p["id"] for r in reversed(ds) for p in r["patterns"]
                        if (p.get("code") or hp.pattern_code(p["items"])) == code), "")
        return pid, alias.get(pid, pid) if pid else "", alias

    def kept(code):
        """notes.PATTERN_KEPT (the Architect, lgolink2 L1): an LG-O code is accepted on a note only when the pattern is
        in the kept days (complete days) with the floor or more hosts on one of them, at this moment."""
        code = hp.canon_code(code)                       # lgolink3d: an old A- key is its LG-AB row
        ds = [r for r in ctx["days"]() if not r.get("partial")]
        if hp.AB_CODE_RX.match(code):       # lgolink3c (the lead): an abnormal row's key on a kept day
            return any(x["key"] == code for r in ds for x in hp.shared_combinations(r)["rows"])
        if hp.KP_CODE_RX.match(code):       # a Known pattern (2026-12-11): its row on the report day's asks list
            import hostpat_more
            return bool(hostpat_more.KP_KEY and hostpat_more.KP_KEY(code))
        if not (hp.PATTERN_CODE_RX.match(code) or hp.CROSS_CODE_RX.match(code)):
            return False
        if code.startswith("LG-XO-"):                  # lgolink3: a match on a kept day (2+ organisations at the floor)
            return bool(cross_match(code, ds)[0])
        pid, key, alias = resolve(code, ds)
        floor = hp.config()["floor"]
        return bool(pid) and any(p["n"] >= floor for r in ds for p in r["patterns"]
                                 if p["id"] == pid or alias.get(p["id"]) == key)

    import notes as _notes
    _notes.PATTERN_KEPT = kept

    def combo_hosts(pid, ds):
        """(the combination's FULL set as item keys, its addresses as strings) on the latest kept day: the addresses
        carrying exactly that set (the row's own rule, hp.abnormal_keys; never the all-days drill); (None, set())."""
        latest = ds[-1] if ds else {}
        keys, hosts = None, set()
        for s in latest.get("shared") or []:
            ks = hp.abnormal_keys(s)
            if ks and hp.combination_key(ks) == pid:
                keys = ks
                hosts.add(str(s.get("ip")))
        return keys, hosts

    def set_base(code, orgs, ds=None):
        """The hosts of a pattern window with what its codes for sets of reports say of them: {"code", "day", "hosts",
        "items", "orgs"}; None when no kept day has the code. orgs: one AS number, a match's, or none."""
        ds = [r for r in ctx["days"]() if not r.get("partial")] if ds is None else ds
        if code.startswith("LG-AB-"):
            items, hosts = combo_hosts(code, ds)
            return {"code": code, "day": ds[-1].get("day"), "hosts": hosts, "items": items, "orgs": []} if items else None
        b = window_base(code, ds, orgs[0] if len(orgs) == 1 else "")
        # a match stands for the organisations it is in; any other pattern for the one asked for, or for every one
        return b and {"code": code, "day": b["day"], "hosts": b["hosts"], "items": b["items"],
                      "orgs": sorted(str(a) for a in b["orgs"]) if code.startswith("LG-XO-") else list(orgs)}

    import combos_pattern
    combos_pattern.HOOKS["base"] = set_base

    @app.route("/api/intel/patterns/<pid>/across")
    def api_pattern_across(pid):
        """lgolink3 (the lead's point (c)): Across reports for the pattern's hosts (every host of the pattern over the
        kept days, or a combination's addresses), counts and codes only."""
        if not (analyst() or researcher()):
            abort(403)
        pid = hp.canon_code(pid)                      # lgolink3d: an old A- key opens its LG-AB row
        if not PID_RX.match(pid):
            abort(404)
        g.data_access_skip = True                     # counts only, every role
        ds = [r for r in ctx["days"]() if not r.get("partial")]
        floor = hp.config()["floor"]
        full = full_view()
        exact = full or lifted(pid)                    # lgolink3c: these two tabs' windows exact for every role
        need = None
        if pid.startswith("LG-AB-"):
            names, hosts = combo_hosts(pid, ds)
            if not names or not hosts:                 # every combination is a row (the floor lifted)
                return jsonify(error="No such combination on the latest kept day."), 404
            code = pid
        elif pid.startswith("LG-KP-"):                 # a Known pattern (2026-12-11): its hosts on its row's day
            code = pid
            b = window_base(code, ds, org_arg())
            if b is None:
                return jsonify(error="No such Known pattern on the report day."), 404
            hosts = b["hosts"]
            if not exact and len(hosts) < floor:       # one organisation's part under the floor, for a researcher
                return jsonify(masked({"pattern": code, "state": "fewer", "total": hp.floored(len(hosts), floor)}))
        else:
            code = pid
            pid, key, alias = resolve(pid, ds)
            if not pid or not (lifted(code) or any(p["n"] >= floor for r in ds for p in r["patterns"]
                                                   if p["id"] == pid or alias.get(p["id"]) == key)):
                return jsonify(error="No such pattern in the kept days."), 404
            if code.startswith("LG-"):                 # lgolink3c: the row's own hosts on the row's day (window_base)
                b = window_base(code, ds, org_arg())
                if b is None:
                    return jsonify(error="No such pattern in the kept days."), 404
                hosts, need = b["hosts"], {i[4:] for i in b["items"] if i.startswith("inf:")}
                total = len(hosts)
            else:                                      # a P- id (older links): the pattern over the kept days
                d = hp.drill(ds, key, (), alias)
                hosts, total = {str(h) for v in d["days"].values() for h in v}, d["total"]
            if not exact and total < floor:
                return jsonify(masked({"pattern": code, "state": "fewer", "total": hp.floored(total, floor)}))
        sv = the_services()
        if sv is None:
            out = {"pattern": code, "state": "not_in_memory", "text": NOT_IN_MEMORY}
            return jsonify(out if full else masked(out))
        # lgolink3d (the user: "5 host rule for across reports should also be lifted its across reports"): every
        # pattern window's Across lists from svc_patterns.ACROSS_MIN_DEVICES devices (counts only, no hosts)
        out = {"pattern": code, "state": "ok",
               "across": across(sv, hosts, sees_hosts(), need=None if pid.startswith(("LG-AB-", "LG-KP-")) else need,
                                base=set_base(code, [org_arg()] if org_arg() else [], ds) if code.startswith("LG-") else None)}
        return jsonify(out if full else masked(out))

    @app.route("/api/intel/patterns/<pid>/intel")
    def api_pattern_intel(pid):
        if not (analyst() or researcher()):
            abort(403)
        pid = hp.canon_code(pid)                      # lgolink3d: an old A- key opens its LG-AB row
        if not PID_RX.match(pid):
            abort(404)
        asked = request.args.getlist("item")
        if len(asked) != 1 or not ITEM_RX.match(asked[0] or ""):
            return jsonify(error="Ask for one item of the pattern, as the pattern lists it."), 400
        item = asked[0]
        g.data_access_skip = True                     # counts only, every role: no host-level data in the answer
        ds = [r for r in ctx["days"]() if not r.get("partial")]
        floor = hp.config()["floor"]
        full = full_view()
        exact = full or lifted(pid)                    # lgolink3c: these two tabs' windows exact for every role
        if pid.startswith("LG-AB-"):
            # lgolink3 (orgx PAGE_PATCH 3): an Abnormal issue counts combination (hp.combination_key), on the latest
            # kept day as the tab lists it: the abnormal-count addresses carrying exactly that set, read here on the
            # server (never sent). lgolink3c (the user: "carry all of it only the intel window cant also dissect like
            # how it already does?"): the FULL set, so each infection, services issue and CVE of it is its own item,
            # answered by the same value paths as every pattern (gathered, services_item); its counts exact (lifted)
            keys, hosts = combo_hosts(pid, ds)
            if not keys or not hosts:
                return jsonify(error="No such combination on the latest kept day."), 404
            if item not in keys:
                return jsonify(error="Ask for one item of the combination, as the row lists it."), 400
            out = {"pattern": pid, "item": item, "label": hp.item_label(item), "floor": floor, "analyst": full,
                   "total": len(hosts), "base": len(hosts), "day": (ds[-1] if ds else {}).get("day")}
            return item_answer(out, item, hosts, full, floor, exact)
        if pid.startswith("LG-KP-"):
            # a Known pattern (2026-12-11, the user: its issues showed "0 records" and nothing more): each of its items
            # answered as Intel gathered answers it, on the pattern's hosts (every host carries every item), the floor
            # kept for a researcher (a Known pattern lists at 5 or more hosts; one organisation's part may be fewer)
            b = window_base(pid, ds, org_arg())
            if b is None:
                return jsonify(error="No such Known pattern on the report day."), 404
            if item not in b["items"]:
                return jsonify(error="Ask for one item of the pattern, as the pattern lists it."), 400
            hosts = set(b["hosts"])
            out = {"pattern": pid, "item": item, "label": hp.item_label(item), "floor": floor, "analyst": full,
                   "day": b["day"], "base": len(hosts) if exact else hp.floored(len(hosts), floor)}
            if not exact and len(hosts) < floor:
                out.update(state="fewer", total=hp.floored(len(hosts), floor))
                return jsonify(masked(out))
            out["total"] = len(hosts)
            return item_answer(out, item, hosts, full, floor, exact)
        code = pid
        pid, key, alias = resolve(pid, ds)
        if not pid or not (lifted(code) or any(p["n"] >= floor for r in ds for p in r["patterns"]
                                               if p["id"] == pid or alias.get(p["id"]) == key)):
            return jsonify(error="No such pattern in the kept days."), 404
        if not exact and item not in set(hp.researcher_items(hp.drill(ds, key, (), alias), floor)):
            return jsonify(error="Ask for one item of the pattern, as the pattern lists it."), 400
        out = {"pattern": code if code.startswith("LG-") else pid, "item": item, "label": hp.item_label(item),
               "floor": floor, "analyst": full}
        if code.startswith("LG-"):
            # lgolink3c: the row's own hosts on the row's day (window_base) that carry the item; an LG-XO's per
            # organisation counts and its Match come with it, as the row has them
            b = window_base(code, ds, org_arg())
            if b is None:
                return jsonify(error="No such pattern in the kept days."), 404
            if lifted(code) and not full and item not in b["items"]:   # a researcher: the set's own items only
                return jsonify(error="Ask for one item of the pattern, as the pattern lists it."), 400
            own = next((r.get("items_of") or {} for r in ds if r["day"] == b["day"]), {})
            hosts = {h for h in b["hosts"] if item in (own.get(h) or ())}
            n = len(hosts)
            out.update(day=b["day"], base=len(b["hosts"]) if exact else hp.floored(len(b["hosts"]), floor))
            if b["match"] is not None:                 # an LG-XO: the row's own figures, exact, every organisation named
                out.update(match=b["match"], organisations=b["orgs"])
        else:                                          # a P- id (older links): the pattern over the kept days
            d = hp.drill(ds, key, (item,), alias)
            hosts, n = {str(h) for v in d["days"].values() for h in v}, d["total"]
        if not exact and n < floor:
            out.update(state="fewer", total=hp.floored(n, floor))
            return jsonify(masked(out))
        out["total"] = n if exact else hp.floored(n, floor)
        return item_answer(out, item, hosts, full, floor, exact)

    def item_answer(out, item, hosts, full, floor, exact):
        """One item of a window on its hosts: a services report item from the services index (services_item), any
        other (an infection, a CVE) from the Intel gathered index (gathered). The one tail every window uses."""
        if item.startswith("rep:"):
            # lgolink3 (the lead's point (a)): a services report item answered from the services index, as Intel
            # gathered answers that report, on the pattern's hosts (services_item)
            sv = the_services()
            part = services_item(sv, item[4:], hosts, sees_hosts(), min_hosts=1 if lifted(str(out.get("pattern") or "")) else None) if sv is not None else None
            if part is None:
                out.update(state="not_in_memory", text=NOT_IN_MEMORY)
                return jsonify(out if full else masked(out))
            if not exact and part["devices"] < floor:
                out.update(state="fewer", total=hp.floored(part["devices"], floor))
                return jsonify(masked(out))
            out.update(state="ok", **part, reports=[dict(part)], days=sv.index().get("days") or [])
            return jsonify(out if full else masked(out))
        return gathered(out, item, hosts, full, floor, exact)

    def gathered(out, item, hosts, full, floor, exact=None):
        """What comes with one item on these hosts (strings), from the Intel gathered index (L3: no host in memory =
        not_in_memory; a researcher under the floor = fewer, unless the window is exact: lifted())."""
        exact = full if exact is None else exact
        intel = the_intel()
        index = intel.index() if intel is not None else {"by": {}, "days": []}
        found = slots_for(index.get("by") or {}, item)
        in_index = {str(h) for _s, _n, reps in found for slot in reps.values() for per in slot["ch"].values() for h in per}
        matched = hosts & in_index
        out["days"] = index.get("days") or []
        if not matched:                                 # L3: never zero counts that read as "nothing found"
            out.update(state="not_in_memory", text=NOT_IN_MEMORY)
            return jsonify(out if full else masked(out))
        if not exact and len(matched) < floor:
            out.update(state="fewer", total=hp.floored(len(matched), floor))
            out.pop("days", None)
            return jsonify(masked(out))
        out.update(state="ok", **narrow(found, matched, sees_hosts()))
        # the same per-report entries and codes as Intel gathered (lgolink3, the lead's point (b)); registered as shown
        reps, shown = per_report(found, matched, full, sees_hosts())
        out["reports"] = reps
        for sec, name, rep, combos in shown:
            if combos and hasattr(intel, "_shown"):
                intel._shown(sec, name, rep, combos)
        return jsonify(out if full else masked(out))

    return {"narrow": narrow, "slots_for": slots_for, "kept": kept}
