# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Services on the researchers' page (the Definitions page): every publicly accessible / vulnerable services report as
something a researcher studies and defines, next to Infections and Issues.

The reports come from the report map (report_map.py: the "Services" section and its groups); an IPv6 report is shown
with its IPv4 twin (Accessible RDP = scan_rdp + scan6_rdp). For each one:

* what Shadowserver says: its title, severity and page, and what the report feed knows about that page (last updated,
  its fields; the description text only when the feed carries it: Shadowserver's wording, attributed);
* what Looking Glass says: the definition and "why it matters" of reference/service_reports.json;
* what the reports show here, over the services days in memory: hosts and records (counts only), and on those hosts
  the products, devices and versions, ports, severities, and the issues (CVEs, with CISA KEV / CVSS / EPSS, and the
  other tags), which link to the Issues section;
* the researchers' notes on it (notes.py, section "services");
* "Looking Glass asks": a new services report type, a changed one, an updated Shadowserver description.

Researchers never see a host: no address, host name, network or place is in any answer (checked by
tests/check_services_kb.py).

API (the Definitions permission, as the rest of the page): GET /api/kb/services, GET /api/kb/service?name=.
Installed from app.py: services_kb.install(app, ctx).
"""
import collections
import re
import threading
import time

from flask import jsonify, request

import being_worked
import index_refresh
import privacy
import reqjson
from report_map import sibling
from services import banner_mask
from services_intel import ISSUE, MARK, ORGS, SINK
from small_codes import viewer_sees_hosts
from svc_patterns import MIN_HOSTS

CACHE_SECONDS = 60             # kept for older callers; the cache now follows the days in memory (MAX_AGE_SECONDS)
MAX_AGE_SECONDS = 3600
TOP = 12
BANNER_LISTS = ("products", "devices", "versions")     # values read from the hosts' own banners
_STATS = {"at": 0.0, "data": None, "days": []}
_LOCK = threading.Lock()
# svcwarm4 (live 2026-12-10 after a restart: /api/kb/services 108 and 137 s, counted in the request beside the day loads):
# the route's figures through an index_refresh gate, as Intel gathered's: current ones as they are, out-of-date ones at
# once while counted again behind the page, none yet: counted in the background, the request "being worked out"
_DEF_GATE = index_refresh.Gate("services-definitions")


def _days_key(store):
    return tuple((k, getattr(d, "serial", 0), len(d.events)) for k, d in sorted(list(store.days.items())))


def _kept(store):
    """(current figures or None, earlier figures or None), each as (out, days). Read without _LOCK: _stats holds it for
    the whole count, and a request waiting for it would wait the count out (the test machine, 2026-12-10: a polling request took
    4.8 s instead of 1.5); one copy of the dict is read, so its fields belong together."""
    s = dict(_STATS)
    have = (s["data"], s["days"]) if s["data"] else None
    current = have if have and s.get("key") == _days_key(store) and time.time() - s["at"] < MAX_AGE_SECONDS else None
    return current, have


def stats_served(store, load_day=None):
    """_stats as the route serves it (see _DEF_GATE). Outside the running service (checks), counted at once as before."""
    fresh, stale = _kept(store)

    def build(cached_only=False):
        return _kept(store)[0] if cached_only else _stats(store, load_day)
    return _DEF_GATE.serve("all", fresh, stale, build)


def _stats(store, load_day=None):
    """report -> aggregates over the services days in memory (counts only; the host sets never leave this function).
    load_day() brings the current replay day into memory first (after a restart nothing is loaded until asked)."""
    with _LOCK:
        if load_day:
            try:
                load_day()
            except Exception:                              # noqa: BLE001  (the days already in memory still count)
                pass
        # kept while the same copies of the days are in memory (speed review, 2026-11-15: it was worked out again every
        # minute, 8 s and more on a busy day); an hour at most
        key = tuple((k, getattr(d, "serial", 0), len(d.events)) for k, d in sorted(list(store.days.items())))
        if _STATS["data"] and _STATS.get("key") == key and time.time() - _STATS["at"] < MAX_AGE_SECONDS:
            return _STATS["data"], _STATS["days"]
        acc = {}
        days = []
        # the day's own name is `day`, never `key`: the loop once reused `key` and the cache kept the last day's name
        # instead of the days' key, so it never hit (audit 2026-11-27, 8-1)
        for day, d in sorted(list(store.days.items())):
            n = 0
            for e in d.events:
                r = e.get("report") or ""
                x = acc.get(r)
                if x is None:
                    x = acc[r] = {"records": 0, "hosts": set(), "products": collections.Counter(), "devices": collections.Counter(),
                                  "versions": collections.Counter(), "ports": collections.Counter(), "severity": collections.Counter(),
                                  "issues": collections.defaultdict(set), "tags": collections.Counter(), "per_day": collections.Counter(),
                                  # the hosts behind each banner value (products, devices, versions): counted, never sent
                                  "vh": {k: collections.defaultdict(set) for k in BANNER_LISTS}}
                ip = e.get("ip")
                x["records"] += 1
                x["hosts"].add(ip)
                x["per_day"][str(day)] += 1
                # researchers never see a host: banners can carry the host's own name or address (review 2026-11-13)
                prod, vend, dtype, ver = (banner_mask(e.get(k) or "") for k in ("product", "vendor", "device_type", "version"))
                if prod:
                    x["products"][prod] += 1
                    x["vh"]["products"][prod].add(ip)
                dev = " ".join(v for v in (vend, dtype) if v)
                if dev:
                    x["devices"][dev] += 1
                    x["vh"]["devices"][dev].add(ip)
                if ver:
                    vv = f"{prod or vend or ''} {ver}".strip()
                    x["versions"][vv] += 1
                    x["vh"]["versions"][vv].add(ip)
                if e.get("port"):
                    x["ports"][f"{e['port']}/{(e.get('protocol') or '').lower() or '?'}"] += 1
                x["severity"][e.get("severity") or "unrated"] += 1
                for i in e.get("issues") or ():
                    x["issues"][i].add(ip)
                for t in e.get("tags") or ():
                    if not re.match(r"(?i)^cve-", t):
                        x["tags"][t] += 1
                n += 1
            days.append({"day": str(day), "records": n})
        out = {}
        for r, x in acc.items():
            # every value with its count (the cut to the top TOP is made by _merge, after a report and its IPv6 twin are
            # added up, so the full count of distinct values can be said beside the list: "Top 12 of 40", 2026-11-26)
            out[r] = {"records": x["records"], "hosts": len(x["hosts"]),
                      "products": x["products"].most_common(), "devices": x["devices"].most_common(),
                      "versions": x["versions"].most_common(), "ports": x["ports"].most_common(),
                      "severity": dict(x["severity"]), "tags": x["tags"].most_common(),
                      "issues": sorted(((i, len(h)) for i, h in x["issues"].items()), key=lambda t: -t[1]),
                      "per_day": dict(x["per_day"]),
                      "value_hosts": {k: {v: len(h - {"", None}) for v, h in vh.items()} for k, vh in x["vh"].items()}}
        if out:                                            # an empty answer is never kept: the day may still be loading
            _STATS.update(at=time.time(), data=out, days=days, key=key)
        return out, days


def _merge(parts, full=True):
    """The aggregates of a report and its IPv6 twin, added up (hosts are counted per report: a host on both counts twice).
    Each list is cut to its top TOP (issues 200); totals holds how many distinct values each list has in all.
    full=False (a viewer who does not see hosts, small_codes.viewer_sees_hosts): a banner value (product, device,
    version) is listed only when MIN_HOSTS hosts or more carry it, as everywhere else on the researchers' pages; the
    others are counted in held, never named."""
    out = {"records": 0, "hosts": 0, "severity": collections.Counter(), "per_day": collections.Counter(), "totals": {},
           "held": {}}
    lists = {k: collections.Counter() for k in ("products", "devices", "versions", "ports", "tags", "issues")}
    vhosts = {k: collections.Counter() for k in BANNER_LISTS}
    for p in parts:
        if not p:
            continue
        out["records"] += p["records"]; out["hosts"] += p["hosts"]
        out["severity"].update(p["severity"]); out["per_day"].update(p["per_day"])
        for k in lists:
            lists[k].update(dict(p[k]))
        for k in BANNER_LISTS:
            vhosts[k].update((p.get("value_hosts") or {}).get(k) or {})
    if not full:
        for k in BANNER_LISTS:
            small = [v for v in lists[k] if vhosts[k].get(v, 0) < MIN_HOSTS]
            for v in small:
                del lists[k][v]
            out["held"][k] = len(small)
    for k, c in lists.items():
        out[k] = c.most_common(TOP if k != "issues" else 200)
        out["totals"][k] = len(c)
    out["issue_names"] = list(lists["issues"])      # every issue, for counts that must not stop at the top 200 (exploited)
    out["severity"], out["per_day"] = dict(out["severity"]), dict(out["per_day"])
    return out


def install(app, ctx):
    """ctx: report_map (ReportMap), svc_store, load_day() (the current replay day into memory), report_info(name),
    notes (Notes), allowed(), cve_card(name), issues_kb(), collections() (report collections in the database);
    for the patterns (phase 2b): patterns (svc_patterns.Patterns), services_intel (services_intel.ServicesIntel),
    change_allowed() (may write, CSRF checked), fresh() (recent sign-in), audit, user()."""
    rmap = ctx["report_map"]
    pat, sintel = ctx.get("patterns"), ctx.get("services_intel")

    def pattern_asks(base, names, hosts):
        """What Looking Glass asks a researcher about a report's pattern fields (empty: nothing to check)."""
        if not pat or not hosts:
            return []
        out = []
        fields = [f for f in pat.fields_for(base) if f["kind"] != "tags"]
        if not fields:
            out.append("Choose its pattern fields: only its tags are read so far.")
        try:                                               # guarded like the list (line ~217): a failing index must not
            vals = sintel.index()["vals"] if (sintel and fields) else None   # turn the knowledge base into an error 500
        except Exception:                                  # noqa: BLE001  (r91 coverage: the question is just left out)
            vals = None
        if vals is not None:
            seen = {lbl for (lbl, _v) in (vals.get(base) or {})}
            gone = [f["label"] for f in fields if f["label"] not in seen]
            if gone:
                out.append(f"{', '.join(gone)}: no longer in the records. Check its pattern fields.")
        own = pat.choice(base)
        if own and own.get("reviewed"):
            now = set()
            for n in names:
                p = rmap.description(n) or {}
                now.update(p.get("field_names") or [])
            new = sorted(now - set(own["reviewed"]))
            if new:
                out.append(f"Shadowserver added field{'s' if len(new) > 1 else ''} {', '.join(new[:6])}: check its pattern fields.")
        return out

    _sr = {"of": None, "out": None}

    def services_reports():
        """base name -> {entry, names[]}: the Services section of the map, IPv6 twins folded into their IPv4 report.
        The map is read once per call and the result kept while the map is the same object (performance test
        2026-11-14: rmap.get() was called for every report, each reading the rules file, ~150 file reads per call)."""
        reps = rmap.get().get("reports") or {}
        if _sr["of"] is reps and _sr["out"] is not None:
            return _sr["out"]
        out = {}
        for k, e in reps.items():
            if e.get("section") != "Services":
                continue
            base = sibling(k)
            if base not in reps:
                base = k
            g = out.setdefault(base, {"entry": None, "names": []})
            g["names"].append(k)
            if k == base:
                g["entry"] = e
        for base, g in out.items():
            g["entry"] = g["entry"] or (reps.get(g["names"][0]) or {})
        _sr.update(of=reps, out=out)
        return out

    def issue_row(name, hosts):
        row = {"name": name, "hosts": hosts, "cve": bool(re.match(r"(?i)^cve-\d{4}-\d{4,7}$", name))}
        if row["cve"]:
            try:
                c = ctx["cve_card"](name)
                row.update(exploited=bool(c.get("exploited")), cvss=(c.get("cvss") or {}).get("score"), epss=c.get("epss"))
            except Exception:                              # noqa: BLE001  (a CVE without its card is still listed)
                pass
        else:
            row["defined"] = bool((ctx["issues_kb"]().get(name.lower()) or {}).get("description"))
        return row

    _expl = {}

    def is_exploited(name):
        """An actively exploited CVE (CISA KEV), from the local CVE card; remembered for ONE answer only (cleared at the
        start of each request), so a CVE CISA adds later counts at once."""
        if name not in _expl:
            ok = False
            if re.match(r"(?i)^cve-\d{4}-\d{4,7}$", name):
                try:
                    ok = bool((ctx["cve_card"](name) or {}).get("exploited"))
                except Exception:                          # noqa: BLE001  (no card: not counted as exploited)
                    ok = False
            _expl[name] = ok
        return _expl[name]

    def page_facts(names):
        for n in names:
            p = rmap.description(n)
            if p:
                keep = {k: p[k] for k in ("title", "last_updated", "severity", "field_names", "fetched") if k in p}
                if (rmap.descriptions().get("text_included")) and p.get("blocks"):
                    keep.update(blocks=p["blocks"], notes=p.get("notes", []), fields=p.get("fields", {}),
                                source="The Shadowserver Foundation")
                return keep
        return {}

    def events_for(groups):
        """The services report changes, the newest 30, and how many there are in all."""
        names = {n for g in groups.values() for n in g["names"]}
        urls = {(g["entry"] or {}).get("url") for g in groups.values()}
        ev = [e for e in (rmap.get().get("events") or [])
              if e.get("report") in names or (e.get("kind") == "description_changed" and e.get("url") in urls)]
        return ev[:30], len(ev)

    @app.route("/api/kb/services")
    def api_kb_services():
        if not ctx["allowed"]():
            return jsonify(error="Definitions are for researchers and admins."), 403
        groups = services_reports()
        _expl.clear()                                      # this answer's look-ups only
        stats, days = stats_served(ctx["svc_store"], ctx.get("load_day"))       # "being worked out" when none yet
        try:
            in_db = set(ctx["collections"]())
        except Exception:                                  # noqa: BLE001  (no database: shown as not known)
            in_db = set()
        new = {e["report"] for e in (rmap.get().get("events") or []) if e.get("kind") == "new_report"}
        try:
            sdata = sintel.index() if sintel else None       # the sinkholes per report (cached five minutes)
        except being_worked.Working:
            raise                                          # never an answer without them kept for the cache time
        except Exception:                                  # noqa: BLE001  (the list still shows without them)
            sdata = None
        rows = []
        full = viewer_sees_hosts()
        for base, g in groups.items():
            e = g["entry"]
            agg = _merge([stats.get(n) for n in g["names"]], full)
            info = ctx["report_info"](base) or {}
            notes = ctx["notes"].list("services", base)
            pf = page_facts(g["names"])
            top_issues = [issue_row(i, h) for i, h in agg["issues"][:40]]
            top_issues.sort(key=lambda r: (not r.get("exploited"), -(r.get("cvss") or 0), -r["hosts"]))
            rows.append({
                "name": base, "names": sorted(g["names"]), "title": re.sub(r"^IPv6 ", "", e.get("title") or info.get("title") or base),
                "group": e.get("group", ""), "severity": e.get("severity") or info.get("severity", ""), "url": e.get("url", ""),
                "received": any(n in in_db for n in g["names"]), "hosts": agg["hosts"], "records": agg["records"],
                "ipv6": [n for n in g["names"] if n != base],
                "products": [p for p, _ in agg["products"][:3]], "ports": [p for p, _ in agg["ports"][:3]],
                "issues": top_issues[:20], "issues_total": agg["totals"]["issues"],
                # every distinct product and port, beside the three named in the list ("3 of 14 products", 2026-11-26)
                "totals": {"products": agg["totals"]["products"], "ports": agg["totals"]["ports"]},
                "infections": ([{"name": n["name"], "hosts": n["hosts"]} for n in sintel.sinkholes_of(base, sdata)["names"]]
                               if sdata else []),
                # every CVE of the report, not only its top 40 issues (2026-11-26, the user: "check every issue"):
                # a look-up in the local CVE cards (fetch=False), no network
                "exploited": sum(1 for n in agg.get("issue_names", ()) if is_exploited(n)),
                "def": info.get("def", ""), "why": info.get("why", ""),
                "notes": len(notes), "last_note": notes[0]["date"] if notes else "",
                "page": {k: pf.get(k) for k in ("last_updated", "fetched") if pf.get(k)} | {"fields": len(pf.get("field_names") or [])},
                "new": any(n in new for n in g["names"]),
                "pattern_asks": pattern_asks(base, g["names"], agg["hosts"]),
                "pattern_fields": [f["label"] for f in pat.fields_for(base)] if pat else []})
        order = (ctx["report_map"].rules().get("group_order") or {}).get("Services") or []
        rows.sort(key=lambda r: (order.index(r["group"]) if r["group"] in order else 99, -r["hosts"], r["title"]))
        st = rmap.get().get("status") or {}
        events, events_n = events_for(groups)
        if not full:            # the names the reports carry (infections, issues and tags) masked by the rules
            for r in rows:      # (the report's own name stays: the page asks for the report by it)
                r["issues"] = privacy.kept_names_in(r["issues"], names=("name",))
                r["infections"] = privacy.kept_names_in(r["infections"], names=("name",))
        return jsonify(groups=order, reports=rows, days=days, events=events, totals={"events": events_n},
                       status={"source": st.get("source"), "schema_commit": str(st.get("schema_commit", ""))[:7],
                               "feed_checked": st.get("feed_checked", ""),
                               # a refused download (report_map.update_feed) shows as the warning too, with which map
                               # is shown meanwhile
                               "feed_error": st.get("feed_error", "") or (
                                   f"a downloaded feed was refused ({st['feed_refused']}); the map shown is "
                                   + ("this release's copy" if st.get("feed_source") == "shipped copy"
                                      else "the last feed taken") if st.get("feed_refused") else ""),
                               # no signed feed published yet: a calm note, not a warning
                               "feed_info": st.get("feed_info", "") if not st.get("feed_refused") else "",
                               "text_included": bool(rmap.descriptions().get("text_included"))})

    @app.route("/api/kb/service")
    def api_kb_service():
        if not ctx["allowed"]():
            return jsonify(error="Definitions are for researchers and admins."), 403
        name = (request.args.get("name") or "").strip()[:80]
        groups = services_reports()
        base = name if name in groups else sibling(name)
        g = groups.get(base)
        if not g:
            return jsonify(error="No such services report."), 404
        stats, days = stats_served(ctx["svc_store"], ctx.get("load_day"))
        full = viewer_sees_hosts()
        agg = _merge([stats.get(n) for n in g["names"]], full)
        info = ctx["report_info"](base) or {}
        e = g["entry"]
        issues = [issue_row(i, h) for i, h in agg["issues"]]
        issues.sort(key=lambda r: (not r.get("exploited"), -(r.get("cvss") or 0), -r["hosts"]))
        if not full:
            # what the reports carry, as names and counts: severities, tags, issues, products, devices and versions
            # masked by the rules (privacy.kept_name)
            shown = privacy.kept_names_in({"severity": agg["severity"], "tags": agg["tags"], "issues": issues,
                                           "products": agg["products"], "devices": agg["devices"],
                                           "versions": agg["versions"]},
                                          names=("name",), maps=("severity",),
                                          pairs=("tags", "products", "devices", "versions"))
            agg = dict(agg, **{k: shown[k] for k in ("severity", "tags", "products", "devices", "versions")})
            issues = shown["issues"]
        return jsonify(
            name=base, names=sorted(g["names"]), title=re.sub(r"^IPv6 ", "", e.get("title") or base), group=e.get("group", ""),
            severity=e.get("severity", ""), url=e.get("url", ""), classification=f"{e.get('taxonomy') or '?'} / {e.get('type') or '?'}",
            classified=e.get("classified", ""), placed_by=e.get("placed_by", ""),
            definition={"def": info.get("def", ""), "why": info.get("why", ""), "by": "Looking Glass"},
            shadowserver=page_facts(g["names"]), hosts=agg["hosts"], records=agg["records"], days=days, per_day=agg["per_day"],
            products=agg["products"], devices=agg["devices"], versions=agg["versions"], ports=agg["ports"],
            severity_counts=agg["severity"], tags=agg["tags"], issues=issues[:60], issues_total=agg["totals"]["issues"],
            # the full count of each top list (products, devices, versions, ports, tags, issues): the window says
            # "Top 12 of 40" beside a cut list (2026-11-26: no word that it was cut)
            totals=dict(agg["totals"]),
            # banner values fewer than min_hosts hosts carry: counted, not named (viewers who do not see hosts)
            held=dict(agg["held"]), min_hosts=MIN_HOSTS,
            notes=ctx["notes"].list("services", base), pattern_asks=pattern_asks(base, g["names"], agg["hosts"]))

    # ---------------- phase 2b: patterns, across reports, sinkholes; the pattern fields and product rules
    def _base_or_404(name):
        groups = services_reports()
        base = name if name in groups else sibling(name)
        return base if base in groups else None

    @app.route("/api/kb/service/intel")
    def api_kb_service_intel():
        if not ctx["allowed"]():
            return jsonify(error="Definitions are for researchers and admins."), 403
        base = _base_or_404((request.args.get("name") or "").strip()[:80])
        if not base or not sintel:
            return jsonify(error="No such services report."), 404
        out = sintel.gathered(base)
        if not viewer_sees_hosts():            # the infection and issue names masked by the rules (privacy.kept_name)
            # ...and the item text (a pattern's value, a combination's or a cross pattern's "Label: value" items) by the
            # same gate: an address there is masked, nothing else is changed (planted7, 2026-12-10)
            out = _items_kept(privacy.kept_names_in(out, names=("name", "value")))
        return jsonify(out)

    def _items_kept(obj):
        """obj with each string in an "items" list through privacy.kept_name (the caller: a viewer who does not see
        hosts). Everything else is left as it is; a new object is returned."""
        if isinstance(obj, list):
            return [_items_kept(x) for x in obj]
        if not isinstance(obj, dict):
            return obj
        return {k: ([privacy.kept_name(x) if isinstance(x, str) else _items_kept(x) for x in v]
                    if k == "items" and isinstance(v, list) else _items_kept(v)) for k, v in obj.items()}

    @app.route("/api/kb/service/fields", methods=["GET", "POST"])
    def api_kb_service_fields():
        if request.method == "GET":
            if not ctx["allowed"]():
                return jsonify(error="Definitions are for researchers and admins."), 403
            base = _base_or_404((request.args.get("name") or "").strip()[:80])
            if not base or not pat:
                return jsonify(error="No such services report."), 404
            recs = sintel.records_of(base) if sintel else []
            own = pat.choice(base)
            return jsonify(report=base, fields=pat.fields_for(base), suggestions=pat.suggest(base, recs),
                           chosen_by=({"by": own.get("by"), "date": own.get("date")} if own else None),
                           shipped=bool((pat.shipped().get("reports") or {}).get(base)), records=len(recs),
                           min_hosts=MIN_HOSTS)
        if not ctx["change_allowed"]():
            return jsonify(error="Only researchers and admins can choose pattern fields."), 403
        if ctx.get("fresh") and not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.parsed()
        b = b if isinstance(b, dict) else {}               # a list or a number as the body: a 400 below, not an error 500
        base = _base_or_404(str(b.get("name") or "").strip()[:80])
        if not base or not pat:
            return jsonify(error="No such services report."), 404
        user = (ctx["user"]() or {}).get("user", "") if ctx.get("user") else ""
        if b.get("reset"):
            try:
                pat.reset(base)
            except ValueError as e:                        # the local file is damaged: left as it is (svc_patterns)
                return jsonify(error=str(e)), 409
            ctx["audit"].add("pattern_fields_reset", user=user, target=f"service:{base}", detail="back to the shipped pattern fields")
            return jsonify(saved=True, fields=pat.fields_for(base))
        recs = sintel.records_of(base) if sintel else []
        allowed = {s["field"]: s for s in pat.suggest(base, recs)}
        fields = b.get("fields") or []
        if not isinstance(fields, list) or len(fields) > 12:
            return jsonify(error="Choose up to 12 pattern fields."), 400
        for f in fields:
            if not isinstance(f, dict):
                return jsonify(error="Each pattern field is {field, kind}."), 400
            s = allowed.get(str(f.get("field") or ""))
            if s is None:
                return jsonify(error=f"{f.get('field')}: not a field of this report's records."), 400
            if not s["may"]:
                return jsonify(error=f"{s['field']}: {s['why']}."), 400
        reviewed = set(allowed)                            # the fields known now: new ones are asked about later
        for n in services_reports()[base]["names"]:
            reviewed.update((rmap.description(n) or {}).get("field_names") or [])
        try:
            clean = pat.save(base, fields, user, reviewed)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        if sintel:
            sintel.cache["key"] = None                     # the patterns are recounted with the new fields
        ctx["audit"].add("pattern_fields_set", user=user, target=f"service:{base}",
                         detail=", ".join(f"{f['field']} ({f['kind']})" for f in clean)[:200])
        return jsonify(saved=True, fields=pat.fields_for(base))

    @app.route("/api/kb/product-rules", methods=["GET", "POST"])
    def api_kb_product_rules():
        if request.method == "GET":
            if not ctx["allowed"]():
                return jsonify(error="Definitions are for researchers and admins."), 403
            return jsonify(rules=pat.rules() if pat else [])
        if not ctx["change_allowed"]():
            return jsonify(error="Only researchers and admins can add product rules."), 403
        if ctx.get("fresh") and not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.parsed()
        b = b if isinstance(b, dict) else {}
        user = (ctx["user"]() or {}).get("user", "") if ctx.get("user") else ""
        try:
            pat.add_rule(b.get("contains"), b.get("product"), b.get("version"), user)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        if sintel:
            sintel.cache["key"] = None
        ctx["audit"].add("product_rule_added", user=user, target=str(b.get("product"))[:60], detail=f"text: {str(b.get('contains'))[:60]}")
        return jsonify(saved=True, rules=pat.rules())

    # ---------------- for Intel gathered (intel.py, section=services) and the combination codes (combos.py)
    def title_of(name):
        """A services report's readable title (its IPv6 twin's too); the name itself when it is not a services report."""
        if name in (SINK, ISSUE, MARK, ORGS):
            return name
        g = services_reports().get(name) or services_reports().get(sibling(name or ""))
        if not g:                                          # a report of another section (e.g. compromised devices)
            reps = rmap.get().get("reports") or {}
            e = reps.get(name) or reps.get(sibling(name or "")) or {}
            t = e.get("title") or (ctx["report_info"](sibling(name or "")) or {}).get("title")
            return re.sub(r"^IPv6 ", "", t) if t else name
        return re.sub(r"^IPv6 ", "", (g["entry"] or {}).get("title") or (ctx["report_info"](sibling(name)) or {}).get("title") or name)

    def kind_of(name):
        """What kind of report a services-store report is, for people: vulnerability, services, or its own section."""
        reps = rmap.get().get("reports") or {}
        e = reps.get(name) or reps.get(sibling(name or "")) or {}
        sec, grp = e.get("section") or "", e.get("group") or ""
        if sec == "Services":
            return "Vulnerability reports" if grp == "Known vulnerability" else "Services reports"
        return f"{sec} reports" if sec else "Other reports"

    def view(name):
        base = _base_or_404(str(name or "").strip()[:80])
        if not base or not sintel:
            return None
        stats, _days = stats_served(ctx["svc_store"], ctx.get("load_day"))
        hosts = _merge([stats.get(n) for n in services_reports()[base]["names"]])["hosts"]
        return sintel.intel_view(base, title_of, pattern_asks(base, services_reports()[base]["names"], hosts), kind_of)

    if sintel:
        sintel.title_of, sintel.kind_of = title_of, kind_of
    return {"title_of": title_of, "kind_of": kind_of, "view": view, "base": _base_or_404}
