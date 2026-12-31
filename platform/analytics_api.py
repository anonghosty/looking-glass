# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Analytics: the figures, breakdowns and drill-downs of the Analyse panels on both platforms

Moved out of app.py unchanged (the app.py refactor, 2026-11-24). Every name it uses from app.py, its own included, is
read from the app module when the code runs (_A.name), so it behaves exactly as it did inside app.py: a name replaced on
app.py reaches this code too. app.py calls install() where this code was, which registers the routes and hooks in the
same order, and keeps every name defined here under its old name.
"""
_A = None          # the app module (app.py), set by install()
from shares import count, pct  # noqa: E402  (shares that never read "0%" for a part with records, nor "100%" for a part)
import counting_keys as _ck  # noqa: E402  (the one counting rule: what reads as no network)
import much_viewed  # noqa: E402
import followup_signs  # noqa: E402  (the follow-up signs: the ONE function this window and the pattern window call)


class _Recorder:
    """@_R.route(...) and the like: kept in order, registered on the Flask app by install()."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, kind):
        def deco_or_factory(*args, **kwargs):
            if kind in ("before_request", "after_request", "teardown_request", "context_processor") and len(args) == 1 \
                    and callable(args[0]) and not kwargs:
                self.calls.append((kind, (), {}, args[0]))
                return args[0]

            def deco(fn):
                self.calls.append((kind, args, kwargs, fn))
                return fn
            return deco
        return deco_or_factory


_R = _Recorder()




def _parse_time_value(value):
    """'1080+60|infection|android.badbox2' -> (1080, 60, 'infection', 'android.badbox2')."""
    span, _, scope = (value or "").partition("|")
    start_s, _, dur_s = span.partition("+")
    try:   # minutes; fractions allowed so a window can end exactly at the replay position
        start, dur = max(0.0, min(1439.0, float(start_s))), max(1 / 60, min(1440.0, float(dur_s or 60)))
    except ValueError:
        start, dur = 0.0, 1440.0
    sk, _, sv = scope.partition("|")
    if sk not in _A.INSIGHT_KINDS or sk == "time":
        sk, sv = "", ""
    return start, dur, sk, sv


def _hm(minutes):
    if minutes >= 1440:
        return "24:00"
    m = int(minutes)
    s = int(round((minutes - m) * 60))
    return f"{m // 60 % 24:02d}:{m % 60:02d}" + (f":{s:02d}" if s else "")


def _place_parts(v):
    city, _, cc = (v or "").partition("|")
    return city, cc


def _median(xs):
    xs = sorted(xs)
    n = len(xs)
    if not n:
        return None
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2


def _top(events, field, n=8, label=None, key=None):
    return _breakdown(events, field, n, label, key)[0]


def _breakdown(events, field, n=8, label=None, key=None, count=None):
    """(the top n rows, what they leave out): {"distinct": every different value, "valued": events with a value,
    "other": events with a value outside the rows (an "Other" row), "none": events without a value}. n=None: every
    value. count: a Counter already made (the request paths). Nothing goes missing without saying so (2026-11-26)."""
    # the key first, then only a non-empty one counts (review 2026-11-27: "0" passed the filter, its key was "", and
    # it became a "(none)" row counted as a network instead of "Not recorded")
    if count is not None:
        c = count
    else:
        c = _A.Counter(k for k in ((key(e[field]) if key else e[field]) for e in events if e[field]) if k)
    # a share is of the whole selection, events without a value included (review 2026-11-13: it was of the events
    # that had one, so a field filled in on a tenth of the events read as 100 %)
    total = len(events) or 1
    # not rounded: 1 of 43,281 rounded to 4 places was 0.0, which read "0%" (2026-11-26)
    rows = [{"value": v, "label": label(v) if label else v, "count": k, "share": k / total} for v, k in c.most_common(n)]
    valued = sum(c.values())
    return rows, {"distinct": len(c), "valued": valued, "other": valued - sum(r["count"] for r in rows),
                  "none": len(events) - valued}


def _request_path(url):
    # "GET /sck/29965/?m=a11&step=669 HTTP/1.0" -> "GET /sck/29965/"
    parts = url.split(" ")
    if len(parts) >= 2:
        return f"{parts[0]} {parts[1].split('?')[0]}"
    return url.split("?")[0]


def _fmt_dur(seconds):
    if seconds is None:
        return None
    if seconds < 90:
        return f"{seconds:.0f}s"
    if seconds < 5400:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.1f} h"


def _select_slice(kind, value, rn):
    """(day, all events of the whole replay day, events matching kind=value)."""
    return _A._slice_on(_A.store.get(rn), kind, value)


def _slice_on(day, kind, value):
    """The same selection on a given day (also one loaded from the history: analyst codes, combos.py)."""
    sofar = day.events
    if kind == "time":
        start, dur, sk, sv = _A._parse_time_value(value)
        t0 = day.start.timestamp() + start * 60
        t1 = t0 + dur * 60
        base = _A._slice_on(day, sk, sv)[2] if sk else sofar
        return day, sofar, [e for e in base if t0 <= e["_t"] < t1]
    if kind == "filters":
        # the same filter logic as the map, stream and Intel, so the numbers agree everywhere
        pairs = _A.parse_qsl(value or "", keep_blank_values=False)
        flt = _A.narrow_filters(_A.parse_filters(_A.MultiDict(pairs)), day, _A.MultiDict(pairs))
        # a time window ("time=1080+60") narrows by event time; it is not a map filter
        windows = []
        for k, v in pairs:
            if k == "time":
                start, dur, _, _ = _A._parse_time_value(v)
                t0 = day.start.timestamp() + start * 60
                windows.append((t0, t0 + dur * 60))
        return day, sofar, [e for e in sofar if _A.matches(e, flt) and all(a <= e["_t"] < b for a, b in windows)]
    if kind in _A.REF_KINDS:
        value = _A.host_refs.resolve(value)                # opaque reference (demo mode) or the value itself
    match_value = "" if value == _A.EMPTY_LABEL.get(kind) else value
    if kind == "request":
        ev = [e for e in sofar if e["http_url"] and _A._request_path(e["http_url"]) == value]
    elif kind == "dst_port":
        ev = [e for e in sofar if str(e["dst_port"] or "") == str(match_value)]
    elif kind in ("src_asn", "dst_asn"):
        wanted = _A.asn_registry.resolve(value)            # company name, demo alias or AS number
        # "Unknown network": every record the counting rule reads as none (0, "AS0", "-"; review 2026-11-27)
        unknown = "" in wanted
        ev = [e for e in sofar if e[kind] in wanted or (unknown and not _ck.norm_asn(e[kind]))]
    elif kind == "src_ip":
        real_ip = _A.host_refs.resolve(value)              # opaque host reference or IP
        ev = [e for e in sofar if e["src_ip"] == real_ip]
    elif kind == "route":
        s, _, d = value.partition(">")
        (sc, sg), (dc, dg) = _A._place_parts(s), _A._place_parts(d)
        ev = [e for e in sofar if (e["src_city"] or "") == sc and (e["src_geo"] or "") == sg
              and (e["dst_city"] or "") == dc and (e["dst_geo"] or "") == dg]
    elif kind == "dst_place":
        dc, dg = _A._place_parts(value)
        ev = [e for e in sofar if (e["dst_city"] or "") == dc and (e["dst_geo"] or "") == dg]
    else:
        ev = [e for e in sofar if e[kind] == match_value]
    return day, sofar, ev


def _rhythm(ts):
    """(median gap in seconds, coefficient of variation) for a host's event times, or (None, None): followup_signs.rhythm,
    the one rule the pattern window uses too (suitefix2, item 11; the name stays: app.py keeps it)."""
    return followup_signs.rhythm(ts)


def _hhmmss(t):
    return _A.datetime.fromtimestamp(t, _A.timezone.utc).strftime("%H:%M:%S")


# ---------------------------------------------------------------- svcwarm (2026-12-10): one pass, kept per loaded day
# On live the map's All events analysis left its figures on "Loading the details..." for seconds: each request went
# over the selection AND over the whole day again (the hosts' other reports and infections), and nothing was kept
# (slow_requests.jsonl, 7 days: /api/insight/drill median 7.43 s, slowest 9.71 s; /api/insight median 2.93 s,
# slowest 15.51 s). The whole-day facts per host are now made once per loaded copy of the day (_day_hosts), and each
# answer is kept per copy of the day, viewer and selection (_VIEW, _view_key), as the services analysis is.
from respcache import ResultCache as _ResultCache, day_key as _resp_day_key  # noqa: E402
_VIEW = _ResultCache(size=64)          # the analysis and its drill-down lists: one per day, viewer and selection


def _day_hosts(day):
    """(ip -> (first index, reports, infections) over the WHOLE day, every report's events in first-seen order): made
    once per loaded copy of the day and kept on it (a new copy or more rows make it again). The sets are built in the
    day's order, as the per-request pass built them, so every answer is the same, byte for byte."""
    key = (len(day.events), id(day.events))
    hit = getattr(day, "_svcwarm_hosts", None)
    if hit is not None and hit[0] == key:
        return hit[1], hit[2]
    per, count = {}, _A.Counter()
    for i, e in enumerate(day.events):
        count[e["source"]] += 1
        h = per.get(e["src_ip"])
        if h is None:
            h = per[e["src_ip"]] = (i, set(), set())
        h[1].add(e["source"])
        h[2].add(e["infection"] or "unknown")
    day._svcwarm_hosts = (key, per, count)
    return per, count


def _view_key(name, day, demo, *selection):
    """A kept answer's key: the loaded copy of the day, the viewer's masking view (masked or not, and for a masked
    viewer whether the report text is shown: privacy.viewer_sees_free_text, as /api/stats keys on it), whether the
    day's beacons are decoded (shown to unmasked viewers only), the constituency, the network names, the reports,
    and the whole selection. One viewer's answer is never another's (tests/check_svc_onepass.py)."""
    import privacy
    sees = bool(demo) and privacy.viewer_sees_free_text()
    beacons = (not demo) and bool(_A.beacon_stats.ready(day))
    return (name, _resp_day_key(day), bool(demo), sees, beacons, _A.settings.version, _A.asn_registry.mtime,
            getattr(_A.registry, "version", None)) + tuple(selection) + (
        # a Beacon-filtered selection is kept apart until the day is labelled, for masked viewers too (key[4] is not)
        _A.beacon_stats.names_beacon("".join(map(str, selection))) and bool(_A.beacon_stats.ready(day)),)


@_R.route("/api/insight/drill")
def api_insight_drill():
    """The list behind one figure of the analysis view: which hosts, domains, reports or destinations it counts,
    with follow-up priorities for hosts. Demo mode masks IPs, networks and domains like everywhere else.
    Worked out once per loaded day, viewer and selection (_view_key), then kept; all=1 (the CSV) gets every row."""
    kind = _A.request.args.get("kind", "")
    value = _A.request.args.get("value", "")
    metric = _A.request.args.get("metric", "")
    if kind not in _A.INSIGHT_KINDS or metric not in _A.DRILL_METRICS:
        return _A.jsonify(error="unknown kind or metric"), 400
    rn = _A.parse_iso(_A.request.args.get("at"), _A.replay_now())
    demo = _A.is_demo()
    day = _A.store.get(rn)
    key = _view_key("drill", day, demo, kind, value, metric)
    out = dict(_VIEW.get(key, lambda: _drill_core(day, kind, value, metric, demo, beacons=key[4])))
    out["awaited"] = _A.schedule.awaited(day.start)
    rows = out.get("rows", [])
    if _A.request.args.get("all") == "1":                                                 # CSV export
        return _A.jsonify(out)
    out["rows"] = rows[:_A.DRILL_LIMIT]
    much_viewed.saw((r.get("ref") for r in out["rows"]), demo, ("map", day, "src_ip"))
    return _A.jsonify(out)


def _drill_core(day, kind, value, metric, demo, onepass=True, beacons=None):
    """The drill-down list, every row (the route cuts it). onepass=False: the earlier pass over the whole day, kept as
    the reference tests/check_svc_onepass.py compares against, byte for byte. beacons: whether the day's beacons are
    decoded, as the key says (None: asked here), so the answer matches its key."""
    if beacons is None:
        beacons = (not demo) and bool(_A.beacon_stats.ready(day))
    day, sofar, ev = _A._slice_on(day, kind, value)
    mip = _A.mask_ip if demo else (lambda s: s)
    mt = _A.mask_text if demo else (lambda s: s)
    import privacy
    # a host field as this viewer may see it (privacy.free_text: one host masked as a whole value)
    mhost = (lambda s: privacy.free_text(s, "http_host")) if demo else (lambda s: s)
    labels = {s["name"]: s["label"] for s in _A.registry.get()}
    classes = {s["name"]: s["class"] for s in _A.registry.get()}
    n = len(ev)

    # per-host profile inside the selection, plus whole-day context for the same hosts
    hosts = {}
    for e in ev:
        if not e["src_ip"]:          # destination-only reports have no source host to follow up
            continue
        h = hosts.get(e["src_ip"])
        if h is None:
            h = hosts[e["src_ip"]] = {"ts": [], "e": e, "crit": 0}
        h["ts"].append(e["_t"])
        if e["severity"] == "critical":
            h["crit"] += 1
    day_src, day_inf = {}, {}
    if onepass:                      # the whole day's facts of these hosts, made once per loaded day
        per = _day_hosts(day)[0]
        for ip in hosts:
            h = per.get(ip)
            if h is not None:
                day_src[ip], day_inf[ip] = h[1], h[2]
    else:
        for e in sofar:
            if e["src_ip"] in hosts:
                day_src.setdefault(e["src_ip"], set()).add(e["source"])
                day_inf.setdefault(e["src_ip"], set()).add(e["infection"] or "unknown")

    def host_row(ip):
        h = hosts[ip]
        s = h["e"]
        med, cv = _A._rhythm(h["ts"])
        srcs, infs = day_src.get(ip, set()), day_inf.get(ip, set())
        kinds = {classes.get(x) for x in srcs} - {None}
        reasons, score = followup_signs.signs(kinds, srcs, infs, cv, h["crit"])
        return {
            "ref": s["src_ref"], "ip": mip(ip), "followup": reasons, "score": score, "events": len(h["ts"]),
            "infections": sorted(infs), "reports": sorted(labels.get(x, x) for x in srcs),
            "kinds": sorted(kinds), "city": s["src_city"], "network": _A.asn_registry.label(s["src_asn"], demo) or "",
            "interval": _A._fmt_dur(med) or "", "rhythm": "" if cv is None else ("Regular" if cv < 0.5 else "Irregular"),
            "first": _A._hhmmss(h["ts"][0]), "last": _A._hhmmss(h["ts"][-1]),
        }

    def ranked(ips):
        rows = [host_row(ip) for ip in ips]
        rows.sort(key=lambda r: (-r["score"], -r["events"]))
        return rows

    def group(field, key=None):
        g = {}
        for e in ev:
            v = e[field]
            if not v:
                continue
            v = key(v) if key else v
            x = g.get(v)
            if x is None:
                x = g[v] = {"events": 0, "hosts": set(), "crit": 0, "inf": set(), "dst": set(), "geo": set(),
                            "asn": set(), "ports": set(), "dom": set(), "src": set(), "t0": e["_t"], "t1": e["_t"]}
            x["events"] += 1; x["inf"].add(e["infection"] or "unknown")
            if e["src_ip"]: x["hosts"].add(e["src_ip"])
            if e["dst_ip"]: x["dst"].add(e["dst_ip"])
            x["src"].add(e["source"]); x["t1"] = e["_t"]
            if e["severity"] == "critical": x["crit"] += 1
            if e["dst_geo"]: x["geo"].add(e["dst_geo"])
            if e["dst_asn"]: x["asn"].add(e["dst_asn"])
            if e["dst_port"]: x["ports"].add(str(e["dst_port"]))
            if e["http_host"]: x["dom"].add(mhost(e["http_host"]))
        return sorted(g.items(), key=lambda kv: -kv[1]["events"])

    H = {"ip": "Host IP", "followup": "Follow-up", "events": "Events", "infections": "Infections / categories",
         "reports": "Reports", "city": "City", "network": "Network", "interval": "Repeat interval",
         "rhythm": "Rhythm", "first": "First seen", "last": "Last seen", "kinds": "Kinds of activity"}
    cols = lambda *keys: [[k, H[k]] for k in keys]
    out = {"metric": metric, "row_kind": None, "intro": "", "empty": "Nothing to list for this selection yet."}

    if metric == "hosts":
        rows = ranked(hosts)
        n_fu = sum(1 for r in rows if r["score"] >= 2)
        out.update(title="Source hosts, ranked for follow-up", row_kind="src_ip",
                   intro=f"{len(rows):,} source hosts. {n_fu:,} of them have stronger signs of compromise "
                         "(several kinds of activity, several reports, several infections, or regular beaconing with critical records) and are listed first.",
                   columns=cols("ip", "followup", "events", "infections", "reports", "city", "network", "interval", "first", "last"),
                   rows=rows)
    elif metric == "cross":
        rows = ranked([ip for ip in hosts if len(day_src.get(ip, ())) > 1])
        mixed = sum(1 for r in rows if len(r["kinds"]) > 1)
        out.update(title="Hosts seen in more than one report", row_kind="src_ip",
                   intro=f"{count(len(rows), 'host')} {'appears' if len(rows) == 1 else 'appear'} in several Shadowserver reports on the same day. "
                         f"{mixed:,} of them show more than one kind of activity (for example botnet C2 traffic and attacks) "
                         "and should be followed up first.",
                   columns=cols("ip", "reports", "kinds", "followup", "events", "infections", "city", "network", "first", "last"),
                   rows=rows, empty="None of these hosts appear in another report yet.")
    elif metric == "multi":
        rows = ranked([ip for ip in hosts if len(day_inf.get(ip, ())) > 1])
        out.update(title="Hosts with more than one infection / category", row_kind="src_ip",
                   intro=f"{count(len(rows), 'host')} {'carries' if len(rows) == 1 else 'carry'} more than one infection or category on the same day. "
                         "This suggests several infections on one device, or proxy software bundled with malware.",
                   columns=cols("ip", "infections", "followup", "events", "reports", "city", "network", "first", "last"),
                   rows=rows, empty="No host in this selection shows more than one infection / category yet.")
    elif metric == "interval":
        rows = [r for r in (host_row(ip) for ip in hosts) if r["interval"]]
        rows.sort(key=lambda r: (r["rhythm"] != "Regular", -r["events"]))
        reg = sum(1 for r in rows if r["rhythm"] == "Regular")
        here = " in these events" if n < len(sofar) else ""       # a selection can leave out the rest of a host's events
        out.update(title="Repeat behaviour of hosts", row_kind="src_ip",
                   intro=f"{count(len(rows), 'host')} {'was' if len(rows) == 1 else 'were'} seen at three or more different times{here}. {reg:,} repeat at a regular rhythm, "
                         "which points to automated beaconing or scripted attacks; they are listed first.",
                   columns=cols("ip", "interval", "rhythm", "events", "infections", "followup", "city", "network", "first", "last"),
                   rows=rows, empty=f"No host has been seen often enough{here} (three times or more) to measure a rhythm yet.")
    elif metric in ("events", "reports"):
        if metric == "events":
            g = {}
            for e in ev:
                k = (e["infection"] or "unknown", e["source"])
                x = g.setdefault(k, {"events": 0, "hosts": set(), "crit": 0})
                x["events"] += 1; x["crit"] += e["severity"] == "critical"
                if e["src_ip"]: x["hosts"].add(e["src_ip"])
            rows = [{"value": inf, "infection": inf, "report": labels.get(src, src), "events": x["events"],
                     "hosts": len(x["hosts"]), "critical": x["crit"], "share": pct(x["events"] / max(1, n), 1)}
                    for (inf, src), x in sorted(g.items(), key=lambda kv: -kv[1]["events"])]
            out.update(title="Events by infection / category and report", row_kind="infection",
                       intro=f"{count(n, 'event')}, split by what Shadowserver reported and in which report.",
                       columns=[["infection", "Infection / category"], ["report", "Report"], ["events", "Events"],
                                ["hosts", "Source hosts"], ["critical", "Critical"], ["share", "Share of selection"]],
                       rows=rows)
        else:
            rows = [{"value": src, "report": labels.get(src, src), "kind": classes.get(src, ""), "events": x["events"],
                     "hosts": len(x["hosts"]), "critical": x["crit"], "infections": len(x["inf"]),
                     "share": pct(x["events"] / max(1, n), 1)} for src, x in group("source")]
            out.update(title="Reports in this selection", row_kind="source",
                       intro=f"{len(rows):,} Shadowserver report{'s' if len(rows) != 1 else ''} contain these events.",
                       columns=[["report", "Report"], ["kind", "Attack type"], ["events", "Events"], ["hosts", "Source hosts"],
                                ["infections", "Infections / categories"], ["critical", "Critical"], ["share", "Share of selection"]],
                       rows=rows)
    elif metric == "share":
        mine = _A.Counter(e["source"] for e in ev)
        allc = _day_hosts(day)[1] if onepass else _A.Counter(e["source"] for e in sofar)
        tot = max(1, len(sofar))
        rows = [{"value": src, "report": labels.get(src, src), "kind": classes.get(src, ""), "all": k,
                 "share_all": pct(k / tot, 1), "mine": mine.get(src, 0),
                 "mine_share": pct(mine.get(src, 0) / k, 1) if k else ""} for src, k in allc.most_common()]
        out.update(title="How this selection compares with all events", row_kind="source",
                   intro=f"This selection has {n:,} of the {count(len(sofar), 'event')} Shadowserver reported for the day ({pct(n / tot, 1)}). "
                         "Each report below shows its size and how much of it belongs to this selection.",
                   columns=[["report", "Report"], ["kind", "Attack type"], ["all", "All events"], ["share_all", "Share of all events"],
                            ["mine", "In this selection"], ["mine_share", "Selection's part of the report"]],
                   rows=rows)
    elif metric == "c2":
        rows = [{"value": _A.host_refs.ref(d) if demo else d, "domain": mhost(d), "events": x["events"], "hosts": len(x["hosts"]),
                 "infections": sorted(x["inf"]), "dst": len(x["dst"]), "first": _A._hhmmss(x["t0"]), "last": _A._hhmmss(x["t1"])}
                for d, x in group("http_host")]
        out.update(title="C2 / sinkhole domains contacted", row_kind="http_host",
                   intro=f"{len(rows):,} domain names the hosts tried to reach, most contacted first.",
                   columns=[["domain", "Domain"], ["events", "Events"], ["hosts", "Source hosts"], ["infections", "Infections / categories"],
                            ["dst", "Destination IPs"], ["first", "First seen"], ["last", "Last seen"]],
                   rows=rows,
                   empty="These reports record only IP addresses, not domain names. Open Destination IPs to see where the hosts connected.")
    elif metric == "dst_ips":
        rows = []
        for d, x in group("dst_ip"):
            rows.append({"value": d, "dst": mip(d), "country": next(iter(x["geo"]), ""),
                         "network": _A.asn_registry.label(next(iter(x["asn"])), demo) if x["asn"] else "",
                         "ports": sorted(x["ports"], key=lambda p: int(p) if p.isdigit() else 0), "domains": sorted(x["dom"]),   # every one (the CSV is the complete list)
                         "events": x["events"], "hosts": len(x["hosts"]), "infections": sorted(x["inf"])})
        out.update(title="Destination IPs contacted", row_kind="dst_ip",
                   intro=f"{len(rows):,} destination addresses (sinkholes, honeypot sensors or targets), most contacted first.",
                   columns=[["dst", "Destination IP"], ["country", "Country"], ["network", "Network"], ["ports", "Ports"],
                            ["domains", "Domains"], ["events", "Events"], ["hosts", "Source hosts"], ["infections", "Infections / categories"]],
                   rows=rows)
        if demo:
            for r in rows:
                r["value"] = _A.host_refs.ref(r["value"])   # concealed, but still clickable

    elif metric == "beacons":
        if demo:                          # analysts and admins only, like the figure
            out.update(title="Decoded beacons", rows=[], empty="Decoded beacons are shown to analysts and administrators.")
        elif not beacons:
            out.update(title="Decoded beacons", rows=[], empty="The day's beacons are still being decoded. Try again in a minute.")
        else:
            out.update(_A.beacon_stats.drill(ev, mt))

    if demo:
        # report text in the rows as an event shows it to a masked viewer (privacy.kept_value)
        kept = {"infection": "infection", "infections": "infection", "city": "src_city", "country": "dst_geo"}
        for r in out.get("rows", []):
            for k, f in kept.items():
                if isinstance(r.get(k), list):
                    r[k] = [privacy.kept_value(f, x) for x in r[k]]
                elif k in r:
                    r[k] = privacy.kept_value(f, r[k])
            if out.get("row_kind") == "infection" and "value" in r:
                r["value"] = privacy.kept_value("infection", r["value"])
    out["total"] = len(out.get("rows", []))
    out.setdefault("rows", [])
    out.setdefault("columns", [])
    return out


def install(flask_app, app_module):
    """Register this code's routes and hooks on the Flask app, in their order, and use app_module for its names."""
    global _A
    _A = app_module
    for kind, args, kwargs, fn in _R.calls:
        target = getattr(flask_app, kind)
        if args or kwargs or kind not in ("before_request", "after_request", "teardown_request", "context_processor"):
            target(*args, **kwargs)(fn)
        else:
            target(fn)
