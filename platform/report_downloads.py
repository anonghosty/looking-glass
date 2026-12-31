# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The PDF and ZIP reports of an analysis figure, on both platforms

Moved out of app.py unchanged (the app.py refactor, 2026-11-24). Every name it uses from app.py, its own included, is
read from the app module when the code runs (_A.name), so it behaves exactly as it did inside app.py: a name replaced on
app.py reaches this code too. app.py calls install() where this code was, which registers the routes and hooks in the
same order, and keeps every name defined here under its old name.
"""
import re

_A = None          # the app module (app.py), set by install()
from shares import count, cut, pct  # noqa: E402  (shares that never mislead; "Top 8 of 23" when a list is cut)
from analytics_api import _breakdown  # noqa: E402  (a top list with what it leaves out)
import analytics_api as _an  # noqa: E402  (the analysis kept per day and viewer, the day's host facts; svcwarm)
import much_viewed  # noqa: E402  (how many different hosts a person was shown)
import name_sources  # noqa: E402  (a card's title beside its badge)
from schedule import awaited_words, figure, note_row  # noqa: E402  (a file made while the day's reports are awaited says so)
import people as _people  # noqa: E402  (who made a download: full name and person code, never the sign-in name)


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


# ------------------------------------------------------------------ PDF reports of an analysis figure (both platforms)
def _scope_text():
    idx = _A._country_index().get(_A.settings.data["country"], {})
    c = idx.get("country", _A.settings.data["country"])
    if _A.settings.restricted:
        n, k = len(_A.settings.data["networks"]), len(_A.settings.data["cidrs"])
        return f"{c} · constituency: {n} network{'s' if n != 1 else ''}" + (f" and {k} address range{'s' if k != 1 else ''}" if k else "")
    return f"{c} · whole country"


def _view_json(name):
    """Run another endpoint's view with this request's arguments; (data, None) or (None, error response)."""
    res = _A.app.view_functions[name]()
    if isinstance(res, tuple):
        return None, res
    return res.get_json(), None


def _pdf_label():
    import re as _re
    return _re.sub(r"[\x00-\x1f]", " ", _A.request.args.get("label") or "").strip()[:160]


def _file_base(parts):
    """A download's name: a part over 40 letters ends after a whole word."""
    import re as _re

    def short(p):
        s = _re.sub(r"[^\w.-]+", "-", str(p)).strip("-")
        cut = s[:41].rfind("-")
        return s if len(s) <= 40 else s[:cut if cut > 20 else 40]
    return "looking-glass_" + ("_".join(short(p) for p in parts if p) or "report")


def _report_response(pdf, base, cols, prow, awaited=""):
    """format=pdf: the PDF alone. Otherwise (default) a ZIP with the PDF and the complete list as CSV. awaited: the day,
    while its reports are not in yet: the list's last row says so."""
    import io as _io, zipfile
    if _A.request.args.get("format") == "pdf":
        return _A.Response(pdf, mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{base}.pdf"', "Cache-Control": "no-store"})
    import csvsafe   # no spreadsheet formulas in any cell
    buf = _io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow([lbl for _, lbl in cols])
    for r in prow:
        w.writerow([r.get(k, "") for k, _ in cols])
    if awaited:
        w.writerow(note_row(awaited, bool(prow), len(cols)))
    z = _io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{base}.pdf", pdf)
        zf.writestr(f"{base}.csv", "\ufeff" + buf.getvalue())
    return _A.Response(z.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{base}.zip"', "Cache-Control": "no-store"})


def _awaited_figures(I, pts, kpis):
    """The points and key figures as printed while the day's reports are awaited: that is said first, a 0 is "–"."""
    day = I.get("awaited")
    if not day:
        return pts, kpis
    return ([awaited_words(day, bool(I.get("total")))] + (pts if I.get("total") else []),
            [(figure(v, day), label.replace("day's 0 ", "day's ")) for v, label in kpis])


def _short(x):
    if x.get("kind") == "cve":
        bits = [f"CVSS {x['cvss']['score']} {x['cvss'].get('severity', '')}".strip()] if x.get("cvss") else []
        if x.get("exploited"):
            bits.append("ACTIVELY EXPLOITED (CISA KEV)")
        if x.get("epss") is not None:
            bits.append(f"EPSS {pct(x['epss'], 1)}")
        if x.get("pending"):
            bits.append("not looked up yet")
        elif not x.get("found"):
            bits.append("no public record")
        name = (x.get("kev") or {}).get("name") or __import__("cves").short_title(x.get("description"))   # whole first sentence
        return f"{name} ({', '.join(bits)})" if name else ", ".join(bits)
    if x.get("found") and x.get("kind") == "actor":
        return f"{x.get('name')} (threat actor)"
    if x.get("found"):
        return f"{x.get('name')} ({x.get('family')})"
    if x.get("curated"):
        return f"{x.get('title')} (Looking Glass definition)"
    if x.get("reference"):
        return f"{x.get('name')} ({x.get('source_label')})"
    if x.get("nosource"):
        title = name_sources.own_title(x)
        return "no source knows this name" + (f": {title}" if title else "")
    return x.get("title") or "no source knows this name"


def _enrich_names(ordered):
    """[(name, stat)] -> ({name: card}, {name: stat}, note). At most 60 names (Malpedia answers are cached)."""
    if not _A.AUTH["has_perm"]("malpedia"):
        return {}, {}, ""
    out, stats = {}, {}
    for name, stat in ordered:
        if len(out) >= 60:
            break
        if not name or name.startswith("ref:") or name in out:
            continue
        try:
            out[name] = _A.mp_resolve(name)[0]
        except ValueError:
            continue
        except RuntimeError as exc:
            out[name] = {"found": False, "pending": True, "title": "Not checked yet",
                         "reason": f"Malpedia did not answer in time ({_A.security.public_error(exc, 'no answer')}). Download the report again in a minute."}
        stats[name] = stat
    note = ("Each infection / category was looked up on Malpedia, the malware encyclopedia of Fraunhofer FKIE (malware "
            "families, and threat actors for group names). Names Malpedia does not list are explained from the definitions "
            "written by the security researchers of the organisation that uses this platform, with their references, then "
            "from MISP Galaxy and MITRE ATT&CK (copies kept on the server), or from the evidence in the reports."
            if _A.malpedia.enabled else
            "Malpedia is not set up on this platform, so the infections / categories are explained from the definitions "
            "written by the security researchers of the organisation that uses this platform (with their references) and "
            "the Looking Glass knowledge base, then from MISP Galaxy and MITRE ATT&CK (copies kept on the server), or from "
            "the evidence in the reports.")
    return out, stats, note


def _bd_rows(rows, total, hosts=False, rest=None):
    """A breakdown's table rows; rest (the list's meta: distinct, other, none, other_hosts, none_hosts) adds an "Other"
    row for the values past the cut and a "Not recorded" row for events without a value, so the rows add up to the
    selection (2026-11-26: the top 8 stood alone, under a heading that read as complete)."""
    out = []
    for r in _with_rest(rows, rest):
        share = r.get("share")
        share = share if isinstance(share, (int, float)) else (r.get("count", 0) / max(1, total))
        row = [r.get("label") or r.get("value") or "(none)", f"{r.get('count', 0):,}"]
        if hosts:
            row.append(f"{r.get('hosts', 0):,}")
        out.append(row + [pct(share, 1)])
    return out


def _with_rest(rows, rest, unrecorded=True):
    """The rows plus an "Other (N more)" row and, with unrecorded, a "Not recorded" row (rest: _breakdown's meta)."""
    rows = list(rows or [])
    if not rest:
        return rows
    more = (rest.get("distinct") or 0) - len(rows)
    if rest.get("other", 0) > 0:
        rows.append({"label": f"Other ({more:,} more)" if more > 0 else "Other", "count": rest["other"],
                     "hosts": rest.get("other_hosts", 0)})
    if unrecorded and rest.get("none", 0) > 0:
        rows.append({"label": "Not recorded", "count": rest["none"], "hosts": rest.get("none_hosts", 0)})
    return rows


def _rest(I):
    """{list key: meta} from an analysis's totals / others / unrecorded (and other_hosts / unrecorded_hosts)."""
    t, o, u = I.get("totals") or {}, I.get("others") or {}, I.get("unrecorded") or {}
    oh, uh = I.get("other_hosts") or {}, I.get("unrecorded_hosts") or {}
    return {k: {"distinct": t[k], "other": o.get(k, 0), "none": u.get(k, 0), "other_hosts": oh.get(k, 0),
                "none_hosts": uh.get(k, 0)} for k in t}


def _bd_title(lbl, rows, rest):
    """'Source networks: Top 8 of 23' when the list is cut, the plain name when every value is listed."""
    c = cut(len(rows or []), (rest or {}).get("distinct") or 0)
    return f"{lbl}: {c}" if c else lbl


def _signs(followup):
    """The follow-up signs as printed: the page writes them as short marks beside each other."""
    return "; ".join({"issue": "1 issue", "critical": "critical records"}.get(s, s) for s in followup or []) or "Monitor"


def _printed_intro(text):
    """A figure's introduction without what only the page can do (its buttons and rows to click)."""
    text = re.sub(r";\s+click one to analyse it(?=\.)", "", str(text or ""))
    return text.replace(" Filter the view shows these hosts with all their reports.", "")


def _pdf_rows(columns, rows, enr, issues=False, row_name=False):
    """Cells as printed text; plus what each infection (or issue) is, when the list has them."""
    has_inf = enr and (row_name or any(k in (("issues",) if issues else ("infections", "infection")) for k, _ in columns))
    label = "What it is (CVE: NVD / CISA KEV / EPSS; others: definition)" if issues else "What it is"
    cols = columns + ([["_explained", label]] + ([] if issues else [["_source", "Source"]]) + [["_attack", "MITRE ATT&CK"]]
                      if has_inf else [])
    # what to do about a name no source knows: in the CSV's cells; a PDF alone says it once, on the name's card
    alone = bool(_A.request) and _A.request.args.get("format") == "pdf"
    out = []
    for r in rows:
        x = {}
        for k, _ in cols:
            v = r.get(k)
            if k == "_explained":
                names = ([r.get("name")] if row_name else (r.get("issues") or [])) if issues else \
                    [n for n in ([r.get("infection")] if r.get("infection") else (r.get("infections") or [])) if n]
                v = "; ".join(f"{n}: {_A._short(enr[n])}" + ("" if alone or not enr[n].get("advice") else
                              f". {name_sources.advice_text(enr[n])}") for n in names if n in enr)
            elif k == "_attack":                  # the ATT&CK techniques (IDs) of each name / issue, with the version used
                names = ([r.get("name")] if row_name else (r.get("issues") or [])) if issues else \
                    [n for n in ([r.get("infection")] if r.get("infection") else (r.get("infections") or [])) if n]
                v = "; ".join(f"{n}: {_A.attack_map.ids_text(enr[n].get('attack'))}" for n in names if n in enr and enr[n].get("attack"))
            elif k == "_source":                  # which source answered, and the others that know the name
                names = [n for n in ([r.get("infection")] if r.get("infection") else (r.get("infections") or [])) if n]
                v = "; ".join(f"{n}: {', '.join(enr[n].get('sources') or []) or 'no source knows this name'}" for n in names if n in enr)
            elif k == "followup":
                v = _signs(v)
            elif isinstance(v, list):
                v = ", ".join(str(i) for i in v)
            elif isinstance(v, (int, float)):
                v = f"{v:,}"
            elif k in ("first", "last") and isinstance(v, str) and "T" in v:
                v = v.replace("T", " ")[:19]
            elif k == "city":
                v = (v or "").title()
            x[k] = "" if v is None else v
        out.append(x)
    return cols, out


SOURCES_TEXT = [
    "Data: the Shadowserver Foundation's free daily network reports for the constituency (sinkholes, honeypots and "
    "internet-wide scans). An event is one report row; one host can appear in many rows and reports.",
    "Malware families and threat actors: Malpedia (Fraunhofer FKIE), malpedia.caad.fkie.fraunhofer.de.",
    "Looking Glass definitions: written by the security researchers of the organisation that uses this platform, for "
    "names that no other source explains and for issues that are not CVEs, each with its references (evidence) and, where "
    "it is known, the name of the researcher who wrote it.",
    "Names none of the above explains: MISP Galaxy (its Malpedia cluster is Malpedia content, "
    "CC BY-NC-SA 3.0; Botnet and Tool clusters CC0 1.0 / BSD 2-Clause) and MITRE ATT&CK (© The MITRE Corporation, "
    "reproduced and distributed with the permission of The MITRE Corporation), read from copies kept on the server.",
    "Vulnerabilities (CVEs): NIST National Vulnerability Database (description, CVSS score), CISA Known Exploited "
    "Vulnerabilities catalog (confirmed active exploitation) and FIRST EPSS (probability of exploitation in the next 30 days).",
    "Figures describe the report day up to the time of the analysis. The complete list is in the CSV file delivered "
    "with this report.",
]


def _sources():
    """SOURCES_TEXT without Malpedia's line where it is not set up: it answered nothing then."""
    return [s for s in _A.SOURCES_TEXT if _malpedia_on() or not s.startswith("Malware families and threat actors: Malpedia")]


def _malpedia_on():
    return bool(getattr(getattr(_A, "malpedia", None), "enabled", False))


@_R.route("/api/insight/report.pdf")
@_R.route("/api/insight/report")
def api_insight_report_pdf():
    """PDF of one analysis figure on the network-communications platform (same arguments as the drill-down + all=1)."""
    if not _A.AUTH["has_perm"]("export"):
        return _A.jsonify(error="Your role cannot download reports (permission 'export')."), 403
    if _A.request.args.get("all") != "1":
        return _A.jsonify(error="all=1 expected"), 400
    I, err = _A._view_json("api_insight")
    if err:
        return err
    D, err = _A._view_json("api_insight_drill")
    if err:
        return err
    import reports_pdf
    rows = D.get("rows") or []
    # what to explain: the selection's infections by events, then any other name in the list
    inf_b = (I.get("breakdowns") or {}).get("infection") or []
    ordered = [(r["value"], f"{count(r['count'], 'event')} ({pct(r['share'], 1)} of the selection)") for r in inf_b if r.get("value")]
    if I.get("kind") == "infection":
        ordered.insert(0, (I["value"], count(I["total"], "event")))
    seen = _A.Counter(n for r in rows for n in ([r.get("infection")] if r.get("infection") else (r.get("infections") or [])) if n)
    ordered += [(n, f"on {k:,} listed entr{'y' if k == 1 else 'ies'}") for n, k in seen.most_common()]
    enr, stats, note = _A._enrich_names(ordered)

    pts = list(I.get("insights") or [])
    hostish = D.get("row_kind") == "src_ip"
    priorities = None
    if hostish and rows:
        top = [r for r in rows if r.get("score", 0) >= 2][:15] or rows[:10]
        priorities = (["Host IP", "Follow-up", "Events", "Infections / categories", "Reports", "Network"],
                      [[r.get("ip"), _signs(r.get("followup")), f"{r.get('events', 0):,}",
                        ", ".join(r.get("infections") or []), ", ".join(r.get("reports") or []), r.get("network")] for r in top],
                      [0.12, 0.2, 0.07, 0.23, 0.23, 0.15])
    if enr:
        f = sum(1 for x in enr.values() if x.get("found") and x.get("kind") != "actor")
        a = sum(1 for x in enr.values() if x.get("kind") == "actor")
        c = sum(1 for x in enr.values() if x.get("curated"))
        o = sum(1 for x in enr.values() if x.get("reference"))      # MISP Galaxy / MITRE ATT&CK answered (name_sources.py)
        rest = len(enr) - f - a - c - o
        said = ([f"{f} {'is a malware family' if f == 1 else 'are malware families'} in Malpedia"] if f or _malpedia_on() else []) \
            + ([f"{a} {'is a threat actor' if a == 1 else 'are threat actors'}"] if a else []) \
            + ([f"{c} {'has' if c == 1 else 'have'} a Looking Glass definition"] if c else []) \
            + ([f"{o} {'is' if o == 1 else 'are'} described by MISP Galaxy or MITRE ATT&CK"] if o else []) \
            + ([f"{rest} {'is' if rest == 1 else 'are'} known to no source (explained from the report evidence)"] if rest else [])
        pts.append(f"Of the {count(len(enr), 'infection / category', 'infections / categories')} explained in this report, "
                   + ", ".join(said[:-1]) + (" and " if len(said) > 1 else "") + said[-1] + ".")
    peak = I.get("peak_hour")
    kpis = [(f"{I.get('total', 0):,}", "events in this selection"), (pct(I.get("share", 0), 1), f"of the day's {count(I.get('all_total', 0), 'event')}"),
            (f"{I.get('hosts', 0):,}", "source hosts"), (f"{I.get('reports', 0):,}", "reports"),
            (f"{I.get('cross_report_hosts', 0):,}", "hosts in several reports (whole day)"), (f"{I.get('multi_infected', 0):,}", "hosts with several infections (whole day)"),
            (f"{I.get('regular_beacons', 0):,}", "hosts beaconing regularly" + (" (these events)" if I.get("total", 0) < I.get("all_total", 0) else "")), (I.get("beacon_median_label") or "", "typical repeat interval"),
            (f"{I.get('c2_hosts', 0):,}", "C2 / sinkhole domains"), (f"{I.get('dst_ips', 0):,}", "destination IPs"),
            (f"{peak:02d}:00 UTC" if peak is not None else "", "peak hour"), (f"{len(rows):,}", "entries in this list")]
    if I.get("decoded_beacons") is not None:
        kpis.append((f"{I['decoded_beacons']:,}", "decoded beacons"))
    pts, kpis = _awaited_figures(I, pts, kpis)
    B = I.get("breakdowns") or {}
    for r in B.get("src_city") or []:
        r["label"] = str(r.get("label") or "").title()
    titles = [("source", "Reports"), ("attack_class", "Attack types"), ("infection", "Infections / categories"), ("severity", "Severity"),
              ("src_city", "Cities"), ("src_asn", "Source networks"), ("http_host", "C2 / sinkhole domains"), ("dst_geo", "Destination countries"),
              ("dst_asn", "Destination networks"), ("dst_ip", "Destination IPs"), ("dst_port", "Destination ports"), ("tag", "Tags"),
              ("request", "Requested paths"), ("http_agent", "User agents")]
    total = I.get("total", 0)
    rest = _rest(I)
    # each table names its cut ("Top 8 of 23") and ends with Other and Not recorded, so its rows add up to the selection
    bds = [(_bd_title(lbl, B[k], rest.get(k)), [lbl, "Events", "Share"], _A._bd_rows(B[k], total, rest=rest.get(k)))
           for k, lbl in titles if B.get(k)]
    charts = [(_bd_title(lbl, B[k], rest.get(k)), _with_rest(B[k], rest.get(k), unrecorded=False))
              for k, lbl in (("source", "Reports"), ("infection", "Infections / categories"), ("src_asn", "Source networks"),
                             ("src_city", "Cities"), ("attack_class", "Attack types"), ("dst_geo", "Destination countries")) if B.get(k)]
    gl = []
    labels = {x["name"]: x["label"] for x in _A.registry.get()}
    # every report of the selection (report_names), not only the 12 of the breakdown (2026-11-26)
    names = I.get("report_names") or [r["value"] for r in B.get("source") or []]
    for name in names or ([I["value"]] if I.get("kind") == "source" else []):
        d = _A._report_def(name)
        item = (d.get("title") or labels.get(name, name), " ".join(v for v in (d.get("def"), d.get("why")) if v), d.get("url"))
        if item[0] not in {x[0] for x in gl}:
            gl.append(item)
    cols, prow = _A._pdf_rows(D.get("columns") or [], rows, enr)
    sel = _A._pdf_label() or f"{I.get('kind_label', '')}: {I.get('value_label') or I.get('value', '')}"
    base = _A._file_base([(I.get("as_of") or "")[:10], sel, D.get("metric")])
    # a PDF delivered alone (format=pdf) prints the list itself and never points to a CSV that does not come with it
    # (audit 2026-11-27: it named a CSV file "delivered with this report")
    alone = _A.request.args.get("format") == "pdf"
    sources = _sources() if not alone else _sources()[:-1] + [
        "Figures describe the report day up to the time of the analysis. The complete list is printed in this report; "
        "download the report as a ZIP for it as a CSV file too."]
    spec = {"platform_label": "Network communications", "csv_name": None if alone else f"{base}.csv", "title": D.get("title"), "selection": sel, "day": (I.get("as_of") or "")[:10],
            "generated_by": _people.signed_by((getattr(_A.g, "user", None) or {}).get("user", "")), "scope": _A._scope_text(), "demo": _A.is_demo(),
            "intro": _printed_intro(D.get("intro")), "summary_points": pts, "kpis": kpis, "hours": I.get("hours"), "peak_hour": peak,
            "priorities": priorities, "priorities_intro": "The hosts with the most and the strongest signs first. The signs look at the whole day, the events are those of this selection.",
            "enrichment": enr, "enrichment_stats": stats, "enrichment_note": note,
            "columns": cols, "rows": prow, "total": D.get("total", len(rows)), "breakdowns": bds, "charts": charts,
            "glossary": gl, "sources": sources}
    pdf = reports_pdf.build(spec)
    _A.AUTH["audit"].add("report_pdf", user=(getattr(_A.g, "user", None) or {}).get("user", ""), target=f"comms:{D.get('metric')}",
                      detail=f"{sel[:80]} · {len(rows)} rows")
    return _A._report_response(pdf, base, cols, prow, I.get("awaited") or "")


@_R.route("/api/svc/report.pdf")
@_R.route("/api/svc/report")
def api_svc_report_pdf():
    """PDF of one analysis figure on the publicly accessible / vulnerable services platform."""
    if not _A.AUTH["has_perm"]("export"):
        return _A.jsonify(error="Your role cannot download reports (permission 'export')."), 403
    if _A.request.args.get("all") != "1":
        return _A.jsonify(error="all=1 expected"), 400
    I, err = _A._view_json("svc_insight")
    if err:
        return err
    D, err = _A._view_json("svc_drill")
    if err:
        return err
    import reports_pdf
    rows = D.get("rows") or []
    pts = list(I.get("findings") or [])
    hours = None
    hb = I.get("hours_by_family") or {}
    if hb:
        hours = [sum(v[i] for v in hb.values()) for i in range(24)]
    peak = I.get("peak_hour")
    B = I.get("breakdowns") or {}
    here = " (these records)" if I.get("total", 0) < I.get("day_total", 0) else ""      # beside the figures of the whole day
    kpis = [(f"{I.get('total', 0):,}", "records in this selection"), (pct(I.get("share", 0), 1), f"of the day's {count(I.get('day_total', 0), 'record')}"),
            (f"{I.get('hosts', 0):,}", "hosts"), (f"{I.get('vulnerable_hosts', 0):,}", "hosts with a concrete issue" + here),
            (f"{I.get('multi_issue_hosts', 0):,}", "hosts with several issues (whole day)"), (f"{I.get('cross_report_hosts', 0):,}", "hosts in several reports (whole day)"),
            (f"{I.get('critical', 0):,}", "critical records"), (f"{I.get('high', 0):,}", "high-severity records"),
            (f"{I.get('services', 0):,}", "services (reports)"), (f"{I.get('networks', 0):,}", "networks"),
            (f"{I.get('issues', 0):,}", "different issues" + here), (f"{I.get('regions', 0):,}", "regions" + (" (without Unknown region)" if any(r.get("value") == "Unknown region" for r in B.get("region") or []) else ""))]
    total = I.get("total", 0)
    titles = [("service", "Services (reports)"), ("family", "Report families"), ("issue", "Issues"), ("severity", "Severity"),
              ("network", "Networks"), ("region", "Regions"), ("city", "Cities"), ("port", "Ports"), ("tag", "Tags"),
              ("vendor", "Vendors"), ("product", "Products"), ("device_type", "Device types"), ("sector", "Sectors (network type)"),
              ("industry", "Industry (Shadowserver)")]   # the network type, then Shadowserver's own column (2026-11-26)
    rest = _rest(I)
    bds = [(_bd_title(lbl, B[k], rest.get(k)), [lbl, "Records", "Hosts", "Share"], _A._bd_rows(B[k], total, hosts=True, rest=rest.get(k)))
           for k, lbl in titles if B.get(k)]
    charts = [(_bd_title(lbl, B[k], rest.get(k)), _with_rest(B[k], rest.get(k), unrecorded=False))
              for k, lbl in (("service", "Services (reports)"), ("issue", "Issues"), ("network", "Networks"),
                             ("region", "Regions"), ("port", "Ports"), ("vendor", "Vendors")) if B.get(k)]
    G, _ = _A._view_json("svc_glossary")
    gl = []
    names = {str(r.get("value")) for r in B.get("service") or []} | {str(r.get("label")) for r in B.get("service") or []} \
        | {str(v) for v in I.get("report_names") or []}       # every report of the selection, not only the top 10
    for x in (G or {}).get("reports", []):
        if x["name"] in names or x["label"] in names:
            if (x.get("title") or x["label"]) not in {y[0] for y in gl}:
                gl.append((x.get("title") or x["label"], " ".join(v for v in (x.get("def"), x.get("why")) if v), x.get("url")))
    # the issues explained: CVEs (NVD, CISA KEV, EPSS) and the others (definitions; never looked up)
    enr, stats, note = {}, {}, ""
    if _A.AUTH["has_perm"]("malpedia"):
        counts = {}
        for r in B.get("issue") or []:
            counts[r["value"]] = (r.get("count", 0), r.get("hosts", 0))
        by_row = {r.get("name"): r for r in rows} if D.get("row_kind") == "issue" else {}      # an issue's own row: its records and hosts
        for i, r in by_row.items():
            counts.setdefault(i, (r.get("events", 0), r.get("hosts", 0)))
        listed = _A.Counter(i for r in rows for i in ([r.get("name")] if D.get("row_kind") == "issue" else (r.get("issues") or [])) if i)
        order = sorted(set(counts) | set(listed), key=lambda i: (-counts.get(i, (0, 0))[1], -listed.get(i, 0), str(i)))[:80]
        enr = _A.issues_resolve(order, budget=20)
        for i in order:
            c = counts.get(i)
            stats[i] = (f"{c[0]:,} record{'' if c[0] == 1 else 's'} on {c[1]:,} host{'' if c[1] == 1 else 's'}") if c else f"on {listed.get(i, 0):,} listed entr{'y' if listed.get(i, 0) == 1 else 'ies'}"
        kev = [i for i, x in enr.items() if x.get("exploited")]
        if kev:
            pts.insert(0, f"{len(kev)} of the issues in this selection {'is a vulnerability' if len(kev) == 1 else 'are vulnerabilities'} "
                          f"that CISA confirms {'is' if len(kev) == 1 else 'are'} being actively exploited (Known Exploited Vulnerabilities "
                          f"catalog): {', '.join(kev[:8])}"
                          # the rest named as a count, never cut off with "…" (2026-11-18)
                          + (f" and {len(kev) - 8} more, each explained under Issues explained" if len(kev) > 8 else "")
                          + ". Patch these before the other issues.")
        crit = [i for i, x in enr.items() if (x.get("cvss") or {}).get("score") and x["cvss"]["score"] >= 9]
        if crit:
            pts.append(f"{len(crit)} CVE{'s' if len(crit) != 1 else ''} in this selection {'is' if len(crit) == 1 else 'are'} rated critical (CVSS 9 or more).")
        note = ("Issues that are CVEs were looked up in the NIST National Vulnerability Database (description, CVSS score), "
                "CISA's Known Exploited Vulnerabilities catalog (confirmed active exploitation, required action) and FIRST EPSS "
                "(probability of exploitation in the next 30 days). Other issues are not looked up anywhere: they are explained "
                "from the definitions written by the security researchers of the organisation that uses this platform and the "
                "Looking Glass knowledge base, with their references.")
        if any(str(i).startswith("Possible CVE-") for i in (*counts, *listed)):      # its name reads like a CVE that was looked up
            note += " An issue named Possible CVE-... is one of these."
    priorities = None
    if D.get("row_kind") == "ip" and rows:
        kev = {i for i, x in enr.items() if x.get("exploited")}
        first = sorted([r for r in rows if len(r.get("issues") or []) > 1 or "critical" in (r.get("followup") or [])],
                       key=lambda r: (-len(kev & set(r.get("issues") or [])), -len(r.get("issues") or [])))        # the list's own order among equals
        top = first[:15] or rows[:10]
        priorities = (["Host IP", "Follow-up", "Issues", "Reports / services", "Records", "Network", "Device / product"],
                      [[r.get("ip"), _signs(r.get("followup")), ", ".join(r.get("issues") or []),
                        ", ".join(r.get("services") or []), f"{r.get('events', 0):,}", r.get("network"), r.get("device")] for r in top],
                      [0.11, 0.13, 0.22, 0.22, 0.06, 0.13, 0.13])
    cols, prow = _A._pdf_rows(D.get("columns") or [], rows, enr, issues=True, row_name=D.get("row_kind") == "issue")
    pts, kpis = _awaited_figures(I, pts, kpis)
    sel = _A._pdf_label() or ("The whole day" if I.get("total") == I.get("day_total") else "A part of the day's records")
    base = _A._file_base([I.get("day"), sel, D.get("metric")])
    spec = {"platform_label": "Publicly accessible / vulnerable services", "title": D.get("title"), "selection": sel,
            # format=pdf: the PDF alone prints the list and names no CSV (audit 2026-11-27)
            "csv_name": None if _A.request.args.get("format") == "pdf" else f"{base}.csv", "enrichment": enr, "enrichment_stats": stats, "enrichment_note": note,
            "enrichment_title": "Issues explained",
            "day": I.get("day"), "generated_by": _people.signed_by((getattr(_A.g, "user", None) or {}).get("user", "")), "scope": _A._scope_text(),
            "demo": _A.is_demo(), "intro": _printed_intro(D.get("intro")), "summary_points": pts, "kpis": kpis, "hours": hours, "peak_hour": peak,
            "priorities": priorities, "priorities_intro": "The hosts with the most actively exploited CVEs first, then those with the most issues. Their reports are counted over "
                                                            "the whole day, their records in this selection.",
            "columns": cols, "rows": prow, "total": D.get("total", len(rows)), "breakdowns": bds,
            "charts": charts, "glossary": gl, "sources": [_A.SOURCES_TEXT[0], _A.SOURCES_TEXT[2], _A.SOURCES_TEXT[3], _A.SOURCES_TEXT[4]]}
    pdf = reports_pdf.build(spec)
    _A.AUTH["audit"].add("report_pdf", user=(getattr(_A.g, "user", None) or {}).get("user", ""), target=f"services:{D.get('metric')}",
                      detail=f"{sel[:80]} · {len(rows)} rows")
    return _A._report_response(pdf, base, cols, prow, I.get("awaited") or "")


@_R.route("/api/insight")
def api_insight():
    """Analytics for one entity (city, infection, C2 host, country, host, ASN) over the whole replay day."""
    kind = _A.request.args.get("kind", "")
    value = _A.request.args.get("value", "")
    if kind not in _A.INSIGHT_KINDS:
        return _A.jsonify(error="unknown kind"), 400
    rn = _A.parse_iso(_A.request.args.get("at"), _A.replay_now())
    demo = _A.is_demo()
    day = _A.store.get(rn)
    # worked out once per loaded day, viewer and selection, then kept (analytics_api._view_key; svcwarm 2026-12-10);
    # what depends on the moment asked (as_of, the replay hour) and on the analyst's own right (the host labels) is
    # added here, per request
    key = _an._view_key("insight", day, demo, kind, value)
    out = dict(_an._VIEW.get(key, lambda: _insight_core(day, kind, value, demo, beacons=key[4])))
    out["as_of"] = _A.iso(rn)
    out["awaited"] = _A.schedule.awaited(day.start)
    out["current_hour"] = max(0, min(23, int((rn.timestamp() - day.start.timestamp()) // 3600)))   # replay position marker only
    if not demo:                     # the "Abnormal issue count" label, for a viewer with the unmasked permission (P2)
        import host_table
        lab = host_table.LABEL_OF
        if lab:
            out["top_hosts"] = [dict(h, label=x) if x else h for h, x in ((h, lab(h["ip"])) for h in out["top_hosts"])]
    much_viewed.saw((h.get("ref") for h in out["top_hosts"]), demo)
    return _A.jsonify(out)


def _insight_core(day, kind, value, demo, onepass=True, beacons=None):
    """The analysis of one selection on one loaded day, for one masking view (the route keeps it). onepass=False: the
    earlier passes over the whole day, kept as the reference tests/check_svc_onepass.py compares against. beacons:
    whether the day's beacons are decoded, as the key says (None: asked here), so the answer matches its key."""
    if beacons is None:
        beacons = (not demo) and bool(_A.beacon_stats.ready(day))
    day, sofar, ev = _A._slice_on(day, kind, value)
    rn = day.start                   # the day's date only (as_of and the replay hour are set by the route)
    n = len(ev)
    mip = _A.mask_ip if demo else (lambda s: s)

    # per-host timing -> beaconing analysis
    by_host = {}
    for e in ev:
        if e["src_ip"]:
            by_host.setdefault(e["src_ip"], []).append(e["_t"])
    intervals, regular = [], 0
    multi = 0
    for ip, ts in by_host.items():
        if len(ts) >= 3:
            d = [b - a for a, b in zip(ts, ts[1:]) if b > a]
            if len(d) >= 2:
                m = _A._median(d)
                intervals.append(m)
                mean = sum(d) / len(d)
                sd = (sum((x - mean) ** 2 for x in d) / len(d)) ** 0.5
                if mean and sd / mean < 0.5:
                    regular += 1
    own = {}                         # the reports of each host in this selection
    for e in ev:
        if e["src_ip"]:
            own.setdefault(e["src_ip"], set()).add(e["source"])
    # co-infection: hosts in this slice that show >1 infection anywhere today
    all_inf = {}
    if onepass:                      # the whole day's facts of these hosts, made once per loaded day
        per = _an._day_hosts(day)[0]
        for ip in by_host:
            if ip in per:
                all_inf[ip] = per[ip][2]
    else:
        for e in sofar:
            if e["src_ip"] in by_host:
                all_inf.setdefault(e["src_ip"], set()).add(e["infection"] or "unknown")
    multi = sum(1 for s in all_inf.values() if len(s) > 1)

    hours = [0] * 24
    for e in ev:
        hours[int((e["_t"] - day.start.timestamp()) // 3600) % 24] += 1
    peak_hour = max(range(24), key=lambda h: hours[h]) if n else None

    # --- extra chart data for the analysis view
    t0 = day.start.timestamp()
    cur_hour = max(0, min(23, int((rn.timestamp() - t0) // 3600)))   # replay position marker only
    hours_by_class = {}
    timeline = [0] * 96
    for e in ev:
        hours_by_class.setdefault(e["attack_class"], [0] * 24)[int((e["_t"] - t0) // 3600) % 24] += 1
        timeline[min(95, int((e["_t"] - t0) // 900))] += 1
    severity = [{"value": v or "unrated", "count": k} for v, k in _A.Counter(e["severity"] for e in ev).most_common()]

    hosts_sorted = sorted(by_host.items(), key=lambda kv: -len(kv[1]))
    # the host table's rows: the one shared function (host_table.py), also an organisational pattern's host table;
    # it adds the "Abnormal issue count" label for a viewer with the unmasked permission (P2)
    import host_table
    # without the label: it follows the viewer's own right and the pattern days, so the route adds it per request
    top_hosts = host_table.rows(ev, host_table.COMMS, limit=10, asn_label=lambda a: _A.asn_registry.label(a, demo), mip=mip,
                                iso=lambda t: _A.iso(_A.datetime.fromtimestamp(t, _A.timezone.utc)), labels=False)
    if demo:                                   # demo mode (public screens): no label, as no address
        for h in top_hosts:
            h.pop("label", None)
    top10_share = sum(len(ts) for _, ts in hosts_sorted[:10]) / n if n else 0
    company = lambda a: _A.asn_registry.company(a, demo)

    labels = {s["name"]: s["label"] for s in _A.registry.get()}
    import privacy

    def ft(kind):
        """A field's values as this viewer may see them (privacy.free_text), as they are without masking."""
        return (lambda s: privacy.free_text(s, kind)) if demo else None
    # each list with what it leaves out (analytics_api._breakdown): totals = every different value, others = events with
    # a value outside the rows (the "Other" row), unrecorded = events without one. Short lists (attack types,
    # severities) are never cut. Nothing goes missing without saying so (2026-11-26).
    paths = _A.Counter(_A._request_path(e["http_url"]) for e in ev if e["http_url"])
    plan = {
        "source": (12, lambda v: labels.get(v, v), None),
        "attack_class": (None, None, None),
        "infection": (8, None, None),
        "src_city": (8, None, None),
        "src_asn": (8, None, company),          # grouped by company (or alias)
        # grouped by the real value, shown masked in demo mode (the value becomes an opaque reference below)
        "http_host": (8, ft("http_host"), None),
        "dst_ip": (8, mip, None),
        "dst_geo": (8, None, None),
        "dst_asn": (8, None, company),
        "dst_port": (8, None, None),
        "http_agent": (5, ft("http_agent"), None),
        "severity": (None, None, None),
        "tag": (6, None, None),
    }
    breakdowns, meta = {}, {}
    for k, (top_n, lbl_fn, key_fn) in plan.items():
        breakdowns[k], meta[k] = _breakdown(ev, k, top_n, lbl_fn, key_fn)
    breakdowns["request"], meta["request"] = _breakdown(ev, "request", 6, ft("request"), count=paths)
    if demo:
        for key in _A.REF_KINDS:
            for r in breakdowns.get(key, []):
                r["value"] = _A.host_refs.ref(r["value"])
        # report text in the other lists as an event shows it to a masked viewer (privacy._kept): a host, address or
        # e-mail written in a threat name, tag, place, port or severity is masked
        for key in ("infection", "src_city", "dst_geo", "dst_port", "severity", "tag"):
            for r in breakdowns.get(key, []):
                r["value"] = r["label"] = privacy.kept_value(key, r["value"])
        for h in top_hosts:
            h["city"] = privacy.kept_value("src_city", h["city"])
    for r in breakdowns["dst_port"]:
        r["value"] = str(r["value"])
    breakdowns = {k: v for k, v in breakdowns.items() if v and not (k == kind)}
    meta = {k: m for k, m in meta.items() if k in breakdowns}
    # every report of the selection, by events (the PDF's References name each one, not only the top 12)
    report_names = [v for v, _ in _A.Counter(e["source"] for e in ev).most_common()]

    # cross-report correlation: the same hosts seen in other collections today
    slice_hosts = set(by_host)
    host_sources = {}
    if onepass:                      # in the day's first-seen order, as the pass over the day made it
        per, day_count = _an._day_hosts(day)
        for ip in sorted((ip for ip in slice_hosts if ip in per), key=lambda ip: per[ip][0]):
            host_sources[ip] = per[ip][1]
        n_reports = len(day_count)
    else:
        for e in sofar:
            if e["src_ip"] in slice_hosts:
                host_sources.setdefault(e["src_ip"], set()).add(e["source"])
        n_reports = len({e["source"] for e in sofar})
    cross_hosts = [ip for ip, s in host_sources.items() if len(s) > 1]
    # the reports of these hosts beyond this selection's own; none (a network holds every report of its hosts): the reports they share
    elsewhere = {ip: rest for ip in cross_hosts if (rest := [s for s in host_sources[ip] if s not in own[ip]])}
    told = elsewhere or {ip: host_sources[ip] for ip in cross_hosts}
    other_src = _A.Counter(s for reps in told.values() for s in reps)

    # plain-language findings
    insights = []
    if n:
        day_txt = rn.strftime("%Y-%m-%d")
        share = n / max(1, len(sofar))
        share_txt = "less than 0.1%" if 0 < share < 0.001 else pct(share, 1)
        insights.append(f"Shadowserver reported {n:,} event{'' if n == 1 else 's'} for {day_txt}. "
                        f"That is {share_txt} of all {count(len(sofar), 'event')} across {count(n_reports, 'report')}.")
        src_b = breakdowns.get("source")
        if src_b and kind != "source":
            n_src = meta["source"]["distinct"]          # every report, not the 12 listed (2026-11-26)
            parts = ", ".join(f"{r['label']} {pct(r['share'])}" for r in src_b[:4])
            rest = n_src - len(src_b[:4])
            insights.append(f"Found in {n_src:,} report{'s' if n_src > 1 else ''}: {parts}"
                            + (f", and {rest:,} more report{'s' if rest > 1 else ''}" if rest > 0 else "") + ".")
        insights.append(f"{count(len(by_host), 'different source host')} {'was' if len(by_host) == 1 else 'were'} involved. "
                        f"The {count(min(10, len(by_host)), 'most active host')} {'accounts' if len(by_host) == 1 else 'account'} for {pct(top10_share)} of these events.")
        if cross_hosts and kind != "src_ip":
            top_other = ", ".join(f"{labels.get(s, s)} ({k:,})" for s, k in other_src.most_common(3))
            cls = {s["name"]: s["class"] for s in _A.registry.get()}
            mixed = sum(1 for ip in told if len({cls.get(s) for s in host_sources[ip]}) > 1)
            msg = (f"{len(told):,} of these hosts {'also ' if elsewhere else ''}{'appears' if len(told) == 1 else 'appear'} in "
                   f"{'other reports' if elsewhere else 'more than one report'} on the same day, most often in {top_other}.")
            if mixed:
                msg += (f" {mixed:,} of them {'shows' if mixed == 1 else 'show'} more than one kind of activity"
                        " (for example botnet C2 traffic and attacks), which strongly suggests a compromised device.")
            else:
                msg += (f" {'It is' if len(told) == 1 else 'Each of them is'} in reports of one kind of activity only"
                        " (for example two sinkhole reports), which can mean several infections on the same device.")
            insights.append(msg)
        # the host's address, not its reference: host_sources is keyed by address (review 2026-11-13: the reference
        # never matched, so this sentence never showed)
        host_ip = _A.host_refs.resolve(value) if kind == "src_ip" else None
        if kind == "src_ip" and len(host_sources.get(host_ip, ())) > 1:
            insights.append(f"This host appears in {len(host_sources[host_ip])} different reports on the same day.")
        if intervals:
            insights.append(f"Hosts seen at three or more different times{' in these events' if n < len(sofar) else ''} typically repeat every {_A._fmt_dur(_A._median(intervals))} (median). "
                            f"{regular:,} of these {count(len(intervals), 'host')} {'repeats' if regular == 1 else 'repeat'} at a regular rhythm, which points to automated beaconing or scripted attacks.")
        if multi:
            insights.append(f"{multi:,} of these hosts {'shows' if multi == 1 else 'show'} more than one infection / category on the same day, which suggests several infections on one device or proxy software bundled with malware.")
        if peak_hour is not None:
            insights.append(f"Activity peaked between {peak_hour:02d}:00 and {(peak_hour + 1) % 24:02d}:00 UTC, with {count(hours[peak_hour], 'event')}.")
        for key, what in (("source", "report"), ("infection", "infection / category"), ("src_asn", "source network"), ("http_host", "C2 domain"), ("src_city", "affected city")):
            b = breakdowns.get(key)
            if b and b[0]["share"] >= 0.5 and len(b) > 1:
                lbl = b[0]["label"].title() if key == "src_city" else b[0]["label"]
                insights.append(f"By {what}, {lbl} accounts for most of these events ({pct(b[0]['share'])}).")
        hosts_n = len({e["http_host"] for e in ev if e["http_host"]})
        if kind != "http_host" and hosts_n > 1:
            insights.append(f"{hosts_n:,} different C2 / sinkhole domains were contacted.")

    shown_value = value
    if demo:                # report text as an event shows it to a masked viewer (privacy.kept_value)
        severity = [dict(r, value=privacy.kept_value("severity", r["value"])) for r in severity]
        for h in top_hosts:
            h["infections"] = [privacy.kept_value("infection", x) for x in h["infections"]]
        if kind in privacy.REPORT_TEXT_KEEP or kind in privacy.PORT_FIELDS:
            shown_value = privacy.kept_value(kind, value)
    return dict(
        kind=kind, kind_label=_A.INSIGHT_KINDS[kind], value=shown_value, as_of=_A.iso(rn),
        # not rounded: a share rounded to 4 places read "0%" for 1 of 43,281 (2026-11-26)
        total=n, share=n / max(1, len(sofar)), all_total=len(sofar),
        # an empty value is not a network or an address (review 2026-11-13: both counts included it)
        hosts=len(by_host), asns=len({e["src_asn"] for e in ev if e["src_asn"]}), c2_hosts=len({e["http_host"] for e in ev if e["http_host"]}),
        dst_ips=len({e["dst_ip"] for e in ev if e["dst_ip"]}),
        first=ev[0]["extracted_date"] if ev else None, last=ev[-1]["extracted_date"] if ev else None,
        beacon_median=_A._median(intervals), beacon_median_label=_A._fmt_dur(_A._median(intervals)), regular_beacons=regular,
        multi_infected=multi, hours=hours, peak_hour=peak_hour,
        # decoded_beacons, beacon_devices: analysts and admins, once the day is labelled (beacon_stats.ready)
        **({} if demo or not beacons else _A.beacon_stats.counts(ev)),   # the key's masked value (svcwarm3)
        hours_by_class=hours_by_class, current_hour=cur_hour, timeline=timeline, severity=severity,        insights=insights, breakdowns=breakdowns, top_hosts=top_hosts,
        # beside each breakdown: how many different values it has (totals), the events with a value outside its rows
        # (others: an "Other" row) and the events without a value (unrecorded); rows + others + unrecorded = total
        totals={k: m["distinct"] for k, m in meta.items()}, others={k: m["other"] for k, m in meta.items()},
        unrecorded={k: m["none"] for k, m in meta.items()}, report_names=report_names,
        cross_report_hosts=len(cross_hosts), reports=len({e["source"] for e in ev}),
        value_label=_A._value_label(kind, value, demo, labels),
        scope=dict(zip(("kind", "value"), _A._parse_time_value(value)[2:])) if kind == "time" else None,
        scope_label=(lambda s: _A._value_label(s[2], s[3], demo, labels) if s[2] else None)(_A._parse_time_value(value)) if kind == "time" else None,
        asns_covered=[] if demo or kind not in ("src_asn", "dst_asn") else sorted(_A.asn_registry.resolve(value)),
    )


def _value_label(kind, value, demo, labels):
    """Human (and, in demo mode, concealed) title for the entity being analysed."""
    if kind == "time":
        start, dur, sk, sv = _A._parse_time_value(value)
        return f"{_A._hm(start)} to {_A._hm(start + dur)} UTC"   # the browser adds the selection it belongs to
    if kind == "source":
        return labels.get(value, value)
    if kind in ("src_asn", "dst_asn"):
        asns = sorted(_A.asn_registry.resolve(value))
        if demo:
            return _A.asn_registry.alias(asns[0]) if asns else value
        name = _A.asn_registry.name(asns[0]) if asns else None
        return f"{name} ({', '.join('AS' + a for a in asns)})" if name else f"AS{value}"
    if kind == "src_ip":
        ip = _A.host_refs.resolve(value)
        return _A.mask_ip(ip) if demo else ip
    if kind in _A.REF_KINDS:
        value = _A.host_refs.resolve(value)
    if kind == "dst_ip":
        return _A.mask_ip(value) if demo else value
    if kind in ("http_host", "http_agent", "request"):
        import privacy
        return privacy.free_text(value, kind) if demo else value
    if kind == "dst_port":
        return f"Port {value}"
    return None   # route / dst_place: the browser writes them with full country names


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
