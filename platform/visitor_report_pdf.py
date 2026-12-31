# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The activity report as a PDF, for one receiver (visitor_reports.py gathers `a`). Pure drawing: no look-up, no file but the country's
own shape, no connection. The look, the TLP label and the preview's marks are the analysts' and the advisory's (combo_pdf.AnalystDoc,
advisory_pdf.Flow, pdf_logo, pdf_refs); a preview carries its mark on every page, the final report none.

What stands in `a` is this receiver's alone: nothing here counts, names or hints at another one."""
import json
import math
import os
from datetime import datetime, timezone

from reportlab.lib.colors import Color, HexColor

import combo_pdf
import pdf_logo
import pdf_refs
import tlp
import visitors
from advisory_pdf import Flow
from executive_pdf import AMBER, BLUE, DIM, M, MUTE, RED, SLATE, TEAL, TXT, VIOLET, W

HERE = os.path.dirname(os.path.abspath(__file__))
SHAPES = os.path.join(HERE, "static", "data", "adm1")
ORIGIN = ("An estimate from the network's registration and location data. It does not show who is behind the address, and the host itself may be a "
          "victim. A country is estimated for each address: one network can span several.")
REGIONS = "A region is an estimate of limited accuracy too, and only given where its source and the country list name the same country."
EXPOSED = ("What the named source knows of these hosts. Not verified by us: an open port or a known vulnerability is not proof of compromise. The "
           "vulnerabilities are the known ones of the software version the source saw.")
RESEMBLE = "Requests that resemble known exploits"
TRIED = "Matched by pattern. The products do not run on this platform. An attempt does not show that the host has this weakness itself, nor that it worked."
OUTSIDE = "Reported by third parties, not verified by us and not part of our own observations."
CHECK = "Reports of the Shadowserver Foundation in which the receiver may find these hosts. A match by port alone is a weak sign."
LISTS = ("Network and country lists", {"url": "https://github.com/sapics/ip-location-db"})
ATTACK = ("MITRE ATT&CK", {"url": "https://attack.mitre.org/"})
HEAD = 14                                     # a table's head line
NONE = "–"


class Doc(combo_pdf.AnalystDoc):
    @staticmethod
    def label_of(section):
        return "REFERENCES" if str(section).startswith("References") else "ACTIVITY REPORT"

    def footer(self):
        a, page = self.meta["advisory"], f"Page {self.page}"
        self.text(W - M, 14, page, 7.2, MUTE, anchor="end")
        self.tlp_mark(14, W - M - self.c.stringWidth(page, self.F["r"], 7.2) - 10)
        if self.preview_text():
            self.text(M, 14, self.preview_text(), 7.2, HexColor("#f5b54a"), True)
            return
        self.text(M, 14, f"Activity report {a['ref']}. Generated {_when(a['made'])} by {a['org'] or 'the CSIRT'}.", 7.2, MUTE)


def _when(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if t else NONE


def _minutes(seconds):
    if seconds is None:
        return NONE
    return f"{seconds:.0f} seconds" if seconds < 120 else f"{seconds / 60:.0f} minutes" if seconds < 7200 else f"{seconds / 3600:.0f} hours"


def _table(f, title, intro, cols, rows, none):
    """A heading that keeps its table's head and first row; `none` in words when there is no row."""
    f.heading(title, keep=HEAD + f.row_height(cols, rows[0]) if rows else 20, intro=intro)
    if rows:
        f.table(cols, rows)
    else:
        f.para(none, color=DIM)


def _new(f, title):
    f.title = title
    f.y = f.doc.new_page(title)


def _begun(a, level):
    """An empty report with its first page. combo_pdf.AnalystDoc reads what a page of a report that leaves the house needs from one key."""
    look = {**{k: a[k] for k in ("ref", "org", "look", "brand", "made", "preview")}, "tlp": level["key"], "tlp_colour": level["colour"]}
    doc = Doc({"platform_label": "LG Activity", "scope": "", "header": a["ref"], "generated_by": "", "advisory": look})
    doc.c.setTitle(f"{a['title']} · {a['ref']}")
    return Flow(doc, "Activity report")


def build(a):
    """The PDF's bytes. a: visitor_reports.assemble()."""
    level = tlp.of(a["tlp"])
    f = _begun(a, level)
    doc = f.doc
    _words(f, a, level)
    if a["insights"]:
        _new(f, "Origin")
        _origin(f, a)
        if a["exposure"]:
            _new(f, "Exposure of the attacking hosts")
            _exposure(f, a)
        _new(f, "Activity")
        _activity(f, a)
    else:                                         # the advisor left the analysis pages out: the hosts and what they tried stay
        _new(f, "Source hosts")
        _hosts(f, a)
    _tried(f, a)
    if a["outside"]:
        _new(f, "External intelligence")
        _outside(f, a)
    _references(doc, a)
    return doc.done()


def _words(f, a, level):
    doc = f.doc
    f.y = pdf_logo.logo_section(doc, f.y, a["logo"], f"{a['org']} Activity Report".strip(), a["title"])
    x = M
    for label, val in (("Recipient", a["recipient"]), ("TLP", level["key"]), ("Reference", a["ref"]), ("Country", a["country"]), ("Date", _when(a["made"])[:10]),
                       ("Prepared by", a["org"]), ("Finding", a["finding"])):
        if not val:
            continue
        val = doc.fit(val, 330, 10, True)
        w = max(min(330, doc.c.stringWidth(doc.s(val), doc.F["b"], 10)), doc.c.stringWidth(label.upper(), doc.F["r"], 7.6)) + 26
        if x + w > W - M:
            f.y -= 34; x = M
        doc.text(x, f.y - 8, label.upper(), 7.6, MUTE)
        doc.text(x, f.y - 21, val, 10, TXT, True)
        x += w
    f.y -= 38
    f.para(f"{level['key']} ({level['short']}): {level['text']} Traffic Light Protocol 2.0, FIRST.", 8.8, HexColor(level["colour"]))
    f.heading("Description")
    f.rich(a["text"] or "No description.")
    if a["pattern"]:
        f.heading("Observed pattern")
        f.para(f"{a['pattern'][0]}. {a['pattern'][1]}")
    f.heading("Recommended Actions")
    f.rich(a["actions"] or "None.")
    _table(f, "Shadowserver reports to check", [CHECK], [("Report", .4, False), ("Why", .6, False)], [[r["title"], r["why"]] for r in a["reports"]],
           "None of the reports we know fits what was seen.")


# ---- where it came from
def _shape(iso):
    """The country's own map file, None when there is none."""
    try:
        with open(os.path.join(SHAPES, f"{iso}.json"), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def country_map(doc, iso, shape, x, y, w, h):
    """The country's outline in one colour, y its top. Says so when there is no shape."""
    if not shape:
        doc.text(x, y - 20, "No map: the country is not known." if not iso else "No map for this country.", 9, MUTE)
        return
    x0, y0, x1, y1 = shape["bbox"]
    kx = math.cos(math.radians((y0 + y1) / 2))
    s = min(w / (max(x1 - x0, .01) * kx), h / max(y1 - y0, .01))
    ox, oy = x + (w - (x1 - x0) * kx * s) / 2, y - h + (h - (y1 - y0) * s) / 2
    c = doc.c
    c.setFillColor(Color(.94, .36, .42, .5)); c.setStrokeColor(RED); c.setLineWidth(.5)
    path = c.beginPath()
    for ring in (ring for r in shape["regions"].values() for poly in r["polys"] for ring in poly):
        for i, (lon, lat) in enumerate(ring):
            (path.lineTo if i else path.moveTo)(ox + (lon - x0) * kx * s, oy + (lat - y0) * s)
        path.close()
    c.drawPath(path, stroke=1, fill=1, fillMode=0)


def region_card(doc, a, shape, y, w, h):
    """The Executive report's region map with its list of regions, by source hosts; no town. A region of another country than the map's (a
    constituent's hosts can stand in several) is in the list alone, with its country."""
    rows = [{"value": r["region"] or "Unknown region", "label": r["region"] if r["iso"] == a["iso"] else f"{r['region']}, {r['country']}", "count": r["hosts"],
             "hosts": r["hosts"], "here": r["iso"] == a["iso"]} for r in a["regions"]]
    top = doc.card(M, y, w, h, "Source hosts per region", "An estimate. The more hosts, the redder the region.")
    doc.region_map(M + 10, top, w * .56, h - (y - top) - 12, shape, [r for r in rows if r["here"] and r["value"] != "Unknown region"], {}, False)
    doc.region_tree(M + w * .56 + 22, top - 4, w * .44 - 36, y - h + 24, rows, {}, False)


def _regions_said(a):
    """The regions' sources with their day, for the line beside the map."""
    said = ", ".join(f"{x['source']} of {x['day']}" for x in a["located"])
    return f"An estimate: {said}" if said else "Not known"


def _origin(f, a):
    doc, tall, wide, shape = f.doc, 250 if a["located"] else 210, 520 if a["located"] else 330, _shape(a["iso"])
    f.para(f"{ORIGIN} {REGIONS}" if a["located"] else ORIGIN, 8.8, DIM)
    top = f.y
    if a["located"]:
        region_card(doc, a, shape, top, wide, tall)
    else:
        doc.card(M, top, wide, tall)
        country_map(doc, a["iso"], shape, M + 10, top - 10, wide - 20, tall - 20)
    x, y = M + wide + 24, top - 12
    for label, value in (("Country", f"{a['country'] or 'Unknown'}, an estimate, lists of {a['day'] or 'an unknown day'}"), ("Regions", _regions_said(a)), ("Networks", f"{len(a['networks']):,}"),
                         ("Source hosts", f"{len(a['hosts']):,}"), ("Active period", f"{_when(a['first'])} to {_when(a['last'])}"),
                         ("Most active hour", a["hour"]), ("Median interval", _minutes(a["gap"]))):
        doc.text(x, y, label.upper(), 7.4, MUTE)
        y = doc.wrap(x, y - 14, value or NONE, W - M - x, 10.5, TXT, True) - 10
    f.y = min(top - tall, y) - 12
    _table(f, "Networks", [], [("Organisation", .46, False), ("Hosts", .1, False), ("Events", .12, False), ("First seen (UTC)", .16, False), ("Last seen (UTC)", .16, False)],
           [[n["org"], f"{n['hosts']:,}", f"{n['events']:,}", _when(n["first"])[:16], _when(n["last"])[:16]] for n in a["networks"]], "None.")
    _hosts(f, a)


def _hosts(f, a):
    _table(f, "Source hosts", [], [("Address", .18, True), ("Organisation", .2, False), ("Events", .07, False), ("Active (UTC)", .16, False), ("Techniques", .12, False),
                                   (RESEMBLE, .27, False)],
           [[h["ip"], h["org"], f"{h['n']:,}", f"{_when(h['first'])[:16]} to {_when(h['last'])[:16]}", ", ".join(h["techniques"]) or NONE, ", ".join(h["tried"]) or NONE]
            for h in a["hosts"]], "None.")


# ---- what the hosts themselves show
def _exposure(f, a):
    _table(f, "Exposure of the attacking hosts", [EXPOSED],
           [("Address", .17, True), ("Organisation", .15, False), ("Open ports", .1, False), ("Software", .13, False), ("Host's own vulnerabilities", .14, False),
            ("Matching Shadowserver reports", .18, False), ("Source", .13, False)],
           [[x["ip"], x["org"], ", ".join(map(str, x["ports"])) or NONE, ", ".join(x["software"]) or NONE, ", ".join(x["cves"]) or NONE,
             "; ".join(f"{c['title']} ({c['why']})" for c in x["checks"]) or NONE, f"{x['source']}, {_when(x['at'])}" if x["at"] else x["source"]] for x in a["exposure"]], "None.")
    if a["weak"]:
        _table(f, "Known vulnerabilities on these hosts", ["Score and words from our own library. A number alone: the library does not hold it."],
               [("CVE", .14, False), ("CVSS", .08, False), ("Vulnerability", .52, False), ("Hosts", .26, True)],
               [[x["cve"], x["cvss"] or NONE, x["title"] or NONE, ", ".join(x["hosts"])] for x in a["weak"]], "None.")


# ---- what they did here
def _bars(f, days):
    """Events for each day from the first to the last."""
    doc, tall = f.doc, 110
    f.heading("Events per day", keep=tall + 20)
    c, wide = doc.c, W - 2 * M
    base, most, step = f.y - tall, max(n for _d, n in days), wide / len(days)
    c.setStrokeColor(Color(1, 1, 1, .14)); c.setLineWidth(.6); c.line(M, base, W - M, base)
    c.setFillColor(AMBER)
    for i, (_day, n) in enumerate(days):
        if n:
            c.rect(M + i * step + step * .12, base, min(step * .76, 60), max(1.5, (tall - 18) * n / most), stroke=0, fill=1)
    doc.text(M, base - 11, days[0][0], 7.6, MUTE)
    if len(days) > 1:
        doc.text(W - M, base - 11, days[-1][0], 7.6, MUTE, anchor="end")
    doc.text(W - M, f.y - 6, f"Most in one day: {most:,}", 7.6, MUTE, anchor="end")
    f.y = base - 22


def _activity(f, a):
    doc, wide = f.doc, (W - 2 * M) / 5
    for i, (label, n) in enumerate((("Source hosts", len(a["hosts"])), ("Events", a["events"]), ("Active days", a["active_days"]), ("Techniques", len(a["techniques"])),
                                    ("Resembled exploits", len(a["tried"])))):
        doc.text(M + i * wide, f.y - 22, f"{n:,}", 20, TXT, True)
        doc.text(M + i * wide, f.y - 35, label, 8.6, DIM)
    f.y -= 48
    if a["days"]:
        _bars(f, a["days"])


def _tried(f, a):
    _table(f, "ATT&CK techniques", ["Confirmed by an analyst."], [("Technique", .12, False), ("Name", .38, False), ("Events", .1, False), ("Observed", .4, False)],
           [[t["id"], t["name"] or NONE, f"{t['n']:,}", "; ".join(t["what"])] for t in a["techniques"]], "None confirmed.")
    _table(f, RESEMBLE, [TRIED], [("CVE", .13, False), ("Request", .24, False), ("Evidence", .16, False), ("Number", .08, False), ("Example", .39, True)],
           [[t["cve"] or NONE, t["words"], t["grade"], f"{t['n']:,}", t["example"]] for t in a["tried"]], "None confirmed.")


def _outside(f, a):
    f.para(OUTSIDE, 9.2, DIM)
    for source in a["outside"]:
        _table(f, source["name"], [], [("Address", .2, True), ("Statistics", .5, False), ("Asked (UTC)", .3, False)],
               [[r["ip"], "; ".join(f"{k}: {v}" for k, v in r["facts"]) or r["said"], _when(r["at"])] for r in source["rows"]], "None.")


def summary(a):
    """Management's Executive report: the figures of its page as focused, hosts by number, no address. a: visitor_reports.Desk.summary()."""
    level, title, figs, seen = tlp.of(a["tlp"]), "Activity targeting this Looking Glass instance", a["figures"], a["exposure"]
    f = _begun({**a, "title": title, "look": "designed", "brand": a["org"] or "Looking Glass", "preview": None}, level)
    doc = f.doc
    f.y = pdf_logo.logo_section(doc, f.y, a["logo"], f"{a['org']} Executive Report".strip(), title)
    f.para(f"{a['ref']}. {a['receiver']}. Focused on: {a['focus'] or 'nothing, all of it'}. {_when(figs['first'])} to {_when(figs['last'])}. No individual addresses are shown: hosts have numbers.", 9.4, DIM)
    doc.kpis(f.y, [(f"{figs['hosts']:,}", "Source hosts", f"{len(figs['networks']):,} networks", BLUE), (f"{figs['events']:,}", "Events", "", SLATE), (f"{len(a['techniques']):,}", "Techniques", "MITRE ATT&CK", VIOLET),
                   (f"{len(a['tried']):,}", "Resembled exploits", "requests that resemble known exploits", AMBER), (NONE if figs["score"] is None else str(figs["score"]), "Highest abuse score", "of 100", RED),
                   (f"{a['signins']:,}", "Successful sign-ins", "hosts", TEAL)])
    f.y -= 80
    if a["pattern"]:
        f.para(f"Observed pattern: {a['pattern'][0]}. {a['pattern'][1]}")
    _new(f, "Origin")
    iso = figs["regions"][0]["iso"]
    f.para(f"{ORIGIN} {REGIONS} {_regions_said(figs)}.", 8.8, DIM)
    region_card(doc, {"regions": figs["regions"], "iso": iso}, _shape(iso), f.y, W - 2 * M, 250)
    f.y -= 262
    _counted(f, "Networks", "Hosts", [[n["org"], n["hosts"]] for n in figs["networks"]])
    _new(f, "Attack activity")
    _counted(f, "Attack types", "Events", a["kinds"])
    _counted(f, "ATT&CK techniques", "Events", [[f"{t['id']} {t['name']}", t["events"]] for t in a["techniques"]])
    _counted(f, RESEMBLE, "Events", [[" ".join(x for x in (t["cve"], t["words"], f"({t['grade']})") if x), t["events"]] for t in a["tried"]], [TRIED])
    _counted(f, "Shadowserver reports to check", "Hosts", [[r["title"], r["hosts"]] for r in a["reports"]], [CHECK])
    _new(f, "Exposure of the attacking hosts")
    f.para(f"{seen['hosts']:,} of {figs['hosts']:,} hosts with data{', ' + ', '.join(seen['sources']) if seen['sources'] else ''}. {EXPOSED}", 8.8, DIM)
    _counted(f, "Open ports", "Hosts", [[f"Port {p}", n] for p, n in seen["ports"]])
    _counted(f, "Software", "Hosts", seen["software"])
    _counted(f, "Known vulnerabilities", "Hosts", [[" ".join(x for x in (c["cve"], c["title"]) if x), c["hosts"]] for c in seen["cves"]])
    _table(f, "Hosts", [], [("Host", .12, False), ("Organisation", .34, False), ("Events", .1, False), ("Abuse score", .12, False), ("Compromised", .32, False)],
           [[r["host"], r["org"], f"{r['events']:,}", NONE if r["score"] is None else str(r["score"]), r["compromised"]] for r in a["rows"]], "None.")
    _references(doc, {**a, "cards": [], "located": figs["located"]})
    return doc.done()


def _counted(f, title, unit, rows, intro=()):
    _table(f, title, list(intro), [("Name", .8, False), (unit, .2, False)], [[str(name), f"{n:,}"] for name, n in rows], "None.")


def _references(doc, a):
    missing = []
    reports = pdf_refs.report_entries([r["title"].removesuffix(" Report") for r in a["reports"]], missing=missing)
    held = {e["title"] for e in reports}
    known = {r["title"].removesuffix(" Report"): r["url"] for r in a["reports"] if r.get("url")}
    reports += [{"title": t, "url": known[t], "severity": "", "where": ""} for t in known if t not in held]
    named = [*a["cards"], *([ATTACK] if a["techniques"] else []), *([LISTS] if a["day"] else []),
             *((name, {"url": link}) for name, link in dict.fromkeys(tuple(c) for x in a["located"] for c in x["credit"]))]
    groups = pdf_refs.groups(named, {}, reports)
    pdf_refs.draw(doc, groups, pdf_refs.intro_text(groups, "this report", "the Shadowserver reports named in it", [m for m in missing if m not in known]))


def hour_of(counts):
    """ "14:00 to 15:00 UTC", the hour with the most events, from {hour of the day: events}."""
    if not counts:
        return ""
    best = min(counts, key=lambda k: (-counts[k], k))
    return f"{best:02d}:00 to {(best + 1) % 24:02d}:00 UTC"


def days_of(counts):
    """[(day, events)] without a gap from {day number since 1970: events}."""
    return [(visitors.when(d * 86400)[:10], counts.get(d, 0)) for d in range(min(counts), max(counts) + 1)] if counts else []
