#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The portal pages say when a list is cut and never mislead with a share (2026-11-26, "nothing goes missing"): each
page's own code (the held copies when there are some) RUNS under node on made-up figures:

  intel.js        a part of a report reads ">99%", never "100%"; each services report says "and 2 more sets" and shows
                  them on a click; decoded-beacon operators past 6 are counted; a code that will not load says why
                  (never a row that silently vanishes)
  intelligence.js a value of 1 in 43,281 records reads "<1%", never "0%", in the breakdown and the key findings
  combos.js       "Top 8 of 23 networks", "Top 8 of 40 cities", "Top 6 of 9 kinds", "Top 6 of 14 ports"; a region's
                  "and 3 more cities"; all researchers' notes on a click; "<1%" repeating, never "0%"
  review.js       "The first 12 of 15 notes", all on a click; the drill-down first, the whole combination as context
  advisory-portal.js  "Top 20 of 57 recipients", "Top 10 of 31 impacts", "Top 10 of 26 reports"
  advisory.js     "again" counts all 900 devices, not the 500 listed; a 300-byte file reads "300 bytes", never "0 KB"

Skips (77) where node is not installed. Run: .venv/bin/python tests/check_page_cuts_portals.py"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {str(detail)[:700]}" if detail else ""))


def ran(what, out, raw):
    if out is None:
        ok(f"{what} runs", False, raw)
    return out


if not H.NODE:
    print("SKIPPED: node is not installed here (CI runs this check)")
    sys.exit(77)

# ---------------------------------------------------------------- intel.js
SRC = H.page_src("intel.js")
print(f"== intel.js ({os.path.basename(H.page_path('intel.js'))})")
defs = H.extract(SRC, ["$", "el", "fmt", "svg", "ICON", "GROUP", "ORDER", "SHOW", "pct", "beaconCode", "plural", "rn", "OS_NAME", "shownValue",
                       "iconBtn", "codeChip", "noteBtn", "beaconChip", "noteBtnFor", "copySeg", "figures", "valueRow", "kindCard", "seenIn",
                       "repCount", "everyCard", "paint"], optional=("beaconCode",))
ops = [{"value": f"op{i}", "count": 100 - i, "share": (100 - i) / 1000, "hosts": 6, "repeat_hosts": 0} for i in range(8)]
data = {
    "report": {"report": "event4_sinkhole", "name": "m0yv", "records": 1000,
               "indicators": [{"kind": "Beacon operator", "distinct": 8, "values": ops},
                              {"kind": "C2 domain", "distinct": 1, "values": [{"value": "a.example", "count": 999, "share": 0.9996, "hosts": 9, "repeat_hosts": 0}]}],
               "combinations": []},
    "every": {"name": "m0yv", "section": "infections", "days": ["2026-11-25"],
              "cross": {"sources": [], "infections": [], "issues": [], "issues_total": 0,
                        "services": [{"report": "scan_x", "title": "Accessible X", "kind": "Services reports", "hosts": 12,
                                      "combinations": [{"items": [f"v{i}"], "hosts": 6, "code": f"LG-C-0000000{i}"} for i in range(5)]}]}},
}
JS = defs + r"""
let st = null; const copy = () => {}, open = () => {}, keepPlace = () => {}, toast = () => {};
const acrossView = () => {}, compareView = () => {}, servicePane = () => {}, comboCard = () => el("div");
ROUTES.push(["operator=op3", 404, { error: "No selection of 5 or more devices carries these beacons in the days in memory: an analyst can hand them over." }],
            ["/api/beacon/code", 200, { code: "LG-B-12345678", text: "decoded beacons" }]);
const D = JSON.parse(process.argv[1]);
(async () => {
  const out = {};
  st = { i: 0, q: "", focus: null, open: {}, rail: el("div"), pane: el("div"), d: { name: "m0yv", section: "infections", reports: [D.report] } };
  paint();
  await new Promise((r) => setTimeout(r, 20));
  out.pane = lines(st.pane);
  out.ops_rows = st.pane.querySelectorAll(".ig-beacon-code").length;
  out.op3 = (st.pane.querySelectorAll(".ig-beacon-code").find((r) => r.textContent.includes("Operator op3")) || { textContent: "" }).textContent;
  const card = everyCard(D.every); out.every = lines(card);
  const b = card.querySelectorAll("button").find((x) => /^Show all 5$/.test(x.textContent)); out.every_btn = !!b;
  if (b) b.click();
  out.every_sets_after = everyCard(D.every).querySelectorAll(".ig-every-k").length;
  console.log(JSON.stringify(out));
})();
"""
o = ran("Intel gathered", *H.run(JS, data))
if o:
    ok("a value on 999 of 1,000 records reads '>99%', never '100%'", ">99%" in o["pane"] and "100%" not in o["pane"], [x for x in o["pane"] if "%" in x])
    ok("decoded-beacon operators: 6 rows with a code and a line counting the other 2",
       o["ops_rows"] == 6 and any("2 more operators are listed in the Beacon operator card" in x for x in o["pane"]), (o["ops_rows"], o["pane"][-6:]))
    ok("an operator whose code is refused keeps its row and says why", "Operator op3" in o["op3"] and "No code for this one: No selection of 5 or more devices" in o["op3"], o["op3"])
    ok("each services report: 3 sets shown, 'and 2 more sets', a 'Show all 5' button", "and 2 more sets" in o["every"] and o["every_btn"], o["every"])
    ok("...which shows all 5 sets", o["every_sets_after"] == 5, o["every_sets_after"])

# ---------------------------------------------------------------- intelligence.js
SRC = H.page_src("intelligence.js")
print(f"== intelligence.js ({os.path.basename(H.page_path('intelligence.js'))})")
defs = H.extract(SRC, ["el", "fmt", "pl", "dayLabel", "drawView"])
d = {"title": "Compromised website", "meaning": "m", "days": ["2026-11-25"], "day": "2026-11-25", "total": 43281, "hosts": 10, "q": "",
     "stats": {"records": 43281, "hosts": 10, "networks": 2, "regions": 1, "fields": []},
     "facets": [{"key": "tag", "label": "Tag", "values": [{"value": "big", "label": "big", "rows": 43280}, {"value": "tiny", "label": "tiny", "rows": 1}], "more": 0}]}
JS = r"""const $ = (id) => document.getElementById(id);
const view = { name: "", day: "", filters: {}, q: "", reveal: false }; const fetchView = () => {}, table = () => el("div"), codeBox = () => el("div"), hostView = () => {};
""" + defs + r"""
const d = JSON.parse(process.argv[1]); const pane = el("div");
try { drawView(pane, d); } catch (e) { console.error(e); }
const brk = pane.querySelectorAll("ul.brk li").map((li) => li.textContent);
const find = pane.querySelectorAll("ul.i-findings li").map((li) => li.textContent);
console.log(JSON.stringify({ brk, find }));
"""
o = ran("Abused or Compromised view", *H.run(JS, d))
if o:
    ok("breakdown: 1 of 43,281 records reads '<1%', the rest '>99%' (never '0%' / '100%')", o["brk"] == ["big>99%", "tiny<1%"], o["brk"])
    ok("key findings: 'big (43,280 records, >99%)'", any("(43,280 records, >99%)" in x for x in o["find"]), o["find"])

# ---------------------------------------------------------------- combos.js
SRC = H.page_src("combos.js")
print(f"== combos.js ({os.path.basename(H.page_path('combos.js'))})")
defs = H.extract(SRC, ["el", "fmt", "chips", "notesBox", "drawEntry", "figures", "drawGrid", "drawGeo"])   # notesBox: combos.js:98 (lgsearch)
nets = [{"label": f"Net {i}", "asn": 64500 + i, "devices": 50 - i, "records": 60 - i, "share": 0.01} for i in range(8)]
s = {"devices": 300, "records": 900, "repeat": 1, "multi_day": 0, "networks": 23, "cities": 40, "peak_hour": None, "hours": [],
     "regions": [{"value": "R1", "label": "R1", "devices": 200, "share": 0.6667}], "country": "",
     "region_details": {"R1": {"devices": 200, "records": 500, "cities": [[f"C{i}", 10 - i] for i in range(5)], "networks": [["Net 0", 9]], "ips": [], "totals": {"cities": 7}}},
     "networks_all": nets, "top_networks": nets, "top_cities": [{"label": f"C{i}", "region": "R1", "devices": 9 - i} for i in range(8)],
     "kinds": [{"label": f"k{i}", "records": 9 - i} for i in range(6)], "ports": [{"label": f"p{i}", "records": 9 - i} for i in range(6)],
     "top_devices": [], "across": {}, "per_day": [], "totals": {"networks": 23, "cities": 40, "kinds": 9, "ports": 14}}
entry = {"kind": "r", "code": "LG-C-00000001", "name": "m0yv", "section": "infections", "report": "r", "items": ["a"],
         "notes": [{"role": "Researcher", "by": f"R {i}", "date": "", "text": f"note {i}", "codes": []} for i in range(9)]}
JS = r"""const $ = (id) => document.getElementById(id); let entry = null, drawSeq = 0; const SVG = "x"; let shapesP = null, shapesFor = null;
window.LGRegions = null; window.lgDeviceNote = () => el("p");
""" + defs + r"""
const [s, en] = JSON.parse(process.argv[1]); entry = en;
(async () => {
  try { figures(s); } catch (e) { console.error(e); }
  await new Promise((r) => setTimeout(r, 10));
  const grid = $("cbGrid").querySelectorAll("article").map((a) => lines(a));
  const tiles = lines($("cbTiles")), tree = lines($("cbTree")), days = lines($("cbDays"));
  drawEntry(en);
  const box = $("cbEntry"); const notes0 = box.querySelectorAll(".cb-note").length, ntext = lines(box);
  const btn = box.querySelectorAll("button").find((b) => /^Show the other/.test(b.textContent)); if (btn) btn.click();
  console.log(JSON.stringify({ grid, tiles, tree, days, notes0, ntext, notes1: box.querySelectorAll(".cb-note").length }));
})();
"""
for elsewhere in (True, False):
    d = ran("the Combinations results' days", *H.run(JS, [dict(s, across={"multi": 0, "elsewhere": elsewhere}), entry]))
    said = " ".join((d or {}).get("days", []))
    ok(f"no device in another report, {'a day not looked at: the page says which days were' if elsewhere else 'NEGATIVE: every day looked at: the page says there was none'}",
       ("none of these devices was seen in another report" in said) is not elsewhere and ("the network communications reports looked at are those of the days" in said) is elsewhere, said)
d = ran("the Combinations results' days", *H.run(JS, [dict(s, across={"multi": 0, "elsewhere": False, "unread": True}), entry]))
ok("a day without one platform's reports: the page does not say that none of these devices was seen in another report", d is not None and not any("seen in another report" in t for t in d["days"]), d)
for told in ("Not searched: 2026-12-19. Not every report of these days was in memory.", ""):
    d = ran("the Combinations results' days", *H.run(JS, [dict(s, not_searched=told), entry]))
    said = [t for t in (d or {}).get("days", []) if t.startswith("Not searched")]
    ok(f"{'a day not searched is named on the page' if told else 'NEGATIVE: every day searched: no such line'}", d is not None and said == ([told] if told else []), said)
for told in (["Not searched in full: 2026-12-19.", "A second sentence."], []):
    d = ran("the Combinations results' days", *H.run(JS, [dict(s, **({"days_said": told} if told else {})), entry]))
    said = [t for t in (d or {}).get("days", []) if t in ("Not searched in full: 2026-12-19.", "A second sentence.")]
    ok(f"{'what is said of the days of the search is on the page, each line' if told else 'NEGATIVE: nothing said: no such line'}", d is not None and said == told, said)
o = ran("the Combinations results", *H.run(JS, [s, entry]))
if o:
    head = {g[0]: g for g in o["grid"] if g}
    ok("Networks card: 'Top 8 of 23 networks.'", "Top 8 of 23 networks." in head.get("Networks", []), head.get("Networks"))
    ok("Cities card: 'Top 8 of 40 cities.'", "Top 8 of 40 cities." in head.get("Cities", []), head.get("Cities"))
    ok("What the devices are: 'Top 6 of 9 kinds.'", "Top 6 of 9 kinds." in head.get("What the devices are", []), head.get("What the devices are"))
    ok("Ports: 'Top 6 of 14 ports.'", "Top 6 of 14 ports." in head.get("Ports", []), head.get("Ports"))
    ok("a region's cities: 4 shown and 'and 3 more cities' (7 in all)", "and 3 more cities" in o["tree"], o["tree"])
    ok("'repeating it': 1 of 300 devices reads '<1% of the devices, on more than one day', never '0%'",
   "<1% of the devices, on more than one day" in o["tiles"], o["tiles"])
    ok("researchers' notes: 6 of 9 shown, 'The first 6 of 9 notes are shown.'", o["notes0"] == 6 and "The first 6 of 9 notes are shown." in o["ntext"], o["ntext"])
    ok("...and a click shows all 9", o["notes1"] == 9, o["notes1"])
SVC_ENTRY = {"kind": "x", "code": "LG-X-00000001", "name": "scan_rdp", "section": "services", "report": "scan_rdp", "parts": [["scan_rdp", ["a"]], ["scan_ssl", ["b"]]], "notes": []}
for titles in ({"scan_rdp": "Accessible Remote Desktop Service", "scan_ssl": "Accessible TLS"}, None):
    o = ran("a services code", *H.run(JS, [s, dict(SVC_ENTRY, **({"titles": titles} if titles else {}))]))
    told = " | ".join((o or {}).get("ntext", []))
    ok("a services code: its reports by their titles, no stored name" if titles else "NEGATIVE: a code without titles: the names it has",
       bool(o) and (("Accessible TLS" in told and "scan_" not in told) if titles else "scan_ssl" in told), told)

# ---------------------------------------------------------------- review.js (the whole page)
SRC = H.page_src("review.js")
print(f"== review.js ({os.path.basename(H.page_path('review.js'))})")
notes = [{"role": "Researcher/TI", "by": f"R {i}", "date": "", "text": f"note {i}"} for i in range(15)]
rev = {"finding": {"id": "7", "number": "F7", "status_label": "With management", "title": "A finding", "created": "2026-11-20", "text": "", "history": [], "open": True, "network": "",
                   "review": {"source": "LG-C-00000001", "codes": [], "drill_code": "LG-A-00000001", "drill": {"devices": 120, "per_day": [["2026-11-20", 300]]}, "analyst": {}}},
       "researcher": {"what": "", "finding": None, "notes": notes, "notes_total": 15}, "plat_researcher": "comms", "plat_analyst": "comms", "can_decide": False}
JS = r"""
const R = JSON.parse(process.argv[1]); document.body.dataset.fid = "7"; ROUTES.push(["/api/review/7", 200, R]); window.LGFindingsLive = null;
""" + SRC + r"""
setTimeout(() => {
  const main = document.getElementById("rvMain"), said = () => main.querySelectorAll(".rv-researcher .rv-quote").length, out = {};
  out.tabs = main.querySelectorAll(".rv-tab").map((b) => lines(b)); out.first = said(); out.line = lines(main.querySelector(".rv-researcher"));
  const b = main.querySelectorAll("button").find((x) => x.textContent === "Show all 15"); if (b) b.click();
  out.then = said(); out.gone = !main.querySelector(".rv-notes-more"); out.errs = ERRS; console.log(JSON.stringify(out));
}, 30);
"""
o = ran("the review page", *H.run(JS, rev))
if o:
    ok("the researchers' notes: 12 of 15 shown, 'The first 12 of 15 notes on this combination.'", o["first"] == 12 and "The first 12 of 15 notes on this combination." in o["line"], o)
    ok("...and a click shows all 15", o["then"] == 15 and o["gone"], o)
    ok("a drill-down with nothing ticked, no organisation: its own view first, the whole combination as context", o["tabs"] ==
       [["The drill-down", "120 devices the analyst selected: what the report covers (last seen 2026-11-20)"], ["The whole combination (context)", "the combination LG-C-00000001"]], o)
# the combination's meaning still being worked out: said, never "No note", and this card alone is filled in later
JS_LATER = r"""
const R = JSON.parse(process.argv[1]), LATER = [], real = setTimeout; document.body.dataset.fid = "7"; window.LGFindingsLive = null;
const first = JSON.parse(JSON.stringify(R)); first.researcher = { what: "Its meaning is still being worked out.", looking: true, finding: null, notes: [], notes_total: 0 };
let answer = first; const myFetch = async () => ({ ok: !(R.refused && answer === R), status: 200, json: async () => answer });
((fetch, setTimeout) => {""" + SRC + r"""})(myFetch, (f, ms) => { if (ms === 4000) LATER.push(f); return 1; });
real(async () => {
  const main = document.getElementById("rvMain"), said = () => lines(main.querySelector(".rv-researcher")), out = { before: said(), later: LATER.length };
  const tabs = main.querySelector(".rv-tab"); if (LATER.length) await LATER.shift()(); out.still = LATER.length;
  answer = R; if (LATER.length) await LATER.shift()();
  out.after = said(); out.end = LATER.length; out.same = tabs === main.querySelector(".rv-tab"); out.errs = ERRS; console.log(JSON.stringify(out));
}, 30);
"""
o = ran("the review page, a meaning still being worked out", *H.run(JS_LATER, dict(rev, researcher=dict(rev["researcher"], what="What it stands for"))))
if o:
    ok("a review whose combination is still being worked out says so, never 'No note'", "Its meaning is still being worked out." in o["before"]
       and "The researchers' notes show here once it is worked out." in o["before"] and not any(x.startswith("No note") for x in o["before"]), o)
    ok("...it asks again while the answer says so, and no more after", o["later"] == 1 and o["still"] == 1 and o["end"] == 0, o)
    ok("...then the words and the notes stand there, the rest of the page untouched", "What it stands for" in o["after"] and o["same"] and not o["errs"], o)
o = ran("the review page, refused when it asks again", *H.run(JS_LATER, dict(rev, refused=True)))
if o:
    ok("...refused when it asks again (signed out): said on the card, and not asked for ever", o["end"] == 0 and o["same"] and not o["errs"]
       and "It could not be read again. Open the page again." in o["after"], o)
# the analyst's code turns out to lie on the other platform: the views are drawn anew, the one that is open stays open
JS_OTHER = r"""
const R = JSON.parse(process.argv[1]), LATER = [], real = setTimeout; document.body.dataset.fid = "7"; window.LGFindingsLive = null;
let answer = R; const myFetch = async () => ({ ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(answer)) });
((fetch, setTimeout) => {""" + SRC + r"""})(myFetch, (f, ms) => { if (ms === 4000) LATER.push(f); return 1; });
real(async () => {
  const main = document.getElementById("rvMain"), tab = (k) => main.querySelectorAll(".rv-tab").find((b) => b.dataset.k === k);
  const now = () => ({ open: main.querySelectorAll(".rv-tab").filter((b) => b.getAttribute("aria-selected") === "true").map((b) => b.dataset.k),
    plats: main.querySelectorAll("iframe").filter((f) => !f.hidden).map((f) => new URL(f.src, "http://x").searchParams.get("plat")), boxes: main.querySelectorAll(".rv-views").length });
  const out = {}; tab("a").click(); out.before = now(); answer = { ...R, plat_analyst: "comms", views_looking: false };
  if (LATER.length) await LATER.shift()(); out.after = now(); out.end = LATER.length; out.errs = ERRS; console.log(JSON.stringify(out));
}, 30);
"""
o = ran("the review page, the analyst's code on the other platform", *H.run(JS_OTHER, dict(rev, plat_analyst="services", views_looking=True,
                                                                                         finding=dict(rev["finding"], review=dict(rev["finding"]["review"], codes=["LG-X-00000002"])))))
if o:
    ok("the analyst's view goes to the right platform once its code is known, still open and drawn once", o["before"] == {"open": ["a"], "plats": ["services"], "boxes": 1}
       and o["after"] == {"open": ["a"], "plats": ["comms"], "boxes": 1} and o["end"] == 0 and not o["errs"], o)
rev["finding"]["network"] = "Net A"
o = ran("the review page of one organisation", *H.run(JS, rev))
if o:
    ok("...one organisation's: its devices, and the whole combination said to be at every organisation", o["tabs"] ==
       [["This organisation's devices", "120 devices: what the report covers (last seen 2026-11-20)"], ["The whole combination (context)", "the combination LG-C-00000001, at every organisation"]], o)
for name in ("findings.js", "review.js"):
    SRC = H.page_src(name)
    alone = [n for n in re.findall(r"^  (?:async )?function (\w+)\(", SRC, re.M) if len(re.findall(rf"\b{n}\b", SRC)) < 2]
    ok(f"{name}: every function of the page is called by the page", not alone, alone)

# ---------------------------------------------------------------- advisory-portal.js (the whole page)
SRC = H.page_src("advisory-portal.js")
print(f"== advisory-portal.js ({os.path.basename(H.page_path('advisory-portal.js'))})")
dash = {"kpis": {"waiting": 0, "drafts": 0, "drafted": 0, "sent": 80, "sends": 90, "recipients": 57, "reports": 1, "generations": 1, "open_findings": 0,
                 "closed_findings": 0, "closed_cases": 0, "open_cases": 0, "days_to_send": None},
        "waiting": [], "recipients": [{"name": f"Org {i}", "advisories": 30 - i, "last": "2026-11-20"} for i in range(20)],
        "per_month": [], "impacts": [{"label": f"Impact {i}", "advisories": 20 - i, "level": "high"} for i in range(10)],
        "reports": [{"title": f"Report {i}", "advisories": 20 - i} for i in range(10)], "advisories": [], "open_findings": [], "totals": {"recipients": 57, "impacts": 31, "reports": 26}}
JS = r"""
const D0 = JSON.parse(process.argv[1]); ROUTES.push(["/api/advisory/dashboard", 200, D0]);
""" + SRC + r"""
setTimeout(() => {
  const cards = document.getElementById("apMain").querySelectorAll("section").map((s) => lines(s));
  console.log(JSON.stringify({ cards }));
}, 30);
"""
o = ran("the advisory portal", *H.run(JS, dash))
if o:
    head = {c[0]: c for c in o["cards"] if c}
    ok("Sent to: 'Top 20 of 57 recipients, the most first.'", "Top 20 of 57 recipients, the most first." in head.get("Sent to", []), head.get("Sent to"))
    ok("Impacts: 'Top 10 of 31 impacts, the most first.'", "Top 10 of 31 impacts, the most first." in head.get("Impacts in the advisories sent", []),
       head.get("Impacts in the advisories sent"))
    ok("Reports: 'Top 10 of 26 reports, the most first.'", "Top 10 of 26 reports, the most first." in head.get("Reports in the advisories sent", []),
       head.get("Reports in the advisories sent"))

# figures still being worked out (202, being_worked.py): a page that says it can ask again, and does
UNTIL = re.search(r"^    async untilIn\(ask, on\) \{.*?^    \},\n", H.page_src("loader.js"), re.M | re.S)
WAITS = r"""
const asked = [], real = setTimeout, WAIT = JSON.parse(process.argv[1]).wait; let left = 2;
const myFetch = async (url, o) => { url = String(url); if (url.includes(WAIT)) { asked.push((o && o.headers && o.headers["X-LG-Poll"]) || "");
  if (left-- > 0) return { ok: true, status: 202, json: async () => ({ working: true, what: "Made-up figures are being worked out", retry_after: 3 }) }; } return fetch(url); };
Object.assign(window.LGLoader, {""" + (UNTIL.group(0).replace("setTimeout(ok, 3000)", "real(ok, 1)") if UNTIL else "") + r"""});
"""
o = ran("the advisory portal, its figures being worked out", *H.run(WAITS + r"""
ROUTES.push(["/api/advisory/dashboard", 200, JSON.parse(process.argv[1]).data]);
((fetch) => {""" + SRC + r"""})(myFetch);
real(() => { console.log(JSON.stringify({ asked, said: lines(document.getElementById("apMain")).slice(0, 400), errs: ERRS })); }, 80);
""", {"wait": "/api/advisory/dashboard", "data": dash}))
if o:
    ok("...it asks again until they are in, then shows them", o["asked"] == ["1", "1", "1"] and "Top 20 of 57 recipients, the most first." in o["said"] and not o["errs"], o)

# ---------------------------------------------------------------- advisory.js (the whole page)
SRC = H.page_src("text-tools.js") + H.page_src("advisory.js")      # as the page loads them
print(f"== advisory.js ({os.path.basename(H.page_path('advisory.js'))})")
devs = [{"ip": f"192.0.2.{i % 250}.{i}", "hostname": "", "ports": [], "reports": [], "cves": [], "issues": [], "infections": [], "labels": [], "records": 1, "last": ""} for i in range(500)]
idx = {"finding": {"number": 7, "title": "A finding"}, "organisation": "CSIRT", "org_set": True, "has_logo": False, "can_edit": False,
       "limits": {}, "tlp_levels": ["TLP:AMBER"], "tlp_url": "",
       "networks": [{"network": "Net A", "devices": 900, "records": 1000, "asns": [], "status": "sent", "status_label": "Sent"}]}
net = {"devices_total": 900, "file_base": "adv", "has_report": True, "saved": False,
       "advisory": {"network": "Net A", "locked": True, "data_title": "the report", "reports": [], "impact": [],
                    "affected": {"devices": 900, "records": 1000, "cves": [], "issues": [], "categories": [], "labels": []},
                    "devices": devs, "attack": None, "brand": "", "description": "", "heading": "", "heading_default": "", "history": [],
                    "insights": [], "kinds_line": "", "look": {}, "organisation": "Net A", "recipients": [], "recommended_actions": "",
                    "ref": "ADV-1", "report_stale": False, "sends": [], "status": "sent", "subject": "S", "tlp": "TLP:AMBER",
                    "generated": [{"name": "small.txt", "size": 300, "at": "2026-11-25", "by": "A", "n": 1}]}}
again = {"state": "ready", "again": True, "latest": "2026-11-25", "again_ips": [devs[0]["ip"], devs[1]["ip"], devs[2]["ip"], "198.51.100.1", "198.51.100.2"]}
JS = r"""
const [IDX0, NET0, AG] = JSON.parse(process.argv[1]);
document.body.dataset.fid = "7";
ROUTES.push(["/again", 200, AG], ["/net?", 200, NET0], ["/api/advisory/7", 200, IDX0]);
window.LGFindingsLive = null;
""" + SRC + r"""
setTimeout(() => {
  const main = document.getElementById("avMain");
  const ag = (main.querySelector(".av-again") || { textContent: "" }).textContent;
  const kb = main.all().map((n) => n.textContent).filter((t) => /\d+ (bytes|KB)$/.test(t.trim()));
  console.log(JSON.stringify({ again: ag, files: kb.slice(-3), errs: ERRS }));
}, 60);
"""
o = ran("the advisory page", *H.run(JS, [idx, net, again]))
if o:
    ok("'again' counts all 900 devices (5 of them), and says 3 of the 500 listed are marked",
       o["again"].startswith("5 of these 900 devices were reported again") and "3 of them are among the 500 listed below" in o["again"], o["again"])
    ok("a 300-byte file reads '300 bytes', never '0 KB'", any(t.endswith("300 bytes") for t in o["files"]) and not any(t.endswith(" 0 KB") for t in o["files"]),
       (o["files"], o["errs"]))

o = ran("the advisory page, a code being worked out", *H.run(WAITS + r"""
const [IDX0, NET0, AG] = JSON.parse(process.argv[1]).data;
document.body.dataset.fid = "7"; window.LGFindingsLive = null;
ROUTES.push(["/again", 200, AG], ["/net?", 200, NET0], ["/api/advisory/7", 200, IDX0]);
((fetch) => {""" + SRC + r"""})(myFetch);
real(() => { console.log(JSON.stringify({ asked, said: lines(document.getElementById("avMain")), errs: ERRS })); }, 120);
""", {"wait": "/net?", "data": [idx, net, again]}))
if o:
    ok("...it asks again until it is in, then shows the organisation's data", o["asked"] == ["1", "1", "1"] and any(x.endswith(": its data") for x in o["said"])
       and not any("being worked out" in x for x in o["said"]) and not o["errs"], (o["asked"], o["said"][:12], o["errs"]))
# known by reading before: the answer has each code's meaning, or a sentence in its place; the page prints neither. NEGATIVE: a page that printed them is caught
MEANT = ("Its meaning is still being worked out.", "A made-up meaning of a code")
coded = {**idx, "finding": {**idx["finding"], "codes": [{"code": f"LG-C-0000000{i}", "text": t} for i, t in enumerate(MEANT)]}}
shown = []
for more in ("", 'document.getElementById("avMain").append(...IDX0.finding.codes.map((c) => { const p = document.createElement("p"); p.textContent = c.text; return p; }));'):
    o = ran("the advisory page, a finding with codes", *H.run(JS.replace("  const ag =", f"  {more} const ag =").replace("again: ag,", "again: ag, all: main.textContent,"), [coded, net, again]))
    shown.append([t in (o or {}).get("all", "") for t in MEANT] if o and o["all"] else None)
ok("the advisory page prints no code's meaning, nor that one is still being worked out", shown[0] == [False, False], shown)
ok("...NEGATIVE: a page that did is caught", shown[1] == [True, True], shown)

print()
print(f"{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
sys.exit(1 if failed else 0)
