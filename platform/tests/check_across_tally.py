#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Across reports tally (the user, 2026-12-21: "i wanted across reports to tally 10 here 10 there and not different
numbers", "yes use the 10 10 10 10 layout in both places"): every device in exactly one group, one number per group
beside each of its reports, listed groups + smaller groups = in two or more reports, + one report only = all devices.
Made-up records, documentation addresses; no server, no database. The page parts run under Node (page_harness).
Run from the platform's folder: python3 tests/check_across_tally.py"""
import ast
import atexit
import itertools
import json
import os
import shutil
import sys
import time
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, HERE]
import page_harness as H  # noqa: E402
import services_intel as SI  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


D20 = datetime(2026, 12, 20, tzinfo=timezone.utc)
D19 = D20 - timedelta(days=1)
TITLES = {"scan_vuln_http": "Vulnerable HTTP", "scan_http": "Accessible HTTP", "scan_ssl": "Accessible SSL", "scan_ssh": "Accessible SSH"}
LABELS = {"event4_sinkhole_http": "Sinkhole HTTP", "event4_sinkhole_dns": "Sinkhole DNS"}


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d.start: d for d in days}

    def get(self, _t):
        return None


class Patterns:
    """One pattern field, Product: the made-up record's "product"."""

    def fields_for(self, base):
        return [{"label": "Product", "kind": "product", "field": "product"}]

    def items(self, base, e, fields):
        return [("Product", e["product"])] if e.get("product") else []


def ip(n):
    return f"198.51.100.{n}"


def svc(hosts, report, product="", issues=(), day=D20):
    return [{"ip": h, "report": report, "report_label": TITLES[report], "asn": "64500", "issues": list(issues), "product": product,
             "extracted_date": day.date().isoformat(), "_t": day.timestamp()} for h in hosts]


def sink(hosts, name="examplebot", source="event4_sinkhole_http", day=D20):
    return [{"src_ip": h, "infection": name, "source": source, "extracted_date": day.date().isoformat(), "_t": day.timestamp()} for h in hosts]


def services(rows, calls, sday=D20, cday=D20):
    """The services index over one made-up day of each platform; calls None: no day of the network communications."""
    sv = SI.ServicesIntel({"svc_store": Store([Day(sday, rows)]), "comms_store": Store([Day(cday, calls)] if calls is not None else []),
                           "patterns": Patterns(), "labels": lambda: LABELS, "replay_now": lambda: D20 + timedelta(hours=7)})
    sv.title_of = lambda r: TITLES.get(r, r)
    sv.kind_of = lambda r: "Vulnerability reports" if r == "scan_vuln_http" else "Services reports"
    return sv


def shape(t):
    """{the reports' titles: devices} of a tally."""
    return {tuple(sorted(r["title"] for r in g["reports"])): g["devices"] for g in t["groups"]}


def adds_up(t):
    """[] when the groups, the smaller groups and the closing lines add up to every device."""
    listed = sum(g["devices"] for g in t["groups"]) + t["smaller"]["devices"]
    bad = [] if listed + (0 if t["single"] else t["one"]) + t["none"] == t["devices"] else [f"{listed} + {t['one']} + {t['none']} is not {t['devices']}"]
    if not t["single"] and listed != t["multi"]:
        bad.append(f"{listed} is not the {t['multi']} in two or more")
    if t["groups_total"] != len(t["groups"]) + t["smaller"]["groups"]:
        bad.append("groups")
    return bad


print("1. Where these hosts were seen: ten here, ten there (T-A), unequal totals (T-B)")
ten = [ip(n) for n in range(1, 11)]
sv = services(svc(ten, "scan_ssh") + svc(ten, "scan_http"), sink(ten))
t = sv.for_hosts(set(ten))["tally"]
ok("T-A: 10 devices in SSH, HTTP and the sinkhole report are ONE group of 10", shape(t) == {("Accessible HTTP", "Accessible SSH", "Sinkhole HTTP"): 10}, t)
ok("... 10 + 0 smaller = 10 in two or more = 10 devices", not adds_up(t) and (t["multi"], t["one"], t["smaller"]) == (10, 0, {"groups": 0, "devices": 0}), adds_up(t))
twelve = [ip(n) for n in range(1, 13)]
sv = services(svc(twelve, "scan_ssh") + svc(twelve[:7], "scan_http"), sink(twelve[:10]))
t = sv.for_hosts(set(twelve))["tally"]
ok("T-B: totals of 12, 7 and 10 are a group of 7, a group of 3 and 2 in one report only",
   shape(t) == {("Accessible HTTP", "Accessible SSH", "Sinkhole HTTP"): 7, ("Accessible SSH", "Sinkhole HTTP"): 3} and t["one"] == 2 and not adds_up(t), t)
ok("the kinds of report stay with their names, the sinkhole reports first", [r["kind"] for r in t["groups"][0]["reports"]]
   == ["Sinkhole reports", "Services reports", "Services reports"], t["groups"][0])

print("2. The shape of the user's window: totals 88, 82, 38 and 6; an issue of 8 + 2, an issue with totals 2, 2 and 1")
all88 = [ip(n) for n in range(1, 89)]
CVE, ISS = "CVE-2099-0001", "Example admin panel"
rows88 = (svc(all88, "scan_vuln_http") + svc(all88[:82], "scan_http") + svc(all88[:38], "scan_ssl") + svc(all88[82:], "scan_ssh")
          + svc(all88[38:46], "scan_http", issues=[CVE]) + svc(all88[46:48], "scan_vuln_http", issues=[CVE])
          + svc(all88[:2], "scan_http", issues=[ISS]) + svc(all88[:2], "scan_vuln_http", issues=[ISS]) + svc(all88[:1], "scan_ssl", issues=[ISS]))
sv = services(rows88, [])
x = sv.for_hosts(set(all88))
t88 = x["tally"]
ok("88 devices are 44 + 38 + 6", shape(t88) == {("Accessible HTTP", "Vulnerable HTTP"): 44, ("Accessible HTTP", "Accessible SSL", "Vulnerable HTTP"): 38,
                                                ("Accessible SSH", "Vulnerable HTTP"): 6} and not adds_up(t88) and t88["multi"] == 88, t88)
iss = {i["name"]: i for i in x["issues"]}
ok("an issue on 10 devices: 8 in one report and 2 in another, its groups add up to its 10",
   iss[CVE]["hosts"] == 10 and shape(iss[CVE]["sets"]) == {("Accessible HTTP",): 8, ("Vulnerable HTTP",): 2} and not adds_up(iss[CVE]["sets"]), iss[CVE])
ok("an issue on 2 devices with totals 2, 2 and 1: a group of 1 in three reports, a group of 1 in two",
   shape(iss[ISS]["sets"]) == {("Accessible HTTP", "Accessible SSL", "Vulnerable HTTP"): 1, ("Accessible HTTP", "Vulnerable HTTP"): 1}
   and not adds_up(iss[ISS]["sets"]), iss[ISS])
ok("each report's own total is still there for the folded list", {r["title"]: r["hosts"] for s in x["sources"] for r in s["reports"]}
   == {"Vulnerable HTTP": 88, "Accessible HTTP": 82, "Accessible SSL": 38, "Accessible SSH": 6}, x["sources"])
ok("no address in the answer", "198.51.100." not in json.dumps(x))

print("3. The sinkhole card: a device with two infections, in two sinkhole reports")
sv = services(svc(ten, "scan_ssh"), sink(ten[:4]) + sink(ten[:2], "otherbot", "event4_sinkhole_dns"))
s = sv.sinkholes_of("scan_ssh")
ok("4 devices: 2 in both sinkhole reports, 2 in one, adding up to the 4", s["hosts"] == 4 and shape(s["sets"]) == {("Sinkhole DNS", "Sinkhole HTTP"): 2, ("Sinkhole HTTP",): 2}
   and not adds_up(s["sets"]) and s["names_total"] == 2, s["sets"])
ok("... an infection's row adds up to its own number", [(n["name"], n["hosts"], sum(shape(n["sets"]).values())) for n in s["names"]] == [("examplebot", 4, 4), ("otherbot", 2, 2)], s["names"])

print("4. The remainder: many groups, a floor, one device, none, a device in no report")
import across_tally as AT  # noqa: E402
many = {f"h{i}": {"A", f"R{i // 2:03d}"} for i in range(1200)}                   # 600 groups of 2
tm = AT.tally(many, many.get)
ok("600 groups: 40 sent, 560 groups of 1,120 devices in the remainder, all 1,200 accounted for",
   len(tm["groups"]) == 40 and tm["smaller"] == {"groups": 560, "devices": 1120} and not adds_up(tm), tm["smaller"])
rows, total, small = AT.split({"a": 9, "b": 2}, least=5)
ok("a floor of 5: the group of 2 is not named, not sized and not counted: fewer than 5", rows == [("a", 9)] and small == {"groups": None, "devices": None, "fewer_than": 5}, small)
ok("... held groups of 5 or more together are a plain sum", AT.split({"a": 9, "b": 4, "c": 4}, least=5)[2] == {"groups": 2, "devices": 8})
gone = AT.tally(["x", "y"], lambda h: {"A", "B"} if h == "x" else ())
ok("a device in no report of the day has a line of its own", gone["none"] == 1 and not adds_up(gone), gone)
t1, t0 = AT.tally(["x"], lambda h: {"A"}), AT.tally([], lambda h: {"A"})
ok("one device in one report, and no device at all", (t1["devices"], t1["one"], t1["groups"]) == (1, 1, []) and not adds_up(t1) and t0["devices"] == 0 and not adds_up(t0))
ok("the same order on every run (ties by the group's text)", [g["reports"][1]["title"] for g in tm["groups"][:3]] == ["R000", "R001", "R002"])
ok("NEGATIVE: adds_up finds a lost device", adds_up(dict(gone, devices=3)) != [])

print("5. The page's drawing (Node)")


def drawn(js, data):
    d, err = H.run(js, data)
    return d if d is not None else {"error": err[-300:]}


if H.NODE:
    TJ = H.page_src("across-tally.js")
    SAY = TJ + r"""const T = JSON.parse(process.argv[1]); const put = (w, x) => { const p = document.createElement("p"); p.textContent = `${x.label} | ${window.LGTally.say(x)}`; w.append(p); };
const o = { list: () => document.createElement("div"), put, more: "m" }, b = window.LGTally.draw(T.t, o), txt = () => b.querySelectorAll("p").map((p) => p.textContent);
let kept = null; window.LGLoader.focusOn = (to, pressed) => { kept = [to === b.firstElementChild, pressed === btn, b.children.includes(btn)]; };
const first = txt(), btn = b.querySelector("button"); if (btn) btn.click(); console.log(JSON.stringify({ first, btn: btn ? btn.textContent : "", then: txt(), kept }));"""
    d = drawn(SAY, {"t": t88})
    ok("a group is its number and every report with the same number, then the total", d.get("first") == [
        "44 devices | Vulnerable HTTP 44 · Accessible HTTP 44", "38 devices | Vulnerable HTTP 38 · Accessible HTTP 38 · Accessible SSL 38",
        "6 devices | Vulnerable HTTP 6 · Accessible SSH 6", "88 devices | Total"] and d.get("btn") == "", d)
    d = drawn(SAY, {"t": tm})
    ok("600 groups: 12 drawn, the others as one line, a button that shows the 40 sent", d.get("first", [])[12:] == ["1,176 devices | in 588 smaller groups, not listed", "1,200 devices | Total"]
       and d.get("btn") == "Show all 40 groups" and d.get("then", [])[40:] == ["1,120 devices | in 560 smaller groups, not listed", "1,200 devices | Total"], d.get("then", d)[-3:] if d.get("then") else d)
    ok("... and the keyboard goes on at the longer list, the pressed button being gone", d.get("kept") == [True, True, False], d.get("kept", d))
    # each platform keeps its own days: both named when they differ, on the two analysts' pages as in Intel gathered
    two = {"services": ["2026-12-20"], "communications": ["2026-12-19"], "differ": True}
    many = {"services": ["2026-12-19", "2026-12-20"], "communications": ["2026-12-19"], "differ": True}
    d = drawn(TJ + H.extract(H.page_src("combos-enrich.js"), ["el", "fmt", "pl", "GROUPS", "seenCard"]) + r"""const [T, two, many] = JSON.parse(process.argv[1]), D = window.LGTally.days;
const card = (stores) => lines(seenCard({ tally: T, sources: [], stores })).filter((x) => x.includes("differ"));
console.log(JSON.stringify({ two: D(two), many: D(many), same: D({ ...two, communications: two.services, differ: false }), none: [D(null), D({})],
  cards: [card(two), card({ ...two, differ: false }), card(undefined)] }));""", [t88, two, many])
    SAID = "Report day: services 2026-12-20, network communications 2026-12-19. The two days differ, so the two sides cannot be compared: a device can be missing from one."
    ok("each side's day in one sentence, the difference only when there is one, nothing when the answer does not say", d.get("two") == SAID
       and d.get("same") == "Report day: services 2026-12-20, network communications 2026-12-20." and d.get("none") == ["", ""], d)
    ok("... several days are not called the report day", str(d.get("many")).startswith("Days counted: services 2026-12-19, 2026-12-20, network communications 2026-12-19. The days differ,"), d.get("many", d))
    ok("Combinations: where the devices were seen says it when the days differ, and only then", d.get("cards") == [[SAID], [], []], d.get("cards", d))
    d = drawn(SAY, {"t": dict(t1, smaller=small)})
    ok("a held remainder says fewer than the floor", d.get("first", [""])[0] == "Fewer than 5 devices | in smaller groups, not listed", d)

    DEFS = H.extract(H.page_src("intel.js"), ["$", "el", "fmt", "svg", "ICON", "pct", "plural", "rn", "iconBtn", "codeChip", "noteBtn", "noteBtnFor", "tallyOf", "repCount",
                                             "numChip", "SEEN", "seenIn", "tallyRow", "tallyRows", "everyCard", "setsCard"])
    PANE = TJ + DEFS + r"""let st = { q: "", focus: null, open: {} }; const copy = () => {}, open = () => {}, paint = () => {}, toast = () => {};
const D = JSON.parse(process.argv[1]), c = everyCard(D), box = setsCard(D), chips = (li) => li.querySelectorAll(".ig-rchip").map((x) => x.textContent);
const by = box.querySelectorAll("button").find((b) => b.textContent === "By report"), was = by.getAttribute("aria-expanded"); by.click();
console.log(JSON.stringify({ head: box.querySelector(".ig-card-t b").textContent, again: c.querySelectorAll("ul.ig-sets").length, rows: box.querySelectorAll("ul.ig-sets li").map((li) => [chips(li), li.querySelector(".ig-mbar b").textContent]),
  was, now: by.getAttribute("aria-expanded"), by: lines(box).join(" "), iss: c.querySelectorAll(".ig-every-ir").map((r) => r.textContent) }));"""
    d = drawn(PANE, {"name": "Example issue", "section": "issues", "cross": x})
    ok("the card of the sets, and not the other categories, draws each group with its number beside every report, as the sets of reports are drawn",
       (d.get("head"), d.get("again")) == ("Reports seeing the same devices", 0) and d.get("rows") == [[["Vulnerable HTTP44", "Accessible HTTP44"], "44"],
       [["Vulnerable HTTP38", "Accessible HTTP38", "Accessible SSL38"], "38"], [["Vulnerable HTTP6", "Accessible SSH6"], "6"], [[], "88"]], d)
    ok("the reports' own totals only behind By report, each of 88, said to overlap (aria-expanded false, then true)", (d.get("was"), d.get("now")) == ("false", "true")
       and "Vulnerable HTTP: 88 of 88" in d.get("by", "") and "Accessible SSL: 38 of 88" in d.get("by", "") and "do not add up" in d.get("by", ""), d.get("by", d))
    ok("the issue on 10 devices reads 8 and 2, the one on 2 devices 1 and 1", any("8 devicesAccessible HTTP 8" in r and "2 devicesVulnerable HTTP 2" in r for r in d.get("iss", []))
       and any(r.count("1 device") == 2 for r in d.get("iss", [])), d.get("iss", d))
else:
    H.no_node(ok, "the drawing of a group (node)")

print("6. Across reports, a services report: the combination cards and what they leave out")
eleven = [ip(n) for n in range(1, 34)]                    # 33 devices in SSH and HTTP, the HTTP product makes 12 groups
rows33 = svc(eleven, "scan_ssh") + [r for i, h in enumerate(eleven) for r in svc([h], "scan_http", product=f"Product {min(i // 3, 10):02d}{'x' if i > 30 else ''}")]
sv = services(rows33 + svc([ip(99)], "scan_ssh"), [])
v = sv.intel_view("scan_ssh", lambda r: TITLES.get(r, r), kind_of=sv.kind_of)
a = v["across"]
ok("T-C: 12 groups of 33 devices: 8 listed, the other 4 groups and their devices named, the total is all 12", a["cross_combos_total"] == 12 and len(a["cross_combos"]) == 8
   and a["cross_combos_smaller"]["groups"] == 4 and sum(x["devices"] for x in a["cross_combos"]) + a["cross_combos_smaller"]["devices"] == a["multi_devices"] == 33, a)
ok("... the panel of the same window says the same 33 and the one device in SSH only", v["cross"]["tally"]["multi"] == 33 and v["cross"]["tally"]["one"] == 1 and not adds_up(v["cross"]["tally"]), v["cross"]["tally"])
ok("no address in the answer", "198.51.100." not in json.dumps(v))

print("7. Across reports, an infection: 20 sets of reports, 12 listed")
import intel as I  # noqa: E402
key = ("infections", "examplebot")
sets = {("A", f"R{i:02d}"): 20 - i for i in range(20)} | {("A",): 5}
xc = {(("A", ()), (f"R{i:02d}", ())): 20 - i for i in range(20)}
import collections  # noqa: E402
a = I.Intel._across({"sets": {key: collections.Counter(sets)}, "xcombos": {key: collections.Counter(xc)}, "by": {}}, key, "examplebot")
ok("12 patterns listed, 8 groups of 36 devices in the remainder, 210 in two or more reports", a["cross_combos_smaller"] == {"groups": 8, "devices": 36} and a["multi_devices"] == 210
   and sum(x["devices"] for x in a["cross_combos"]) + 36 == 210 and a["cross_combos_total"] == 20, a["cross_combos_smaller"])
ok("its groups add up to its 215 devices", not adds_up(a["tally"]) and a["tally"]["devices"] == 215 and a["tally"]["one"] == 5, a["tally"])

print("8. Across reports in Organisational patterns: the user's own example, and more than 8 groups")
import hostpat_intel as HI  # noqa: E402
twenty = [ip(n) for n in range(1, 21)]
rows20 = (svc(twenty, "scan_vuln_http", product="ExampleServer") + svc(twenty[:16], "scan_http") + svc(twenty[:10], "scan_ssl") + svc(twenty[:10], "scan_ssh") + svc(twenty[16:], "scan_ssl"))
sv = services(rows20, [])
w = HI.across(sv, set(twenty) | {"203.0.113.9"}, False)
ok("10, 6 and 4 devices, every report of a group with the group's number", shape(w["tally"]) == {("Accessible HTTP", "Accessible SSH", "Accessible SSL", "Vulnerable HTTP"): 10,
   ("Accessible HTTP", "Vulnerable HTTP"): 6, ("Accessible SSL", "Vulnerable HTTP"): 4} and w["tally"]["multi"] == 20, w["tally"])
ok("a host of the pattern that is in no report of the day is said, not dropped", w["tally"]["none"] == 1 and w["tally"]["devices"] == 21 and not adds_up(w["tally"]), w["tally"])
sv = services(rows33, [])
w2 = HI.across(sv, set(eleven), False)
ok("12 groups: 8 listed, and the total is 12 with the rest named (it stopped at 8 and called that the total)", w2["cross_combos_total"] == 12 and len(w2["cross_combos"]) == 8
   and sum(x["devices"] for x in w2["cross_combos"]) + w2["cross_combos_smaller"]["devices"] + w2["cross_combos_without"] == w2["multi_devices"] == 33, w2)
w3 = HI.across(services(rows20, sink(twenty[:3])), set(twenty), False, need={"examplebot"})
ok("a set of infections 3 of the 20 carry: 17 devices without it are named (they stayed in the headline only)", w3["cross_combos_without"] == 17 and w3["multi_devices"] == 20
   and sum(x["devices"] for x in w3["cross_combos"]) + w3["cross_combos_smaller"]["devices"] == 3, w3)
ok("no address in any answer", not any("198.51.100." in json.dumps(z) or "203.0.113." in json.dumps(z) for z in (w, w2, w3)))
if H.NODE:
    ADEFS = H.extract(H.page_src("intel.js"), ["$", "el", "fmt", "svg", "ICON", "pct", "plural", "rn", "iconBtn", "codeChip", "noteBtn", "noteBtnFor", "carriesLine", "acrossNote", "tallyOf",
                                              "repDevices", "repCount", "numChip", "acrossView", "SEEN", "seenIn", "tallyRow", "tallyRows", "everyCard", "sinkCard",
                                              "copySeg", "noOverlap", "setsCard"])
    AV = TJ + ADEFS + r"""const D = JSON.parse(process.argv[1]); let st = { d: { name: "LG-O-00000001", section: "pattern", reports: [], across: D, labels: D.labels }, q: "", focus: null, open: {}, pattern: {} };
const copy = () => {}, open = () => {}, paint = () => {}, toast = () => {}; const pane = el("div"); let err = ""; try { acrossView(pane); } catch (e) { err = String(e.stack); }
const row = (li) => [li.querySelectorAll(".ig-rchip").map((x) => x.textContent), (li.querySelector(".ig-mbar b") || { textContent: "" }).textContent, (li.querySelector(".ig-none") || { textContent: "" }).textContent];
const c = pane.querySelector(".ig-combos"), x = pane.querySelector(".ig-xcombos");
console.log(JSON.stringify({ err, sets: c ? c.querySelectorAll("li").map(row) : [], end: x ? x.querySelectorAll("ul.ig-sets li").map(row) : [], cards: x ? x.querySelectorAll("ul.ig-xc .ig-rchip").map((n) => n.textContent) : [], path: pane.querySelector(".ig-path").textContent, notes: pane.querySelectorAll(".ig-carries-none").map((n) => n.textContent).join(" ") }));"""
    d = drawn(AV, w)
    ok("the pattern window draws 10 10 10 10, 6 6, 4 4, one host in no report, 21 in all", d.get("sets") == [
        [["Vulnerable HTTP10", "Accessible HTTP10", "Accessible SSH10", "Accessible SSL10"], "10", ""], [["Vulnerable HTTP6", "Accessible HTTP6"], "6", ""],
        [["Vulnerable HTTP4", "Accessible SSL4"], "4", ""], [[], "1", "in no report of that day"], [[], "21", ""]], d)
    ok("the combination cards: the group's number beside every report, closing with the total", d.get("cards", []).count("Vulnerable HTTP10") == 1 and d.get("end") == [[[], "20", ""]], d)
    d = drawn(AV, w2)
    ok("more than 8 groups: the smaller groups have their line before the total", [r[1:] for r in d.get("end", [])] ==
       [[str(w2["cross_combos_smaller"]["devices"]), "in 4 smaller groups, not listed"], ["33", ""]], d)

print("8a. One look in every window: the combinations with their codes, the sets of reports, then the rest; nothing lost")
COMB, SETS, EVERY = "Combinations across reports", "Reports seeing the same devices", "In every other category"
NET, SHARED_ = "Also in the network communications reports", "Indicators in more than one report"
HELD_ = "Fewer than 5 devices carry this pattern: no lasting code for this role. An analyst or researcher can drill into it."


def window_(section, across, cross_, own_reports=2):
    return {"name": "Example name", "section": section, "labels": {}, "across": across, "cross": cross_,
            "reports": [{"report": r_} for r_ in ("Accessible HTTP", "Accessible SSH")[:own_reports]]}


def own_(multi, n, left, code="LG-X-0A0B0C0D"):
    """The name's own combinations: one card of n devices, one smaller group of `left`, `multi` in all."""
    return {"held": HELD_, "devices": 20, "multi_devices": multi, "cross_combos_total": 2, "cross_combos_smaller": {"groups": 1, "devices": left}, "shared": [], "shared_total": 0,
            "cross_combos": [{"parts": [{"report": "Accessible HTTP", "items": ["Example tag"]}, {"report": "Accessible SSH", "items": []}], "devices": n, "share": n / multi, "code": code}]}


def seen_(n, second):
    return {"devices": n, "code": f"LG-X-0000000{n % 10}", "note": "", "reports": [{"title": "Accessible HTTP", "kind": "Services reports"}, {"title": second, "kind": "Services reports"}]}


nothing = {"held": HELD_, "devices": 20, "multi_devices": 0, "cross_combos": [], "cross_combos_total": 0, "cross_combos_smaller": {"groups": 0, "devices": 0}, "shared": [], "shared_total": 0}
seen20 = {"devices": 20, "multi": 19, "one": 1, "none": 0, "single": False, "groups_total": 2, "smaller": {"groups": 0, "devices": 0}, "groups": [seen_(16, "Accessible SSH"), seen_(3, "Accessible SSL")]}
cross20 = {"tally": seen20, "sources": [{"kind": "Services reports", "reports": [{"title": "Accessible HTTP", "hosts": 20}, {"title": "Accessible SSH", "hosts": 16}]}],
           "infections": [], "issues": [], "issues_total": 0, "services": [], "days": ["2026-12-20"]}
# the server's own answers: 2 devices, both in four reports, with an issue and an infection; the infection has one report of its own
duo = [ip(1), ip(2)]
four = services(svc(duo, "scan_http", issues=[ISS]) + svc(duo, "scan_ssh") + svc(duo, "scan_ssl"), sink(duo, source="event4_sinkhole_dns"))
ONE_OWN, SERVED = "an infection with one report of its own", "a services report as the server answers it"
WINDOWS = {"an issue": (window_("issues", own_(10, 7, 3), cross20), [COMB, SETS, EVERY, SHARED_]),
           "an infection": (window_("infections", own_(10, 7, 3), cross20), [COMB, SETS, EVERY, SHARED_]),
           "a services report": (window_("services", own_(19, 16, 3), cross20, 1), [COMB, SETS, NET, EVERY]),
           SERVED: (four.intel_view("scan_http", four.title_of, kind_of=four.kind_of), [COMB, SETS, NET, EVERY]),
           "a pattern": (window_("pattern", dict(own_(19, 16, 3), tally=seen20), None), [COMB, SETS]),
           ONE_OWN: (window_("infections", nothing, four.for_hosts(set(duo), who="Infection: examplebot"), 1), [COMB, SETS, EVERY, SHARED_]),
           "an issue without a combination": (window_("issues", nothing, cross20), [COMB, SETS, EVERY, SHARED_]),
           "a services report without one": (window_("services", nothing, cross20, 1), [COMB, SETS, NET, EVERY]),
           "a pattern without one": (window_("pattern", dict(nothing, tally=seen20), None), [COMB, SETS]),
           "an infection whose other categories could not be counted": (window_("infections", dict(own_(10, 7, 3), tally=seen20), None), [COMB, SETS, SHARED_]),
           "a small group for a role without its code": (window_("issues", own_(10, 4, 6, None), cross20), [COMB, SETS, EVERY, SHARED_])}
# every text of three windows, one entry per text: the blocks as they were drawn before the cards were moved
TOP_ = ["Example name", "›", "Across reports", "›", "20 devices · 19 seen in more than one report",
        "Every figure beside a report is a number of devices, unless it says records. In a list that ends in a total, each device is in one row. Devices are matched by exact IP address: "
        "one that changed address, or uses IPv4 in one report and IPv6 in the other, is not matched."]
OLD_HEAD = "Where these hosts were seen: 20 devices"
ROWS_ = ["Accessible HTTP", "16", "+", "Accessible SSH", "16", "2 reports", "16", "80%", "devices", "Accessible HTTP", "3", "+", "Accessible SSL", "3", "2 reports", "3", "15%", "devices",
         "in one report only", "1", "5.0%", "device", "Total", "20", "100%", "devices"]
BY_ = ["By report", "Overlapping", "A device can be in several reports, so these do not add up.", "Services reports 2", "Accessible HTTP: 20 of 20 · Accessible SSH: 16 of 20"]
EVERY_ = [EVERY, "the same devices in the services reports, with the CVEs, issues and infections on them · counts and codes only", "CVEs and issues", "none",
          "No CVE or other issue on these hosts in the services reports of the report day.", "none", "None of these hosts is in the services reports of the report day.",
          "On the report day (2026-12-20). A pattern value is shown only when 5 or more hosts share it on the whole report day; the numbers here count this selection. Hosts are counted, never shown."]
COMBO_FOOT = "Each row is one exact pattern: the reports a device was seen in and, for each, everything it carried there. Devices counted, never shown."
OLD_FOOT = COMBO_FOOT + " 9 more devices are in one of this name's own reports and in other reports: counted in the groups above."
SETS_SUB, SETS_FOOT = "2 exact sets of two or more reports · devices counted, never shown", "Each row is one exact set of reports, on the report day; each device is in one row."


def combo_(multi, n, share, left, left_share, of, foot):
    return [COMB, f"2 exact patterns among the {multi} devices seen in more than one {of}: what each device carried in each report", share, n, "devices",
            "Accessible HTTP", n, "Example tag", "Accessible SSH", n, "no indicator: this report carries only the name", "Code", "LG-X-0A0B0C0D", "Move to notes",
            "in 1 smaller group, not listed", left, left_share, "devices", "Total in more than one report", multi, "100%", "devices", foot]


BEFORE = {"an issue": TOP_ + EVERY_ + [OLD_HEAD] + ROWS_ + BY_ + ["Infections", "none", "None of these hosts is in the network communications reports of the report day.", "Services"]
          + combo_("10", "7", "70%", "3", "30%", "of this name's own reports", OLD_FOOT)
          + [SHARED_, "0 values that different reports both carry for this name", "Lines", "One line", "No indicator turns up in more than one report for this name."],
          "a services report": TOP_ + [NET, "None of this report's devices is in the network communications reports of the report day"] + EVERY_ + [OLD_HEAD] + ROWS_ + BY_
          + ["Other services reports"] + combo_("19", "16", "84%", "3", "16%", "report", COMBO_FOOT),
          "a pattern": TOP_ + combo_("19", "16", "84%", "3", "16%", "report", COMBO_FOOT) + [SETS, SETS_SUB] + ROWS_ + [SETS_FOOT]}
BEFORE["an infection"] = [{"Infections": "Other infections", "None of these hosts is in the network communications reports of the report day.":
                           "The network communications reports name no other infection on these devices on the report day."}.get(t_, t_) for t_ in BEFORE["an issue"]]
# the texts that changed with the order, old and new; nothing else may
CHANGED = {OLD_HEAD: [SETS, SETS_SUB, SETS_FOOT], OLD_FOOT: [OLD_FOOT.replace("in the groups above", f"under {SETS}")]}
BEYOND_ = COMBO_FOOT + " A code here finds every device that carries exactly this, also beyond this pattern and organisation."
SET_CODES = ["Code", "LG-X-00000006", "Move to notes", "Code", "LG-X-00000003", "Move to notes"]      # each set of reports has its own
NAMED_FOOT = SETS_FOOT + " Every report is counted here; Combinations across reports counts this name's own reports only."
AFTER = {k: [y for t_ in v_ for y in CHANGED.get(t_, [t_])] + SET_CODES for k, v_ in BEFORE.items()}
AFTER["a pattern"] = [BEYOND_ if t_ == COMBO_FOOT else t_ for t_ in AFTER["a pattern"]]
for k in ("an issue", "an infection"):
    AFTER[k] = [NAMED_FOOT if t_ == SETS_FOOT else t_ for t_ in AFTER[k]]
if H.NODE:
    CARDS = TJ + ADEFS + r"""const W = JSON.parse(process.argv[1]); let st = null; const copy = () => {}, open = () => {}, paint = () => {}, toast = () => {}, out = {}; window.LGNotes = { open() {} };
for (const [k, d] of Object.entries(W)) { const pane = el("div"); st = { d, q: "", focus: null, open: {}, pattern: d.section === "pattern" ? {} : null };
  try { acrossView(pane); } catch (e) { out[k] = { err: String(e.stack) }; continue; }
  const n = (li, c) => li.querySelectorAll(c).filter((b) => !b.hidden).length, sets = pane.querySelector(".ig-combos ul.ig-sets li"), head = (c) => c.querySelector(".ig-card-t b").textContent;
  out[k] = { cards: pane.querySelectorAll("article").map(head), top: pane.children.slice(0, 2).map((x) => x.className), texts: lines(pane),
    all: Object.fromEntries(pane.querySelectorAll("article").map((c) => [head(c), [n(c, ".ig-code"), n(c, ".ig-tonote")]])),
    codes: pane.querySelectorAll("ul.ig-xc li").map((li) => [n(li, ".ig-code"), n(li, ".ig-tonote"), n(li, ".ig-held")]), first: sets ? sets.querySelectorAll(".ig-rchip").map((x) => x.textContent) : [] }; }
console.log(JSON.stringify(out));"""
    drew = drawn(CARDS, {k: v_[0] for k, v_ in WINDOWS.items()})
    for what, (_, order_) in WINDOWS.items():
        ok(f"{what}: the note, then {', '.join(order_)}", drew.get(what, {}).get("cards") == order_ and drew[what]["top"] == ["ig-path", "ig-xnote"], drew.get(what, drew))
    for what in BEFORE:
        texts_ = drew.get(what, {}).get("texts", [])
        got_, want_ = collections.Counter(texts_), collections.Counter(AFTER[what])
        ok(f"{what}: the same texts and numbers as before the cards were moved, but for the texts named in CHANGED and the codes of the sets", got_ == want_, {"missing": dict(want_ - got_), "more": dict(got_ - want_)})
    marks = {what: drew.get(what, {}).get("codes") for what in WINDOWS}
    held_ = marks.pop("a small group for a role without its code")
    ok("every combination has Code and Move to notes", [m_ for m_ in marks.values() if m_] == [[[1, 1, 0]]] * 6, marks)
    ok("... and without a code for this role, the sentence that says so", held_ == [[0, 0, 1]] and HELD_ in drew["a small group for a role without its code"]["texts"], held_)
    ok("a services report: Code and Move to notes on the combination, the set of reports, the infection and the issue", {k: v_ for k, v_ in drew.get(SERVED, {}).get("all", {}).items() if v_ != [0, 0]}
       == {COMB: [1, 1], SETS: [1, 1], NET: [1, 1], EVERY: [1, 1]}, drew.get(SERVED, drew))
    ok("an infection: Code and Move to notes on each infection and issue of the other categories, as before", drew.get(ONE_OWN, {}).get("all", {}).get(EVERY) == [2, 2], drew.get(ONE_OWN, drew))
    ok("... its 2 devices are one group of four reports, 2 beside each", sorted(drew.get(ONE_OWN, {}).get("first", []))
       == ["Accessible HTTP2", "Accessible SSH2", "Accessible SSL2", "Sinkhole DNS2"], drew.get(ONE_OWN, drew))

ok("an analyst code's page says the same of its services values: 5 or more hosts on the whole report day, the numbers of this selection",
   "A value is shown only when 5 or more hosts share it on the whole report day; the numbers here count this selection." in H.page_src("acode.js"))

print("8b. Every row of Reports seeing the same devices has a code of its own, and the code finds the row's number")
if H.NODE:
    ok("every window: Code and Move to notes on each of its two sets of reports, none on one report only or the total",
       {k: d_["all"][SETS] for k, d_ in drew.items() if k not in (SERVED, ONE_OWN)} == {k: [2, 2] for k in WINDOWS if k not in (SERVED, ONE_OWN)}, drew)
    NOTE_ = "The pattern's devices are those of 2026-12-19, their reports those of 2026-12-20."
    held8 = dict(seen20, groups=[dict(seen_(3, "Accessible SSL"), code=None, note=NOTE_)])
    d = drawn(CARDS, {"held": window_("pattern", dict(nothing, tally=held8), None)}).get("held", {})
    ok("a row without a code for this role: the one sentence (small_codes.HELD), no button; and the days when they differ",
       d.get("all", {}).get(SETS) == [0, 0] and d["texts"].count(HELD_) == 1 and NOTE_ in d["texts"], d)
import combos as CB  # noqa: E402
import small_codes as SC  # noqa: E402
from flask import Flask, g  # noqa: E402
ok("... and that sentence is small_codes.py's own", HELD_ == SC.HELD)
got8 = AT.of_sets({("A",): 3, ("A", "B"): 2}, single=True, code_of=lambda s, n: {"code": f"{len(s)}/{n}"})["groups"]
ok("NEGATIVE: a group of one report gets no code", [g_.get("code") for g_ in got8] == [None, "2/2"], got8)

set8, set3, set2, sink2 = [ip(n) for n in range(1, 9)], [ip(n) for n in (9, 10, 11)], [ip(12), ip(13)], [ip(14), ip(15)]
rows8b = svc(set8 + set2, "scan_ssh", issues=[ISS]) + svc(set8 + set2, "scan_http") + svc(set3, "scan_ssh")
sv = services(rows8b, sink(set3 + set2 + sink2) + sink(sink2, source="event4_sinkhole_dns"))
book8 = {}
sv.ctx["on_codes"] = lambda s_, n_, r_, made: [book8.update({I.cross_code(s_, n_, p_): {"kind": "x", "section": s_, "name": n_, "parts": p_}}) for p_ in made if r_ is None]


def rows_and_finds(tally):
    """{the row's reports: (its number, the devices its code finds, those among the records of a search)}."""
    out = {}
    for g_ in tally["groups"]:
        m_ = sv.matcher(book8[g_["code"]], None)
        out[" + ".join(sorted(r_["title"] for r_ in g_["reports"]))] = (g_["devices"], len(m_.devices), len({m_.host(e_) for e_ in m_.match(rows8b)}))
    return out


calling, carrying = set(set3 + set2 + sink2), set(set8 + set2)
seen8 = {"a services report": sv.intel_view("scan_ssh", sv.title_of, kind_of=sv.kind_of)["cross"]["tally"],
         "an infection": sv.for_hosts(calling, who="Infection: examplebot")["tally"], "an issue": sv.for_hosts(carrying, who=f"Issue: {ISS}")["tally"]}
WANT8 = {"a services report": {"Accessible HTTP + Accessible SSH": 8, "Accessible SSH + Sinkhole HTTP": 3, "Accessible HTTP + Accessible SSH + Sinkhole HTTP": 2},
         "an infection": {"Accessible SSH + Sinkhole HTTP": 3, "Accessible HTTP + Accessible SSH + Sinkhole HTTP": 2, "Sinkhole DNS + Sinkhole HTTP": 2},
         "an issue": {"Accessible HTTP + Accessible SSH": 8, "Accessible HTTP + Accessible SSH + Sinkhole HTTP": 2}}
for what, want_ in WANT8.items():
    found8 = rows_and_finds(seen8[what])
    ok(f"{what}: each row's number is what its code finds", found8 == {k: (n_, n_, n_) for k, n_ in want_.items()}, found8)
by_code = {what: {g_["code"] for g_ in t_["groups"]} for what, t_ in seen8.items()}
ok("NEGATIVE: the same reports in another window are another code (other devices are meant)", not by_code["a services report"] & by_code["an infection"]
   and not by_code["a services report"] & by_code["an issue"], by_code)
other8 = {"kind": "x", "name": "scan_http", "parts": [("scan_http", []), ("scan_ssh", []), (SI.MARK, ["Issue: Another issue"])]}
ok("NEGATIVE: the code of an issue none of them carries finds none", not sv.matcher(other8, None).devices)
ok("NEGATIVE: a view that names no window gives no code", not any("code" in g_ for g_ in sv.for_hosts(calling)["tally"]["groups"]))
words8 = [CB.describe(e_) for e_ in book8.values()]
ok("the code book says in words what each stands for", any("devices in exactly these reports, carrying " + ISS in w_ for w_ in words8)
   and any("in the network communications reports as examplebot" in w_ for w_ in words8) and not any(SI.MARK in w_ for w_ in words8), words8)
app8 = Flask("tally-roles")
for perms_, small_ in ((set(), None), ({"definitions"}, True)):
    with app8.test_request_context("/"):
        g.user = {"user": "lg-test-tally-role", "role": "made-up", "perms": perms_}
        t_ = sv.intel_view("scan_ssh", sv.title_of, kind_of=sv.kind_of)["cross"]["tally"]       # the window: it holds small codes back
    ok(f"a viewer with {perms_ or 'neither permission'}: a code on the set of 8, {'and on' if small_ else 'none on'} those under 5",
       {g_["devices"]: bool(g_["code"]) for g_ in t_["groups"]} == {8: True, 3: bool(small_), 2: bool(small_)}, t_)

of_, made8 = SI.set_codes([SI.PATTERN + "LG-O-0000AAAA", "inf:examplebot"], ["64500"], True)
of_(("scan_http", "scan_ssh"), 8)
one8 = {"kind": "x", "name": "scan_http", "parts": made8[0]}
ok("a set's code names its reports only: whose devices they are, and in which organisation, are no reports", sv.matcher(one8, None).reports == {"scan_http", "scan_ssh"}
   and sv.matcher(other8, None).reports == {"scan_http", "scan_ssh"}, sv.matcher(one8, None).reports)

import logging  # noqa: E402
logged8, catch8 = [], logging.Handler()
catch8.emit = lambda r_: logged8.append(r_.getMessage())
logging.getLogger("looking-glass").addHandler(catch8)
try:
    SI.record_sets(lambda *a: (_ for _ in ()).throw(ValueError("made-up content")), [made8[0], [("scan_ssh", []), ("scan_ssl", []), (SI.MARK, [SI.EVERY])]])
finally:
    logging.getLogger("looking-glass").removeHandler(catch8)
ok("codes that cannot be recorded: one line in the log with the kind of error, not its content, and the window goes on",
   len(logged8) == 1 and "ValueError" in logged8[0] and "made-up content" not in logged8[0], logged8)


def bare(x):
    """An answer as a role gets it that is given no code at all."""
    return [bare(v_) for v_ in x] if isinstance(x, list) else {k: None if k == "code" else bare(v_) for k, v_ in x.items()} if isinstance(x, dict) else x


def own_across(section, name):
    """What Intel gathered answers for a name's own reports: one combination of 3 devices."""
    k_ = (section, name)
    a_ = I.Intel._across({"sets": {k_: collections.Counter({("A", "B"): 3})}, "xcombos": {k_: collections.Counter({(("A", ()), ("B", ())): 3})}, "by": {}}, k_, name)
    for x_ in a_["cross_combos"]:
        x_.pop("_hosts", None)
    return a_


KINDS8 = {"an infection": window_("infections", own_across("infections", "examplebot"), sv.for_hosts(calling, who="Infection: examplebot")),
          "an issue": window_("issues", own_across("issues", ISS), sv.for_hosts(carrying, who=f"Issue: {ISS}")),
          "a services report": sv.intel_view("scan_ssh", sv.title_of, kind_of=sv.kind_of),
          "a pattern": window_("pattern", HI.across(sv, calling, False, base={"code": "LG-O-0000AAAA", "items": ["inf:examplebot"], "orgs": [], "day": "2026-12-20"}), None)}
if H.NODE:
    HELDS = CARDS.replace("top: pane.children", 'held: pane.querySelectorAll(".ig-held").map((x) => x.textContent), top: pane.children', 1)
    drew8 = drawn(HELDS, {k: bare(d_) for k, d_ in KINDS8.items()})
    for what in KINDS8:
        d_ = drew8.get(what, {})
        ok(f"{what}, as the server answers it, for a role without codes: every place without a code says the one sentence", d_.get("held") and set(d_["held"]) == {SC.HELD}
           and not any("undefined" in t_ for t_ in d_["texts"]), d_ or drew8)
    d_ = drawn(HELDS, {"x": bare(dict(KINDS8["a pattern"], across={k: v_ for k, v_ in KINDS8["a pattern"]["across"].items() if k != "held"}))}).get("x", {})
    ok("NEGATIVE: an answer that does not send it is found", bool(d_.get("held")) and set(d_["held"]) != {SC.HELD}, d_)

print("9. A code made on an Across reports view finds its own devices (T-D), and an earlier code still does")
three = [ip(n) for n in range(1, 4)]
rows3 = svc(three, "scan_ssh") + svc(three, "scan_http", product="Rare product") + svc([ip(n) for n in range(4, 12)], "scan_http", product="Common product")
sv = services(rows3, [])
c3 = sv.intel_view("scan_ssh", lambda r: TITLES.get(r, r), kind_of=sv.kind_of)["across"]["cross_combos"][0]
parts3 = [(p["report"], p["items"]) for p in c3["parts"]]
found = lambda s, parts, rows: {e["ip"] for e in s.matcher({"kind": "x", "name": parts[0][0], "parts": parts}).match(rows)}  # noqa: E731
ok("T-D: the view says 3 devices and the search of its code finds the 3 (it found none)", c3["devices"] == 3 and any("Rare product" in str(i) for _, i in parts3) and found(sv, parts3, rows3) == set(three), (c3, found(sv, parts3, rows3)))
ok("... a code kept with the shared values only finds them as before", found(sv, [("scan_http", []), ("scan_ssh", [])], rows3) == set(three))
ok("NEGATIVE: another product's code finds none of them", not found(sv, [("scan_http", ["Product: Other"]), ("scan_ssh", [])], rows3))

print("10. The analyst code's page: a device with two names (T-E), two days (T-F), more groups than are listed")
import acodes  # noqa: E402


class Routes:
    """What acodes.install needs of an app: its page functions, kept (view is inside them)."""

    def __init__(self):
        self.fns = []

    def route(self, *a, **k):
        return lambda f: (self.fns.append(f), f)[1]


class Book(dict):
    def record(self, *a):
        pass


def code_page(rows_by_day, ids, section="infections"):
    """The answer of the page of one analyst code: rows_by_day {day: records}, ids the records it selects."""
    import tempfile
    app, days = Routes(), sorted(rows_by_day)
    with tempfile.TemporaryDirectory(prefix="lg-tally-") as tmp:
        api = acodes.install(app, {"book": Book({"LG-A-00000001": {"code": "LG-A-00000001", "kind": "a", "platform": "comms", "day": days[0], "days": days, "sel": {"query": []}, "label": "a selection"}}),
                                   "findings": type("F", (), {"of_code": lambda s, c: None})(), "base_dir": tmp, "day": lambda p, iso: Day(iso, rows_by_day[iso]),
                                   "labels": lambda: LABELS, "defined": dict, "network": lambda a: "", "people_name": lambda u: u, "is_demo": lambda: False,
                                   "csrf_ok": lambda: True, "fresh": lambda: True, "has_perm": lambda p: True, "audit": None})
        api.paths["ids"] = tmp
        with open(os.path.join(tmp, "LG-A-00000001.json"), "w", encoding="utf-8") as fh:
            json.dump(ids, fh)
        todo, seen = list(app.fns), set()
        while todo:                                         # view() through the routes' closures
            f = todo.pop()
            if id(f) in seen or not hasattr(f, "__closure__"):
                continue
            seen.add(id(f))
            if f.__name__ == "view":
                return f("LG-A-00000001", True, False)
            todo += [c.cell_contents for c in f.__closure__ or () if callable(c.cell_contents)]
    return {}


def calls(h, name, source, day="2026-12-20"):
    return {"id": f"{h}{name}{source}{day}", "src_ip": h, "infection": name, "source": source, "extracted_date": day}


one = [calls(ip(120), n, s) for n in ("examplebot", "otherbot") for s in LABELS]
p = code_page({"2026-12-20": one}, [e["id"] for e in one])
ok("T-E: one device with two names, each in two reports: 1 device of the selection (the names' numbers add up to 2)",
   p.get("across_devices") == 1 and [n["multi_devices"] for n in p["names"]] == [1, 1], p)
two = {"2026-12-19": [calls(ip(130), "examplebot", "event4_sinkhole_http", "2026-12-19")], "2026-12-20": [calls(ip(130), "examplebot", "event4_sinkhole_dns")]}
p = code_page(two, [e["id"] for d in two.values() for e in d])
ok("T-F: one report on one day and another the next: in two reports on no day (it counted 1)", p.get("across_devices") == 0 and p["names"][0]["multi_devices"] == 0, p)
held, by_day_ = [], AT.by_day
AT.by_day = lambda records, matched=None: held.append(len(list(records))) or by_day_(records, matched)
again = [dict(calls(ip(131), "examplebot", s), id=f"{s}{n}") for s in LABELS for n in range(1000)]
p = code_page({"2026-12-20": again}, [e["id"] for e in again if e["source"] == "event4_sinkhole_http"])
AT.by_day = by_day_
ok("1,000 equal records in each of two reports are held once per report, and counted as before", held == [2] and p.get("across_devices") == 1
   and p["names"][0]["records"] == 1000 and p["names"][0]["other_reports"] == ["Sinkhole DNS"], (held, p))
import combos_pattern as CP  # noqa: E402
rec = lambda src, day: {"src_ip": ip(130), "source": src, "extracted_date": day, "_items": []}  # noqa: E731
ok("... the same in a pattern code's search", CP.across_of([rec("A", "2026-12-19"), rec("B", "2026-12-20")])["multi"] == 0
   and CP.across_of([rec("A", "2026-12-19"), rec("A", "2026-12-20"), rec("B", "2026-12-20")])["multi"] == 1)

print("11. The report of what was sent: the PDF's sentences and the CSV (T-G)")
import combos as CB  # noqa: E402
sv = services(svc(ten, "scan_vuln_http") + svc(ten[:7], "scan_http") + svc(ten[7:], "scan_ssl"), [])
got = sv.for_hosts(set(ten), with_hosts=True)
kept = got.pop("_seen_in")
ok("each device's reports only for the analysts' search, never without being asked", "_seen_in" not in sv.for_hosts(set(ten)) and set(kept["of"]) == set(ten))
seven = next(z for z in got["cross"] if z["hosts"] == 7)
sent = {"cross": [seven], "cross_total": got["cross_total"], "multi_hosts": got["multi_hosts"], "sent_hosts": 7, "sent": True, "tally": got["tally"], "infections": [], "issues": []}
words = " ".join(CB.enrich_points(sent))
ok("T-G: 10 devices in two or more reports, 7 in the pattern sent, 3 not sent (it said 7 are in two or more)",
   "10 of these devices are in two or more reports; 7 in the 1 pattern sent, 3 in patterns not sent" in words, words)
ok("... where they were seen, as groups of 7 and 3 adding up to 10", "7 devices in Vulnerable HTTP + Accessible HTTP; 3 devices in Vulnerable HTTP + Accessible SSL; 10 devices in all." in words, words)
rows = CB.enrich_rows(sent)
num = lambda kind, what=None: [r[3] for r in rows if r[0] == kind and (what is None or r[2] == what)]  # noqa: E731
ok("the CSV: 7 listed + 3 not sent = 10", (num("across reports"), num("across reports, not listed"), num("across reports, total")) == ([7], [3], [10]), rows)
ok("... and its groups: 7 + 3 = 10", num("where seen") == [7, 3, 10], rows)
part = AT.narrow(kept, set(ten[5:9]))
ok("one organisation's part is counted by the same rule: 2 + 2 of its 4 devices", sorted(shape(part["tally"]).values()) == [2, 2] and part["multi_hosts"] == 4 and not adds_up(part["tally"]), part)
ok("... nothing kept: nothing said, never the whole search's", AT.narrow(None, set(ten)) == {} and "3 in patterns" not in " ".join(CB.enrich_points(dict(sent, multi_hosts=None, tally=None))))
ok("no address in the sentences or the rows of the groups", "198.51.100." not in words and "198.51.100." not in json.dumps([r for r in rows if r[0] == "where seen"]))
if H.NODE:
    ACR = TJ + H.extract(H.page_src("acode.js"), ["el", "fmt", "pl", "chip", "chips", "empty", "acrossRows"]) + r"""window.lgDeviceNote = () => el("p"); const ACROSS_SHOWN = 8, applyFocus = () => {};
const codeRow = (c, n, what, k) => { const li = el("li"); li.append(what, el("b", null, k)); return li; };
const sec = el("section"); let err = ""; try { acrossRows(sec, JSON.parse(process.argv[1])); } catch (e) { err = String(e.stack); }
console.log(JSON.stringify({ err, reps: sec.querySelectorAll(".ax-rep").map((x) => x.textContent), sum: sec.querySelector(".ax-xsum").textContent, hints: sec.querySelectorAll(".ax-hint").map((x) => x.textContent) }));"""
    nm = {"name": "examplebot", "devices": 12, "multi_devices": 12, "across_total": 10, "across_smaller": {"groups": 9, "devices": 2}, "reports": [{"report": "A"}], "other_reports": ["B"],
          "across": [{"code": "LG-X-00000001", "devices": 10, "parts": [{"report": "A", "items": []}, {"report": "B", "items": []}]}]}
    d = drawn(ACR, {"section": "infections", "day": "2026-12-20", "across_devices": 12, "names": [nm]})
    ok("the code's page: 10 beside each report, 10 patterns in all, the 2 devices not listed said", d.get("reps") == ["A 10", "B 10"] and "12 devices" in d.get("sum", "") and "10 exact patterns" in d.get("sum", "")
       and any("2 devices in 9 smaller groups, not listed" in h for h in d.get("hints", [])), d)

print("12. The made-up cases: one device in two stores, one store only, IPv6 twins, days that differ, an empty store, two networks, records")


def fig(rows, sinks, hosts, cday=D20):
    """((devices, in two or more, in one only), the groups, the days of the two stores differ) of these hosts, and the answer."""
    z = services(rows, sinks, cday=cday).for_hosts(set(hosts))
    return (z["tally"]["devices"], z["tally"]["multi"], z["tally"]["one"]), shape(z["tally"]), z["stores"]["differ"], z


SINKSSH = ("Accessible SSH", "Sinkhole HTTP")
h1 = [ip(1)]
f1 = fig(svc(h1, "scan_ssh"), sink(h1), h1)
ok("1: the same address in both stores: one group of 1", f1[:3] == ((1, 1, 0), {SINKSSH: 1}, False), f1[:3])
ok("2: in one store only: 0 in two or more, 1 in one report only", fig(svc(h1, "scan_ssh"), [], h1)[:2] == ((1, 0, 1), {}))
six = [dict(svc(["2001:db8::30"], "scan_ssh")[0], report="scan6_ssh")]
f3 = fig(svc(h1, "scan_ssh") + six, sink(h1), h1 + ["2001:db8::30"])
ok("3: a report and its IPv6 twin are one report: 2 devices, 1 in two or more", f3[:2] == ((2, 1, 1), {SINKSSH: 1}), f3[:2])
f5 = fig(svc(h1, "scan_ssh"), sink(h1, day=D19), h1, D19)
ok("5: the two stores on different days: said to differ", f5[2] is True and f5[3]["stores"]["communications"] == ["2026-12-19"], f5[3]["stores"])
f6 = fig(svc(ten[:3], "scan_ssh"), None, ten[:3])
ok("6: no day of the network communications: no day named, never a day with 0", f6[0] == (3, 0, 3) and f6[3]["stores"]["communications"] == [], f6[3]["stores"])
ok("7: an address in two networks is one device", fig(svc(h1, "scan_ssh") + [dict(svc(h1, "scan_http")[0], asn="64501")], [], h1)[0] == (1, 1, 0))
f8 = fig(svc(h1, "scan_ssh") * 3, sink(h1) * 4 + sink(h1, "otherbot"), h1)
ok("8: records are not devices: 3 records and 5 calls, 1 device", f8[:2] == ((1, 1, 0), {SINKSSH: 1}), f8[:2])
f9 = fig(svc(ten[:6], "scan_ssh"), sink(ten[:4]), ten[:6])
ok("9: 6 devices, 4 in two or more, 2 in one report only, no address", f9[:2] == ((6, 4, 2), {SINKSSH: 4}) and "198.51.100." not in json.dumps(f9[3]), f9[:2])
ok("a name in ONE report of its own, its devices in the other categories: the Across reports tab opens (it was greyed)",
   "if (!(a.multi_devices || (!svc && crossAny))) rail.append(railNone(b));" in H.page_src("intel.js"))

print("13. One network's report: 4 of 88 devices, and no figure of the 88 anywhere in it")
import io  # noqa: E402
import re  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import weakref  # noqa: E402
import zipfile  # noqa: E402
import combo_pdf  # noqa: E402
from flask import Flask, g  # noqa: E402

many = [ip(n) for n in range(1, 89)]
asn = lambda h: "64501" if h in many[84:] else "64500"  # noqa: E731


def packager(sv, cross=None):
    """combos.package() of an installation with these made-up services, and what the PDF is given."""
    tmp_, drawn_ = tempfile.mkdtemp(prefix="lg-tally-"), []
    atexit.register(shutil.rmtree, tmp_, ignore_errors=True)      # nothing left in /tmp by a run
    os.makedirs(os.path.join(tmp_, "data"))
    combo_pdf.build = lambda data, meta: drawn_.append(data) or b"%PDF-made-up"
    app_ = Flask("tally-package")
    CB.install(app_, {"base_dir": tmp_, "intel": types.SimpleNamespace(index=lambda scope=None: {"by": {}}), "labels": lambda: LABELS,
                      "network": lambda a: f"Example Net {a}" if a else "", "has_perm": lambda p: True, "shapes": lambda: None,
                      "notes": types.SimpleNamespace(list=lambda s, n: []), "explain": lambda s, n: None, "scope_text": lambda: "made-up",
                      "country": lambda: "Kenya", "audit": types.SimpleNamespace(add=lambda *a, **k: None), "build_pdf": lambda spec: b"%PDF-plain",
                      "store": types.SimpleNamespace(days={}), "svc_store": types.SimpleNamespace(days={}), "fetch": lambda *a: [],
                      "host_flags": lambda hosts, day=None, load=True: {}, "impact_of": lambda reps: [],
                      "cross": cross or (lambda hosts, scope="memory": sv.for_hosts(hosts, scope=scope))})
    todo, seen = list(app_.view_functions.values()), set()
    while todo:
        f = todo.pop()
        if id(f) in seen or not isinstance(f, types.FunctionType):
            continue
        seen.add(id(f))
        if f.__name__ == "package":
            return f, drawn_
        for c in f.__closure__ or ():
            try:
                todo.append(c.cell_contents)
            except ValueError:
                continue
    return None, drawn_


def one_network(sv, enrich, cross=None, **job):
    """(the PDF's points, every CSV as one text, what the caller is told) of the report for Example Net 64501."""
    pack, drawn_ = packager(sv, cross)
    evs = [dict(e, src_asn=asn(e["src_ip"]), timestamp=D20.isoformat(), src_region="Nairobi", src_city="Town", src_geo="KE", dst_port=80, protocol="tcp") for e in sink(many)]
    entry = {"code": "LG-C-00000001", "section": "infections", "name": "examplebot", "kind": "r", "report": "Sinkhole HTTP", "items": [], "label": "x"}
    res = pack({"id": "review1", "user": "made.up", "log": [], "enrich": enrich, "flags_day": "2026-12-20", **job},
               entry, evs, [("2026-12-20", len(evs))], [D20], evs, None, network="Example Net 64501")
    z_ = zipfile.ZipFile(io.BytesIO(res["bytes"]))
    return " ".join(drawn_[-1]["findings"]), "\n".join(z_.read(n).decode("utf-8-sig") for n in z_.namelist() if n.endswith(".csv")), res.get("note")


of_all = lambda *texts: [t for t in texts if re.search(r"(?<![\d.])(88|84)(?![\d.])", t)]  # noqa: E731
for label, extra in (("in two reports", svc(many, "scan_http", issues=["open-http"])), ("in one report only, no pattern across reports", [])):
    sv = services(extra, sink(many))
    pts_, files_, note_ = one_network(sv, sv.for_hosts(set(many)))
    ok(f"88 devices {label}: the 4 of this network are counted", "4 devices" in pts_ and "4 devices in all" in pts_ and not note_, pts_)
    ok(f"88 devices {label}: no figure of the whole search in the sentences or the CSV files", not of_all(pts_, files_), of_all(pts_, files_))
sv = services(svc(many, "scan_http", issues=["open-http"]), sink(many))
got = sv.for_hosts(set(many))


def down(hosts, scope="memory"):
    raise RuntimeError("made up: no answer")


pts_, files_, note_ = one_network(sv, got, down)
ok("it cannot be counted for this network: not added, and the report and the page say so", "could not be counted for this network alone" in pts_ and note_ and not of_all(pts_, files_), pts_)
sent = {"sent": True, "cross": [], "infections": [], "issues": [{"name": "open-http", "hosts": 88, "reports": [{"title": "Accessible HTTP", "hosts": 88}]}], "issues_total": 1}
pts_, files_, note_ = one_network(sv, sent)
ok("an issue sent without its devices is left out of one network's report, and said", "open-http" not in pts_ and note_ and not of_all(pts_, files_), pts_)
pts_, files_, note_ = one_network(sv, sent, advisory={"org": "Example CSIRT"})
ok("... in an advisory left out without a word about the team's own steps", "open-http" not in pts_ and "not in this report" not in pts_ and not of_all(pts_, files_), pts_)

print("14. A download for one network holds no device, pattern or count outside its own rows: network= and asns=, sent and not sent")
import csv  # noqa: E402
COUNTS = ("devices", "records", "hosts", "count", "multi", "repeat", "same_day", "also", "patterns_total", "groups", "multi_hosts", "sent_hosts")
OUTSIDE = ("Accessible SSL", "outside-issue", "outsidebot")      # only on devices of the other network


def numbers(text):
    """The counts a text states: not its addresses, days, times, ports, codes, networks or shares."""
    for rx in (r"\d{1,3}(\.\d{1,3}){3}", r"\d{4}-\d\d-\d\d([T ][\d:+.]+Z?)?", r"\b(LG|A)-[\w-]+", r"\bAS\d+", r"Example Net \d+", r"\d+/(tcp|udp)", r"[<>]?[\d.]+%"):
        text = re.sub(rx, " ", text)
    return [int(n.replace(",", "")) for n in re.findall(r"(?<![\w.])\d[\d,]*(?![\w.]*\w)", text)]


def drawn_counts(x):
    """Every count in what the PDF is given, at any depth."""
    if isinstance(x, dict):
        return [v for k, v in x.items() if k in COUNTS and isinstance(v, int)] + [n for v in x.values() for n in drawn_counts(v)]
    return [n for v in x for n in drawn_counts(v)] if isinstance(x, (list, tuple)) else []


def scoped(sv, enrich, scope, own=4, cross=None, **job):
    """(what the download for Example Net 64501 holds that is not its own (own: its devices, one record each), its
    sentences). Looked at: the PDF's sentences, counts, devices and patterns, and every CSV file of the ZIP."""
    pack, drawn_ = packager(sv, cross)
    evs = [dict(e, src_asn=asn(e["src_ip"]), timestamp=D20.isoformat(), src_region="Nairobi", src_city="Town", src_geo="KE", dst_port=80, protocol="tcp") for e in sink(many)]
    entry = {"code": "LG-C-00000001", "section": "infections", "name": "examplebot", "kind": "r", "report": "Sinkhole HTTP", "items": [], "label": "x"}
    res = pack({"id": "review1", "user": "made.up", "log": [], "enrich": enrich, "flags_day": "2026-12-20", **job}, entry, evs,
               [("2026-12-20", len(evs))], [D20], evs, None, network="Example Net 64501", **scope)
    d_ = {k: v for k, v in drawn_[-1].items() if k != "shapes"}
    said, z_ = [d_["headline"], *d_["findings"]], zipfile.ZipFile(io.BytesIO(res["bytes"]))
    bad = [("sentence", t, n) for t in said for n in numbers(t) if n > own] + [("PDF count", n) for n in drawn_counts(d_) if n > own]
    texts = {"PDF": json.dumps(d_, default=str)}
    for name in [n for n in z_.namelist() if n.endswith(".csv")]:
        texts[name] = z_.read(name).decode("utf-8-sig")
        rows_ = list(csv.reader(io.StringIO(texts[name])))[1:]
        if name.endswith(("_devices.csv", "_records.csv")):          # as many rows as the network has
            bad += [(name, len(rows_))] if len(rows_) != own else []
        else:
            bad += [(name, r, n) for r in rows_ for n in numbers(" ; ".join(r)) if n > own]
    for name, t in texts.items():
        bad += [(name, "device", h) for h in set(re.findall(r"198\.51\.100\.\d+", t)) - set(many[84:])]
        bad += [(name, "pattern or name", w_) for w_ in OUTSIDE if w_ in t]
    return bad, " ".join(said)


crossing = services(svc(many, "scan_http", issues=["open-http"]) + svc(many[80:], "scan_ssh") + svc(many[:10], "scan_ssl", issues=["outside-issue"]),
                    sink(many) + sink(many[82:], "otherbot", "event4_sinkhole_dns") + sink(many[:7], "outsidebot"))
alone = services([], sink(many))
NOT_COUNTED = "could not be counted for this network alone"
for label, sv in (("a pattern across reports", crossing), ("no pattern across reports", alone)):
    whole = sv.for_hosts(set(many), with_hosts=True)
    seen_ = whole.pop("_seen_in")
    for x_ in whole["cross"] + whole["infections"] + whole["issues"]:
        x_["devices"] = [{"ip": h, "network": f"Example Net {asn(h)}"} for h in x_.pop("ips")]
        x_.pop("more", None)
    of_sent = dict(whole, sent=True, sent_hosts=sum(z["hosts"] for z in whole["cross"]), services=[])
    no_devices = dict(of_sent, **{k: [{a: b for a, b in x_.items() if a != "devices"} for x_ in whole[k]] for k in ("cross", "infections", "issues")})
    ok(f"NEGATIVE, {label}: the whole search does state larger numbers", any(n > 4 for t in CB.enrich_points(whole) for n in numbers(t)))
    for path, scope in (("network=", {}), ("asns=", {"asns": ["64501"]})):
        for what, enr_, job_, cross_, left_out in (
                ("not sent", whole, {}, None, False), ("not sent, the recount fails", whole, {}, down, True),
                ("sent", of_sent, {"_seen_in": seen_}, None, False), ("sent, its groups cannot be recounted", of_sent, {}, None, True),
                ("sent, its devices are not known", no_devices, {}, None, True)):
            bad_, said_ = scoped(sv, enr_, scope, cross=cross_, **job_)
            ok(f"{path} {what}, {label}: only its own devices, patterns and counts{'; what is left out is said' if left_out else ''}",
               bad_ == [] and (NOT_COUNTED in said_) == left_out, bad_[:4] or said_[-300:])
        bad_, said_ = scoped(sv, of_sent, scope, advisory={"org": "Example CSIRT"})
        ok(f"{path} the advisory, {label}: only its own, and no word about the team's steps", bad_ == [] and NOT_COUNTED not in said_, bad_[:4] or said_[-300:])

print("15. One code, one number: 5 devices with exactly these values and 3 with one more value that few devices carry")
five3 = many[:8]
SPLIT = "5 with exactly these values, 3 with one more value that few devices carry"
rows8 = svc(five3, "scan_ssh") + svc(five3, "scan_http", product="Common product") + svc(five3[:3], "scan_http", product="Rare product")
sv = services(rows8, [])
view8 = sv.intel_view("scan_ssh", sv.title_of, kind_of=sv.kind_of)
groups8 = {x["devices"]: x for x in view8["across"]["cross_combos"]}
parts_of = lambda x: [(p["report"], p["items"]) for p in x["parts"]]  # noqa: E731
ok("the window lists 5 and 3, and the search of the first one's code finds 8", set(groups8) == {5, 3} and found(sv, parts_of(groups8[5]), rows8) == set(five3), groups8)
ok("... the window says so on that group", groups8[5]["note"] == f"The code, the findings and the files count 8 of these devices here: {SPLIT}.", groups8[5]["note"])
ok("... and on the group of 3 that findings and files count it in the 8", groups8[3]["note"].startswith("Findings and files count them in a group of 8 devices, without the value"), groups8[3]["note"])
ok("the pattern window says the same", {x["devices"]: x["note"] for x in HI.across(sv, set(five3), False)["cross_combos"]} == {n: x["note"] for n, x in groups8.items()})
all8 = sv.for_hosts(set(five3), with_hosts=True)
x8 = all8["cross"][0]
ok("the panel, the finding and the files: one group of 8 with the same words, the value itself not named", len(all8["cross"]) == 1 and x8["split"] == f"8 devices: {SPLIT}"
   and "Rare" not in json.dumps(x8) and sum(x8["more"].values()) == 3, x8)
ok("... in the PDF's sentence and the CSV", f"(8 devices: {SPLIT})" in " ".join(CB.enrich_points(all8)) and [r[2] for r in CB.enrich_rows(all8) if r[0] == "across reports, of these"] == [f"8 devices: {SPLIT}"])
mine8 = AT.part([dict(x8, devices=[{"ip": h, "more": x8["more"].get(h, 0)} for h in five3])], set(five3[1:5]))
ok("one organisation's part has its own split: 2 and 2", mine8[0]["hosts"] == 4 and mine8[0]["split"] == "4 devices: 2 with exactly these values, 2 with one more value that few devices carry", mine8)
whole_i = {"name": "open-http", "hosts": 3, "reports": [{"title": "Accessible HTTP", "hosts": 3}, {"title": "Accessible SSL", "hosts": 2}], "sets": {"groups": []}, "devices": [{"ip": h} for h in five3[:3]]}
ok("an issue of a finding: all its devices keep its groups; a part keeps only the names of reports its devices are in", AT.part([whole_i], set(five3))[0]["reports"] == whole_i["reports"]
   and AT.part([whole_i], {five3[0]}, {"of": {five3[0]: ["Accessible HTTP"]}})[0]["reports"] == [{"title": "Accessible HTTP"}] and AT.part([whole_i], {five3[0]})[0]["reports"] == []
   and "sets" not in AT.part([whole_i], {five3[0]})[0])
ok("the words: all with one more, all exactly, more than one value", (AT.split_of([1] * 6), AT.split_of([0, 0]), AT.split_of([0, 1, 2])) ==
   ("6 devices: each with one more value that few devices carry", "", "3 devices: 1 with exactly these values, 2 with more values that few devices carry"))
two33 = services(svc(five3[:6], "scan_ssh") + svc(five3[:3], "scan_http", product="Rare one") + svc(five3[3:6], "scan_http", product="Rare two"), [])
w33 = two33.intel_view("scan_ssh", two33.title_of, kind_of=two33.kind_of)
ok("one group of 6 in the finding, two of 3 in the window: both say so", [x["devices"] for x in w33["across"]["cross_combos"]] == [3, 3] and w33["cross"]["cross"][0]["split"] ==
   "6 devices: each with one more value that few devices carry" and all("in a group of 6 devices" in x["note"] for x in w33["across"]["cross_combos"]), w33["cross"]["cross"])


def search_of(sv, parts, rows):
    """What the PDF is given for a cross-report code's search over these records, and the ZIP's CSV files as one text."""
    pack, drawn_ = packager(sv)
    entry = {"code": "LG-X-00000001", "section": "services", "name": parts[0][0], "kind": "x", "parts": parts, "label": "x"}
    m = sv.matcher(entry)
    hit = m.match(rows)
    hosts_ = {e["ip"] for e in hit}
    res = pack({"id": "review1", "user": "made.up", "log": [], "flags_day": "2026-12-20"}, entry, hit, [("2026-12-20", len(hit))], [D20],
               [e for e in rows if e["ip"] in hosts_], m)
    z_ = zipfile.ZipFile(io.BytesIO(res["bytes"]))
    return drawn_[-1], "\n".join(z_.read(n).decode("utf-8-sig") for n in z_.namelist() if n.endswith("_patterns.csv"))


p8, f8_ = search_of(sv, parts_of(groups8[5]), rows8)
ok("the search and its report say the same 8 = 5 + 3, and no longer that all 8 carried exactly this", p8["code_split"] == f"8 devices: {SPLIT}" and f"8 devices: {SPLIT}." in " ".join(p8["findings"])
   and "8 devices carried this combination" in p8["headline"] and "carried exactly this" not in " ".join(p8["findings"]), p8["findings"])
ok("... its pattern list and the patterns file too, the value not named", p8["across"]["patterns"][0]["split"] == f"8 devices: {SPLIT}" and SPLIT in f8_ and "Rare" not in f8_, f8_)
p3, _ = search_of(sv, parts_of(groups8[3]), rows8)
ok("the code of the group of 3 finds 3, all with exactly its values", p3["code_split"] == "" and p3["headline"].startswith("3 devices carried exactly this"), p3["headline"])

print("16. A search over several days: two reports are 'on any of these days', and a code's search prefers the day it matched")
two_days = SI.ServicesIntel({"svc_store": Store([Day(D19, svc([ip(1)], "scan_ssh", day=D19)), Day(D20, svc([ip(1)], "scan_http"))]), "comms_store": Store([Day(D20, [])]),
                             "patterns": Patterns(), "labels": lambda: LABELS, "replay_now": lambda: D20 + timedelta(hours=7)})
two_days.title_of, two_days.kind_of = sv.title_of, sv.kind_of
z3 = two_days.for_hosts({ip(1)}, scope="memory", with_hosts=True)
ok("one report on the 19th, another on the 20th: counted, and the sentence and the CSV say on any of these days", z3["any_of"] == ["2026-12-19", "2026-12-20"] and z3["multi_hosts"] == 1
   and "on any of these days (2026-12-19, 2026-12-20)" in CB.enrich_points(z3)[0] and "two or more reports on any of these days" in " ".join(CB.enrich_points(z3))
   and CB.enrich_rows(z3)[0][0] == "days", CB.enrich_points(z3))
z4 = two_days.for_hosts({ip(1)})
ok("the report day alone: one day, one report, and no word about days", z4["any_of"] == [] and z4["multi_hosts"] == 0 and "any of these days" not in " ".join(CB.enrich_points(z4)), z4["any_of"])
recs = [("h", "2026-12-19", "A", ["x"]), ("h", "2026-12-19", "B", []), ("h", "2026-12-20", "A", ["y"]), ("h", "2026-12-20", "B", []), ("h", "2026-12-20", "C", [])]
ok("the day in the most reports, unless a code matched another day", sorted(AT.by_day(recs)["h"]) == ["A", "B", "C"] and AT.by_day(recs, {"h": {"2026-12-19"}})["h"] == {"A": {"x"}, "B": set()})
many_sets = {"name": "examplebot", "hosts": 45, "code": "", "sets": {"groups": [{"devices": 1, "reports": [{"title": f"R{i}"}]} for i in range(40)], "smaller": {"groups": 5, "devices": 5}}}
rows_ = [r for r in CB.enrich_rows({"infections": [many_sets]}) if r[0] in ("infection, seen in", "infection, not listed")]
ok("an infection's rows in the CSV add up to its number, what is not listed included", sum(r[3] for r in rows_) == 45 and rows_[-1][0] == "infection, not listed", rows_[-1])

print("17. The words and shares of the page")
big = I.Intel._across({"sets": {key: collections.Counter({("A", "B"): 29999, ("A", "C"): 1})}, "xcombos": {key: collections.Counter({(("A", ()), ("B", ())): 29999, (("A", ()), ("C", ())): 1})}, "by": {}}, key, "examplebot")
ok("1 device of 30,000 has a share above 0, so the page writes it as <0.1%, never 0%", 0 < big["cross_combos"][1]["share"] < 0.001 and 0.999 < big["cross_combos"][0]["share"] < 1 and big["report_sets"][1]["share"] > 0, big["cross_combos"])
IJS = H.page_src("intel.js")


def tally_first(text, script):
    """Of a page's scripts, in order (script: how the page writes one), those that ask window.LGTally before
    across-tally.js has made it."""
    names = re.findall(script, text)
    ready = names.index("across-tally.js") if "across-tally.js" in names else len(names)
    return [n for n in names[:ready] if "LGTally" in H.page_src(n)]


TPL, HARNESS = r"filename='js/([\w-]+\.js)'", r'src="/static/js/([\w-]+\.js)"'
late, asking = {}, 0
for page in sorted(os.listdir(os.path.join(ROOT, "templates"))):
    with open(os.path.join(ROOT, "templates", page), encoding="utf-8") as fh_:
        text_ = fh_.read()
    asking += any("LGTally" in H.page_src(n) for n in re.findall(TPL, text_) if n != "across-tally.js")
    if tally_first(text_, TPL):
        late[page] = tally_first(text_, TPL)
ok("every page whose script draws the tally's lines loads across-tally.js before it", asking >= 4 and not late, (asking, late))
with open(os.path.join(HERE, "check_org_patterns_browser.py"), encoding="utf-8") as fh_:
    made = [p for p in fh_.read().split("<!doctype html>")[1:] if "js/intel.js" in p]
ok("...and so do the pages check_org_patterns_browser.py makes for the pattern window", len(made) >= 3 and not any(tally_first(p, HARNESS) for p in made), len(made))
ok("NEGATIVE: a page without across-tally.js is caught", tally_first('<script src="/static/js/intel.js"></script>', HARNESS) == ["intel.js"])
ok("the menu: devices in more than one report, and the combinations of its own reports, each named", 'in more than one report · ${plural(a.cross_combos_total || 0, "combination")} in its own reports`' in IJS and "in 2+`" not in IJS)
ok("only the lists that end in a total say each device is in one row", "In a list that ends in a total, each device is in one row." in IJS)
ok("the name itself is not one of its other categories (the tab opened on an empty view)", "others(d.cross.issues) || others(d.cross.infections)" in IJS)
ok("one organisation's finding: the whole search's figures are said to be every organisation's, as context", 'const everyone = f.network ? ", at every organisation" : "";' in H.page_src("review.js")
   and 'rv.drill_code || f.network ? `The whole ${word} (context)`' in H.page_src("review.js"))
if H.NODE:
    d = drawn(AV, dict(HI.across(services(rows8, []), set(five3), False), tally=None))
    ok("the window draws the sentence on the group of 5", "8 of these devices here: " + SPLIT in d.get("notes", ""), d)

print("18. A services search counts the sinkhole reports its devices call, each on its own day: its tile is the tally, and every code it lists finds its own number")
D10 = D20 - timedelta(days=10)


class Searches:
    """The search routes of an installation with these days in memory (and, in the database only, stored)."""

    def __init__(self, svc_days, comms_days, stored=None):
        self.stores = [Store([Day(d, evs) for d, evs in days.items()]) for days in (svc_days, comms_days)]
        now = lambda: D20 + timedelta(hours=7)  # noqa: E731
        self.sv = SI.ServicesIntel({"svc_store": self.stores[0], "comms_store": self.stores[1], "patterns": Patterns(), "labels": lambda: LABELS, "replay_now": now})
        self.sv.title_of, self.sv.kind_of = sv.title_of, sv.kind_of
        self.tmp, self.said, app_ = tempfile.TemporaryDirectory(prefix="lg-tally-"), [], Flask("tally-search")
        os.makedirs(os.path.join(self.tmp.name, "data"))
        combo_pdf.build = lambda data, meta: self.said.append(" ".join(data["findings"])) or b"%PDF-made-up"
        self.ctx = {
            "base_dir": self.tmp.name, "intel": types.SimpleNamespace(index=lambda scope=None: {"by": {}, "xcombos": {}}), "labels": lambda: LABELS,
            "network": lambda a: f"Example Net {a}" if a else "", "has_perm": lambda p: True, "csrf_ok": lambda: True, "is_demo": lambda: False,
            "fresh": lambda: True, "can_note": lambda: False, "people_name": lambda u: u, "shapes": lambda: None, "replay_now": now, "title_of": sv.title_of,
            "notes": types.SimpleNamespace(list=lambda s, n: [], with_code=lambda c: []), "explain": lambda s, n: {}, "scope_text": lambda: "made-up",
            "country": lambda: "Kenya", "audit": types.SimpleNamespace(add=lambda *a, **k: None), "build_pdf": lambda spec: b"%PDF-plain",
            "store": self.stores[1], "svc_store": self.stores[0], "svc": lambda: self.sv,
            # as intel_match_api._combo_fetch: the records of the collections asked for, no other
            "fetch": lambda section, cols, day: [e for e in (stored or {}).get(day, []) if e.get("source" if section == "infections" else "report") in cols],
            "collections": lambda section: [c for c in (LABELS if section == "infections" else TITLES) if c.startswith("event") == (section == "infections")],
            "host_flags": lambda hosts, day=None, load=True: {}, "impact_of": lambda reps: [], "logger": None,
            "svc_matcher": self.sv.matcher, "cross": lambda hosts, scope="memory", data=None: self.sv.for_hosts(hosts, scope=scope, data=data)}
        self.book = CB.install(app_, self.ctx)
        self.book.put("LG-C-000055A1", {"code": "LG-C-000055A1", "kind": "r", "section": "services", "name": "scan_ssh", "report": "scan_ssh", "items": []})
        app_.before_request(lambda: setattr(g, "user", {"user": "lg-test-tally-analyst", "role": "analyst"}))
        self.http = app_.test_client()

    def ask(self, code, **where):
        """The finished search, as its page reads it: done or failed; "not started", with the route's answer."""
        a_ = self.http.post("/api/combos/search", json=dict(where, code=code))
        jid, s = (a_.get_json() or {}).get("id"), dict({"error": ""}, **(a_.get_json() or {}), state="not started", http=a_.status_code, summary=None, log=[])
        if jid:
            s = self.ended(jid)
        self.last = dict(s, id=jid)
        return s

    def ended(self, jid):
        """The search once it no longer runs, or as it is after 500 looks (it may still say "running")."""
        for _ in range(500):
            s = self.http.get(f"/api/combos/search/{jid}").get_json()
            if s["state"] != "running":
                break
            time.sleep(0.01)
        return s

    def find(self, code="LG-C-000055A1", **where):
        """(the search's summary, its devices file). A search that is not started or not done is a FAIL row that prints the
        answer, and has found nothing: the rows after it still run."""
        s = self.ask(code, **where)
        jid = self.last["id"]
        if s["state"] != "done":
            ok(f"the search of {code} is done {where or ''}", False, s)
            self.said.append("")
            return {"devices": None, "across": {"multi": None, "patterns": []}, "not_searched": ""}, ""
        z_ = zipfile.ZipFile(io.BytesIO(self.http.get(f"/api/combos/search/{jid}/download").get_data()))
        return s["summary"], next(z_.read(n).decode("utf-8-sig") for n in z_.namelist() if n.endswith("_devices.csv"))

    def listed(self, s, **where):
        """[(devices a listed code says, devices its own search finds)]."""
        return [(p["devices"], self.find(p["code"], **where)[0]["devices"]) for p in s["across"]["patterns"]]


both8, http4, only3 = many[:8], many[8:12], many[12:15]
S = Searches({D20: svc(both8 + http4 + only3, "scan_ssh") + svc(http4, "scan_http")}, {D20: sink(both8 + http4[:3])})
s_, csv_ = S.find()
ok("the tile is the tally's number: 8 in SSH and a sinkhole report, 3 in SSH, HTTP and a sinkhole report, 1 in SSH and HTTP",
   s_["across"]["multi"] == S.sv.for_hosts(set(both8 + http4 + only3))["multi_hosts"] == 12, s_["across"])
ok("... every code it lists finds its own number of devices", sorted(S.listed(s_)) == [(1, 1), (3, 3), (8, 8)], S.listed(s_))
ok("... the devices file and the report name the sinkhole report too", sum("Sinkhole HTTP" in r for r in csv_.splitlines()) == 11 and "None of these devices was seen" not in S.said[0]
   and "Sinkhole HTTP" in S.said[0] and "not in memory for both platforms" not in S.said[0], S.said[0])
S = Searches({D19: svc(many[:3], "scan_ssh", day=D19), D20: svc(many[1:3], "scan_ssh")}, {D19: sink([many[2]], day=D19), D20: sink(many[:2])})
s_, csv_ = S.find(where="memory")
ok("two days: a sinkhole call of the 20th is not counted for a device seen in SSH on the 19th alone; one of each day is, for a device seen on it",
   s_["devices"] == 3 and s_["across"]["multi"] == 2 and ["Sinkhole HTTP" in r for r in csv_.splitlines() if f'"{many[0]}"' in r] == [False], (s_["across"], csv_))
ok("... and the code it lists finds those 2", S.listed(s_, where="memory") == [(2, 2)], S.listed(s_, where="memory"))
LOOKED = "the network communications reports looked at are those of the days that were in memory"
S = Searches({D20: svc(only3, "scan_ssh")}, {D20: sink(both8)}, {D10: svc(both8, "scan_ssh", day=D10) + sink(both8[:6], day=D10)})
span_ = {"from": "2026-12-10", "to": "2026-12-10"}
s_, _ = S.find(**span_)
ok("a day no longer in memory: that day's own network communications reports are read, 6 of the 8 devices called then, and the code it lists finds those 6",
   S.listed(s_, **span_) == [(6, 6)] and LOOKED not in S.said[0], (s_["across"], S.said[0]))
S = Searches({D20: svc(only3, "scan_ssh")}, {D19: sink(only3, day=D19)})
s_, _ = S.find()
ok("the report day, whose network communications are not in memory: the calls of the other day are counted as the tally does, and the report says so",
   s_["across"]["multi"] == S.sv.for_hosts(set(only3))["multi_hosts"] == 3 and LOOKED in S.said[0], (s_["across"], S.said[0]))
for what_, day_, looked in (("the 19th only: none of the devices called then", D19, False), ("NEGATIVE: that very day, none of the devices called", D20, True)):
    S = Searches({D20: svc(only3, "scan_ssh")}, {day_: sink(both8, day=day_)})
    s_, _ = S.find()
    ok(f"the report day, services of the 20th, network communications of {what_}: the report says {'that there was none' if looked else 'which days were looked at, never that there was none'}",
       s_["across"]["multi"] == 0 and ("None of these devices was seen in another report" in S.said[0]) == looked and (LOOKED in S.said[0]) != looked, S.said[0])
    ok(f"... and the page is told {'that every day was looked at' if looked else 'that a day was not looked at'}", s_["across"].get("elsewhere") is not looked, s_["across"])
ON20 = {"from": "2026-12-20", "to": "2026-12-20"}
S = Searches({D20: svc(only3, "scan_ssh")}, {D19: sink(only3, day=D19)}, {D20: sink(only3[:2])})
s_, _ = S.find(**ON20)
ok("a services day chosen by its date, whose network communications are not in memory: that day's are read from the database, 2 devices, and the other day's 3 are not counted",
   s_["across"]["multi"] == 2 and LOOKED not in S.said[0], (s_["across"], S.said[0]))
for what_, comms_, stored_ in (("in the database only; the day before, in memory, all three called", {D19: sink(only3, day=D19)}, {D20: sink(both8)}), ("in memory", {D20: sink(both8)}, None)):
    S = Searches({D20: svc(only3, "scan_ssh")}, comms_, stored_)
    s_, _ = S.find(**ON20)
    ok(f"none of the devices called on the 20th, chosen by its date, its network communications {what_}: the report says that there was none, and not that a day was not looked at",
       s_["across"]["multi"] == 0 and "None of these devices was seen in another report" in S.said[0] and LOOKED not in S.said[0], S.said[0])
    ok("... and the page is told that every day was looked at", s_["across"].get("elsewhere") is False, s_["across"])

D18 = D20 - timedelta(days=2)
one_, two_, _three = only3
CALLS, ISSUES = [("scan_ssh", []), (SI.SINK, ["Infection: examplebot"])], [("scan_ssh", []), (SI.ISSUE, [f"Issue: {ISS}"])]
S = Searches({D18: svc([one_], "scan_ssh", day=D18) + svc([two_], "scan_http", day=D18), D19: svc([one_, two_], "scan_ssh", day=D19), D20: svc(only3, "scan_ssh")},
             {D19: sink([one_], day=D19), D20: sink(only3)})
S.book.record("services", "scan_ssh", None, [CALLS])
pdf_ = []
combo_pdf.build = lambda data, meta: pdf_.append(data) or b"%PDF-made-up"
s_, csv_ = S.find(SI.cross_code("services", "scan_ssh", CALLS))
notes_ = {d["ip"]: d["earlier"] for d in pdf_[0]["devices"]}
ok("Other days in the PDF: the 18th, whose network communications are not in memory, is not said to be the same or changed", s_["devices"] == 3 == len(notes_)
   and not any("2026-12-18" in n for n in notes_.values()), notes_)
ok("... the 19th still is, for the device that called that day and for the one that did not", notes_[one_] == "2026-12-19: carried this same combination"
   and notes_[two_] == "2026-12-19: changed: in Accessible SSH; not in the network communications reports", notes_)
line_ = {h: next(r for r in csv_.splitlines() if f'"{h}"' in r) for h in only3}
ok("... and the devices file says the same", "2026-12-18" not in csv_ and all(notes_[h] in line_[h] for h in only3), line_)
S = Searches({D18: svc(only3, "scan_ssh", issues=[ISS], day=D18), D20: svc(only3, "scan_ssh", issues=[ISS])}, {D20: sink(only3)})
S.book.record("services", "scan_ssh", None, [CALLS, ISSUES])
S.find(SI.cross_code("services", "scan_ssh", CALLS))
ok("no other day has both: the report says so, and not that the devices did not carry it on the 18th",
   "or anything in its reports, on another day in memory for both platforms." in S.said[-1] and "2026-12-18" not in S.said[-1], S.said[-1])
s_, csv_ = S.find(SI.cross_code("services", "scan_ssh", ISSUES))
ok("NEGATIVE: an issue's code does not ask for calls: its 18th is said as before", s_["devices"] == 3 and csv_.count("2026-12-18: carried this same combination") == 3, csv_)
HONEY = "event4_honeypot_brute_force"
LABELS[HONEY] = "Honeypot Brute Force"                   # from here on: the rows above count every report of LABELS
S = Searches({D20: svc(only3, "scan_ssh")}, {D19: sink(only3, "ssh-brute-force", HONEY, day=D19)})
s_, csv_ = S.find()
ok("devices in a honeypot report, on another day: the report names it and never says sinkhole, nor does the devices file", "Honeypot Brute Force" in S.said[0]
   and LOOKED in S.said[0] and "sinkhole" not in (S.said[0] + csv_).lower(), S.said[0])
S = Searches({D20: svc(only3, "scan_ssh")}, {D19: []}, {D20: sink(only3, "ssh-brute-force", HONEY)})
s_, csv_ = S.find(**ON20)
ok("... and on the day chosen by its date", "Honeypot Brute Force" in S.said[0] and "sinkhole" not in (S.said[0] + csv_).lower(), S.said[0])
S = Searches({D19: svc(only3[:2], "scan_ssh", day=D19), D20: svc(only3, "scan_ssh")},
             {D19: sink(only3[:1], "other-name", HONEY, day=D19), D20: sink(only3, "ssh-brute-force", HONEY)})
code_, got_ = S.sv.sink_code("scan_ssh", "ssh-brute-force"), []
S.book.put(code_, {"code": code_, "kind": "x", "section": "services", "name": "scan_ssh", "parts": [("scan_ssh", []), (SI.SINK, ["Infection: ssh-brute-force"])]})
combo_pdf.build = lambda data, meta: got_.append({k: v for k, v in data.items() if k != "ref_reports"}) or b"%PDF-made-up"
first_ = S.http.post("/api/combos/search", json={"code": code_}).get_json()
ended_ = S.ended(first_["id"])
ok("the search of a honeypot's name is done", ended_["state"] == "done", ended_)
s_, csv_ = S.find(code_)
ok("the code of a honeypot's name: its words, its parts, the PDF, the other days and the devices file say network communications", s_["devices"] == 3
   and first_["entry"]["text"] == "Accessible SSH: hosts also in the network communications reports as ssh-brute-force"
   and [[p[0] for p in x] for x in (first_["entry"]["parts"], got_[-1]["parts"])] == [["scan_ssh", "Network communications"], ["Accessible SSH", "Network communications"]]
   and "in the network communications reports as other-name" in csv_ and "not in the network communications reports" in csv_
   and "sinkhole" not in (json.dumps([first_, got_, s_], default=str) + csv_).lower(), (first_, got_[-1:], csv_))
z_ = S.sv.for_hosts(set(only3))
said_ = " ".join(CB.enrich_points(z_)) + str(CB.enrich_rows(z_)) + CB.enrich_points({"sources": [{"kind": "Sinkhole reports", "reports": [{"title": "Honeypot Brute Force", "hosts": 3}]}]})[0]
ok("... and so do the analysis across every category, its file, and the points of a finding sent before the groups were kept", "sinkhole" not in said_.lower()
   and "3 of them are also in the network communications reports as ssh-brute-force (3)" in said_ and "infection (network communications)" in said_
   and "Seen in 1 network communications report: Honeypot Brute Force (3)." in said_, said_)

# the places that said "sinkhole" of devices a honeypot's report can hold too: their words, without comments and docstrings
OLD_WORDS = re.compile(r"call(?:s|ing)?(?: a| botnet| other)* sinkholes?\b|sinkhole call\b|other infection's sinkhole|the sinkhole reports\b|sinkholes they call|several sinkholes|sinkholes per report", re.I)


def words_of(name):
    """What a file can show: a script without its comments, a module's strings without its docstrings."""
    if name.endswith(".js"):
        return re.sub(r"(?m)(?:^|\s)//.*$", "", re.sub(r"/\*.*?\*/", "", H.page_src(name), flags=re.S))
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh_:
        tree = ast.parse(fh_.read())
    docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    return "\n".join(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs)


SAID_IN = ("acode.js", "combos-enrich.js", "intel.js", "intelligence.js", "kb-services.js", "management.js", "review.js", "combos.py", "advisory.py", "executive_pdf.py",
           "index_refresh.py", "report_downloads.py")
back_ = {n: OLD_WORDS.findall(words_of(n)) for n in SAID_IN}
ok("no page, PDF, file or advisory says sinkhole again where a honeypot's devices are counted too", not any(back_.values()), {k: v for k, v in back_.items() if v})
ok("NEGATIVE: the old words are found, and a sentence about a sinkhole itself is not", all(OLD_WORDS.search(s) for s in ("3 devices calling botnet sinkholes", "no sinkhole call",
   "None of these devices calls a botnet sinkhole", "call no other infection's sinkhole", "the infections they call sinkholes as", "In the sinkhole reports"))
   and not any(OLD_WORDS.search(s) for s in ("C2 / sinkhole domains", "expose CWMP and call the same sinkhole", "Botnet sinkholes")))
if H.NODE:
    d = drawn(TJ + r"""const b = window.LGTally.byReport(JSON.parse(process.argv[1]), 3, { list: () => document.createElement("div"), more: "m",
  put: (w, x) => { const p = document.createElement("p"); p.textContent = `${x.label} | ${x.what}`; w.append(p); } });
console.log(JSON.stringify({ rows: b.querySelectorAll("p").map((p) => p.textContent) }));""", z_["sources"])
    ok("By report: the group's stored name is shown as network communications reports", z_["sources"][0]["kind"] == "Sinkhole reports"
       and d.get("rows", [])[1:2] == ["Network communications reports 1 | Honeypot Brute Force: 3 of 3"], d)

print("18b. The search of a code for one set of reports: the report day, a day in memory, and a day that is not")


def asked(s, code, **where):
    """The finished search, as its page reads it: done or failed."""
    return s.ask(code, **where)


def set_code(s, who, orgs=(), reports=("scan_http", "scan_ssh")):
    of_, made_ = SI.set_codes(who, orgs, True)
    code = of_(reports, 1)["code"]
    SI.record_sets(s.book.record, made_)
    return code


def telling(s):
    """The search object, its report's parts, title line and sentences kept (Searches keeps the sentences)."""
    combo_pdf.build = lambda data, meta: s.said.append(json.dumps([data["parts"], meta["selection"], data["findings"]])) or b"%PDF-made-up"
    return s


in_both = lambda hosts, day=D20: svc(hosts, "scan_ssh", day=day) + svc(hosts, "scan_http", day=day)  # noqa: E731
S = telling(Searches({D19: in_both(only3, D19), D20: in_both(both8 + http4)}, {D20: sink(http4)}, {D10: in_both(only3, D10)}))
SETC = set_code(S, [SI.EVERY])
n_, csv_ = S.find(SETC)
ok("the report day: 8 devices, not the 4 that are in a network communications report too", n_["devices"] == 8 and not any(f'"{h}"' in csv_ for h in http4), n_)
ok("... the report says what the code stands for", "devices in exactly these reports" in S.said[0] and "In exactly these reports means" in S.said[0], S.said[0])
n_, _csv = S.find(SETC, **{"from": "2026-12-20", "to": "2026-12-20"})
ok("that day chosen by its date: the same 8", n_["devices"] == 8, n_)
n_, csv_ = S.find(SETC, **{"from": "2026-12-10", "to": "2026-12-10"})
ok("a day that is not in memory: every report of it is read, and its 3 devices are found", n_["devices"] == 3 and all(f'"{h}"' in csv_ for h in only3), n_)
n_, _csv = S.find(SETC, **{"from": "2026-12-19", "to": "2026-12-20"})
ok("a day in memory for one platform only, among the days chosen: its other platform is read, 3 and 8 devices", n_["devices"] == 11, n_)
ok("NEGATIVE: every day chosen was searched: nothing is said of a day left out", n_["not_searched"] == "" and "Not searched" not in S.said[-1] and "days_not_searched" not in _csv, n_)
n_, csv_ = S.find(SETC, where="memory")
ok("the days in memory: both days, none left out", n_["devices"] == 11 and n_["not_searched"] == "", S.last)
r_ = asked(S, "LG-C-000055A1", **{"from": "2026-12-10", "to": "2026-12-10"})
ok("NEGATIVE: any other code is still searched on that day", r_["state"] == "done", r_)
S = Searches({D20: in_both(both8) + svc(http4, "scan_ssl")}, {D20: sink(only3) + sink(only3, source="event4_sinkhole_dns")})
n_, csv_ = S.find(set_code(S, ["Infection: examplebot"], reports=("Sinkhole DNS", "Sinkhole HTTP")))
ok("a set of network communications reports only: its 3 devices, though no services report has them", n_["devices"] == 3 and all(f'"{h}"' in csv_ for h in only3), (n_, csv_[:300]))

ITEMS_ = ["inf:examplebot", "inf:otherbot"]
S = telling(Searches({D20: in_both(both8) + [dict(e, asn="64501") for e in in_both(http4)]}, {D20: []}))
kept_hooks = dict(CP.HOOKS)
CP.HOOKS.update(days=lambda: [], base=lambda code, orgs: {"code": code, "day": "2026-12-20", "items": ITEMS_, "orgs": list(orgs),
                                                          "hosts": set(both8[:5]) | (set() if orgs else set(http4))})
try:
    ONE_, ALL_ = (set_code(S, [SI.PATTERN + "LG-O-0000AAAA", *ITEMS_], orgs) for orgs in (["64500"], []))
    n_, _csv = S.find(ONE_)
    ok("a pattern's set in one organisation: its 5 devices, and its words say that it is one organisation's, by AS number",
       n_["devices"] == 5 and f'["{SI.ORGS}", ["AS64500"]]' in S.said[0] and "of the Organisational pattern of infections examplebot, otherbot, in one organisation only: AS64500"
       in CB.describe(S.book.get(ONE_)), (n_, S.said[0], CB.describe(S.book.get(ONE_))))
    S.said.clear()
    r_ = S.http.get(f"/api/combos/search/{S.last['id']}/download?network=Example%20Net%2064500")
    ok("... the report written for that organisation does not say it", r_.status_code == 200 and S.said and SI.ORGS not in S.said[-1] and "organisation only" not in S.said[-1], S.said)
    ok("... words every role reads say one organisation, without its number", "in one organisation only" in S.book.describe(ONE_) and "64500" not in S.book.describe(ONE_), S.book.describe(ONE_))
    n_, _csv = S.find(ALL_)
    ok("NEGATIVE: the same pattern in every organisation is another code, with its own 9 devices", ONE_ != ALL_ and n_["devices"] == 9 and "organisation only" not in S.book.describe(ALL_), n_)
    CP.HOOKS["base"] = lambda code, orgs: None
    r_ = asked(S, ONE_)
    ok("a pattern no kept day has: refused, never 0 devices", r_["state"] == "failed" and r_["error"].startswith(CB.SET_DAYS), r_)
    # a pattern's own kept days say who carried it: the 20th and the stored 10th have one, the 19th none
    KNOWN_ = ["inf:examplebot", "rep:scan_ssh"]
    S = telling(Searches({D19: in_both(both8, D19), D20: in_both(both8 + http4)}, {D19: [], D20: []}, {D10: in_both(only3 + http4, D10)}))
    CP.HOOKS["days"] = lambda: [{"day": d_, "items_of": {h: KNOWN_ for h in hs_}} for d_, hs_ in (("2026-12-20", both8), ("2026-12-10", only3))]
    KEPT_ = set_code(S, [SI.PATTERN + "LG-KP-0A0B0C0D0E", *KNOWN_])
    n_, csv_ = S.find(KEPT_, where="memory")
    rows_ = list(csv.DictReader(io.StringIO(csv_)))
    ok("a pattern's set, the days in memory: the day that can be answered, and the log names the other", n_["devices"] == 8
       and any(x_.startswith("2026-12-19: not searched") for x_ in S.last["log"]), S.last)
    ok("... and so do the page, the report and the devices file", n_["not_searched"] == CB.NOT_SEARCHED.format("2026-12-19") and n_["not_searched"] in S.said[-1]
       and len(rows_) == 8 and {r_["days_not_searched"] for r_ in rows_} == {"2026-12-19"}, (n_["not_searched"], S.said[-1], csv_[:300]))
    r_ = asked(S, KEPT_, **{"from": "2026-12-19", "to": "2026-12-20"})
    ok("... that day among the days chosen: refused with the reason, never 0", r_["state"] == "failed" and not r_["summary"] and CB.SET_DAYS in r_["error"] and "2026-12-19" in r_["error"], r_)
    n_, csv_ = S.find(KEPT_, **{"from": "2026-12-10", "to": "2026-12-10"})
    ok("... a stored day that has one: its 3 devices, not the 4 in the same reports without the pattern", n_["devices"] == 3 and not any(f'"{h}"' in csv_ for h in http4), n_)
    r_ = asked(S, KEPT_, **{"from": "2026-12-11", "to": "2026-12-11"})
    ok("... a stored day without one: refused with the reason, never 0", r_["state"] == "failed" and CB.SET_DAYS in r_["error"] and "2026-12-11" in r_["error"], r_)
finally:
    CP.HOOKS.update(kept_hooks)

print("19. One network's part of a search: the devices without a network, and a network none of the devices is on")
S = Searches({D20: svc(both8, "scan_ssh") + [dict(e, asn="") for e in svc(only3, "scan_ssh")]}, {D20: sink(both8)})
S.find()
said_ = [n["label"] for n in S.last["summary"]["networks_all"]]
get = lambda what, net: S.http.get(f"/api/combos/search/{S.last['id']}/{what}?network={net.replace(' ', '%20')}")  # noqa: E731
r_ = get("summary", "Unknown network")
ok("the list offers Unknown network, and choosing it finds its 3 devices", "Unknown network" in said_ and r_.status_code == 200 and r_.get_json()["summary"]["devices"] == 3, r_.get_data()[:200])
zips_, real_ = [], zipfile.ZipFile
zipfile.ZipFile = lambda *a, **k: zips_.append(a) or real_(*a, **k)
try:
    again_ = get("summary", "Unknown network")
finally:
    zipfile.ZipFile = real_
ok("... the page's figures for one network write no files, and are the same", not zips_ and again_.get_json() == r_.get_json(), len(zips_))
r_ = get("download", "Unknown network")
ok("... and its report holds them", r_.status_code == 200 and all(h in next(z_.read(n).decode() for z_ in [zipfile.ZipFile(io.BytesIO(r_.get_data()))] for n in z_.namelist()
   if n.endswith("_devices.csv")) for h in only3))
r_ = get("download", "Example Net 64999")
ok("a network none of its devices is on: no empty report, the same words as on the page", r_.status_code == 404 and r_.get_json()["error"] == "No device of this search is on Example Net 64999."
   == get("summary", "Example Net 64999").get_json()["error"], r_.status_code)

print("20. A code across reports on a day that is no longer in memory: the devices it finds are those it finds while the day is in memory")


class Stored(Searches):
    """Searches whose database answers as intel_match_api._combo_fetch does: the records of the collections asked for, no
    other. known: the reports each name is in on the days in memory, {(section, name): [report, ...]} (intel's index)."""

    def __init__(self, svc_days, comms_days, stored=None, known=None):
        super().__init__(svc_days, comms_days)
        by = {name: dict.fromkeys(reports, {}) for name, reports in (known or {}).items()}
        self.ctx.update(intel=types.SimpleNamespace(index=lambda scope=None: {"by": by, "xcombos": {}}), fetch=lambda section, cols, day: [
            e for e in (stored or {}).get(day, []) if (e.get("source") if section == "infections" else e.get("report")) in cols])


LABELS.update(TITLES)                                    # from here on: the services collections too, as an installation names them
exact3, further2, sinks1 = [ip(n) for n in (201, 202, 203)], [ip(n) for n in (204, 205)], [ip(206)]
STORED_ON = {"from": "2026-12-10", "to": "2026-12-10"}
TWO = [("scan_http", []), ("scan_ssh", [])]
HTTP_, DNS_, POT_ = "event4_sinkhole_http", "event4_sinkhole_dns", HONEY


def in_two(hosts, **k):
    return svc(hosts, "scan_ssh", day=D10, **k) + svc(hosts, "scan_http", day=D10, **k)


def called(hosts):
    return sink(hosts, source=HTTP_, day=D10) + sink(hosts, source=DNS_, day=D10)


def each_way(section, name, report, parts, svc_rows, comms_rows, known=None, later=(), calls=()):
    """The same day in memory, then in the database only: (the search object, its summary, {device: its row of the devices file}).
    report: the code of this one report with these values; None: a code across reports with these parts. later, calls: the
    services and the network communications of the 20th, a day in memory both times."""
    code = I.combo_code(section, name, report, parts) if report else I.cross_code(section, name, parts)
    svc_rows, comms_rows = svc_rows + svc(only3, "scan_ssl", day=D10), comms_rows + sink(only3, "otherbot", day=D10)
    svc20, comms20 = svc(only3, "scan_ssl") + list(later), sink(only3, "otherbot") + list(calls)
    for days in (({D10: svc_rows, D20: svc20}, {D10: comms_rows, D20: comms20}), ({D20: svc20}, {D20: comms20}, {D10: svc_rows + comms_rows})):
        s = Stored(*days, known=known)                   # one after the other: the last one made gets the reports (Searches)
        s.book.record(section, name, report, [parts])
        n, file_ = s.find(code, **STORED_ON)
        yield s, n, {r["ip"]: r for r in csv.DictReader(io.StringIO(file_))}


def both_ways(section, name, parts, svc_rows, comms_rows, known=None, later=(), report=None):
    """each_way(), as [(devices found, those in the devices file, the report's words)]."""
    return [(n["devices"], set(file_), s.said[0]) for s, n, file_ in each_way(section, name, report, parts, svc_rows, comms_rows, known, later)]


def same_answer(label, ways, want):
    (n_mem, csv_mem, pdf_mem), (n_db, csv_db, pdf_db) = ways
    line = f"{len(want)} devices carried exactly this combination"
    ok(f"{label}: in memory the search finds its {len(want)}", n_mem == len(want) and csv_mem == set(want) and line in pdf_mem, (n_mem, csv_mem, pdf_mem[:200]))
    ok(f"{label}: from the database it finds the same {len(want)}", n_db == len(want), n_db)
    ok(f"{label}: ... and so says its devices file (CSV)", csv_db == set(want), csv_db)
    ok(f"{label}: ... and its report (PDF)", line in pdf_db, pdf_db[:300])


same_answer("a services code, two devices also in a further services report",
            both_ways("services", "scan_http", TWO, in_two(exact3 + further2) + svc(further2, "scan_ssl", day=D10), []), exact3)
ways_ = both_ways("services", "scan_http", TWO, in_two(exact3 + sinks1), sink(sinks1, day=D10))
same_answer("a services code, a device also in a network communications report", ways_, exact3)
ok("... and the report does not say that another day's were looked at", LOOKED not in ways_[1][2], ways_[1])
CARRY = [("scan_ssh", []), (SI.ISSUE, [f"Issue: {ISS}"])]
same_answer("a services code of an issue, two other devices carry it on a day in memory only", both_ways("services", "scan_ssh", CARRY,
            svc(exact3, "scan_ssh", issues=[ISS], day=D10) + svc(further2, "scan_ssh", day=D10), [], later=svc(further2, "scan_ssh", issues=[ISS])), exact3)
bot3 = {("infections", "examplebot"): [LABELS[c_] for c_ in (HTTP_, DNS_, POT_)]}
bot2 = {("infections", "examplebot"): [LABELS[c_] for c_ in (HTTP_, DNS_)]}
SINK2 = [(LABELS[DNS_], []), (LABELS[HTTP_], [])]
rows_ = called(exact3 + further2) + sink(further2, source=POT_, day=D10)
same_answer("an infection's code, the further report known for the name on the days in memory", both_ways("infections", "examplebot", SINK2, [], rows_, bot3), exact3)
same_answer("an infection's code, the further report not in memory for the name", both_ways("infections", "examplebot", SINK2, [], rows_, bot2), exact3)
iss3 = {("issues", ISS): [TITLES[r_] for r_ in ("scan_ssh", "scan_http", "scan_ssl")]}
iss2 = {("issues", ISS): [TITLES[r_] for r_ in ("scan_ssh", "scan_http")]}
ISS2 = [(TITLES["scan_http"], []), (TITLES["scan_ssh"], [])]
rows_ = in_two(exact3 + further2, issues=[ISS]) + svc(further2, "scan_ssl", issues=[ISS], day=D10)
same_answer("an issue's code, the further report known for the name on the days in memory", both_ways("issues", ISS, ISS2, rows_, [], iss3), exact3)
same_answer("an issue's code, the further report not in memory for the name", both_ways("issues", ISS, ISS2, rows_, [], iss2), exact3)
same_answer("NEGATIVE: an issue's code goes by the issue's own reports: a device in a network communications report too is found",
            both_ways("issues", ISS, ISS2, in_two(exact3 + sinks1, issues=[ISS]), sink(sinks1, day=D10), iss2), exact3 + sinks1)

print("21. The same for what a search says beside its devices: values, other reports, and the report day's own calls")
EXAMPLE = "Product: ExampleServer"
six = further2 + sinks1 + [ip(n) for n in (207, 208, 209)]
with_product = svc(six, "scan_http", product="ExampleServer", day=D10)
same_answer("a value 6 devices carry that day, on no device of the days in memory (too few)",
            both_ways("services", "scan_http", (EXAMPLE,), with_product, [], report="scan_http"), six)
same_answer("no value: 3 devices, and not the 6 that carry one that day (too many)",
            both_ways("services", "scan_http", (), with_product + svc(exact3, "scan_http", day=D10), [], report="scan_http"), exact3)
same_answer("NEGATIVE: a value that 6 devices carry on the days in memory too",
            both_ways("services", "scan_http", (EXAMPLE,), with_product, [], report="scan_http", later=svc(six, "scan_http", product="ExampleServer")), six)

NONE_SEEN = "None of these devices was seen in another report"
for what_, args_, known_, also_ in (
        ("a services report's code", ("services", "scan_ssh", "scan_ssh", (), in_two(exact3), sink(exact3, day=D10)), None, {"scan_http", LABELS[HTTP_]}),
        ("an infection's code, the further report not in memory for the name", ("infections", "examplebot", LABELS[HTTP_], (), [], called(exact3)), {}, {LABELS[DNS_]})):
    for where_, (s, n_, file_) in zip(("in memory", "from the database"), each_way(*args_, known=known_)):
        ok(f"{what_}, {where_}: 3 devices, each in two or more reports", n_["devices"] == n_["across"]["multi"] == 3, n_["across"])
        ok(f"{what_}, {where_}: the devices file names the other reports of each", {h: set(filter(None, r["also_seen_in"].split(", "))) for h, r in file_.items()}
           == dict.fromkeys(exact3, also_), {h: r["also_seen_in"] for h, r in file_.items()})
        ok(f"{what_}, {where_}: the report does not say that none was seen in another", NONE_SEEN not in s.said[0], s.said[0])
for where_, (s, n_, _file) in zip(("in memory", "from the database"), each_way("services", "scan_ssh", "scan_ssh", (), in_two(exact3), sink(exact3, day=D10), calls=sink(exact3))):
    ok(f"the new code across reports made from it, {where_}: it holds all three reports of that day",
       [{q["report"] for q in p_["parts"]} for p_ in n_["across"]["patterns"]] == [{"scan_ssh", "scan_http", LABELS[HTTP_]}], n_["across"]["patterns"])

for where_, comms_, stored_ in (("in memory", {D19: sink(further2, day=D19), D20: sink(exact3)}, None),
                                ("not loaded, the services' is", {D19: sink(further2, day=D19)}, {D20: sink(exact3)})):
    s = Stored({D20: svc(exact3 + further2, "scan_ssh")}, comms_, stored_)
    s.book.record("services", "scan_ssh", None, [CALLS])
    _n, file_ = s.find(I.cross_code("services", "scan_ssh", CALLS), **ON20)
    ok(f"the report day's network communications {where_}, that day chosen by its date: the devices that called that day, not those of the day before",
       {h for h in exact3 + further2 if f'"{h}"' in file_} == set(exact3), file_)
s = Stored({D20: svc(exact3 + further2, "scan_ssh")}, {D19: sink(further2, day=D19)}, {D20: sink(exact3)})
s.book.record("services", "scan_ssh", None, [CALLS])
n_, _file = s.find(I.cross_code("services", "scan_ssh", CALLS))
ok("... the default search of it, from memory: the 2 devices of the day before, and it says that the calls are those of the days in memory",
   n_["devices"] == 2 and n_["across"]["elsewhere"] is True and LOOKED in s.said[-1], (n_, s.said[-1:]))

print("22. A day counted while its reports are read: the same numbers as a day in memory, only the possible devices' figures kept, the day let go")
REPORTS_ = ("scan_ssh", "scan_http", "scan_ssl", "scan_vuln_http")
day_rows = (in_two(exact3, product="RareServer") + in_two(further2, issues=[ISS, "CVE-2026-0001"]) + svc(further2, "scan_ssl", day=D10) + svc(six, "scan_http", product="ExampleServer", day=D10)
            + svc(six[:3], "scan_vuln_http", issues=[ISS], day=D10) + svc(sinks1, "scan_ssh", day=D10))
day_calls = called(exact3[:1] + [ip(211)]) + sink(sinks1 + six[3:], day=D10)
for n_, e_ in enumerate(day_rows):
    e_.update(port=80 + n_ % 3, protocol="tcp", severity=("high", "low")[n_ % 2], tags="example,CVE-2026-0002" if n_ % 4 == 0 else "")
read_ = []


def reading(rows, key, names):
    return [(c_, lambda c_=c_: read_.append(c_) or [e for e in rows if e[key] == c_]) for c_ in names]


def alone(entry, sv_=None):
    """searched_day() of the 10th: (the matcher, the devices found, the reports read)."""
    read_.clear()
    m_, found_ = (sv_ or services([], [])).searched_day(entry, "2026-12-10", reading(day_calls, "source", (HTTP_, DNS_, POT_)), reading(day_rows, "report", REPORTS_))
    return m_, {e["ip"] for e in found_}, list(read_)


memory_ = services(day_rows, day_calls, sday=D10, cday=D10)
whole = memory_.index("2026-12-10")
some = set(exact3 + six[:4])
part_ = SI.Count(memory_.ctx, some)
part_.services(day_rows)
part_.calls(day_calls)
part_ = part_.data(["2026-12-10"], ["2026-12-10"])
ok("counted for some devices only: every figure of theirs is the whole count's", SI.of_devices(part_, some) == SI.of_devices(whole, some))
ok("... the values and their networks are counted over every device", part_["vals"] == whole["vals"] and part_["showable"] == whole["showable"] and part_["wide"] == whole["wide"]
   and ("Product", "ExampleServer") in part_["showable"]["scan_http"])
ok("... and no other device's figures are kept", set(part_["host_reports"]) == some and not set(part_["host_items"]) - some, set(part_["host_reports"]) - some)
cards = lambda data_: {k: v for k, v in memory_.for_hosts(some, with_hosts=True, data=data_).items() if k != "stores"}  # noqa: E731
ok("... so what is said of them across reports is the same", cards(SI.of_devices(part_, some)) == cards(whole))

entry_ = lambda report, value: dict({"section": "services", "name": "scan_http"}, **({"kind": "r", "report": report, "items": value} if report else {"kind": "x", "parts": value}))  # noqa: E731
FORMS = (("one report, a value", entry_("scan_http", [EXAMPLE]), 6), ("one report, no shared value", entry_("scan_http", []), 5), ("two reports", entry_(None, TWO), 2),
         ("two services and two sinkhole reports", entry_(None, [*((r, ["Infection: examplebot"]) for r, _ in SINK2), *TWO]), 1), ("two reports with a value few devices carry", entry_(None, [(r, ["Product: RareServer"]) for r, _ in TWO]), 2),
         ("an infection's devices", entry_(None, [("scan_ssh", []), (SI.SINK, ["Infection: examplebot"])]), 2), ("an issue's devices", entry_(None, CARRY), 2),
         ("a set of two reports", entry_(None, [*TWO, (SI.MARK, [SI.EVERY])]), 2), ("a set with a network communications report", entry_(None, [*TWO, ("scan_vuln_http", []), (LABELS[HTTP_], []), (SI.MARK, [SI.EVERY])]), 1),
         ("an infection's devices in a set", entry_(None, [("scan_http", []), (LABELS[HTTP_], []), (SI.MARK, ["Infection: examplebot"])]), 3),
         ("an issue's devices in a set", entry_(None, [*TWO, ("scan_ssl", []), ("scan_vuln_http", []), (SI.MARK, [f"Issue: {ISS}"])]), 2),
         ("a set of network communications reports only", entry_(None, [*SINK2, (SI.MARK, [SI.EVERY])]), 1),
         ("nothing", entry_("scan_http", ["Product: NoServer"]), 0))
for what_, e_, n_ in FORMS:
    in_memory = {x["ip"] for x in memory_.matcher(e_, "2026-12-10").match(day_rows)}
    m_, got_, order_ = alone(e_)
    sv_ = services([], [])
    sv_.possible = lambda entry, count, own: {x["ip"] for x in day_rows} | {x["src_ip"] for x in day_calls}        # no shortcut, every device's figures kept
    every_, _got, all_ = alone(e_, sv_)
    ok(f"{what_}: the {n_} devices the day finds in memory", got_ == in_memory and len(got_) == n_, (got_, in_memory))
    ok("... and the same devices and figures without the shortcut", _got == got_ and every_.data == m_.data, (_got, got_))
    own_, calls_ = (order_[:1], order_[1:4]) if e_["kind"] == "r" else (order_[3:4], order_[:3])
    own_ = own_ if SI.own_reports(e_) & set(REPORTS_) else [LABELS[HTTP_]]                # network communications reports only: no services report is its own
    ok("... every report read once: a report's code reads that report first, any other the network communications, then its own" if n_
       else "... no other report is read, the network communications neither, when no device can carry it",
       own_[0] in SI.own_reports(e_) and calls_ == [HTTP_, DNS_, POT_] and sorted(order_) == sorted(all_) if n_ else order_ == ["scan_http"], order_)
    ok("... each of the 7 reports once without the shortcut", len(set(all_)) == len(all_) == 7, all_)
lone_ = [*day_rows, *svc([ip(210)], "scan_ssl", product="LoneServer", day=D10)]
for what_, e_, n_ in (("one device can carry a report's code, and does", {"kind": "r", "name": "scan_vuln_http", "report": "scan_vuln_http", "items": []}, 1),
                      ("one device can carry it, and its value turns out to be none that is shared", {"kind": "r", "name": "scan_ssl", "report": "scan_ssl", "items": ["Product: LoneServer"]}, 0)):
    rows_ = [e for e in lone_ if e["report"] != "scan_vuln_http" or e["ip"] == six[0]]
    read_.clear()
    _m, found_ = services([], []).searched_day(dict(e_, section="services"), "2026-12-10", reading(day_calls, "source", (HTTP_, DNS_, POT_)), reading(rows_, "report", REPORTS_))
    ok(f"{what_}: the day is not ended early, every report is read", len({e["ip"] for e in found_}) == n_ and len(read_) == 7, (found_, read_))
ok("a value of 6 devices is still named when only some of them are looked at; one of 3 devices is not a shared one",
   SI.host_pattern(alone(entry_("scan_http", [EXAMPLE]))[0].data, six[0]) == SI.host_pattern(whole, six[0]) and "Product: RareServer" not in str(SI.host_pattern(whole, exact3[0])))


class Rows(list):
    """A list that can be watched (weakref)."""


watched, seen_alive = [], []
sv_ = services([], [])


def watch(rows, key, names):
    def read(c_):
        seen_alive.append(sum(r() is not None for r in watched))
        out = Rows(e for e in rows if e[key] == c_)
        watched.append(weakref.ref(out))
        return out
    return [(c_, lambda c_=c_: read(c_)) for c_ in names]


m_, found_ = sv_.searched_day(entry_(None, TWO), "2026-12-10", watch(day_calls, "source", (HTTP_, DNS_, POT_)), watch(day_rows, "report", REPORTS_))
ok("no report is still held when the next one is read", len(seen_alive) == 7 and not any(seen_alive), seen_alive)
ok("the day is let go once it is answered: only the figures of the devices found are kept", "patterns_of" not in sv_.cache and set(m_.data["host_reports"]) == {e["ip"] for e in found_} == set(exact3[1:]),
   set(m_.data["host_reports"]))


def broken():
    raise OSError("made up: the database does not answer")


try:
    sv_.searched_day(entry_(None, TWO), "2026-12-10", [], [*reading(day_rows, "report", REPORTS_[:3]), ("scan_vuln_http", broken)])
    ok("a report that cannot be read: the day is not answered", False)
except OSError:
    ok("a report that cannot be read: the day is not answered", True)

ok("a set of network communications reports only: its search does not say that it cannot find them", CB.calls_only(entry_(None, [*SINK2, (SI.MARK, [SI.EVERY])]), LABELS) == ""
   and CB.calls_only(entry_(None, SINK2), LABELS) != "")

print("23. A services code of network communications reports only: it is listed for devices without a services record, so its search says why it finds none")
CALLS_ONLY = "This code names network communications reports only"
# not "examplebot": the code of that name in these two reports is one combos.CHECKS_OWN_CODES never answers
S = Stored({D20: svc(only3, "scan_ssh")}, {D20: sink(both8, "callbot") + sink(both8, "callbot", DNS_)},
           {D10: svc(only3, "scan_ssh", day=D10) + sink(both8, "callbot", HTTP_, D10) + sink(both8, "callbot", DNS_, D10)})
z_ = S.sv.for_hosts(set(both8))
ok("8 devices in two network communications reports and in no services report: one code across reports is listed for them",
   [(x["hosts"], {p["report"] for p in x["parts"]}) for x in z_["cross"]] == [(8, {LABELS[HTTP_], LABELS[DNS_]})], z_["cross"])
one_ = z_["cross"][0]
S.book.record("services", one_["name"], None, [[(p["report"], p["items"]) for p in one_["parts"]]])
S.book.record("services", "scan_ssh", None, [CALLS])
for where_, span_ in (("in memory", {}), ("from the database", STORED_ON)):
    s_, _csv = S.find(one_["code"], **span_)
    ok(f"its search, {where_}: no device, and the search and its report say why", s_["devices"] == 0 and any(CALLS_ONLY in line for line in S.last["log"])
       and CALLS_ONLY in S.said[-1], (s_["devices"], S.last["log"], S.said[-1:]))
r_ = S.ask("LG-X-37CB63D7")
ok("NEGATIVE: a code that is not known here: the check gets the route's own words, and goes on", r_["state"] == "not started" and r_["http"] == 404 and "is not known here" in r_["error"], r_)
s_, _csv = S.find(I.cross_code("services", "scan_ssh", CALLS))
ok("NEGATIVE: a code of a services report whose devices were called for too finds none here either, and that is not said of it",
   s_["devices"] == 0 and not any(CALLS_ONLY in line for line in [*S.last["log"], S.said[-1]]), (s_["devices"], S.last["log"]))

print("24. Several searched days put together (services_intel.fold): each day counted alone, then joined by one rule")
ALPHA, RARE = ("Product", "AlphaServer"), ("Product", "RareServer")
six_, rare3, more3, late1 = [ip(n) for n in range(221, 227)], [ip(n) for n in (227, 228, 229)], [ip(n) for n in (230, 231, 232)], ip(233)
one1 = six_[0]


def day_of_facts(iso, rows, calls_=()):
    """A searched day as fold() takes it, every device of it found."""
    when_ = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)
    for e in rows:
        e.setdefault("port", 80)
        e["protocol"] = "tcp"
    s_ = services(rows, list(calls_), sday=when_, cday=when_)
    who_ = {e["ip"] for e in rows} | {e["src_ip"] for e in calls_}
    return s_.facts(SI.of_devices(s_.index(iso), who_), iso, who_)


def with_(rows, **k):
    return [{**e, **k} for e in rows]


def three_days():
    """AlphaServer: on 6 devices on the 8th, on 3 on the 9th. RareServer: on 3 on the 8th, on 6 on the 9th."""
    return [day_of_facts("2026-12-08", with_(svc(six_, "scan_http", product="AlphaServer", issues=[ISS]), severity="low") + svc([one1], "scan_ssh")
                         + svc(rare3, "scan_http", product="RareServer")),
            day_of_facts("2026-12-09", with_(svc([*six_[:2], late1], "scan_http", product="AlphaServer", issues=[ISS, "CVE-2026-0001"]), severity="high", port=443)
                         + svc([one1], "scan_ssh") + svc([one1], "scan_vuln_http") + svc(rare3 + more3, "scan_http", product="RareServer"), sink([one1])),
            day_of_facts("2026-12-10", with_(svc([one1], "scan_ssl"), port=8443) + svc([six_[1]], "scan_http", product="AlphaServer"))]


def folded(days_):
    out = None
    for d_ in days_:
        out = SI.fold(out, d_)
    return out


days3 = three_days()
f3 = folded(days3)
d3 = f3["data"]
ok("one day alone: the day itself, as it was counted", SI.fold(None, days3[0]) is days3[0])
ok("the days before are not written to: the first day still says what it said", days3 == three_days())
ok("in any order of the days: the same", all(folded(p) == f3 for p in itertools.permutations(three_days())))
ok("1. a value named on one of its days is named on that device", ALPHA in d3["host_items"][six_[1]]["scan_http"] and len(d3["host_items"][six_[1]]["scan_http"]) == 1, d3["host_items"][six_[1]])
ok("... on a day before too", all(d3["host_items"][h]["scan_http"] == {RARE} for h in rare3), [d3["host_items"][h] for h in rare3])
ok("... and not on a device that carried it only on a day it may not be named: a value more, without its name",
   SI.host_pattern(d3, late1) == (("scan_http", ()),) and SI.more_values(d3, late1) == 1, (SI.host_pattern(d3, late1), SI.more_values(d3, late1)))
ok("... nor in anything said of it across every category", "AlphaServer" not in str(memory_.for_hosts({late1}, with_hosts=True, data=d3)))
ok("2. a device's reports, calls, issues and ports are those of every day", d3["host_reports"][one1] == {"scan_http", "scan_ssh", "scan_ssl", "scan_vuln_http"}
   and d3["infected"][one1] == {"examplebot"} and set(d3["host_issues"][one1]) == {ISS, "CVE-2026-0001"} and set(d3["host_ports"][one1]) == {"80/tcp", "443/tcp", "8443/tcp"},
   (d3["host_reports"][one1], d3["host_ports"][one1]))
ok("3. a severity is the highest of the days", d3["host_levels"][one1][ISS] == "high" and d3["host_levels"][six_[2]][ISS] == "low", d3["host_levels"][one1])
http_ = d3["combo_hosts"]["scan_http"]
ok("4. a device's records are added up under the values as they are named on it", http_[(ALPHA,)].get(six_[1]) == 3 and http_[(RARE,)] == {**dict.fromkeys(rare3, 2), **dict.fromkeys(more3, 1)}, http_)
ok("... no record is lost and none counted twice", sum(n for per in http_.values() for n in per.values()) == 6 + 3 + 3 + 6 + 1, http_)
ok("5. what a device's row says is its last day's alone, with that day", (f3["flags"][one1]["day"], f3["flags"][one1]["issues"], f3["flags"][one1]["infections"], f3["flags"][one1]["ports"])
   == ("2026-12-10", [], [], "8443/tcp Accessible SSL") and f3["flags"][six_[2]]["day"] == "2026-12-08", f3["flags"][one1])
ok("6. its reports are compared on the day it was in the most; also seen in: every day's", f3["best"][one1][:2] == (4, "2026-12-09") and set(f3["best"][one1][2]) == {"scan_http", "scan_ssh", "scan_vuln_http", LABELS[HTTP_]}
   and f3["also"][one1] == {"scan_http", "scan_ssh", "scan_ssl", "scan_vuln_http", LABELS[HTTP_]}, (f3["best"][one1], f3["also"][one1]))
ok("... of two days with as many, the later one", f3["best"][rare3[0]][:2] == (1, "2026-12-09"), f3["best"][rare3[0]])
ok("7. the days are listed, the same for both platforms", d3["days"] == d3["comms_days"] == ["2026-12-08", "2026-12-09", "2026-12-10"], (d3["days"], d3["comms_days"]))
together = three_days()
together[1]["data"]["showable"]["scan_http"].add(ALPHA)
ok("NEGATIVE: a value allowed over the days together, not day by day, gives another answer", folded(together) != folded(three_days()) and "AlphaServer" in str(SI.host_pattern(folded(together)["data"], late1)))
one_day = services(day_rows, day_calls, sday=D10, cday=D10)
m10 = one_day.matcher(entry_("scan_http", [EXAMPLE]), "2026-12-10")
per10 = {}
for e in day_rows:
    if e["ip"] in some:
        per10.setdefault(e["ip"], {}).setdefault(m10.report(e), set()).update(CB.marked_items(m10, "services", e))
for e in CB.sink_calls(m10, some, "2026-12-10"):
    per10.setdefault(e["ip"], {}).setdefault(e["report"], set()).update(CB.marked_items(m10, "services", e))
ok("a device's reports and values of a day are the same from its figures as from its records", SI.seen_of(one_day.index("2026-12-10"), some) == per10, SI.seen_of(one_day.index("2026-12-10"), some))

print("25. A search counts its own days, one at a time: what is said of a device, in every place, comes from the days it carried the code")
D11, RANGE_ = D10 + timedelta(days=1), {"from": "2026-12-10", "to": "2026-12-11"}
first_, second_ = exact3[:2]
days_ = {D10: svc([first_, second_], "scan_ssh", issues=[ISS], day=D10) + svc([first_, second_], "scan_http", product="OnlyTwoHaveThis", day=D10) + sink([first_], "callbot", day=D10),
         D11: svc([first_], "scan_ssh", day=D11) + svc([second_], "scan_ssl", issues=["next-day-issue"], day=D11) + sink([second_], "nextdaybot", day=D11)}
everything_ = []


def kept_drawing(s):
    """The search object; everything its PDF is drawn from is kept."""
    everything_.clear()
    combo_pdf.build = lambda data, meta: (s.said.append(" ".join(data["findings"])), everything_.append(json.dumps([data, meta], default=str)))[1:] and b"%PDF-made-up"
    return s


def in_order(n):
    """(the search object, its summary, {device: its row}): the two days from the database (n 0), in memory (n 2)."""
    s = kept_drawing(Stored(*(({D20: svc(only3, "scan_ssl")}, {D20: sink(only3, "nextdaybot")}, days_) if not n else
                              ({d: [e for e in evs if "ip" in e] for d, evs in days_.items()}, {d: [e for e in evs if "src_ip" in e] for d, evs in days_.items()}))))
    n_, file_ = s.find(**RANGE_)
    return s, n_, {r["ip"]: r for r in csv.DictReader(io.StringIO(file_))}


for where_, n in (("from the database", 0), ("in memory", 2)):
    s, n_, file_ = in_order(n)
    a_, b_ = file_.get(first_) or {}, file_.get(second_) or {}
    ok(f"two days, {where_}: a device's row is of its last day with the code, not of a later day without it", (a_.get("days"), a_.get("issues"), a_.get("infections")) == ("2", "", "")
       and (b_.get("days"), b_.get("issues"), b_.get("infections")) == ("1", ISS, ""), file_)
    says_ = CB.FACTS_DAY.format("with this combination")
    ok("... which day that is: said under the table on the page and in the PDF, and a column of the devices file before the code columns", n_.get("facts_day") == says_
       and says_ in everything_[-1] and (a_.get("facts_day"), b_.get("facts_day")) == ("2026-12-11", "2026-12-10") and list(a_)[-3:] == ["facts_day", "combination_code", "cross_report_code"],
       (n_.get("facts_day"), list(a_)[-4:]))
    ok("... also seen in: every day it carried the code", [set(filter(None, (x_.get("also_seen_in") or "").split(", "))) for x_ in (a_, b_)] == [{"scan_http", "Sinkhole HTTP"}, {"scan_http"}], file_)
    ok("... the page counts both of them in two or more reports", n_["devices"] == n_["across"]["multi"] == 2, n_["across"])
    more_ = s.http.post(f"/api/combos/search/{s.last['id']}/enrich", json={}).get_json()
    e_ = more_.get("enrich") or {}
    ok("... across every category: the same days, each device on the days it carried the code", {x["name"]: x["hosts"] for x in (e_.get("issues") or []) + (e_.get("infections") or [])} == {ISS: 2, "callbot": 1}, more_)
    files_ = s.http.get(f"/api/combos/search/{s.last['id']}/download").get_data()
    zip_ = zipfile.ZipFile(io.BytesIO(files_))
    out_ = {"the page": json.dumps(s.last), "the analysis": json.dumps(more_), "the PDF": " ".join(everything_), **{n_: zip_.read(n_).decode("utf-8-sig", "replace") for n_ in zip_.namelist()}}
    ok("... no output holds what the device showed on the day it did not carry the code", len(out_) > 4 and not [k for k, t_ in out_.items() if "nextdaybot" in t_ or "next-day-issue" in t_], sorted(out_))
    ok("... nor the value few devices carry: it is counted, its text is in no output and not in the log", not [k for k, t_ in out_.items() if "OnlyTwoHaveThis" in t_], sorted(out_))
    ok("NEGATIVE: the search did hold that value while it ran", "OnlyTwoHaveThis" in str(s.book.jobs[s.last["id"]]["_state"]["data"]["host_items"]))
    part_ = s.http.get(f"/api/combos/search/{s.last['id']}/summary?network=Example%20Net%2064500").get_json()["summary"]
    ok("... and one network's part of it has the same two devices", part_["devices"] == part_["across"]["multi"] == 2, part_["across"])
    s.book.jobs.clear()
    ok("... with the search gone, nothing of it is held", "OnlyTwoHaveThis" not in str([s.sv.cache.get("patterns_of"), s.sv.days_values]))

answers_ = []
for n in (0, 2):
    s, _n, _f = in_order(n)
    n_, file_ = s.find(**STORED_ON)
    answers_.append((n_, file_))
    ok("one day: neither the sentence nor the column", not [t_ for t_ in (json.dumps(n_), file_, everything_[-1]) if "facts_day" in t_ or "last day with" in t_], n_)
page_ = H.page_src("combos.js")
ok("the page writes the sentence under the table of the busiest devices", page_.find("c.append(sc);") < page_.find('if (s.facts_day) c.append(el("p", "cb-hint", s.facts_day));') < page_.find("againOf().then((x) =>"))
ok("one day: the page's answer and the devices file are the same from the database as in memory", answers_[0] == answers_[1], [k for k in answers_[0][0] if answers_[0][0][k] != answers_[1][0].get(k)])

s = Searches({D19: svc([first_], "scan_ssh", day=D19), D20: svc([second_], "scan_ssh")}, {D19: sink([second_], day=D19), D20: sink([second_])})
fresh_ = s.sv.index
s.sv.index = lambda scope=None, load=True: dict(fresh_("2026-12-19"), hosts={}) if scope == "2026-12-20" else fresh_(scope, load)
n_, _csv = s.find(**{"from": "2026-12-20", "to": "2026-12-20"})
ok("the counts in memory still answer with another day (a refresh is running): the day is counted from its records", n_["devices"] == n_["across"]["multi"] == 1, n_["across"])

read_, lines_ = [], []


def watched_fetch(s, then):
    """The database of the search object, with the log line of the moment kept, and then(section, collection, day) called."""
    real_ = s.ctx["fetch"]

    def fetch(section, cols, day):
        lines_.append(list(s.book.jobs.values())[-1]["log"][-1])
        read_.append((day, tuple(cols)))
        then(day)
        return real_(section, cols, day)
    s.ctx["fetch"] = fetch
    return s


def stop_on(day):
    if day == D11:
        list(s.book.jobs.values())[-1]["cancel"] = True


def fail_on(day):
    if day == D11:
        raise OSError("made up: the database does not answer")


new_ = lambda: Stored({D20: svc(only3, "scan_ssl")}, {D20: sink(only3)}, days_)  # noqa: E731
s = watched_fetch(new_(), lambda day: None)
n_, _csv = s.find(**RANGE_)
total_ = len(s.ctx["collections"]("infections")) + len(s.ctx["collections"]("services"))
ok("the log says how far the day is while it is read, in one line", lines_[:2] == [f"2026-12-10: reading the reports, {k} of {total_}" for k in (1, 2)]
   and not [x for x in s.last["log"] if "reading the reports" in x] and "2026-12-10: 2 records" in s.last["log"], (lines_, s.last["log"]))
ok("... one report at a time, each once", all(len(c) == 1 for _d, c in read_) and len(read_) == len(set(read_)) == 2 * total_, read_)
read_.clear()
s = watched_fetch(new_(), stop_on)
n_, csv_ = s.find(**RANGE_)
ok("Stop between two reports: the day begun is not counted, the days before are", s.last["log"][-1] == "Stopped." and n_["devices"] == 2 and '"2"' not in {r["days"] for r in csv.DictReader(io.StringIO(csv_))}
   and [d for d, _c in read_].count(D11) == 1, (s.last["log"], read_))
s = watched_fetch(new_(), fail_on)
r_ = s.ask("LG-C-000055A1", **RANGE_)
ok("a report that cannot be read: the search stops and names the day, never an answer without it", r_["state"] == "failed" and not r_["summary"] and "2026-12-11 could not be read" in r_["error"], r_)

print("26. The report day is answered from memory: a database that does not answer changes nothing")


def no_database(s):
    """The search object, its database raising on every call; the calls are kept in read_."""
    read_.clear()

    def fetch(section, cols, day):
        read_.append((section, day))
        raise OSError("made up: the database does not answer")
    s.ctx["fetch"] = fetch
    return s


s = no_database(Stored({D20: svc(only3, "scan_ssh")}, {D19: sink(only3[:2], day=D19)}))
n_, file_ = s.find()
rows_ = {r["ip"]: r["also_seen_in"] for r in csv.DictReader(io.StringIO(file_))}
ok("a services code, the two platforms' report days differ: nothing is read, 3 devices, the calls of the 19th beside 2 of them", not read_ and n_["devices"] == 3
   and n_["across"]["multi"] == 2 and rows_ == {only3[0]: "Sinkhole HTTP", only3[1]: "Sinkhole HTTP", only3[2]: ""}, (read_, n_["across"], rows_))
ok("... and the page and the report say that the calls are of another day", n_["across"]["elsewhere"] is True and LOOKED in s.said[0] and NONE_SEEN not in s.said[0], s.said[0])
s = no_database(Stored({D19: svc(only3, "scan_ssh", day=D19)}, {D20: sink(only3, "callbot") + sink(only3[:2], "callbot", DNS_)}))
s.book.record("infections", "callbot", LABELS[HTTP_], [()])
n_, _csv = s.find(I.combo_code("infections", "callbot", LABELS[HTTP_], ()))
ok("an infection's code, the services' report day is the day before: nothing is read, 3 devices, 2 in its other report", not read_ and n_["devices"] == 3 and n_["across"]["multi"] == 2, (read_, n_["across"]))
s = no_database(Stored({D20: svc(only3, "scan_ssh")}, {D19: sink(only3, day=D19)}))
SET_ = set_code(s, [SI.EVERY], reports=("scan_ssh", LABELS[HTTP_]))
n_, _csv = s.find(SET_)
ok("a set's code, by each platform's own report day as its window: nothing is read, 3 devices", not read_ and n_["devices"] == 3, (read_, n_))
s = no_database(Stored({D20: svc(only3, "scan_ssh")}, {D19: sink(only3[:2], day=D19)}))
r_ = s.ask("LG-C-000055A1", **ON20)
ok("NEGATIVE: that day chosen by its date: the database is asked, and the search stops and names the day", read_ and r_["state"] == "failed" and "2026-12-20 could not be read" in r_["error"], (read_, r_))

s = Stored({D20: svc(only3, "scan_ssh")}, {D20: []})


def named_(serial, product):
    """The values that may be named on the 10th, for a copy of the day with this serial whose 5 devices carry this product."""
    day = Day(D10, svc(exact3 + further2, "scan_http", product=product, day=D10))
    day.serial = serial
    return s.sv.day_values("2026-12-10", day)["showable"]


one_, other_ = named_(1, "FirstServer"), named_(2, "OtherServer")
ok("which values may be named on a day: a day loaded again with as many records and other values is counted again", "FirstServer" in str(one_) and "OtherServer" in str(other_), (one_, other_))
held_ = len(s.sv.days_values)
s.sv.cache["key"] = None
named_(2, "OtherServer")
ok("... and after \"count again\"", len(s.sv.days_values) == held_ + 1, len(s.sv.days_values))

print("27. A day that one platform does not have: not loaded yet, or never stored; a device is never said to be in no other report of it")
SSH_, UNTIL20 = "LG-C-000055A1", {"from": "2026-12-19", "to": "2026-12-20"}
LATE_ = "Not searched: 2026-12-20. The network communications reports of these days are not loaded yet."
NONE_ON = "No network communications reports are stored for: 2026-12-10."


def says(s, n_, file_, line, column):
    """(the line on the page, in the report, that column of the devices file on every device)."""
    return ((n_.get("days_said") or []) == ([line] if line else []), line in s.said[-1] if line else "reports are stored" not in s.said[-1] and "not loaded yet" not in s.said[-1],
            sorted({r.get(column) or "" for r in csv.DictReader(io.StringIO(file_))}))


late_ = lambda stored=None: Stored({D19: svc(exact3, "scan_ssh", day=D19), D20: svc(further2, "scan_ssh")}, {D19: sink(exact3[:1], day=D19)}, stored)  # noqa: E731
r_ = late_().ask(SSH_, **ON20)
ok("a day chosen by its date, later than the newest network communications: the search stops and says that they are not loaded yet",
   r_["state"] == "failed" and not r_["summary"] and r_["error"] == "The search stopped: the network communications reports of 2026-12-20 are not loaded yet.", r_)
s = late_()
n_, file_ = s.find(SSH_, **UNTIL20)
ok("... in a range: that day is left out and named, on the page, in the PDF and in the devices file; the others are searched",
   n_["devices"] == 3 and says(s, n_, file_, LATE_, "days_not_searched") == (True, True, ["2026-12-20"]) and any(x.startswith("2026-12-20: not searched") for x in s.last["log"]), (n_.get("days_said"), s.said[-1:], file_[:300]))
s = late_({D20: sink(only3)})
n_, file_ = s.find(SSH_, **ON20)
ok("NEGATIVE: the database has them already: the day is searched, and nothing is said", n_["devices"] == 2 and "days_said" not in n_ and NONE_SEEN in s.said[-1], (n_, s.said[-1:]))
s = no_database(late_())
n_, _csv = s.find(SSH_)
ok("... the default search of that day reads nothing, is never stopped, and says what it said", not read_ and n_["devices"] == 2 and "days_said" not in n_ and LOOKED in s.said[-1], (read_, n_))
s = Stored({D20: svc(only3, "scan_ssh")}, {D19: sink(only3, day=D19)})
n_, file_ = s.find(SSH_, where="memory")
ok("... the days in memory, none of them loaded on both: searched, not stopped, with the sentence", n_["devices"] == 3
   and says(s, n_, file_, "No network communications reports are stored for: 2026-12-20.", "days_without_network_communications") == (True, True, ["2026-12-20"]), (n_.get("days_said"), s.last))


def asked_of(s):
    """[(section, collection, day)] of every read of the database from here on."""
    seen_, real_ = [], s.ctx["fetch"]
    s.ctx["fetch"] = lambda section, cols, day: seen_.extend((section, c_, day) for c_ in cols) or real_(section, cols, day)
    return seen_


CALL_ = I.combo_code("infections", "callbot", LABELS[HTTP_], ())
SVC2_, CALL2_ = {D19: svc(exact3, "scan_ssh", day=D19), D20: svc(further2, "scan_ssh")}, {D19: sink(exact3, "callbot", day=D19), D20: sink(further2, "callbot")}
one19 = lambda days: {D19: days[D19]}  # noqa: E731
for what_, code_, days_, stored_, lacks_, line_, column_ in (
        ("a services code, the newest day later than the network communications", SSH_, (SVC2_, one19(CALL2_)), None, "infections",
         "No network communications reports are stored for: 2026-12-20.", "days_without_network_communications"),
        ("an infection's code, the newest day later than the services", CALL_, (one19(SVC2_), CALL2_), None, "services",
         "No services reports are stored for: 2026-12-20.", "days_without_services"),
        ("NEGATIVE: the database has that day's network communications already", SSH_, (SVC2_, one19(CALL2_)), {D20: CALL2_[D20]}, "infections", "", "days_without_network_communications"),
        ("NEGATIVE: both platforms have every day in memory", SSH_, (SVC2_, CALL2_), None, "", "", "days_without_network_communications")):
    s = Stored(*days_, stored_)
    s.book.record("infections", "callbot", LABELS[HTTP_], [()])
    asked_ = asked_of(s)
    n_, file_ = s.find(code_, where="memory")
    ok(f"the days in memory, {what_}: every day is searched, 5 devices", n_["devices"] == 5 and not any("not searched" in x for x in s.last["log"]), (n_["devices"], s.last["log"]))
    ok(f"... {'that day is named on the page, in the PDF and in the devices file, and none is said to be in no other report' if line_ else 'nothing is said of a day'}",
       says(s, n_, file_, line_, column_) == (True, True, ["2026-12-20" if line_ else ""]) and (not line_ or (NONE_SEEN not in s.said[-1] and n_["across"].get("unread") is True)),
       (n_.get("days_said"), n_["across"], s.said[-1:], file_[:300]))
    ok(f"... {'each report that day lacks is read once, and nothing else' if lacks_ else 'nothing is read'}",
       sorted(asked_) == sorted((lacks_, c_, D20) for c_ in (s.ctx["collections"](lacks_) if lacks_ else ())), asked_)
s = Stored({D19: svc(only3, "scan_ssl", day=D19)}, {D19: sink(only3, "callbot", day=D19), D20: sink(only3, "callbot")})
s.book.record("infections", "callbot", LABELS[HTTP_], [()])
r_ = s.ask(I.combo_code("infections", "callbot", LABELS[HTTP_], ()), **ON20)
ok("... an infection's code on a day without its services reports: the same, by their name", r_["state"] == "failed" and r_["error"].endswith("the services reports of 2026-12-20 are not loaded yet."), r_)

for what_, stored_, line_ in (("no record of the network communications", svc(exact3, "scan_ssh", day=D10), NONE_ON),
                              ("NEGATIVE: both platforms' records", svc(exact3, "scan_ssh", day=D10) + sink(only3, day=D10), "")):
    s = Stored({D20: svc(only3, "scan_ssh")}, {D20: sink(only3)}, {D10: stored_})
    n_, file_ = s.find(SSH_, **STORED_ON)
    ok(f"an older day, {what_}: searched, 3 devices, and {'the sentence on the page, in the PDF and in the devices file' if line_ else 'nothing said'}",
       n_["devices"] == 3 and says(s, n_, file_, line_, "days_without_network_communications") == (True, True, ["2026-12-10" if line_ else ""]), (n_.get("days_said"), s.said[-1:], file_[:300]))
    ok(f"... the report and the page say {'nothing like seen in no other report' if line_ else 'that there was none'}", (NONE_SEEN in s.said[-1]) is not bool(line_)
       and (n_["across"].get("unread") is True) is bool(line_), (s.said[-1:], n_["across"]))
s = Stored({D19: svc(exact3, "scan_ssh", day=D19), D20: svc(only3, "scan_ssh")}, {})
n_, file_ = s.find(SSH_, **UNTIL20)
ok("an installation that never had the other platform: every day is searched, and it is said once, without a list", n_["devices"] == 6
   and says(s, n_, file_, "No network communications reports were found for the days searched.", "days_without_network_communications") == (True, True, ["all"]) and NONE_SEEN not in s.said[-1], (n_.get("days_said"), s.last))
ok("one network's part of a selection names its own days only", CB.days_said({"none_comms": ["2026-12-10", "2026-12-11"]}, {"2026-12-11"})
   == [("days_without_network_communications", "2026-12-11", "No network communications reports are stored for: 2026-12-11.")] and not CB.days_said({"none_comms": ["2026-12-10"]}, set()))
ok("the send box does not say it either", '${st.summary?.across?.unread ? "There" : "These devices turn up in no other report, so there"} are no across-report views' in H.page_src("combos-enrich.js"))

# --- more parts go above this line
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
