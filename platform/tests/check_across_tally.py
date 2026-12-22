#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Across reports tally (the user, 2026-12-21: "i wanted across reports to tally 10 here 10 there and not different
numbers", "yes use the 10 10 10 10 layout in both places"): every device in exactly one group, one number per group
beside each of its reports, listed groups + smaller groups = in two or more reports, + one report only = all devices.
Made-up records, documentation addresses; no server, no database. The page parts run under Node (page_harness).
Run from the platform's folder: python3 tests/check_across_tally.py"""
import atexit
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
const first = txt(), btn = b.querySelector("button"); if (btn) btn.click(); console.log(JSON.stringify({ first, btn: btn ? btn.textContent : "", then: txt() }));"""
    d = drawn(SAY, {"t": t88})
    ok("a group is its number and every report with the same number, then the total", d.get("first") == [
        "44 devices | Vulnerable HTTP 44 · Accessible HTTP 44", "38 devices | Vulnerable HTTP 38 · Accessible HTTP 38 · Accessible SSL 38",
        "6 devices | Vulnerable HTTP 6 · Accessible SSH 6", "88 devices | Total"] and d.get("btn") == "", d)
    d = drawn(SAY, {"t": tm})
    ok("600 groups: 12 drawn, the others as one line, a button that shows the 40 sent", d.get("first", [])[12:] == ["1,176 devices | in 588 smaller groups, not listed", "1,200 devices | Total"]
       and d.get("btn") == "Show all 40 groups" and d.get("then", [])[40:] == ["1,120 devices | in 560 smaller groups, not listed", "1,200 devices | Total"], d.get("then", d)[-3:] if d.get("then") else d)
    d = drawn(SAY, {"t": dict(t1, smaller=small)})
    ok("a held remainder says fewer than the floor", d.get("first", [""])[0] == "Fewer than 5 devices | in smaller groups, not listed", d)

    DEFS = H.extract(H.page_src("intel.js"), ["$", "el", "fmt", "svg", "ICON", "pct", "plural", "rn", "iconBtn", "codeChip", "noteBtn", "noteBtnFor", "tallyOf", "repCount",
                                             "numChip", "SEEN", "seenIn", "tallyRow", "tallyRows", "everyCard"])
    PANE = TJ + DEFS + r"""let st = { q: "", focus: null, open: {} }; const copy = () => {}, open = () => {}, paint = () => {}, toast = () => {};
const c = everyCard(JSON.parse(process.argv[1])), box = c.querySelector(".ig-src"), chips = (li) => li.querySelectorAll(".ig-rchip").map((x) => x.textContent);
const by = box.querySelectorAll("button").find((b) => b.textContent === "By report"), was = by.getAttribute("aria-expanded"); by.click();
console.log(JSON.stringify({ head: box.querySelector(".ig-src-h").textContent, rows: box.querySelectorAll("ul.ig-sets li").map((li) => [chips(li), li.querySelector(".ig-mbar b").textContent]),
  was, now: by.getAttribute("aria-expanded"), by: lines(box).join(" "), iss: c.querySelectorAll(".ig-every-ir").map((r) => r.textContent) }));"""
    d = drawn(PANE, {"name": "Example issue", "section": "issues", "cross": x})
    ok("the panel names its devices and draws each group with its number beside every report, as the sets of reports are drawn",
       d.get("head") == "Where these hosts were seen: 88 devices" and d.get("rows") == [[["Vulnerable HTTP44", "Accessible HTTP44"], "44"],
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
                                              "repDevices", "repCount", "numChip", "acrossView", "SEEN", "seenIn", "tallyRow", "tallyRows"])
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
ok("every page whose script draws the tally's lines loads across-tally.js before it", asking >= 5 and not late, (asking, late))
with open(os.path.join(HERE, "check_org_patterns_browser.py"), encoding="utf-8") as fh_:
    made = [p for p in fh_.read().split("<!doctype html>")[1:] if "js/intel.js" in p]
ok("...and so do the pages check_org_patterns_browser.py makes for the pattern window", len(made) >= 3 and not any(tally_first(p, HARNESS) for p in made), len(made))
ok("NEGATIVE: a page without across-tally.js is caught", tally_first('<script src="/static/js/intel.js"></script>', HARNESS) == ["intel.js"])
ok("the menu: devices in more than one report, and the combinations of its own reports, each named", 'in more than one report · ${plural(a.cross_combos_total || 0, "combination")} in its own reports`' in IJS and "in 2+`" not in IJS)
ok("only the lists that end in a total say each device is in one row", "In a list that ends in a total, each device is in one row." in IJS)
ok("the name itself is not one of its other categories (the tab opened on an empty view)", "others(d.cross.issues) || others(d.cross.infections)" in IJS)
ok("one organisation's finding shows no figure of the whole search", "f.network || A.patterns_total == null ? []" in H.page_src("findings.js") and "(A.sources || []).length && !f.network" in H.page_src("findings.js"))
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
        self.book = CB.install(app_, {
            "base_dir": self.tmp.name, "intel": types.SimpleNamespace(index=lambda scope=None: {"by": {}, "xcombos": {}}), "labels": lambda: LABELS,
            "network": lambda a: f"Example Net {a}" if a else "", "has_perm": lambda p: True, "csrf_ok": lambda: True, "is_demo": lambda: False,
            "fresh": lambda: True, "can_note": lambda: False, "people_name": lambda u: u, "shapes": lambda: None, "replay_now": now, "title_of": sv.title_of,
            "notes": types.SimpleNamespace(list=lambda s, n: [], with_code=lambda c: []), "explain": lambda s, n: {}, "scope_text": lambda: "made-up",
            "country": lambda: "Kenya", "audit": types.SimpleNamespace(add=lambda *a, **k: None), "build_pdf": lambda spec: b"%PDF-plain",
            "store": self.stores[1], "svc_store": self.stores[0], "fetch": lambda section, cols, day: list((stored or {}).get(day, [])),
            "host_flags": lambda hosts, day=None, load=True: {}, "impact_of": lambda reps: [], "logger": None,
            "svc_matcher": self.sv.matcher, "cross": lambda hosts, scope="memory": self.sv.for_hosts(hosts, scope=scope)})
        self.book.put("LG-C-000055A1", {"code": "LG-C-000055A1", "kind": "r", "section": "services", "name": "scan_ssh", "report": "scan_ssh", "items": []})
        app_.before_request(lambda: setattr(g, "user", {"user": "lg-test-tally-analyst", "role": "analyst"}))
        self.http = app_.test_client()

    def find(self, code="LG-C-000055A1", **where):
        """(the search's summary, its devices file)."""
        jid = self.http.post("/api/combos/search", json=dict(where, code=code)).get_json()["id"]
        for _ in range(500):
            s = self.http.get(f"/api/combos/search/{jid}").get_json()
            if s["state"] != "running":
                break
            time.sleep(0.01)
        self.last = dict(s, id=jid)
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
   and "Sinkhole HTTP" in S.said[0] and "no longer in memory" not in S.said[0], S.said[0])
S = Searches({D19: svc(many[:3], "scan_ssh", day=D19), D20: svc(many[1:3], "scan_ssh")}, {D19: sink([many[2]], day=D19), D20: sink(many[:2])})
s_, csv_ = S.find(where="memory")
ok("two days: a sinkhole call of the 20th is not counted for a device seen in SSH on the 19th alone; one of each day is, for a device seen on it",
   s_["devices"] == 3 and s_["across"]["multi"] == 2 and ["Sinkhole HTTP" in r for r in csv_.splitlines() if f'"{many[0]}"' in r] == [False], (s_["across"], csv_))
ok("... and the code it lists finds those 2", S.listed(s_, where="memory") == [(2, 2)], S.listed(s_, where="memory"))
S = Searches({D20: svc(only3, "scan_ssh")}, {D20: sink(both8)}, {D10: svc(both8, "scan_ssh", day=D10)})
span_ = {"from": "2026-12-10", "to": "2026-12-10"}
s_, _ = S.find(**span_)
ok("a day no longer in memory: the code it lists finds its number there, and the report says which days the sinkhole reports are of",
   S.listed(s_, **span_) == [(8, 8)] and "the sinkhole reports beside these devices are those of the days that were in memory" in S.said[0], (s_["across"], S.said[0]))

print("19. One network's part of a search: the devices without a network, and a network none of the devices is on")
S = Searches({D20: svc(both8, "scan_ssh") + [dict(e, asn="") for e in svc(only3, "scan_ssh")]}, {D20: sink(both8)})
S.find()
said_ = [n["label"] for n in S.last["summary"]["networks_all"]]
get = lambda what, net: S.http.get(f"/api/combos/search/{S.last['id']}/{what}?network={net.replace(' ', '%20')}")  # noqa: E731
r_ = get("summary", "Unknown network")
ok("the list offers Unknown network, and choosing it finds its 3 devices", "Unknown network" in said_ and r_.status_code == 200 and r_.get_json()["summary"]["devices"] == 3, r_.get_data()[:200])
r_ = get("download", "Unknown network")
ok("... and its report holds them", r_.status_code == 200 and all(h in next(z_.read(n).decode() for z_ in [zipfile.ZipFile(io.BytesIO(r_.get_data()))] for n in z_.namelist()
   if n.endswith("_devices.csv")) for h in only3))
r_ = get("download", "Example Net 64999")
ok("a network none of its devices is on: no empty report, the same words as on the page", r_.status_code == 404 and r_.get_json()["error"] == "No device of this search is on Example Net 64999."
   == get("summary", "Example Net 64999").get_json()["error"], r_.status_code)

# --- more parts go above this line
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
