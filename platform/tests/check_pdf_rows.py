#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""PDF tables (analysts' report and advisory): a row is as tall as its tallest cell; a long name breaks at its hyphen;
the advisory's table head and first row stay on one page with their heading.
Earlier note: a row is as tall as its tallest cell (the user, 2026-11-18: in the analyst's devices PDF the "Other days"
column ran over the rows below it: cells stopped at three lines and squeezed the rest into the third). Made-up rows:
1. a long text cell keeps every word, on as many lines as it needs (no "…", nothing squeezed)
2. the row's height covers all of them, so the next row starts below the last line
3. the table's height (what decides the page breaks) is the sum of those rows
Run: .venv/bin/python tests/check_pdf_rows.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import combo_pdf as CP  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


doc = CP.AnalystDoc({"platform_label": "Services"})
cols = [("IP address", .1, "l", True), ("Infections, issues, CVEs", .15, "l", False), ("Other days", .2, "l", False)]
W = 760
long = ("2026-11-15: changed: in Accessible MikroTik Service with Tag: iot + Tag: mikrotik + Tag: mikrotik-btest; calls sinkholes "
        "as android.vo1d2; 2026-11-17: changed: in Accessible MikroTik Service with Tag: iot + Tag: mikrotik + Tag: mikrotik-btest; "
        "no sinkhole call; 2026-11-14: carried this same combination")
rows = [["192.0.2.1", "android.vo1d2, avalanche-andromeda, m0yv", long], ["192.0.2.2", "m0yv", "–"]]

print("1. Every word kept")
cells = doc.row_lines(cols, W, rows[0])
other = cells[2]
ok("the long cell is on more than three lines", len(other) > 3, f"{len(other)} lines")
ok("every line is plain text at the table's size (nothing squeezed smaller)", all(isinstance(t, str) for t in other))
ok("no word lost, no '…'", " ".join(other).split() == doc.s(long).split() and "…" not in " ".join(other))
ok("each line fits its column", all(doc.c.stringWidth(t, doc.F["r"], 8) <= W * .2 - 10 + .01 for t in other))

print("2. The row covers them")
rh = doc.row_height(cells)
ok("the row is at least 10 pt a line of its tallest cell", rh >= len(other) * 10, f"{rh} pt for {len(other)} lines")
y_end = doc.table(0, 1000, W, cols, rows)
ok("drawn: the table ends below every line", y_end <= 1000 - 14 - rh - doc.row_height(doc.row_lines(cols, W, rows[1])) + .01, f"{y_end}")

print("3. The page breaks use the same heights")
ok("table_height is the head plus each row", abs(doc.table_height(cols, W, rows) - (14 + rh + doc.row_height(doc.row_lines(cols, W, rows[1])))) < .01)

print("4. A long name breaks at its hyphen, never mid-word, never over the next column")
import executive_pdf as EX  # noqa: E402
lines = EX.hard_lines(doc, ["avalanche-andromeda,"], doc.F["r"], 8, doc.c.stringWidth("avalanche-androm", doc.F["r"], 8))
ok("'avalanche-andromeda,' becomes 'avalanche-' / 'andromeda,'", lines == ["avalanche-", "andromeda,"], str(lines))
wide = doc.row_lines([("Infections", .05, "l", False)], 760, ["lumma-stealer-beacon-with-a-very-long-name"])[0]
ok("in the analysts' table every line fits its column", all(doc.c.stringWidth(t, doc.F["r"], 8) <= 760 * .05 - 10 + .01 for t in wide), str(wide))

print("5. The advisory: a table's head and its first row on one page, the heading with them")
import advisory_pdf as APDF  # noqa: E402
reports = [{"title": f"Report number {i} with a long name"} for i in range(40)]
early = "2026-11-15: changed: in Accessible MikroTik Service with Tag: iot + Tag: mikrotik + Tag: mikrotik-btest; calls sinkholes as android.vo1d2"
devs = [{"ip": f"192.0.2.{i}", "ports": ["2000"], "reports": ["Accessible MikroTik Service"], "infections": ["android.vo1d2", "avalanche-andromeda"],
         "last": "2026-11-16 10:00", "earlier": [early, early]} for i in range(6)]
for n in range(0, 40, 3):                        # the table starting at every height down page 1
    seen = []
    orig = CP.AnalystDoc.text                     # every text drawn, with its page

    def rec(self, x, y, t, *a, **k):
        seen.append((self.page, str(t)))
        return orig(self, x, y, t, *a, **k)
    CP.AnalystDoc.text = rec
    try:
        APDF.alone({"logo": None, "title": "T", "ref": "ADV-T", "tlp": "TLP:AMBER", "reports": reports[:n], "devices": devs, "description": "d",
                    "actions": "a", "header": "h", "labels": [], "impact": [], "kinds_line": "", "recipients": []},
                   {"platform_label": "Advisory", "scope": "s", "header": "h", "selection": "s", "day": "2026-11-16", "generated_by": "t"})
    finally:
        del CP.AnalystDoc.text                    # back to the inherited one
    pg = lambda s: next((p for p, t in seen if t.startswith(s)), None)       # noqa: E731
    if not (pg("Affected IP addresses") == pg("IP ADDRESS") == pg("192.0.2.0")):
        ok(f"with {n} report chips: heading, head and first row together", False,
           f"pages {pg('Affected IP addresses')}, {pg('IP ADDRESS')}, {pg('192.0.2.0')}")
        break
else:
    ok("wherever the table starts on page 1, its heading, head and first row are on one page", True)

print("6. The advisory's own title is the large one (2026-11-18), the CSIRT's line small above it, nothing cut")
drawn = []
orig = CP.AnalystDoc.text


def rec2(self, x, y, t, size=10, *a, **k):
    drawn.append((str(t), size))
    return orig(self, x, y, t, size, *a, **k)


CP.AnalystDoc.text = rec2
try:
    long_title = "Void 2 Detected: " + " ".join(["MikroTik routers and Android TV boxes calling sinkholes"] * 4)
    APDF.alone({"logo": None, "title": "Example CSIRT Security Advisory", "subject": long_title, "ref": "ADV-T", "tlp": "TLP:AMBER",
                "reports": [], "devices": [], "description": "d", "actions": "a", "header": "h", "labels": [], "impact": [],
                "kinds_line": "", "recipients": []},
               {"platform_label": "Advisory", "scope": "s", "header": "h", "selection": "s", "day": "2026-11-16", "generated_by": "t"})
finally:
    del CP.AnalystDoc.text
big = [t for t, s in drawn if s == 17]
ok("the advisor's title is printed large, every word of it (no line dropped)", " ".join(big).split() == long_title.split(), f"{len(big)} lines")
ok("... and the CSIRT's line small above it", ("EXAMPLE CSIRT SECURITY ADVISORY", 8.5) in drawn)

print("7. The Executive report: long names, long descriptions and long labels never overlap and are never cut (2026-11-18)")
import executive_pdf as EXP  # noqa: E402


def drawn_boxes(doc_cls, build):
    """Every text the page draws, as (x0, y0, x1, y1, text), and the doc."""
    seen, orig_t = [], doc_cls.text

    def rec(self, x, y, t, size=10, color=None, bold=False, anchor="start", mono=False):
        f = self.F["m"] if mono else self.F["b"] if bold else self.F["r"]
        s_ = getattr(t, "size", None) or size
        lines = getattr(t, "lines", None) or [str(t)]
        for i, ln in enumerate(lines):
            w_ = self.c.stringWidth(self.s(ln), f, s_)
            x0 = x if anchor == "start" else x - w_ if anchor == "end" else x - w_ / 2
            yy_ = y - i * s_ * 1.15
            seen.append((x0, yy_ - s_ * .22, x0 + w_, yy_ + s_ * .75, str(ln)))
        return orig_t(self, x, y, t, size, color if color is not None else EXP.TXT, bold, anchor, mono)
    doc_cls.text = rec
    try:
        d = build()
    finally:
        doc_cls.text = orig_t
    return seen, d


def overlaps(boxes):
    out = []
    for i in range(len(boxes)):
        a = boxes[i]
        for b in boxes[i + 1:]:
            w_ = min(a[2], b[2]) - max(a[0], b[0]); h_ = min(a[3], b[3]) - max(a[1], b[1])
            if w_ > 1 and h_ > 1.5:
                out.append((a[4][:30], b[4][:30]))
    return out


long_desc = ("The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, allows remote "
             "attackers to bypass integrity checks such that some packets are omitted (from the extension negotiation message), and a "
             "client and server may consequently end up with a connection for which some security features have been downgraded or "
             "disabled, aka a Terrapin attack.")
rows = [{"value": f"CVE-2023-4879{i}", "title": long_desc if i % 2 else "Exposed administration panel", "hosts": 200 - i, "count": 200 - i,
         "cve": True, "cvss": 5.9, "epss": .94, "exploited": i % 3 == 0} for i in range(8)]
rows.insert(2, {"value": "popcorntime", "title": "Popcorn Time (Time4Popcorn) with an abandoned updater (not malware)", "hosts": 150, "count": 150})


def build_rank():
    d_ = EXP.Doc({"platform_label": "Services", "scope": "s", "selection": "s", "day": "2026-11-17", "cities": [], "tz": None, "generated_by": "t"})
    y_ = d_.new_page("Top issues")
    d_.ranking(EXP.M + 14, y_ - 40, 470, rows, False, max_rows=13, bottom=38)
    d_.bars(560, y_ - 40, 230, [{"label": "Accessible GPRS Tunneling Protocol (GTP)", "hosts": 900}, {"label": "Accessible SSH", "hosts": 800}],
            n=8, bottom=40)
    return d_


boxes, _ = drawn_boxes(EXP.Doc, build_rank)
ov = overlaps([b for b in boxes if b[1] > 40 and b[3] < EXP.H - 80])          # the page's body, not the header and footer
ok("the top list and the bars: no text over another", not ov, str(ov[:4]))
words = " ".join(b[4] for b in boxes)
ok("... the long description is there in full", all(w_ in words for w_ in ("Terrapin", "disabled,", "consequently")))
ok("... the long name too", "(not malware)" in words and "Popcorn" in words)

lots = " ".join(["Researchers saw this family on many devices across several networks this week."] * 9) + " The very last words."


def build_expl():
    d_ = EXP.Doc({"platform_label": "Services", "scope": "s", "selection": "s", "day": "2026-11-17", "cities": [], "tz": None, "generated_by": "t"})
    y_ = d_.new_page("Explained")
    d_.explanation(EXP.M, y_ - 20, 380, "android.midnight-mimosa", {"curated": True, "title": "Midnight Mimosa (preinstalled Android malware)",
                   "description": lots, "notes": [{"role": "Researcher", "by": "Grace", "date": "2026-11-16", "text": lots}]}, "130 devices", True)
    return d_


boxes, _ = drawn_boxes(EXP.Doc, build_expl)
ok("an Explained card keeps every line of its text and notes (no sentence stops mid-way)",
   sum(b[4].count("The very last words.") for b in boxes) == 2, f"{sum(b[4].count('The very last words.') for b in boxes)} of 2 endings drawn")

print("8. An advisory's page names (2026-11-18)")
ok("the Technical Details pages are titled Definitions under the TECHNICAL DETAILS badge",
   CP.AnalystDoc.label_of("Definitions") == "TECHNICAL DETAILS" and CP.AnalystDoc.label_of("Ports · Definitions") == "INSIGHTS · TECHNICAL DETAILS"
   and "EXPL = \"Definitions\" if adv" in open(CP.__file__, encoding="utf-8").read())
ok("the map page is Geographic Location, the address table IP addresses",
   'new_page("Geographic Location")' in open(CP.__file__, encoding="utf-8").read() and 'new_page("IP addresses")' in open(CP.__file__, encoding="utf-8").read())

said = []
orig = CP.AnalystDoc.text
CP.AnalystDoc.text = lambda self, x, y, t, *a, **k: (said.append((self.meta.get("advisory") is not None, str(t))), orig(self, x, y, t, *a, **k))[1]
try:
    for adv_meta in ({"x": 1}, None):
        d_ = CP.AnalystDoc({"platform_label": "Publicly accessible services", "scope": "Ghana · whole country", "header": "h",
                            **({"advisory": adv_meta} if adv_meta else {})})
        for sec in ("Advisory", "Overview", "Definitions", "References"):
            d_.new_page(sec)
finally:
    del CP.AnalystDoc.text
line = "Publicly accessible services · Ghana · whole country"
ok("no page of an advisory prints the platform and scope line (2026-11-18: taken out entirely)",
   not any(a and t == line for a, t in said) and any((not a) and t == line for a, t in said))

print("9. More than 10 affected IP addresses: the advisory points to the CSV instead of listing them (2026-11-18)")


def adv_text(n, csv):
    said_ = []
    orig_ = CP.AnalystDoc.text
    CP.AnalystDoc.text = lambda self, x, y, t, *a, **k: (said_.append(str(t)), orig_(self, x, y, t, *a, **k))[1]
    try:
        APDF.alone({"logo": None, "title": "T", "ref": "ADV-T", "tlp": "TLP:AMBER", "reports": [], "description": "d", "actions": "a",
                    "header": "h", "labels": [], "impact": [], "kinds_line": "", "recipients": [], **({"devices_csv": csv} if csv else {}),
                    "devices": [{"ip": f"192.0.2.{i}", "ports": ["2000"], "reports": ["R"], "last": "2026-11-16 10:00"} for i in range(n)]},
                   {"platform_label": "Advisory", "scope": "s", "header": "h", "selection": "s", "day": "2026-11-16", "generated_by": "t"})
    finally:
        del CP.AnalystDoc.text
    return " ".join(said_)


many, few, alone_ = adv_text(14, "X_devices.csv"), adv_text(10, "X_devices.csv"), adv_text(14, None)
ok("14 addresses with a CSV: no address listed, the CSV named", "192.0.2.3" not in many and "X_devices.csv" in many and "(14)" in many)
ok("10 addresses: the table, as before", "192.0.2.9" in few and "refer to the" not in few)
ok("no CSV goes with it (the advisory alone): the table stays, nothing points to a file that is not sent", "192.0.2.13" in alone_)
import combos as CB  # noqa: E402
src_ = open(CB.__file__, encoding="utf-8").read()
ok("the devices CSV carries the host name and ports the table showed", '"ip", "host_name", "ports"' in src_)
import advisory as ADV  # noqa: E402
gen = open(ADV.__file__, encoding="utf-8").read().split('def api_advisory_generate', 1)[1].split("@app.route", 1)[0]
ok("RULE: Generate report always gives the advisory AND its devices CSV (never a PDF alone)",
   "if not kept(x):" in gen and "if not zbytes:" in gen and gen.index("if not kept(x):") < gen.index("build(x, adv, network)"))

print("10. A number, date, address or code is never broken in two (2026-12-24: an AS number printed as 6450 / 0)")
import audit_report as AR  # noqa: E402
import reports_pdf as RP  # noqa: E402
from reportlab.platypus import paragraph as PARA  # noqa: E402
broken = []
hard_, split_ = EX.hard_lines, PARA._splitWord


def hard_spy(d_, lines_, font, size, width):
    broken.extend(t for t in lines_ if any(c.isdigit() for c in t) and d_.c.stringWidth(t, font, size) > width)
    return hard_(d_, lines_, font, size, width)


def split_spy(w, *a, **k):
    broken.append(str(w))
    return split_(w, *a, **k)


def breaks(fn):
    """What the PDF made by fn broke within a word."""
    broken.clear()
    EX.hard_lines = APDF._hard = hard_spy
    PARA._splitWord = split_spy
    try:
        fn()
    finally:
        EX.hard_lines = APDF._hard = hard_
        PARA._splitWord = split_
    return sorted(set(broken))


dev = {"ip": "203.0.113.254", "network": "Example Net", "asn": "4294967295", "region": "Greater Accra", "city": "Accra", "records": 1234567, "days": 365,
       "last": "2026-12-23 23:59", "flags": {"infections": ["examplebot"], "cves": ["CVE-2099-1234567"]}, "also": "Sinkhole HTTP"}
for name_, more in (("with", {"earlier": "2026-12-22: carried this same combination"}), ("without", {})):
    data = {"section": "services", "code": "LG-C-0A0B0C0D", "name": "examplebot", "headline": "h", "parts": [("Report", ["Port: 80"])],
            "kpis": {"devices": 1, "records": 1, "repeat": 0, "also": 0, "regions": 1, "cities": 1, "networks": 1}, "hours": None, "peak_hour": None,
            "findings": ["f"], "devices": [{**dev, **more}], "csv_devices": "d.csv", "csv_records": "r.csv", "shapes": None, "regions": [], "region_details": {},
            "networks": [], "cities": [], "across": {"multi": 0, "patterns_total": 0, "patterns": []}, "report_sets": [], "kinds": [], "ports": [],
            "explained": [], "notes": [], "stats": {}, "ref_levels": {}, "ref_reports": []}
    got = breaks(lambda: CP.build(data, {"platform_label": "Services", "scope": "s", "selection": "s", "day": "2026-12-23", "generated_by": "t", "header": "h"}))
    ok(f"the combination report, {name_} Other days: the largest AS number, a million records, an address, a time and a CVE stay whole", got == [], got)

cell = {"ip": "203.0.113.254", "followup": "3 reports", "events": "1,234,567", "infections": "examplebot", "reports": "Sinkhole HTTP", "kinds": "botnet",
        "city": "Accra", "network": "Example Net (AS4294967295)", "interval": "12m 30s", "first": "2026-12-23 00:00:01", "last": "2026-12-23 23:59:59",
        "issues": "CVE-2099-1234567", "services": "Accessible HTTP", "region": "Greater Accra", "device": "Example", "_explained": "what it is",
        "_source": "Malpedia", "_attack": "T1071.001"}
LISTS = {"network communications, hosts": "ip followup events infections reports city network interval first last _explained _source _attack",
         "services, hosts": "ip followup issues services events city region network device first last _explained _attack",
         "a pattern's hosts": "ip reports kinds followup events infections city network first last _explained _source _attack"}
HEAD = {"infections": "Infections / categories", "followup": "Follow-up", "first": "First seen", "last": "Last seen", "events": "Events", "ip": "Host IP"}
for name_, keys in LISTS.items():
    keys = keys.split()
    got = breaks(lambda: RP.build({"title": "T", "selection": "S", "day": "2026-12-23", "columns": [(k, HEAD.get(k, k.strip("_").title())) for k in keys],
                                   "rows": [cell] * 3, "total": 3, "csv_name": None}))
    ok(f"the complete list printed in the PDF ({name_}): nothing broken, headings too", got == [], got)
adv_dev = {"ip": "203.0.113.254", "hostname": "h", "ports": ["22", "65535"], "reports": ["R"], "cves": ["CVE-2099-1234567"], "last": "2026-12-23 23:59",
           "earlier": ["2026-12-22: carried this same combination"]}
got = breaks(lambda: APDF.alone({"logo": None, "title": "T", "ref": "ADV-T", "tlp": "TLP:AMBER", "reports": [], "description": "d", "actions": "a", "header": "h",
                                 "labels": [], "impact": [], "kinds_line": "", "recipients": [], "devices": [dict(adv_dev, ports=["65534", "65535"])]},
                                {"platform_label": "Advisory", "scope": "s", "header": "h", "selection": "s", "day": "2026-12-23", "generated_by": "t"}))
ok("an advisory's addresses: ports, dates and CVEs stay whole", got == [], got)

ip6 = "2001:0db8:1234:5678:9abc:def0:1234:5678"
figs = dict.fromkeys(("events", "signins", "failed", "failure_rate", "lockouts", "privileged", "exports", "people", "after_hours"), 0)
audit_ = {"from": "2026-12-01", "to": "2026-12-23", "generated": "now", "by": "t", "kpis": figs, "first": "", "last": "", "checks": [],
                               "accounts": [], "privileged": [], "totals": {}, "fail_sources": [{"ip": ip6, "location": "Test", "n": 3}],
                               "integrity": {"ok": True, "break": None, "damaged": [], "past": [], "entries": 3, "chained": 3, "before_chain": 0, "archives": 0, "removed_archives": 0,
                                             "retention_days": 400, "head": "0" * 64, "head_entry": 3}}
got = breaks(lambda: AR.build(audit_))
ok("the audit evidence: a full IPv6 address of a failed sign-in stays whole", got == [], got)
words, p_ = [], AR._p
AR._p = lambda text, st_: words.append(str(text)) or p_(text, st_)
try:
    AR.build({**audit_, "integrity": {**audit_["integrity"], "retention_days": 1, "retention_history": [{"days": 1, "t": 1}], "removal_gaps": [{"days": 1, "after": "a", "from": 1, "to": 2}],
                                      "seal": {"entries": 1, "sha256": "0", "state": "whole"}}})
finally:
    AR._p = p_
hashes, words = [w for w in words if "0" * 64 in w], " ".join(words)
ok("... the command of the next audit stands on a line of its own (L115c)", f"python verify_audit_log.py --earlier {'0' * 64}@3" in hashes and "run this" in words, hashes)
ok("... and one day or one entry is said in the singular", all(w in words for w in ("retention of 1 day", "1 day from", "Attention: 1 day without", "1 entry written before the chain started was sealed"))
   and "1 days" not in words and "1 entries" not in words, [w for w in ("1 days", "1 entries") if w in words])

LONG, WORD = "Example-RB750Gr3-firmware-of-a-very-long-build-name-6.49.19", "Misconfigurations"
crowded = {**cell, **dict.fromkeys(("followup", "services", "device"), WORD), "city": "Embakasi", "network": f"{WORD} (AS4294967295)",
           "issues": "CVE-2099-1234567, " + LONG, "_explained": f"Identification\xa0(CVE-2099-1234567): {WORD}"}
crowd = {"title": "T", "selection": "S", "day": "2026-12-23", "columns": [(k, HEAD.get(k, k.strip("_").title())) for k in LISTS["services, hosts"].split()],
         "rows": [crowded] * 3, "total": 3, "csv_name": None}
got = breaks(lambda: RP.build(crowd))
ok("... with long ordinary words in five columns: none of them breaks, nor a number, date, address, CVE or heading (point 43)", set(got) <= {LONG}, got)
S_ = RP.styles()
given, LET = [200.0, 100.0, 100.0], getattr(RP, "LETTERS", (7.2,))      # the earlier code has one size
roomy = RP._unbroken(["Name", "Events", "Share"], [["x", "1,234", "5%"]], S_, given)
tight = RP._unbroken([h for _, h in crowd["columns"]], [[r[k] for k, _ in crowd["columns"]] for r in crowd["rows"]], S_, [757 / 13] * 13)
ok("a table with room keeps its widths and its letters; only one whose words do not fit gets smaller ones, none under the smallest",
   roomy == (LET[0], given) and LET[-1] <= tight[0] < LET[0] and abs(sum(tight[1]) - 757) < .01, (roomy, tight[0]))
none = RP._unbroken(list("ABCDEF"), [["w" * 19] * 5 + ["203.0.113.254"]], S_, [90.0] * 5 + [50.0])
address = RP.pdfmetrics.stringWidth("203.0.113.254", S_["cell"].fontName, none[0]) + 8
ok("... words that fit at no size: the smallest letters, the address whole, the total kept", none[0] == LET[-1] and none[1][-1] >= address and abs(sum(none[1]) - 500) < .01, none)

made = RP.data_table(["A", "B", "C", "D"], [[LONG, f"by {LONG}", "2026-12-23", "a & b-c <d>"]], S_, [100.0] * 4)._cellvalues[1]
drawn = []
for one in made:
    one.wrap(92, 999)
    drawn.append([" ".join(ln[1]) if isinstance(ln, tuple) else "".join(w.text for w in ln.words).strip() for ln in one.blPara.lines])
ok("a name wider than its column breaks after a hyphen, by letters only where a part has none that fits; nothing is lost or added",
   all(ln.endswith("-") for ln in drawn[0][:-1]) and len(drawn[0]) > 2 and "".join(drawn[0]) == LONG and "".join(drawn[1]).replace(" ", "") == "by" + LONG
   and drawn[2:] == [["2026-12-23"], ["a & b-c <d>"]], drawn)

NAME, at_joints = "averylongname.example.net/a_path_of_words", getattr(RP, "_at_joints", lambda w, *_: w)      # the earlier code: at hyphens only
joined, fits = at_joints(NAME, 60, S_["cell"]).split("<br/>"), at_joints("203.0.113.254", 100, S_["cell"])
ok("a long word without a hyphen breaks after / . _ : or @, nothing lost or added; an address that fits stays whole",
   len(joined) > 1 and all(ln[-1] in "/._:@" for ln in joined[:-1]) and "".join(joined) == NAME and fits == "203.0.113.254", (joined, fits))
long_name = RP.data_table(["A", "B"], [["w" * 40 + "." + "w" * 40, "x"]], S_, [100.0, 100.0])._cellvalues[1][0]
long_name.wrap(92, 999)
lines_ = [" ".join(ln[1]) if isinstance(ln, tuple) else "".join(w.text for w in ln.words).strip() for ln in long_name.blPara.lines]
ok("... in the table too: a line ends after the point, the rest starts on the next", any(ln.endswith(".") for ln in lines_)
   and "".join(lines_) == "w" * 40 + "." + "w" * 40, lines_)
half = "w" * 24                                          # wider than a quarter of a table of 400, narrower than half of it
need = RP.pdfmetrics.stringWidth(half, S_["cell"].fontName, 7.2) + 8
got_w = RP._unbroken(["A", "B", "C", "D"], [[half, "x", "x", "x"]], S_, [100.0] * 4)
ok("one word takes up to half the table where the others still fit, at the normal letters", 100 < need < 200 and got_w[0] == LET[0]
   and got_w[1][0] >= need and abs(sum(got_w[1]) - 400) < .01, (need, got_w))
got_w = RP._unbroken(["A", "B", "C", "D"], [["w" * 60, "x", "x", "x"]], S_, [100.0] * 4)
ok("... NEGATIVE: a word wider than half of it takes no room from them", got_w == (LET[0], [100.0] * 4), got_w)

print("11. A tall row that goes on on the next page: the table's heading once a page, every cell's text whole (2026-12-24)")
from reportlab.lib.pagesizes import A4, landscape  # noqa: E402
from reportlab.platypus import SimpleDocTemplate, Spacer, Table  # noqa: E402
import io  # noqa: E402
import itertools  # noqa: E402
HEADS = ["Heading one", "Heading two", "Heading three"]
CELLS = [["a", "b", "c"],
         ["192.0.2.1", " ".join(f"word{i}, twice twice" for i in range(150)), "; ".join(f"CVE-2099-{i:04d} (critical)" for i in range(1000, 1090))],
         ["d", "e", "f"]]


def printed(gap):
    """[(page, column, its text)] of the table's cells as drawn, this far down the first page. A part of a split cell
    keeps its words, not its text."""
    on, draw_ = [], PARA.Paragraph.draw

    def spy(self):
        on.append((self.canv.getPageNumber(), round(self.canv.absolutePosition(0, 0)[0]),
                   " ".join(" ".join(map(str, f.words)) if getattr(f, "words", None) else str(getattr(f, "text", "")) for f in self.frags)))
        return draw_(self)
    PARA.Paragraph.draw = spy
    try:
        SimpleDocTemplate(io.BytesIO(), pagesize=landscape(A4)).build([Spacer(1, gap), RP.data_table(HEADS, CELLS, S_, [100, 300, 200])])
    finally:
        PARA.Paragraph.draw = draw_
    return on


def not_whole(on):
    """The columns whose cells, put together over the pages, are not word for word what was given."""
    at = sorted({x for _, x, _ in on})
    if len(at) != len(HEADS):
        return [f"{len(at)} columns"]
    out = []
    for i, x in enumerate(at):
        want, got = " ".join(r[i] for r in CELLS).split(), " ".join(s for _, x_, s in on if x_ == x and s != HEADS[i]).split()
        if i == 0:                                       # the row's address stands again on each page it goes on on
            got = [w for w, _ in itertools.groupby(got)]
        if got != want:
            n = next((k for k, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))
            out.append((HEADS[i], n, want[n:n + 3], got[n:n + 3]))
    return out


twice, changed, unnamed, pages_of = [], [], [], set()
for gap in range(0, 420, 30):
    on = printed(gap)
    heads = [p for p, _, s in on if s == HEADS[0]]
    pages_of.add(max(p for p, _, _ in on))
    twice += [gap] if len(heads) != len(set(heads)) else []
    changed += [(gap, w) for w in not_whole(on)]
    of_tall = {p for p, _, s in on if "twice" in s or "(critical)" in s}
    unnamed += [(gap, p) for p in of_tall - {p for p, _, s in on if s == "192.0.2.1"}]
ok("wherever the table starts, no page has its heading twice", not twice, twice)
ok("... and every cell of the tall row, before and after the page's end put together, is what was given, word for word", not changed and min(pages_of) > 1, changed[:2] or sorted(pages_of))
ok("... and every page of it says whose row it is: its first cell stands there again (L115d)", not unnamed, unnamed[:4])
own_split, own_rows = Table.split, Table._splitRows


def refuses(self, *a, **k):
    raise TypeError("_splitRows() got an unexpected keyword argument 'doInRowSplit'")


for what, stand_in in (("is gone", None), ("refuses the argument", refuses)):
    def plant(stand_in=stand_in):
        if stand_in:
            Table._splitRows = stand_in
        else:
            del Table._splitRows

    def a_later_split(self, w, h, plant=plant):          # a later version's own split, which needs no such name
        Table._splitRows = own_rows
        try:
            return own_split(self, w, h)
        finally:
            plant()
    Table.split = a_later_split
    plant()
    try:
        left = not_whole(printed(120))
    except Exception as e:  # noqa: BLE001  (every table PDF would fail)
        left = f"{type(e).__name__}: {e}"
    finally:
        Table.split, Table._splitRows = own_split, own_rows
    ok(f"a reportlab whose _splitRows {what}: the table is still made, every cell whole", not left, left)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
