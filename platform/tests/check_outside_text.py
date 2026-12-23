#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Text from outside (NVD, Malpedia, MISP Galaxy, CISA KEV, Shadowserver's report fields) is shown as the text it is, on
the pages, in the PDFs and in the downloads. Every made-up value holds a <script>, an <img onerror>, an <svg onload> and
a closing quote with an attribute; every made-up address is a javascript: or data: one, beside one that is http(s).

1. Gate over every page script and template: text becomes elements only where it is Looking Glass's own fixed text (the
   places are listed by name); no |safe, no attribute without quotes. New places fail.
2. The pages' own drawing functions run under node on a stand-in page: the name cards of the map, the issue cards and
   the record windows of the services page and the map, the Executive explanations and bars, Intel gathered, Abused or
   Compromised, Combinations. The whole value is there as text, nothing is read as HTML, no link opens anything but
   http(s) or this site.
3. The downloads: the issue list's CSV made by the services page, and csvsafe.writer (every server CSV, also inside the
   ZIPs): each value stays in its one cell, unchanged.
4. The real PDF builders (analysis, Executive, combination, advisory), the PDF's text read back, card by card: the whole value is
   there, the file holds no script or start action, and its links are http(s) only.
Each part is tried on planted cases too: a page or a builder that puts the text in as it is, and must be found.
Without Node (2, and the issue list in 3) or pypdfium2 (4) the run names what was left out and exits 77; with
LG_SUITE=all that is a failure.

Checked elsewhere, not again here: the map's hover text (check_map_tooltip_text.py), each page's http(s) rule
(check_js_link_schemes.py), formulas in CSV cells (check_csv_safety.py, check_csv_list_separators.py), reflected input
(check_every_route.py). In a real browser, with the page policy: check_outside_text_browser.py.
No database, no server, no network. Run: tests/check_outside_text.py   (its own #! line: compiled files kept away from the code)"""
import ast
import csv
import glob
import html
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
sys.path[:0] = [PF, HERE]
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import page_harness as H  # noqa: E402
import test_tools  # noqa: E402

checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


def T(word):
    """One outside value: its own word, then the markup."""
    return f'{word} <script>lgRun()</script> <img src=x onerror=lgRun()> <svg onload=lgRun()> " onmouseover="lgRun()'


JS_URL, DATA_URL, GOOD_URL = "javascript:lgRun()", "data:text/html,lgRun()", "https://www.example.org/reference"
REFS = [JS_URL, DATA_URL, GOOD_URL]
CARDS = {
    "CVE-2099-0001": {"kind": "cve", "exploited": True, "found": True, "nvd": True, "sources": ["NVD"], "published": "2026-01-02",
                      "cvss": {"score": 9.8, "version": "3.1", "severity": "critical", "source": "NVD"}, "epss": 0.5, "epss_percentile": 0.9,
                      "description": T("nvdtext"), "cwes": [T("nvdweakness")], "url": JS_URL, "kev_url": JS_URL, "references": REFS,
                      "kev": {"name": T("kevname"), "date_added": "2026-01-05", "vendor": T("kevvendor"), "product": "Gateway",
                              "ransomware": "Known", "action": T("kevaction"), "due": "2026-01-26"}},
    "CVE-2099-0002": {"kind": "cve", "found": True, "nvd": True, "sources": ["NVD"], "description": T("nvdshort"), "url": GOOD_URL},
    "examplebot": {"found": True, "name": T("malpedianame"), "family": "win.examplebot", "description": T("malpediatext"),
                   "alt_names": [T("malpediaalias")], "attribution": [T("malpediaactor")], "url": JS_URL, "references": REFS,
                   "licence": "a made-up licence", "also": [{"source_label": "MISP Galaxy", "name": T("alsoname"),
                                                             "description": T("alsotext"), "url": JS_URL, "references": REFS}]},
    "exampleactor": {"found": True, "kind": "actor", "name": T("actorname"), "description": T("actortext"), "alt_names": [T("actoralias")],
                     "country": T("actorcountry"), "targets": [T("actortarget")], "families": [T("actorfamily")], "url": JS_URL,
                     "references": REFS},
    "demoloader": {"reference": True, "source_label": "MISP Galaxy", "id": "example", "name": T("mispname"), "description": T("misptext"),
                   "type": T("misptype"), "alt_names": [T("mispalias")], "url": JS_URL, "references": REFS},
}
NAMES = {k: v for k, v in CARDS.items() if v.get("kind") != "cve"}
ISSUES = {k: v for k, v in CARDS.items() if v.get("kind") == "cve"}

# ------------------------------------------------------------------ 1. the gate
print("1. Where the pages turn text into elements")
SINK = re.compile(r"(?:\.(?:innerHTML|outerHTML|srcdoc)\s*\+?=(?!=)|\binnerHTML:|\binsertAdjacentHTML\(|\bdocument\.write(?:ln)?\(|"
                  r"\bcreateContextualFragment\(|\bnew DOMParser\(\)|\beval\(|\bnew Function\(|\bsetAttribute\(\s*[\"'`](?:on|srcdoc))\s*(?=(.*))")
# a whole text of its own: '...', "..." or `...` with nothing put in but the logo (svg(<number>))
FIXED = re.compile(r"""(?:'[^']*'|"[^"]*"|`(?:[^`$]|\$\{svg\(\d+\)\})*`)\s*(?:[;})]|$)""")
OWN = {   # (file, what follows): why it is no outside text
    ("app.js", "t.html;"): "the map's hover text, every value through esc(): check_map_tooltip_text.py",
    ("loader.js", "svg(node.classList.contains("): "the logo, drawn by loader.js",
    ("management.js", "window.LGLoader ? window.LGLoader.svg("): "the logo, drawn by loader.js",
    ("auth-card.js", '.parseFromString(await r.text(), "text/html")'): "the sign-in pages' own HTML, before sign-in",
    ("auth-step.js", '.parseFromString(await r.text(), "text/html")'): "the sign-in pages' own HTML, before sign-in",
    ("auth-step.js", '.parseFromString(o.card, "text/html")'): "the sign-in card's own HTML, before sign-in",
    ("index.html", '"<div><h1>Looking Glass</h1>'): "fixed words with one of two fixed reasons (an old browser)",
}


def sinks(name, text):
    """(places that are not on the list, the entries of OWN that were met)"""
    loose, met = [], set()
    for i, line in enumerate(text.split("\n"), 1):
        for m in SINK.finditer(line):
            rest = m.group(1)
            own = next((k for k in OWN if k[0] == name and rest.startswith(k[1])), None)
            if own:
                met.add(own)
            elif not FIXED.match(rest):
                loose.append(f"{name}:{i}: {line.strip()[:80]}")
    return loose, met


pages = {os.path.basename(f): H.page_src(os.path.basename(f)) for f in glob.glob(os.path.join(PF, "static", "js", "*.js"))}
templates = {}
for f in glob.glob(os.path.join(PF, "templates", "**", "*.html"), recursive=True):
    with open(f, encoding="utf-8") as fh:
        templates[os.path.relpath(f, os.path.join(PF, "templates"))] = fh.read()
loose, met = [], set()
for name, text in {**pages, **templates}.items():
    a, b = sinks(name, text)
    loose += a
    met |= b
ok(f"only fixed text of our own becomes elements ({len(pages)} page scripts, {len(templates)} templates)", pages and templates and not loose, loose)
ok("every place on the list is still there (else take it off)", met == set(OWN), set(OWN) - met)
for bad in ("box.innerHTML = row.name;", "box.innerHTML = `<b>${x.description}</b>`;", 'card.insertAdjacentHTML("beforeend", x.description);',
            'box.innerHTML = "<b>" + name + "</b>";', "Object.assign(el('p'), { innerHTML: x.text })", "f.srcdoc = x.text;",
            'a.setAttribute("onclick", x.text);'):
    ok(f"planted and found: {bad}", len(sinks("app.js", bad)[0]) == 1)
ok("a fixed text is not one", sinks("app.js", "pin.innerHTML = '<svg></svg>';") == ([], set()))
RAW_TEMPLATE = re.compile(r"\|\s*safe\b|\bautoescape\s+false|<[^>]*\s[\w-]+=\{\{")
ok("no template turns escaping off or leaves an attribute without quotes",
   not [n for n, t in templates.items() if RAW_TEMPLATE.search(t)], [n for n, t in templates.items() if RAW_TEMPLATE.search(t)])
ok("planted and found: {{ x|safe }}, title={{ x }}", RAW_TEMPLATE.search("<p>{{ x|safe }}</p>") and RAW_TEMPLATE.search("<p title={{ x }}>"))

# ------------------------------------------------------------------ 2. the pages
# what a page would have read as HTML is kept in RAW; seen(node): what the node shows and where it leads
WATCH = r"""
const RAW = [];
for (const p of ["innerHTML", "outerHTML"]) Object.defineProperty(N.prototype, p, { set(v) { RAW.push(String(v)); }, get() { return ""; } });
N.prototype.insertAdjacentHTML = (where, v) => { RAW.push(String(v)); };
globalThis.requestAnimationFrame = (f) => f();
const seen = (...nodes) => {
  const all = nodes.flatMap((n) => [n, ...n.all()]);
  return { text: nodes.map((n) => n.textContent).join("\n"), raw: RAW.filter((v) => v.includes("lgRun")),
    made: all.map((n) => n.tag).filter((t) => ["script", "iframe", "object", "embed"].includes(t)),
    handlers: all.flatMap((n) => Object.keys(n.attrs).filter((k) => /^on/i.test(k))),
    links: all.flatMap((n) => [n.href, n.src, n.attrs.href, n.attrs.src]).filter(Boolean).map(String).filter((u) => !/^(https?:\/\/|\/|#)/.test(u)),
    good: all.filter((n) => String(n.href || "").startsWith("https://www.example.org/")).length };
};
"""
EL = r"""
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const fmt = (n) => Math.round(n || 0).toLocaleString("en-US");
"""


def page_problems(o, raw, words, texts=()):
    """What is wrong with a drawn part: [] when every value is there as text and nothing else came of it."""
    if not isinstance(o, dict):
        return [f"the page script did not run: {raw[-400:]}"]
    out = [f"not shown as text: {w}" for w in words if T(w) not in o["text"]] + [f"not shown: {x}" for x in texts if x not in o["text"]]
    for key, what in (("raw", "read as HTML"), ("made", "an element made of it"), ("handlers", "an on... attribute"), ("links", "a link to")):
        out += [f"{what}: {v[:60]}" for v in o[key]]
    return out


def drawn(place, js, data, words, texts=(), link=False):
    o, raw = H.run(WATCH + js, data)
    bad = page_problems(o, raw, words, texts)
    ok(f"{place}: {len(words)} outside values shown whole, as text; nothing read as HTML; links http(s) only", not bad, "; ".join(bad))
    if link:
        ok("...its http(s) reference is a link", isinstance(o, dict) and o["good"] > 0, o)


CARD_WORDS = ["malpedianame", "malpediatext", "malpediaalias", "malpediaactor", "alsoname", "alsotext", "actorname", "actortext", "actoralias",
              "actorcountry", "actorfamily", "mispname", "misptext", "misptype", "mispalias"]
ISSUE_WORDS = ["kevname", "kevaction", "nvdtext", "nvdshort", "nvdweakness"]
CARDS_JS = r"""
const D = JSON.parse(process.argv[1]), box = document.createElement("div");
for (const [n, x] of Object.entries(D)) box.append(window.LGMp.mpCard(x, n));
console.log(JSON.stringify(seen(box)));
"""


def cut(src, first, last):
    """The part of a page script from one line's start to another's."""
    a = src.index(first)
    return src[a:src.index(last, a)]


print("\n2. The pages' own drawing functions")
if not H.NODE:
    H.no_node(ok, "node is there to run the page scripts")
    NOT_HERE.append("the pages' drawing functions and the issue list's CSV (need Node: a maintainer's part, run by LG_SUITE=all)")
else:
    MP = pages["mp-cards.js"]
    drawn("map, name cards (Malpedia, MISP Galaxy)", MP + CARDS_JS, NAMES, CARD_WORDS + ["actortarget"], REFS[:2], link=True)

    SVC = pages["services.js"]
    ISSUE_JS = EL + cut(SVC, "  function httpUrl(u)", "  function closeInsight()")
    drawn("services, issue cards (NVD, CISA KEV)", ISSUE_JS + r"""
const D = JSON.parse(process.argv[1]), box = el("div");
for (const [n, x] of Object.entries(D)) box.append(issueCard(x, n), el("p", null, issueShort(x)));
console.log(JSON.stringify(seen(box)));
""", ISSUES, ISSUE_WORDS, REFS[:2], link=True)

    ROWS = [["Vendor", T("ssvendor")], ["Banner", T("ssbanner")], [T("ssfieldname"), JS_URL]]
    WINDOW_JS = r"""
const openInsight = () => {}, D = JSON.parse(process.argv[1]);
console.log(JSON.stringify(seen(section("Shadowserver fields", D.rows, true), ...(D.map ? [ssAttackSection(D.map)] : []))));
"""
    drawn("services, a record's Shadowserver fields", EL + H.extract(SVC, ["section"]) + WINDOW_JS, {"rows": ROWS},
          ["ssvendor", "ssbanner", "ssfieldname"], [JS_URL])
    MAPPED = {"techniques": [{"id": T("sstechnique"), "name": T("sstechname"), "url": JS_URL}], "tactics": [],
              "vulnerability": {"is_cve": False, "id": T("ssvuln")}, "target": {"vendor": T("sstarget"), "product": "", "class": ""}}
    drawn("map, an event's Shadowserver fields and its own mapping", EL + H.extract(pages["app.js"], ["section", "ssAttackSection"]) + WINDOW_JS,
          {"rows": ROWS, "map": MAPPED}, ["ssvendor", "ssbanner", "ssfieldname", "sstechnique", "sstechname", "ssvuln", "sstarget"], [JS_URL])

    drawn("Executive, explanations and bars", H.extract(pages["management.js"], ["el", "fmt", "pct", "cutNote", "empty", "bars", "link", "card"]) + r"""
const state = { plat: "comms", filters: { comms: {}, services: {} } }, setFilter = () => {};
const D = JSON.parse(process.argv[1]), box = el("div"), rows = el("div");
for (const [n, x] of Object.entries(D.cards)) box.append(card(x, n));
bars(rows, D.rows, { key: "network" });
console.log(JSON.stringify(seen(box, rows)));
""", {"cards": CARDS, "rows": [{"value": T("ssnetwork"), "label": T("ssnetwork"), "hosts": 3, "count": 5, "share": 0.5}]},
          CARD_WORDS + ISSUE_WORDS + ["ssnetwork"], REFS[:2], link=True)

    drawn("Intel gathered, an indicator's values", H.extract(pages["intel.js"], [
        "el", "fmt", "svg", "ICON", "GROUP", "SHOW", "pct", "plural", "OS_NAME", "shownValue", "iconBtn", "copySeg", "figures", "valueRow", "kindCard"]) + r"""
const st = { focus: null, mark: "", q: "", open: {} }, copy = () => {}, paint = () => {};
console.log(JSON.stringify(seen(kindCard(JSON.parse(process.argv[1])))));
""", {"kind": "User agent", "distinct": 2, "values": [{"value": T("ssagent"), "count": 5, "share": 0.5, "hosts": 6, "repeat_hosts": 0},
                                                      {"value": JS_URL, "count": 4, "share": 0.4, "hosts": 6, "repeat_hosts": 1}]}, ["ssagent"], [JS_URL])

    VIEW = {"title": "Compromised website", "meaning": "m", "days": ["2026-11-25"], "day": "2026-11-25", "total": 5, "shown": 1, "hosts": 1, "q": "",
            "stats": {"records": 5, "hosts": 1, "networks": 1, "regions": 1, "fields": []},
            "facets": [{"key": "tag", "label": "Tag", "values": [{"value": T("sstag"), "label": T("sstag"), "rows": 5}], "more": 0}],
            "columns": [{"key": "detail", "label": "Detail"}, {"key": "url", "label": "URL"}], "extra": ["x_note"],
            "rows": [{"detail": T("ssdetail") + " " + GOOD_URL, "url": JS_URL, "x_note": T("ssnote")}]}
    drawn("Abused or Compromised, breakdowns and records", H.extract(pages["intelligence.js"], [
        "el", "fmt", "pl", "dayLabel", "drawView", "REF_FIELDS", "URL_RX", "cellText", "table"]) + r"""
const view = { name: "", day: "", filters: {}, q: "", reveal: false }, fetchView = () => {}, codeBox = () => el("div"), hostView = () => {};
const pane = el("div"); drawView(pane, JSON.parse(process.argv[1])); console.log(JSON.stringify(seen(pane)));
""", VIEW, ["sstag", "ssdetail", "ssnote"], [JS_URL], link=True)

    drawn("Combinations, the code's entry and the cards", r"const $ = (id) => document.getElementById(id);" + H.extract(
        pages["combos.js"], ["el", "fmt", "chips", "notesBox", "drawEntry", "drawGrid"]) + r"""
const [entry, s] = JSON.parse(process.argv[1]); drawEntry(entry); drawGrid(s);
console.log(JSON.stringify(seen($("cbEntry"), $("cbGrid"))));
""", [{"kind": "r", "code": "LG-C-00000001", "name": T("ssname"), "section": "infections", "report": "Sinkhole Events", "items": [T("ssindicator"), JS_URL]},
          {"devices": 5, "top_networks": [{"label": T("ssnetwork"), "asn": 64500, "devices": 3, "records": 4}],
           "top_cities": [{"label": T("sscity"), "region": "", "devices": 3}], "kinds": [{"label": T("sskind"), "records": 2}],
           "ports": [{"label": "80/tcp", "records": 2}]}], ["ssname", "ssindicator", "ssnetwork", "sscity", "sskind"], [JS_URL])

    print("   planted: a page that puts the text in as it is")
    LINE = 'card.append(el("p", "mp-desc", x.description));'
    raw_page = MP.replace(LINE, 'card.insertAdjacentHTML("beforeend", x.description);')
    bad = page_problems(*H.run(WATCH + raw_page + CARDS_JS, NAMES), ["malpediatext"])
    ok("a description put in as HTML is found", raw_page != MP and any(b.startswith("read as HTML") for b in bad)
       and "not shown as text: malpediatext" in bad, bad)
    RULE = '["http:", "https:"].includes(new URL(u).protocol)'
    open_page = MP.replace(RULE, "!!new URL(u)")
    bad = page_problems(*H.run(WATCH + open_page + CARDS_JS, NAMES), ["malpediatext"])
    ok("a link that opens any address is found", open_page != MP and any(b.startswith(f"a link to: {JS_URL}") for b in bad), bad)

# ------------------------------------------------------------------ 3. the downloads
print("\n3. The downloads")
import csvsafe  # noqa: E402

values = [T(w) for w in CARD_WORDS + ISSUE_WORDS]
buf = io.StringIO()
csvsafe.writer(buf).writerows([values, ["next row"]])
ok("csvsafe.writer: each value reads back whole, in its one cell", list(csv.reader(io.StringIO(buf.getvalue(), newline=""))) == [values, ["next row"]])
plain = ",".join(f'"{v}"' for v in values) + "\r\n"
ok("planted and found: a writer that leaves the closing quote as it is", list(csv.reader(io.StringIO(plain, newline=""))) != [values])
if H.NODE:
    # the rows as the server sends them, the explanations as the page holds them
    data = {"metric": "issues", "row_kind": "issue", "columns": [["name", "Issue"], ["product", "Product"]],
            "rows": [{"name": n, "product": T("ssproduct")} for n in ISSUES], "total": len(ISSUES)}
    o, raw = H.run(ISSUE_JS + H.extract(SVC, ["drillCell", "downloadDrill"]) + r"""
const atParam = () => "", state = { demo: false }, toast = (m) => ERRS.push(String(m)), selTitle = () => "All";
const [R, iss] = JSON.parse(process.argv[1]); let file = null;
window.LGLoader.fetchForFile = async () => ({ ok: true, data: R }); window.LGLoader.saveBlob = (b) => { file = b; };
(async () => { await downloadDrill({ ...R, iss }, [], { day: "2026-11-25" }, null); console.log(JSON.stringify({ csv: await file.text() })); })();
""", [data, ISSUES])
    rows = list(csv.reader(io.StringIO(o["csv"], newline=""))) if isinstance(o, dict) else []
    ok("services, the issue list's CSV: three cells a row, each value whole (NVD, CISA KEV, Shadowserver)",
       [len(r) for r in rows] == [3, 3, 3] and all(r[1] == T("ssproduct") for r in rows[1:]) and T("kevname") in rows[1][2] and T("nvdshort") in rows[2][2],
       rows or raw)

# ------------------------------------------------------------------ 4. the PDFs
print("\n4. The PDFs, their text read back")
import combo_pdf as CP  # noqa: E402
import executive_pdf as EXP  # noqa: E402
import pdf_refs  # noqa: E402
import reports_pdf as RP  # noqa: E402

markup = {}
for f in glob.glob(os.path.join(PF, "*.py")):
    with open(f, encoding="utf-8") as fh:
        n = len(re.findall(r"\bParagraph\(", fh.read()))
    if n:
        markup[os.path.basename(f)] = n
ok("PDF text that is read as markup is made in three builders only, in the analysis report at one place (P)",
   set(markup) == {"reports_pdf.py", "audit_report.py", "sender_quarantine_pdf.py"} and markup["reports_pdf.py"] == 1, markup)


def borrowed(*names):
    """The made-up reports of tests/check_cov_pdf.py, by name: its data only, its checks do not run."""
    with open(os.path.join(HERE, "check_cov_pdf.py"), encoding="utf-8") as fh_:
        tree = ast.parse(fh_.read())
    body = [n_ for n_ in tree.body if isinstance(n_, ast.FunctionDef) and n_.name in names
            or isinstance(n_, ast.Assign) and isinstance(n_.targets[0], ast.Name) and n_.targets[0].id in names]
    space = {"CP": CP}
    exec(compile(ast.Module(body=body, type_ignores=[]), "check_cov_pdf.py", "exec"), space)  # noqa: S102  # nosec B102  (this folder's own file)
    return space


STREAM = re.compile(rb"stream\r?\n.*?endstream", re.S)
URI = re.compile(rb"/URI\s*\(((?:\\.|[^\\)])*)\)", re.S)


def squash(s):
    """Without spaces, line ends and the marks a reader puts at a line's end: a value may wrap anywhere."""
    return re.sub(r"[\s\x02\xad\ufffe]", "", s)


# where each explanation card is drawn, noted as the PDF draws it: (page, left, bottom, right, top)
cards_at = []


def noted(draw):
    def explanation(self, x, y, w, *a, **k):
        h = draw(self, x, y, w, *a, **k)
        if y is not None:                       # None: only its height is asked
            cards_at.append((self.c.getPageNumber(), x, y - h, x + w, y))
        return h
    return explanation


for cls in (EXP.Doc, CP.AnalystDoc):
    cls.explanation = noted(cls.explanation)


def pdf_texts(pdf, cards):
    """The texts a value must be whole in, without spaces: each explanation card's own (two stand side by side, and the
    reader's lines run across both), and all text outside the cards, page after page. A card leaves a mark in the text
    around it, so nothing is joined over one."""
    rest, own = [], [[] for _ in cards]
    for i in range(len(pdf)):
        page = pdf[i].get_textpage()
        here = [(k, box) for k, (on, *box) in enumerate(cards) if on == i + 1]
        if not here:
            rest.append(page.get_text_range())
            continue
        for j in range(page.count_chars()):
            ch = squash(page.get_text_range(j, 1))
            if not ch:
                continue
            left, bottom, right, top = page.get_charbox(j)
            x, y = (left + right) / 2, (bottom + top) / 2
            k = next((k for k, (x0, y0, x1, y1) in here if x0 <= x <= x1 and y0 <= y <= y1), None)
            if k is None:
                rest.append(ch)
            else:
                own[k].append(ch)
                rest.append("\0")
    return [squash("".join(t)) for t in [rest, *own]]


def pdf_problems(make, words, addresses=()):
    """What is wrong with the PDF that make() builds: [] when every value is whole in one of its texts (pdf_texts) and it
    holds no script and no other link. addresses: those that must be there as text."""
    cards_at.clear()
    data = make()
    texts = pdf_texts(pdfium.PdfDocument(data), cards_at)
    body = STREAM.sub(b"", data)                # the objects without their (packed) contents
    links = [u.decode("latin-1") for u in URI.findall(body)]
    return ([f"not in the text: {w}" for w in [*words, *addresses]
             if squash(w if w in addresses else T(w)) not in "\n".join(texts)]
            + [f"holds {k}" for k in ("/JavaScript", "/JS", "/Launch") if k.encode() in body]
            + [f"a link to: {u[:60]}" for u in links if not u.startswith(("http://", "https://"))]
            + ([] if any(u.startswith(GOOD_URL) for u in links) else ["its http(s) reference is no link"]))


pdfium = test_tools.find_pypdfium2()
if pdfium is None:
    if os.environ.get("LG_SUITE") == "all":
        ok("pypdfium2 is there to read the PDFs' own text", False)
    else:
        NOT_HERE.append("the PDFs, their text read back (needs pypdfium2: a maintainer's part, run by LG_SUITE=all)")
else:
    B = borrowed("ATTACK", "LONG", "ENR", "ENR_BIG", "SPEC", "REG", "SHAPES", "DETAILS", "base_d", "META", "devs", "PATTERNS", "combo_d", "CMETA", "ADV")
    CARD = ["kevname", "kevaction", "nvdtext", "nvdshort", "malpedianame", "malpediatext", "actorname", "actortext", "mispname", "misptext"]
    spec = dict(B["SPEC"], enrichment=CARDS, enrichment_stats={}, total=1,
                priorities=(["Device", "Why"], [["192.0.2.1", T("sspriority")]], [.3, .7]),
                breakdowns=[("Networks", ["Network", "Devices"], [[T("ssnetwork"), 20]], [.6, .4])],
                rows=[{"ip": "192.0.2.1", "infection": T("ssinfection"), "_explained": T("sscell"), "_source": "Malpedia"}])
    IN_REPORT = CARD + ["nvdweakness", "kevvendor", "malpediaalias", "malpediaactor", "alsoname", "actoralias", "actorcountry", "actortarget",
                        "actorfamily", "misptype", "mispalias", "sspriority", "ssnetwork", "ssinfection", "sscell"]
    IN_COMBO = CARD + ["alsoname", "misptype", "sstag", "ssnetwork"]
    combo = B["combo_d"](explained=list(CARDS.items()), notes=[], stats={}, parts=[("Sinkhole Events", [T("sstag")])],
                         networks=[{"label": T("ssnetwork"), "hosts": 30}])
    for name, make, words in (("analysis report", lambda: RP.build(spec), IN_REPORT),
                              ("Executive report", lambda: EXP.build(B["base_d"](True), CARDS, B["META"]), CARD),
                              ("combination report", lambda: CP.build(combo, B["CMETA"]), IN_COMBO),
                              ("advisory", lambda: CP.build(combo, dict(B["CMETA"], advisory=B["ADV"])), IN_COMBO)):
        bad = pdf_problems(make, words)
        ok(f"{name}: {len(words)} outside values in its text, whole; no script; links http(s) only", not bad, "; ".join(bad))

    report_url = "javascript:lgReport()"
    adv = dict(B["ADV"], reports=[{"title": "Sinkhole Events", "url": report_url}])
    bad = pdf_problems(lambda: CP.build(combo, dict(B["CMETA"], advisory=adv)), IN_COMBO, [report_url])
    ok("a report's page address that is not http(s) is printed in the References as text, no link", not bad, "; ".join(bad))

    print("   planted: two cards side by side, a value whole, cut, or with its end in the other card only")
    halved = T("halved")
    start, end = halved[:-20], halved[-20:]

    def two_cards(text, beside=""):
        """The Executive report's own cards: this text in the left one, `beside` written into the right one after it."""
        doc = EXP.Doc(dict(B["META"], day="2026-11-17"))
        top, wide = doc.new_page("Explained"), (EXP.W - 2 * EXP.M - 12) / 2
        second = EXP.M + wide + 12
        doc.explanation(second, top, wide, "demoloader", {"found": True, "name": "Example", "description": "Another card."}, "", True)
        doc.explanation(EXP.M, top, wide, "examplebot", {"found": True, "name": "Example", "description": text}, "", True)
        if beside:
            doc.text(second + wide / 2, top - 17, beside, 8.2)
        doc.c.linkURL(GOOD_URL, (EXP.M, 40, EXP.M + 50, 50), relative=0)
        return doc.done()

    bad = pdf_problems(lambda: two_cards(halved), ["halved"])
    ok("a value whole in its card, another card beside it: nothing found", not bad, "; ".join(bad))
    bad = pdf_problems(lambda: two_cards(start), ["halved"])
    ok("a value whose end is missing is found", bad == ["not in the text: halved"], bad)
    bad = pdf_problems(lambda: two_cards(start, end), ["halved"])
    page_text = squash(pdfium.PdfDocument(two_cards(start, end))[0].get_textpage().get_text_range())
    ok("a value whose end is only in the other card is found, though the page's own lines join the two",
       bad == ["not in the text: halved"] and squash(halved) in page_text, (bad, page_text[:300]))

    print("   planted: a builder that puts the text in as it is")
    safe_t, safe_refs, safe_rule = RP.t, pdf_refs.refs_of, pdf_refs.web_address
    try:
        RP.t = lambda x: html.unescape(safe_t(x))
        try:
            bad = pdf_problems(lambda: RP.build(spec), IN_REPORT)
        except Exception as e:  # noqa: BLE001  (reportlab refuses the unknown tag: found too)
            bad = [f"refused: {e}"]
        ok("text read as markup is found", bad)
    finally:
        RP.t = safe_t
    try:
        pdf_refs.refs_of, pdf_refs.web_address = lambda x: [JS_URL, GOOD_URL], lambda u: True
        bad = pdf_problems(lambda: CP.build(combo, B["CMETA"]), IN_COMBO)
        ok("a reference that is no http(s) address is found", bad and all(b.startswith("a link to: javascript:") for b in bad), bad)
    finally:
        pdf_refs.refs_of, pdf_refs.web_address = safe_refs, safe_rule

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
