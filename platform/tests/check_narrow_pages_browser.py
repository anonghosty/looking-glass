#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Filled pages on a phone and a tablet (the user, 2026-12-23: "We need to also check for things like this"), in a real
browser at 360, 390, 768 and 1024 px. The pages are the app's own (page_render.py: made-up accounts, no database), their
cards, tiles and tables filled with made-up answers (narrow_pages_data.py), every tab and analysis card opened. A row
per page:
- nothing makes the page, or an analysis card, wider than the window (the row names the element);
- no table cell shows a word, name or address broken into pieces, at 1280 and 1440 px too; long hashes and codes may break;
- no date, time, CVE or advisory number, or address of a table on two lines, a break at a hyphen included, at 1280 and 1440 px too;
- no words, label or badge of a table cell lie over the cell beside it, at 1280 and 1440 px too (a column kept in view, .keep-last, is measured in its own place in the row);
- no button, field or its words outside its card;
- no button of a table hidden sideways by more than before the rule that keeps words whole (the same page without it), at 1280 and 1440 px too;
- no tile grid with an empty coloured field after its last tile.
A table without rows proves nothing: every table of the templates and scripts held rows, or is named (TABLES_EMPTY).
The admin has every page; the analyst's and the external role's map, services and Intelligence pages are measured too. Then every table class
of static/js with plain words in its frame, so a list that needs a database is in the check as well; and the measure
itself on seven made-up faults, each of which it must name. Then the tiles of the analyses with
a row that is not full, at 360 to 1920 px, with and without the rule that cuts the last tile's colour; and one value of
200 characters in the leak trace and the slowest requests, at 390 and 1440 px. Then the Detail of the audit events: at
1280 px nothing of a table is hidden sideways, and on a phone a long code keeps 8 characters or more in a line. Then the
column kept in view: its buttons in the frame, and its edge there only while something is hidden. Then the tables whose rows
are cards on a phone, or on a tablet too (CARDED): every column with its title and each button in view, nothing hidden sideways; a pixel wider a table,
and the refresh of Administration leaves such a table alone while it is in use (IN_USE). Then two edges: the audit's
checks start at one, and nothing of an Executive figure's card runs over its padding.
Then nine lists and cards that ran past their own box, each at the width where it did (PLACES), and neighbours that touched, covered or left their line (LOOKS).
And Settings, Workers, on answers of a pipeline that was not read (UNKNOWN): its cards say "Not known", never "none".
Needs Playwright with Chromium as check_phone_fit_browser.py does (exit 77 without). One browser, pages in groups.
Run: .venv/bin/python -B tests/check_narrow_pages_browser.py"""
import asyncio
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
PLATFORM_PY = os.environ.get("LG_PLATFORM_PY") or sys.executable      # the app runs in it; this file may run in the test tools'
try:
    from playwright.async_api import async_playwright
except ImportError:
    async_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not async_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the narrow pages check")
    sys.exit(77)
sys.path.insert(0, HERE)
from narrow_pages_data import LONG_HASH, LONG_PATH, MARKUP, made_up  # noqa: E402
from sees_letters import LETTERS, letters  # noqa: E402

ORIGIN, WIDTHS, GROUPS = "http://pages.test", (360, 390, 768, 1024), 6
WIDE = {w: ("broken", "split", "over", "sight") for w in (1280, 1440)}      # two more widths, for these rows only
TILE_WIDTHS = (360, 390, 768, 1440, 1920)
DETAIL_WIDTHS = (360, 390, 768, 1280)
KEPT_WIDTHS = {("admin.html", "Users"): (360, 390, 700, 768, 1024, 1280), ("activity.html", "Access locks"): (360, 390, 1280)}
with open(os.path.join(PLAT, "audit_portal.py"), encoding="utf-8") as _fh:
    LOG_TABS = re.findall(r'\("\w+", "([^"]+)"\)', re.search(r"^TABS = \[(.*?)\]", _fh.read(), re.M | re.S)[1])      # the audit portal's tabs that show the log
KINDS = {"wide": "nothing wider than the window", "broken": "no word in a table broken into pieces", "split": "no date, time, CVE or advisory number, or address of a table on two lines", "over": "no words or label of a table over the cell beside them", "button": "every button inside its card", "sight": "no button of a table further out of sight than with the wrapping before", "empty": "no empty coloured tile"}

# tables this test never sees with rows, so their rows above say nothing about them: by id, else by class (tables of one class count as one). A table filled leaves the list, a new one is filled or named
TABLES_EMPTY = {
    **dict.fromkeys(("op-hosts", "hosts pt-combo-table", "hosts drill-table pt-list"), "an organisational pattern, opened: its window and its hosts"),
    "hosts av-ips": "an advisory's devices", "cb-table": "the busiest devices of a combination",
    "hosts lga-yes": "LG Activity's own: check_activity_page_browser.py and check_activity_profile_browser.py fill and measure it",
}
TYPES = {".css": "text/css", ".js": "application/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".json": "application/json"}
CARD = [".i-kpi[data-metric=share]", ".i-kpi[data-metric=hosts]"]      # the lists behind two figures of an analysis card
OPENS = {"index.html": [".kpi[role=button], .kpi.click", *CARD], "services.html": [".kpi[data-open=total]", *CARD], "unusual.html": [".pt-actions button"], "intelligence.html": [".it-acts button"],
         "settings.html": ["[data-st-tab=monitor]", "[data-tm=processes]", "[data-tm=users]"], "findings.html": [".bh-block .lg-btn"],
         "incident.html": ["#incGo", "#incq-data", "#incPanel .inc-fold"], "activity.html": ["[data-tab=locked]", "#visTable .au-cut-go"], "definitions.html": ["#svcTable .dz-act .primary", ".ig-rail [data-i='-2']", ".ig-rail [data-i='-3']"]}
ROLES = {"index.html", "services.html", "intelligence.html"}           # measured for the analyst and the external role too
fails, checks = [], 0
unloaded = []                     # the fonts a page of at_widths() did not get
# the map's libraries are not loaded: a stand-in that answers every call with itself
STAND_IN = """(() => { const any = () => new Proxy(function () {}, { get: (t, k) => k === Symbol.toPrimitive ? () => 0
  : k === Symbol.iterator ? function* () {} : k === "then" ? undefined : any(), apply: () => any(), construct: () => any(), set: () => true });
  window.mapboxgl = any(); window.deck = any(); })();"""
MEASURE = r"""window.lgNarrow = () => { const W = innerWidth, out = { wide: [], broken: [], over: [], button: [], split: [], sight: [], empty: [], tables: {}, words: 0, compared: 0 };
  const own = (x) => x.tagName.toLowerCase() + (x.id ? "#" + x.id : "") + (typeof x.className === "string" && x.className.trim() ? "." + x.className.trim().split(/\s+/).join(".") : "");
  const name = (e) => { const up = e.parentElement?.closest("[class], [id]"); return (up && up !== document.body ? own(up) + " > " : "") + own(e); };
  const css = (e, part) => getComputedStyle(e, part), clear = (c) => /^(transparent|rgba\(.*, 0\))$/.test(c), box = (e) => e.getBoundingClientRect();
  const shown = (e) => e.checkVisibility({ visibilityProperty: true, opacityProperty: true });
  const all = [...document.querySelectorAll("body *")].filter((e) => !e.closest("svg *, canvas") && shown(e));
  // 0. how many rows of data each table holds; the one cell that says "none" is no row
  for (const t of all.filter((e) => e.matches("table"))) out.tables[t.id || t.className.trim()] = [...t.rows].filter((x) => x.querySelectorAll(":scope > td:not([colspan])").length > 1 && shown(x)).length;
  // 1. the page and an analysis card's body scroll up and down only
  for (const s of [document.documentElement, ...document.querySelectorAll(".i-body, .m-body, .pop-body")]) if (s.scrollWidth > s.clientWidth + 1 && s.clientWidth) {
    const edge = s === document.documentElement ? W : box(s).right, kept = (e) => { for (let p = e.parentElement; p && p !== s && p !== document.body; p = p.parentElement) if (/auto|scroll|hidden|clip/.test(css(p).overflowX)) return true; };
    out.wide.push(`${own(s)} ${s.scrollWidth} px: ` + all.filter((e) => s.contains(e) && box(e).right > edge + 1 && !kept(e) && css(e).position !== "fixed").slice(-3).map((e) => `${name(e)} to ${Math.round(box(e).right)}`).join("; ")); }
  // 2. the plain words, names, figures and addresses of a cell; a longer run without a space is a code
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT), r = document.createRange();
  while (walk.nextNode()) { const n = walk.currentNode, cell = n.parentElement?.closest("td, th"); if (!cell || !/\S/.test(n.data) || !shown(n.parentElement)) continue;
    for (const run of n.data.matchAll(/\S+/g)) { if (run[0].length > 24) continue;
      for (const w of run[0].matchAll(/[\p{L}\p{M}]{2,}|\d+(?:[.,:]\d+)+/gu)) { const at = run.index + w.index, pieces = []; let last = null; out.words++;
        r.setStart(n, at); r.setEnd(n, at + w[0].length); if (r.getClientRects().length < 2) continue;
        for (let i = 0; i < w[0].length; i++) { r.setStart(n, at + i); r.setEnd(n, at + i + 1); const y = box(r).top;
          if (last === null || Math.abs(y - last) > 4) pieces.push(""); pieces[pieces.length - 1] += w[0][i]; last = y; }
        if (pieces.length > 1) out.broken.push(`${name(cell)}: ${pieces.join("|")}`); } } }
  // 2a. a date, a time, a CVE number and an address are one word each, whatever stands in them: none on two lines, also not at a hyphen
  const pieces = { date: /(?<![\w.\/-])\d{4}-\d{2}-\d{2}(?![\w-])/g, time: /(?<![\w.:])\d{2}:\d{2}(?::\d{2})?(?![\w:])/g, CVE: /CVE-\d{4}-\d{4,7}/gi, advisory: /ADV-\d{4}-\d{3,6}/g,
    address: /(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?![\w.])|(?<![\w:])(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}(?![\w:])/gi };
  for (const cell of all.filter((e) => e.matches("td, th"))) { const table = cell.closest("table"), head = table.tHead?.rows[0]?.cells[cell.cellIndex]?.textContent.trim() || `column ${cell.cellIndex + 1}`;
    const texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT); while (texts.nextNode()) { const n = texts.currentNode; if (n.parentElement.closest("td, th") !== cell || !shown(n.parentElement)) continue;
      for (const [kind, one] of Object.entries(pieces)) for (const m of n.data.matchAll(one)) { r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
        const tops = [...r.getClientRects()].filter((q) => q.width > 0).map((q) => q.top); if (Math.max(...tops) - Math.min(...tops) > 4) out.split.push({ at: `${own(table)} > ${head}`, kind, text: m[0] }); } } }
  // 2b. the parts of a cell, words and drawn boxes, against the other cells of its row; what a box inside the cell cuts off does not count
  // (the one exception: a .keep-last cell lies over its neighbours on purpose, so it is put back in its own place first)
  const kept = all.filter((e) => e.matches(".keep-last :is(td, th):last-child:not([colspan])")); kept.forEach((e) => { e.style.position = "relative"; });
  for (const cell of all.filter((e) => e.matches("td, th") && css(e).overflowX === "visible")) {
    const beside = [...cell.parentElement.cells].filter((x) => x !== cell && shown(x)).map(box), parts = document.createTreeWalker(cell, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    const cut = (n) => { for (let p = n.parentElement; p !== cell; p = p.parentElement) if (css(p).overflowX !== "visible") return true; return false; };
    const both = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1;
    while (parts.nextNode()) { const n = parts.currentNode, text = n.nodeType === Node.TEXT_NODE; if (!shown(text ? n.parentElement : n) || (text ? n.parentElement !== cell && cut(n) : cut(n))) continue;
      if (text) r.selectNodeContents(n); if ([...(text ? r : n).getClientRects()].some((q) => beside.some((b) => both(q, b)))) { out.over.push(`${name(cell)}: "${n.textContent.trim().slice(0, 30)}"`); break; } } }
  kept.forEach((e) => { e.style.position = ""; });
  // 3. a button or field against the nearest box that is drawn; a table's cells and a scrolling frame do not count
  const drawn = (e) => { const s = css(e); return !clear(s.backgroundColor) || s.backgroundImage !== "none" || (parseFloat(s.borderRightWidth) > 0 && s.borderRightStyle !== "none"); };
  for (const b of all.filter((e) => e.matches("button, a[class], summary, [role=button], input, select, textarea"))) { const q = box(b); if (!q.width) continue;
    let card = b.parentElement, rolls = false; for (; card && card !== document.body; card = card.parentElement) {
      if (/auto|scroll/.test(css(card).overflowX) && !card.matches(".i-body, .m-body, .pop-body") && card.scrollWidth > card.clientWidth) rolls = true; if (!card.matches("tr, td, th, thead, tbody") && drawn(card)) break; }
    if (card && card !== document.body && !rolls) { const c = box(card); if (q.right > c.right + 1 || q.left < c.left - 1) out.button.push(`${name(b)} "${b.textContent.trim().slice(0, 30)}" ${Math.round(q.left)}..${Math.round(q.right)}, card ..${Math.round(c.right)}`); }
    if (b.matches("button, a.pill-btn, a.lg-btn, summary")) { r.selectNodeContents(b); for (const x of r.getClientRects()) if (x.width > 1 && !b.querySelector("svg, .lgs-chev") && (x.right > q.right + 1.5 || x.left < q.left - 1.5)) { out.button.push(`words past ${name(b)} "${b.textContent.trim().slice(0, 30)}"`); break; } } }
  // 4. tiles a hairline apart on a coloured ground: the last one, or the colour it runs on with, ends the row
  for (const g of all.filter((e) => /grid|flex/.test(css(e).display) && e.children.length > 1)) { const s = css(g), gap = parseFloat(s.columnGap); if (!(gap > 0 && gap <= 3) || clear(s.backgroundColor)) continue;
    const kids = [...g.children].filter(shown), last = kids[kids.length - 1]; if (!last || !drawn(kids[0])) continue;
    const left = box(g).right - box(last).right, on = css(last, "::after");
    if (left > 6 && !(on.content !== "none" && on.position === "absolute" && parseFloat(on.width) >= left - 2 && !clear(on.backgroundColor))) out.empty.push(`${name(g)}: ${Math.round(left)} px after "${last.textContent.trim().slice(0, 20)}"`); }
  // 5. what a table's frame hides of its buttons, beside the same page without the rule that keeps words whole (the wrapping as released before it)
  const tabled = all.filter((e) => e.matches(":is(td, th) :is(button, a.pill-btn, a.lg-btn, summary, select, input)"));
  const unseen = () => tabled.map((b) => { let f = b.parentElement; while (f && !/auto|scroll/.test(css(f).overflowX)) f = f.parentElement; if (!f) return 0;
    const q = box(b), end = box(f).left + f.clientLeft + f.clientWidth; return Math.min(q.width, Math.max(0, q.right - end)); });
  const whole = [...document.styleSheets].filter((s) => (s.href || location.href).startsWith(location.origin)).flatMap((s) => [...s.cssRules]).flatMap((m) => [m, ...(m.cssRules || [])]).find((x) => x.selectorText?.includes(".table-wrap") && x.style.overflowWrap === "break-word");
  if (tabled.length && !whole) out.sight.push("the rule that keeps words whole was not found: nothing to compare with");
  if (whole) { out.compared = tabled.length; const now = unseen(); whole.style.overflowWrap = ""; const was = unseen(); whole.style.overflowWrap = "break-word";
    tabled.forEach((b, i) => { if (now[i] > was[i] + 1) out.sight.push(`${name(b)} "${b.textContent.trim().slice(0, 30)}" ${Math.round(now[i])} of ${Math.round(box(b).width)} px hidden, ${Math.round(was[i])} before`); }); }
  return out; };"""
# the tiles of an analysis: one more tile than fills the rows; how far any box around them can be scrolled sideways, with
# the rule that cuts the last tile's colour and without it
TILES = r"""() => [...document.querySelectorAll(".i-kpis")].filter((g) => g.checkVisibility()).map((g) => {
  const added = [], tracks = getComputedStyle(g).gridTemplateColumns.split(" ").filter((t) => parseFloat(t) > 0).length;
  if (tracks > 1) while (g.children.length % tracks !== 1) { const c = g.lastElementChild.cloneNode(true); g.append(c); added.push(c); }
  const over = () => { let most = 0; for (let p = g.parentElement; p; p = p.parentElement) most = Math.max(most, p.scrollWidth - p.clientWidth); return most; };
  const held = over(); g.style.overflow = "visible"; const loose = over(); g.style.overflow = ""; added.forEach((c) => c.remove());
  return { tracks, held, loose, cut: getComputedStyle(g).overflowX }; })"""
# a cell with one long value: its text inside the cell, nothing cut, and the cell's far edge reached by scrolling its frame
LONG = r"""(value) => { const td = [...document.querySelectorAll("td")].find((c) => c.textContent === value && c.checkVisibility()); if (!td) return "the value is not on the page";
  const r = document.createRange(), frame = td.closest(".table-wrap"), box = (e) => e.getBoundingClientRect(), out = []; r.selectNodeContents(td);
  const c = box(td); if ([...r.getClientRects()].some((q) => q.right > c.right + 1 || q.left < c.left - 1 || q.bottom > c.bottom + 1)) out.push("its text runs over the cell");
  if (/hidden|clip/.test(getComputedStyle(td).overflowX) && td.scrollWidth > td.clientWidth + 1) out.push("its text is cut");
  const f = box(frame), far = c.right - f.left + frame.scrollLeft; if (far > frame.scrollWidth + 1) out.push("its end cannot be reached");
  if (frame.scrollWidth > frame.clientWidth + 1 && !/auto|scroll/.test(getComputedStyle(frame).overflowX)) out.push("its frame does not scroll");
  if (f.right > innerWidth + 1 || document.documentElement.scrollWidth > innerWidth + 1) out.push("the frame is wider than the window");
  return out.join(", "); }"""
# the Detail of the audit events: what the tables' frames hide sideways, and the shortest line of a long code (its last
# line does not count): with the cell's smallest width, without it, and without its whole dates too (a date in one piece is a width of its own)
DETAIL = r"""() => { const r = document.createRange(), shown = (s) => [...document.querySelectorAll(s)].filter((e) => e.checkVisibility());
  const cells = shown("td.adm-detail"), frames = shown(".table-wrap");
  const least = () => { let few = Infinity; for (const n of cells.flatMap((c) => [...c.childNodes])) if (n.nodeType === Node.TEXT_NODE) for (const run of n.data.matchAll(/[0-9a-z]{25,}/gi)) {
    const lines = []; let last = null; for (let i = run.index; i < run.index + run[0].length; i++) { r.setStart(n, i); r.setEnd(n, i + 1); const y = r.getBoundingClientRect().top;
      if (y !== last) lines.push(0); lines[lines.length - 1]++; last = y; }
    few = Math.min(few, ...(lines.length > 1 ? lines.slice(0, -1) : lines)); } return few; };
  const held = least(), whole = cells.flatMap((c) => [...c.querySelectorAll(".one-line")]); cells.forEach((c) => { c.style.minWidth = "0"; }); const dated = least();
  whole.forEach((e) => { e.style.whiteSpace = "normal"; }); const loose = least(); [...cells, ...whole].forEach((e) => { e.style.minWidth = e.style.whiteSpace = ""; });
  return { cells: cells.length, room: Math.min(...frames.map((f) => f.clientWidth)), hidden: Math.max(...frames.map((f) => f.scrollWidth - f.clientWidth)), held, dated, loose }; }"""
# the column kept in view: with the table at its start and at its end, are its buttons in the frame, and has it its edge
KEPT = r"""async () => { const t = [...document.querySelectorAll(".keep-last")].find((e) => e.checkVisibility()); if (!t) return null;
  const f = t.closest(".table-wrap"), cell = t.querySelector("tbody td:last-child:not([colspan])"), frame = () => new Promise((done) => requestAnimationFrame(done));
  const at = async (x) => { f.scrollLeft = x; await frame(); await frame(); const end = f.getBoundingClientRect().left + f.clientLeft + f.clientWidth;
    return { seen: [...cell.querySelectorAll("button")].every((b) => b.getBoundingClientRect().right <= end + 1), edge: getComputedStyle(cell, "::before").content.startsWith('"') }; };
  const start = await at(0), end = await at(f.scrollWidth); f.scrollLeft = 0; return { hidden: f.scrollWidth - f.clientWidth, start, end }; }"""
# where the audit's checks start, those that open their evidence and those that do not; what of a figure's card on the Executive portal runs over its padding
STARTS = """() => { const at = (s) => [...document.querySelectorAll(s)].filter((e) => e.checkVisibility()).map((e) => Math.round(e.getBoundingClientRect().left)); return { open: at("button.au-check code"), plain: at("div.au-check code") }; }"""
CARDS = """() => { const cards = [...document.querySelectorAll(".mg-kpi")].filter((e) => e.checkVisibility()); return { cards: cards.length, over: cards.flatMap((c) => { const end = c.getBoundingClientRect().right - parseFloat(getComputedStyle(c).paddingRight);
  return [...c.querySelectorAll(".mg-kpi-trend > *")].filter((e) => e.getBoundingClientRect().right > end + 1).map((e) => `${e.className.baseVal ?? e.className} ${Math.round(e.getBoundingClientRect().right - end)} px`); }) }; }"""
# what runs past the room of the boxes a selector names, and how many of them are drawn
PAST = """(s) => { const boxes = [...document.querySelectorAll(s)].filter((e) => e.checkVisibility()), right = (e) => e.getBoundingClientRect().right;
  return { boxes: boxes.length, past: boxes.flatMap((g) => { const c = getComputedStyle(g), end = right(g) - parseFloat(c.borderRightWidth) - parseFloat(c.paddingRight);
    return [...g.querySelectorAll("*")].filter((e) => e.checkVisibility() && !e.closest("table, svg *") && right(e) > end + 1).map((e) => `${e.tagName.toLowerCase()}.${e.getAttribute("class") || ""} ${Math.round(right(e) - end)} px`); }) }; }"""
# two lists that need the pattern store, as org-patterns.js and intel.js build them
TICKS = """() => { const c = document.getElementById("cardPat"); c.hidden = false; c.insertAdjacentHTML("beforeend", `<div class="op-drill"><div class="op-sec"><ul class="op-ticks">${
  '<li><input type="checkbox"><label><span class="op-iname">Compromised website with a webshell</span><span class="op-n">12 hosts</span></label></li>'.repeat(2)}</ul></div></div>`); }"""
SETS = """() => document.body.insertAdjacentHTML("beforeend", `<section class="ig-modal"><div class="ig-body"><div class="ig-layout"><div class="ig-rail"></div><div class="ig-pane"><article class="ig-card ig-xcombos"><ul class="ig-xc"><li><div class="ig-xc-stat"></div><div class="ig-xc-parts">${
  '<div class="ig-xc-part"><div class="ig-xc-reps"><span class="ig-xc-rep">Accessible Remote Desktop Service</span></div></div>'.repeat(2)}</div></li></ul></article></div></div></div></section>`)"""
OPEN_REPORT = "() => [...document.querySelectorAll('.it-acts button')].find((b) => b.checkVisibility()).click()"
# what it is, its page, the tab, the width where it ran over, the box, what fills or opens it
PLACES = (("Executive, an infection's trend", "management.html", "Infections", 360, ".mg-rank-row .m", ""), ("Executive, the week behind each figure", "management.html", "", 360, ".mg-base", ""),
          ("Sender check, the standards", "audit.html", "Sender check", 360, ".sn-std", ""), ("Abused or Compromised, a report opened", "intelligence.html", "", 360, ".it-view", OPEN_REPORT),
          ("Advisory portal, a recipient and the last day", "advisory_portal.html", "", 360, ".ap-bar-l", ""), ("Review, the analyst's patterns", "review.html", "", 320, ".rv-card:has(> .rv-pats)", ""),
          ("Organisational patterns, the issues to tick", "definitions.html", "", 360, ".op-ticks", TICKS), ("Intel, the reports of an exact set", "definitions.html", "", 360, ".ig-xc-parts", SETS),
          ("Executive, the foot of a week's card", "management.html", "", 360, ".mg-base-cell", ""))
# the foot as it was: one line, whatever the width
UNWRAP = "() => document.head.insertAdjacentHTML('beforeend', '<style>.mg-base-foot { flex-wrap: nowrap !important }</style>')"
# a button of a table, the tab, the width: how much of it its frame may hide (nothing: its column is kept in view, or its rows are cards: CARDED)
REACH = (*(("definitions.html", "", f"#{t} .dz-act button", w, 0) for t in ("svcTable", "issTable", "infTable", "sevTable") for w in (1024, 1440)),
         ("definitions.html", "", "#netEdTable .dz-act button", 1024, 0), ("unusual.html", "Looking Glass asks", "#patAsks .op-openbtn", 1024, 0),
         ("unusual.html", "Known patterns", "#patKnown .op-openbtn", 1024, 0), ("unusual.html", "Organisational patterns", "#patTable .op-openbtn", 768, 0), ("unusual.html", "Abnormal issue counts", "#patShared .op-openbtn", 1024, 0),
         ("unusual.html", "Abnormal issue counts", "#patShared .op-openbtn", 1440, 0), ("account.html", "", "#pkList table button", 390, 0),
         *(("activity.html", "Access locks", f"#{t} .pill-btn", w, 0) for t in ("triedTable", "decoyTable", "visLockTable", "excTable") for w in (360, 768, 1280)),
         *((page, tab, f"#{t} .pill-btn", w, 0) for page, tab, t in (("admin.html", "Users", "invTable"), ("activity.html", "Access locks", "locksTable")) for w in (360, 390, 700)))
# how neighbours stand to each other: what is wrong, one line each, None where the page did not show the thing. What needs its own data (the bell, the quarterly report, a checksum) is a made-up piece of the page, drawn with the page's own style
BOX = "const all = (s) => [...document.querySelectorAll(s)].filter((e) => e.checkVisibility()), box = (e) => e.getBoundingClientRect(), wrong = [];"
ROLE_FREE = f"""() => {{ {BOX} const rows = all("#usersTable tbody tr"); if (!rows.length) return null; for (const tr of rows) {{ const role = tr.querySelector(".adm-role :is(select, button)"), last = tr.lastElementChild;
  if (role && box(role.checkVisibility() ? role : role.parentElement).right > box(last).left + 1) wrong.push(`${{Math.round(box(role).right)}} under ${{Math.round(box(last).left)}}`); }} return wrong; }}"""
# the port is asked in its own column and behind the destination's address (only in its own column at first: a port in two behind the address passed)
STREAM = f"""() => {{ {BOX} const cols = all(".stream-cols")[0]; if (!cols) return null; const end = box(cols).right, r = document.createRange();
  for (const s of cols.children) if (s.checkVisibility() && s.textContent && (box(s).right > end + 1 || s.scrollWidth > s.clientWidth + 1 && getComputedStyle(s).display !== "inline")) wrong.push(`title ${{s.textContent}}`);
  const row = document.createElement("div"); row.className = "row"; row.innerHTML = "<span></span>".repeat(5) + '<span class="r-ep r-dst"><span class="top"><img alt="" width="20" height="14"><span class="ip">203.0.113.6:55530</span></span></span><span class="r-proto">tcp/55530</span><span></span><span></span>'; cols.parentElement.append(row); const p = row.querySelector(".r-proto");
  for (const e of [p, cols.children[6]]) if (!e.checkVisibility()) wrong.push(`${{e === p ? "the port" : "its title"}} is not shown`);
  if (p.checkVisibility()) {{ r.selectNodeContents(p); if (r.getClientRects().length !== 1 || box(r).right > box(p.nextElementSibling).left) wrong.push("the port is on two lines, or over the next column"); }}
  const ip = row.querySelector(".ip"), texts = document.createTreeWalker(ip, NodeFilter.SHOW_TEXT); window.lgPort?.(ip);
  while (texts.nextNode()) {{ const at = texts.currentNode.data.indexOf(":55530"); if (at < 0) continue;
    r.setStart(texts.currentNode, at); r.setEnd(texts.currentNode, at + 6); if (r.getClientRects().length !== 1) wrong.push("the port behind the address is on two lines"); }}
  if (row.scrollWidth > row.clientWidth + 1) wrong.push("the row is wider than the stream"); row.remove(); return wrong; }}"""
# a name of 15 signs is on one line in the map's event list, from 1600 px on the destination's address with its port too
STREAM_NAME = f"""() => {{ {BOX} const cols = all(".stream-cols")[0]; if (!cols) return null; const r = document.createRange();
  const row = document.createElement("div"); row.className = "row"; row.innerHTML = '<span></span><span></span><span class="r-inf"><span class="swatch"></span><span class="r-inf-txt"><b>android.badbox2</b></span></span><span></span><span></span><span class="r-ep r-dst"><span class="top"><img alt="" width="20" height="14"><span class="ip">203.0.113.6:55530</span></span></span><span></span><span></span><span></span>'; cols.parentElement.append(row);
  for (const [says, e] of [["the name", row.querySelector("b")], ...(innerWidth >= 1600 ? [["the address with its port", row.querySelector(".ip")]] : [])]) {{ r.selectNodeContents(e); if (r.getClientRects().length !== 1) wrong.push(`${{says}} is on ${{r.getClientRects().length}} lines`); }}
  row.remove(); return wrong; }}"""
NAMES = f"""() => {{ {BOX} const cells = all("#svcTable .svc-name"); if (!cells.length) return null; return cells.filter((c) => box(c).width < 149).map((c) => `${{Math.round(box(c).width)}} px`); }}"""
BARS = f"""() => {{ {BOX} const lists = all(".au-bars").filter((l) => l.children.length > 1); if (!lists.length) return null; for (const l of lists) {{ const t = [...l.querySelectorAll(".au-bar-t")].map(box);
  if (Math.max(...t.map((q) => q.left)) - Math.min(...t.map((q) => q.left)) > 1 || Math.max(...t.map((q) => q.right)) - Math.min(...t.map((q) => q.right)) > 1) wrong.push(l.textContent.slice(0, 30)); }} return wrong; }}"""
FILLED = f"""() => {{ {BOX} const cards = all(".au-grid2 > .au-card"); if (cards.length < 2) return null; const end = box(cards[0].parentElement).right;
  return cards.filter((c) => !cards.some((o) => Math.abs(box(o).top - box(c).top) < 2 && box(o).right > end - 2)).map((c) => c.querySelector("h3").textContent); }}"""
PASSKEY = f"""() => {{ {BOX} const f = document.querySelector("#pkName"), b = document.querySelector("#pkAdd"); if (!f?.checkVisibility()) return null; const d = box(f).bottom - box(b).bottom; return Math.abs(d) > 1.5 ? [`${{d}} px`] : []; }}"""
WEEK = f"""() => {{ {BOX} const t = all(".wk-week")[0]; if (!t) return null; const f = t.closest(".table-wrap") || t.parentElement; return f.scrollWidth > f.clientWidth + 1 ? [`${{f.scrollWidth - f.clientWidth}} px hidden`] : []; }}"""
FIRST = f"""() => {{ {BOX} const bar = all("header.hud")[0], first = all("main > *").find((e) => box(e).height > 1); if (!bar || !first) return null; const gap = box(first).top - box(bar).bottom; return gap < 8 ? [`${{Math.round(gap)}} px`] : []; }}"""
QUARTER = f"""() => {{ {BOX} const card = document.createElement("section"); card.className = "q-card"; card.innerHTML = '<div class="q-body"><div>one</div><div>two</div></div>'; document.querySelector("main").append(card);
  const [a, b] = card.querySelectorAll(".q-body > div"), gap = box(b).top - box(a).bottom; card.remove(); return gap < 11 ? [`${{gap}} px`] : []; }}"""
BULK = f"""() => {{ {BOX} const card = document.createElement("div"); card.className = "ci-card"; card.innerHTML = '<table><tr><td>a file</td><td class="mono ci-sha">0123</td></tr></table>'; document.querySelector("main").append(card);
  const [a, b] = card.querySelectorAll("td"), off = Math.abs(box(a).top - box(b).top) > 1 || getComputedStyle(b).display !== "table-cell"; card.remove(); return off ? ["the checksum is no cell of its row"] : []; }}"""
BELL = f"""() => {{ {BOX} const p = document.createElement("div"); p.className = "lg-notif-panel"; p.innerHTML = '<div class="lg-notif-list">' + '<div class="lg-notif">A made-up word of the bell, long enough for two lines on a phone</div>'.repeat(30) + "</div>";
  document.body.append(p); const l = p.firstChild; l.scrollTop = l.scrollHeight; const q = box(l), last = box(l.lastChild), edge = box(p); if (last.bottom > q.bottom - 5 || q.bottom > edge.bottom + 1 || last.right > q.right - 5) wrong.push(`the last card ends ${{Math.round(q.bottom - last.bottom)}} px above the edge`);
  p.remove(); return wrong; }}"""
# the real list of the bell, opened anew at each width, on a page that keeps the scrollbar's place (else there is nothing to measure)
OPENED = f"""async () => {{ {BOX} const page = box(document.documentElement), bell = all(".lg-bell")[0], wait = (ms) => new Promise((r) => setTimeout(r, ms)); if (!bell || page.width >= innerWidth) return null;
  if (bell.getAttribute("aria-expanded") === "true") {{ bell.click(); await wait(400); }} bell.click(); await wait(500); const list = all(".lg-notif-panel")[0]; if (!list) return null;
  const at = box(list); if (at.left < 7 || at.right > page.right - 7) wrong.push(`${{Math.round(at.left)}} to ${{Math.round(at.right)}} px of ${{Math.round(page.right)}}`); return wrong; }}"""
BEACON = f"""() => {{ {BOX} const rows = all(".bh-table tbody tr").filter((r) => r.cells.length > 2); if (!rows.length) return null; for (const r of rows) {{
  const cells = [...r.cells], open = r.querySelector("summary"), frame = r.closest(".bh-scroll"), end = box(frame).left + frame.clientLeft + frame.clientWidth, past = Math.round(box(open).right - end);
  if (open.closest("td") !== cells[1] || r.closest("table").tHead.rows[0].cells[1].textContent !== "What the beacon says") wrong.push("what the beacon says is not the second column"); if (past > 1) wrong.push(`${{past}} px of it out of sight`);
  const host = document.createRange(); host.selectNodeContents(cells[0]); if (box(host).right > box(cells[0]).right + 1) wrong.push("the address runs over its cell");
  if (cells.some((c) => getComputedStyle(c).position === "sticky") || cells.slice(1).some((c, i) => box(cells[i]).right > box(c).left + 1)) wrong.push("a column covers another"); }}
  if (!rows.some((r) => r.cells[0].textContent.startsWith("2001:db8:"))) wrong.push("no IPv6 address to measure"); return wrong; }}"""
PASSKEYS = f"""() => {{ {BOX} const t = all("#pkList table")[0]; if (!t) return null; const f = t.closest(".table-wrap"), heads = [...t.tHead.rows[0].cells].slice(0, 3), buttons = all("#pkList td button").map(box);
  if (f.scrollWidth > f.clientWidth + 1) wrong.push(`${{f.scrollWidth - f.clientWidth}} px hidden`); if (buttons.length < 2) wrong.push("no buttons");
  const r = document.createRange(), text = (c) => {{ r.selectNodeContents(c); return box(r); }};
  for (const row of t.tBodies[0].rows) for (const side of [[...row.cells].slice(0, 3).map(text), [...row.querySelectorAll("button")].map(box)]) side.slice(1).forEach((b, i) => {{ const gap = b.left - side[i].right; if (b.top < side[i].bottom && gap < 7.5) wrong.push(`only ${{Math.round(gap)}} px between two of a row`); }});
  for (const c of [...heads, ...all("#pkList tbody td:not(:last-child)")]) {{ const a = box(c); if (!a.width || a.right > box(f).right + 1) wrong.push(`${{c.textContent}} is not in view`);
    if (buttons.some(b => b.left < a.right - 1 && b.right > a.left + 1 && b.top < a.bottom - 1 && b.bottom > a.top + 1)) wrong.push(`${{c.textContent}} under a button`); }} return wrong; }}"""
# the audit's newest changes: on a phone the time stands under its date, so the column is no wider than the date; else beside it
TIMES = f"""() => {{ {BOX} const cells = all(".au-card.wide td:first-child"); if (!cells.length) return null; const r = document.createRange();
  for (const c of cells) {{ const top = {{}}, texts = document.createTreeWalker(c, NodeFilter.SHOW_TEXT); while (texts.nextNode()) for (const [kind, one] of [["day", /\\d{{4}}-\\d\\d-\\d\\d/], ["time", /\\d\\d:\\d\\d/]]) {{
      const m = texts.currentNode.data.match(one); if (m) {{ r.setStart(texts.currentNode, m.index); r.setEnd(texts.currentNode, m.index + m[0].length); top[kind] = box(r).top; }} }}
    const under = top.time > top.day + 4; if (under !== (innerWidth <= 700)) wrong.push(`${{c.textContent}}: the time ${{under ? "under" : "beside"}} its date`); }} return wrong; }}"""
WORDS = f"""() => {{ {BOX} const names = all(".mg-legend span"); if (!names.length) return null; const r = document.createRange();
  for (const e of names) for (const w of e.textContent.matchAll(/[^\\s/]+/g)) {{ if (w[0].length > 20) continue; r.setStart(e.firstChild, w.index); r.setEnd(e.firstChild, w.index + w[0].length); if (r.getClientRects().length > 1) wrong.push(w[0]); }}
  for (const g of all(".mg-donut")) if (g.scrollWidth > g.clientWidth + 1) wrong.push(`#${{g.id}} ${{g.scrollWidth - g.clientWidth}} px too wide`); return wrong; }}"""
# the wheel (reduced motion: at once), a key and the three buttons move the map of the regions, the page stays where it is
MAP_MOVES = f"""() => {{ {BOX} const svg = all("#chMap")[0]; if (!svg?.querySelector(".rg")) return null; const at = () => svg.querySelector("g > g").getAttribute("transform"), top = scrollY, first = at(), b = box(svg), tools = all(".rm-btn");
  const changes = (what, go) => {{ const was = at(); go(); if (at() === was) wrong.push(`${{what}} does nothing`); if (scrollY !== top) wrong.push(`${{what}} moves the page`); }}, reset = () => {{ tools[2].click(); if (at() !== first) wrong.push("not as before after Reset"); }};
  if (tools.length !== 3) return ["not three buttons"]; for (const t of tools) if (box(t).right > box(svg.closest(".mg-mapwrap")).right + 1 || box(t).top < b.top - 1) wrong.push(`${{t.title}} stands outside the map`);
  changes("the wheel", () => svg.dispatchEvent(new WheelEvent("wheel", {{ deltaY: -240, clientX: b.left + b.width / 3, clientY: b.top + b.height / 3, bubbles: true, cancelable: true }})));
  changes("an arrow key", () => svg.dispatchEvent(new KeyboardEvent("keydown", {{ key: "ArrowLeft", bubbles: true, cancelable: true }}))); reset(); changes("the plus button", () => tools[0].click()); changes("the minus button", () => tools[1].click()); reset(); return wrong; }}"""
DAYS = f"""() => {{ {BOX} const said = all(".bh-facts, #mgTook, #logSince").filter((e) => /\\d{{4}}-\\d\\d-\\d\\d/.test(e.textContent)); if (!said.length) return null; const r = document.createRange();
  for (const e of said) {{ const texts = document.createTreeWalker(e, NodeFilter.SHOW_TEXT); while (texts.nextNode()) for (const m of texts.currentNode.data.matchAll(/\\d{{4}}-\\d\\d-\\d\\d/g)) {{
    r.setStart(texts.currentNode, m.index); r.setEnd(texts.currentNode, m.index + 10); if (r.getClientRects().length > 1) wrong.push(m[0]); }} }} return wrong; }}"""
TRIED = f"""() => {{ {BOX} const names = all(".au-names"); if (!names.length) return null; const t = names[0].closest("table"), wide = t.scrollWidth;
  for (const n of names) {{ if (n.querySelector("button, a, input")) wrong.push("something to press"); if (n.scrollWidth > n.clientWidth + 1) wrong.push("runs past its box"); n.style.display = "none"; }}
  if (wide > t.scrollWidth + 1) wrong.push(`the table is ${{wide - t.scrollWidth}} px wider for them`); names.forEach((n) => {{ n.style.display = ""; }}); return wrong; }}"""
ODD = f"""() => {{ {BOX} const notes = all("#logTable .adm-flag"); if (!notes.length) return null;
  for (const n of notes) {{ const points = [...n.querySelectorAll("li")]; if (!points.length || points.some((p) => getComputedStyle(p).display !== "list-item" || getComputedStyle(p).listStyleType !== "disc")) wrong.push("a reason without its bullet");
    if (innerWidth >= 1280 && box(n.closest("td")).width < 299) wrong.push(`the column is ${{Math.round(box(n.closest("td")).width)}} px`); }} return wrong; }}"""
# a long address: each of its lines but the last ends at one of its own signs
def ends_at(which, part, sign):
    return f"""() => {{ {BOX} const found = all({json.dumps(which)}).filter((e) => e.textContent.includes({json.dumps(part)})), r = document.createRange(); if (!found.length) return null; let broken = 0;
  for (const e of found) {{ const lines = [], texts = document.createTreeWalker(e, NodeFilter.SHOW_TEXT); let last = null;
    while (texts.nextNode()) for (let i = 0; i < texts.currentNode.length; i++) {{ r.setStart(texts.currentNode, i); r.setEnd(texts.currentNode, i + 1); const y = box(r).top;
      if (last === null || Math.abs(y - last) > 4) lines.push(""); lines[lines.length - 1] += texts.currentNode.data[i]; last = y; }}
    if (lines.length > 1) broken++; wrong.push(...lines.slice(0, -1).filter((x) => !/{sign}$/.test(x))); }}
  return broken ? wrong : ["no address on two lines to measure"]; }}"""


MAILS, FROM, CAME = ends_at("#usersTable .adm-name .mono", "@", "[@.]"), *(ends_at(s, "2001:db8:", ":") for s in (".bh-table tbody td:first-child", "#visTable .au-cut-go"))
MAIL_HEAD = f"""() => {{ {BOX} const heads = all(".wk-week th").filter((h) => h.textContent === "E-mails"); if (!heads.length) return null; const r = document.createRange();
  for (const h of heads) {{ r.selectNodeContents(h); const tops = [...r.getClientRects()].map((q) => q.top); if (Math.max(...tops) - Math.min(...tops) > 4) wrong.push("on two lines"); }} return wrong; }}"""
PICKS = f"""() => {{ {BOX} const picks = all("#cardNets .nb-cell .lgs"); if (!picks.length) return null; return picks.filter((p) => box(p).width < 179).map((p) => `${{Math.round(box(p).width)}} px`); }}"""


# a table whose rows are cards up to some width: every column its table has, each value beside its column's title (a name and the buttons under it), one
# line per column, what presses in the frame, nothing hidden sideways, the roles written out, the titles that sort in view. A pixel wider its cells are a table's, without titles
def carded(table, most):
    return f"""() => {{ {BOX} const t = document.querySelector("#{table}, .{table}"), f = t?.closest(".table-wrap"), rows = [...t?.tBodies[0].rows || []].filter((x) => x.checkVisibility() && x.cells.length > 1); if (!rows.length) return null;
  if (innerWidth > {most}) {{ if (getComputedStyle(t).display !== "table" || rows.some((x) => getComputedStyle(x.cells[0]).display !== "table-cell" || [...x.cells].slice(0, -1).some((c) => getComputedStyle(c, "::before").content !== "none"))) wrong.push("no table any more"); return wrong; }}
  const left = box(f).left + f.clientLeft, end = left + f.clientWidth, r = document.createRange(), heads = [...t.tHead.rows[0].cells].filter((h) => !h.hidden), out = (e) => box(e).left < left - 1 || box(e).right > end + 1;
  if (f.scrollWidth > f.clientWidth + 1) wrong.push(`${{f.scrollWidth - f.clientWidth}} px hidden sideways`);
  const press = [...t.querySelectorAll("tbody :is(button, select, input, a)")].filter((e) => e.checkVisibility()); if (!press.length && !["logTable", "visAskedTable", "visMemTable", "visExcTable"].includes(t.id)) wrong.push("nothing to press");
  for (const e of [...press, ...t.querySelectorAll("th[data-sort]")]) if (out(e) || e.matches("button, th") && box(e).width < 2) wrong.push(`out of sight: ${{e.textContent.trim().slice(0, 20) || e.tagName}}`);
  const sorts = [...t.querySelectorAll("th[data-sort]")].map(box); if (sorts.some((s) => !sorts.some((q) => Math.abs(q.top - s.top) < 2 && q.right > end - 2))) wrong.push("a line of the titles that sort ends before the frame does");
  for (const [e, role] of [[t, "table"], [t.tHead, "rowgroup"], [t.tBodies[0], "rowgroup"], [rows[0], "row"], [heads[0], "columnheader"], [rows[0].cells[0], "cell"]]) if (e.getAttribute("role") !== role) wrong.push(`no role ${{role}}`);
  for (const row of rows) {{ const cells = [...row.cells].filter((c) => !c.hidden); if (new Set(cells.map((c) => getComputedStyle(c).backgroundColor)).size > 1 || (getComputedStyle(row).backgroundColor === "rgba(0, 0, 0, 0)") === row.matches(".adm-alert")) wrong.push("the row's colour is not the whole card's"); let under = box(row).top; if (cells.length !== heads.length) wrong.push(`${{cells.length}} cells, ${{heads.length}} titles`);
    cells.forEach((c, i) => {{ const title = heads[i]?.dataset.label || heads[i]?.textContent.trim();
      if (!c.checkVisibility()) {{ if (title || c.childNodes.length) wrong.push(`${{title}}: its cell is not shown`); return; }} const said = getComputedStyle(c, "::before"), at = box(c);
      if (c.matches(".avl-tick")) {{ const card = box(row), tick = box(c.querySelector("input")), middle = (tick.top + tick.bottom) / 2, next = box(cells[i + 1]);      // no line of its own: a strip at the left of the card, its box beside the first line
        if (at.left < card.left - 1 || at.top < card.top - 1 || at.bottom > card.bottom + 1) wrong.push("a tick box outside its own card"); if (middle < next.top || middle > next.bottom) wrong.push("a tick box not beside the first line of its card");
        if (cells.some((o) => o !== c && o.checkVisibility() && box(o).left < at.right - 1)) wrong.push("a value under the tick box"); return; }}
      if (at.top < under - 1) wrong.push(`${{title}}: not on its own line`); under = at.bottom;
      if (!title && c.matches(".op-tick")) wrong.push("a tick box without a title"); if (!title) return; if (said.content.split('"')[1] !== title) {{ wrong.push(`${{title}}: its title is not shown`); return; }}
      r.selectNodeContents(c); const first = [...r.getClientRects()].find((q) => q.width > 0); if (!first || c.matches(".dz-act, .dz-name")) return;
      if (first.left < at.left + 10 + parseFloat(said.width) || first.top > at.top + 40) wrong.push(`${{title}}: its value is not beside it`); }}); }}
  return [...new Set(wrong)].slice(0, 12); }}"""


# the tick box of a card: what carded() says of each fault, and a style that makes it; the page is looked at with it and again without it
TICK_FAULTS = {"a tick box outside its own card": "#visLockTable tbody .avl-tick { left: -20px !important; }",
               "a tick box not beside the first line of its card": "#visLockTable tbody .avl-tick { top: 44px !important; }",
               "a value under the tick box": "#visLockTable tbody tr { padding-left: 0 !important; }"}
PLANTED = f"""(styles) => {{ const look = {carded("visLockTable", 1000)}, sheet = new CSSStyleSheet(); document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  return styles.map((css) => {{ sheet.replaceSync(css); const said = look(); sheet.replaceSync(""); return [said, look()]; }}); }}"""


# the people's tables on a phone, the audit and the settings' tables on a tablet too (row-cards.js)
CARDED = (("admin.html", "Users", "usersTable", 700), *(("activity.html", "Access locks", t, 700) for t in ("locksTable", "triedTable", "decoyTable", "excTable")), ("activity.html", "Access locks", "visLockTable", 1000), *(("audit.html", tab, "logTable", 900) for tab in LOG_TABS), *(("activity.html", "Access locks", t, 900) for t in ("visTable", "visMemTable", "visExcTable")),
          *(("definitions.html", "", t, 1024) for t in ("sevTable", "infTable", "issTable", "svcTable", "netEdTable")), ("settings.html", "General", "netEdTable", 1024), ("security.html", "", "ci-table", 1024),
          *(("unusual.html", tab, t, 1024) for tab, t in (("Looking Glass asks", "patAsks"), ("Known patterns", "patKnown"), ("Organisational patterns", "patTable"), ("Abnormal issue counts", "patShared"))))
ASK_ONE = "() => document.querySelector('#visTable .au-cut-go')?.click()"      # the first address's requests below the list
AS_TEXT = f"""() => {{ {BOX} const t = document.getElementById("visAskedTable"), rows = [...t.tBodies[0].rows].filter((x) => x.checkVisibility()); if (!rows.length) return null;
  if (!rows.some((x) => x.cells[2].textContent === {json.dumps(MARKUP)})) wrong.push("what was asked for is not there as it was sent");
  if (t.tBodies[0].querySelector("img, b, script, a") || document.title === "1") wrong.push("a stranger's text became markup");
  if (rows.some((x) => [...x.cells].some((c) => !c.textContent))) wrong.push("a cell with nothing in it"); return wrong; }}"""
def no_blank(which):
    return f"""() => {{ {BOX} const cells = all({json.dumps(which)}); return cells.length ? cells.filter((c) => !c.textContent).map((c) => `an empty cell: ${{c.className || c.cellIndex}}`) : null; }}"""


# what a connector receives, with made-up networks: this page's own answer has none without a database
RECEIVES = f"""() => {{ const real = window.fetch, answer = {json.dumps({"settings": {"networks": [], "cidrs": ["198.51.100.0/24"]}, "networks": [
    {"name": "Example Telecommunications Company Limited", "asns": ["64501"]}, {"name": "Example University Network", "asns": ["64502"]}, {"name": "Net Three", "asns": ["64503"]}]})};
  window.fetch = (url, ...more) => (url === "/api/settings" ? Promise.resolve(Response.json(answer)) : real(url, ...more));
  [...document.querySelectorAll("#tabConnectors button")].find((b) => b.textContent === "What it receives").click(); }}"""
CHOICES = f"""() => {{ {BOX} const picks = all(".cn-scope :is(.cn-radio, .cn-check)"), r = document.createRange(); if (picks.length !== 10) return null;
  for (const p of picks) {{ const words = p.lastChild, first = words.data.search(/\\S/), i = box(p.querySelector("input")); r.setStart(words, first); r.setEnd(words, first + 1); const c = box(r);
    if (c.top > i.bottom || c.bottom < i.top || c.left < i.right) wrong.push(`parted from its circle or box: ${{words.data.trim()}}`); }} return wrong; }}"""
ASK_LAST = "() => [...document.querySelectorAll('#visTable .au-cut-go')].at(-1)?.click()"      # the long IPv6 address
HEADED = f"""() => {{ {BOX} const e = document.getElementById("visAskedTitle"); if (!e.textContent.includes("2001:db8:")) return null;
  if (e.scrollWidth > e.clientWidth + 1) wrong.push(`${{e.scrollWidth - e.clientWidth}} px past its box`); return wrong; }}"""
LOOKS = (("Visitors, one address: up to 900 px a row is a card, each value beside its title; a pixel wider a table", "activity.html", "Access locks", (360, 390, 700, 768, 900, 901), carded("visAskedTable", 900), ASK_ONE),
         ("Visitors, one address: what a stranger sent stands as text", "activity.html", "Access locks", (390, 1280), AS_TEXT, ASK_ONE),
         ("Authentication: the day in the note beside the count on one line", "audit.html", "Authentication", (360, 390, 768, 1280), DAYS, ""),
         ("Authentication: an entry without a detail shows a dash, no empty cell", "audit.html", "Authentication", (390, 1280), no_blank("#logTable tbody td"), ""),
         ("Abnormal issue counts: an address not kept as a finding shows a dash for its days", "unusual.html", "Abnormal issue counts", (390, 768, 1280), no_blank("#patShared tbody td.num"), ""),
         ("the log: the path a confirmation was for breaks after a slash only", "audit.html", "Accounts and access", (360, 390), ends_at("#logTable tbody td:nth-child(4)", "/api/", "[/]"), ""),
         ("What a connector receives: each circle or box on one line with its first word", "settings.html", "Connectors", (360, 390, 768, 1280), CHOICES, RECEIVES),
         ("Visitors, a long IPv6 address opened: its heading stays in its box", "activity.html", "Access locks", (360, 390, 1280), HEADED, ASK_LAST),
         ("Visitors, one address: a path on two lines breaks at its own signs", "activity.html", "Access locks", (360, 390), ends_at("#visAskedTable tbody td:nth-child(3)", "/vendor/", "[/-]"), ASK_ONE), *((f"{', '.join(filter(None, (tab, t)))}: up to {most} px a row is a card with every column of the table, each value beside its title, each button in view; a pixel wider a table", template, tab,
            (*(w for w in (360, 390, 700, 768, 900, 1024) if w <= most), most + 1), carded(t, most), "") for template, tab, t, most in CARDED),
         ("Users: a mail address breaks after @ or a dot only", "admin.html", "Users", (360, 390), MAILS, ""),
         ("Network names & types: the Constituent choice keeps its room", "settings.html", "General", (360, 390, 768, 1280), PICKS, ""),
         ("Settings, Workers, the Sender check's days: \"E-mails\" on one line", "settings.html", "Workers", (360, 390), MAIL_HEAD, ""),
         ("Visitors: an IPv6 address breaks after a colon only", "activity.html", "Access locks", (360, 390, 1280), CAME, ""),
         ("the decoded beacons: an IPv6 address breaks after a colon only", "findings.html", "", (360, 390), FROM, "() => [...document.querySelectorAll('.bh-block .lg-btn')].find((b) => b.checkVisibility())?.click()"),
         ("Users: the role beside the kept buttons, not under them", "admin.html", "Users", (768,), ROLE_FREE, ""),
         ("the map's event list: titles and rows inside it, a port on one line", "index.html", "", (1280, 1440, 1600, 1920), STREAM, ""),
         ("the map's event list: a name of 15 signs on one line, from 1600 px the destination's address with its port too", "index.html", "", (1440, 1600, 1920), STREAM_NAME, ""),
         ("the services' record list: titles and rows inside it, a port on one line", "services.html", "", (1280, 1440, 1600, 1920), STREAM, ""),
         ("the services list: a report's name keeps its room", "definitions.html", "", (390, 768), NAMES, ""),
         ("the audit's bars: one start and one end in a list", "audit.html", "Overview", (360, 390, 1280), BARS, ""),
         ("the audit's cards: no empty place at the end of a line", "audit.html", "Overview", (390, 1280, 1440), FILLED, ""),
         ("the names tried at the sign-in: whole, nothing to press, the table no wider for them", "audit.html", "Authentication", (360, 390, 768), TRIED, ""),
         ("a suspicious entry: each reason a bullet, with room on a wide window", "audit.html", "Authentication", (360, 390, 768, 1280, 1440), ODD, ""),
         ("Your account: Add a passkey level with its field", "account.html", "", (1280,), PASSKEY, ""),
         ("Your account: a passkey's name, both dates and its buttons in view, clear of each other, nothing hidden sideways", "account.html", "", (360, 390, 1280), PASSKEYS, ""),
         ("the newest privileged changes: a time under its date on a phone, beside it else", "audit.html", "Overview", (360, 390, 1280), TIMES, ""),
         ("the Executive's rings: every word of up to 20 letters whole, nothing wider than its card", "management.html", "", (360, 390, 768, 1024, 1280, 1440), WORDS, ""),
         ("the Executive's map of the regions zooms and moves, the page does not", "management.html", "", (360, 390, 768, 1280), MAP_MOVES, ""),
         ("the day in the last line on one line", "management.html", "", (360, 390, 768, 1024, 1280, 1440), DAYS, ""),
         ("the decoded beacons: the day in their sentence on one line", "findings.html", "", (360, 390), DAYS, "() => [...document.querySelectorAll('.bh-block .lg-btn')].find((b) => b.checkVisibility())?.click()"),
         ("Settings, Workers, the Sender check's days: every heading in view", "settings.html", "Workers", (360, 390), WEEK, ""),
         ("the first box stands clear of the bar", "intelligence.html", "", (1600,), FIRST, ""), ("the first box stands clear of the bar", "review.html", "", (1600,), FIRST, ""),
         ("the first box stands clear of the bar", "advisory_portal.html", "", (1600,), FIRST, ""),
         ("the quarterly report: its boxes do not touch", "management.html", "", (1280,), QUARTER, ""), ("Code check: a checksum stands in its own column", "settings.html", "", (1280,), BULK, ""),
         ("the bell: its last card clear of the edge", "settings.html", "", (390,), BELL, ""),
         ("the bell's opened list: both edges inside the page, beside the scrollbar's place", "settings.html", "", (360, 390, 1280), OPENED, ""),
         ("the decoded beacons: what the beacon says is second and in view, no column covers another", "findings.html", "", (360, 390), BEACON, "() => [...document.querySelectorAll('.bh-block .lg-btn')].find((b) => b.checkVisibility())?.click()"))
HIDDEN = """(s) => { const b = [...document.querySelectorAll(s)].find((e) => e.checkVisibility()); if (!b) return null; const f = b.closest(".table-wrap"), q = b.getBoundingClientRect();
  return Math.round(Math.min(q.width, Math.max(0, q.right - f.getBoundingClientRect().left - f.clientLeft - f.clientWidth))); }"""
HEAD = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
FAULTS = HEAD + """<title>faults</title><style>@font-face { font-family: "Inter"; src: url("/static/fonts/ui.woff2") } body { margin: 0; font: 16px Inter } button { font: inherit } .card { width: 300px; border: 1px solid #000 } .row { display: flex } .row button { white-space: nowrap; flex: none }
  td { overflow-wrap: anywhere } @media all { .table-wrap td { overflow-wrap: break-word } } .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1px; background: #888 } .grid p { background: #fff; margin: 0 }</style></head><body>
  <div class="card"><div class="row"><button>Download the whole report</button><button>Explain all the names</button></div></div>
  <div style="width: 60px"><table><tr><td>Longname</td><td>Management</td><td>Administrator</td></tr></table></div>
  <div style="width: 30px"><table><tr><td>2026-12-20 14:55 CVE-2026-12345 ADV-2026-001 203.0.113.241</td></tr></table></div>
  <table class="keep-last"><tr><td style="max-width: 90px; white-space: nowrap">203.0.113.241 <b>A long label</b></td><td>4,321</td></tr></table>
  <div class="table-wrap" style="width: 160px; overflow-x: auto"><table><tr><td>Administrator</td><td>Management</td><td><button>Delete</button></td></tr></table></div>
  <div class="grid"><p>1</p><p>2</p><p>3</p></div><div style="width: 900px">wide</div></body></html>"""


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


def app_pages(roles="admin,analyst,external"):
    """What page_render.py makes of every page with the platform's own Python."""
    with tempfile.TemporaryDirectory(prefix="lg-narrow-pages-") as tmp:
        out = os.path.join(tmp, "pages.json")
        r = subprocess.run([PLATFORM_PY, "-B", os.path.join(HERE, "page_render.py"), out, roles], capture_output=True, text=True, timeout=300)
        if r.returncode or not os.path.exists(out):
            ok("the app gives its pages to the check", False, f"exit {r.returncode}: {r.stderr[-300:]}")
            return {"pages": [], "answers": {}}
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)


def every_table():
    """Every table of the templates and scripts: its id, else its class."""
    out = set()
    for f in glob.glob(os.path.join(PLAT, "templates", "*.html")) + glob.glob(os.path.join(PLAT, "static", "js", "*.js")):
        with open(f, encoding="utf-8") as fh:
            for tag, cls in re.findall(r'<table\b([^>]*)>|el\("table"(?:, "([^"]*)")?\)', fh.read()):
                got = re.search(r'\bid="([^"]*)"', tag) or re.search(r'\bclass="([^"]*)"', tag)
                out.add(got[1] if got else cls)
    return out


def table_page():
    """Every table class the scripts and pages use, in its frame, with plain words in eight columns."""
    texts = {f: open(f, encoding="utf-8").read() for f in sorted(glob.glob(os.path.join(PLAT, "static", "js", "*.js")) + glob.glob(os.path.join(PLAT, "templates", "*.html")))}
    names = sorted({m for t in texts.values() for m in re.findall(r'(?:el\("table", |<table class=)"([\w -]+)"', t)})
    frame = {"bh-table": "bh-scroll", "cb-table": "cb-table-wrap", "hosts drill-table it-table": "it-tablewrap", "": "pt-devices"}
    cells = "".join(f"<td{c}>{w}</td>" for c, w in (("", "Example-Researcher Longname"), (' class="mono"', "203.0.113.241"), ("", "Management Administrator"), ("", "Example Telecommunications Company"),
                                                     (' class="mono"', "2026-12-20 14:55"), ("", "Password accepted at sign-in"), ("", "Exampleland"), ("", "Suspicious")))
    css = "".join(f'<link rel="stylesheet" href="/static/css/{os.path.basename(f)}">' for f in sorted(glob.glob(os.path.join(PLAT, "static", "css", "*.css")), key=lambda f: (not f.endswith("/app.css"), f))
                  if not f.endswith("/auth.css"))
    body = "".join(f'<section class="st-card au-card"><h3>{n or "plain"}</h3><div class="{frame.get(n, "table-wrap")}"><table class="{n}"><tbody><tr>{cells}</tr></tbody></table></div></section>' for n in [*names, ""])
    return names, f'{HEAD}<title>tables</title>{css}</head><body class="settings-page"><main class="st-main">{body}</main></body></html>'


def server(pages, own):
    """The answers to one browser context: a page, a file of static/, a made-up answer; nothing leaves the machine."""
    async def give(route):
        url = urlsplit(route.request.url)
        path = url.path
        if f"{url.scheme}://{url.netloc}" != ORIGIN:
            return await (route.fulfill(content_type="application/javascript", body="") if route.request.resource_type == "script" else route.abort())
        if path in pages:
            return await route.fulfill(content_type="text/html; charset=utf-8", body=pages[path].replace("<head>", f'<head><meta name="lg-measured" content="{path}">', 1))
        if route.request.is_navigation_request():      # a page that goes on by itself (the welcome) stays: 204 keeps the document
            return await route.fulfill(status=204)
        file = os.path.normpath(PLAT + path)
        if file.startswith(os.path.join(PLAT, "static") + os.sep) and os.path.isfile(file):
            return await route.fulfill(content_type=TYPES.get(os.path.splitext(file)[1], "application/octet-stream"), path=file)
        mine = json.loads(json.dumps(own.get(path)))
        body = made_up(path, url.query, mine) if path.startswith("/api/") else None
        body = mine if body is None else body
        await route.fulfill(status=404 if body is None else 200, content_type="application/json", body=json.dumps(body or {}))
    return give


async def measured(pg, seen, where):
    for w in (*WIDTHS, *WIDE):
        await pg.set_viewport_size({"width": w, "height": 844})
        m = await pg.evaluate("() => new Promise((done, no) => requestAnimationFrame(() => { try { done(lgNarrow()); } catch (e) { no(e); } }))")
        seen["words"] += m["words"]
        for table, n in m["tables"].items():
            seen["tables"][table] = max(n, seen["tables"].get(table, 0))
        seen["at"].add(await pg.evaluate(WHICH))
        seen["compared"] += m["compared"] if "sight" in WIDE.get(w, KINDS) else 0
        for kind in WIDE.get(w, KINDS):
            seen[kind] += [f"{w} px{where}: {x}" for x in m[kind]]


WHICH = "() => document.querySelector('meta[name=lg-measured]')?.content || location.href"      # the mark server() gave the document
TABS = "main [role=tab], .st-tabs button"
# the page's own fonts, those it has not used yet too: which did not load
FONTS = "async () => { const all = [...document.fonts], said = await Promise.allSettled(all.map((f) => f.load())); return all.filter((f, i) => said[i].status === 'rejected').map((f) => f.family); }"


async def walk(browser, give, path, template, opens):
    """One page: each tab, then each analysis card, measured at each width."""
    ctx = await browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True, reduced_motion="reduce")
    await ctx.route("**/*", give)
    await ctx.add_init_script(MEASURE + STAND_IN)
    pg, seen = await ctx.new_page(), {**{k: [] for k in KINDS}, "words": 0, "compared": 0, "unopened": [], "tiles": [], "tables": {}, "at": set()}
    await pg.goto(ORIGIN + path, wait_until="load")
    try:
        await pg.wait_for_function("() => !document.documentElement.classList.contains('lg-arriving') && !document.querySelector('#lgTransition')?.checkVisibility({ opacityProperty: true })", timeout=8000)
        await pg.wait_for_load_state("networkidle", timeout=8000)
    except Exception as e:  # noqa: BLE001 - a page that never settles is a row that says so
        seen["unopened"].append(f"the page does not settle: {str(e)[:80]}")
    seen["unopened"] += [f"the font {f} did not load" for f in await pg.evaluate(FONTS)]
    for t in range(max(1, await pg.locator(TABS).count())):
        tab = await pg.evaluate("([s, t]) => { const b = document.querySelectorAll(s)[t]; if (b && !b.checkVisibility()) return null; b?.click(); return b ? `, ${b.textContent.trim().slice(0, 24)}` : ''; }", [TABS, t])
        if tab is None:
            continue
        await pg.wait_for_timeout(200 if tab else 0)
        await pg.evaluate("() => document.querySelectorAll('main details').forEach((d) => { d.open = true; })")
        await measured(pg, seen, tab)
    for control in opens:
        if not await pg.evaluate("(s) => { const b = [...document.querySelectorAll(s)].find((x) => x.checkVisibility()); b?.click(); return Boolean(b); }", control):
            seen["unopened"].append(control)
            continue
        await pg.wait_for_timeout(450)
        await measured(pg, seen, f", {control}")
    for w in TILE_WIDTHS if template in ROLES else ():
        await pg.set_viewport_size({"width": w, "height": 900})
        seen["tiles"] += [{"width": w, **t} for t in await pg.evaluate(TILES)]
    await ctx.close()
    return seen


async def at_widths(browser, give, path, tab, widths, script, value=None, act=""):
    """What a script says of one tab of a page, at each width."""
    ctx = await browser.new_context(viewport={"width": 390, "height": 844}, reduced_motion="reduce")
    await ctx.route("**/*", give)
    pg, said = await ctx.new_page(), {}
    await pg.goto(ORIGIN + path, wait_until="networkidle")
    unloaded.extend(f"{path}: {f}" for f in await pg.evaluate(FONTS))
    await pg.evaluate("([s, t]) => [...document.querySelectorAll(s)].find((b) => b.textContent.includes(t))?.click()", [TABS, tab])
    if act:
        await pg.wait_for_timeout(400)      # the tab may draw its list again: what the act opens would go with the old one
        await pg.evaluate(act)
    await pg.wait_for_timeout(800)
    for w in widths:
        await pg.set_viewport_size({"width": w, "height": 844})
        await pg.evaluate("() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))")      # row-cards.js hears of a new width with the next frame
        said[w] = await pg.evaluate(script, value)
    await ctx.close()
    return said


# the refresh Administration makes every 30 seconds, kept so that it can be run at once; its table; what makes it "in use" (admin.js inUse)
REFRESH = "(() => { const real = window.setInterval; window.lgRefresh = []; window.setInterval = (f, ms, ...more) => { if (ms === 30000) window.lgRefresh.push(f); return real(f, ms, ...more); }; })()"
IN_USE = (("Users", "usersTable"),)
USES = {"the keyboard": lambda b: b.focus(), "the pointer": lambda b: b.hover(), "a request": lambda b: b.evaluate("(e) => { e.disabled = true; }"), "nothing": lambda b: b.evaluate("() => {}")}


async def in_use(browser, give, path):
    """{table: {what uses it: [its row is a card, its button is still there after a refresh]}} at 390 px."""
    ctx = await browser.new_context(viewport={"width": 390, "height": 844}, reduced_motion="reduce")
    await ctx.route("**/*", give)
    await ctx.add_init_script(REFRESH)
    pg, said = await ctx.new_page(), {}
    await pg.goto(ORIGIN + path, wait_until="networkidle")
    for tab, table in IN_USE:
        await pg.evaluate("([s, t]) => [...document.querySelectorAll(s)].find((b) => b.textContent.includes(t)).click()", [TABS, tab])
        await pg.wait_for_timeout(400)
        said[table] = {}
        for what, use in USES.items():
            button = await pg.query_selector(f"#{table} tbody .pill-btn")
            await use(button)
            card = await button.evaluate("(b) => getComputedStyle(b.closest('tr')).display === 'block'")
            await pg.evaluate("() => window.lgRefresh.forEach((f) => f())")
            await pg.wait_for_timeout(400)
            said[table][what] = [card, await button.evaluate("(b) => b.isConnected")]
            await button.evaluate("(b) => { b.disabled = false; document.activeElement?.blur(); }")
            await pg.mouse.move(0, 0)
    await ctx.close()
    return said


# Settings, Workers, when the pipeline was not read: its three answers as pipeline_settings.py gives them, and the words the two cards then say
TOP, UNREAD = "the reason is at the top of this page", "the pipeline's sender check could not be read"
NOT_READ = {"not_written": True}
READ = {"found": True, "provider": "imap", "unlocked": False, "unlocked_for": 0, "groups": [], "fields": [], "api": {}}      # the tab then says "Locked."
UNKNOWN = (*((why, {"found": False, "message": f"Made up: {why}.", **more}, {"found": False, **more}, {"held": [], **more}, TOP)
             for why, more in (("the folder is not used", NOT_READ), ("the folder cannot be read", NOT_READ), ("nothing is written yet", NOT_READ), ("no pipeline here", {}))),
           ("its settings are read, its sender check is not", READ, {"found": False}, {"held": []}, UNREAD),
           ("all is read, and nothing is held or checked", READ, {"found": False, "mode": "log"}, {"held": [], "mode": "log"}, None))


async def unknown(browser, give, path):
    """What the tab says for each of UNKNOWN: whether the reason is in view, and the words of the two cards."""
    said = []
    for _why, settings, week, held, _words in UNKNOWN:
        ctx = await browser.new_context(viewport={"width": 390, "height": 844}, reduced_motion="reduce")
        await ctx.route("**/*", give)
        for name, answer in (("settings", settings), ("sender-week", week), ("held", held)):
            await ctx.route(f"**/api/pipeline/{name}", lambda route, _request, answer=answer: route.fulfill(content_type="application/json", body=json.dumps(answer)))
        pg = await ctx.new_page()
        await pg.goto(ORIGIN + path, wait_until="networkidle")
        await pg.evaluate("(s) => [...document.querySelectorAll(s)].find((b) => b.textContent.includes('Workers'))?.click()", TABS)
        await pg.wait_for_timeout(800)
        said.append(await pg.evaluate("() => ['wkBody', 'wkWeek', 'wkHeld'].map((id) => { const e = document.getElementById(id); return e?.checkVisibility() ? e.innerText : ''; })"))
        await ctx.close()
    return said


def unknown_rows(said):
    """A card that was not read says so; "none" is said only where it was read."""
    print("Settings, Workers: what is not known is not called none")
    for (why, settings, _week, _held, words), (top, *cards) in zip(UNKNOWN, said):
        none = ["No report e-mail has been checked yet" in cards[0], "None held back" in cards[1]]
        if words:
            ok(f"{why}: both cards say it is not known", none == [False, False] and all(f"Not known: {words}" in c for c in cards) and settings.get("message", "Locked.") in top, [top[:80], *cards])
        else:
            ok(f"{why}: both cards say none", none == [True, True] and not any("Not known" in c for c in cards), cards)


def kept_rows(kept):
    """The rows of the column kept in view; on a phone the rows are cards, so nothing is hidden."""
    print("the column kept in view")
    there = {"seen": True, "edge": False}
    for tab, at in kept.items():
        for w, said in at.items():
            if w == 1280 or w <= 700:
                ok(f"{tab}, at {w} px: nothing is hidden, so no edge", said and said["hidden"] <= 1 and said["start"] == there, said)
            else:
                ok(f"{tab}, at {w} px: the buttons stay in view, with an edge that goes at the end", said and said["hidden"] > 1 and said["start"] == {"seen": True, "edge": True} and said["end"] == there, said)


async def main():
    names, tables = table_page()
    app = await asyncio.to_thread(app_pages)
    todo = {"/faults": ("faults", "", []), "/tables": ("tables", "", [])}
    pages = {"/faults": FAULTS, "/tables": tables}
    for i, p in enumerate(app["pages"]):
        if p["role"] == "admin" or p["template"] in ROLES:
            pages[f"/page/{i}"], todo[f"/page/{i}"] = p["html"], (p["template"], p["role"], OPENS.get(p["template"], []))
    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        blind = await letters(await browser.new_page())
        give, turn = server(pages, app["answers"]), asyncio.Semaphore(GROUPS)

        async def one(path):
            async with turn:
                return await walk(browser, give, path, todo[path][0], todo[path][2])
        order = sorted(todo, key=lambda path: -pages[path].count('role="tab"'))      # the longest walks first
        found = dict(zip(order, await asyncio.gather(*map(one, order))))
        own = {todo[p][0]: p for p in todo if todo[p][1] == "admin"}
        audit = own.get("audit.html", "/faults")
        trace = await at_widths(browser, give, audit, "Trace a leak", (390, 1440), LONG, LONG_HASH,
                                "() => { document.getElementById('trText').value = 'made up'; document.getElementById('trGo').click(); }")
        slow = await at_widths(browser, give, own.get("settings.html", "/faults"), "Task monitor", (390, 1440), LONG, LONG_PATH)
        details = {tab: await at_widths(browser, give, audit, tab, DETAIL_WIDTHS, DETAIL) for tab in ("Overview", "Authentication")}
        starts = await at_widths(browser, give, audit, "Overview", (390, 1280), STARTS)
        cards = await at_widths(browser, give, own.get("management.html", "/faults"), "", (390, 1280, 1440), CARDS)
        kept = {tab: await at_widths(browser, give, own.get(page, "/faults"), tab, widths, KEPT) for (page, tab), widths in KEPT_WIDTHS.items()}

        async def place(template, tab, w, box, act):
            async with turn:
                return (await at_widths(browser, give, own.get(template, "/faults"), tab, (w,), PAST, box, act))[w]
        places = await asyncio.gather(*(place(*p[1:]) for p in PLACES))
        reach = [(await at_widths(browser, give, own.get(t, "/faults"), tab, (w,), HIDDEN, box))[w] for t, tab, box, w, _most in REACH]
        looks = [await at_widths(browser, give, own.get(t, "/faults"), tab, widths, script, None, act) for _says, t, tab, widths, script, act in LOOKS]
        foot, planted = await asyncio.gather(place("management.html", "", 360, ".mg-base-cell", UNWRAP),
                                             at_widths(browser, give, own.get("activity.html", "/faults"), "Access locks", (390,), PLANTED, [*TICK_FAULTS.values()]))
        used = await in_use(browser, give, own.get("admin.html", "/faults"))
        cards_say = await unknown(browser, give, own.get("settings.html", "/faults"))
        await browser.close()
    faults, listed = found.pop("/faults"), found.pop("/tables")
    print("the measure itself")
    ok(LETTERS, not blind, blind)
    unloaded.extend(faults["unopened"] + listed["unopened"])
    ok("the made-up pages, and those opened for one tab, have their fonts", not unloaded, unloaded)
    for kind, says in KINDS.items():
        ok(f"a made-up fault is named: {says}", faults[kind], faults)
    ok("a date, a time, a CVE number, an advisory's and an address on two lines are each named", all(any(f"'{k}'" in x for x in faults["split"]) for k in ("date", "time", "CVE", "advisory", "address")), faults["split"])
    print("every table class with plain words")
    ok(f"the table classes were found ({len(names)})", len(names) > 12, names)
    ok("no word in a table broken into pieces", listed["words"] and not listed["broken"], listed["broken"][:8])
    ours = [x for x in listed["split"] if ".adm-table" in x]
    ok("no date or address on two lines in the accounts' and audit tables", listed["words"] and not ours, ours[:8])
    ok("no words or label of a table over the cell beside them", listed["words"] and not listed["over"], listed["over"][:8])
    print("the pages")
    ok(f"the admin's pages were found ({sum(r == 'admin' for _t, r, _o in todo.values())})", sum(r == "admin" for _t, r, _o in todo.values()) > 15)
    for path, seen in found.items():
        template, role, _o = todo[path]
        ok(f"{template}, {role}: the document measured is {template} itself", seen["at"] == {path}, seen["at"])
        ok(f"{template}, {role}: every card opened", not seen["unopened"], seen["unopened"])
        for kind, says in KINDS.items():
            ok(f"{template}, {role}: {says}", not seen[kind], f"{len(seen[kind])}: " + "; ".join(seen[kind][:4]))
    compared = sum(s["compared"] for s in found.values())
    ok(f"the rule that keeps words whole was found, and {compared} buttons of tables compared with and without it", compared)

    print("the last tile's colour stays in its row")
    for path, seen in found.items():
        template, role, _o = todo[path]
        if template in ROLES:
            tiles = [t for t in seen["tiles"] if t["tracks"] > 1]
            ok(f"{template}, {role}: a row of tiles that is not full makes nothing wider at {', '.join(map(str, TILE_WIDTHS))} px", {t["width"] for t in tiles} == set(TILE_WIDTHS) and all(t["held"] <= 1 for t in tiles), seen["tiles"])
            ok(f"{template}, {role}: .i-kpis cuts it: without its overflow rule the same tiles run over at every width", tiles and all(t["loose"] > 1 and t["cut"] == "hidden" for t in tiles), seen["tiles"])
    print("one value of 200 characters without a space")
    for says, said in (("Trace a leak, What", trace), ("the slowest requests, Request", slow)):
        for w, wrong in said.items():
            ok(f"{says}, at {w} px: inside its cell, whole, and reached", not wrong, wrong)
    print("the Detail of the audit events")
    for tab, at in details.items():
        ok(f"{tab}: nothing of a table is hidden sideways at 1280 px", at[1280]["cells"] and at[1280]["hidden"] <= 1, f"{at[1280]['hidden']} px hidden; {at}")
        ok(f"{tab}: a long code keeps 8 characters or more in a line at 360 and 390 px", all(8 <= at[w]["held"] <= 200 for w in (360, 390)), at)
        if tab == "Overview":            # the log's rows are cards there (CARDED): a line has the card's width
            ok(f"{tab}: its smallest width does that: without it a line is shorter", all(at[w]["loose"] < 8 and at[w]["dated"] < at[w]["held"] for w in (360, 390)), at)
    kept_rows(kept)
    for table, at in used.items():
        ok(f"{table}, its rows as cards: a refresh leaves it alone while the keyboard, the pointer or a request is in it, and draws it anew else",
           at == {what: [True, what != "nothing"] for what in USES}, at)
    unknown_rows(cards_say)
    print("two edges")
    for w, at in starts.items():
        ok(f"the audit's checks, at {w} px: all start at one edge, with evidence to open or without", at["open"] and at["plain"] and len({*at["open"], *at["plain"]}) == 1, at)
    for w, at in cards.items():
        ok(f"the Executive's figures, at {w} px: the trend, the average and the grade stay inside the card's padding", at["cards"] and not at["over"], at)
    print("lists and cards inside their own box")
    for (_t, _tab, box, w, most), hides in zip(REACH, reach):
        ok(f"{box}, at {w} px: no more than {most} px of it out of sight", hides is not None and hides <= most, hides)
    for (says, template, *_), at in zip(LOOKS, looks):
        for w, wrong in at.items():
            ok(f"{template}, at {w} px: {says}", wrong == [], wrong)
    for says, (said, after) in zip(TICK_FAULTS, planted[390]):
        ok(f"planted in the locked visitors' cards, at 390 px: {says}: named, and no other fault of the box; clean without it", [x for x in said or [] if x in TICK_FAULTS] == [says] and after == [], [said, after])
    for (says, _t, _tab, w, *_), at in zip(PLACES, places):
        ok(f"{says}, at {w} px: nothing runs past its box", at["boxes"] and not at["past"], at)
    ok("the foot of a week's card in one line, as it was, at 360 px: runs past its box, and is named", any("small" in x for x in foot["past"]), foot)
    filled, tables = {t.replace(" keep-last", "") for s in found.values() for t, n in s["tables"].items() if n}, every_table()
    ok(f"{len(tables & filled)} of the {len(tables)} tables of the pages and scripts held rows to measure; the {len(TABLES_EMPTY)} others are named (TABLES_EMPTY)", tables - filled == set(TABLES_EMPTY),
       {"empty, not named": sorted(tables - filled - set(TABLES_EMPTY)), "named, but filled or gone": sorted(set(TABLES_EMPTY) - (tables - filled))})
    ok("the audit portal's tables and the analysis card held words to measure", all(any(todo[p][0] == t and s["words"] > 300 for p, s in found.items()) for t in ("audit.html", "index.html")), {todo[p][0]: s["words"] for p, s in found.items()})
    print(f"\n{checks - len(fails)}/{checks} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
