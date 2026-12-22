#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A read or an action that failed is said on the page, with a way to try again; never silence, never "empty" or "done"
in its place. No database, no network: node runs the pages' own functions (tests/page_harness.py) on answers that fail.

1. loader.js: a promise nothing caught stays an error in the console with one plain line, once for each error; a stopped
   request and a stopped page animation are no errors; nothing is put on the page.
2. Combinations: an answer that cannot be read (200, not JSON) ends the look-up, the search, the network filter and the
   reading of the search's state in words, Search works again; a map file that was lost is said with Retry and asked for again; a country without a map stays silent.
   A download whose search has expired: the search is run again once, and one network's file is never replaced by the whole search's.
3. Services: the same for the regions map.
4. Settings (the country's map and matches), notes, address ranges, offline sources, the cards on Definitions: what could not be read or saved is said.
5. Sign-in, the management map, the logo tool, dates: an answer, a map file, a picture or a date that cannot be read.
6. An analyst code's page: the categories that could not be counted are said so, never "none"; there and on Findings an
   answer that cannot be read is said, and a list already on the page stays.
7. In the scripts: Lock now, the settings, the network list, the services list, the two page starts; the search fields' names.
Run: tests/check_failures_said.py   (its own #! line: compiled files kept away from the code)"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info and not cond else ""))


if not H.NODE:
    print("SKIPPED: no node to run the page with"); sys.exit(77)

# fetch answers what `answer` says: each block below has its own functions, so the names never meet
HEAD = r"""
let answer = null, calls = 0;
const unread = { ok: true, status: 200, json: async () => { throw new SyntaxError("Unexpected token '<'"); } };
const status = (n, d) => ({ ok: n < 400, status: n, json: async () => d || {} });
window.LGLoader = { errorText: () => "PLAIN WORDS.", ready() {}, focusOn(to) { out.focus = to && (to.id || to.textContent); } };
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const fmt = (n) => String(n);
const pause = () => new Promise((r) => setTimeout(r, 5));
const out = {};
(async () => {
  const fetch = async () => { calls++; if (typeof answer === "function") return answer(); if (answer === "net") throw new TypeError("Failed to fetch"); return answer; };
"""
FOOT = r"""
  await pause(); out.errs = ERRS; console.log(JSON.stringify(out));
})().catch((e) => console.log(JSON.stringify({ fatal: String(e && e.stack) })));
"""


def play(what, js):
    o, raw = H.run(HEAD + js + FOOT)
    ok(f"{what}: the page's own code runs", bool(o) and "fatal" not in o, (o or {}).get("fatal") or raw[-400:])
    ok(f"{what}: no error is left uncaught", not (o or {}).get("errs"), (o or {}).get("errs"))
    return o or {}


print("1. The last handler (loader.js)")
L = H.page_src("loader.js")
ok("loader.js listens for promises nothing caught", 'window.addEventListener("unhandledrejection", uncaught);' in L)
o = play("loader.js", H.extract(L, ["told", "uncaught"]) + r"""
  const said = []; const warn = console.warn; console.warn = (...a) => said.push(a);
  const one = (reason) => { let stopped = false; const n = said.length; uncaught({ reason, preventDefault() { stopped = true; } }); return [stopped, said.length - n]; };
  const err = (name, message) => { const e = new Error(message); e.name = name; return e; };
  out.fault = one(err("TypeError", "x is not a function")); out.again = one(err("TypeError", "x is not a function"));
  out.abort = one(err("AbortError", "The user aborted a request.")); out.skip = one(err("AbortError", "Transition was skipped"));
  out.state = one(err("InvalidStateError", "Transition was aborted because of invalid state"));
  out.slow = one(err("TimeoutError", "Transition was aborted because of timeout in DOM update"));
  out.timeout = one(err("TimeoutError", "The operation timed out.")); out.none = one(undefined); out.text = one("words");
  out.page = document.body.children.length; for (let i = 0; i < 60; i++) one(err("Error", "n" + i)); out.most = said.length;
  console.warn = warn;
""")
ok("a fault: the browser's own console error stays, with one line in plain words", o.get("fault") == [False, 1], o.get("fault"))
ok("...the same fault again: no second line", o.get("again") == [False, 0], o.get("again"))
for k, label in (("abort", "a request that was stopped"), ("skip", "a page animation that was skipped"),
                 ("state", "...stopped by the page's state"), ("slow", "...stopped because it took too long")):
    ok(f"{label} is no error", o.get(k) == [True, 0], o.get(k))
ok("a request that took too long is still an error", o.get("timeout") == [False, 1], o.get("timeout"))
ok("a promise refused with nothing, or with words, is handled too", o.get("none") == [False, 1] and o.get("text") == [False, 1],
   (o.get("none"), o.get("text")))
ok("nothing is put on the page, and never more than 20 lines", o.get("page") == 0 and o.get("most") == 20, (o.get("page"), o.get("most")))

o = play("the keyboard after Retry", "  const X = {\n" + L[L.find("    focusOn(to, pressed) {"):L.find("    /** The words a page shows for a caught error")] + r"""  };
  const pressed = el("button"), other = el("button"), head = el("h3"), got = []; for (const n of [other, head]) n.focus = () => got.push(n.tag);
  const from = (at, to) => { got.length = 0; document.activeElement = at; X.focusOn(to, pressed); return got.length; };
  out.moved = [from(document.body, head), from(pressed, other)]; out.tab = [head.tabIndex, other.tabIndex === undefined];
  out.kept = [from(other, head), from(document.body, null)];
""")
ok("the place is given when the person is still there, never taken from somewhere else", o.get("moved") == [1, 1] and o.get("kept") == [0, 0], o)
ok("...a heading can take the focus, and stays out of the Tab order", o.get("tab") == [-1, True], o.get("tab"))

print("2. Combinations (combos.js)")
C = H.page_src("combos.js")
o = play("look-up and search", r"""
  const $ = (id) => document.getElementById(id);
  let entry = { old: 1 }, job = null, timer = null, lookSeq = 0, ended = 0, shown = 0; const CODE_RX = /^LG-/;
  const say = (n, t) => { n.textContent = t; }, done = () => {}, failed = () => { ended++; }, show = () => { shown++; };
  const drawEntry = (d) => { for (const x of d.parts) $("cbEntry").append(x); };
""" + H.extract(C, ["look", "poll"]) + r"""
  answer = unread; await look("LG-C-00000001"); out.look = $("cbCodeMsg").textContent; out.entry = entry;
  answer = status(404, { error: "No such code." }); await look("LG-C-00000001"); out.refused = $("cbCodeMsg").textContent;
  job = "j1"; answer = unread; await poll(); out.poll = lines($("cbLog")); out.ended = ended; out.shown = shown;
""")
ok("a code's answer that cannot be read: said, and no half card", o.get("look") == "The connection was interrupted. Try again."
   and o.get("entry") is None, o)
ok("...a refusal keeps the server's own words", o.get("refused") == "No such code.", o.get("refused"))
ok("a search's answer that cannot be read: said, and the search ends (Search can be pressed again)",
   o.get("poll") == ["The connection was interrupted. Search again."] and o.get("ended") == 1 and o.get("shown") == 0, o)
o = play("the network filter", r"""
  const $ = (id) => document.getElementById(id), drawn = [], figures = (s) => drawn.push(s.devices); let job = "j1", full = { devices: 88, records: 100 };
  $("cbNet").options = [];
""" + H.extract(C, ["filterBar"]) + r"""
  const pick = () => { filterBar({ devices: 88, networks_all: [{ label: "NetA", asn: 64500, devices: 3, records: 4 }] }); const sel = $("cbFilter").querySelector("select");
    drawn.length = 0; sel.value = "NetA"; sel.fire("change"); };
  const seen = () => [[...drawn], $("cbFilter").querySelector(".cb-filter-note").textContent];
  answer = unread; pick(); await pause(); out.unread = seen(); answer = { ...unread, ok: false, status: 500 }; pick(); await pause(); out.server = seen();
  answer = status(200, { summary: { devices: 3, records: 4 } }); pick(); await pause(); out.read = seen();
  let come = null; answer = () => new Promise((yes) => { come = yes; }); const late = async (now) => { job = "j1"; pick(); job = now; come(status(200, { summary: { devices: 3, records: 4 } })); await pause(); return drawn.length; };
  out.late = [await late("j2"), await late(null), await late("j1")];
""")
ok("one network's figures that cannot be read: said, the figures stay, never '0 of 88 devices'",
   o.get("unread") == [[], "The connection was interrupted. Pick the network again."], o.get("unread"))
ok("...a server error keeps its number; an answer is drawn", o.get("server") == [[], "Could not filter (HTTP 500)"]
   and (o.get("read") or [None])[0] == [3] and "3 of 88 devices" in o["read"][1], o)
ok("one network's figures that come after another code was looked up or searched are not drawn over it", o.get("late") == [0, 0, 1], o.get("late"))
o = play("a download whose search has expired", r"""
  const $ = (id) => document.getElementById(id), ns = $("cbNet"); Object.defineProperty(ns, "options", { get() { return this.children; } });
  let entry = {}, job = "j1", autoDownload = null, starts = 0, next = null, reply = null, got = [], told = [];
  window.LGConfirmList = { tell: async (x) => { told.push(x.text); } };
  window.LGLoader.download = async (url) => { got.push(url.replace("/api/combos/search/", "")); return reply(url); };
  const start = () => { if (++starts > 4) return; job = `j${starts + 1}`; setTimeout(() => afterShow(next), 0); };
  const result = (...names) => ({ devices: names.length, records: names.length, networks_all: names.map((label) => ({ label, devices: 1 })) });
  const GONE = { ok: false, status: 404, message: "SERVER WORDS." }, FILE = { ok: true };
""" + H.extract(C, ["afterShow"]) + C[C.find('  $("cbDownload").addEventListener("click", async () => {'):C.find("  // ---------------- the analysts' codes: a searchable")] + r"""
  const ask = async (net, after, answers) => { starts = 0; job = "j1"; got = []; told = []; next = after; reply = answers; afterShow(result("NetA", "NetB"));
    ns.value = net; ns.onchange(); $("cbDownload").click(); for (let i = 0; i < 12; i++) await pause(); return { got, told, starts }; };
  const once = (url) => (url.includes("/j1/") ? GONE : FILE);
  out.gone = await ask("NetA", result("NetB"), once); out.label = $("cbDownload").textContent; out.there = await ask("NetA", result("NetB", "NetA"), once);
  out.changed = await ask("NetA", result("NetA", "NetB"), (url) => { if (url.includes("/j1/")) { ns.value = "NetB"; ns.onchange(); } return once(url); });
  out.whole = await ask("", result("NetB"), once); out.twice = await ask("NetA", result("NetA"), () => GONE);
""")
ONE = "download?network=NetA"
ok("one network's download, its network not in the search that was run again: said, and no other file comes in its place",
   (o.get("gone") or {}).get("got") == [f"j1/{ONE}"] and [("NetA has no device" in x) for x in o["gone"]["told"]] == [True], o.get("gone"))
ok("...the button then names what it would give: the whole search", o.get("label") == "Download PDF + CSV (ZIP)", o.get("label"))
ok("...still in it: that network's file, also when the choice was changed meanwhile",
   all((o.get(k) or {}).get("got") == [f"j1/{ONE}", f"j2/{ONE}"] and not o[k]["told"] for k in ("there", "changed")), (o.get("there"), o.get("changed")))
ok("...refused again: the server's words, and the search is run again once, not over and over",
   (o.get("twice") or {}).get("starts") == 1 and o["twice"]["told"] == ["SERVER WORDS."], o.get("twice"))
ok("the whole search's download comes after its search was run again", (o.get("whole") or {}).get("got") == ["j1/download", "j2/download"]
   and not o["whole"]["told"], o.get("whole"))
E = H.page_src("combos-enrich.js")
o = play("the search's state", r"""
  const job = "j1", entry = null; let c = null, plain = 0, review = 0; const plainSend = () => { plain++; }, reviewBox = () => { review++; };
  const read = async (a) => { answer = a; c = el("section"); plain = review = 0;
""" + E[E.find("    const stP = fetch("):E.find("    // the box under its loading line")] + r"""
    await stP; return [plain, review, lines(c)]; };
  out.unread = await read(unread); out.server = await read(status(500)); out.plain = await read(status(200, {})); out.review = await read(status(200, { needs_review: true }));
""")
NO_STATE = [0, 0, ["Could not read this search's state (PLAIN WORDS): reload the page to send it to management."]]
ok("a search's state that cannot be read: said, and no send offered as if its devices were in no other report",
   o.get("unread") == NO_STATE and o.get("server") == NO_STATE, o)
ok("...read: the send, or the review across reports, as before", o.get("plain") == [1, 0, []] and o.get("review") == [0, 1, []], o)
o = play("the map", r"""
  const $ = (id) => document.getElementById(id); const SVG = "x"; let shapesP = null, shapesFor = null, drawSeq = 0;
  window.LGRegions = { index: () => () => null }; $("cbGeo").append($("cbMap"), $("cbTree"));
""" + H.extract(C, ["drawGeo"]) + r"""
  const s = { devices: 3, country: "XX", regions: [{ value: "R", label: "R", devices: 3 }] };
  answer = "net"; await drawGeo(s); out.lost = lines($("cbTree")); out.nomap = $("cbGeo").classList.contains("nomap");
  answer = status(404); $("cbTree").querySelector("button").click(); await pause(); out.none = lines($("cbTree")); out.calls = calls; out.at = out.focus;
  shapesFor = null; answer = status(500); await drawGeo(s); out.server = lines($("cbTree"));
  $("cbTree").querySelector("button").click(); await pause();
""")
WORDS = "Could not load the map: PLAIN WORDS."
ok("a lost map file: said above the list of regions, with Retry", (o.get("lost") or [])[:2] == [WORDS, "Retry"] and o.get("nomap"), o)
ok("...Retry asks for the file again; a country without a map (404) shows its list and no fault",
   o.get("calls", 0) >= 2 and WORDS not in o.get("none", [WORDS]) and "Devices per region" in o.get("none", []), o)
ok("...a server error is a fault, not 'no map'", (o.get("server") or [""])[0] == WORDS, o.get("server"))
ok("...after Retry the keyboard goes on at the list's heading, or at the new Retry", (o.get("at"), o.get("focus")) == ("Devices per region", "Retry"), o)

print("3. Services (services.js)")
o = play("the regions map", r"""
  const $ = (id) => (id === "mapLost" ? document.body.querySelectorAll("div").find((x) => x.id === "mapLost") || null : document.getElementById(id));
  document.body.append($("regionNotice"));
  const COUNTRY = { code: "XX", matches: {} }, state = { view: "ghana" };
  let shapes = null, bbox = null, file = null, loadedFor = null, Z = null, frameMode = "", resolve = null; window.LGRegions = null;
""" + "".join(re.findall(r"^    let (?:lostMap|reading) = .*\n", H.page_src("services.js"), re.M))
         + H.extract(H.page_src("services.js"), ["mapNotice", "readMap", "load"], indent=4) + r"""
  async function draw() { await load(); mapNotice(); }
  const seen = () => { const n = $("mapLost"); return n && !n.hidden ? lines(n) : null; };
  answer = "net"; await draw(); out.lost = seen(); const n1 = calls; await draw(); out.still = calls - n1;
  answer = status(200, { bbox: [0, 0, 1, 1], regions: { A: { polys: [] } } });
  $("mapLost").querySelector("button").click(); await pause(); out.back = seen(); out.shapes = Object.keys(shapes); out.at = out.focus;
  loadedFor = null; answer = status(404); COUNTRY.code = "YY"; await draw(); out.none = seen();
  loadedFor = null; answer = status(500); await draw(); out.server = seen(); state.view = "sky"; mapNotice(); out.other = seen();
  // while a request is out: every drawing (zoom, drag, new figures, Retry) waits for that one
  state.view = "ghana"; const map = (name) => status(200, { bbox: [0, 0, 1, 1], regions: { [name]: { polys: [] } } }); let let1 = null, let2 = null;
  loadedFor = null; answer = () => new Promise((ok) => { let1 = ok; }); const n2 = calls;
  const all = [draw(), draw()]; loadedFor = null; all.push(draw()); out.shared = calls - n2;
  let1(map("Y")); await Promise.all(all); out.sharedMap = [Object.keys(shapes), seen()];
  // two countries, the older request ends last and fails (then: ends last with its own map)
  for (const [k, late] of [["lateFail", status(500)], ["lateMap", map("OLD")]]) {
    COUNTRY.code = k + "1"; answer = () => new Promise((ok) => { let1 = ok; }); const a = draw();
    COUNTRY.code = k + "2"; answer = () => new Promise((ok) => { let2 = ok; }); const b = draw();
    let2(map("NEW")); await b; let1(late); await a; out[k] = [Object.keys(shapes), seen(), loadedFor.split("|")[0]];
  }
  // another country asked for, then back to the one that is loaded before the answer came
  COUNTRY.code = "ZZ"; answer = () => new Promise((ok) => { let1 = ok; }); const z = draw(); COUNTRY.code = "lateMap2"; await draw();
  let1(map("OLD")); await z; out.backAgain = [Object.keys(shapes), loadedFor.split("|")[0]];
""")
ok("a lost map file: said, with Retry", o.get("lost") == [WORDS, "Retry"], o.get("lost"))
ok("...not asked for again at every drawing", o.get("still") == 0, o.get("still"))
ok("...Retry brings the map, the line goes, and the keyboard goes on at the map's first control",
   o.get("back") is None and o.get("shapes") == ["A"] and o.get("at") == "zoomIn", o)
ok("a country without a map (404): no fault said; a server error: said; the other view: nothing", o.get("none") is None
   and o.get("server") == [WORDS, "Retry"] and o.get("other") is None, o)

ok("while the map is being asked for, every drawing waits for that one request", o.get("shared") == 1 and o.get("sharedMap") == [["Y"], None], o)
for k, label in (("lateFail", "a late failure"), ("lateMap", "a late answer")):
    ok(f"{label} of the country before never takes the place of the newer map", o.get(k) == [["NEW"], None, k + "2"], o.get(k))
ok("...nor of the country gone back to", o.get("backAgain") == [["NEW"], "lateMap2"], o.get("backAgain"))

print("4. Settings: the country part, notes, address ranges, offline sources")
o = play("the country part", r"""
  const made = document.getElementById; document.getElementById = (id) => document.body.all().find((x) => x.id === id) || made(id);
  const $ = (id) => document.getElementById(id), titleCase = (s) => (s || "").toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase()), norm = (s) => String(s || "").toUpperCase();
  const data = { writable: true, countries: [{ iso2: "XX", country: "Made-up", regions: 2 }], data_regions: [["ELSEWHERE", 3]] }; let shapes = null;
  $("country").value = "XX"; document.body.append($("preview"), $("matchTable")); $("matchTable").append(el("tbody"));
  window.LGRegions = undefined; window.setMatch = () => {};
""" + H.extract(H.page_src("settings.js"), ["matchCell", "lostLine", "countrySeq", "renderCountry"]) + r"""
  const both = (map, match) => { let i = 0; answer = () => (i++ % 2 ? match : map); };
  const seen = () => ({ map: lines($("previewLost")), hint: lines($("matchHint")), drawn: $("matchTable").querySelector("tbody").children.map((t) => t.children[2].textContent), hidden: $("preview").hasAttribute("hidden") });
  const file = status(200, { bbox: [0, 0, 1, 1], regions: { NORTH: { name: "North Region", polys: [] } } });
  const match = status(200, { regions: [], rows: [{ name: "NORTH", records: 5, status: "map", target: "NORTH" }, { name: "UP", records: 2, status: "chosen", target: "NORTH" }] });
  both(status(500), match); await renderCountry(); out.map = seen();
  both(status(500), status(500)); $("previewLost").querySelector("button").click(); await pause(); out.both = seen(); out.at = out.focus;
  both(file, status(500)); $("previewLost").querySelector("button").click(); await pause(); out.match = seen();
  both(file, status(200, { regions: [], rows: [{ name: "ELSEWHERE", records: 3, status: "none" }] })); $("matchHint").querySelector("button").click(); await pause(); out.other = seen();
  both(file, status(403)); await renderCountry(); out.readOnly = seen(); both(status(404), match); await renderCountry(); out.none = seen();
""")
LOST, NO_MATCH, OTHER = ["Could not load the map: PLAIN WORDS.", "Retry"], ["Could not load the matches: PLAIN WORDS.", "Retry"], "another country"
at = lambda k: o.get(k) or {"map": None, "hint": [""], "drawn": None, "hidden": None}  # noqa: E731
ok("Settings, a lost map file: said in its place with Retry, and every row of the matches is there", at("map")["map"] == LOST
   and at("map")["hidden"] is True and at("map")["drawn"] == ["North", "North"], o.get("map"))
ok("...the matches lost too: said with Retry, nothing about another country, no name called 'not on this map'", at("both")["map"] == LOST
   and at("both")["hint"] == NO_MATCH and at("both")["drawn"] == ["–"] and o.get("at") == "Retry", o.get("both"))
ok("...the matches lost alone: the same words, and the map is back", at("match")["map"] == [] and at("match")["hidden"] is False
   and at("match")["hint"] == NO_MATCH, o.get("match"))
ok("...both read: only then may the reports be for another country; read only (403) and no map (404) are no fault",
   OTHER in at("other")["hint"][0] and OTHER in at("readOnly")["hint"][0] and at("none")["map"] == [] and "Could not" not in at("none")["hint"][0], o)

o = play("notes", r"""
  const cur = { section: "infections", name: "made-up" }, list = el("ul"), listHead = el("div"); listHead.append(el("h3", null, "Notes"), el("span", "kbn-count", "3"));
  let loadSeq = 0, drawn = null; const render = (n) => { drawn = n; list.replaceChildren(); };
""" + H.extract(H.page_src("kb-notes.js"), ["load"]) + r"""
  for (const [k, a] of [["net", "net"], ["server", status(500)], ["unread", unread]]) { answer = a; list.replaceChildren(); await load(); out[k] = [lines(list), drawn]; }
  answer = status(200, { notes: [] }); list.querySelector("button").click(); await pause(); out.back = drawn;
""")
for k, label in (("net", "no answer"), ("server", "a server error"), ("unread", "an answer that cannot be read")):
    ok(f"notes, {label}: said with Retry, never 'No notes yet.'",
       o.get(k) == [["Could not load the notes: PLAIN WORDS.", "Retry"], None], o.get(k))
ok("...Retry reads them, and the keyboard goes on at the heading", o.get("back") == [] and o.get("focus") == "Notes", o)
o = play("address ranges", r"""
  const said = []; const say = (t, bad) => said.push([t, !!bad]), draw = () => {}; let api = async () => { throw new Error("no"); };
""" + H.extract(H.page_src("asn-ranges.js"), ["send"]) + r"""
  out.bad = await send({ add: "x" }, "Added x."); api = async () => ({}); out.good = await send({ add: "x" }, "Added x."); out.said = said;
""")
ok("adding a range says whether it worked", o.get("bad") is False and o.get("good") is True and ["PLAIN WORDS.", True] in o.get("said", []), o)
ok("...and only then is the typed range cleared", ".then((added) => { if (added) input.value = \"\"; })" in H.page_src("asn-ranges.js"))
o = play("offline sources", r"""
  const $ = (id) => document.getElementById(id), hdr = () => ({}), busy = () => {};
""" + H.extract(H.page_src("kb-settings.js"), ["sourcesPanel"]) + r"""
  answer = "net"; await sourcesPanel({ text: "Not started: no.", kind: "bad" }); out.note = [$("infSources").hidden, lines($("infSources"))];
  await sourcesPanel(); out.plain = $("infSources").hidden;
""")
ok("'Not started' is shown also when the panel itself cannot be read", o.get("note") == [False, ["Not started: no."]], o.get("note"))
ok("...without anything to say the panel stays away", o.get("plain") is True, o.get("plain"))

o = play("the services card", r"""
  const $ = (id) => document.getElementById(id); let data = null, tab = "", again = null; clearTimeout(again);
""" + H.extract(H.page_src("kb-services.js"), ["notLoaded", "working", "load"]) + r"""
  const seen = () => [$("cardSvc").hidden, $("svcStatus").textContent];
  $("cardSvc").hidden = true; answer = status(500, { error: "no" }); await load().catch(notLoaded); out.first = seen();
  $("svcStatus").textContent = ""; $("cardSvc").hidden = false; await load().catch(notLoaded); out.reload = seen();
  $("svcStatus").textContent = ""; answer = status(403); await load().catch(notLoaded); out.role = seen();
""")
SVC = [False, "Could not load the services: PLAIN WORDS."]
ok("Definitions, the services: a server error is said in the card, also in one filled before; only a refusal (403) hides it",
   o.get("first") == SVC and o.get("reload") == SVC and o.get("role") == [True, ""], o)

o = play("the infections, issues and networks cards", r"""
  const $ = (id) => document.getElementById(id), hdr = () => ({}); let data = null; const flash = (n, t) => { n.textContent = t; };
""" + H.extract(H.page_src("kb-settings.js"), ["notLoaded", "load"]) + r"""
  const seen = () => [$("cardInf").hidden, $("cardIss").hidden, $("infStatus").textContent, $("issStatus").textContent];
  $("cardInf").hidden = $("cardIss").hidden = true; answer = status(500); await load().catch(notLoaded); out.fault = seen();
  $("infStatus").textContent = $("issStatus").textContent = ""; answer = status(403); await load().catch(notLoaded); out.role = seen();
  { let rows = [], identifying, canLookup, eventsDay, isRead = false; const said = [];
""" + H.extract(H.page_src("net-editor.js"), ["load"]) + r"""
    $("cardNets").hidden = false; answer = status(500); await load().catch(() => said.push("said")); said.push($("cardNets").hidden);
    answer = status(403); await load().catch(() => said.push("said")); said.push($("cardNets").hidden, isRead); out.nets = said; }
""")
FAULT = "Could not load: PLAIN WORDS."
ok("Definitions, infections and issues: a server error is said in both cards; only a refusal (403) hides them",
   o.get("fault") == [False, False, FAULT, FAULT] and o.get("role") == [True, True, "", ""], o)
ok("Networks: the same", o.get("nets") == ["said", False, True, False]
   and 'errorText(e)}`, "bad"); $("cardNets").hidden = false; });' in H.page_src("net-editor.js"), o.get("nets"))

print("5. Sign-in, the management map, the logo tool, dates")
o = play("sign-in", r"""
  const card = el("div"), FormData = class {}, turn = () => 0, resetForm = () => false; let busy = false, cancelled = 0, shown = 0, placed = 0;
  const unusable = () => { shown++; }, form = { action: "http://localhost/login", closest: () => card, querySelector: () => null };
  window.LGCard = { signedOut: () => false, place() { placed++; } };
""" + H.extract(H.page_src("auth-step.js"), ["send"]) + r"""
  const other = { url: "http://localhost/other", headers: { get: () => "text/html" }, text: async () => { throw new Error("read"); } };
  answer = { ...other, body: { cancel: async () => { cancelled++; throw new TypeError("locked"); } } }; send(form); await pause(); out.locked = [cancelled, shown, placed];
  answer = { ...other, body: null }; send(form); await pause(); out.empty = [cancelled, shown, placed];
""")
ok("an answer that is not a sign-in page is stopped, not shown, and said once; one that cannot be stopped is no error",
   o.get("locked") == [1, 1, 0] and o.get("empty") == [1, 2, 0], o)
o = play("the management map", r"""
  const $ = (id) => document.getElementById(id), state = {}, wrap = el("div", "mg-mapwrap"), svg = el("svg"), note = $("mgMapNote"); wrap.append(svg); window.LGRegions = null;
  svg.id = "chMap"; note.append(el("span"), el("a", null, "Open Settings"));
  const seen = () => [wrap.classList.contains("nomap"), note.hidden, lines(note), note.querySelector("a").hidden];
""" + H.extract(H.page_src("management.js"), ["regionMap"]) + r"""
  const asked = async (a, country) => { const n = calls; answer = a; await regionMap(svg, [], country); await regionMap(svg, [], country); return calls - n; };
  out.net = await asked("net", "AA"); out.server = await asked(status(500), "AA"); out.unread = await asked(unread, "AA");
  out.said = seen(); note.querySelector("button").click(); await pause(); out.still = [seen(), out.focus];
  answer = status(404); note.querySelector("button").click(); await pause(); out.gone = [seen().slice(0, 2), !!note.querySelector("button"), out.focus];
  out.none = await asked(status(404), "EE"); out.map = [await asked(status(200, { regions: {} }), "BB"), !!state.shapes];
  // the country before fails after the next one was asked for: the next one's request is kept
  let fail = null, come = null; answer = () => new Promise((_, no) => { fail = no; }); const c = regionMap(svg, [], "CC");
  answer = () => new Promise((yes) => { come = yes; }); const d = regionMap(svg, [], "DD"), n = calls;
  fail(new TypeError("Failed to fetch")); await c; const again = regionMap(svg, [], "DD"); out.late = calls - n;
  come(status(200, { regions: {} })); await Promise.all([d, again]); out.lateMap = !!state.shapes;
""")
ok("a lost map file is asked for again at the next drawing (no answer, a server error, an answer that cannot be read)",
   [o.get(k) for k in ("net", "server", "unread")] == [2, 2, 2], o)
SAID = [False, False, [WORDS, "Open Settings", "Retry"], True]
ok("...and said in the note over the map's place with Retry, the link to Settings hidden", o.get("said") == SAID and o.get("still") == [SAID, "Retry"], o)
ok("...Retry with an answer: the note and its button go, the keyboard goes on at the map", o.get("gone") == [[True, True], False, "chMap"], o.get("gone"))
ok("...a country without a map (404), and a map that came, are asked for once", o.get("none") == 1 and o.get("map") == [1, True], o)
ok("...a late failure of the country before does not ask for the newer map again", o.get("late") == 0 and o.get("lateMap") is True, o)
o = play("the totals of Abused or compromised", r"""
  const $ = (id) => document.getElementById(id), head = $("mgIntelHead"), note = $("mgIntelNote"); head.hidden = note.hidden = true;
""" + H.extract(H.page_src("management.js"), ["intelligence"]) + r"""
  const seen = () => [head.hidden, note.hidden, lines(note)];
  answer = status(403); await intelligence(); out.role = seen(); answer = status(500); await intelligence(); out.lost = seen();
  answer = status(200, { groups: [] }); note.querySelector("button").click(); await pause(); out.none = seen().slice(0, 2);
""")
ok("the totals that could not be read are said with Retry; a role without them, and no report, leave the part out", o.get("role") == [True, True, []]
   and o.get("lost") == [False, False, ["Could not load Abused or compromised: PLAIN WORDS.", "Retry"]] and o.get("none") == [True, True], o)
o = play("the logo tool", r"""
  const said = [], URL = { createObjectURL: () => "blob:1", revokeObjectURL: (u) => { out.freed = u; } }; window.LGConfirmList = { tell: async (o) => { said.push(o.text); } };
  class Image { set src(_) { setTimeout(() => this.onerror(), 0); } }
""" + H.extract(H.page_src("logo-tool.js"), ["loadImage", "open"]) + r"""
  out.got = await open({}); out.said = said; out.page = document.body.children.length;
""")
ok("a picture that cannot be read: said, no window opens, and the answer is 'no picture'",
   "got" in o and o["got"] is None and o.get("said") == ["PLAIN WORDS."] and o.get("page") == 0 and o.get("freed") == "blob:1", o)
o = play("dates", 'let closedPeriod = "all";\n' + H.extract(H.page_src("findings.js"), ["inPeriod"]) + H.extract(H.page_src("quarterly.js"), ["day"]) + r"""
  const bad = new Date("no date"), old = new Date(Date.now() - 400 * 864e5); out.all = inPeriod(old);
  out.periods = ["week", "month", "quarter"].map((p) => { closedPeriod = p; return [inPeriod(bad), inPeriod(null), inPeriod(new Date()), inPeriod(old)]; });
  out.days = [day(null), day("no date"), day("2026-12-07T23:30:00Z")];
""")
ok("closed findings: one whose date is missing or cannot be read stays in the list, an old one leaves it",
   o.get("all") is True and o.get("periods") == [[True, True, True, False]] * 3, o)
days = o.get("days") or [None, None, ""]
ok("quarterly: a day that cannot be read is shown as it came, never 'Invalid Date'", days[:2] == ["", "no date"]
   and days[2].startswith("Monday") and days[2].endswith("7 December 2026"), days)

print("6. An analyst code's page (acode.js)")
# the whole page script runs, once for each answer
o = play("the analyst code page", r"""
  document.body.dataset.code = "LG-A-00000001"; window.lgDeviceNote = () => el("p"); window.LGTally = { rest: () => null };
  const box = document.getElementById("axMain"), page = async (a) => { answer = a; box.replaceChildren();
""" + H.page_src("acode.js") + r"""
    await pause(); return box; };
  const none = (main) => Object.fromEntries(["inf", "cve", "svc"].map((k) => [k, main.querySelectorAll(`.ax-sec-${k} .ax-xnone`).map((x) => x.textContent)]));
  const code = (section, cross) => status(200, { code: "LG-A-00000001", platform: "comms", section, day: "2026-12-20", label: "made up", records: 9, devices: 6, reports: 1, cross,
    names: [{ name: "examplebot", records: 9, devices: 6, reports: [{ report: "A", records: 9 }], combinations: [], across: [] }] });
  const empty = { infections: [], issues: [], services: [], days: ["2026-12-20"] };
  for (const s of ["infections", "issues"]) { const m = await page(code(s, null)); out[s] = none(m); out[s + "Names"] = m.querySelectorAll(".ax-catname, .ax-name").length;
    out[s + "Heads"] = m.querySelectorAll(".ax-sec h2").map((x) => x.textContent); out[s + "Counted"] = none(await page(code(s, empty))); }
  out.unread = lines(await page(unread)); out.server = lines(await page({ ...unread, ok: false, status: 500 }));
""")
NOT_COUNTED = ["Could not be counted just now: open this page again in a moment."]
for k, sec, other in (("infections", "cve", "inf"), ("issues", "inf", "cve")):
    got = o.get(k) or {}
    ok(f"the {k} code, the other categories not counted: that is said in their sections, never that there is none",
       got.get(sec) == NOT_COUNTED and got.get("svc") == NOT_COUNTED and got.get(other) == [], got)
    ok("...the headings stay, and the names of the analyst's own records are drawn as before",
       o.get(k + "Heads") == ["Infections", "CVEs and issues", "Services", "Across reports"] and o.get(k + "Names") == 1, o)
    got = o.get(k + "Counted") or {}
    ok("...counted, and nothing found: still said as none", "None of these hosts is in the services reports" in "".join(got.get("svc") or [])
       and NOT_COUNTED[0] not in str(got) and len(got.get(sec) or []) == 1, got)

ok("an answer that cannot be read: said, never a blank page", o.get("unread") == ["Could not open it: PLAIN WORDS."], o.get("unread"))
ok("...a server error keeps its number", o.get("server") == ["Could not open LG-A-00000001 (HTTP 500)"], o.get("server"))
o = play("the Findings page", r"""
  const $ = (id) => document.getElementById(id), had = [{ id: 1, status: "open", history: [] }]; let state = "open", data = { findings: [], statuses: [] }, loadSeq = 0, watchP = null;
  const draw = () => { $("fdList").replaceChildren(...data.findings.map((f) => el("p", null, `finding ${f.id}`))); }, seen = () => [data.findings.length, lines($("fdList"))];
""" + H.extract(H.page_src("findings.js"), ["load"]) + r"""
  answer = unread; await load(); out.first = seen(); answer = status(200, { findings: had, statuses: [] }); await load(); out.read = seen();
  answer = unread; await load(true); out.quiet = seen(); answer = { ...unread, ok: false, status: 500 }; await load(); out.server = seen()[1];
""")
ok("the list that cannot be read: said, the loading line goes", o.get("first") == [0, ["The connection was interrupted. Try again."]], o.get("first"))
ok("...in a background read the list on the page stays", o.get("read") == [1, ["finding 1"]] and o.get("quiet") == [1, ["finding 1"]], o)
ok("...a server error keeps its number", o.get("server") == ["Could not load (HTTP 500)"], o.get("server"))

print("7. In the scripts")
P, S, N, K = (H.page_src(n) for n in ("pipeline-settings.js", "settings.js", "net-editor.js", "kb-services.js"))
lock = P[P.find('lk.addEventListener("click"'):P.find("lockBar.append(lk);")]
ok("Lock now that did not go through says the settings may still be unlocked, and does not go on as if locked",
   "These settings may still be unlocked." in lock and "return;\n        }" in lock and ".catch(() => {})" not in lock
   and 0 < lock.find("return;\n        }") < lock.find("S._until = 0"), lock)
ld = S[S.find("  async function load() {"):S.find("  function countryLabel(")]
ok("Settings: a refusal never takes the place of the settings", 0 < ld.find("if (!r.ok) throw new Error(") < ld.find("data = d;"), ld[:300])
idp = S[S.find("  async function idPoll() {"):S.find('  $("btnIdentify").addEventListener')]
ok("...the names identified but not read again: said in the window", "try { await load(); } catch (e) {" in idp
   and "Could not load the new names; reload the page." in idp)
ok("...and the choices not applied yet are put back then too", 0 < idp.find("reload the page.") < idp.find("chosen = keep.c;")
   and "return;" not in idp[idp.find("try { await load(); }"):idp.find("chosen = keep.c;")])
ok("Networks: what was saved is said also when the list cannot be read again",
   "try { await load(); } catch (e) { old = ` Could not load the list again:" in N)
ok("Definitions: the services list asked for again says when it could not be loaded", "reload: () => load().catch(notLoaded)" in K
   and 'const notLoaded = (e) => { $("svcStatus").className = "dz-status warn";' in K)
for n in ("app.js", "services.js"):
    end = H.page_src(n)[-520:]
    ok(f"{n}: a fault while the page starts is said and stays said, and the loading screen goes", "})().catch((err) => {" in end
       and "window.LGLoader?.ready(); toast(window.LGLoader.errorText(err)); clearTimeout(toastTimer);" in end, end)
ok("Audit: the self-test mark stands beside the event's name, before anything else in that cell",
   'const what = el("td"); what.append(el("span", null, r.label));' in H.page_src("audit.js")
   and "tr.adm-selftest td:nth-child(2) > span::after" in open(os.path.join(H.PF, "static", "css", "app.css"), encoding="utf-8").read())
for n in ("app.js", "services.js"):
    ok(f"{n}: explaining a long list stops when the whole list could not be read, never on the rows shown alone",
       "if (!res.ok) throw new Error((await res.json()" in H.page_src(n) and "if (res.ok) all" not in H.page_src(n))
unnamed = []
for f in sorted(os.listdir(os.path.join(H.PF, "templates"))):
    if f.endswith(".html"):
        with open(os.path.join(H.PF, "templates", f), encoding="utf-8") as fh:
            unnamed += [(f, t) for t in re.findall(r'<input\b[^>]*class="search[^>]*>', fh.read()) if 'aria-label="' not in t]
ok("every search field has a name for a screen reader", not unnamed, unnamed)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
