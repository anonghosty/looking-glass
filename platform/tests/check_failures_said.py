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
   answer that cannot be read is said, and a list already on the page stays; each platform's day is named.
7. In the scripts: Lock now, the settings, the network list, the services list, the two page starts; the search fields' names.
8. Leaving Settings: choices not applied are asked for on every way out; without the question window the browser asks.
9. Restart asks what every computer is answered, then opens the page again.
10. What was read but could not be drawn is said where it would stand, never a loading line for ever.
11. The map's libraries: late, the loading screen stays and says so; missing, the page says so, never zeros over an empty box.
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
window.LGLoader = { closeIcon: () => el("svg"), errorText: () => "PLAIN WORDS.", none: window.LGLoader.none, later: (p, say) => { p.catch(say ? () => say("PLAIN WORDS.") : keep); }, ready() {}, focusOn(to) { out.focus = to && (to.id || to.textContent); } };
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

o = play("a step nobody waits for", H.extract(L, ["told", "uncaught"]) + L[L.find("  let netBar = null"):L.find("  window.fetch = async")]
         + "  const X = {\n" + L[L.find("    /** A step nobody waits for"):L.find("    /** The words a page shows for a caught error")] + r"""  };
  const logged = [], words = [], warn = console.warn, fail = async (why) => { throw new Error(why); }; console.warn = (...a) => logged.push(a[1].message);
  X.later(fail("a refresh")); X.later(fail("a search"), (t) => words.push(t)); X.later(pause(), (t) => words.push(t)); await pause(); await pause();
  console.warn = warn; out.logged = logged; out.words = words;
  const foot = () => lines(document.body); X.foot("STILL HERE."); netHide(); out.kept = foot(); netLine("TRYING AGAIN"); netHide(); out.gone = foot();
""")
ok("its failure is one line in the console, and is said in plain words where the page has a place for it",
   sorted(o.get("logged") or []) == ["a refresh", "a search"] and o.get("words") == ["PLAIN WORDS."], o)
ok("words at the foot of the page stay when the server answers; the line about the connection still goes",
   o.get("kept") == ["STILL HERE."] and o.get("gone") == [], o)

# every button that asks first: the question window's script did not load, so the handler stops at the question
o = play("a question window that did not load", H.extract(L, ["NET_RE", "JSON_RE", "GATEWAY_RE", "msgOf", "lost", "told", "uncaught"])
         + L[L.find("  let netBar = null"):L.find("  window.fetch = async")] + r"""
  console.warn = () => {}; let done = 0; const foot = () => { const l = lines(document.body); document.body.replaceChildren(); return l; };
  const press = async (go) => { try { await go(); } catch (e) { uncaught({ reason: e, preventDefault() {} }); } return foot(); };
  const remove = async () => { if (!await window.LGConfirmList.ask({ title: "Delete?" })) return; done++; };
  out.other = await press(remove); document.scripts = [{ src: "http://localhost/static/js/confirm-list.js?v=1" }];
  out.said = [await press(remove), await press(remove), done]; out.net = await press(async () => { throw new TypeError("Failed to fetch"); });
  window.LGConfirmList = { ask: async () => true }; await press(remove); out.loaded = [done, await press(async () => null.x)];
""")
RELOAD = "Part of this page did not load, so a button that asks you first does nothing. Reload the page, then try again."
ok("the question window did not load: nothing runs unasked, and every press says to reload the page", o.get("said") == [[RELOAD], [RELOAD], 0], o.get("said"))
ok("...not for a lost connection, not on a page without questions, not once the window is there",
   o.get("net") == [] and o.get("other") == [] and o.get("loaded") == [1, []], o)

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
  const drawEntry = (d) => { for (const x of d.parts) $("cbEntry").append(x); }, start = async () => { throw new Error("no page part"); };
""" + H.extract(C, ["look", "poll", "search"]) + r"""
  answer = unread; await look("LG-C-00000001"); out.look = $("cbCodeMsg").textContent; out.entry = entry;
  answer = status(404, { error: "No such code." }); await look("LG-C-00000001"); out.refused = $("cbCodeMsg").textContent;
  job = "j1"; answer = unread; await poll(); out.poll = lines($("cbLog")); out.ended = ended; out.shown = shown;
  $("cbLog").replaceChildren(); search(); await pause(); out.search = [lines($("cbLog")), ended];
""")
ok("a search that fails before it is on its way: said too, and Search can be pressed again", o.get("search") == [["PLAIN WORDS."], 2], o.get("search"))
ok("a code's answer that cannot be read: said, and no half card", o.get("look") == "The connection was interrupted. Try again."
   and o.get("entry") is None, o)
ok("...a refusal keeps the server's own words", o.get("refused") == "No such code.", o.get("refused"))
ok("a search's answer that cannot be read: said, and the search ends (Search can be pressed again)",
   o.get("poll") == ["The connection was interrupted. Search again."] and o.get("ended") == 1 and o.get("shown") == 0, o)
o = play("a report with the name only", H.extract(C, ["chips"]) + 'out.none = chips([]).textContent; out.two = chips(["Port: 80", "Tag: x"]).textContent;')
ok("a report with the name only says no more than that, as the PDF does; its indicators are shown", o.get("none") == "the name only"
   and o.get("two") == "Port: 80+Tag: x", o)
o = play("how soon a search is shown", r"""
  const $ = (id) => document.getElementById(id), at = [], q = []; let job = "j1", timer = null, asked = 0, now = 0, end = 200, shown = null;
  const setTimeout = (f, ms) => q.push([now + ms, f]), done = () => {}, failed = () => { shown = "failed"; }, show = () => { shown = now; };
""" + H.extract(C, ["follow", "poll"]) + r"""
  answer = () => { at.push(now); return status(200, { state: now >= end ? "done" : "running", done: 0, total: 1, log: [] }); };
  const search_ = async (ms) => { at.length = q.length = asked = now = 0; end = ms; shown = null; follow(); await pause(); while (shown === null && q.length) { const [t, f] = q.shift(); now = t; f(); await pause(); } return shown; };
  out.short = await search_(200); out.long = await search_(6000); out.at = [...at]; out.again = await search_(200);
""")
ok("a search done after 0.2 s is shown before 0.4 s, the next one too", (o.get("short") or 999) < 400 and (o.get("again") or 999) < 400, o)
gaps = [b - a for a, b in zip(o.get("at") or [], (o.get("at") or [])[1:])]
ok("...a long one is asked about every 0.7 s, with two more questions at its start at most", 6000 <= (o.get("long") or 0) <= 6700 and all(g >= 700 for g in gaps[2:]) and len(gaps) > 5, gaps)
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
  const start = async () => { if (++starts > 4) return; job = `j${starts + 1}`; setTimeout(() => afterShow(next), 0); };
  const result = (...names) => ({ devices: names.length, records: names.length, networks_all: names.map((label) => ({ label, devices: 1 })) });
  const GONE = { ok: false, status: 404, message: "SERVER WORDS." }, FILE = { ok: true };
""" + H.extract(C, ["search", "afterShow"]) + C[C.find('  $("cbDownload").addEventListener("click", () => downloadReport(false));'):C.find("  // ---------------- the analysts' codes: a searchable")] + r"""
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
  const COUNTRY = { code: "XX", matches: {} }, state = { view: "ghana" }, placeNotices = () => {};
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
""" + H.extract(H.page_src("kb-settings.js"), ["sourcesLost", "sourcesPanel"], optional=("sourcesLost",)) + r"""
  const seen = () => [$("infSources").hidden, lines($("infSources"))], NO = { text: "Not started: no.", kind: "bad" }; $("infSources").hidden = true;
  answer = "net"; await sourcesPanel(NO); out.note = seen(); await sourcesPanel(); await sourcesPanel(); out.net = seen(); answer = status(500); await sourcesPanel(); out.server = seen();
  answer = status(200, { sources: [] }); await sourcesPanel(); out.back = seen();

  answer = status(403); await sourcesPanel(NO); out.refusedNote = seen(); await sourcesPanel(); out.refused = $("infSources").hidden;
""")
NO_SOURCES = "Could not show the offline sources: PLAIN WORDS."
ok("Definitions, the offline sources: no answer or a server error is said in their place, once", o.get("net") == [False, [NO_SOURCES]]
   and o.get("server") == [False, [NO_SOURCES]], o)
ok("...'Not started' is shown also when the panel itself cannot be read", o.get("note") == [False, ["Not started: no.", NO_SOURCES]], o.get("note"))
ok("...the words go at the next good answer", o.get("back") == [False, ["Offline sources:"]], o.get("back"))

ok("...a refusal (a role that may not see them) keeps the panel away, and only answers what was asked for", o.get("refused") is True
   and o.get("refusedNote") == [False, ["Not started: no."]], o)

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
SETUP = H.page_src("auth-card.js")
o = play("the set-up card (auth-card.js)", r"""
  const bind = () => {}, card = (wrong) => { const c = el("form", "auth-card"), code = el("input"); code.focus = () => { out.at.push(wrong); }; if (wrong) code.setAttribute("aria-invalid", "true"); c.append(el("h1"), code); return c; };
  out.at = [];
""" + H.extract(SETUP, ["init"]) + r"""
  init(card(false)); out.first = [...out.at]; init(card(true)); init(null);
""")
with open(os.path.join(os.path.dirname(HERE), "templates", "enrol.html"), encoding="utf-8") as fh:
    ENROL = fh.read()
ok("the authenticator's set-up starts at its heading and QR code: no field takes the focus as it opens", o.get("first") == [] and "autofocus" not in ENROL, o)
ok("...back after a wrong code: the error is an alert, and the focus goes to the field that is marked wrong and names it", o.get("at") == [True]
   and 'id="e-err" role="alert">{{ error }}' in ENROL and '{% if error %} aria-invalid="true" aria-describedby="e-err"{% endif %}><label for="e-code">' in ENROL, o)
o = play("the set-up page's script (enrol.js)", r"""
  const on = {}; document.addEventListener = (k, f) => { on[k] = f; };
  const code = Object.assign(el("input"), { id: "e-code", value: "" }), page = el("h1"), other = el("input"); let here = true, at = 0;
  document.getElementById = (id) => (here && id === "e-code" ? code : null); code.focus = () => { at++; };
  await (async () => {""" + H.page_src("enrol.js") + r"""})();
  const key = (k, more) => { at = 0; on.keydown?.({ key: k, target: page, ...more }); return at; };
  const paste = (text, target) => { at = 0; code.value = ""; let held = false; on.paste?.({ target: target || page, clipboardData: { getData: () => text }, preventDefault() { held = true; } }); return [code.value, at, held]; };
  out.digit = key("4"); out.rest = [key("a"), key("Enter"), key("Tab"), key("4", { ctrlKey: true }), key("4", { target: other })];
  out.paste = paste(" 123 456\n"); out.not = [paste("12345"), paste("a word"), paste("123456", other)]; here = false; out.gone = [key("4"), paste("123456")];
""")
ok("a digit typed on the set-up page goes to the code's field without a click", o.get("digit") == 1, o)
ok("...a pasted six-digit code too, its spaces taken out", o.get("paste") == ["123456", 1, True], o)
ok("...any other key or text, another field, and a page without the code's field are left alone", o.get("rest") == [0] * 5 and o.get("not") == [["", 0, False]] * 3
   and o.get("gone") == [0, ["", 0, False]], o)
EYE = SETUP[SETUP.index("  // ---------------- show / hide password"):SETUP.index("  // ---------------- strength meter")]
o = play("the show-password button (auth-card.js)", r"""
  let press = null; document.addEventListener = (e, f) => { press = f; };
  const inp = document.getElementById("p-new"), b = el("button", "eye"); inp.type = "password"; inp.focus = () => { out.field++; }; out.field = 0; b.dataset.eye = "p-new";
""" + EYE + r"""
  const by = (detail) => { out.field = 0; press({ target: b, detail }); return [inp.type, b.getAttribute("aria-label"), b.hasAttribute("aria-pressed"), out.field]; };
  out.key = [by(0), by(0)]; out.mouse = [by(1), by(1)];
""")
ok("the show-password button says what it does next, one state and not two; worked with a key it keeps the focus",
   o.get("key") == [["text", "Hide password", False, 0], ["password", "Show password", False, 0]], o)
ok("...clicked, the focus goes back to the field, as before", [x[0::3] for x in o.get("mouse", [])] == [["text", 1], ["password", 1]], o)
with open(os.path.join(os.path.dirname(HERE), "templates", "_pw.html"), encoding="utf-8") as fh:
    PW = fh.read()
BUTTON = re.search(r"<button\b[^>]*data-eye=[^>]*>", PW)[0]
ok("...Tab reaches it, right after its field", "tabindex" not in BUTTON and 'aria-label="Show password"' in BUTTON and "aria-pressed" not in BUTTON
   and PW.index("<input ") < PW.index('<label for="{{ id }}"') < PW.index(BUTTON), BUTTON)
o = play("the management map", r"""
  const $ = (id) => document.getElementById(id), state = {}, wrap = el("div", "mg-mapwrap"), svg = el("svg"), note = $("mgMapNote"); wrap.append(svg); window.LGRegions = null;
  svg.id = "chMap"; note.append(el("span"), el("a", null, "Open Settings"));
  const seen = () => [wrap.classList.contains("nomap"), note.hidden, lines(note), note.querySelector("a").hidden];
""" + H.extract(H.page_src("management.js"), ["waits", "regionMap"], optional=("waits",)) + r"""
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
""" + H.extract(H.page_src("logo-tool.js"), ["loadImage", "opening", "open"]) + r"""
  out.got = await open({}); out.said = [...said]; out.page = document.body.children.length; await Promise.all([open({}), open({})]); out.twice = said.length;
""")
ok("a picture that cannot be read: said, no window opens, and the answer is 'no picture'",
   "got" in o and o["got"] is None and o.get("said") == ["PLAIN WORDS."] and o.get("page") == 0 and o.get("freed") == "blob:1", o)
ok("...the next one is read again, and one chosen twice at once is read once", o.get("twice") == 2, o.get("twice"))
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
o = play("the analyst code page, the two platforms on different days", r"""
  document.body.dataset.code = "LG-A-00000001"; window.lgDeviceNote = () => el("p");
""" + H.page_src("across-tally.js") + r"""
  const box = document.getElementById("axMain"), text = (n) => (n ? lines(n).join(" ") : "");
  const cross = { infections: [], issues: [], services: [], sources: [], days: ["2026-12-20"], tally: { devices: 6, groups: [], one: 6 } };
  for (const [k, day] of [["late", "2026-12-19"], ["same", "2026-12-20"]]) {
    answer = status(200, { code: "LG-A-00000001", platform: "services", section: "issues", day: "2026-12-20", label: "made up", records: 9, devices: 6, reports: 1,
      cross: { ...cross, stores: { services: ["2026-12-20"], communications: [day], differ: k === "late" } },
      names: [{ name: "example issue", records: 9, devices: 6, reports: [{ report: "A", records: 9 }], combinations: [], across: [] }] });
    box.replaceChildren();
""" + H.page_src("acode.js") + r"""
    await pause(); out[k] = [text(box.querySelector(".ax-src")), text(box.querySelector(".ax-sec-inf")), text(box.querySelector(".ax-sec-svc"))]; }
""")
src, inf, svc = o.get("late") or ["", "", ""]
ok("the infections are named with their own day, the services with theirs", "(the report day: 2026-12-19)" in inf and "(the report day: 2026-12-20)" in svc and "2026-12-20" not in inf, o.get("late"))
ok("...and that the two days differ is said where the hosts were seen", "Report day: services 2026-12-20, network communications 2026-12-19. The two days differ" in src, src)
src, inf, svc = o.get("same") or ["", "", ""]
ok("...both on one day: the page as it was", "(the report day: 2026-12-20)" in inf and "(the report day: 2026-12-20)" in svc and "Report day" not in src and bool(src), o.get("same"))

o = play("the Findings page", r"""
  const $ = (id) => document.getElementById(id), had = [{ id: 1, status: "open", history: [] }]; let state = "open", data = { findings: [], statuses: [] }, loadSeq = 0, watchP = null;
  const busy = () => false;      // nobody is writing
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

print("8. Leaving Settings with choices not applied, and a question window that did not load")
# the constituency's choices count while Apply settings can be pressed (settings.js); config-page.js asks for both tabs
at = S.find("\n  });\n", S.find('$("applyState").textContent = "Not applied"; refresh();')) + 7
o = play("Settings", r"""
  const on = {}, $ = (id) => document.getElementById(id), save = $("save"); document.addEventListener = window.addEventListener = (t, f) => { (on[t] = on[t] || []).push(f); };
  location.origin = "http://localhost"; location.pathname = "/settings"; location.href = "http://localhost/settings";
  const went = [], asked = []; let yes = false, left = false, hidden = 0;
  Object.assign(window.LGLoader, { go: (to) => went.push(to), hide: () => { hidden++; }, pane: async (p, t, work) => work() });
  const windowOf = { ask: async (q) => { asked.push(q.text); return yes; } }; window.LGConfirmList = windowOf;
  const revert = () => { save.disabled = true; }, nav = el("button"); nav.dataset.go = "/audit"; document.body.append(nav); save.disabled = true;
""" + S[at:S.find("  const loaded = ()", at)] + H.page_src("config-page.js") + r"""
  const send = (t, more) => { const e = { type: t, button: 0, held: false, preventDefault() { this.held = true; }, stopImmediatePropagation() {}, ...more };
    for (const f of on[t] || []) f(e); return e.held; };
  const form = el("form"), item = el("a"), list = el("div", "lg-notif-list"); let sent = 0, opened = 0; form.setAttribute("action", "/logout"); form.requestSubmit = () => { sent++; };
  item.setAttribute("href", "/settings#monitor"); item.href = "http://localhost/settings#monitor"; item.addEventListener("click", () => { opened++; }); list.append(item);
  const logout = async () => { const held = send("submit", { target: form }); await pause(); return held; }, bell = async () => { const held = send("click", { target: item }); await pause(); return held; };
  const guard = () => send("beforeunload"), tick = () => { save.disabled = false; left = false; };
  out.clean = [await logout(), await bell(), guard(), asked.length];
  tick(); out.no = [await logout(), await bell(), guard(), sent, opened, [...asked]];
  yes = true; out.yes = [await logout(), sent, guard(), save.disabled]; tick(); out.bell = [await bell(), opened, guard()];
  tick(); nav.click(); await pause(); out.nav = [went.splice(0), guard()];
  window.LGConfirmList = undefined; hidden = 0; tick();
  out.gone = [await logout(), await bell(), guard()]; nav.click(); await pause(); out.gone.push(went.splice(0), hidden > 0);
  save.disabled = true; answer = status(200, { groups: ["Limits"], pending_restart: false, items: [
    { key: "K", label: "K", group: "Limits", editable: true, kind: "int", min: 1, max: 600, default: 30, value: 30, source: "default" }] });
  send("lg:settings-tab", { detail: "config" }); await pause(); const i = $("cfBody").querySelector(".cf-input"); i.value = "45"; i.fire("input");
  out.edited = [await logout(), await bell(), guard()]; window.LGConfirmList = windowOf; yes = false; out.back = [await logout(), asked.at(-1)];
  window.LGConfirmList = { ask: async () => { throw new Error("no window"); } }; window.LGLoader.foot = (words) => { out.foot = words; };
  const before = sent; out.failed = [await logout(), sent - before, guard(), i.value]; out.again = [await logout(), await bell(), guard(), i.value];
  out.foot2 = out.foot; out.foot = ""; nav.click(); await pause(); out.button = [went.splice(0), guard(), i.value, out.foot]; nav.click(); await pause(); out.button2 = [went.splice(0), guard(), i.value];
""")
NOT_APPLIED = "You have changes that are not applied yet. Leave without applying them?"
ok("nothing changed: Log out, a bell item and closing the tab go without a question", o.get("clean") == [False, False, False, 0], o.get("clean"))
ok("choices not applied: Log out and a bell item ask, in the words of the page buttons; No stays; closing the tab asks too",
   o.get("no") == [True, True, True, 0, 0, [NOT_APPLIED] * 2], o.get("no"))
ok("...Leave gives them up and goes, and nothing asks a second time", o.get("yes") == [True, 1, False, True] and o.get("bell") == [True, 1, False]
   and o.get("nav") == [["/audit"], False], o)
ok("the question window did not load: nothing is held, the browser's own question stands, and its Stay clears the loading screen",
   o.get("gone") == [False, False, True, ["/audit"], True], o.get("gone"))
ok("...the same with a changed value on the Configuration tab", o.get("edited") == [False, False, True], o.get("edited"))
ok("...which asks in its own words when the window is there", o.get("back") == [True, "You have changes that are not saved yet. Leave without saving them?"], o.get("back"))
ok("the question fails: the person stays, the change is kept, and the foot of the page says what to do", o.get("failed") == [True, 0, True, "45"]
   and "Press the link or button again" in (o.get("foot2") or ""), (o.get("failed"), o.get("foot2")))
ok("...the next press is held by nothing here: it goes, after the browser's own question", o.get("again") == [False, False, True, "45"], o.get("again"))
b1 = o.get("button") or [None] * 4
ok("...the header's page buttons do the same: the first press stays and says so, the next one goes, with the browser's own question",
   b1[:3] == [[], True, "45"] and "Press the button again" in (b1[3] or "") and o.get("button2") == [["/audit"], True, "45"], (b1, o.get("button2")))
keeps = S[S.find("  function refresh() {"):S.find("  const revert = () => {")]
ok("settings.js: after Leave the next change asks again", keeps.startswith("  function refresh() {\n    left = false;\n") and "drop: () => { revert(); left = true; }" in S, keeps[:80])

print("9. Restart: the page opens anew from any computer (/healthz answers the server itself only: neutral.py)")
o = play("Restart", r"""
  const nap = setTimeout, asked = []; let now = 0, left = true, tries = 0;
  globalThis.setTimeout = (f) => nap(f, 0); Date.now = () => (now += 60000);     // no real waiting; a minute at each look
  location.reload = () => { out.opened = location.hash; }; window.LGConfirmList = { ask: async () => true }; window.LGLoader.busy = () => {};
  window.LGSettingsPage = { unsaved: () => left, drop: () => { left = false; } };
  ((fetch) => {""" + H.page_src("config-page.js") + r"""})(async (url) => { asked.push(url);
    if (url === "/healthz") return status(404);
    if (url === "/api/me") { out.left = left; if (!tries++) throw new TypeError("Failed to fetch"); }
    return status(200, {}); });
  document.getElementById("cfRestart").click(); for (let i = 0; i < 40; i++) await pause();
  out.asked = asked; out.said = document.getElementById("cfMsg").textContent;
""")
ok("after Restart the page asks /api/me until it is answered, then opens again on this tab",
   o.get("asked") == ["/api/admin/config/restart", "/api/me", "/api/me"] and o.get("opened") == "config", o)
ok("...the changes given up in the question are gone by then, so nothing asks about them again", o.get("left") is False, o)
# both scripts whole, as the page loads them; the stand-in page never leaves, as a browser slow to open the next one
o = play("Restart, the session ended", r"""
  const nap = setTimeout, asked = []; let now = 0;
  globalThis.setTimeout = (f) => nap(f, 0); Date.now = () => (now += 60000);
  globalThis.Element = N; globalThis.MutationObserver = class { observe() {} }; document.head = new N("head");
  location.pathname = "/settings"; location.reload = () => { out.reloaded = true; }; window.LGConfirmList = { ask: async () => true };
  window.fetch = async (url) => { asked.push(url); return status(url === "/api/me" ? 401 : 200, {}); };
""" + H.page_src("loader.js") + r"""
  window.LGLoader.busy = () => {};
  ((fetch) => {""" + H.page_src("config-page.js") + r"""})(window.fetch);
  const press = async () => { document.getElementById("cfRestart").click(); for (let i = 0; i < 40; i++) await pause();
    return [asked.splice(0), location.href, document.getElementById("cfMsg").textContent]; };
  out.first = await press(); out.again = await press();      // again: loader.js is already leaving
""")
gone = [["/api/admin/config/restart", "/api/me"], "/login", "Restarting…"]
ok("/api/me answers 401 after the restart: the sign-in page opens, asked once, never 'has not come back yet'",
   o.get("first") == gone and o.get("again") == gone and "reloaded" not in o, o)

print("10. Read, but not drawn: what nobody waits for says so where it would stand")
A = H.page_src("app.js")
# the figure's own opener inside the analysis: from its line to the line that puts it on the figure
opener = A[A.index("      const open = () => ", A.index("  function renderInsight(")):]
opener = opener[:opener.index('      b.addEventListener("click", open);')]
o = play("the map page", r"""
  const $ = (id) => document.getElementById(id), said = [], toast = (t) => said.push(t), hideTip = () => {}, entityLabel = () => "x", scopePairs = () => [], replayNow = () => 0;
  const state = {}, insightStack = [], reducedMotion = true, getJSON = async () => ({}), broken = () => { throw new Error("no such part"); };
  const renderInsight = broken, renderDrill = broken, renderMalpedia = broken, infName = broken;
""" + H.extract(A, ["openInsight", "readInsight", "openModal", "showEvent", "loadMalpedia", "readMalpedia", "toggleDrill"],
                optional=("readInsight", "showEvent", "readMalpedia")) + r"""
  openInsight("filters", "a=1"); await pause(); out.analysis = lines($("iBody"));
  openInsight("filters", "a=2"); insightStack.push(["filters", "a=3"]); $("iBody").replaceChildren("NEWER"); await pause(); out.newer = lines($("iBody"));
  const wrap = el("span"); loadMalpedia(wrap, "family", "x"); await pause(); out.malpedia = lines(wrap);
  openModal({ id: "e1" }); await pause(); out.event = said.splice(0);
  { const d = {}, metric = "hosts", b = el("div"), drill = el("div"), kpis = el("div"); drill.hidden = true;
""" + opener + r"""
    open(); await pause(); out.details = lines(drill); }
""")
ok("an analysis that was read but not drawn says so, never 'Analysing…' for ever",
   o.get("analysis") == ["Could not show the analysis: PLAIN WORDS."], o.get("analysis"))
ok("...and never over a newer analysis", o.get("newer") == ["NEWER"], o.get("newer"))
ok("...the details under a figure, a Malpedia look-up and one event the same",
   o.get("details") == ["Could not show the details: PLAIN WORDS."] and o.get("malpedia") == ["Look-up failed: PLAIN WORDS."]
   and o.get("event") == ["Could not show this event: PLAIN WORDS."], o)
first = re.search(r"const firstGeo = .*?\n(.*?)\n[^\n]*refreshReplayed\(", A, re.S).group(1)
o = play("the map's first content", r"""
  const mapSettled = () => { throw new Error("no map"); }, firstGeo = Promise.resolve(); let went = 0; const mapIn = () => { went++; };
""" + first + r"""
  await pause(); out.went = went; ERRS.length = 0;
""")
ok("the map that never settles still lets the loading screen go", o.get("went") == 1, o)
V = H.page_src("services.js")
opener = V[V.index("      const open = () => toggleDrill(" if "const open = () => toggleDrill(" in V else "      const open = () => window.LGLoader.later(toggleDrill("):]
opener = opener[:opener.index('      b.addEventListener("click", open);')]
o = play("the services page", r"""
  const $ = (id) => document.getElementById(id), hideTip = () => {}, seal = (p) => p, kindLabel = () => "x", selTitle = () => "x", atParam = () => "0";
  const stack = [], reducedMotion = true, getJSON = async () => ({}), broken = () => { throw new Error("no such part"); }, renderInsight = broken, renderDrill = broken;
""" + H.extract(V, ["openInsight", "readInsight", "toggleDrill"], optional=("readInsight",)) + r"""
  openInsight([["service", "a"]]); await pause(); out.analysis = lines($("iBody"));
  openInsight([["service", "b"]]); stack.push([["service", "c"]]); $("iBody").replaceChildren("NEWER"); await pause(); out.newer = lines($("iBody"));
  { const pairs = [], d = {}, metric = "hosts", b = el("div"), drill = el("div"), kpis = el("div"); drill.hidden = true;
""" + opener + r"""
    open(); await pause(); out.details = lines(drill); }
""")
ok("the services page: an analysis and the details under a figure the same",
   o.get("analysis") == ["Could not show the analysis: PLAIN WORDS."] and o.get("newer") == ["NEWER"]
   and o.get("details") == ["Could not show the details: PLAIN WORDS."], o)
o = play("a regions map that cannot be drawn", r"""
  const $ = (id) => (id === "mapLost" ? document.body.querySelectorAll("div").find((x) => x.id === "mapLost") || null : document.getElementById(id));
  document.body.append($("regionNotice")); const COUNTRY = { code: "XX", matches: {} }, state = { view: "ghana" }, placeNotices = () => {};
  let shapes = null, bbox = null, file = null, loadedFor = null, Z = null, frameMode = "", resolve = null, fault = true; window.LGRegions = null;
  // the page's own steps, then a fault
""" + "".join(re.findall(r"^    (?:let (?:lostMap|reading) = |function (?:undrawn|redrawMap)\().*\n", V, re.M)) + H.extract(V, ["mapNotice", "readMap", "load"], indent=4) + r"""
  async function draw() { await load(); mapNotice(); if (fault) throw new Error("no such part"); }
  answer = status(200, { bbox: [0, 0, 1, 1], regions: { A: { polys: [] } } });
  const ghana = { """ + re.search(r"    return \{ (draw\b.*?), hit, setData \};", V).group(1) + r""" };
  const seen = () => { const n = $("mapLost"); return n && !n.hidden ? [...lines(n), n.querySelector("button").disabled] : null; }, retry = () => $("mapLost")?.querySelector("button").click();
  ghana.draw(); await pause(); out.said = [seen(), loadedFor]; retry(); await pause(); out.again = seen(); fault = false; retry(); await pause(); out.gone = seen();
""")
SAID = ["Could not draw the map: PLAIN WORDS.", "Retry", False]
ok("the regions map that was read but not drawn is said in the map's place with Retry, and read again at the next drawing",
   o.get("said") == [SAID, None], o.get("said"))
ok("...Retry works again when it fails once more, and the line goes when the map is drawn", o.get("again") == SAID and o.get("gone", 1) is None, o)
M = H.page_src("management.js")
o = play("the Executive", r"""
  const $ = (id) => document.getElementById(id), said = [], toast = (t) => said.push(t), broken = () => { throw new Error("no such part"); };
  const state = {}, wrap = el("div", "mg-mapwrap"), svg = $("chMap"); wrap.append(svg); window.LGRegions = { index: broken };
  { const openSet = new Set(["X"]), cache = { X: {} }, r = { value: "X" }, kind = "infection", x = el("button"), item = el("div"), inline = el("div"), card = broken;
""" + M[M.index("      const show = "):M.index('      x.addEventListener("click", () => show(')] + r"""
    show(true); await pause(); out.explain = lines(inline); }
""" + H.extract(M, ["waits", "regionMap", "drawMap"], optional=("waits", "drawMap")) + r"""
  const d = { regions: [], country: "AA" }; answer = status(200, { regions: {} });
""" + re.search(r'^    \w+\(\$\("chMap"\).*$', M, re.M).group(0) + r"""
  await pause(); out.map = said.splice(0);
  const EMBED = false, load = broken, intelligence = async () => {};
""" + M[M.index("\n", M.index("  // opened from a finding (/management?code=")):M.index("  // Shadowserver's Intelligence reports: each group's")] + r"""
  await pause(); out.start = said.splice(0);
""")
ok("the Executive: an explanation, the regions map and the page's start that could not be shown are said",
   o.get("explain") == ["Could not explain it: PLAIN WORDS."] and o.get("map") == ["Could not draw the map: PLAIN WORDS."]
   and o.get("start") == ["Could not open the portal: PLAIN WORDS."], o)
I = H.page_src("intelligence.js")
o = play("Abused or Compromised", r"""
  const $ = (id) => document.getElementById(id), main = el("main"), view = {}, body = () => ({}), postJSON = async () => status(200, {}), drawView = () => { throw new Error("no such part"); }, draw = drawView;
  let viewSeq = 0, S = null; window.LGLoader.busy = () => {}; answer = status(200, {});
""" + H.extract(I, ["openView", "showView", "fetchView", "load"], optional=("showView",)) + r"""
  openView("x", "2026-11-25"); await pause(); out.view = lines($("itView"));
""" + I.rstrip().splitlines()[-2] + r"""
  await pause(); out.page = lines(main);
""")
ok("Abused or Compromised: a report's records and the page that could not be shown are said",
   o.get("view") == ["Could not show it: PLAIN WORDS."] and o.get("page") == ["Could not show it: PLAIN WORDS."], o)
W = H.page_src("overview-platforms.js")
o = play("the Overview's report day", r"""
  const $ = (id) => document.getElementById(id), LT = () => ({ also: () => "" }), quarterHours = () => {}, hhmm = () => "", pct = () => "", classColor = () => "", CLASS_INFO = {}, attachTip = () => {}, tipLine = () => {}, autoExplain = () => {};
  let dayStart = 0, fault = true; const showLoadNote = () => {}, countUp = () => { if (fault) throw new Error("no such part"); };
  let lost = true; const getJSON = async (u) => { if (u.startsWith("/api/svc/")) { if (lost) throw new TypeError("Failed to fetch"); return { total: 1, reports: [] }; } return { day: "2026-11-25" }; };
""" + H.extract(W, ["loadDay", "dayAgain"], optional=("dayAgain",)) + r"""
  const again = """ + re.search(r"^  setInterval\((.*), 60000\);", W, re.M).group(1) + r""";
  again(); await pause(); out.day = lines($("introKicker")); fault = false; $("introStats").replaceChildren(); again(); await pause();
  out.next = $("introKicker").textContent.includes("Could not"); out.card = lines($("introSvcSub")); lost = false; again(); await pause(); out.cardNext = lines($("introSvcSub"));
""")
ok("the Overview's day that could not be shown is said, and the words go at the next good answer",
   o.get("day") == ["Could not show the overview: PLAIN WORDS."] and o.get("next") is False, o)
ok("...the services card that could not be read says so, never an empty card", o.get("card") == ["Could not load the reports: PLAIN WORDS."], o.get("card"))
ok("...and the words go at its next good answer", o.get("cardNext") == ["0 with data for this day"], o.get("cardNext"))
D = H.page_src("settings.js")
o = play("Settings, another country", r"""
  const $ = (id) => document.getElementById(id), fillZones = () => {}, fillCountries = fillZones, refresh = fillZones; let broken = true;
  async function renderCountry() { if (broken) throw new Error("no such part"); $("matchHint").textContent = "drawn"; }
""" + H.extract(D, ["lostLine", "showCountry"], optional=("showCountry",))
         + "".join(re.findall(r'^  \$\("(?:country|continent)"\)\.addEventListener\("change".*\n', D, re.M)) + r"""
  $("country").fire("change"); await pause(); out.country = lines($("matchHint")); $("matchHint").replaceChildren();
  $("continent").fire("change"); await pause(); out.continent = lines($("matchHint"));
  broken = false; $("matchHint").querySelector("button")?.click(); await pause(); out.again = lines($("matchHint"));
""")
NOT_SHOWN = ["Could not show the country: PLAIN WORDS.", "Retry"]
ok("Settings, a country that could not be shown: said where the matches stand, with a Retry that works",
   o.get("country") == NOT_SHOWN and o.get("continent") == NOT_SHOWN and o.get("again") == ["drawn"], o)
A2 = H.page_src("admin.js")
o = play("Admin, the users", r"""
  const said = [], banner = (t, bad) => said.push([t, !!bad]), post = async () => ({}); async function loadUsers() { throw new Error("no such part"); }
""" + H.extract(A2, ["act", "showUsers"], optional=("showUsers",)) + r"""
  out.done = await act("made-up", "role", {}, "Role changed."); await pause(); out.said = said.splice(0); await act("made-up", ""); await pause(); out.none = said;
""")
USERS = ["Could not show the users: PLAIN WORDS.", True]
ok("Admin, the users that could not be shown after a change: said, and the change still counts as made",
   o.get("done") is True and o.get("said") == [["Role changed.", False], USERS] and o.get("none") == [USERS], o)
o = play("Settings, the workers", r"""
  const $ = (id) => document.getElementById(id), said = [], say = (t, bad) => said.push([t, !!bad]), api = async () => ({}); let S = null, broken = false, loaded = false;
  const which = "workers", body = $("wkBody"), draw = () => { if (broken) throw new Error("no such part"); };
  async function loadWeek() { throw new Error("no such part"); } async function loadHeld() { throw new Error("no such part"); }
""" + H.extract(P, ["load", "showPane", "notShown", "showWeek", "showHeld"], optional=("showPane", "notShown", "showWeek", "showHeld")) + r"""
  const open = () => { """ + re.search(r'^    (if \(which === "workers" && !loaded\).*)$', P, re.M).group(1) + r""" };
  open(); await pause(); out.cards = [lines($("wkWeek")), lines($("wkHeld"))]; broken = true; loaded = false; said.length = 0; open(); await pause(); out.pane = said;
""")
ok("Settings, the workers: the week, the held reports and the tab itself that could not be shown are said",
   o.get("cards") == [["Could not show it: PLAIN WORDS."]] * 2 and ["PLAIN WORDS.", True] in o.get("pane", []), o)
L = H.page_src("kb-settings.js")
o = play("the offline sources", r"""
  const $ = (id) => document.getElementById(id), hdr = () => ({}), busy = () => {}; answer = status(200, {});
""" + H.extract(L, ["sourcesLost", "showSources", "sourcesPanel"], optional=("sourcesLost", "showSources")) + r"""
  $("infSources").hidden = true;
""" + re.search(r"^    await sourcesPanel\(\).*$", L, re.M).group(0) + r"""
  out.first = [$("infSources").hidden, lines($("infSources"))];
  answer = status(200, { sources: [], can_refresh: true }); await sourcesPanel(); const b = $("infSources").querySelector("button");
  answer = status(200, {}); b.click(); await pause(); out.after = lines($("infSources"));
""")
SOURCES = "Could not show the offline sources: PLAIN WORDS."
ok("Definitions, the offline sources that could not be shown: said, never an empty place", o.get("first") == [False, [SOURCES]], o.get("first"))
ok("...after 'Refresh sources' too, with what was just done still said", len(o.get("after", [])) == 2
   and o["after"][0].startswith("Refresh started:") and o["after"][1] == SOURCES, o.get("after"))
G = H.page_src("signup-conflicts-admin.js")
o = play("the sign-up conflicts", r"""
  const box = el("section"); async function load() { throw new Error("no such part"); }
""" + G[G.index("  box.hidden = false;\n"):G.rindex("})();")] + r"""
  await pause(); out.box = lines(box);
""")
ok("Admin, the sign-up conflicts that could not be shown: said in the card", o.get("box") == ["Could not show the conflicts: PLAIN WORDS."], o.get("box"))
BROKEN = r'const $ = (id) => document.getElementById(id), broken = async () => { throw new Error("no such part"); }, main = el("main"); let covers = 0; window.LGLoader.ready = () => { covers++; };' + "\n"
for name, place, words in (("findings.js", '$("fdList")', "Could not show the findings: PLAIN WORDS."), ("acode.js", "main", "Could not show it: PLAIN WORDS."),
                           ("advisory-portal.js", "main", "Could not show it: PLAIN WORDS."), ("review.js", "main", "Could not show it: PLAIN WORDS.")):
    F = H.page_src(name)
    o = play(f"the start of {name}", BROKEN + "  const load = broken;\n" + H.extract(F, ["showList"], optional=("showList",)) + F.rstrip().splitlines()[-2]
             + f"\n  await pause(); out.said = lines({place}); out.covers = covers;\n")
    ok(f"{name}: what was read but could not be shown is said, and the loading screen goes", o.get("said") == [words] and o.get("covers") == 1, o)
o = play("the combination search", BROKEN + r"""
  const look = broken, poll = broken, drawGeo = broken, say = (n, t) => { n.textContent = t; }, s = {}; let ended = 0; const failed = () => { ended++; };
""" + H.extract(C, ["lookUp", "follow"], optional=("lookUp", "follow")) + re.search(r'^  \$\("cbCodeForm"\)\.addEventListener.*$', C, re.M).group(0) + r"""
  $("cbCodeForm").fire("submit"); await pause(); out.look = $("cbCodeMsg").textContent;
  """ + re.search(r"job = d\.id; (\w+\(\);)", C).group(1) + " await pause(); out.poll = [lines($(\"cbLog\")), ended];\n"
         + "  setTimeout(" + re.search(r"timer = setTimeout\((\w+), [^;]*700\)", C).group(1) + ", 0); await pause(); await pause(); out.next = ended;\n"
         + re.search(r"^    (?!again).*\bdrawGeo\(s\).*;$", C, re.M).group(0) + ' await pause(); out.map = lines($("cbTree"));\n')
ok("Combinations: a code, a search and a map that could not be shown are said, and Search can be pressed again",
   o.get("look") == "Could not show it: PLAIN WORDS." and o.get("poll") == [["Could not show the search: PLAIN WORDS."], 1] and o.get("next") == 2
   and o.get("map") == ["Could not draw the map: PLAIN WORDS."], o)
Y = H.page_src("advisory.js")
o = play("the advisory", BROKEN + r"""
  const openNet = broken, reloadIndex = async () => {}, sv = el("button"), NET = "", say = (t) => { out.note = t; }, sayLater = say, ALL = "*", sel = { value: "Net A" }, IDX = { networks: [] };
  let BUSY = false; const SEQ = 1, seq = 1, draw = () => { throw new Error("no such part"); };
""" + H.extract(Y, ["notShown", "showNet"], optional=("notShown", "showNet")) + H.extract(Y, ["start", "run"], optional=("start",), indent=4)
         + "  " + re.search(r"(\w+)\(sv, async", Y).group(1) + '(sv, async () => "Saved."); await pause(); out.save = [lines(main), BUSY]; main.replaceChildren();\n'
         + "  " + re.search(r"^ +(\w+\(sel\.value === ALL .*;)$", Y, re.M).group(1) + " await pause(); out.net = lines(main); main.replaceChildren(); covers = 0;\n"
         + Y[Y.index("window.LGFindingsLive?.watch({});\n") + 34:Y.rindex("})();")] + "  await pause(); out.page = lines(main); out.covers = covers > 0;\n")
ADV_LOST = ["Could not show the advisory: PLAIN WORDS."]
ok("Advisory: a save that went through but could not be shown is said as done, and the next action is not blocked",
   o.get("save") == [["It was done, but could not be shown: PLAIN WORDS. Reload the page."], False], o.get("save"))
ok("...an organisation and the page itself that could not be shown are said", o.get("net") == ADV_LOST and o.get("page") == ADV_LOST and o.get("covers") is True, o)
R = H.page_src("org-patterns.js")
o = play("the organisational patterns", BROKEN + r"""
  const $g = $, openPattern = broken, fetchDrill = broken, download = broken, tr = el("tr"), sel = el("select"), o = {}, url = "", tab = "patterns", listCsv = null; tr.closest = () => null;
""" + H.extract(R, ["showPattern", "readDrill", "rowOpens"], optional=("showPattern", "readDrill")) + r"""
  rowOpens(tr, {}); tr.click(); await pause(); out.row = $("patStatus").textContent;
""" + re.search(r'^    sel\.addEventListener\("change", \(\) => \{ o\.asn = .*$', R, re.M).group(0) + r"""
  sel.fire("change"); await pause(); out.drill = lines($("patDrill"));
""" + re.search(r"^.*\bdownload\(url, `looking-glass-.*$", R, re.M).group(0) + r"""
  await pause(); out.file = $("patStatus").textContent;
""")
ok("Organisational patterns: a pattern, its narrowed hosts and the list's file that failed on the way are said",
   o.get("row") == "Could not open the pattern: PLAIN WORDS." and o.get("drill") == ["Could not show the pattern: PLAIN WORDS."]
   and o.get("file") == "The list could not be saved: PLAIN WORDS.", o)
T = H.page_src("pattern-table.js")
o = play("a pattern list", BROKEN + r"""
  const list = broken, drill = el("div"), tab = "cross", shut = null, scope = {};
""" + H.extract(T, ["showList"], optional=("showList",)) + re.search(r"^ +\w+\(drill, tab, .*$", T, re.M).group(0) + r"""
  await pause(); out.said = lines(drill);
""")
ok("a list of patterns the same, never 'Loading the patterns…' for ever", o.get("said") == ["Could not show the patterns: PLAIN WORDS."], o)
LD = H.page_src("loader.js")
o = play("the loading screen", r"""
  { const real = globalThis.setTimeout, setTimeout = (f, ms) => real(f, ms / 1000), long = () => new Promise((r) => real(r, 80)), never = new Promise(() => {}), calm = () => false;
  const ARRIVE_MAX = 20000, pending = new Set(), held = new Set(), afterDrawing = (_n, f) => f(), uncover = () => { gone++; }, hide = uncover;
  let gone = 0, fading = false, arriving = true, taken = false, declared = false, arrived = 1, arriveAt = Date.now(), arriveTimer = 0, arriveMax = 0;
  Object.assign(window.LGLoader, {
""" + "".join(re.search(rf"^    {n} \{{.*?^    \}},\n", LD, re.M | re.S).group(0) for n in (r"wait\(p\)", r"holdArrival\(p, label\)", r"ready\(\)")) + r"""  });
  const lost = () => Promise.reject(new Error("no answer")), X = window.LGLoader, again = (f) => { gone = 0; fading = f; arriving = !f; arrived = 1; arriveAt = Date.now(); };
  X.holdArrival(lost()).catch(() => {}); X.holdArrival(never); X.ready(); await pause(); out.held = gone; await long(); out.never = gone;
  again(false); X.holdArrival(lost()).catch(() => {}); await pause(); out.failed = gone;
  again(true); X.wait(lost()).catch(() => {}); X.wait(never); X.ready(); await pause(); out.cards = gone; await long(); out.signin = gone; out.left = [pending.size, held.size]; }
""")
ok("the loading screen, a card that fails and one that never answers: it stays while one is still expected, then goes once",
   o.get("held") == 0 and o.get("never") == 1, o)
ok("...a failed card alone: it goes at once", o.get("failed") == 1, o)
ok("...after signing in the same: a failed and a never-answering card do not keep the page covered", o.get("cards") == 0 and o.get("signin") == 1
   and o.get("left") == [0, 0], o)

o = play("the step-up dialog", r"""
  N.prototype.showModal = function () { this.open = true; }; N.prototype.close = function () { this.open = false; }; N.prototype.select = function () { picked++; }; let picked = 0;
""" + H.page_src("lg-stepup.js") + r"""
  const dlg = () => document.body.querySelector("dialog"), button = (t) => dlg().querySelectorAll("button").find((b) => b.textContent === t);
  const seen = () => [dlg().querySelector("p.lg-stepup-error").textContent, button("Confirm").disabled, picked];
  const ask = () => window.LGStepUp.ask({ stepup: "code" }, { method: "POST", path: "/api/made-up" });
  let answered = null; ask().then((r) => { answered = r; }); const inp = dlg().querySelector("input");
  answer = status(403, { error: "Wrong code." }); inp.value = "000000"; inp.fire("keydown"); out.busy = button("Confirm").disabled; await pause(); out.wrong = seen(); out.waiting = answered;
  button("Confirm").click(); await pause(); out.again = [seen(), calls];
  button("Cancel").click(); await pause(); out.cancel = [answered, !!dlg()];
  answered = null; ask().then((r) => { answered = r; }); answer = status(200, { grant: "g" }); dlg().querySelector("input").fire("keydown"); await pause(); out.right = [answered, !!dlg()];
""")
ok("step-up, a wrong code by Enter: said, and Confirm works again", o.get("busy") is True and o.get("wrong") == ["PLAIN WORDS.", False, 1]
   and o.get("again") == [["PLAIN WORDS.", False, 2], 2], o)
ok("...the request waits until then; Cancel after a wrong code answers it, and the dialog is gone",
   o.get("waiting", 1) is None and o.get("cancel") == [{"ok": False}, False], o)
ok("...the next request asks anew; a right code by Enter answers it", o.get("right") == [{"grant": "g"}, False], o)
o = play("Add a person", r"""
  const $ = (id) => document.getElementById(id), LIST = { open: [], hours: 72, roles: ["analyst"] }, MADE = { link: "https://lg.example.org/join/made-up", invite: { role: "analyst" } };
  $("invTable").append(el("tbody")); $("invDone").hidden = $("invBox").hidden = true; answer = status(200, LIST);
""" + H.page_src("invites-admin.js") + r"""
  const make = async (then) => { let i = 0; answer = () => (i++ ? then() : status(200, MADE)); $("invMake").click(); await pause(); return [$("invBox").hidden, $("invDone").hidden, $("invLink").textContent === MADE.link, $("invMsg").textContent]; };
  await pause(); out.open = $("invBox").hidden;
  out.server = await make(() => status(500)); out.net = await make(() => { throw new TypeError("Failed to fetch"); }); out.odd = await make(() => status(200, {}));
  out.good = await make(() => status(200, LIST)); out.role = await make(() => status(403, { error: "Adding people is for administrators." }));
""")
MADE = "Made for the role analyst. It is in the audit log (the link itself never is)."
IN_VIEW = [False, False, True, f"{MADE} Could not load the open links: PLAIN WORDS."]
ok("Add a person: the link just made stays in view when the list cannot be read again, and the card says so", o.get("open") is False
   and o.get("server") == IN_VIEW and o.get("net") == IN_VIEW and o.get("odd") == IN_VIEW, o)
ok("...read again: the words are gone", o.get("good") == [False, False, True, MADE], o.get("good"))
ok("...a refusal (not an administrator) still hides the card", (o.get("role") or [None])[0] is True, o.get("role"))
o = play("the services stream", r"""
  const said = [], toast = (t) => said.push(t), state = { waiting: false, generation: 1, dayStart: 0, recent: [] }, replayNow = () => 1000, filterParams = () => new Map(), addRow = () => {};
  const getJSON = async (u) => { const r = await fetch(u); return r.json(); };
""" + H.extract(V, ["backfill"]) + r"""
  answer = "net"; await backfill(); out.said = said.splice(0); out.cursor = state.cursor;
  answer = status(200, { events: [] }); await backfill(); out.good = said;
""")
ok("the services stream: recent records that could not be read are said, as on the map page, and the stream goes on",
   o.get("said") == ["Could not load recent records: PLAIN WORDS."] and o.get("cursor") == 1000 and o.get("good") == [], o)
o = play("the tutorial's memory", r"""
  const KEY = "k", localStorage = { getItem: () => null, setItem() {} }; let logged = 0; window.LGLoader.later = (p, say) => { p.catch(() => { logged += say ? 100 : 1; }); };
""" + H.extract(H.page_src("tour.js"), ["server", "csrf", "tell", "store"]) + r"""
  answer = "net"; store.set("seen:/overview", "1"); store.set("never", "1"); await pause(); out.logged = logged; out.kept = [store.get("seen:/overview"), store.get("never")];
""")
ok("the tutorial: what the server could not keep is in the console, never swallowed, and this page still knows it",
   o.get("logged") == 2 and o.get("kept") == ["1", "1"], o)
QUIET = {"app.js": ("loadScope()",), "glossary-window.js": ("open()",), "services.js": ("loadGlossary()",), "overview-platforms.js": ("loadReportGlossary()", "loadScope()"),
         "findings-live.js": ("check()",), "management.js": ("checkUpdates()",), "admin-locks.js": ("load(true)",), "settings.js": ("idPoll()",), "tour.js": ("go()",)}
bare = [(n, c) for n, calls in QUIET.items() for c in calls for line in H.page_src(n).splitlines()
        if re.search(rf"(?:^|[;){{}}]|else)\s*{re.escape(c)};", line)]
ok("the quiet refreshes are handed to LGLoader.later, so a fault in one is in the console", not bare, bare)
o = play("the same step failing again", BROKEN + r"""
  { const api = async () => null;
""" + H.extract(P, ["notShown", "showWeek", "loadWeek", "loadHeld"], optional=("notShown", "showWeek")) + r"""
    for (let i = 0; i < 3; i++) { showWeek(); showHeld(); await pause(); } out.workers = [lines($("wkWeek")), lines($("wkHeld"))]; }
  { const drawGeo = broken, s = {}; for (let i = 0; i < 3; i++) {
""" + re.search(r"^    (?!again).*\bdrawGeo\(s\).*;$", C, re.M).group(0) + r"""
      await pause(); } out.map = lines($("cbTree")); }
  { let job = "j1", timer = 0, ended = 0; const failed = () => { ended++; }, done = () => {}, show = done; answer = status(200, {});
""" + H.extract(C, ["follow", "poll"], optional=("follow",)) + r"""
    for (let i = 0; i < 3; i++) { follow(); await pause(); } out.search = [lines($("cbLog")), ended]; }
  { let seq = 0; const $g = $, analyst = false, HOSTS_PAGE = false, get = async () => ({}), drillUrl = () => "", why = String, open = { row: { code: "LG-P-00000001" } };
""" + H.extract(R, ["readDrill", "fetchDrill", "drawDrill"], optional=("readDrill",)) + r"""
    for (let i = 0; i < 3; i++) { readDrill(); await pause(); } out.drill = lines($("patDrill")); }
""")
AGAIN = "Could not show it: PLAIN WORDS."
ok("a step that fails three times leaves one line, not three: the workers, the map and the search of Combinations, a pattern's narrowed hosts",
   o.get("workers") == [["Sender check, last 7 days", AGAIN], ["Reports held back by the sender check", AGAIN]] and o.get("map") == ["Could not draw the map: PLAIN WORDS."]
   and o.get("search") == [["Could not show the search: PLAIN WORDS."], 3] and o.get("drill") == ["Could not show the pattern: PLAIN WORDS."], o)
o = play("the sign-up conflicts again", r"""
  let rows = [null]; window.LGLoader.ask = async () => ({ r: { ok: true, status: 200 }, j: { days: 7, rows } }); document.getElementById("scTable").append(el("tbody"));
""" + G + r"""
  await pause(); const box = document.getElementById("signup-conflicts"); out.first = lines(box);
  await window.LGSignupConflicts.load(true).catch(() => {}); out.again = lines(box).length; rows = []; await window.LGSignupConflicts.load(true); out.good = lines(box);
""")
ok("...the sign-up conflicts: one line at most, and it goes at the next good answer", o.get("first") == ["Could not show the conflicts: PLAIN WORDS."]
   and o.get("again", 9) <= 1 and o.get("good") == [], o)
for name, src, calls, places in (("app.js", A, ("refreshStats", "refreshReplayed", "loadGeo"), ("figures", "the replayed count", "the map")),
                                 ("services.js", V, ("refreshStats", "refreshReplayed", "loadRegions"), ("figures", "the replayed count", "the regions"))):
    o = play(f"the refreshes of {name}", r"""
  const $ = (id) => document.getElementById(id), none = () => {}, placeToast = none, roomCollapsed = none, placeLine = () => { placed++; }; let placed = 0, lineRoom = 0, geoBusy = false, replayedBusy = false, replayedAt = 0, now = 1000;
  const timers = []; let toastTimer = null, toastIsError = false; const setTimeout = (f, ms) => timers.push([f, ms]), clearTimeout = (n) => { if (n) timers[n - 1] = null; };
  const over = () => { const due = timers.filter((t) => t && t[1] > 5000); timers.length = 0; for (const [f] of due) f(); return due.length; };      // every notice's time is over
  const state = { stats: { old: 1 }, facets: null, view: "sky" }, seq = { stats: 0, replayed: 0, regions: 0 };
  const filterParams = () => new Map(), replayNow = () => ++now, atParam = () => "0", loadFacets = async () => {}, animateKpi = none, pct = () => "", updateStreamEmpty = none, fitKpis = none, renderIntel = none;
  const buildGeoLayers = none, fitToGeo = none, drawCities = none, redrawIntel = none, measureLine = () => 0, stage = { setData: none }, ghana = { setData: none };
  let down = true, slow = null; const getJSON = async () => { if (slow) await slow; if (down) throw new TypeError("Failed to fetch"); return {}; }; $("toast").hidden = true; $("kReplayed").parent = $("kpiReplayed").parent = el("div");
""" + ("let lostSaid = \"\", lineHeard = \"\";\n" if name == "app.js" else "") + H.extract(src, ["lostSaid", "toast", "hideToast", "lost", "lostChanged", "sayLost", "sayBack"] if name != "app.js" else
                                                                      ["toast", "hideToast", "lost", "lostChanged", "sayLost", "sayBack"],
                                                                      optional=("lostSaid", "hideToast", "lost", "lostChanged", "sayLost", "sayBack")) + H.extract(src, calls) + r"""
  const words = () => ($("toast").hidden ? null : $("toast").textContent), one = {};
  for (const [f, what] of [""" + ", ".join(f'[{c}, "{p}"]' for c, p in zip(calls, places)) + r"""]) {
    const got = one[what] = []; down = true; await f(); await pause(); got.push(words()); const n = placed; await f(); await pause(); got.push(over(), placed - n, words());
    toast("Something else."); await f(); await pause(); got.push(words()); over(); got.push(words());
    toast("Something else."); down = false; await f(); await pause(); got.push(words()); over(); got.push(words());
    down = true; await f(); await pause(); got.push(words()); down = false; await f(); await pause(); got.push(words());
    down = true; let free = null; slow = new Promise((ok) => { free = ok; }); const late = f(); slow = null; down = false; await f(); down = true; free(); await late; await pause(); got.push(words()); down = false;
  }
  out.one = one; const all = [""" + ", ".join(calls) + r"""], left = out.left = []; down = true; for (const f of all) await f(); await pause(); left.push(words());
  down = false; await all[0](); down = true; await all[2](); await pause(); left.push(words()); down = false; await all[1](); left.push(words()); await all[2](); await pause(); left.push(words());
""")
    said = {p: f"Could not load {p}: PLAIN WORDS." for p in places}
    ok(f"{name}: figures and maps that cannot be read are named for as long as they are old, past a notice's time, and nothing is painted again while nothing changed",
       all((o.get("one") or {}).get(p, [])[:4] == [said[p], 0, 0, said[p]] for p in places), o.get("one"))
    ok("...another notice is shown for its own time, and the line is back after it", all((o.get("one") or {}).get(p, [])[4:6] == ["Something else.", said[p]] for p in places), o.get("one"))
    ok("...a good answer under another notice leaves that notice its time, and the line does not come back", all((o.get("one") or {}).get(p, [])[6:8] == ["Something else.", None] for p in places), o.get("one"))
    ok("...a new failure is named anew, the good answer takes the line away, an older request that ends late says nothing",
       all((o.get("one") or {}).get(p, [])[8:] == [said[p], None, None] for p in places), o.get("one"))
    ok("...several at once in one line; one back, the others still named; all back, no line",
       o.get("left") == [f"Could not load {n}: PLAIN WORDS." for n in (", ".join(places), ", ".join(places[1:]), places[2])] + [None], o.get("left"))

for name, src, home in (("app.js", A, "body"), ("services.js", V, "stageBar")):
    o = play(f"the line's place on {name}", r"""
  const $ = (id) => document.getElementById(id), t = $("toast"), bar = $("stageBar"), win = document.createElement("section"); win.className = "modal"; win.hidden = true;
  document.body.append(bar, win, t); const noRoom = { matches: false }; const all = document.querySelectorAll.bind(document); document.querySelectorAll = (s) => (s === "section.modal" ? [win] : all(s)); let resized = 0; const stage = { resize() { resized++; } };
  const timers = []; let toastTimer = null, toastIsError = false; const setTimeout = (f) => timers.push(f), clearTimeout = () => {};
""" + ("let lostSaid = \"\", lineHeard = \"\";\n" if name == "app.js" else "") + H.extract(src, (["lostSaid", "lineRoom", "measureLine"] if name != "app.js" else []) + ["toast", "hideToast", "placeToast", "placeLine", "roomCollapsed", "lost", "lostChanged", "sayLost", "sayBack"],
                                                                      optional=("lineRoom", "measureLine", "placeLine", "roomCollapsed")) + r"""
  const at = () => [t.parentElement === win ? "window" : t.parentElement === bar ? "stageBar" : "body", t.classList.contains("stays"), t.hidden];
  Object.defineProperty(t, "offsetTop", { value: 60 }); Object.defineProperty(t, "offsetHeight", { value: 40 }); win.hidden = false; sayLost("figures", new Error("x"), 1); out.lost = at(); toast("Something else."); out.other = at(); timers.pop()(); out.again = at(); win.hidden = true; toast("Something else."); out.page = at(); timers.pop()();
  out.moved = resized; sayBack("figures", 2); out.back = [t.hidden, resized];
""")
    ok(f"{name}: the line of what is still lost is on the page, never in or over an open window; another notice is where it always was",
       (o.get("lost"), o.get("other"), o.get("again"), o.get("page")) == ([home, True, False], ["window", False, False], [home, True, False], ["body", False, False]), o)
    ok("...the stage makes room for it once, and takes the room back when it goes" if name != "app.js" else "...it goes at the good answer",
       (o.get("moved"), o.get("back")) == ((1, [True, 2]) if name != "app.js" else (0, [True, 0])), o)
# where the stage has no room for it, the line stands at the top of the stream (the size: NO_ROOM below)
for name, src, home in (("app.js", A, "body"), ("services.js", V, "stageBar")):
    turns = re.search(r"^  const noRoom = .*\n  noRoom\.addEventListener\(.*\n", src, re.M)
    o = play(f"the line on a low screen, {name}", r"""
  const $ = (id) => document.getElementById(id), t = $("toast"), bar = $("stageBar"), stream = $("stream"), head = el("div", "stream-head"), body = el("div", "stream-body"), root = document.documentElement.style;
  document.body.append(bar, stream, t); stream.append(head, body); body.append($("rows")); const stage = { resize() {} }; root.getPropertyValue = (k) => root[k] || "";
  let low = true, turn = () => {}; window.matchMedia = () => ({ get matches() { return low; }, addEventListener(e, f) { turn = f; } });
  const timers = []; let toastTimer = null, toastIsError = false; const setTimeout = (f) => timers.push(f), clearTimeout = () => {}; Object.defineProperty(t, "offsetHeight", { value: 40 });
""" + ("let lostSaid = \"\", lineHeard = \"\";\n" if name == "app.js" else "") + (turns.group(0) if turns else "")
             + H.extract(src, (["lostSaid", "lineRoom", "measureLine"] if name != "app.js" else []) + ["toast", "hideToast", "placeToast", "placeLine", "roomCollapsed", "lost", "lostChanged", "sayLost", "sayBack"],
                         optional=("roomCollapsed",)) + r"""
  const at = () => [t.parentElement === stream && stream.children.indexOf(t) === stream.children.indexOf(head) + 1 ? "stream" : t.parentElement === bar ? "stageBar" : t.parentElement === document.body ? "body" : "elsewhere", t.className, t.hidden, t.getAttribute("role")];
  const side = (is) => { low = is; turn(); return at(); };
  sayLost("figures", new Error("x"), 1); out.low = at(); $("rows").before(el("div", "stream-notice", "NEW REPORTS")); out.both = lines(stream);
  stream.classList.add("collapsed"); if (typeof roomCollapsed === "function") roomCollapsed(); out.room = root["--stream-h"]; stream.classList.remove("collapsed");
  out.turned = [side(false), side(true)]; toast("Something else."); out.other = side(false); out.words = t.textContent; timers.pop()(); out.after = at(); out.again = side(true);
  stream.classList.add("collapsed"); sayBack("figures", 2); out.back = [t.hidden, root["--stream-h"], side(false)[2], side(true)[2]]; sayLost("figures", new Error("x"), 3); out.anew = at();
""")
    STREAM = ["stream", "stream-notice", False]
    ok(f"{name}: with no room on the stage the line stands under the stream's title bar, as the word of new reports looks, and is read aloud", o.get("low") == [*STREAM, "status"], o.get("low"))
    ok("...with the word of new reports in the list both are there, the line above", o.get("both") == ["Could not load figures: PLAIN WORDS.", "NEW REPORTS"], o.get("both"))
    ok("...the list hidden: the line is no part of the list, and the stage ends above it", o.get("room") == "166px", o.get("room"))
    ok("...a turn of the phone moves it at once, there and back, and it is not read aloud again", o.get("turned") == [[home, "toast stays", False, None], [*STREAM, None]], o.get("turned"))
    ok("...a turn under another notice leaves that notice alone; the line comes back in its place, not read again",
       (o.get("other"), o.get("words"), o.get("after"), o.get("again")) == (["body", "toast", False, None], "Something else.", [home, "toast stays", False, None], [*STREAM, None]), o)
    ok("NEGATIVE: with nothing lost no turn brings it back, and the room is given back; lost anew, it is read aloud again",
       o.get("back") == [True, "114px", True, True] and o.get("anew") == [*STREAM, "status"], (o.get("back"), o.get("anew")))
PLAT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CSS = {f: open(os.path.join(PLAT, "static", "css", f), encoding="utf-8").read() for f in ("app.css", "services.css")}
over = {k: int(re.search(rx, CSS["app.css"], re.M).group(1)) if re.search(rx, CSS["app.css"], re.M) else 99 for k, rx in
        (("line", r"^\.toast\.stays \{ z-index: (\d+)"), ("drawer", r"^  \.drawer \{[^}]*z-index: (\d+)"), ("scrim", r"^\.modal-scrim \{[^}]*z-index: (\d+)"))}
ok("app.css: the line lies under the drawer and the windows, between the panels", over["line"] < over["drawer"] < over["scrim"] and re.search(
   r"^\.toast\.stays \{[^}]*left: calc\(var\(--left-w\)[^}]*right: calc\(var\(--right-w\)", CSS["app.css"], re.M) is not None, over)
SV = open(os.path.join(PLAT, "templates", "services.html"), encoding="utf-8").read()
bar = re.search(r'<div class="stage-bar" id="stageBar">.*?\n  </div>', SV, re.S).group(0)
ok("services: the switch, the regions notice and the line stand one under the other in the stage bar", 'id="regionNotice"' in bar and ".stage-bar > .toast.stays { position: static;" in CSS["services.css"]
   and not re.search(r"^\.region-notice \{[^}]*position: fixed", CSS["services.css"], re.M), bar[-300:])
IG = H.page_src("intel.js")
o = play("Intel gathered", r"""
  const $ = (id) => document.getElementById(id), box = el("section"), back = el("div"), body = el("div"), shell = () => {}, SEC = {}, KIND_OF = {}, plural = (n, w) => `${n} ${w}`, said = [], toast = (t) => said.push(t);
  let openGen = 0, lastWhy = ""; const get = async () => answer, writeClip = async () => { throw new Error("no recorder"); };
""" + H.extract(IG, ["copy", "copyIt", "beaconCode", "inWindow", "open", "gather", "openMatch", "leads", "compareLeads"], optional=("copyIt", "inWindow", "gather", "compareLeads"))
         + "  const go = el(\"button\"), x = { kind: \"k\", value: \"v\" };\n" + re.search(r'^ *go\.addEventListener\("click", \(\) => [^\n]*openMatch\(x\)[^\n]*\n', IG, re.M).group(0) + r"""
  answer = {}; open("Example", "issues"); await pause(); out.open = lines(body); body.replaceChildren(); answer = { places: [null] }; go.click(); await pause(); out.match = lines(body);
  open("Example", "issues"); openGen++; body.replaceChildren(el("p", "", "Another name")); await pause(); out.newer = lines(body);
  copy("a", "the code"); await pause(); out.copy = said;
  answer = { leads: [null], days: [] }; const card = $("cardLeads"), st = el("div", "dt-stage"); card.append(el("div", "dz-head"), $("leadSub"), $("leadList")); window.LGDetective = { mount: () => ({ el: st, found: async () => { throw new Error("no lamp"); } }) };
  leads(); await pause(); out.leads = [$("leadSub").textContent, card.querySelectorAll(".dt-stage").length, card.hidden];
  const row = el("li"); answer = "net"; await beaconCode(row, "/x", () => {}); out.code = lines(row);
""")
ok("Intel gathered: a name, and a match of Looking Glass asks, that cannot be drawn say so in the window, and not over a name opened since",
   o.get("open") == ["Could not show it: PLAIN WORDS."] and o.get("match") == ["Could not show it: PLAIN WORDS."] and o.get("newer") == ["Another name"], o)
ok("...a copy that fails says so", o.get("copy") == ["Not copied: PLAIN WORDS."], o.get("copy"))
ok("...Looking Glass asks: matches that cannot be shown are said, and nothing goes on comparing", o.get("leads") == ["Could not show the matches: PLAIN WORDS.", 0, False], o.get("leads"))
ok("...a beacon's code that cannot be had is said on its row (nobody waits for it)", len(o.get("code", [])) == 1 and o["code"][0].startswith("No code for this one: "), o.get("code"))
o = play("Settings, Update", "  let tab; document.addEventListener = (e, f) => { tab = f; }; \n"
         + "  const J = { busy: true, get log() { throw new Error(\"not to be drawn\"); } }; answer = { ok: true, status: 200, json: async () => J };\n"
         + H.page_src("platform-update.js") + r"""
  tab({ detail: "update" }); await pause(); out.box = lines($up()); tab({ detail: "other" });
  function $up() { return document.getElementById("upBody"); }
""")
ok("Settings, Update: a state that cannot be drawn is said, never an empty card", o.get("box") == ["Could not show the update: PLAIN WORDS."], o.get("box"))
o = play("the patterns' figures of the whole day", "  const $ = (id) => document.getElementById(id), reducedMotion = true; const outs = out.said = [];\n" + H.extract(A, ["patternTiles"]) + r"""
  for (const a of ["net", status(500), status(403), status(200, { ready: false }), status(200, { ready: true, org_rows: 1, shared: 2, cross: 3 })]) {
    const box = el("div"), kpis = el("div"); kpis.isConnected = true; box.append(kpis); answer = a; patternTiles(kpis, null); await pause(); outs.push([lines(box).filter((x) => x.startsWith("Could not")), kpis.children.length]); }
""")
NO_PATTERNS = ["Could not load the organisational patterns: PLAIN WORDS."]
ok("the map's analysis window: patterns that cannot be read are said under the figures; a role that may not see them, or a day not counted yet, gets no word",
   o.get("said") == [[NO_PATTERNS, 0], [NO_PATTERNS, 0], [[], 0], [[], 0], [[], 3]], o.get("said"))
GW = H.page_src("glossary-window.js")
o = play("the glossary's reports", r"""
  const $ = (id) => document.getElementById(id), GLOSSARY = [{ group: "Terms", items: [{ term: "one", def: "a term" }] }], httpUrl = () => false, state = {};
  const D = { communications: [], reports: [], families: [] }, getJSON = async () => { if (answer === "net") throw new TypeError("Failed to fetch"); return D; }; $("glSearch").value = "";
""" + H.extract(GW, ["draw", "once", "read", "about", "families", "item", "comms", "services", "reports", "lost"]) + "  window.LGGlossary = { draw, about, families, reports, lost };\n"
         + H.extract(W, ["reportGroups", "renderGlossary", "loadReportGlossary"]) + H.extract(V, ["glossaryLost", "loadGlossary", "reportTerms"]) + r"""
  for (const [k, a] of [["lost", "net"], ["back", status(200, D)]]) { answer = a; await loadReportGlossary(); renderGlossary(); let svc = "read";
    try { await reportTerms(); } catch (e) { svc = lost(e); } out[k] = [$("glCount").textContent, svc]; }
""")
UNREAD = " · could not load the reports' terms: PLAIN WORDS."
ok("the glossary says beside its number of terms that the reports' own could not be read, until they are: the Overview's tab, the services platform",
   o.get("lost") == [f"1 term{UNREAD}", UNREAD] and o.get("back") == ["1 term", "read"], o)
ok("...and the window says it in the same words, and a file of terms that cannot be read", "said = lost(err)" in GW and "`Could not load the terms: ${window.LGLoader.errorText(err)}" in GW)
o = play("the pattern window", r"""
  N.prototype.contains = () => false; Object.defineProperty(N.prototype, "lastChild", { get() { return this.children[this.children.length - 1] || null; } });      // the made-up page has none
  const $ = (id) => document.getElementById(id), box = el("section"), back = el("div"), body = el("div"), shell = () => {}, SEC = {}, GROUPS = ["Infections"], STATE_META = {}, ITEM_SLOW_MS = 1000, SLOW_TEXT = "";
  const plural = (n, w) => `${n} ${w}s`, counted = (o, n, w) => `${n} ${w}s`, railNone = (b) => b, pick = () => {}, pickExtra = pick, paint = pick; let openGen = 0, st = null, faulty = false, gate = null, open = null;
  const shut = () => { gate = new Promise((ok) => { open = ok; }); }, get = async (u) => { await gate; if (u === "/across") throw new Error("no answer"); return { state: "ok", records: 2 }; };
  const O = { kind: "Known pattern", drill: async () => ({ total: 6 }), keys: () => ["inf:a"], groupOf: () => "Infections", itemText: String, count: String, nets: () => { if (faulty) throw new Error("cannot be drawn"); return []; },
    otherNets: () => 0, perDay: () => ({}), intelUrl: (k) => `/item/${k}`, acrossUrl: "/across" };
""" + H.extract(IG, ["byText", "inWindow", "openPattern", "drawPattern"], optional=("byText", "inWindow")) + r"""
  shut(); await openPattern("LG-KP-00000001", O); open(); await pause(); const x = body.querySelector(".ig-rep-x"); out.across = x ? lines(x) : null;
  shut(); await openPattern("LG-KP-00000001", O); faulty = true; open(); await pause(); out.faulty = lines(body);
""")
ok("the pattern window: Across reports that cannot be gathered is said on its own line", o.get("across") == ["Across reports", "Could not gather it: PLAIN WORDS."], o.get("across"))
ok("...a window that cannot be drawn again says so, never the old one without a word", o.get("faulty") == [AGAIN], o.get("faulty"))


def held(query, w, h):
    """Does this media query hold at this size? (min/max width and height only)"""
    return any(all((w if k == "width" else h) >= int(n) if a == "min" else (w if k == "width" else h) <= int(n)
                   for a, k, n in re.findall(r"\((min|max)-(width|height): (\d+)px\)", one)) for one in query.split(","))


def told_at(css, rule, w, h):
    """Does this whole rule of `css`, inside a media query, hold at this size?"""
    for m in re.finditer(r"^@media ([^{]+)\{((?:[^{}]*\{[^{}]*\})*)\s*\}", re.sub(r"/\*.*?\*/", "", css, flags=re.S), re.M):
        if rule in [r.strip() for r in re.findall(r"[^{}]+\{[^{}]*\}", m.group(2))] and held(m.group(1), w, h):
            return True
    return False


def hides(css):
    """The rules of `css` that take the notice away, whatever the size; [hidden] is the page's own word for it."""
    return [s.strip() for s, body in re.findall(r"([^{}]+)\{([^{}]*)\}", re.sub(r"/\*.*?\*/", "", css, flags=re.S))
            if re.search(r"\.toast|\.stays|\.stream-notice|#toast", s) and re.search(r"display: *none|visibility: *hidden", body) and not s.strip().endswith("[hidden]")]


AWAY = ".toast.stays { display: none; }"
made_up = "@media (max-height: 500px) { .a:not([hidden]) ~ %s }\n" % AWAY
ok("NEGATIVE: a longer rule that ends in the same words does not count for the shorter one, and counts for itself",
   not told_at(made_up, AWAY, 844, 390) and told_at(made_up, ".a:not([hidden]) ~ " + AWAY, 844, 390) and told_at(made_up.replace(".a:not([hidden]) ~ ", ""), AWAY, 844, 390))
ok("the line is hidden at no size, on neither page", [hides(CSS[f]) for f in CSS] == [[], []], [hides(CSS[f]) for f in CSS])
ok("NEGATIVE: a rule that hides it, at some sizes or behind the regions notice, is found", len(hides(made_up)) == len(hides("@media (max-height: 500px) { %s }" % AWAY)) == 1)
NO_ROOM = {n: (re.findall(r'^  const noRoom = window\.matchMedia\("([^"]+)"\);', src, re.M) or ["(max-width: 0px)"])[0] for n, src in (("map", A), ("services", V))}
STAGE, STREAM = ((390, 844), (768, 1024), (1440, 900), (1366, 768)), ((960, 540), (900, 510), (844, 390), (800, 400), (740, 360), (667, 375), (375, 553), (375, 667))
ok("the line's place, one size for both pages: in the stream on low screens, phones held sideways and small upright phones; on the stage at every other size",
   NO_ROOM["map"] == NO_ROOM["services"] and [held(NO_ROOM["map"], *s) for s in STAGE + STREAM] == [False] * len(STAGE) + [True] * len(STREAM), NO_ROOM)
LOW = (".stage-hint, .stage-legend { display: none; }", ".map-zoom { flex-direction: row; top: calc(var(--hud-h) + var(--gutter) * 2); bottom: auto; }",
       ".stream { max-height: calc(100% - var(--hud-h) - var(--gutter) * 4 - 32px - env(safe-area-inset-bottom)); }")
ok("services, low screens: no hint, the zoom buttons in the row of the view switch, and the stream begins below that row",
   all(told_at(CSS["services.css"], r, *s) for r in LOW for s in ((844, 390), (844, 460), (800, 400), (740, 360), (667, 375))), [r for r in LOW if not told_at(CSS["services.css"], r, 740, 360)])
ok("...upright and on wide screens the stream and the zoom buttons stay as they are", not any(told_at(CSS["services.css"], r, *s) for r in LOW for s in (*STAGE, (960, 540), (375, 667))))
BESIDE = ".stage-bar:has(> .region-notice:not([hidden])) ~ .map-zoom { flex-direction: row; }"
ok("services, small screens with the list hidden: under the regions notice the zoom buttons stand side by side, clear of it",
   all(told_at(CSS["services.css"], BESIDE, *s) for s in ((375, 553), (360, 590), (430, 600), (640, 500), (740, 490))))
ok("...where the notice does not reach them they stay one under the other", not any(told_at(CSS["services.css"], BESIDE, *s) for s in (*STAGE, (375, 667), (960, 540))))
o = play("the regions notice on low screens", r"""
  const ids = {}, $ = (id) => (id === "mapLost" ? ids.mapLost || null : document.getElementById(id)), bar = $("stageBar"), hint = $("stageHint"), note = $("regionNotice"), stream = $("stream"), streamBody = $("streamBody"), rowsEl = $("rows"), map = el("div", "region-notice");
  bar.append(el("div"), hint, note, $("toast")); stream.append(el("div", "stream-head"), streamBody); streamBody.append(rowsEl); let sized = 0; const stage = { resize() { sized++; } };
  document.documentElement.style.getPropertyValue = function (k) { return this[k] || ""; }; const noRoom = { matches: false }; let lowest = false; const mq = () => lowest;
""" + H.extract(V, ["roomCollapsed", "placeNotices"], optional=("roomCollapsed", "placeNotices",)) + r"""
  const at = () => { if (typeof placeNotices === "function") placeNotices(); const p = note.parentElement; return [p === bar ? "bar" : p === streamBody ? "list" : p === stream ? "title bar" : "elsewhere", p.children.indexOf(note), note.className, map.parentElement === p && p.children.indexOf(map) === p.children.indexOf(note) + 1 ? map.className : null]; };
  out.wide = at(); noRoom.matches = true; out.low = at(); ids.mapLost = map; note.after(map); out.map = at();
  stream.classList.add("collapsed"); out.hidden = at(); lowest = true; out.lowest = at(); out.room = document.documentElement.style["--stream-h"]; await pause(); out.sized = sized; map.hidden = true; at(); out.less = document.documentElement.style["--stream-h"]; map.hidden = false; lowest = false; noRoom.matches = false; stream.classList.remove("collapsed"); out.back = at(); out.toast = bar.children[bar.children.length - 1] === $("toast");
""")
ok("services: with no room on the stage the regions notice stands at the top of the list, as the word of new reports looks, and a lost map's under it",
   (o.get("low"), o.get("map")) == (["list", 0, "stream-notice", None], ["list", 0, "stream-notice", "stream-notice"]), o)
ok("...the list hidden: on the stage again, but for the lowest screens, where they stand under the list's title bar, in sight", (o.get("hidden"), o.get("lowest")) == (["bar", 2, "region-notice", "region-notice"], ["title bar", 1, "stream-notice", "stream-notice"]), o)
ok("...there the stage ends above them (12 pixels more for each, their own height aside) and is measured again", (o.get("room"), o.get("less")) == ("138px", "126px") and o.get("sized", 0) >= 1, o)
ok("NEGATIVE: with room on the stage it stays below the switch, above the line, before and after", (o.get("wide"), o.get("back"), o.get("toast")) == (["bar", 2, "region-notice", None], ["bar", 2, "region-notice", "region-notice"], True), o)
ok("...its button keeps its look in the list", ".stream-notice button:not(.pill-btn) {" in CSS["app.css"])
# the sizes above are measured with this text (124 letters: 784 pixels in one row): a longer one needs them measured again
LD = H.page_src("loader.js")
WHY_MOST = max(len(re.search(r'UNREACH = "([^"]+)"', LD).group(1)), len(re.search(r': "(Something went wrong on this page\.[^"]*)"', LD).group(1)))
most = {n: len("Could not load : ") + len(", ".join(re.findall(r'sayLost\("([^"]+)"', src))) + WHY_MOST for n, src in (("map", A), ("services", V))}
ok("the longest words the line can hold are no longer than those its place is measured for", 0 < max(most.values()) <= 124, most)


print("11. The map's libraries, late or missing")
FADE = H.page_src("arrive-fade.js")
o = play("the loading screen's own limit (arrive-fade.js)", r"""
  const root = el("html", "lg-arriving"), over = document.getElementById("lgTransition"), label = el("div", "lg-transition-label", "Loading"); over.append(label); document.body.append(over); over.id = "lgTransition";
  document.querySelector = (s) => (s === "#lgTransition .lg-transition-label" ? label : null);
  const ways = () => over.querySelectorAll("a").map((a) => [a.textContent, a.href]);
  const limit = (state, readyAt) => {                       // the piece of the page, with a clock of its own
    let now = 0, timers = [], ready = null; root.classList.add("lg-arriving"); over.querySelectorAll("a").forEach((a) => a.remove()); label.textContent = "Loading"; document.readyState = state;
    document.addEventListener = (e, f) => { if (e === "DOMContentLoaded") ready = f; };
    const piece = (setTimeout, clearTimeout, performance) => {
""" + FADE[FADE.index("  const SAFETY = 10000;"):FADE.rindex("})();")] + r"""
    };
    piece((f, ms) => timers.push({ f, at: now + ms }), (n) => { if (timers[n - 1]) timers[n - 1].at = Infinity; }, { now: () => now });
    const until = (t) => { for (const x of timers) if (x.at <= t) { now = x.at; x.at = Infinity; x.f(); } now = t; };
    if (readyAt != null) { until(readyAt); document.readyState = "interactive"; ready?.(); }
    return (t) => { until(t); return [root.classList.contains("lg-arriving"), label.textContent]; };
  };
  let at = limit("loading", null); out.late = at(10001); at = limit("loading", 15000); out.wait = at(24000); out.gone = at(25001);
  out.way = ways();
  at = limit("loading", 300); out.same = [at(9999)[0], at(10001)[0], ways().length];
  at = limit("loading", null); out.never = [at(9999)[0], ways().length, ...at(30000), ways()];
  document.body.classList.add("ov-page"); at = limit("loading", null); out.there = [...at(30000), ways()]; at = limit("loading", 15000); out.thereIn = [at(25001)[0], ways().length]; document.body.classList.remove("ov-page");
""")
ok("a script of the page still on its way after 10 s: the loading screen stays and says 'Still loading'", o.get("late") == [True, "Still loading"], o)
ok("...the scripts in after 15 s: the page has its full wait from then, and the screen still goes by itself", (o.get("wait") or [0])[0] is True and (o.get("gone") or [1])[0] is False, o)
ok("...the link to the Overview goes when the scripts are in", o.get("late") == [True, "Still loading"] and o.get("way") == [], o)
ok("NEGATIVE: scripts in at once, as every day: gone 10 s after the start, as before, without a link", o.get("same") == [True, False, 0], o)
ok("a script that neither comes nor fails: at 30 s the loading screen says 'Still loading' and holds one link, 'Go to the Overview'",
   o.get("never") == [True, 0, True, "Still loading", [["Go to the Overview", "/"]]], o)
ok("...on the Overview itself the one link is 'Go to Your account', never the page that hangs", o.get("there") == [True, "Still loading", [["Go to Your account", "/account"]]], o)
ok("...and it goes there too when the scripts are in", o.get("thereIn") == [False, 0], o)
o = play("a library that did not arrive (app.js)", r"""
  let loads = 0; const location = { reload() { loads++; } }; window.LGLoader.holdArrival = (p, words) => { out.held = [p instanceof Promise, words]; };
  const tile = el("span", "kpi-value", "0"); document.body.append(tile);
""" + H.extract(H.page_src("app.js"), ["librariesMissing"], optional=("librariesMissing",)) + r"""
  if (typeof librariesMissing === "function") { librariesMissing(); const box = document.body.querySelector(".unsupported"); out.said = lines(box); out.role = box.getAttribute("role"); box.querySelector("button").click(); out.loads = loads; out.tile = tile.textContent; }
""")
ok("the page says the map could not be loaded and what it needs, with 'Try again'", (o.get("said") or [""])[0] == "The map could not be loaded" and "api.mapbox.com and unpkg.com" in " ".join(o.get("said", []))
   and (o.get("said") or [""])[-1] == "Try again" and o.get("role") == "alert" and o.get("loads") == 1, o)
ok("...no figure stands at 0 that was never read, and the loading screen is let go", o.get("tile") == "–" and (o.get("held") or [False])[0] is True, o)
o = play("the map library's style file (arrive-fade.js, app.js)", r"""
  const heard = {}; document.addEventListener = (e, f, early) => { if (early === true) heard[e] = f; };
  const link = () => Object.assign(el("link"), { id: "mapStyle", media: "print" });
""" + (re.search(r'^  for \(const what of \["load", "error"\]\) \{\n    document.*?^  \}\n', FADE, re.M | re.S) or [""])[0] + r"""
  const tell = (l, e) => { heard[e]?.({ target: l }); return [l.media, l.dataset.came]; };
  const good = link(); out.good = [tell(good, "load"), tell(good, "error")]; out.bad = tell(link(), "error"); out.other = tell(Object.assign(el("img"), { media: "" }), "load");
  const timers = []; const known = ((setTimeout) => {
""" + H.extract(H.page_src("app.js"), ["STYLE_MAX", "styleKnown"], optional=("STYLE_MAX", "styleKnown")) + r"""
    return typeof styleKnown === "function" ? styleKnown : () => Promise.resolve("not asked"); })((f, ms, v) => timers.push([() => f(v), ms]));
  const first = async (p) => Promise.race([p, pause().then(() => "waits")]);
  const late = link(), p = known(late); out.waits = await first(p); late.fire("load"); out.then = await first(p);
  const failed = link(), q = known(failed); failed.fire("error"); out.failed = await first(q);
  const never = known(link()); out.never = await first(never); out.after = timers.at(-1)?.[1]; timers.at(-1)?.[0](); out.given = await first(never);
""")
ok("the style file is switched on once it is in, once; one that failed never is, and nothing else on the page is touched",
   o.get("good") == [["all", "load"], ["all", "load"]] and o.get("bad") == ["print", "error"] and (o.get("other") or [0])[0] == "", o)
ok("...the map waits for it until it is in or has failed", [o.get(k) for k in ("waits", "then", "failed")] == ["waits", True, True], o)
ok("...6 s at most, less than the loading screen stays (8 s)", [o.get(k) for k in ("never", "after", "given")] == ["waits", 6000, False], o)
MAPJS = H.page_src("app.js")
with open(os.path.join(os.path.dirname(HERE), "templates", "index.html"), encoding="utf-8") as fh:
    LINK = re.search(r"<link [^>]*mapbox-gl\.css[^>]*>", fh.read())[0]
ok("...asked before the map is built; too late is said as a library that is missing",
   0 < MAPJS.find("if (!mapStyle.dataset.came && !(await styleKnown(mapStyle))) { librariesMissing(); return; }") < MAPJS.find("const map = new mapboxgl.Map("))
ok("the style file holds up no paint; its address, its fixed content and crossorigin are as they were", 'media="print"' in LINK and 'id="mapStyle"' in LINK
   and LINK.endswith('href="https://api.mapbox.com/mapbox-gl-js/v3.8.0/mapbox-gl.css" rel="stylesheet" integrity="sha384-GTsgKcJXGSkBp0M68qpxkz9XovzVH0PwSrjYONvkn3tXtySOSq+a14bG2gVJHwQG" crossorigin="anonymous">'), LINK)
ok("...asked before anything of the map is built", "if (!window.mapboxgl || !window.deck) { librariesMissing(); return; }" in H.page_src("app.js"))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
