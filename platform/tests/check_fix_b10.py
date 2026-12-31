#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The page-script bugs the 2026-11-27 whole-codebase audit found (batch 10), each kept fixed. These are browser
scripts and the suite has no JavaScript engine, so each check reads the page file itself (the held copy
$LG_HELD_DIR/<name>.new when LG_HELD_DIR is set and holds it, else static/js/<name>) and checks the exact code of the fix:
  10-1  combos-enrich.js: the ticks of an earlier search are cleared when the next search's box is built;
  10-2  findings.js: a quiet refresh that loses the connection keeps the list (and a reply being written);
  10-3  findings.js: what is being written in a card is kept by finding and field and put back after a redraw;
  10-4  intelligence.js: only the newest read of a report's view draws;
  10-5  lg-select.js: Enter in the search picks the first match, passing over only the empty option;
  10-6  intel.js / kb-services.js: the keyboard focus stays in place when the pane or table is drawn again;
  10-7  intelligence.js: one Escape listener for the host box, removed however the box closes;
  10-8  config-page.js: "Use the default" clears the "outside its range" mark;
  10-9  kb-settings.js: the issues table draws the first 400 and says so;
  10-10 kb-notes.js: the always-hidden tabs and the code only they reached are gone;
  10-11 findings.js / findings-live.js: a person's own change is taken as known, not shown as someone else's;
  10-12 connectors-admin.js: no "..." in the address hints;
  10-13 combos-enrich.js: a refused read of the search's state is said, not read as a state;
  10-14 glossary.js: the services platform's heatmap is the chosen country's, not "Ghana";
  10-15 intel.js, org-patterns.js, settings.js: texts are sorted with a function, in the order they had without one;
  10-16 auth-passkey.js, lg-stepup.js: a passkey's bytes are written without "=", as before;
  10-17 loader.js: a download's name and a form field's name are read by shorter patterns, with the same result;
  extra combos.js: the analyst-code picker says "The first 40 of N" when more match.
Run: .venv/bin/python tests/check_fix_b10.py   (LG_HELD_DIR=<folder>: check the held .new page files)"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = os.environ.get("LG_HELD_DIR", "")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{info}]"))
    if not cond:
        fails.append(label)


def page(name):
    held = os.path.join(HELD, f"{name}.new") if HELD else ""
    p = held if held and os.path.exists(held) else os.path.join(ROOT, "static", "js", name)
    try:
        return open(p, encoding="utf-8").read()
    except OSError as e:
        ok(f"{name} can be read", False, str(e))
        return ""


def body(src, head, end_marker="\n  }\n"):
    """the text of a function from its head to the end of its block (two-space indented closing brace)"""
    i = src.find(head)
    if i < 0:
        return ""
    j = src.find(end_marker, i)
    return src[i:j if j > 0 else len(src)]


print("10-1 combos-enrich.js: ticks belong to one search")
ce = page("combos-enrich.js")
tf = re.search(r"const ticksFor = \(job\) => \{(.*?)\};", ce, re.S)
ok("a function clears the three tick sets when the search changes",
   bool(tf) and all(f"{s}.clear()" in tf.group(1) for s in ("ticked", "tickedInf", "tickedIss")) and "tickJob !== job" in tf.group(1))
bx = body(ce, "  function box(job, s, entry) {")
ok("the box of a search starts by taking its own ticks", bool(bx) and bx.index("ticksFor(job)") < bx.index("fetch(`/api/combos/search/${encodeURIComponent(job)}`")
   if "ticksFor(job)" in bx and "fetch(`/api/combos/search/${encodeURIComponent(job)}`" in bx else False)

print("10-13 combos-enrich.js: the search's state is read only from an answer that was accepted")
# an accepted answer cut off on the way is thrown too, never read as {} (tests/check_failures_said.py runs it)
ok("the state read checks r.ok and throws on a refusal, and on an accepted answer that cannot be read",
   bool(re.search(r"fetch\(`/api/combos/search/\$\{encodeURIComponent\(job\)\}`, \{ cache: \"no-store\" \}\)\.then\(async \(r\) => \{\s*const st = await r\.json\(\)\.catch\(\(e\) => \{ if \(r\.ok\) throw e; return \{\}; \}\);[^\n]*\s*if \(!r\.ok\) throw", ce)))
ok("no state is read straight from an unchecked answer", ".then((r) => r.json()).then((st)" not in ce)

fd = page("findings.js")
print("10-2 findings.js: a quiet refresh that loses the connection keeps the page")
ld = body(fd, "  async function load(quiet) {")
cat = ld[ld.find("} catch {"):ld.find("if (seq !== loadSeq) return;\n    if (!r.ok)")] if "} catch {" in ld else ""
ok("the catch returns for a quiet refresh before it replaces the list",
   "if (quiet) return;" in cat and cat.index("if (quiet) return;") < cat.index('$("fdList").replaceChildren') if '$("fdList").replaceChildren' in cat else False, cat[:200])

print("10-3 findings.js: what is being written survives a redraw")
ok("a drafts map, kept by finding and field", "const drafts = new Map();" in fd and "node.dataset.draft = `${f.id}|${key}`;" in fd
   and "if (v != null) node.value = v;" in fd)
ok("every input in the list records its draft", 'if (e.target.dataset?.draft) drafts.set(e.target.dataset.draft, e.target.value);' in fd)
for key, var in (("reply", "rta"), ("codes", "rcodes"), ("decide", "dta"), ("move", "com")):
    ok(f"the {key} field is kept ({var})", f'keep(f, "{key}", {var})' in fd)
ok("the advisory's recipients are kept", "keep(f, `sent:${a.network || \"\"}`, rec);" in fd)
ok("a reply being written keeps its box open", "if (kept.some(Boolean)) rp.open = true;" in fd)
ok("a sent reply, decision or move forgets its draft (3 places)", fd.count("done(f); Object.assign(f, d.finding);") == 3, fd.count("done(f); Object.assign"))

print("10-11 findings.js / findings-live.js: a person's own change is theirs")
ok("findings.js tells the live watch after its own actions", "const done = (f) => { forget(f); window.LGFindingsLive?.mine(); };" in fd
   and "window.LGFindingsLive?.mine(); showList();" in fd)
fl = page("findings-live.js")
ok("mine() during a check on its way takes the fingerprint again afterwards",
   "mine() { base = null; if (asking) again = true; else window.LGLoader.later(check()); }," in fl and "if (again) { again = false; base = null; window.LGLoader.later(check()); }" in fl)

print("10-4 intelligence.js: only the newest read draws")
it = page("intelligence.js")
fv = body(it, "  async function fetchView(scroll) {")
ok("a sequence number per read", "const seq = ++viewSeq;" in fv)
ok("an older answer stops before it draws (answer and failure)", fv.count("if (seq !== viewSeq) return;") == 2
   and fv.rindex("if (seq !== viewSeq) return;") < fv.index("drawView(pane, d);") if "drawView(pane, d);" in fv else False)

print("10-7 intelligence.js: one Escape listener for the host box")
hv = body(it, "  async function hostView(ip, from) {")
ok("the previous box's listener is removed when a new box opens",
   'if (hostKey) { document.removeEventListener("keydown", hostKey); hostKey = null; }' in hv)
ok("Close removes the listener too (one shut for Close and Escape)", 'x.addEventListener("click", shut);' in hv
   and 'document.removeEventListener("keydown", onKey)' in hv[hv.find("const shut"):hv.find("const onKey")])

print("10-5 lg-select.js: Enter picks the first match")
ls = page("lg-select.js")
ok("the empty option is passed over, nothing else", 'items.find((b) => b.dataset.value !== "") || items[0]' in ls)
ok("the old 'second item' rule is gone", "items[1] && search.value ? items[1] : items[0]" not in ls)

print("10-6 intel.js / kb-services.js: focus stays in place")
ig = page("intel.js")
pt = body(ig, "  function paint(scrollTop) {")
ok("intel.js paint() redraws through paintNow and puts the focus back", "paintNow(scrollTop);" in pt and "focus({ preventScroll: true })" in pt
   and "function paintNow(scrollTop) {" in ig)
ks = page("kb-services.js")
ok("kb-services.js: '+N more' / 'show fewer' gives the focus back to its row's button",
   "tr.dataset.report = x.name;" in ks and '$("svcTable").querySelector(`tr[data-report="${CSS.escape(x.name)}"] .svc-more`)?.focus();' in ks)

print("10-8 config-page.js: 'Use the default' clears the mark")
cp = page("config-page.js")
ok("the range check is one function, run when the row is drawn", "const check = () => {" in cp and "      check();\n      inp.addEventListener" in cp)
ok("Use the default runs it after clearing the value",
   'back.addEventListener("click", () => { edits.set(i.key, ""); inp.value = ""; inp.placeholder = `default ${fmt(i.default)}`; check(); state(); });' in cp)

print("10-9 kb-settings.js: the issues table is cut at 400, and says so")
kss = page("kb-settings.js")
ri = body(kss, "  function renderIss() {")
ok("the first 400 rows", "for (const x of rows.slice(0, 400))" in ri)
ok("'Showing 400 of N' when there are more", "if (rows.length > 400)" in ri and "Showing 400 of ${fmt(rows.length)}" in ri)

print("10-10 kb-notes.js: no dead tabs")
kn = page("kb-notes.js")
ok("only the Paste tab", '"Paste a code"' in kn and '"Seen in the reports"]' not in kn and '["build", "Build one"]' not in kn)
ok("the code only those tabs reached is gone", all(x not in kn for x in ("function seenPane", "function buildPane", "async function ensureIntel")))
ok("renderPane draws the paste pane", "function renderPane() { pastePane(); }" in kn)

print("10-12 connectors-admin.js: no '...' hint")
ca = page("connectors-admin.js")
ok('no "https://..." anywhere', "https://..." not in ca)

print("10-14 glossary.js: the heatmap is the chosen country's")
gl = page("glossary.js")
ok('no "Ghana regions heatmap"', "Ghana regions heatmap" not in gl)
ok("the services platform entry names the country chosen in Settings", "a heatmap of the regions of the country chosen in Settings." in gl)

print("extra combos.js: the analyst-code picker's cut is said")
cb = page("combos.js")
al = body(cb, "  function acList(show) {")
ok("the first 40 of all matches, and a line when more match", "const hits = found.slice(0, 40);" in al
   and "The first ${fmt(hits.length)} of ${fmt(found.length)}: type to narrow the list." in al)

# ---------------------------------------------------------------- the same, run: each page's own code under node, on
# the small stand-in for the browser's page (tests/page_harness.py), made-up data, no server
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

print("Run under node (tests/page_harness.py)")
if not H.NODE:
    H.no_node(ok, "node runs the page scripts")
WAIT = "const wait = () => new Promise((r) => setTimeout(r, 30));\n"


def run(label, js, data=None):
    if not H.NODE:
        return None
    out, raw = H.run(js, data)
    if out is None:
        ok(f"{label} runs", False, raw[-600:])
    return out


# 10-1 / 10-13: two searches one after the other; a refused state read
js = (r"""
const POSTS = [], STATE = {};
const F = async (url, o) => {
  if (o && o.method === "POST") { POSTS.push({ url, body: JSON.parse(o.body) }); return { ok: true, status: 200, json: async () => ({ finding: "F7", to: "M" }) }; }
  const m = /\/api\/combos\/search\/(\w+)$/.exec(String(url)), st = m && STATE[m[1]];
  if (!st) return { ok: false, status: 404, json: async () => ({}) };
  return { ok: st[0] < 400, status: st[0], json: async () => JSON.parse(JSON.stringify(st[1])) };
};
{ const fetch = F;
/*__SRC__*/
}
""" + WAIT + r"""
const pv = { infections: [{ name: "inf-A", hosts: 2, reports: [], devices: [] }], infections_hosts: 2, issues: [], issues_total: 0, days: ["2026-11-25"] };
(async () => {
  const out = {};
  STATE.j1 = [200, { needs_review: false, preview: pv, networks: [] }];
  STATE.j2 = [200, { needs_review: false, preview: pv, networks: [] }];
  STATE.j3 = [410, { error: "This search has expired: run it again." }];
  const tick = (b) => b.querySelectorAll("input").find((x) => x.type === "checkbox" && x.value === "inf-A");
  const b1 = window.LGEnrich.box("j1", { devices: 3 }, { code: "LG-C-00000001" }); await wait();
  const cb = tick(b1); out.tick_found = !!cb;
  if (cb) { cb.checked = true; cb.fire("change"); }
  const b2 = window.LGEnrich.box("j2", { devices: 3 }, { code: "LG-C-00000002" }); await wait();
  const cb2 = tick(b2); out.tick2_checked = cb2 ? !!cb2.checked : null;
  const w2 = b2.querySelector(".ce-plain");
  if (w2) {
    const t = w2.querySelectorAll("input.ac-in").find((x) => !x.classList.contains("ce-nets-find")); if (t) t.value = "a title";
    const send = w2.querySelectorAll("button.primary")[0]; if (send) { send.click(); await wait(); }
  }
  out.posted = POSTS.map((p) => ({ url: p.url, infections: p.body.infections }));
  const b3 = window.LGEnrich.box("j3", { devices: 3 }, { code: "LG-C-00000003" }); await wait();
  out.j3_said = lines(b3).some((x) => x.includes("Could not read this search's state"));
  out.j3_form = !!b3.querySelector(".ce-plain");
  console.log(JSON.stringify(out));
})();
""").replace("/*__SRC__*/", page("across-tally.js") + page("combos-enrich.js"))      # combinations.html loads both, in this order
o = run("combos-enrich.js", js)
if o:
    ok("10-1 run: the first search's tick is made", o["tick_found"], o)
    ok("10-1 run: the next search's box starts with nothing ticked", o["tick2_checked"] is False, o)
    ok("10-1 run: what the next search sends carries none of the earlier search's ticks",
       len(o["posted"]) == 1 and "/j2/" in o["posted"][0]["url"] and o["posted"][0]["infections"] == [], o["posted"])
    ok("10-13 run: a refused state read is said", o["j3_said"], o)
    ok("10-13 run: ...and no send form is drawn for it", o["j3_form"] is False, o)

# 10-2 / 10-3 / 10-11: the Findings page
fdata = {"findings": [{"id": "7", "number": "F7", "title": "Test finding", "name": "m0yv", "display_name": "m0yv", "text": "a note",
                       "codes": [], "status": "new", "status_label": "New", "history": [], "open": True, "kind": "", "origin": "researcher",
                       "role": "Researcher/TI", "by": "Ada", "created": "2026-11-20", "updated": "2026-11-21", "section": "infections",
                       "channel": [], "replies": 0}],
         "statuses": [{"key": "new", "label": "New"}], "can_research": False, "can_decide": False, "can_search": False,
         "can_advise": False, "can_portal": False}
js = (r"""
N.prototype.replaceWith = function (x) { this.before(x); this.remove(); };   // the stand-in lacks it, and this one
N.prototype.contains = function (x) { while (x) { if (x === this) return true; x = x.parent; } return false; };
let W = null, MINE = 0, MODE = "ok";
window.LGFindingsLive = { watch(o) { W = o; }, mine() { MINE++; } };
const DATA = JSON.parse(process.argv[1]);
const F = async (url, o) => {
  if (MODE === "down") throw new TypeError("Failed to fetch");
  const u = String(url);
  if (o && o.method === "POST") return { ok: true, status: 200, json: async () => ({ finding: Object.assign(JSON.parse(JSON.stringify(DATA.findings[0])), { replies: 1 }) }) };
  if (u.startsWith("/api/findings?")) return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(DATA)) };
  if (u.startsWith("/api/findings/watch")) return { ok: true, status: 200, json: async () => ({ findings: {} }) };
  return { ok: false, status: 404, json: async () => ({}) };
};
{ const fetch = F;
/*__SRC__*/
}
""" + WAIT + r"""
const list = () => document.getElementById("fdList");
const replyBox = () => list().querySelector("details.fd-replybox textarea");
const typeIn = (node, v) => { node.value = v; for (const f of list().on.input || []) f({ target: node }); };
(async () => {
  const out = {};
  await wait();
  out.cards = list().querySelectorAll("article.fd-card").length;
  if (replyBox()) typeIn(replyBox(), "half a reply");
  const q = document.getElementById("fdQ"); q.value = "test"; q.fire("input");           // typing in the search
  out.after_search = replyBox() ? replyBox().value : null;
  out.open_after_search = replyBox() ? !!replyBox().parent.open : null;
  MODE = "down"; if (W) await W.refresh(); await wait(); MODE = "ok";                    // a quiet refresh, connection lost
  out.cards_after_drop = list().querySelectorAll("article.fd-card").length;
  out.after_drop = replyBox() ? replyBox().value : null;
  if (replyBox()) { replyBox().parent.open = true; replyBox().parent.fire("toggle"); }      // a browser says each opening
  const send = list().querySelectorAll("button").find((b) => b.textContent === "Send the reply");
  if (send) { send.click(); await wait(); }
  out.mine = MINE;
  out.after_send = replyBox() ? replyBox().value : null;
  out.open_after_send = replyBox() ? !!replyBox().parent.open : null;
  console.log(JSON.stringify(out));
})();
""").replace("/*__SRC__*/", page("findings.js"))
o = run("findings.js", js, fdata)
if o:
    ok("findings.js run: the card is drawn", o["cards"] == 1, o)
    ok("10-3 run: a reply being written is still there after typing in the search", o["after_search"] == "half a reply", o)
    ok("10-3 run: ...and its box stays open", o["open_after_search"] is True, o)
    ok("10-2 run: a quiet refresh that loses the connection keeps the list", o["cards_after_drop"] == 1, o)
    ok("10-2 run: ...and the reply being written", o["after_drop"] == "half a reply", o)
    ok("10-11 run: the person's own reply tells the live watch (no 'has changed' notice for it)", o["mine"] == 1, o)
    ok("10-3 run: a sent reply is not put back", o["after_send"] == "", o)
    ok("10-3 run: ...and its box is closed again", o["open_after_send"] is False, o)

# 10-11: findings-live.js, the person's own change while a check is on its way
js = (r"""
let TICK = null, SLOW = false, STAMP = "A"; const Q = [];
const ans = (s) => ({ ok: true, status: 200, json: async () => ({ stamp: s }) });
const F = () => (SLOW ? new Promise((res) => Q.push(() => res(ans("A")))) : Promise.resolve(ans(STAMP)));
{ const fetch = F; const setInterval = (f) => { TICK = f; return 1; }; const clearInterval = () => {};
/*__SRC__*/
}
""" + WAIT + r"""
let REF = 0;
(async () => {
  window.LGFindingsLive.watch({ refresh: () => { REF++; } }); await wait();      // the page opened with A
  SLOW = true; TICK(); SLOW = false;                                              // a check on its way: it read A
  STAMP = "B"; window.LGFindingsLive.mine();                                      // the person's own change lands
  Q.shift()(); await wait();
  TICK(); await wait();                                                           // the next turn
  console.log(JSON.stringify({ refreshed: REF, notice: !!document.body.querySelector(".fl-notice") }));
})();
""").replace("/*__SRC__*/", page("findings-live.js"))
o = run("findings-live.js", js)
if o:
    ok("10-11 run: an own change during a check is not taken for someone else's", o["refreshed"] == 0 and not o["notice"], o)

# 10-4 / 10-7: intelligence.js
src = page("intelligence.js")
try:
    defs = H.extract(src, ["el", "viewSeq", "fetchView", "hostKey", "hostView"], optional=("viewSeq", "hostKey"))
except KeyError as e:
    defs = ""
    ok("intelligence.js: the functions are found", False, e)
js = r"""
const $ = (id) => document.getElementById(id);
const DRAWN = [], R = [], LIVE = new Set();
let still = 0; window.scrollY = 7; window.scrollTo = (o) => { if (o.top === 7 && o.behavior === "instant") still++; };
const drawView = (pane, d) => DRAWN.push(d.tag), body = () => ({});
let HOST = false;
const postJSON = (url) => (HOST ? Promise.resolve({ ok: true, status: 200, json: async () => ({ intelligence: [], services: [], issues: [], infections: [] }) })
  : new Promise((res) => R.push(res)));
Object.defineProperty(N.prototype, "lastChild", { get() { return this.children[this.children.length - 1] || null; } });
N.prototype.replaceWith = function (x) { this.before(x); this.remove(); };
document.addEventListener = (t, f) => { if (t === "keydown") LIVE.add(f); };
document.removeEventListener = (t, f) => { if (t === "keydown") LIVE.delete(f); };
""" + defs + r"""
(async () => {
  const p1 = fetchView(false), p2 = fetchView(false);
  R[1]({ ok: true, status: 200, json: async () => ({ tag: "newer" }) }); await p2;
  R[0]({ ok: true, status: 200, json: async () => ({ tag: "older" }) }); await p1;
  HOST = true;
  await hostView("192.0.2.1", null); const a = LIVE.size;
  await hostView("192.0.2.2", null); const b = LIVE.size;
  document.body.querySelector("aside.it-host").querySelector("button").click(); const c = LIVE.size;
  console.log(JSON.stringify({ drawn: DRAWN, a, b, c, still }));
})();
"""
o = run("intelligence.js", js) if defs else None
if o:
    ok("10-4 run: an older answer arriving last does not draw over the newer one", o["drawn"] == ["newer"], o["drawn"])
    ok("10-7 run: a second host box leaves one Escape listener, not two", o["a"] == 1 and o["b"] == 1, o)
    ok("10-7 run: Close removes it", o["c"] == 0, o)
    ok("run: each host box that opens ends a glide of the page behind it, where the page stands", o["still"] == 2, o)

# 10-5: lg-select.js, Enter in the search
src = page("lg-select.js")
# calm + fadeOut: since n20c close() fades the list out and removes it on animationend or a 200 ms timer (lg-select.js);
# the stand-in has real timers, so the run below sees the list leave. Its look in a real browser: check_menu_motion_browser
defs = H.extract(src, ["el", "open", "label", "sync", "calm", "fadeOut", "close", "choose", "place", "openList"])
js = defs + r"""
const pickWith = (opts, q) => {
  const sel = document.createElement("select"); sel.options = opts.map(([v, t]) => new Option(t, v)); sel.value = "";
  sel._lgs = { wrap: el("span"), btn: el("button"), value: el("span") };
  openList(sel);
  const pop = document.body.querySelectorAll(".lgs-pop").pop(), search = pop.querySelector("input.lgs-search");
  search.value = q; search.fire("input"); document.activeElement = search; pop.fire("keydown");   // Enter
  close(false); return sel.value;
};
const C = [["NE", "Niger"], ["NG", "Nigeria"], ["ML", "Mali"], ["GH", "Ghana"], ["KE", "Kenya"], ["SN", "Senegal"], ["TG", "Togo"], ["BJ", "Benin"], ["CI", "Ivory Coast"]];
const R = { plain: pickWith(C, "niger"), empty: pickWith([["", "Any country"], ...C], "niger") };
const pops = () => document.body.querySelectorAll(".lgs-pop");
R.closing = pops().length; R.inert = pops().every((p) => p.inert === true && p.classList.contains("lgs-closing"));
setTimeout(() => { R.left = pops().length; console.log(JSON.stringify(R)); }, 300);
"""
o = run("lg-select.js", js)
if o:
    ok("10-5 run: 'niger' + Enter in a list without an empty option picks Niger", o["plain"] == "NE", o)
    ok("10-5 run: ...and with one, still Niger", o["empty"] == "NE", o)
    ok("10-5 run: a closed list fades out (inert, lgs-closing) and is gone after its 200 ms timer",
       o.get("closing", 0) >= 1 and o.get("inert") is True and o.get("left") == 0, o)

# 10-8: config-page.js, "Use the default"
src = page("config-page.js")
defs = H.extract(src, ["el", "fmt", "edits", "sourceText", "row"])
js = "const state = () => {};\n" + defs + r"""
const i = { key: "k", label: "K", editable: true, kind: "int", min: 1, max: 10, value: 5, saved: 7, default: 5, source: "this page" };
const r = row(i), inp = r.querySelector("input");
inp.value = "999"; inp.fire("input"); const bad1 = inp.classList.contains("bad");
r.querySelectorAll("button").find((b) => b.textContent === "Use the default").click(); const bad2 = inp.classList.contains("bad");
edits.set("k", "999"); const bad3 = row(i).querySelector("input").classList.contains("bad");
console.log(JSON.stringify({ bad1, bad2, bad3 }));
"""
o = run("config-page.js", js)
if o:
    ok("10-8 run: a value outside its range is marked", o["bad1"] is True, o)
    ok("10-8 run: 'Use the default' clears the mark", o["bad2"] is False, o)
    ok("10-8 run: a value kept from before a redraw is marked again", o["bad3"] is True, o)

# 10-15: the sorts of texts have a function; the order is the one a sort has without it, also for texts it is easy to
# get wrong: numbers as texts, capitals, accents, characters outside the first 65,536, the same text twice, no text
WORDS = ["10", "9", "100", "1", "05", "0", "", " a", "a", "a", "A", "B", "Z", "z", "aa", "a-b", "a_b", "\u00e4", "a\u0308", "\u00e9", "\u00df", "ss",
         "\U0001f600", "\ufb01", "\uffee", "\u4e2d", "2026-12-09", "2026-12-10", "2025-12-31", "192.0.2.0/24", "192.0.2.0/25", "198.51.100.0/24",
         "2001:db8::/32", "2001:db8:a::/48", "64500", "65551", "constructor", "__proto__", "null", "undefined", "NaN"]
for name in ("intel.js", "org-patterns.js", "settings.js"):
    cmp = H.extract(page(name), ["byText"], optional=("byText",))
    ok(f"10-15 {name}: texts are sorted with byText", bool(cmp.strip()))
    o = run(name, cmp + r"""
const L = JSON.parse(process.argv[1]), same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const lists = [L, [...L].reverse(), ...L.map((_, i) => [...L.slice(i), ...L.slice(0, i)]), [], ["a"]];
console.log(JSON.stringify({ wrong: lists.filter((x) => !same([...x].sort(), [...x].sort(byText))).length, n: lists.length,
  words: same([...L].sort(), [...L].sort((a, b) => a.localeCompare(b))), numbers: same([...L].sort(), [...L].sort((a, b) => a - b)) }));
""", WORDS) if cmp.strip() else None
    if o:
        ok(f"10-15 run {name}: the order is the one a sort has without a function, in {o['n']} lists", o["wrong"] == 0, o)
        ok(f"10-15 run {name}: NEGATIVE: the list tells it from the order of words and the order of numbers",
           o["words"] is False and o["numbers"] is False, o)
src = page("intel.js")
o = run("intel.js", H.extract(src, ["byText", "comboCode"], optional=("byText",)) + r"""
const X = (code, names, devices) => ({ code, devices, parts: names.map((n) => ({ items: ["Infection: " + n, "Report: r"] })) });
const st = { d: { across: { cross_combos: [X("LG-X-1", ["Zeus", "10-b"], 9), X("LG-X-2", ["\u00e4-c", "10-b", "9-a", "Zeus"], 5), X("LG-X-3", ["10-b", "9-a"], 7)] } } };
console.log(JSON.stringify([["zeus", "9-a", "10-b", "\u00e4-c"], ["10-B", "\u00c4-C", "ZEUS", "9-A"], ["9-a", "zeus"]].map((k) => comboCode({ code: "LG-AB-1", keys: k.map((x) => "inf:" + x) }))));
""")
if o:
    ok("10-15 run intel.js: a combination is found by its infections in whatever order they come; another one is not", o == ["LG-X-2", "LG-X-2", ""], o)
src = page("settings.js")
kept = re.findall(r"networks: (\[\.\.\.(?:s|j\.settings)\.networks\]\.map\(String\)\.sort\(\w*\)), cidrs: (uniqSorted\(\w[\w.]*\))", src)
ok("10-15 settings.js: both places that keep the saved settings are read", len(kept) == 2, kept)
if len(kept) == 2:
    o = run("settings.js", H.extract(src, ["byText", "uniqSorted", "wanted"], optional=("byText",)) + r"""
const $ = () => ({ value: "" }), opsValue = () => "", mode = "some";
const s = { networks: [65551, 9, 64500, 100, 10], cidrs: ["2001:db8::/32", "192.0.2.0/24", "198.51.100.0/24", "192.0.2.0/24"] }, j = { settings: s };
const chosen = new Set(["10", "9", "100", "65551", "64500"]), blockList = () => ["198.51.100.0/24"], cidrList = () => ["192.0.2.0/24", "2001:db8::/32"];
const w = wanted(), want = JSON.stringify([w.networks, w.cidrs]);
console.log(JSON.stringify({ want, kept: [""" + ", ".join(f"[{a}, {b}]" for a, b in kept) + r"""].map((x) => JSON.stringify(x)) }));
""")
    if o:
        ok("10-15 run settings.js: the same choice, ticked in another order, is no unsaved change", o["kept"] == [o["want"]] * 2, o)
        ok("10-15 run settings.js: ...in today's order", o["want"] == '[["10","100","64500","65551","9"],["192.0.2.0/24","198.51.100.0/24","2001:db8::/32"]]', o)

# 10-16: base64 has "=" only at its end, at most two: taking every "=" out gives the text it gave before
for name, defs in (("auth-passkey.js", ["fromBuf"]), ("lg-stepup.js", ["b64u"])):
    src = page(name)
    ok(f'10-16 {name}: "=" is taken out by the short pattern', '.replace(/=/g, "")' in src and "/=+$/" not in src)
    o = run(name, H.extract(src, defs) + f"const now = {'b64u.fromBuf' if defs == ['b64u'] else 'fromBuf'};" + r"""
const before = (b) => { let s = ""; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const bytes = (n, f) => Uint8Array.from({ length: n }, (_, i) => f(i)).buffer;
const list = []; for (let n = 0; n < 70; n++) for (const f of [() => 0, () => 255, () => 61, (i) => i * 37, (i) => 251 + (i % 5)]) list.push(bytes(n, f));
for (let k = 0; k < 256; k++) list.push(bytes(1, () => k), bytes(2, () => k), bytes(3, () => k));
console.log(JSON.stringify({ n: list.length, wrong: list.filter((b) => now(b) !== before(b) || now(b) !== Buffer.from(b).toString("base64url")).length,
  cut: list.filter((b) => btoa(String.fromCharCode(...new Uint8Array(b))).endsWith("=")).length }));
""")
    if o:
        ok(f"10-16 run {name}: the same text as before for {o['n']} runs of bytes, {o['cut']} of them with \"=\" at the end", o["wrong"] == 0 and o["cut"] > 0, o)

# 10-17: loader.js, the shorter patterns beside the ones they replace
src = page("loader.js")
STAR, STAR_WAS = r"/filename\*\s*=[^']*'[^']*'([^;]+)/i", r"/filename\*\s*=\s*([^']*)'[^']*'([^;]+)/i"
m = re.search(r"^    fileName\(cd\) \{.*?^    \},\n", src, re.M | re.S)
named = m.group(0) if m else ""
ok("10-17 loader.js: the download's name is read by the shorter pattern", STAR in named and "decodeURIComponent(star[1]" in named)
HEADERS = ["", "attachment", "attachment; filename*=UTF-8''a%20b.csv", "attachment; filename=\"c.csv\"; filename*=UTF-8'en'%C3%A4.pdf", "filename* = utf-8'' x.pdf ; size=3",
           "filename*=''y", "filename*='''z", "filename*=''''", "filename*=UTF-8''; filename=\"plain.csv\"", "filename*=UTF-8''%zz; filename=\"plain.csv\"", "filename*=UTF-8; filename=plain.csv",
           "filename*=UTF-8x; filename*=ISO-8859-1''b.zip", "FILENAME*=UTF-8''\"quoted.zip\"", "filename*=\t \n utf-8''n\nm.csv", "filename*=" + " " * 3000, "filename*=" * 300, "filename*=" + "'" * 3000,
           "filename**=''a", "filename*='only one", "filename=\"a\\\"b.csv\"", "filename*=a;b'c;d'e;f"]
o = run("loader.js", "const now = {\n" + named + "}, before = {\n" + named.replace(STAR, STAR_WAS).replace("star[1]", "star[2]") + r"""};
const H = JSON.parse(process.argv[1]), got = H.map((h) => now.fileName(h));
console.log(JSON.stringify({ wrong: H.filter((h, i) => before.fileName(h) !== got[i]).map((h) => h.slice(0, 60)), some: got.slice(2, 5) }));
""", HEADERS) if STAR in named else None
if o:
    ok(f"10-17 run: the same name as before from {len(HEADERS)} headers, the malformed ones too", o["wrong"] == [], o)
    ok("10-17 run: ...the name in its own language comes first", o["some"] == ["a b.csv", "\u00e4.pdf", "x.pdf"], o)
SLUG, SLUG_WAS = '.replace(/^-|-$/g, "")', '.replace(/^-+|-+$/g, "")'
slug = H.extract(src, ["words", "slug"])
ok("10-17 loader.js: a field's name is cut by the shorter pattern", SLUG in slug)
o = run("loader.js", "const pair = (() => {\n" + slug + "return slug; })(), was = (() => {\n" + slug.replace(SLUG, SLUG_WAS) + r"""return slug; })();
const parts = ["-", "--", " ", "a", "B7", "\u00e9", "_", "/", "x-y", "\n"], list = ["", null, undefined, 0, "-".repeat(100), "a".repeat(79) + " b", "a".repeat(39) + "--b", " ".repeat(90) + "z", "\u4e2d\u6587"];
for (const a of parts) for (const b of parts) for (const c of parts) for (const d of parts) list.push(a + b + c + d);
console.log(JSON.stringify({ n: list.length, wrong: list.filter((x) => pair(x) !== was(x)).slice(0, 5), some: ["--Days  kept--", "---"].map(pair) }));
""") if SLUG in slug else None
if o:
    ok(f"10-17 run: the same field name as before for {o['n']} texts", o["wrong"] == [], o)
    ok("10-17 run: ...no dash at either end, and a name where nothing is left", o["some"] == ["days-kept", "field"], o)

print(f"{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
