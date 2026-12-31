#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Cut lists and shares on the Audit portal, the Definitions page, the Services report window, the Task monitor, the
Connectors and Workers settings RUN under node, each page file on a small stand-in for the browser's page and made-up
data (2026-11-26: "nothing goes missing on the whole platform"). Proved by running each page:

  1. audit.js: the top 8 failure sources and exporters say "Top 8 of N" with a button to the log tab that holds every
     one; the recent privileged changes say "the newest 15 of N"; 1 failed sign-in of 43,281 reads "<0.1%", not "0.0 %";
     what is searched for never stands in a web address; audit-charts.js: its three charts by themselves, as every page that loads it gets them;
     audit-known.js: of 25 damaged lines 20 are shown, "and 5 more."; who may record one, what is sent, and each answer in words;
  2. kb-settings.js: the infections table says "Showing 400 of 450" instead of stopping without a word; EPSS 0.04%
     reads "<0.1%"; another source's links are all listed, each in full;
  3. kb-services.js: the changes list, a report's products, and the window's Products, Versions (Top 12 of N), Issues
     (25 of N) and notes (5 of N) say when they are cut, and only then;
  4. kb-services-patterns.js: a field on 99.6% of the records is ">99%", on 0.04% "<0.1%";
  5. sender-audit.js: 43,280 valid of 43,281 reads ">99.9%", never "100.0 %"; 1,200 reports that did not pass read
     "1,200: the newest 300 are listed", not "300, newest 300";
  6. connectors-admin.js: the send log says "The newest 30 of 1,234 entries" and "Show all" lists every one;
  7. pipeline-settings.js: "Done by the pipeline" says "The newest 5 of 30" and "Show all" lists the rest;
     and the card of the mail server's expired certificate says each of its states, and sends what was typed (7b);
  8. task-monitor.js: a user's share of the server time (a fraction from request_tracker.py) reads "<1%" / ">99%".

  9. password-policy.js: "Saved" of one save is gone while the next one is asked for, in each of its cards.
  10. net-editor.js: a network without a note or a registry holder.
Nothing to say is "–" in the tables of 2, 3 and 10, never "-", and in 3 the pieces of an issue's button (KEV, its name, its
hosts) are parted by a space.

Each page is read from LG_HELD_DIR (<name>.new) when it holds one, else from static/js. Skips (77) without node.
Run: .venv/bin/python tests/check_page_cut_lists.py"""
import atexit
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from page_harness import lgdialogs_js

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {str(detail)[:600]}" if detail else ""))


node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
if not node:
    print("SKIPPED: node is not installed here (CI runs this check)")
    sys.exit(77)
held = os.environ.get("LG_HELD_DIR", "")


def page(name):
    p = os.path.join(held, name + ".new") if held else ""
    return p if p and os.path.isfile(p) else os.path.join(PF, "static", "js", name)


loader_src = open(page("loader.js"), encoding="utf-8").read()
# LGShare with the helpers just above it (from the comment that introduces it), in a block of its own
m = re.search(r"^  // Shares and cut lists.*?^  window\.LGShare = \{.*?^  \};", loader_src, re.M | re.S) \
    or re.search(r"^  window\.LGShare = \{.*?^  \};", loader_src, re.M | re.S)
LGSHARE = "{\n" + m.group(0) + "\n}" if m else ""
LGDIALOGS = lgdialogs_js()      # a window's head, show and leave, for the page scripts that ask in one

# a small stand-in for the browser: elements with children, text, attributes, listeners and simple selectors
SHIM = r"""
class E {
  constructor(tag) { this.tag = String(tag).toLowerCase(); this.tagName = this.tag.toUpperCase(); this.children = []; this.parentElement = null;
    this.className = ""; this.attrs = {}; this.dataset = {}; this.listeners = {}; this.hidden = false; this.value = ""; this.checked = false;
    this.disabled = false; this.title = ""; this.id = ""; this._text = ""; this.style = { setProperty() {}, cssText: "" };
    const self = this; this.classList = { add: (...c) => { for (const x of c) if (!self.cls().includes(x)) self.className = (self.className + " " + x).trim(); },
      remove: (...c) => { self.className = self.cls().filter((x) => !c.includes(x)).join(" "); },
      toggle: (c, on) => { const has = self.cls().includes(c); if (on === undefined ? !has : on) self.classList.add(c); else self.classList.remove(c); },
      contains: (c) => self.cls().includes(c) }; }
  cls() { return String(this.className || "").split(/\s+/).filter(Boolean); }
  get textContent() { return this.tag === "#text" ? this._text : this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { if (this.tag === "#text") { this._text = String(v); return; } this.children = []; if (v != null && String(v) !== "") this.append(String(v)); }
  get innerHTML() { return ""; } set innerHTML(v) { this.children = []; }
  get childNodes() { return this.children; } get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  _adopt(k) { const n = typeof k === "string" || typeof k === "number" ? Object.assign(new E("#text"), { _text: String(k) }) : k;
    if (n.parentElement) n.parentElement.children = n.parentElement.children.filter((c) => c !== n); n.parentElement = this; return n; }
  append(...k) { for (const c of k) this.children.push(this._adopt(c)); }
  prepend(...k) { this.children.unshift(...k.map((c) => this._adopt(c))); }
  replaceChildren(...k) { for (const c of this.children) c.parentElement = null; this.children = []; this.append(...k); }
  before(...k) { const p = this.parentElement; if (!p) return; const i = p.children.indexOf(this); const n = k.map((c) => p._adopt(c)); p.children.splice(p.children.indexOf(this), 0, ...n); }
  after(...k) { const p = this.parentElement; if (!p) return; const n = k.map((c) => p._adopt(c)); p.children.splice(p.children.indexOf(this) + 1, 0, ...n); }
  remove() { const p = this.parentElement; if (p) p.children = p.children.filter((c) => c !== this); this.parentElement = null; }
  contains(x) { for (let n = x; n; n = n.parentElement) if (n === this) return true; return false; }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === "class") this.className = String(v); if (k === "id") this.id = String(v);
    if (k.startsWith("data-")) this.dataset[k.slice(5).replace(/-(.)/g, (_, c) => c.toUpperCase())] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; } removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); } removeEventListener() {}
  dispatchEvent(ev) { for (const f of this.listeners[ev.type] || []) f(ev); return true; }
  click() { return this.dispatchEvent({ type: "click", target: this, preventDefault() {}, stopPropagation() {} }); }
  focus() {} blur() {} scrollIntoView() {} reset() {} closest() { return null; } getBoundingClientRect() { return { width: 0, height: 0, top: 0, left: 0 }; }
  _walk(f) { for (const c of this.children) { if (c.tag !== "#text") { f(c); c._walk(f); } } }
  matches(sel) { return sel.split(",").some((s) => one(this, s.trim().split(/\s+|>/).filter(Boolean).pop())); }
  querySelectorAll(sel) { const out = []; this._walk((c) => { if (c.matches(sel)) out.push(c); }); return out; }
  querySelector(sel) { const f = this.querySelectorAll(sel)[0]; if (f) return f;
    if (this._auto && /^[a-z]+$/.test(sel)) { const n = new E(sel); this.append(n); return n; } return null; }
}
function one(e, s) {
  const m = s.match(/^([a-z0-9]*)((?:[#.][\w-]+)*)((?:\[[^\]]+\])*)$/i); if (!m) return false;
  if (m[1] && e.tag !== m[1].toLowerCase()) return false;
  for (const p of (m[2].match(/[#.][\w-]+/g) || [])) { if (p[0] === "#" ? e.id !== p.slice(1) : !e.cls().includes(p.slice(1))) return false; }
  for (const a of (m[3].match(/\[[^\]]+\]/g) || [])) {
    const [, k, v] = a.match(/^\[([\w-]+)(?:="?([^"\]]*)"?)?\]$/) || [];
    const ds = k && k.startsWith("data-") ? e.dataset[k.slice(5).replace(/-(.)/g, (_, c) => c.toUpperCase())] : undefined;
    const have = ds !== undefined ? ds : e.attrs[k] !== undefined ? e.attrs[k] : (e[k] !== undefined && typeof e[k] !== "object" ? String(e[k]) : undefined);
    if (have === undefined || (v !== undefined && String(have) !== v)) return false;
  }
  return true;
}
globalThis.Node = E; globalThis.HTMLElement = E;
globalThis.Event = class { constructor(t, o) { this.type = t; Object.assign(this, o || {}); } preventDefault() {} };
globalThis.CustomEvent = class extends globalThis.Event {};
const body = new E("body"), ids = {};
const SC = JSON.parse(process.argv[1]);
const qsa = {};
for (const [sel, list] of Object.entries(SC.qsa || {})) qsa[sel] = list.map((x) => { const b = new E(x.tag || "button"); Object.assign(b.dataset, x.dataset || {}); if (x.text) b.textContent = x.text; body.append(b); return b; });
globalThis.document = { body, hidden: false, listeners: {},
  getElementById(id) { if (!ids[id]) { const e = new E("div"); e.id = id; e._auto = true; Object.assign(e, (SC.ids || {})[id] || {}); ids[id] = e; body.append(e); } return ids[id]; },
  createElement: (t) => new E(t), createElementNS: (_n, t) => new E(t), createTextNode: (t) => Object.assign(new E("#text"), { _text: String(t) }),
  querySelectorAll(sel) { return qsa[sel] ? [...qsa[sel]] : body.querySelectorAll(sel); },
  querySelector(sel) { return (qsa[sel] || [])[0] || body.querySelectorAll(sel)[0] || null; },
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
  dispatchEvent(ev) { for (const f of this.listeners[ev.type] || []) f(ev); return true; } };
globalThis.window = globalThis; globalThis.addEventListener = () => {};
globalThis.location = { pathname: "/page", hash: SC.hash || "", search: "" };
globalThis.history = { replaceState() {} };
globalThis.scrollTo = () => {};
globalThis.setInterval = () => 0; globalThis.clearInterval = () => {};
globalThis.LGConfirmList = { ask: async () => true, name: async () => null };
globalThis.LGLoader = { closeIcon: () => new E("svg"), wait: (p) => p, busy() {}, ready() {}, pane: (_p, _t, run) => run(), errorText: (e) => String((e && e.message) || e), none: (_day, words) => words,
  later: (p, say) => { if (say) p.catch((e) => say(String(e))); } };     // without say: "unhandled" below names the failure
const fetches = [];
globalThis.fetch = async (url) => { url = String(url); fetches.push(url);
  for (const [pre, data, status] of SC.routes || []) if (url.startsWith(pre)) {
    const d = typeof data === "string" && data.startsWith("js:") ? eval(data.slice(3))(url) : data;
    return { ok: (status || 200) < 400, status: status || 200, json: async () => JSON.parse(JSON.stringify(d)) }; }
  return { ok: false, status: 404, json: async () => ({ error: "not here" }) }; };
process.on("unhandledRejection", (e) => { console.error("unhandled:", e && e.stack || e); });
const $ = (id) => document.getElementById(id);
const txt = (n) => (n ? n.textContent : "");
// timers first: a page that starts from setTimeout(..., 0) (pipeline-settings.js shows its tab that way) runs before the
// checks look; 30 setImmediate turns alone could all pass inside node's 1 ms timer floor (a flaky "the page runs")
const flush = async () => { await new Promise((r) => setTimeout(r, 5));
  for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
const find = (root, f) => { const out = []; root._walk((c) => { if (f(c)) out.push(c); }); return out; };
const button = (root, re) => find(root, (c) => c.tag === "button" && re.test(c.textContent))[0];
"""


def run(js_file, scenario, steps, pre=""):
    src = open(js_file, encoding="utf-8").read()
    prog = SHIM + LGSHARE + "\n" + LGDIALOGS + pre + "\n" + src + "\n(async () => { const out = {}; try {\n" + steps + \
        "\n} catch (e) { out.error = String(e && e.stack || e); } out.fetches = fetches; console.log(JSON.stringify(out)); })();"
    r = subprocess.run([node, "-e", prog, json.dumps(scenario)], capture_output=True, text=True, timeout=60)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": (r.stdout + r.stderr)[-1500:]}


def no_error(label, out):
    ok(f"{label}: the page runs", not out.get("error"), out.get("error"))


# ---------------------------------------------------------------- 1. audit.js
print("1. Audit portal (audit.js, audit-charts.js)")
with open(page("audit-charts.js"), encoding="utf-8") as fh:
    CHARTS = fh.read()
ov = {"kpis": {"events": 900, "signins": 43280, "people": 12, "failed": 1, "failure_rate": 0.0, "lockouts": 0, "privileged": 40,
               "exports": 30, "after_hours": 0},
      "checks": [], "integrity": {"ok": True, "entries": 900}, "period": {"from": "2026-10-28", "to": "2026-11-26"},
      "access_mode": "internal", "work_hours": [8, 18], "per_day": [], "hours": [0] * 24, "tabs": [],
      "fail_sources": [{"ip": f"192.0.2.{i}", "location": "Test", "n": 30 - i} for i in range(8)],
      "exports_by": [{"who": f"Person {i}", "n": 9 - i} for i in range(8)],
      "privileged_recent": [{"when": "2026-11-20 10:00", "label": "Role changed", "user": "a", "target": "b", "detail": ""}] * 15,
      "totals": {"fail_sources": 23, "exports_by": 14}}
events = {"rows": [], "total": 0, "counts": {}}
sc = {"qsa": {".au-tabs [data-tab]": [{"dataset": {"tab": "overview"}, "text": "Overview"}, {"dataset": {"tab": "auth"}, "text": "Sign-ins"},
                                     {"dataset": {"tab": "data"}, "text": "Data and exports"}]},
      "routes": [["/api/audit/overview", ov], ["/api/audit/events", events]]}
out = run(page("audit.js"), sc, """
  await flush(); out.ov = txt($("ovBody")); out.banner = txt($("banner"));
  const b = find($("ovBody"), (c) => c.tag === "button" && /Sign-ins tab/.test(c.textContent))[0];
  out.button = !!b; if (b) { b.click(); await flush(); }
""", CHARTS)
ok("audit: the page runs (no error shown)", not out.get("error") and not out.get("banner"), out.get("error") or out.get("banner"))
t = out.get("ov", "")
ok("the failure sources say 'Top 8 of 23 addresses' (the full count beside the top 8)", "Top 8 of 23 addresses" in t, t[-900:])
ok("...the exporters say 'Top 8 of 14 people'", "Top 8 of 14 people" in t, t[-900:])
ok("...each with a way to every one: the button opens the Sign-ins log tab", out.get("button")
   and any("tab=auth" in f for f in out.get("fetches", [])), out.get("fetches"))
ok("the privileged changes say 'The newest 15 of 40'", "The newest 15 of 40 privileged changes" in t, t[-600:])
ok("1 failed sign-in of 43,281 attempts reads '<0.1% of attempts', never '0.0 %'", "<0.1% of attempts" in t and "0.0 %" not in t
   and "0 % of attempts" not in t, re.findall(r".{12}of attempts", t))
past = {"entry": 7, "t": 1, "what": "audit.head was missing or could not be read"}
for now, card, colour in (({"ok": True, "past": []}, "Unbroken", "good"), ({"ok": True, "past": [past]}, "Whole now", "warn"),
                          ({"ok": False, "break": None, "damaged": [past], "past": []}, "Damaged", "bad"),
                          ({"ok": False, "break": past, "past": [past]}, "Broken", "bad")):
    out = run(page("audit.js"), dict(sc, routes=[["/api/audit/overview", dict(ov, integrity=dict(now, entries=900))], ["/api/audit/events", events]]), """
  await flush(); out.cards = find($("ovBody"), (c) => /au-kpi( |$)/.test(c.className)).map((c) => [c.className, txt(c)]);
""", CHARTS)
    seen = [x for x in out.get("cards") or [] if "Audit log" in x[1]]
    ok(f"the audit log's card: {card} ({colour})" + (", and says that there is a past event" if now["past"] else ""), len(seen) == 1
       and colour in seen[0][0].split() and card in seen[0][1] and ("with a past event" in seen[0][1]) == bool(now["past"]), seen or out.get("error"))
odd, gap = 'Made <b>Up</b> & "Co" (lg-test-a)', "1 audit entry could not be written. Not written: login by "
row = {"t": 1, "event": "x", "label": "A gap", "user": "lg-test-a", "user_label": odd, "target": "", "detail": gap + odd}
out = run(page("audit.js"), dict(sc, routes=[["/api/audit/overview", ov], ["/api/audit/events", {"rows": [row], "total": 1, "counts": {}}]]), """
  await flush(); $("logTable").append(new E("tbody")); find($("ovBody"), (c) => c.tag === "button" && /Sign-ins tab/.test(c.textContent))[0].click(); await flush();
  out.cells = find($("logTable"), (c) => c.tag === "td").map(txt); out.bold = find($("logTable"), (c) => c.tag === "b").length;
""", CHARTS)
cells = out.get("cells") or [""] * 8
ok("a name with < and & is shown as typed, never as page code: in the account column and in a gap's sentence",
   cells[2] == odd and cells[-1] == gap + odd and out.get("bold") == 0, out.get("error") or (cells, out.get("bold")))
ov2 = dict(ov, totals={"fail_sources": 3, "exports_by": 8}, fail_sources=ov["fail_sources"][:3], exports_by=ov["exports_by"][:8])
ov2["kpis"] = dict(ov["kpis"], privileged=15)
out = run(page("audit.js"), dict(sc, routes=[["/api/audit/overview", ov2], ["/api/audit/events", events]]), "await flush(); out.ov = txt($('ovBody'));", CHARTS)
ok("...and a list that holds every one says nothing more (3 addresses, 8 of 8 people, 15 of 15 changes)",
   not out.get("error") and "Exports by person" in out.get("ov", "") and "Top " not in out.get("ov", "")
   and "The newest" not in out.get("ov", ""), out.get("error") or out.get("ov", "")[-400:])
# the search box: often an address, so its text goes in the body, never in a web address (which ends in logs)
out = run(page("audit.js"), dict(sc, hash="#auth"), """
  const posted = []; { const plain = globalThis.fetch; globalThis.fetch = (u, o) => {
    if (o && o.method === "POST") posted.push([String(u).split("?")[0], JSON.parse(o.body), o.headers["X-CSRF-Token"]]); return plain(u, o); }; }
  LGLoader.download = async (u, o) => { fetches.push(u); posted.push([u.split("?")[0], JSON.parse(o.body), o.headers["X-CSRF-Token"]]); return { ok: false, message: "" }; };
  const plain = document.querySelector; document.querySelector = (s) => (s === 'meta[name="csrf-token"]' ? { content: "made-up-token" } : plain.call(document, s));
  await flush(); $("logSearch").value = " 192.0.2.7 "; $("logSearch").dispatchEvent({ type: "input" }); await new Promise((r) => setTimeout(r, 350)); await flush();
  $("logCsv").click(); await flush(); out.posted = posted;""", CHARTS)
no_error("audit.js, a search", out)
ok("...the text searched for goes in the body, for the list and for its CSV, with the form's token; no web address holds it",
   out.get("posted") == [[p, {"q": "192.0.2.7"}, "made-up-token"] for p in ("/api/audit/events", "/api/audit/export.csv")]
   and not any("192.0.2" in f or "q=" in f for f in out.get("fetches", ["q="])), out)
with open(page("audit-known.js"), encoding="utf-8") as fh:
    KNOWN = CHARTS + "\n" + fh.read()
evil = '<img src=x onerror=alert(1)> & "Co"'
damaged = [{"entry": 4 + i, "sha256": f"{i:02d}" * 32, "found": f"2026-11-{i + 1:02d} 03:12 UTC", "known": {"at": "2026-12-01 08:05 UTC", "by": evil, "entry": 90 + 20 * (i == 1)} if i < 2 else None} for i in range(25)]
verified = {"ok": False, "told": "NOT verified. 25 damaged lines.", "entries": 120, "chained": 120, "archives": 0, "head": "ab" * 32, "signing": {"latest": {"entry": 100, "made": "2026-12-28 02:00 UTC"}, "latest_signed": True}}
DRAW = """
  const lines = () => find($("vfBody"), (c) => c.className === "au-dam-line"), record = (li) => button(li, /^Record as known$/);
  const verify = async (perms) => { document.body.dataset.perms = perms; $("vfRun").click(); await flush(); };
"""
known_sc = dict(sc, routes=[["/api/audit/overview", ov], ["/api/audit/events", events], ["/api/audit/verify", dict(verified, damaged_lines=damaged)]])
out = run(page("audit.js"), known_sc, DRAW + """
  await flush(); await verify("audit,settings"); out.lines = lines().map(txt); out.may = lines().filter(record).length; out.all = txt($("vfBody")); out.img = find($("vfBody"), (c) => c.tag === "img").length;
  await verify("audit"); out.auditor = [lines().length, lines().filter(record).length, lines().filter((li) => button(li, /^Copy$/)).length];
""", KNOWN)
no_error("audit-known.js", out)
seen = out.get("lines") or [""]
ok("25 damaged lines: 20 shown in their order, 'and 5 more.', those nobody recorded first", len(seen) == 20 and "and 5 more." in out.get("all", "") and [re.search(r"Entry (\d+?)Entry", x)[1] for x in seen] == [str(n) for n in range(6, 26)], seen)
ok("...each with its place, the time of the entry behind it and its SHA-256 shortened", "PlaceEntry 6Entry behind it2026-11-03 03:12 UTCSHA-25602020202…02020202Copy" in seen[0], seen[0])
ok("an administrator may record each; the auditor sees the same lines, may copy, and has no such button", out.get("may") == 20 and out.get("auditor") == [20, 0, 20], (out.get("may"), out.get("auditor")))
out = run(page("audit.js"), dict(known_sc, routes=[*known_sc["routes"][:2], ["/api/audit/verify", dict(verified, damaged_lines=damaged[:4])]]), DRAW + """
  const asked = [], sent = []; let yes = false, answer = null;
  LGConfirmList.ask = async (o) => { asked.push(o); return yes; };
  LGLoader.ask = async (u, o) => { sent.push([u, o.method, JSON.parse(o.body)]); return answer; };
  await flush(); await verify("audit,settings"); out.known = lines().slice(0, 2).map(txt); out.img = find($("vfBody"), (c) => c.tag === "img").length;
  const li = lines()[2], b = record(li), other = lines()[3], was = txt(other), press = async () => { b.click(); await flush(); return txt(li); };
  await press(); out.no = [asked.length, sent.length, asked[0].title, asked[0].points.length, asked[0].yes]; yes = true;
  out.said = []; for (const [status, error] of [[409, "Made up: not that line."], [503, "Made up: nothing was recorded."], [403, "Made up: sign in again."], [502, ""]]) {
    answer = { r: { ok: false, status }, j: error ? { error } : {} }; out.said.push([await press(), !!record(li), find(li, (c) => c.attrs.role === "alert").length]); }
  answer = { r: { ok: true, status: 200 }, j: {} }; out.empty = [await press(), !!record(li)];
  answer = { r: { ok: true, status: 200 }, j: { ok: true, at: 1798553400, by: "Robin Example", checkpoint: null } }; out.done = [await press(), !!record(li)];
  answer.j.checkpoint = { entry: 121, signed: true }; record(other).click(); await flush(); out.covered = txt(other);
  out.same = lines()[2] === li && lines()[3] === other && was.includes("Record as known"); out.sent = sent[0]; out.asks = fetches.filter((f) => f.includes("verify")).length;
""", KNOWN)
no_error("audit-known.js, a press", out)
known, said = out.get("known") or ["", ""], out.get("said") or [["", False, 0]] * 4
ok("a line recorded before: when and by whom, a name with < and & as typed; one that no checkpoint covers yet says so", f"Recorded as known on 2026-12-01 08:05 UTC by {evil}." in known[0] and "next daily" not in known[0]
   and known[1].endswith("It counts from the next daily checkpoint.") and out.get("img") == 0, known)
ok("the page asks first, in three points; No sends nothing", out.get("no") == [1, 0, "Record this line as known?", 3, "Record as known"], out.get("no"))
ok("a refusal is said in the server's words on its own line, once, and the button stays", all(w in x[0] and x[1] and x[2] == 1 for w, x in zip(("Made up: not that line.", "Made up: nothing was recorded.", "Made up: sign in again."), said)), said)
ok("...an answer without words, or one that does not say it was done, is never taken for done", said[3][1] and "Recorded" not in said[3][0] and (out.get("empty") or ["Recorded", False])[1] and "Recorded" not in out["empty"][0], (said[3], out.get("empty")))
ok("recorded, but no checkpoint could be made: both are said, and the button is gone", (out.get("done") or [""])[0].endswith("Recorded as known on 2026-12-29 14:10 UTC by Robin Example. It counts from the next daily checkpoint.") and not out["done"][1], out.get("done"))
ok("...with its signed checkpoint: no such words", out.get("covered", "").endswith("by Robin Example."), out.get("covered"))
ok("only the place and the SHA-256 are sent, and nothing else is drawn or asked anew", out.get("sent") == ["/api/admin/audit/known", "POST", {k: damaged[2][k] for k in ("entry", "sha256")}] and out.get("same") and out.get("asks") == 1, (out.get("sent"), out.get("same"), out.get("asks")))
# the charts are one script for every page that shows them (audit-charts.js): what each draws, and no second copy in audit.js
days = [{"day": "2026-12-01", "ok": 3, "failed": 1, "locked": 0}, {"day": "2026-12-02", "ok": 0, "failed": 0, "locked": 2}]
drawn = [[1, "au-c-ok", "2026-12-01: 3 signed in, 1 failed, 0 refused while locked"], [1, "au-c-fail", "2026-12-01: 3 signed in, 1 failed, 0 refused while locked"],
         [1, "au-c-lock", "2026-12-02: 0 signed in, 0 failed, 2 refused while locked"]]
out = run(page("audit-charts.js"), {}, f"""
  const C = window.LGAuditCharts, of = (n, tag) => find(n, (c) => c.tag === tag), odd = "<b>made up</b>";
  out.days = of(C.dayChart({json.dumps(days)}), "rect").map((r) => [r.children.length, r.className, txt(r)]);
  const hours = C.hourChart([0, 4, ...Array(22).fill(1)], [1, 3]); out.hours = of(hours, "rect").map((r) => r.className); out.one = txt(of(hours, "rect")[2]);
  const b = C.bars([{{ label: odd, n: 5 }}, {{ label: "b", n: 1 }}], "n", (n) => `${{n}} in all`); out.bars = find(b, (c) => /au-bar-[ln]/.test(c.className)).map(txt); out.bold = of(b, "b").length;
  out.none = txt(C.bars([], "n")); out.asked = fetches.length;
""")
ok("the charts by themselves: the day's parts with their words, the hours in and outside the band", out.get("days") == drawn
   and out.get("hours") == ["au-work", "au-c-late", "au-c-ok", "au-c-ok"] + ["au-c-late"] * 21 and "01:00" in out.get("one", "") and "4 sign-ins" in out.get("one", ""), out)
ok("...the bars: each label as text, the number in the words given, an empty list said; nothing is asked of the server",
   out.get("bars") == ["<b>made up</b>", "5 in all", "b", "1 in all"] and out.get("bold") == 0 and out.get("none") == "None in the period." and out.get("asked") == 0, out)
with open(page("audit.js"), encoding="utf-8") as fh:
    audit_js = fh.read()
ok("...audit.js draws with them and has no copy", "= window.LGAuditCharts" in audit_js and not re.search(r"function (?:bars|dayChart|hourChart)\(|createElementNS", audit_js))
out = run(page("audit.js"), dict(sc, hash="#auth", routes=[["/api/audit/events", dict(events, suspicious=0)]]), "await flush(); out.banner = txt($('banner'));")
ok("...on a page from before an update, without them, the other tabs still open", not out.get("error") and not out.get("banner")
   and any("tab=auth" in f for f in out.get("fetches", [])), out)

# ---------------------------------------------------------------- 2. kb-settings.js
print("2. Definitions page (kb-settings.js)")
names = [{"name": f"family{i:03d}", "references": [], "kinds": [], "sources": []} for i in range(450)]
long_url = "https://example.org/" + "a-very-long-path-segment/" * 6 + "end"
links = [f"https://example.org/ref{i}" for i in range(11)] + [long_url]
unres = {"unresolved": names, "unchecked": [], "defined": [], "all": names, "malpedia": True, "check": {},
         "issues": [{"name": "CVE-2024-0001", "cve": True, "epss": 0.0004, "cvss": 5.0, "hosts": 1, "records": 1, "found": True}]}
entry = {"references": [], "sources": [{"source_label": "MISP Galaxy", "name": "family000", "url": "https://example.org/main", "references": links}]}
sc = {"qsa": {"[data-iss]": [{"dataset": {"iss": "cves"}}]},
      "routes": [["/api/kb/unresolved", unres], ["/api/kb/entry", entry]]}
out = run(page("kb-settings.js"), sc, """
  await flush();
  const tb = $("infTable").querySelector("tbody"); out.rows = tb.children.length; out.inf = txt(tb).slice(-300);
  document.querySelectorAll("[data-iss]")[0].click(); out.iss = txt($("issTable").querySelector("tbody"));
  const d = button(tb, /^Define$/); if (d) { d.click(); await flush(); } out.others = txt($("kbOthers"));
  out.links = find($("kbOthers"), (c) => c.tag === "a").map((a) => a.textContent);
  out.cells = find(tb.children[0], (c) => c.tag === "td").map(txt);
""")
no_error("kb-settings", out)
ok("450 names: the table draws 400 and says 'Showing 400 of 450: search to narrow the list.'",
   "Showing 400 of 450: search to narrow the list." in out.get("inf", ""), out.get("inf"))
ok("an EPSS of 0.04% reads 'EPSS <0.1%', never 'EPSS 0.0%'", "EPSS <0.1%" in out.get("iss", "") and "EPSS 0.0%" not in out.get("iss", ""),
   out.get("iss", "")[:300])
ok("another source's links: all 13 are listed (not the first 8)", len(out.get("links", [])) == 13, out.get("links"))
ok("...each in full (the long one is not cut at 80 characters)", long_url.replace("https://", "") in out.get("links", []), out.get("links"))
ok("a name nobody knows anything about: \"–\" for what it is and where it was seen", out.get("cells", []).count("–") >= 2 and "-" not in out.get("cells", ["-"]), out.get("cells"))
out = run(page("kb-settings.js"), {"routes": [["/api/kb/unresolved", dict(unres, issues=[{"name": "open-example", "hosts": 1, "records": 1}])]]}, """
  await flush(); out.cells = find($("issTable").querySelector("tbody"), (c) => c.tag === "td").map(txt);
""")
ok("...and for an issue without a definition", "–" in out.get("cells", []) and "-" not in out.get("cells", ["-"]), out.get("error") or out.get("cells"))

# ---------------------------------------------------------------- 3. kb-services.js
print("3. Services reports (kb-services.js)")
evs = [{"kind": "new_report", "text": f"Change {i}", "report": "scan_x", "at": "2026-11-01"} for i in range(30)]
rep = {"name": "scan_x", "names": ["scan_x"], "title": "Accessible X", "group": "Known vulnerability", "severity": "high", "hosts": 10,
       "records": 20, "products": ["Alpha", "Beta", "Gamma"], "ports": ["80/tcp"], "issues": [], "issues_total": 0, "infections": [],
       "totals": {"products": 14, "ports": 1}, "def": "", "names_v6": [], "notes": 0, "page": {}}
lst = {"groups": ["Known vulnerability"], "reports": [rep], "events": evs[:30], "totals": {"events": 30}, "status": {}}
pairs = lambda n, w: [[f"{w} {i}", 100 - i] for i in range(n)]
det = {"name": "scan_x", "names": ["scan_x"], "title": "Accessible X", "group": "Known vulnerability", "severity": "high",
       "classification": "x / y", "definition": {"def": "A definition."}, "shadowserver": {}, "url": "", "hosts": 10, "records": 20,
       "notes": [{"text": f"Note {i}", "role": "researcher", "by": "R", "date": "2026-11-01"} for i in range(7)],
       "issues": [{"name": f"CVE-2024-{1000 + i}", "cve": True, "hosts": 3, "epss": 0.0004 if i == 0 else 0.2} for i in range(60)],
       "issues_total": 140, "products": pairs(12, "Product"), "devices": pairs(3, "Device"), "versions": pairs(12, "Version"),
       "ports": pairs(2, "Port"), "tags": pairs(12, "Tag"),
       "totals": {"products": 40, "devices": 3, "versions": 25, "ports": 2, "tags": 12, "issues": 140}}
kev = dict(rep, name="scan_y", names=["scan_y"], title="Accessible Y", issues=[{"name": "CVE-2024-1000", "cve": True, "exploited": True, "hosts": 3}], issues_total=1,
           infections=[{"name": "family000", "hosts": 2}])
sc = {"routes": [["/api/kb/services", dict(lst, reports=[rep, kev])], ["/api/kb/service?", det]]}
out = run(page("kb-services.js"), sc, """
  await flush();
  out.asks = txt($("svcAskList")); out.table = txt($("svcTable"));
  out.what = find($("svcTable"), (c) => c.cls().includes("svc-def")).map(txt); out.buttons = find($("svcTable"), (c) => c.cls().includes("svc-ip")).map(txt);
  const box = document.createElement("div"); await window.LGServices.overview(box, "scan_x"); await flush();
  out.blocks = Object.fromEntries(find(box, (c) => c.tag === "section").map((s) => [txt(s.children[0]), txt(s)]));
""")
no_error("kb-services", out)
ok("the changes list: 8 shown and 'The newest 8 of 30 changes' said", "The newest 8 of 30 changes" in out.get("asks", ""), out.get("asks", "")[-200:])
ok("a report's products in the list: 'Top 3 of 14 products'", "Top 3 of 14 products" in out.get("table", ""), out.get("table", "")[:300])
ok("a report without a definition: \"–\"", len(out.get("what", [])) == 2 and all(x.startswith("–") for x in out["what"]), out.get("what"))
ok("KEV, the CVE and its number of hosts are parted by a space, and so are an infection and its hosts",
   [x.strip() for x in out.get("buttons", [])] == ["KEV CVE-2024-1000 3", "family000 2"], out.get("buttons"))
b = out.get("blocks", {})
ok("the window's Products: 'Top 12 of 40 products'", "Top 12 of 40 products" in b.get("Products", ""), b.get("Products", "")[:200])
ok("...Versions: 'Top 12 of 25 versions'", "Top 12 of 25 versions" in b.get("Versions", ""), b.get("Versions", "")[:200])
ok("...Devices, Ports and Tags hold every one: no notice", all("Top " not in b.get(k, "") for k in
   ("Devices (vendor and type)", "Ports", "Tags (not CVEs)")), {k: b.get(k, "")[:80] for k in ("Devices (vendor and type)", "Ports", "Tags (not CVEs)")})
iss = next((v for k, v in b.items() if k.startswith("Issues found")), "")
ok("...Issues: the heading gives 140 and the table says '25 of 140 issues'", "(140)" in iss and "25 of 140 issues" in iss, iss[-300:])
ok("...an EPSS of 0.04% reads 'EPSS <0.1%'", "EPSS <0.1%" in iss and "EPSS 0.0%" not in iss, iss[:200])
nts = next((v for k, v in b.items() if k.startswith("Researchers' notes")), "")
ok("...notes: 'The newest 5 of 7 notes'", "The newest 5 of 7 notes" in nts, nts[-200:])

# ---------------------------------------------------------------- 4. kb-services-patterns.js
print("4. Pattern fields (kb-services-patterns.js)")
sug = [{"field": f, "may": True, "kind": "exact", "present": p, "why": ""} for f, p in
       (("almost", 0.996), ("rare", 0.0004), ("every", 1.0), ("never", 0.0), ("half", 0.5))]
sc = {"routes": [["/api/kb/service/fields", {"records": 1000, "fields": [], "suggestions": sug, "min_hosts": 5}]]}
out = run(page("kb-services-patterns.js"), sc, """
  const pane = document.createElement("div"); await window.LGServicePatterns.fields(pane, "scan_x"); await flush();
  out.cells = find(pane, (c) => c.tag === "td" && c.cls().includes("svc-num")).map((c) => c.textContent);
""")
no_error("patterns", out)
ok("on 99.6% of the records: '>99%', not '100%'; on 0.04%: '<0.1%', not '0.0%'; the whole '100%', none '0.0%', half '50%'",
   out.get("cells") == [">99%", "<0.1%", "100%", "0.0%", "50%"], out.get("cells"))

# ---------------------------------------------------------------- 5. sender-audit.js
print("5. Sender check (sender-audit.js)")


def sender(checked, passed_n, odd_n, changes_n):
    return {"found": True, "mode": "enforce", "period": {"from": "2026-10-28", "to": "2026-11-26"}, "domain": "shadowserver.org",
            "kpis": {"checked": checked, "pass": passed_n, "fail": checked - passed_n, "none": 0, "other": 0, "temperror": 0, "permerror": 0,
                     "pass_rate": passed_n / checked, "held_back": 0, "released": 0, "held_now": 0},
            "api": {"files": 0}, "source": "email", "per_day": [], "keys": [], "types": {"new": [], "recorded": 0}, "standards": [],
            "odd": [{"at": "2026-11-20T10:00", "result": "fail", "meaning": "", "action_label": "", "from_domain": "x", "signer": "",
                     "reason": "", "subject": "", "files": ""}] * odd_n,
            "changes": [{"at": "2026-11-20", "event": "sender_release", "user": "a", "detail": ""}] * changes_n}


out = run(page("sender-audit.js"), {"routes": [["/api/audit/sender", sender(43281, 43280, 1, 2)]]},
          "await window.LGSender.load('from=a'); out.t = txt($('snBody'));")
no_error("sender", out)
ok("43,280 valid of 43,281: '>99.9%', never '100.0 %' while one failed", ">99.9%" in out.get("t", "") and "100.0" not in out.get("t", ""),
   re.findall(r"Valid, expected signer.{0,12}", out.get("t", "")))
out = run(page("sender-audit.js"), {"routes": [["/api/audit/sender", sender(1500, 300, 300, 100)]]},
          "await window.LGSender.load('from=a'); out.t = txt($('snBody'));")
ok("1,200 did not pass, the newest 300 sent: 'Reports that did not pass (1,200: the newest 300 are listed)'",
   "Reports that did not pass (1,200: the newest 300 are listed)" in out.get("t", ""), re.findall(r"Reports that did not pass.{0,50}", out.get("t", "")))
ok("...the changes at their cap of 100 say they are the newest 100", "the newest 100" in out.get("t", ""),
   re.findall(r"Settings and releases in the period.{0,60}", out.get("t", "")))

GONE = "Quarantined e-mail whose record was removed"
ok("no quarantine record was removed: the page has no such list", out.get("t") and GONE not in out["t"])
out = run(page("sender-audit.js"), {"routes": [["/api/audit/sender", dict(sender(10, 10, 0, 0), records_removed=[
    {"month": "2026-09", "count": 1200}, {"month": "2026-08", "count": 3}])]]},
          "await window.LGSender.load('from=a'); out.t = txt($('snBody')); out.cells = find($('snBody'), (c) => c.tag === 'td').map(txt);")
no_error("sender, records removed", out)
ok("removed quarantine records: the number of each month, and that the period does not cut them",
   GONE in out.get("t", "") and "whatever the period" in out["t"] and out.get("cells") == ["2026-09", "1,200", "2026-08", "3"], out.get("cells"))

# ---------------------------------------------------------------- 6. connectors-admin.js
print("6. Connectors (connectors-admin.js)")
tgt = {"id": "t1", "name": "OpenCTI test", "kind_name": "OpenCTI", "address": "https://opencti.test", "tlp": "amber", "on": True,
       "key": ".env", "env_name": "X", "last": None, "scope": {}}
LOG = "js:(url) => { const m = url.match(/[?&]n=(\\d+)/), n = m ? +m[1] : 200; return { log: Array.from({ length: Math.min(n, 1234) }, (_, i) => ({ at: 1764000000 - i, day: '2026-11-20', status: 'sent', devices: 2 })), totals: { log: 1234 } }; }"
sc = {"hash": "#connectors", "routes": [["/api/connectors/t1/log", LOG], ["/api/connectors", {"vault_ready": True, "sender_installed": True,
                                                                                               "targets": [tgt], "tlps": ["amber"]}]]}
out = run(page("connectors-admin.js"), sc, """
  await flush(); const body = $("cnBody");
  button(body, /^Sends$/).click(); await flush();
  const log = () => find(body, (c) => c.tag === "ul" && c.cls().includes("cn-log"))[0];
  out.first = log().children.length; out.t1 = txt(log());
  const all = button(log(), /Show all/); out.all = !!all; if (all) { all.click(); await flush(); }
  out.second = log().children.length; out.t2 = txt(log()).slice(-200);
""")
no_error("connectors", out)
ok("1,234 sends: the newest 30 and 'The newest 30 of 1,234 entries.'", "The newest 30 of 1,234 entries." in out.get("t1", ""), out.get("t1", "")[-200:])
ok("...'Show all 1,234' lists every one (1,234 entries, no notice left)", out.get("all") and out.get("second") == 1234
   and "of 1,234" not in out.get("t2", ""), (out.get("all"), out.get("second"), out.get("t2")))

# ---------------------------------------------------------------- 7. pipeline-settings.js
print("7. Workers (pipeline-settings.js)")
res = [{"applied_at": f"2026-11-{20 - i // 3:02d}T10:00", "status": "applied", "by": "admin", "changed": [f"change {i}"]} for i in range(30)]
S = {"found": True, "unlocked": False, "provider": "imap", "groups": [], "fields": [], "pending": [], "results": res,
     "totals": {"results": 30}, "api": {}}
sc = {"hash": "#workers", "routes": [["/api/pipeline/settings", S]]}
out = run(page("pipeline-settings.js"), sc, """
  await flush(); const body = $("wkBody");
  const box = find(body, (c) => c.cls().includes("wk-requests"))[0]; out.t1 = txt(box);
  out.n1 = find(box, (c) => c.tag === "li").length;
  const b = button(box, /Show all/); out.all = !!b; if (b) { b.click(); }
  out.n2 = find(box, (c) => c.tag === "li").length; out.t2 = txt(box);
""")
no_error("pipeline", out)
ok("30 done requests: 5 listed and 'The newest 5 of 30.'", out.get("n1") == 5 and "The newest 5 of 30." in out.get("t1", ""), (out.get("n1"), out.get("t1", "")[-200:]))
ok("...'Show all 30' lists every one", out.get("all") and out.get("n2") == 30 and "The newest" not in out.get("t2", ""), (out.get("all"), out.get("n2")))

# the card of the mail server's certificate, state by state (2026-12-23). FAILS on the old code: there is no card
print("7b. Workers, the mail server's certificate (pipeline-settings.js)")
FP = "ab12" * 16
CERT = {"ready": True, "state": "expired", "sha256": FP, "expires": "2026-12-01", "on_since": "", "off_on": "", "known_since": "2026-10-04",
        "seen_good": True, "armed": False, "serial": "", "seen": "", "last": {"word": "", "at": ""}, "waiting": None}
SEEN = "2026-12-23T10:00:00Z"
POSTED = """const posted = []; { const plain = globalThis.fetch; globalThis.fetch = (u, o) => {
  if (o && o.method === "POST") posted.push([String(u), JSON.parse(o.body)]); return plain(u, o); }; }"""
LOOK = """await flush(); const card = $("wkMailCert"), box = () => card.querySelector("input");
  const tick = async (v) => { box().checked = v; box().dispatchEvent({ type: "change" }); await flush(); };
  out.text = txt(card); out.checked = box() && box().checked; out.off = box() && box().disabled;
"""


def cert(steps="", **more):
    st = dict(S, mail_cert=dict(CERT, **more))
    done = {"ok": True, "note": "Sent."}
    return run(page("pipeline-settings.js"), {"hash": "#workers", "routes": [["/api/pipeline/mail-certificate", done], ["/api/pipeline/settings", st]]},
               LOOK + steps + "\n out.posted = posted;", pre=POSTED)


WAITS = {"on": True, "serial": False}
for name, more, want, ticked, shut in (
        ("expired", {}, "It expired on 2026-12-01. No e-mail is read; the reports wait in the mailbox.", False, False),
        ("refused last time", {"last": {"word": "serial", "at": "2026-12-23T10:00:00Z"}}, "Not accepted (2026-12-23 10:00 UTC): the serial number is not this certificate's.", False, False),
        ("asked, waiting", {"waiting": WAITS}, "Sent, checked at the next run (within about 30 minutes), or run the pipeline now. Serial number not compared; Looking Glass knows this certificate.", True, False),
        ("asked, never seen good, waiting", {"waiting": WAITS, "known_since": "", "seen_good": False}, "or run the pipeline now. Serial number not compared.", True, False),
        ("switching off, waiting", {"state": "on", "waiting": {"on": False, "serial": False}}, "Sent: off from the next run.", False, True),
        ("on, confirmed", {"state": "on", "on_since": "2026-12-23T10:00:00Z", "serial": "confirmed"},
         "On since 2026-12-23 10:00 UTC. E-mail is read, but this is not recommended: still have the certificate renewed. It turns itself off once it is good. Serial number confirmed.", True, False),
        ("on, known while it was good", {"state": "on", "armed": True, "serial": "not compared"},
         "It turns itself off once it is good. Serial number not compared; Looking Glass knows this certificate.", True, False),
        # what is accepted can be taken out whatever the server shows now
        ("another one, while one is accepted", {"state": "other", "sha256": "", "armed": True}, "another expired certificate than the one the pipeline knew", True, False),
        ("too old, while one is accepted", {"state": "old", "sha256": "", "armed": True}, "It expired more than 90 days ago. It must be renewed.", True, False),
        ("the record cannot be used, while one is accepted", {"state": "record", "sha256": "", "armed": True}, "cannot be used, so no expired one is accepted", True, False),
        ("switching that off, waiting", {"state": "old", "sha256": "", "armed": True, "waiting": {"on": False, "serial": False}}, "Sent: off from the next run.", False, True),
        ("on, never seen good", {"state": "on", "seen_good": False, "known_since": "", "serial": "not compared"},
         "The serial number was not compared: confirmed by nobody outside. Looking Glass never saw this certificate while it was good.", True, False),
        ("good", {"state": "good", "sha256": "", "seen": SEEN, "expires": "2027-02-01"},
         "Good when last checked, 2026-12-23 10:00 UTC. Its last day is 2027-02-01. There is nothing to accept.", False, True),
        ("good again", {"state": "good", "sha256": "", "seen": SEEN, "off_on": "2026-12-24"},
         "Good again when last checked, 2026-12-23 10:00 UTC. This turned itself off on 2026-12-24.", False, True),
        ("not checked lately", {"state": "unchecked", "sha256": "", "seen": SEEN, "expires": "2027-02-01"},
         "Not checked since 2026-12-23 10:00 UTC. Its last day was then given as 2027-02-01. Whether it is good now is not known.", False, True),
        ("good, by a pipeline that gave no time", {"state": "unchecked", "sha256": "", "expires": ""}, "Not known yet: the pipeline says more after its next run.", False, True),
        ("expired, seen", {"seen": SEEN}, "Ask whoever runs the mail server to renew it. Last seen 2026-12-23 10:00 UTC.", False, False),
        ("not over IMAP any more", {"state": "unused", "sha256": "", "seen": SEEN, "expires": "2027-02-01"},
         "Not used: the reports are not fetched over IMAP. Last seen 2026-12-23 10:00 UTC; its last day is 2027-02-01.", False, True),
        ("not over IMAP", {"state": "unused", "sha256": ""}, "Not used: the reports are not fetched over IMAP.", False, True),
        ("too old", {"state": "old", "sha256": ""}, "It expired more than 90 days ago. It must be renewed.", False, True),
        ("another one", {"state": "other", "sha256": ""}, "another expired certificate than the one the pipeline knew while it was good", False, True),
        ("the record cannot be used", {"state": "record", "sha256": ""}, "cannot be used, so no expired one is accepted", False, True),
        ("it could not be kept", {"state": "unsaved", "sha256": ""}, "could not keep what it knows", False, True),
        ("a file of its own", {"state": "own_file", "sha256": ""}, "the file that IMAP_TLS_CA_FILE names", False, True),
        ("no run yet", {"ready": False, "state": "", "sha256": ""}, "The pipeline says more after its next run.", False, True)):
    o = cert(**more)
    ok(f"{name}: the words, " + ("ticked" if ticked else "not ticked") + (", cannot be changed" if shut else ""),
       want in (o.get("text") or "") and o.get("checked") is ticked and o.get("off") is shut and "AB:12" not in o["text"], o)
o = cert(r"""await tick(true); const form = card.querySelector("form"); out.form = txt(form); out.none = posted.length;
  form.querySelector("input").value = "0A:1B"; form.dispatchEvent({ type: "submit", preventDefault() {} }); await flush();""")
ok("ticked: the whole fingerprint to compare, Verify, and nothing sent yet", ":".join(["AB", "12"] * 16) in (o.get("form") or "") and "Verify" in o["form"] and o.get("none") == 0, o)
ok("…known while it was good: the serial number is not needed, and nothing says nobody confirmed it",
   "Not needed: Looking Glass has compared it with the one it knew while it was good." in (o.get("form") or "") and "nobody outside" not in o["form"], o)
ok("…known while it was good: since when", "Looking Glass has known this certificate since 2026-10-04, while it was good." in (o.get("form") or ""), o)
ok("Verify sends that fingerprint and what was typed", o.get("posted") == [["/api/pipeline/mail-certificate", {"sha256": FP, "serial": "0A:1B"}]], o)
o = cert(r"""await tick(true); out.form = txt(card.querySelector("form")); button(card, /Cancel/).click(); out.gone = !find(card, (c) => c.tag === "form").length; out.box = box().checked;""",
         known_since="", seen_good=False)
ok("never seen while it was good: said where Verify is, and what an empty serial number means",
   "Looking Glass never saw this certificate while it was good." in (o.get("form") or "") and "confirmed by nobody outside" in o["form"]
   and "Not needed" not in o["form"], o)
ok("Cancel: the form gone, not ticked, nothing sent", o.get("gone") is True and o.get("box") is False and o.get("posted") == [], o)
for st in ("other", "old"):
    o = cert("await tick(false);", state=st, sha256="", armed=True)
    ok(f"unticked while the state is \"{st}\" and one is accepted: off is asked", o.get("posted") == [["/api/pipeline/mail-certificate/off", {}]], o)
o = cert("await tick(false);", state="on")
ok("unticked while it is on: off is asked at once, no form", o.get("posted") == [["/api/pipeline/mail-certificate/off", {}]], o)

# ---------------------------------------------------------------- 8. task-monitor.js (its Users tab, on its own)
print("8. Task monitor, Users (task-monitor.js)")
src = open(page("task-monitor.js"), encoding="utf-8").read()
fn = lambda name: (re.search(r"^  function " + name + r"\(.*?^  \}\n", src, re.M | re.S) or [""])[0]
line = lambda start: (re.search(r"^  " + re.escape(start) + r".*$", src, re.M) or [""])[0]
pieces = "\n".join([line("const el = "), line("const fmt = "), "  const dur = (s) => `${s} s`;", "  const SORT = {}; let D = null; const drawTab = () => {};",
                    fn("table"), fn("drawUsers")])
_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tm_js = os.path.join(_tmp(tempfile.mkdtemp(prefix="lg-tm-users-")), "users.js")   # a folder of this run's own, 0700
with open(tm_js, "w", encoding="utf-8") as fh:
    fh.write(pieces)
users = [{"user": "p-0000000000000000heav", "user_label": "heavy", "role": "admin", "requests": 900, "seconds": 43280.0, "cpu_seconds": 1, "slowest": 1, "slowest_route": "/a",
          "running": 0, "last_route": "/a", "last_ago": 1, "errors": 0, "share": 43280 / 43281},
         {"user": "p-0000000000000000ligh", "user_label": "light", "role": "analyst", "requests": 1, "seconds": 1.0, "cpu_seconds": 0, "slowest": 1, "slowest_route": "/b",
          "running": 0, "last_route": "/b", "last_ago": 1, "errors": 0, "share": 1 / 43281}]
out = run(tm_js, {}, """
  drawUsers({ users: %s, users_window_min: 10 });
  out.lead = txt($("tmUsers").children[0]);
  out.shares = find($("tmUsers"), (c) => c.cls().includes("tm-share")).map((c) => c.textContent);
""" % json.dumps(users))
os.unlink(tm_js)
ok("the Users tab's script piece was written in a folder of this run's own (never a fixed name in /tmp)",
   os.path.dirname(tm_js) in _TMPS, tm_js)
ok("the Users tab is found and runs", bool(fn("drawUsers")) and not out.get("error"), out.get("error"))
ok("a share of 1 in 43,281 reads '<1%', nearly all of it '>99%' (never '0%' or '100%')", out.get("shares") == [">99%", "<1%"], out.get("shares"))
ok("...and the lead names the heavy user with '>99%' of the server's time", "heavy used >99% of the server's time" in out.get("lead", ""), out.get("lead"))

# ---------------------------------------------------------------- 9. password-policy.js
print("9. Security, a second save (password-policy.js)")
ASKED = """Object.defineProperty(E.prototype, "previousSibling", { get() { const a = this.parentElement.children; return a[a.indexOf(this) - 1] || null; } });
let never = false; { const plain = globalThis.fetch; globalThis.fetch = (u, o) => (never && o && o.method === "POST" ? new Promise(() => {}) : plain(u, o)); }
const field = (card, v) => find($(card), (c) => c.tag === "input" && (c.value === v || c.type === "text"))[0];
const press = async (card, words) => { button($(card), words).click(); await flush();
  const f = find(document.body, (c) => c.tag === "form")[0]; if (f) { f.dispatchEvent({ type: "submit", preventDefault() {} }); await flush(); } };
"""
sc = {"routes": [["/api/password-policy", {"enabled": True, "since": "2026-12-01", "days": 90, "min": 30, "max": 365, "due": 0, "accounts": 3}],
                 ["/api/admin/signin-check", {"mode": "code", "source": "settings", "words": {"passkey": "A passkey", "code": "A code"}, "may_passkey": True, "minimum": 2}],
                 ["/api/admin/signin-name", {"name": "", "max": 60}]]}
for card, words, first, pick in (("ppBody", "^Save the policy$", "Saved.", ""), ("ppBody", "^Require every account", "Done:", ""),
                                 ("scBody", "^Save the sign-in check$", "Saved:", "field('scBody', 'passkey').checked = true;"),
                                 ("snBody", "^Save the sign-in page name$", "Saved:", "field('snBody').value = 'Example';")):
    out = run(page("password-policy.js"), sc, f"""
  await flush(); const said = () => txt(find($("{card}"), (c) => c.cls().includes("wk-msg"))[0]);
  {pick} await press("{card}", /{words}/); out.first = said();
  never = true; {pick} await press("{card}", /{words}/); out.second = said();
""", pre=ASKED)
    ok(f"{words[1:].rstrip('$')}: its answer is gone while the next one is asked for", out.get("first", "").startswith(first) and out.get("second") == "", out)

# ---------------------------------------------------------------- 10. net-editor.js
print("10. Networks, nothing known (net-editor.js)")
net = {"networks": [{"asn": "64500", "name": "Example", "type": "isp", "reviewed": False}], "types": [{"key": "isp", "label": "Provider", "builtin": True}]}
for where, readonly, want in (("Settings: no note and no holder", "1", 2), ("Definitions: no holder", "", 1)):
    out = run(page("net-editor.js"), {"routes": [["/api/networks", net]], "ids": {"cardNets": {"dataset": {"readonly": readonly}}}}, """
  await flush(); out.cells = find($("netEdTable").querySelector("tbody"), (c) => c.tag === "td").map(txt);
""", pre='{ const head = new E("thead"); head.append(new E("tr")); $("netEdTable").append(head, new E("tbody")); }')
    ok(f'{where}: "–", never "-"', out.get("cells", []).count("–") == want and "-" not in out["cells"], out.get("error") or out.get("cells"))

print()
print(f"{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
sys.exit(1 if failed else 0)
