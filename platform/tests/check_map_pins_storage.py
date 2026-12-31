#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The map's pinned events in the browser's storage ("tm.pins:<account code>", static/js/app.js and loader.js, the
held copies when there are some), run under node with a stand-in localStorage:

1. app.js readPins(): a stored value that is not an array (an object, a number, a string, null, not JSON) gives no
   pins and removes the key; an array keeps only the objects that have an id; a masked account reads none.
2. loader.js: a form posting to /logout removes every tm.pins key (and nothing else); any other form does not.
3. loader.js: an API answer 401 removes every tm.pins key before the page goes to the login page. Text typed and perhaps not
   saved stays alone on the page, which asks nothing any more (in a browser: check_session_use_browser.py); a press, a key or
   scrolling by the person is use of the session, said once a minute at most.
4. Gate: app.js reads the pins only through readPins().

Without node the check skips (77); with LG_NO_SKIP=1 it fails instead. Run: .venv/bin/python tests/check_map_pins_storage.py"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info and not cond else ""), flush=True)


held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                     else os.path.join(PF, "static", "js", name))
app = open(pick("app.js"), encoding="utf-8").read()
ld = open(pick("loader.js"), encoding="utf-8").read()

node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
        print(f"\n{checks - len(fails)} of {checks} checks passed; FAILED: {fails}")
        sys.exit(1)
    print("SKIPPED: node is not installed here (CI runs this check)")
    sys.exit(77)

STORAGE = r"""
const mem = new Map();
globalThis.localStorage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)),
  removeItem: (k) => mem.delete(k), key: (i) => [...mem.keys()][i] ?? null, get length() { return mem.size; } };
Object.keys = ((orig) => (o) => (o === globalThis.localStorage ? [...mem.keys()] : orig(o)))(Object.keys);
"""


def run(prog, label):
    r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        ok(label, False, r.stdout + r.stderr)
        return None


print("1. app.js readPins()")
store = re.search(r"^  const store = \{.*?^  \};\n", app, re.M | re.S)
rp = re.search(r"^  function readPins\(.*?^  \}\n", app, re.M | re.S)
ok("app.js has store and readPins()", bool(store and rp))
if store and rp:
    cases = {"object": '{"id":"x"}', "number": "5", "string": '"pins"', "null": "null", "not JSON": "{oops",
             "mixed": json.dumps([{"id": "e1", "a": 1}, None, 3, "x", [1], {"no": "id"}, {"id": ""}, {"id": 7}])}
    prog = STORAGE + r"""
const document = { body: { dataset: { user: "p-1" } } };
const out = {};
for (const [masked, cases] of [[false, %s], [true, { mixed: %s }]]) {
  document.body.dataset.masked = masked ? "1" : "";
  for (const [k, v] of Object.entries(cases)) {
    mem.clear(); mem.set("tm.pins:p-1", v);
    const PIN_KEY = "tm.pins:p-1", PIN_STORE = !document.body.dataset.masked;
    %s%s
    let r; try { r = readPins(); } catch (e) { r = "threw " + e.message; }
    out[(masked ? "masked " : "") + k] = { pins: r, kept: mem.has("tm.pins:p-1") };
  }
}
console.log(JSON.stringify(out));
""" % (json.dumps(cases), json.dumps(cases["mixed"]), store.group(0), rp.group(0))
    out = run(prog, "readPins() runs")
    if out:
        for k in ("object", "number", "string", "null", "not JSON"):
            ok(f"a stored {k} gives no pins and removes the key", out[k]["pins"] == [] and not out[k]["kept"], out[k])
        ok("an array keeps only the objects with an id", out["mixed"]["pins"] == [{"id": "e1", "a": 1}, {"id": 7}], out["mixed"])
        ok("an account that sees masked data reads no pins", out["masked mixed"]["pins"] == [], out["masked mixed"])

print("\n2. and 3. loader.js")
seg = re.search(r"^  const nativeFetch = .*?^  window\.fetch = async .*?^  \};\n", ld, re.M | re.S)
ok("loader.js's fetch wrapper is found", bool(seg))
if seg:
    prog = STORAGE + r"""
const listeners = {};
globalThis.document = { body: null, addEventListener: (ev, f, capture) => { (listeners[ev] ||= []).push(f); if (capture) early.push(ev); } };
const early = [];
globalThis.location = { href: "https://lg.example.org/map", pathname: "/map", search: "" };
globalThis.window = globalThis;
window.addEventListener = () => {};      // loader.js's last handler for a promise nothing caught
window.fetch = async () => ({ status: 401, ok: false, headers: { get: () => "application/json" }, clone() { return this; } });
const fill = () => { mem.clear(); mem.set("tm.pins:p-1", "[]"); mem.set("tm.pins", "[]"); mem.set("tm.pins:p-2", "[]"); mem.set("lg.mgmt", "{}"); };
const form = (action) => ({ tagName: "FORM", getAttribute: (k) => (k === "action" ? action : null) });
""" + seg.group(0) + r"""
(async () => {
  const out = {};
  fill(); for (const f of listeners.submit || []) f({ target: form("/logout") });
  out.logout = [...mem.keys()];
  fill(); for (const f of listeners.submit || []) f({ target: form("/settings") });
  out.other = [...mem.keys()];
  fill(); for (const f of listeners.submit || []) f({ target: form("/logout"), defaultPrevented: true });
  out.asked = [...mem.keys()].length; out.early = early.includes("submit");
  fill(); const r = await window.fetch("/api/stats");
  out.s401 = [...mem.keys()]; out.went = location.href; out.status = r.status;
  console.log(JSON.stringify(out));
})();
"""
    out = run(prog, "the fetch wrapper runs")
    if out:
        ok("2. logging out (a form to /logout) removes every tm.pins key and nothing else", out["logout"] == ["lg.mgmt"], out["logout"])
        ok("…another form leaves them", len(out["other"]) == 4, out["other"])
        ok("…nor does a log out a page stopped to ask first (it sees the form after that page, not before)",
           out["asked"] == 4 and out["early"] is False, out)
        ok("3. an API answer 401 removes every tm.pins key", out["s401"] == ["lg.mgmt"], out["s401"])
        ok("…and goes to the login page", out["went"] == "/login", out["went"])
    head = prog.split("(async () => {", 1)[0]
    # a page is signed out once, so each of these is a page of its own
    for what, body, header, who in (("the page's body", "p-1", "p-9|view", "p-1"), ("the header, where the body has none", "", "p-2|view", "p-2"), ("nobody", "", "", "")):
        out = run(head + r"""
(async () => {
  const tab = new Map([["lg.back", "{}"], ["lg.arrive", "Opening"]]), out = {};
  globalThis.sessionStorage = { setItem: (k, v) => tab.set(k, v), removeItem: (k) => tab.delete(k) };
  document.body = { dataset: { user: BODY } }; document.getElementById = () => ({ dataset: { who: HEADER } });
  location.search = "?x=1"; location.hash = "#f7";
  await window.fetch("/api/stats"); out.noted = [...tab];
  location.href = "https://lg.example.org/map"; tab.set("lg.place", "x"); tab.set("lg.back", "{}");
  for (const f of listeners.submit || []) f({ target: form("/logout") });
  out.left = [...tab]; console.log(JSON.stringify(out));
})();
""".replace("BODY", json.dumps(body)).replace("HEADER", json.dumps(header)), f"the note of an ended session, the code from {what}")
        if out:
            note = [["lg.place", json.dumps([who, "/map?x=1#f7"], separators=(",", ":"))]] if who else []
            ok(f"…it notes the page with its \"#\" part in this tab for the person ({what}), and takes the other notes away", out["noted"] == note, out)
            ok("…logging out removes the note", out["left"] == [], out["left"])
    asks = r"""
(async () => {
  const out = {}, bars = [], calls = [];
  const node = () => ({ style: {}, kids: [], on: {}, setAttribute() {}, append(...x) { this.kids.push(...x); }, addEventListener(ev, f) { this.on[ev] = f; }, focus() {} });
  document.createElement = node; document.querySelectorAll = () => []; globalThis.HTMLDialogElement = class {};
  document.body = { style: { setProperty: (k, v, how) => { out.body = [k, v, how]; } } }; document.documentElement = { append: (x) => bars.push(x) };
  const fire = (ev, e) => { for (const f of listeners[ev] || []) f({ isTrusted: true, ...e }); };
  const field = (value, more) => ({ tagName: "TEXTAREA", isConnected: true, defaultValue: "as opened", value, ...more });
  let now = 1000000; Date.now = () => now;
  answers.push((url) => { calls.push(url); return 200; });
  fire("pointerdown", {}); out.early = calls.length;
  now += 61000 + 1e13; fire("pointerdown", {}); fire("keydown", {}); await 0; out.once = [...calls];
  now += 61000; fire("keydown", { isTrusted: false }); fire("mousemove", {}); fire("wheel", { isTrusted: false }); fire("scroll", {}); out.script = calls.length;
  fire("keydown", {}); out.again = calls.length;
  out.each = ["wheel", "touchmove", "click"].map((ev) => { const n = calls.length; now += 61000; fire(ev, {}); fire(ev, {}); return calls.length - n; });
  answers.push(() => 401);
  const from = location.href;
  fire("input", { target: field("half a sentence") }); fire("input", { target: field("", {}) });
  await window.fetch("/api/notifications");
  out.stays = location.href === from; out.said = bars.map((b) => b.kids.map((k) => k.textContent));
  let sent = 0; answers.push(() => { sent++; return 200; });
  void window.fetch("/api/stats"); now += 61000; fire("pointerdown", {}); await 0; out.still = location.href === from && bars.length === 1 && !sent;
  out.texts = bars[0]?.kids.filter((k) => k.readOnly).map((k) => k.value); bars[0].kids.at(-1).on.click(); out.went = location.href;
  console.log(JSON.stringify(out));
})();
"""
    head = head.replace("window.fetch = async () => ({ status: 401, ok: false,", "const answers = [() => 401];\nwindow.fetch = async (url) => ({ status: answers.at(-1)(url), ok: false,", 1)
    out = run(head + asks, "typed text and presses")
    if out:
        ok("a press or a key asks /api/me, once a minute at most; opening the page was use too", (out["early"], out["once"], out["again"]) == (0, ["/api/me"], 2), out)
        ok("…a wheel turn, a finger's move and a click without a pointer (a screen reader's) too", out["each"] == [1, 1, 1], out)
        ok("…not what a script makes up, nor the pointer moving, nor a scroll by itself", out["script"] == 1, out)
        ok("signed out with text typed: the text, the notice and Sign in, the rest not drawn", out["stays"] and out["texts"] == ["half a sentence"] and out["body"] == ["display", "none", "important"]
           and len(out["said"]) == 1 and len(out["said"][0]) == 3 and "not saved" in out["said"][0][0] and out["said"][0][2] == "Sign in", out)
        ok("…and nothing is asked any more", out["still"], out)
        ok("…Sign in goes to the sign-in page", out["went"] == "/login", out["went"])
    out = run(head + asks.replace('field("half a sentence")', 'field("as opened")').replace("bars[0].kids.at(-1).on.click(); ", ""), "text as it was")
    ok("text as the page opened it, or emptied, does not keep it", bool(out) and not out["stays"] and out["went"] == "/login", out)

print("\n4. Gate")
reads = re.findall(r"(?:store\.get|localStorage\.getItem)\(PIN_KEY", app)
ok("app.js reads the pins only in readPins()", bool(rp) and len(reads) == 1 and "localStorage.getItem(PIN_KEY" in rp.group(0), len(reads))

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
