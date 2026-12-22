#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The map's pinned events in the browser's storage ("tm.pins:<account code>", static/js/app.js and loader.js, the
held copies when there are some), run under node with a stand-in localStorage:

1. app.js readPins(): a stored value that is not an array (an object, a number, a string, null, not JSON) gives no
   pins and removes the key; an array keeps only the objects that have an id; a masked account reads none.
2. loader.js: a form posting to /logout removes every tm.pins key (and nothing else); any other form does not.
3. loader.js: an API answer 401 removes every tm.pins key before the page goes to the login page.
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
        ok("…and goes to the login page", out["went"].startswith("/login?next="), out["went"])

print("\n4. Gate")
reads = re.findall(r"(?:store\.get|localStorage\.getItem)\(PIN_KEY", app)
ok("app.js reads the pins only in readPins()", bool(rp) and len(reads) == 1 and "localStorage.getItem(PIN_KEY" in rp.group(0), len(reads))

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
