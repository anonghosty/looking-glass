#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings tabs from the address and the Executive page's remembered platform take only known values
(static/js/pipeline-settings.js and management.js, the held copies when there are some), run under node:

1. pipeline-settings.js show(): an address ending #constructor, #toString, #__proto__, #hasOwnProperty, #nothing or
   # shows General (every pane hidden, the General cards shown); #workers and #connectors show their own pane.
2. management.js: a stored lg.mgmt that is not JSON, null, a number, an array, {"plat": "constructor"},
   {"plat": "x"} or {"plat": 5} leaves the page on its default platform, and its query still builds;
   {"plat": "services"} is kept.
3. Gate: show() looks a pane up only through the page's own keys (hasOwnProperty), and management.js reads
   localStorage only in a try with the value checked against its own platforms.

Without node parts 1 and 2 skip (77); with LG_NO_SKIP=1 they fail instead. Run: .venv/bin/python tests/check_settings_tab_storage.py"""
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
ps = open(pick("pipeline-settings.js"), encoding="utf-8").read()
mg = open(pick("management.js"), encoding="utf-8").read()
tabs = re.search(r"^  const tabs = .*?^  for \(const b of tabs\) b\.addEventListener.*?\n", ps, re.M | re.S)
mstate = re.search(r"^  const FILTERS = \{.*?^  // ---------------- data\n", mg, re.M | re.S)
turn = re.search(r'^  window\.addEventListener\("hashchange", .*\n', ps, re.M)
query = re.search(r"^  const query = \(\) => \{.*?^  \};\n", mg, re.M | re.S)
ok("show(), the turn to a tab and the Executive page's state are found", bool(tabs and turn and mstate and query))

node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)


def run(prog, label):
    r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        ok(label, False, r.stdout + r.stderr)
        return None


if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
    else:
        print("SKIPPED: node is not installed here (CI runs this check)")
        sys.exit(77)
else:
    print("1. show()")
    if tabs and turn:
        prog = r"""
const pane = { id: "tabWorkers", hidden: false, contains: () => false };
const ids = { tabQuarterly: 1, tabConfig: 1, tabMonitor: 1, tabConnectors: 1, tabKeys: 1, tabUpdate: 1 };
const els = Object.fromEntries(Object.keys(ids).map((k) => [k, { id: k, hidden: false, contains: () => false }]));
const cards = [{ classList: { on: false, toggle(c, v) { this.on = v; } } }];
globalThis.document = { querySelectorAll: (q) => (q.includes("st-tabs") ? [] : cards), getElementById: (k) => els[k] || null, dispatchEvent() {} };
globalThis.CustomEvent = class { constructor(t, o) { this.detail = o && o.detail; } };
globalThis.history = { replaceState() {} }; globalThis.location = { pathname: "/settings" };
const $ = () => null, load = () => {};
const window = { addEventListener(_e, f) { this.turned = f; } };
""" + tabs.group(0) + turn.group(0) + r"""
const out = Object.create(null);     // "__proto__" is then a key like any other
for (const h of ["constructor", "toString", "__proto__", "hasOwnProperty", "nothing", "", "workers", "connectors", "keys"]) {
  let threw = null; try { show(h); } catch (e) { threw = e.message; }
  out[h] = { threw, general: !cards[0].classList.on, shown: [pane, ...Object.values(els)].filter((p) => !p.hidden).map((p) => p.id) };
}
const shown = () => [pane, ...Object.values(els)].filter((p) => !p.hidden).map((p) => p.id), go = (h) => { location.hash = h; window.turned(); return shown(); };
show("config"); out.turned = [go("#keys"), go("#cardCode"), go("#constructor"), go(""), go("#config")];
console.log(JSON.stringify(out));
"""
        out = run(prog, "show() runs")
        if out:
            ok("a link to #keys on the page opens the Keys tab, Back the one before; any other place leaves the tab as it is", out["turned"] == [["tabKeys"]] * 4 + [["tabConfig"]], out["turned"])
            for h in ("constructor", "toString", "__proto__", "hasOwnProperty", "nothing", ""):
                o = out[h]
                ok(f"#{h} shows General (its cards shown, every pane hidden)", o["threw"] is None and o["general"] and o["shown"] == [], o)
            ok("#workers shows the Workers pane", out["workers"]["shown"] == ["tabWorkers"] and not out["workers"]["general"], out["workers"])
            ok("#connectors shows the Connectors pane", out["connectors"]["shown"] == ["tabConnectors"], out["connectors"])
            ok("#keys shows the Keys pane", out["keys"]["shown"] == ["tabKeys"], out["keys"])

    print("\n2. The Executive page's stored platform")
    if mstate and query:
        cases = {"not JSON": "{oops", "null": "null", "number": "5", "array": "[1]", "constructor": '{"plat":"constructor"}',
                 "unknown": '{"plat":"x"}', "not text": '{"plat":5}', "services": '{"plat":"services"}'}
        prog = r"""
const out = {};
const el = () => ({}), fmt = (n) => String(n);
globalThis.matchMedia = () => ({ matches: false });
for (const [k, v] of Object.entries(%s)) {
  globalThis.localStorage = { getItem: () => v, setItem() {} };
  let r;
  try {
""" % json.dumps(cases) + mstate.group(0) + query.group(0) + r"""
    r = { plat: state.plat, q: String(query()) };
  } catch (e) { r = { threw: e.message }; }
  out[k] = r;
}
console.log(JSON.stringify(out));
"""
        out = run(prog, "the Executive page's state runs")
        if out:
            for k in ("not JSON", "null", "number", "array", "constructor", "unknown", "not text"):
                ok(f"a stored {k} keeps the default platform and the page's query builds", out[k] == {"plat": "comms", "q": ""}, out[k])
            ok("a stored services is kept", out["services"].get("plat") == "services", out["services"])

print("\n3. Gate")
ok("show() takes a pane only from the page's own keys", bool(tabs) and "hasOwnProperty.call(PANES" in tabs.group(0))
reads = [m.start() for m in re.finditer(r"localStorage\.getItem\(", mg)]
ok("management.js reads localStorage only in a try, checked against FILTERS", len(reads) >= 1 and all(
    "try" in mg[max(0, i - 120):i] and "hasOwnProperty.call(FILTERS" in mg[i:i + 400] for i in reads), len(reads))

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
