#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A connector's new key is typed into a password field in the page (Settings -> Connectors,
static/js/connectors-admin.js, the held copy when there is one), never into the browser's prompt():

1. keyEditor() runs under node on a stand-in card: it adds a password field (not saved by the browser, no spell
   check); an empty field sends nothing; "Test and replace" sends the key to /api/connectors/<id>/key with the id
   encoded, then empties the field.
2. The card's "New key" button opens keyEditor().
3. Gate: no static/js file asks for a key, password, token or secret in the page's plain text window (LGConfirmList.name).

Without node parts 2 and 3 still run and the check ends with 77 (part 1 not run); with LG_NO_SKIP=1 or LG_SUITE=all
part 1 fails instead. Run: .venv/bin/python tests/check_connector_key_field.py"""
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
src = open(pick("connectors-admin.js"), encoding="utf-8").read()
fn = re.search(r"^  function keyEditor\(.*?^  \}\n", src, re.M | re.S)
ok("keyEditor() is found in connectors-admin.js", bool(fn))

print("1. keyEditor() runs")
node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
no_node = not node
if no_node:
    # parts 2 and 3 need no node and still run; part 1 fails where nothing may be skipped, else the check ends with 77
    if os.environ.get("LG_NO_SKIP") == "1" or os.environ.get("LG_SUITE") == "all":
        ok("node is installed (LG_NO_SKIP=1 or LG_SUITE=all)", False, "no node")
    else:
        print("  NOT RUN part 1: node is not installed here (counted at the end)")
elif fn:
    prog = r"""
class E { constructor(tag, cls, text) { this.tag = tag; this.className = cls || ""; this.textContent = text == null ? "" : String(text);
    this.children = []; this.on = {}; this.value = ""; this.type = ""; this.disabled = false; }
  append(...k) { for (const c of k) this.children.push(c); } addEventListener(ev, f) { this.on[ev] = f; } focus() {} remove() { this.gone = true; }
  querySelector() { return null; } }
const el = (t, c, x) => new E(t, c, x);
const btn = (label, cls, fn) => { const b = el("button", cls, label); b.addEventListener("click", fn); return b; };
const all = (e) => [e, ...(e.children || []).flatMap(all)];
const sent = [];
const act = async (path, body, okText) => { sent.push({ path, body }); };
""" + fn.group(0) + r"""
(async () => {
  const card = el("article");
  keyEditor({ id: "c1/../x" }, card, act);
  const nodes = all(card), inp = nodes.find((n) => n.tag === "input"), go = nodes.find((n) => n.tag === "button" && /replace/i.test(n.textContent));
  await go.on.click(); const emptySent = sent.length;
  inp.value = "made-up-key-0123"; await go.on.click();
  console.log(JSON.stringify({ type: inp.type, auto: inp.autocomplete, spell: inp.spellcheck, emptySent, sent, after: inp.value }));
})();
"""
    r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        out = None
        ok("keyEditor() runs", False, r.stdout + r.stderr)
    if out:
        ok("the key is typed into a password field", out["type"] == "password", out["type"])
        ok("…that the browser does not offer to save or spell-check", out["auto"] == "new-password" and out["spell"] is False, out)
        ok("an empty field sends nothing", out["emptySent"] == 0, out["emptySent"])
        ok("Test and replace sends the key, the id encoded", out["sent"] == [{"path": "/api/connectors/c1%2F..%2Fx/key", "body": {"key": "made-up-key-0123"}}], out["sent"])
        ok("…and the field is emptied", out["after"] == "", out["after"])

print("\n2. The card")
ok('"New key" opens keyEditor()', re.search(r'btn\("New key", "", \(\) => keyEditor\(', src) is not None)

print("\n3. Gate: no secret asked in a plain text field")
asks = []
for f in sorted(glob.glob(os.path.join(PF, "static", "js", "*.js"))):
    name = os.path.basename(f)
    for m in re.finditer(r"LGConfirmList\.name\(([^)]*)\)", open(pick(name), encoding="utf-8").read()):
        if re.search(r"\b(key|keys|password|token|secret)\b", m.group(1), re.I):
            asks.append(f"{name}: name({m.group(1)[:50]})")
ok("no static/js file asks for a key, password, token or secret with LGConfirmList.name()", not asks, asks)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
if no_node and not fails:                       # parts 2 and 3 passed; part 1 was not run: counted, never a pass
    print("SKIPPED: part 1 (keyEditor() under node): node is not installed here")
    sys.exit(77)
sys.exit(1 if fails else 0)
