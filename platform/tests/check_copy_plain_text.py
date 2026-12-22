#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What the copy buttons put on the clipboard is plain text (static/js/lg-copy.js and intel.js, the held copies when
there are some), run under node with a stand-in page and clipboard:

1. LGCopy.copy(): control characters (other than tab and line feed) and the marks that change the direction text is
   shown in (U+200E, U+200F, U+061C, U+202A-U+202E, U+2066-U+2069) are removed; CR LF becomes LF; the text
   recorded with the server is exactly the text copied.
2. intel.js copySeg(): "Lines" puts one value per line: a line break inside a value becomes a space ("One line" too).
3. Gate: no static/js file writes to the clipboard itself except lg-copy.js (and enrol.js, a person's own new recovery
   codes made by the server), so every copy goes through the one helper.

Without node parts 1 and 2 skip (77); with LG_NO_SKIP=1 they fail instead. Run: .venv/bin/python tests/check_copy_plain_text.py"""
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
copy_js = open(pick("lg-copy.js"), encoding="utf-8").read()
intel_js = open(pick("intel.js"), encoding="utf-8").read()

node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
STUB = r"""
const written = [], recorded = [];
const mk = () => ({ classList: { add() {} }, setAttribute() {}, append() {}, remove() {}, select() {}, style: {} });
globalThis.document = { documentElement: mk(), body: mk(), title: "Looking Glass · Test", activeElement: null,
  addEventListener() {}, querySelector: () => ({ content: "t" }), getElementById: () => null, createElement: mk, execCommand: () => false };
globalThis.window = globalThis;
Object.defineProperty(globalThis, "navigator", { value: { clipboard: { writeText: async (t) => { written.push(t); } } }, configurable: true });
globalThis.fetch = async (u, o) => { recorded.push(JSON.parse(o.body).text); return { ok: true, json: async () => ({ ok: true }) }; };
"""
if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
    else:
        print("SKIPPED: node is not installed here (CI runs this check)")
        sys.exit(77)
else:
    print("1. LGCopy.copy()")
    MARKS = "\u200e\u200f\u061c\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    text = "203.0.113.7\r\nevil\u202egnp.exe\x00\x1b[31m\x07\x7f\x85" + MARKS + "\tend\nlast"
    want = "203.0.113.7\nevilgnp.exe[31m\tend\nlast"
    prog = STUB + copy_js + r"""
(async () => { const r = await window.LGCopy.copy({ text: %s, kind: "indicators" }); console.log(JSON.stringify({ r, written, recorded })); })();
""" % json.dumps(text)
    r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        out = None
        ok("lg-copy.js runs", False, r.stdout + r.stderr)
    if out:
        ok("the copy is done", out["r"]["ok"] is True, out["r"])
        ok("controls and direction marks are removed, CR LF is LF, tab and LF stay", out["written"] == [want], out["written"])
        ok("the server records exactly the text copied", out["recorded"] == out["written"], out["recorded"])

    print("\n2. intel.js copySeg()")
    seg = re.search(r"^  function copySeg\(.*?^  \}\n", intel_js, re.M | re.S)
    ok("copySeg() is found in intel.js", bool(seg))
    if seg:
        prog = r"""
const copies = [];
class E { constructor(tag, cls, text) { this.tag = tag; this.textContent = text == null ? "" : String(text); this.children = []; this.on = {}; }
  append(...k) { this.children.push(...k); } setAttribute() {} addEventListener(ev, f) { this.on[ev] = f; } }
const el = (t, c, x) => new E(t, c, x), svg = () => new E("svg"), ICON = { copy: "" };
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const copy = (text, what) => copies.push(text);
""" + seg.group(0) + r"""
const s = copySeg(() => ["203.0.113.7", "line one\r\nline two", "a\nb\rc"], "values");
for (const b of s.children.filter((c) => c.tag === "button")) b.on.click();
console.log(JSON.stringify(copies));
"""
        r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
        try:
            out = json.loads(r.stdout)
        except ValueError:
            out = None
            ok("copySeg() runs", False, r.stdout + r.stderr)
        if out:
            ok("Lines: one value per line, a line break inside a value is a space", out[0] == "203.0.113.7\nline one line two\na b c", out)
            ok("One line: no line break at all", len(out) > 1 and "\n" not in out[1] and "\r" not in out[1], out)

print("\n3. Gate: one copy helper")
own = []
for f in sorted(glob.glob(os.path.join(PF, "static", "js", "*.js"))):
    name = os.path.basename(f)
    if name in ("lg-copy.js", "enrol.js"):
        continue
    t = open(pick(name), encoding="utf-8").read()
    if re.search(r"clipboard\.write|execCommand\(\s*[\"']copy", t):
        own.append(name)
ok("every copy goes through LGCopy.copy()", not own, own)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
