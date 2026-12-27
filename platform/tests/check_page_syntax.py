#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every page script (static/js/*.js and vendor/) is read without a syntax error: a browser runs nothing at all of a
script that has one. No database, no network: node reads each file as a page's <script> does and runs none of it.
(node --check reads a file as a module of its own: it lets a `return` outside a function pass, which a page refuses.)

1. The page scripts, the held copies when there are some (tests/page_harness.py).
2. Planted: a real script cut off, with a bracket too many, and with a `return` or an `import` outside a function are
   each found, and named; one that would throw when run is not, so nothing was run.
3. No script or template looks behind in a pattern, (?<= or (?<!: Safari before 16.4 refuses the whole script.
Run: tests/check_page_syntax.py   (its own #! line: compiled files kept away from the code)"""
import glob
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


READ = r"""
const vm = require("vm"), files = JSON.parse(require("fs").readFileSync(0, "utf8")), bad = {};
for (const [name, text] of Object.entries(files)) {
  try { new vm.Script(text, { filename: name }); } catch (e) { bad[name] = `${String(e.stack).split("\n")[0]}: ${e.message}`; }
}
console.log(JSON.stringify({ read: Object.keys(files).length, bad }));
"""


def broken(files):
    """{name: where and what} of the scripts in {name: text} that have a syntax error."""
    r = subprocess.run([H.NODE, "-e", READ], input=json.dumps(files), capture_output=True, text=True, encoding="utf-8", timeout=120)
    if r.returncode:
        raise RuntimeError(f"node ended with {r.returncode}: {r.stderr[-400:]}")
    out = json.loads(r.stdout)
    if out["read"] != len(files):
        raise RuntimeError(f"node read {out['read']} of {len(files)} scripts")
    return out["bad"]


FOLDER = os.path.join(H.PF, "static", "js")
JS = {n: H.page_src(n) for n in sorted(os.path.relpath(p, FOLDER) for p in glob.glob(os.path.join(FOLDER, "**", "*.js"), recursive=True))}
ok("the page scripts are there to read", len(JS) > 50 and "loader.js" in JS, len(JS))
if H.NODE:
    found = broken(JS)
    ok(f"no page script has a syntax error ({len(JS)} read)", not found, found)
    real = JS["loader.js"]
    PLANTED = {"cut off": real[:real.rindex("}")], "a bracket too many": real + "\n}\n", "return outside a function": real + "\nreturn;\n",
               "import outside a module": 'import a from "./a.js";\n' + real}
    found = broken({**PLANTED, "only throws when run": 'throw new Error("run");\n', "loader.js": real})
    ok("planted: each broken script is found and named; one that only throws when run, and the real one, are not", sorted(found) == sorted(PLANTED), found)
else:
    H.no_node(ok, "node is there to read the page scripts")
    if not H.MAINTAINER and not fails:
        print("SKIPPED: no page script was read (no Node here)")
        sys.exit(77)

FORMS = os.path.join(H.PF, "templates")
PAGES = {}
for n in sorted(os.listdir(FORMS)):
    if n.endswith(".html"):
        with open(os.path.join(FORMS, n), encoding="utf-8") as fh:
            PAGES[n] = fh.read()
behind = [n for n, text in {**JS, **PAGES}.items() if not n.startswith("vendor") and re.search(r"\(\?<[=!]", text)]
ok(f"no pattern looks behind ({len(JS)} scripts, {len(PAGES)} templates)", len(PAGES) > 10 and not behind, behind)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
