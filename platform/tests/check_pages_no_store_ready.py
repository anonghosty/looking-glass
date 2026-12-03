#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The signed-in pages work when the browser keeps no copy of them (Cache-Control: no-store): nothing in the pages
needs a kept page or a kept answer. Read from the files (the held copies when there are some):

1. No template or script registers a service worker, uses an application cache (manifest=) or sets its own caching
   with <meta http-equiv>.
2. Back and Forward: the only code for a page the browser restored as it was (pageshow with persisted) is loader.js
   taking the leaving logo down; a page opened afresh (what no-store gives) starts through LGLoader.arrive().
3. Every script the templates load exists, and every page template that loads scripts loads loader.js (the page's
   start, the 401 handling and the transitions), except the pages shown before sign-in.
Run: .venv/bin/python tests/check_pages_no_store_ready.py"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info and not cond else ""), flush=True)


held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name, sub: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                          else os.path.join(PF, sub, name))
TPL = {os.path.basename(f): open(pick(os.path.basename(f), "templates"), encoding="utf-8").read()
       for f in glob.glob(os.path.join(PF, "templates", "*.html"))}
JS = {os.path.basename(f): open(pick(os.path.basename(f), "static/js"), encoding="utf-8").read()
      for f in glob.glob(os.path.join(PF, "static", "js", "*.js"))}

print("1. Nothing kept on purpose")
sw = [n for n, t in {**TPL, **JS}.items() if re.search(r"serviceWorker|applicationCache|caches\.open", t)]
ok("no service worker or browser cache storage", not sw, sw)
mf = [n for n, t in TPL.items() if re.search(r"<html[^>]*\smanifest=", t) or re.search(r"<meta[^>]+http-equiv=[\"']?(cache-control|pragma|expires)", t, re.I)]
ok("no application cache and no caching set in a page", not mf, mf)

print("\n2. Back and Forward")
ps = [n for n, t in JS.items() if "persisted" in t]
ok("only loader.js handles a restored page", ps == ["loader.js"], ps)
ld = JS.get("loader.js", "")
m = re.search(r"addEventListener\(\"pageshow\", \(e\) => \{(.*?)\n  \}\);", ld, re.S)
ok("…and only takes the leaving logo down there", bool(m) and "fetch(" not in m.group(1) and "lgTransition" in m.group(1), m.group(1) if m else "")
ok("a page opened afresh starts through LGLoader.arrive()", "window.LGLoader.arrive()" in ld)

print("\n3. Every page's scripts")
missing, noloader = [], []
PUBLIC = re.compile(r"^(login|register|forgot|reset|enrol|denied|signup|invite|welcome|auth|_)", re.I)
for n, t in sorted(TPL.items()):
    js = re.findall(r"filename=['\"]js/([\w.-]+\.js)['\"]", t)
    missing += [f"{n}: {j}" for j in js if j not in JS]
    if js and "<html" in t and not PUBLIC.match(n) and "loader.js" not in js:
        noloader.append(n)
ok("every script a template loads exists", not missing, missing)
ok("every signed-in page that loads scripts loads loader.js", not noloader, noloader)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
