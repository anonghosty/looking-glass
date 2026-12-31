#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The signed-in pages work when the browser keeps no copy of them (Cache-Control: no-store): nothing in the pages
needs a kept page or a kept answer. Read from the files (the held copies when there are some):

1. No template or script registers a service worker, uses an application cache (manifest=) or sets its own caching
   with <meta http-equiv>.
2. Back and Forward: the only code for a page the browser restored as it was (pageshow with persisted) is loader.js
   taking the leaving logo down, hiding the copy and loading the page anew; a page opened afresh (what no-store gives) starts through LGLoader.arrive().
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
# the signed-in pages' scripts: every script a signed-in page template loads (the sign-in pages are PUBLIC, below, and
# get their scripts inlined through signin_js(...), signin_assets.py). A script only the sign-in pages use is not a
# signed-in page's: it may undo its own busy state on a restored sign-in page (auth-step.js, row 27e), but only that:
# no fetch, no request, and it is loaded by no signed-in page (suitefix 2026-12-10).
PUBLIC_T = re.compile(r"^(login|register|forgot|reset|enrol|denied|signup|invite|welcome|auth|_)", re.I)
signed_in_js = {j for n, t in TPL.items() if not PUBLIC_T.match(n) for j in re.findall(r"filename=['\"]js/([\w.-]+\.js)['\"]", t)}
signin_js = {x + ".js" for t in TPL.values() for args in re.findall(r"signin_js\(([^)]*)\)", t)
             for x in re.findall(r"['\"]([\w.-]+)['\"]", args)}
SIGNIN_ONLY_RESTORE = {"auth-step.js": "the sign-up Continue button's busy state undone when the sign-up page comes back"}


def restore_is_local(name):
    """auth-step.js's pageshow handler: only undoes its own state (no fetch, no XMLHttpRequest, no location change)."""
    m = re.search(r"addEventListener\(\"pageshow\", \(ev\) => \{(.*?)\n\s*\}, \{ once: true \}\);", JS.get(name, ""), re.S)
    return bool(m) and not re.search(r"fetch\(|XMLHttpRequest|location\.|sendBeacon", m.group(1))


def judge_restored(ps, signed_in, signin):
    """[(script, why)] of the scripts handling a restored page that the rule does not allow."""
    bad = []
    for n in ps:
        if n == "loader.js":
            continue
        if n in SIGNIN_ONLY_RESTORE and n in signin and n not in signed_in and restore_is_local(n):
            continue
        bad.append((n, "loaded by a signed-in page" if n in signed_in else "not a listed sign-in-only script, or its handler does more"))
    return bad


ok("only loader.js handles a restored page of the signed-in pages (a sign-in-only script: its own state only)",
   "loader.js" in ps and not judge_restored(ps, signed_in_js, signin_js), (ps, judge_restored(ps, signed_in_js, signin_js)))
ok("…the rule fails a signed-in page's script that handles a restored page, and an unlisted sign-in script (planted)",
   judge_restored(["loader.js", "auth-step.js"], signed_in_js | {"auth-step.js"}, signin_js) != []
   and judge_restored(["loader.js", "made-up.js"], signed_in_js, signin_js | {"made-up.js"}) != []
   and judge_restored(["loader.js", "app.js"], signed_in_js, signin_js) != [])
ok("…auth-step.js is a sign-in page script (signin_js) and no signed-in page loads it",
   "auth-step.js" in signin_js and "auth-step.js" not in signed_in_js, (sorted(signin_js), "auth-step.js" in signed_in_js))
ld = JS.get("loader.js", "")
m = re.search(r"addEventListener\(\"pageshow\", \(e\) => \{(.*?)\n  \}\);", ld, re.S)
ok("…and only takes the leaving logo down there", bool(m) and "fetch(" not in m.group(1) and "lgTransition" in m.group(1), m.group(1) if m else "")
ok("…then hides the browser's copy and loads the page anew, once, and never shows the copy again", bool(m)
   and re.search(r"classList\.add\(\"lg-asking\"\);.*\n    location\.reload\(\);$", m.group(1), re.S) is not None and m.group(1).count("reload(") == 1
   and not any(re.search(r"remove\([^)]*lg-asking", t) for t in JS.values()), m.group(1) if m else "")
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
