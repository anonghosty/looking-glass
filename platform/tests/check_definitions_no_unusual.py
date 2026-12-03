#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Definitions page (researchers) shows no unusual activity: that is for analysts and administrators, on the
Unusual activity page (unusual.js). Read from the files (the held copies when there are some):

1. No script the Definitions page loads (templates/definitions.html and the templates it includes) asks for
   /api/unusual, and intel.js draws no "Unusual activity" kind in "Looking Glass asks".
2. Gate: the only static/js file that asks for /api/unusual is unusual.js, and no template that loads unusual.js is
   one the Definitions page is made of.
3. The tour and the glossary no longer say researchers see unusual activity.
Run: .venv/bin/python tests/check_definitions_no_unusual.py"""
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
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info and not cond else ""), flush=True)


held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name, sub: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                          else os.path.join(PF, sub, name))
read = lambda name, sub: open(pick(name, sub), encoding="utf-8").read()


def page(name, seen=None):
    """A template and every template it includes or extends, as one text."""
    seen = seen if seen is not None else set()
    if name in seen or not os.path.isfile(os.path.join(PF, "templates", name)):
        return ""
    seen.add(name)
    t = read(name, "templates")
    return t + "".join(page(n, seen) for n in re.findall(r"""{%\s*(?:include|extends|import|from)\s+["']([^"']+)["']""", t))


print("1. The Definitions page")
defs = page("definitions.html")
scripts = sorted(set(re.findall(r"filename=['\"]js/([\w.-]+\.js)['\"]", defs)))
ok("the Definitions page's scripts are found", len(scripts) > 3 and "intel.js" in scripts, scripts)
asks = [s for s in scripts if os.path.isfile(pick(s, "static/js")) and "/api/unusual" in read(s, "static/js")]
ok(f"none of its {len(scripts)} scripts asks for /api/unusual", not asks, asks)
intel = read("intel.js", "static/js")
ok('intel.js has no "Unusual activity" kind in Looking Glass asks', '"Unusual activity"' not in intel and "unusualItem" not in intel)

print("\n2. Gate")
users = sorted(os.path.basename(f) for f in glob.glob(os.path.join(PF, "static", "js", "*.js"))
               if "/api/unusual" in read(os.path.basename(f), "static/js"))
ok("only unusual.js asks for /api/unusual", users == ["unusual.js"], users)
ok("the Definitions page does not load unusual.js", "unusual.js" not in scripts)

print("\n3. Tour and glossary")
tour, gl = read("tour.js", "static/js"), read("glossary.js", "static/js")
ok("the tour's Looking Glass asks step does not promise unusual activity",
   not re.search(r"#cardLeads\"[^\n]*unusual activity", tour, re.I))
ok("the glossary does not say researchers see it in Looking Glass asks", "researchers in Looking Glass asks" not in gl)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
