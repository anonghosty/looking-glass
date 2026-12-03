#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every value the pages put into the path of an API address is encoded (encodeURIComponent), so an id holding
/ ? # or .. always names one thing on the server.

Gate, over every static/js file (the held copy when there is one): in each template literal that starts with /api/,
every ${...} before the first literal "?" is ${encodeURIComponent(...)}. The query part (after "?") is not checked
here: URLSearchParams and encodeURIComponent are used there already.
Also: encodeURIComponent of made-up ids holding "/", "..", "?" and "#" (as the pages call it) gives one path segment.
Run: .venv/bin/python tests/check_api_path_ids.py"""
import glob
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info and not cond else ""), flush=True)


held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                     else os.path.join(PF, "static", "js", name))
TPL = re.compile(r"`(/api/[^`]*)`")
raw, seen = [], 0
names = sorted(os.path.basename(f) for f in glob.glob(os.path.join(PF, "static", "js", "*.js")))
for name in names:
    t = open(pick(name), encoding="utf-8").read()
    for m in TPL.finditer(t):
        path = m.group(1).split("?")[0]
        for x in re.finditer(r"\$\{([^}`]*)\}", path):
            seen += 1
            if not x.group(1).strip().startswith("encodeURIComponent("):
                raw.append(f"{name}:{t.count(chr(10), 0, m.start()) + 1}: {m.group(1)[:80]}")
ok(f"every value in an API path is encoded ({seen} values in {len(names)} files)", seen > 0 and not raw, "; ".join(raw))
for v in ("1/../../admin", "a?b#c", "LG-A-1"):
    enc = urllib.parse.quote(v, safe="-_.!~*'()")      # what encodeURIComponent gives
    ok(f"an id like {v!r} stays one path segment ({enc})", "/" not in enc and "?" not in enc and "#" not in enc)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
