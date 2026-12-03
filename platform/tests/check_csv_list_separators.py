#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""CSV cells stay text in a spreadsheet whatever its list separator ("," ";" or tab).

1. csvsafe.cell: a cell, or any part of it after a , ; or tab (after any spaces), that starts with = + - @ (or a
   full-width form, CR, LF) gets an apostrophe in front of it; numbers, the "-" placeholder and plain text are kept.
2. csvsafe.writer quotes every field (csv.QUOTE_ALL) by default, and what it writes reads back as the safe cells;
   gate: no server code but insider.py (text written only to compare with a spreadsheet's copy) asks for less.
3. The browser downloads (static/js/app.js and services.js, the held copy when there is one): their cell function
   q() is run under node on the same values and gives the same cells as csvsafe (quoted).
4. Gate: every static/js file that builds a text/csv file has that same q(), with the part rule.

Without node the check skips (77); with LG_NO_SKIP=1 it fails instead. Run: .venv/bin/python tests/check_csv_list_separators.py"""
import csv
import glob
import io
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
sys.path.insert(0, PF)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


import csvsafe  # noqa: E402

held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                     else os.path.join(PF, "static", "js", name))

SPLIT = ["a;=1+1", "Vendor;=HYPERLINK(\"http://example.invalid\")", "x,+cmd", "x, -cmd|' /C calc'!A0", "a\t@SUM(1)",
         "ok;  =1", "a;＝1", "a,b;c\t=d", "one;two;=three"]
SAFE_SPLIT = ["a;'=1+1", "Vendor;'=HYPERLINK(\"http://example.invalid\")", "x,'+cmd", "x, '-cmd|' /C calc'!A0", "a\t'@SUM(1)",
              "ok;  '=1", "a;'＝1", "a,b;c\t'=d", "one;two;'=three"]
FIRST = ['=HYPERLINK("http://example.invalid","x")', "+cmd", "@SUM(1+1)", "-x", " =1"]
HARMLESS = ["", "-", "--", "MikroTik", "RouterOS 6.49", "a=b", "x+1", "-3", "+1.5", "12%", "1,234", "-0.5", "1;-2",
            "203.0.113.7", "CVE-2024-1234", "a, b; c", "12,5", "Windows; -", "-3,5"]

print("1. csvsafe.cell")
for v, want in zip(SPLIT, SAFE_SPLIT):
    ok(f"a part after a separator is made text: {v!r} -> {want!r}", csvsafe.cell(v) == want, csvsafe.cell(v))
for v in FIRST:
    ok(f"a cell starting with a trigger gets the apostrophe: {v!r}", csvsafe.cell(v) == "'" + v, csvsafe.cell(v))
for v in HARMLESS:
    ok(f"harmless {v!r} is left as it is", csvsafe.cell(v) == v, csvsafe.cell(v))
ok("made safe twice is the same as once", all(csvsafe.cell(csvsafe.cell(v)) == csvsafe.cell(v) for v in SPLIT + FIRST + HARMLESS))
ok("non-text values pass through", all(csvsafe.cell(v) is v for v in (None, 0, -5, 3.25, True)))

print("\n2. csvsafe.writer")
buf = io.StringIO()
w = csvsafe.writer(buf)
w.writerow(SPLIT + HARMLESS + [7, -2])
w.writerows([FIRST])
text = buf.getvalue()
lines = text.splitlines()
ok("every field is quoted (QUOTE_ALL)", all(f.startswith('"') and f.endswith('"') for f in re.findall(r'"(?:[^"]|"")*"|[^,]+', lines[0])), lines[0][:200])
back = list(csv.reader(io.StringIO(text, newline="")))
ok("what is written reads back as the safe cells", back[0] == SAFE_SPLIT + HARMLESS + ["7", "-2"] and back[1] == ["'" + v for v in FIRST], back[0][:5])
ok("quoting every field is the default", csvsafe.writer(io.StringIO())._w.dialect.quoting == csv.QUOTE_ALL)
# gate: only insider.py's fingerprint text may ask for less quoting; every other caller writes files handed out
less = []
for root, dirs, files in os.walk(PF):
    dirs[:] = [d for d in dirs if d not in (".venv", ".venvs", "tests", "security_testing", "tools", "__pycache__", "data", ".git", "backups", "node_modules")]
    for fname in files:
        if fname.endswith(".py") and fname not in ("csvsafe.py", "insider.py"):
            t = open(os.path.join(root, fname), encoding="utf-8", errors="replace").read()
            if re.search(r"csvsafe\.writer\([^)]*quoting\s*=", t) or re.search(r"_csv\.writer\([^)]*quoting\s*=", t):
                less.append(os.path.relpath(os.path.join(root, fname), PF))
ok("no CSV handed out turns quoting off (only insider.py's fingerprint text may)", not less, less)

print("\n3. The browser downloads run under node")
node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
Q = re.compile(r"^ *const q = \(s\) => \{.*\};$", re.M)
SRC = {n: open(pick(n), encoding="utf-8").read() for n in ("app.js", "services.js")}
if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
    else:
        print("SKIPPED: node is not installed here (CI runs this check)")
        sys.exit(77)
else:
    values = SPLIT + FIRST + HARMLESS
    want = ['"' + str(csvsafe.cell(v)).replace('"', '""') + '"' for v in values]
    for name, src in SRC.items():
        m = Q.search(src)
        ok(f"{name}: the CSV cell function q() is found", bool(m))
        if not m:
            continue
        prog = m.group(0).strip() + "\nconsole.log(JSON.stringify(" + json.dumps(values) + ".map(q)));"
        r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
        try:
            got = json.loads(r.stdout)
        except ValueError:
            ok(f"{name}: q() runs", False, r.stdout + r.stderr)
            continue
        bad = [(v, g, x) for v, g, x in zip(values, got, want) if g != x]
        ok(f"{name}: q() gives exactly csvsafe's cells, quoted ({len(values)} values)", not bad, bad[:3])

print("\n4. Gate: every browser CSV download has the rule")
for f in sorted(glob.glob(os.path.join(PF, "static", "js", "*.js"))):
    name = os.path.basename(f)
    src = open(pick(name), encoding="utf-8").read()
    if "text/csv" not in src:
        continue
    m = Q.search(src)
    ok(f"{name}: builds a CSV file, through q() with the separator rule", bool(m) and "[,;\\t]" in m.group(0), "no q() with the part rule")

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
