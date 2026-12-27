#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Abnormal combination code is LG-AB- and 10 hex (lgolink3d, the user: "thats not LG standard it should be LG-AB").
A whole-tree guard, files only, no server:

1. No code is ever MADE with a bare "A-": no Python or JavaScript file of the platform builds one ("A-" + ..., f"A-{",
   `A-${`), and hostpat_detect.combination_key makes LG-AB-.
2. Every pattern that ACCEPTS a bare A- key on input sits in hostpat_detect.canon_code (the one place an old key is read
   as its LG-AB row) or combos.py's words for a pasted code; every other code pattern names LG-AB-.
3. Every JavaScript test of an Abnormal code knows LG-AB (a test for /^A-/ alone would miss every new code).
NEGATIVES: a planted maker, a planted bare-A- pattern and a planted /^A-/ test are each caught.
Run from the platform's folder: python3 tests/check_ab_code_guard.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


SKIP_DIRS = {"tests", ".venv", "backups", ".venvs", "node_modules", "data", "__pycache__", ".git", "vendor"}
MAKER = re.compile(r"""(?:["']A-["']\s*\+|f["']A-\{|`A-\$\{)""")
BARE_RX = re.compile(r"(?<![\w-])A-\[0-9A-F\]\{10\}")      # a regex source that accepts A- + 10 hex
JS_BARE_TEST = re.compile(r"/\^A-/")
ALLOWED_BARE = {("hostpat_detect.py", "_AB_ANY"), ("combos.py", "re.fullmatch(")}


def files():
    for root, dirs, fs in os.walk(HERE):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".venv")]
        for f in fs:
            if f.endswith((".py", ".js")):
                yield os.path.join(root, f)


def problems(texts):
    """{kind: [file:line]} for a {relative path: text} map."""
    out = {"maker": [], "bare": [], "jstest": []}
    for rel, t in texts.items():
        name = os.path.basename(rel)
        for i, line in enumerate(t.splitlines(), 1):
            code = line.split("#", 1)[0] if rel.endswith(".py") else line.split("//", 1)[0]
            if MAKER.search(code):
                out["maker"].append(f"{rel}:{i}")
            if BARE_RX.search(code) and not any(name == f and k in code for f, k in ALLOWED_BARE):
                out["bare"].append(f"{rel}:{i}")
            if rel.endswith(".js") and JS_BARE_TEST.search(code):
                out["jstest"].append(f"{rel}:{i}")
    return out


TEXTS = {os.path.relpath(p, HERE): open(p, encoding="utf-8", errors="replace").read() for p in files()}
print(f"1-3. The whole tree ({len(TEXTS)} Python and JavaScript files)")
P = problems(TEXTS)
ok("no file makes a code with a bare \"A-\"", not P["maker"], P["maker"])
ok("a bare A- key is accepted only in hostpat_detect.canon_code (and combos.py's words for a pasted code)", not P["bare"], P["bare"])
ok("no JavaScript tests an Abnormal code with /^A-/ alone", not P["jstest"], P["jstest"])
import hostpat_detect as hp  # noqa: E402
k = hp.combination_key(["inf:alpha", "inf:bravo", "rep:scan_telnet"])
ok("combination_key makes LG-AB- and 10 hex", re.fullmatch(r"LG-AB-[0-9A-F]{10}", k) is not None, k)
ok("canon_code: an old A- key is its LG-AB form; LG-AB stays; anything else unchanged",
   hp.canon_code("a-" + k[-10:].lower()) == k and hp.canon_code(k) == k and hp.canon_code("LG-AB-") == "LG-AB-"
   and hp.canon_code("A-" + k[-10:] + "0") == "A-" + k[-10:] + "0")
ok("the uses of canon_code are where a code comes in (routes, notes, the finding panel, the analyst code)",
   all("canon_code(" in TEXTS[f] for f in ("hostpat_intel.py", "hostpat_table.py", "hostpat_more.py", "notes.py", "acodes.py")))

print("NEGATIVES: each guard can fail")
ok("NEGATIVE: a planted maker is caught", problems({"x.py": 'k = "A-" + h[:10]'})["maker"] == ["x.py:1"])
ok("NEGATIVE: a planted maker in JavaScript is caught", problems({"x.js": "const k = `A-${h}`;"})["maker"] == ["x.js:1"])
ok("NEGATIVE: a planted bare-A- pattern is caught", problems({"y.py": 'RX = re.compile(r"^A-[0-9A-F]{10}$")'})["bare"] == ["y.py:1"])
ok("NEGATIVE: a planted /^A-/ test is caught", problems({"z.js": "if (/^A-/.test(c)) x();"})["jstest"] == ["z.js:1"])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
