#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The notes window's "Paste a code" box takes every code the notes themselves take (walkthrough 2026-12-11: a pasted
LG-XO-45BE00C7 was cut to 13 characters by the box and refused by its check, while notes.py takes pattern codes).

Static: reads static/js/kb-notes.js and notes.py only (no live data, no server). Planted negatives: codes of the
wrong length or kind are refused by the page's check as by the server's."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{info}]"))
    if not cond:
        fails.append(label)


kn = open(os.path.join(ROOT, "static/js/kb-notes.js"), encoding="utf-8").read()
npy = open(os.path.join(ROOT, "notes.py"), encoding="utf-8").read()

m = re.search(r"const CODE_RX = /(\^.*?\$)/;", kn)
ok("kb-notes.js has one CODE_RX literal", bool(m))
js_rx = re.compile(m.group(1)) if m else re.compile(r"(?!)")
srv = [re.compile(x) for x in re.findall(r'^(?:CODE_RX|PATTERN_RX) = re\.compile\(r"(.*?)"\)', npy, re.M)]
ok("notes.py has CODE_RX and PATTERN_RX", len(srv) == 2, str(len(srv)))
server_takes = lambda c: any(r.match(c) for r in srv)

GOOD = ["LG-C-1A2B3C4D", "LG-X-04CE39F7", "LG-B-CECF3A15", "LG-O-78B69111", "LG-XO-45BE00C7", "LG-AB-1A2B3C4D5E",
        "LG-KP-8C6D353D0B"]
BAD = ["LG-XO-45BE00C", "LG-KP-8C6D353D0", "LG-A-6C847F89", "LG-Q-1A2B3C4D", "LG-C-1A2B3C4G", "LG-O-1A2B3C4D5E",
       "LG-XO-45BE00C7 ", "P-1A2B3C4D5E"]
print("1. every code the notes take is taken by the paste box")
for c in GOOD:
    ok(f"{c}: server takes it, the box takes it", server_takes(c) and bool(js_rx.match(c)), f"server {server_takes(c)}")
print("2. planted wrong codes: refused by both")
for c in BAD:
    ok(f"{c!r}: refused", not js_rx.match(c) and not server_takes(c), f"js {bool(js_rx.match(c))} server {server_takes(c)}")
print("3. the box is long enough for the longest code, and its message names the pattern codes")
ml = re.search(r"inp\.maxLength = (\d+);", kn)
ok("maxLength fits LG-KP-… (16)", bool(ml) and int(ml.group(1)) >= max(len(c) for c in GOOD), ml and ml.group(1))
ok("the refusal names LG-XO and LG-KP", "LG-XO-1A2B3C4D" in kn and "LG-KP-1A2B3C4D5E" in kn)

print(f"{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
