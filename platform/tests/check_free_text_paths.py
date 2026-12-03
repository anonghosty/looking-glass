#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The rule over the code: every path that serves a report's free text to a masked viewer goes through
privacy.free_text (researchers: the text masked by the rules; every other masked viewer: "hidden"). No module masks
an event's free-text field (user agent, request, URL, referrer, detail, device model, vendor and type, application,
version) with mask_text directly, in a line, a breakdown table or a _breakdown call. No database, no server.
Run: .venv/bin/python tests/check_free_text_paths.py"""
import os
import re
import sys

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


FREE = ("http_agent", "request", "http_url", "http_referer", "detail", "device_model", "device_vendor", "device_type",
        "application", "version")
here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
found, read = [], 0
for fn in sorted(os.listdir(here)):
    if not fn.endswith(".py") or fn in ("privacy.py", "hostmask.py", "masked_fields.py"):
        continue
    text = open(os.path.join(here, fn), encoding="utf-8").read()
    read += 1
    lines = text.split("\n")
    for i, line in enumerate(lines, 1):
        near = line + (lines[i - 2] if i > 1 else "")             # the line and the one before ("if kind in (...):")
        if "mask_text" in line and any(f'"{f}"' in near for f in FREE):
            found.append(f"{fn}:{i}")
    # a _breakdown call or a breakdown table that serves a free-text field through a masker named mt
    for m in re.finditer(r'_breakdown\([^)\n]*"(' + "|".join(FREE) + r')"[^)\n]*\bmt\b', text):
        found.append(f"{fn}:{text[:m.start()].count(chr(10)) + 1}")
    for m in re.finditer(r'"(' + "|".join(FREE) + r')":\s*\([^)]*\bmt\b', text):
        found.append(f"{fn}:{text[:m.start()].count(chr(10)) + 1}")
ok(f"the platform's modules are read ({read})", read > 50, read)
ok("no module serves an event's free-text field through mask_text (privacy.free_text instead)", not found, sorted(set(found)))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
