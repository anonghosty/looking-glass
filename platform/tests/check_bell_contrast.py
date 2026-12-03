#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The notification bell's count badge is readable (WCAG 2.2 AA): every badge colour pair in
static/css/notifications.css has text contrast of at least 4.5:1 (10.5px bold is small text, 1.4.3), and the badge
stands out from the dark header around it (#0b0b0d, its ring) by at least 3:1 (1.4.11). The site has one (dark) theme:
no rule restyles the badge elsewhere (also checked here). Found 2 Dec 2026 by the page sweep's axe run: #fff on
#e5484d is 3.91:1."""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CSS = os.path.join(HERE, "..", "static", "css")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


def lum(h):
    h = h.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


text = open(os.path.join(CSS, "notifications.css"), encoding="utf-8").read()
rules = re.findall(r"([^{}]*\.lg-bell-n[^{}]*)\{([^}]*)\}", text)
pairs = []
for sel, body in rules:
    bg = re.search(r"background:\s*(#[0-9a-fA-F]{3,6})", body)
    fg = re.search(r"(?<![-\w])color:\s*(#[0-9a-fA-F]{3,6})", body)
    if bg or fg:
        pairs.append((sel.strip(), bg.group(1) if bg else None, fg.group(1) if fg else None))
base = next((p for p in pairs if p[0] == ".lg-bell-n"), None)
ok("the badge's own colours are in notifications.css", base is not None and base[1] and base[2], pairs)
for sel, bg, fg in pairs:
    bg = bg or base[1]
    fg = fg or base[2]
    r = ratio(fg, bg)
    ok(f"{sel}: text {fg} on {bg} is {r:.2f}:1 (at least 4.5:1)", r >= 4.5, f"{r:.2f}")
    e = ratio(bg, "#0b0b0d")
    ok(f"{sel}: the badge {bg} against the header's #0b0b0d is {e:.2f}:1 (at least 3:1)", e >= 3, f"{e:.2f}")
others = [os.path.basename(f) for f in glob.glob(os.path.join(CSS, "*.css"))
          if os.path.basename(f) != "notifications.css"
          and re.search(r"\.lg-bell-n[^{]*\{[^}]*(background|(?<![-\w])color)\s*:", open(f, encoding="utf-8").read())]
ok("no other stylesheet changes the badge's colours (one theme)", not others, others)
ok("no theme switch exists that could restyle it (prefers-color-scheme / data-theme)",
   not any(re.search(r"prefers-color-scheme|data-theme", open(f, encoding="utf-8").read())
           for f in glob.glob(os.path.join(CSS, "*.css"))))
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
