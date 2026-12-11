#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The "Abnormal issue count" / "Raised issue count" label in the map's host lists is one small pill (QUESTIONS.md 14, "build
them all in this release"): static/js/app.js draws it as <a class="hp-shared"> beside an address (analysts only: the
label comes from hostpat_more.label_of), static/css/app.css styles it once. Files only, no server.

1. app.css has exactly one .hp-shared rule block (plus its :hover and :focus-visible), and it makes a pill: an
   inline-block, a round border radius, a small font, its own colour, no underline.
2. app.js draws the label only where the row has one (h.label), as a link to the Organisational patterns card,
   with words for its tooltip, and never as HTML (no innerHTML).
NEGATIVES (prove the checks can fail): a copy of app.css without the rule, and a copy with the rule twice, must both
fail the "one pill rule" check.
Run from the platform's folder: python3 tests/check_hp_shared_pill.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print(f"  ok   {name}")
    else:
        fails.append(name)
        print(f"  FAIL {name}  {str(detail)[:400]}")


def read(*p):
    return open(os.path.join(HERE, *p), encoding="utf-8").read()


def pill_problems(css):
    """[] when there is exactly one .hp-shared rule and it draws a pill."""
    blocks = re.findall(r"(?m)^\.hp-shared\s*\{([^}]*)\}", css)
    if len(blocks) != 1:
        return [f"{len(blocks)} .hp-shared rules"]
    b = blocks[0]
    want = {"inline-block": r"display:\s*inline-block", "round": r"border-radius:\s*(?:999px|\d{2,}px|50%)",
            "small font": r"font-size:\s*(?:1[01](?:\.\d+)?px|0?\.\d+em|0?\.\d+rem)", "colour": r"(?<![-\w])color:\s*\S",
            "no underline": r"text-decoration:\s*none", "padding": r"padding:\s*\S"}
    return [k for k, rx in want.items() if not re.search(rx, b)]


print("1. One pill rule in app.css")
css = read("static", "css", "app.css")
ok("app.css: exactly one .hp-shared rule, and it draws a pill", not pill_problems(css), pill_problems(css))
ok("…with a hover and a keyboard focus look", ".hp-shared:hover {" in css and ".hp-shared:focus-visible {" in css)
ok("…no other stylesheet styles it", not [f for f in os.listdir(os.path.join(HERE, "static", "css"))
                                         if f.endswith(".css") and f != "app.css" and ".hp-shared" in read("static", "css", f)])

print("2. app.js draws it as a link with words, never as HTML")
js = read("static", "js", "app.js")
line = next((ln for ln in js.splitlines() if '"hp-shared"' in ln), "")
ok("app.js: the label only where the row has one, as a link to the card", 'if (h.label) { const a = el("a", "hp-shared", h.label);' in line
   and 'a.href = "/unusual#cardPat";' in line, line[:200])
ok("…its tooltip in words, the click not opening the row, no innerHTML", "a.title =" in line and "stopPropagation" in line
   and "innerHTML" not in line)


def in_window_problems(src):
    """[] when the pill opens the Abnormal list in the All events window for analysts (lgolink3d, the lead's decision 2)
    and stays a plain link where the analysts' pattern table is not served (researchers unchanged)."""
    ln = next((x for x in src.splitlines() if '"hp-shared"' in x), "")
    m = re.search(r"const openAbnormal = \(\) => \{(.*?)\n    \};", src, re.S)
    body = m.group(1) if m else ""
    want = {"the click opens it and only then keeps the page": "if (openAbnormal()) ev.preventDefault();" in ln,
            "no pattern table (not an analyst): stays a link": "if (!window.LGPatternTable?.list) return false;" in body,
            "the Abnormal tile when it is there": '.i-pat[data-metric="pat_shared"]' in body and "tile.click()" in body,
            "else the same list in this window's drill panel": 'window.LGPatternTable.list(drill, "shared"' in body,
            "never navigates itself": "location" not in body and "window.open" not in body}
    return [k for k, v in want.items() if not v]


print("2b. lgolink3d: for analysts the pill opens the Abnormal list inside the All events window")
ok("app.js: the pill opens the Abnormal list in the window; without the pattern table it stays a link", not in_window_problems(js), in_window_problems(js))
ok("NEGATIVE: the old pill (a link for everyone) fails the check",
   bool(in_window_problems(js.replace("if (openAbnormal()) ev.preventDefault();", ""))))
ok("NEGATIVE: a pill that navigates to the card fails the check",
   bool(in_window_problems(js.replace("tile.click()", 'location.href = "/unusual#cardPat"'))))

print("3. NEGATIVES: the check above can fail")
without = re.sub(r"(?m)^\.hp-shared\s*\{[^}]*\}", "", css)
ok("NEGATIVE: app.css without the rule fails", without != css and bool(pill_problems(without)))
twice = css + "\n.hp-shared { color: red; }\n"
ok("NEGATIVE: app.css with the rule twice fails", bool(pill_problems(twice)))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
