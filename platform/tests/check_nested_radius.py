#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Nested rounded corners (the maintainer's rule via the lead, 2026-12-08). R = the container's corner radius, d = how
far in the element sits (the container's border + padding), own = the element's radius before this rule:
    d <= R/2      R - d                       (concentric)
    d <= R        R/2                         (never below half the container's; never square)
    d <  2R       R/2 blending up to own      (linear in d)
    d >= 2R       own                         (far enough in to keep its own)
The maintainer chose the close pairs only (d <= R, "group A"); the pairs further in keep their radius by decision.
Read from the stylesheets themselves, with no browser:
1. made-up cases with their exact answers: the curve in each zone; the reader follows var(), calc(), max(), the
   border-radius, padding and border shorthands, and comments and @media blocks are left out;
2. every listed pair (found on the pages, measured on the test machine): the inner corner the stylesheet gives equals the
   curve computed from the container's own radius, border and padding;
3. the order the rules depend on: a later rule that sets the nested value comes after the rule it overrides, and
   the map controls' stylesheet loads after the map library's.
Run from the platform's folder: .venv/bin/python tests/check_nested_radius.py"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSS = os.path.join(ROOT, "static", "css")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:500]}]"))
    if not cond:
        fails.append(name)


def rules(text):
    """[(selectors, declarations, position)] for the top-level rules (not inside @media or other @ blocks)."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    out, stack, start = [], [], 0
    for i, ch in enumerate(text):
        if ch == "{":
            stack.append(text[start:i].strip()); start = i + 1
        elif ch == "}":
            pre = stack.pop() if stack else ""
            if not stack and pre and not pre.startswith("@"):
                out.append(([" ".join(s.split()) for s in pre.split(",")], decls(text[start:i]), i))
            start = i + 1
        elif ch == ";" and not stack:
            start = i + 1
    return out


def decls(body):
    d = {}
    for part in body.split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            d[k.strip()] = v.replace("!important", "").strip()
    return d


SHEETS = {}


def sheet(f):
    if f not in SHEETS:
        SHEETS[f] = rules(open(os.path.join(CSS, f), encoding="utf-8").read())
    return SHEETS[f]


def merged(pieces):
    """the declarations of these (file, selector) rules, in order, later ones winning"""
    d = {}
    for f, sel in pieces:
        hits = [r for r in sheet(f) if sel in r[0]]
        if not hits:
            raise KeyError(f"{f}: no rule for {sel}")
        for _s, dd, _p in hits:
            d.update(dd)
    return d


def split_top(v):
    """split a value at spaces outside brackets: 'calc(a - b) 0' -> ['calc(a - b)', '0']"""
    out, depth, cur = [], 0, ""
    for ch in v:
        depth += ch == "("; depth -= ch == ")"
        if ch.isspace() and depth == 0:
            if cur:
                out.append(cur); cur = ""
        else:
            cur += ch
    return out + ([cur] if cur else [])


def px(v, env):
    """a length in px: var() from env (followed), calc() and max()/min() of px values"""
    for _ in range(10):
        v2 = re.sub(r"var\((--[\w-]+)\)", lambda m: env[m.group(1)], v)
        if v2 == v:
            break
        v = v2
    e = v.replace("calc", "").replace("px", "")
    if not re.fullmatch(r"[0-9.+\-*/() ,maxin]*", e) or re.search(r"[a-z]", e.replace("max", "").replace("min", "")):
        raise ValueError(f"not a px length: {v}")
    return float(eval(e, {"__builtins__": {}}, {"max": max, "min": min}))   # noqa: S307 - digits and px maths only


SIDES = {"top-left": ("top", "left"), "top-right": ("top", "right"),
         "bottom-right": ("bottom", "right"), "bottom-left": ("bottom", "left")}


def spread(p):
    """CSS's 1-4 value shorthand to four values, in the shorthand's own order"""
    if len(p) == 1:
        return p * 4
    if len(p) == 2:
        return p * 2
    if len(p) == 3:
        return p + [p[1]]
    return p[:4]


def four(v):
    return dict(zip(("top", "right", "bottom", "left"), spread(split_top(v))))


def radius(d, corner, env):
    long = f"border-{corner}-radius"
    if long in d:
        return px(split_top(d[long])[0], env)
    if "border-radius" not in d:
        return 0.0
    v, depth = d["border-radius"], 0
    for i, ch in enumerate(v):                    # "a / b" (elliptical corners): the horizontal radii, outside calc()
        depth += ch == "("; depth -= ch == ")"
        if ch == "/" and depth == 0:
            v = v[:i]
            break
    p = spread(split_top(v))
    return px(dict(zip(("top-left", "top-right", "bottom-right", "bottom-left"), p))[corner], env)


def border(d, side, env):
    w = 0.0
    for k in ("border", f"border-{side}"):
        if k in d:
            ws = [t for t in split_top(d[k]) if re.fullmatch(r"[0-9.]+(px)?", t)]
            w = px(ws[0], env) if ws else (0.0 if d[k].split()[0] in ("0", "none") else w)
    if "border-width" in d:
        w = px(four(d["border-width"])[side], env)
    if f"border-{side}-width" in d:
        w = px(d[f"border-{side}-width"], env)
    return w


def padding(d, side, env):
    v = px(four(d["padding"])[side], env) if "padding" in d else 0.0
    return px(d[f"padding-{side}"], env) if f"padding-{side}" in d else v


def curve(R, d, own):
    """the inner radius for an element d px in from a corner of radius R, whose own radius is own"""
    if d <= R / 2:
        return R - d
    if d <= R:
        return R / 2
    if d < 2 * R:
        return R / 2 + (own - R / 2) * (d - R) / R
    return own


def rule_for(outer, inner, corner, half_of=None):
    """(outer radius, border, padding, wanted inner, the inner radius the stylesheet gives); own = the first inner
    rule's radius (the element's own, before the nested rule)"""
    od, idd = merged(outer), merged(inner)
    env = {k: v for k, v in od.items() if k.startswith("--")}
    env.update({k: v for k, v in idd.items() if k.startswith("--")})
    r = radius(od, corner, env)
    if half_of:                                   # a pill: CSS draws a radius larger than half its side at half
        r = min(r, px(od[half_of], env) / 2)
    v, h = SIDES[corner]
    bw = max(border(od, v, env), border(od, h, env))
    pad = max(padding(od, v, env), padding(od, h, env))
    own = radius(merged(inner[:1]), corner, env)
    return r, bw, pad, curve(r, bw + pad, own), radius(idd, corner, env)


# 1. made-up cases
ok("curve: d <= R/2 is concentric (16, 6 -> 10)", curve(16, 6, 12) == 10)
ok("curve: d = R/2 meets half (10, 5 -> 5)", curve(10, 5, 9) == 5)
ok("curve: R/2 < d <= R holds half, never square (16, 13 -> 8)", curve(16, 13, 12) == 8)
ok("curve: half even above own (8, 7.5, own 3 -> 4)", curve(8, 7.5, 3) == 4)
ok("curve: R < d < 2R blends (10, 15, own 9 -> 7)", curve(10, 15, 9) == 7)
ok("curve: d >= 2R keeps own (6, 12, own 2 -> 2)", curve(6, 12, 2) == 2)
ok("reader: var() inside calc()", px("calc(var(--a) - 1px - 4px)", {"--a": "10px"}) == 5)
ok("reader: a var() naming a var()", px("var(--b)", {"--b": "var(--a)", "--a": "7px"}) == 7)
ok("reader: max() keeps a square corner square", px("max(0px, calc(var(--a) - 9px))", {"--a": "8px"}) == 0)
try:
    px("calc(1em - 2px)", {}); ok("reader: an em length is refused, not guessed", False)
except ValueError:
    ok("reader: an em length is refused, not guessed", True)
ok("reader: radius shorthand, 4 values", radius({"border-radius": "0 calc(8px - 1px) 7px 0"}, "top-right", {}) == 7)
ok("reader: a division inside calc() is not an elliptical slash", radius({"border-radius": "calc(16px / 2)"}, "top-left", {}) == 8)
ok("reader: an elliptical slash takes the horizontal radius", radius({"border-radius": "6px / 3px"}, "top-left", {}) == 6)
ok("reader: radius shorthand, 2 values",radius({"border-radius": "3px 9px"}, "bottom-left", {}) == 9)
ok("reader: padding shorthand, 4 values", padding({"padding": "0 4px 0 12px"}, "right", {}) == 4)
ok("reader: padding shorthand, 2 values", padding({"padding": "5px 7px"}, "left", {}) == 7)
ok("reader: border shorthand", border({"border": "1px solid var(--x)"}, "top", {}) == 1)
ok("reader: border 0", border({"border": "0"}, "top", {}) == 0)
_r = rules("/* .x { border-radius: 99px } */ .x, .y { border-radius: 4px; } @media (max-width: 9px) { .x { border-radius: 1px; } } .z{a:b}")
ok("reader: comments and @media left out, selector lists split",
   [(s, d.get("border-radius")) for s, d, _p in _r][:1] == [([".x", ".y"], "4px")] and len(_r) == 2, _r)

# 2. the pairs: (name, outer rules, inner rules, corners, pill side)
PAIRS = [
    ("map: display switch (.intro-display .seg)", [("app.css", ".intro-display")], [("app.css", ".intro-display .seg")],
     ["top-right", "bottom-right"], None),
    ("map corner: display switch (.intro-display-corner .seg)",
     [("app.css", ".intro-display"), ("app.css", ".intro-display-corner .intro-display")],
     [("app.css", ".intro-display .seg"), ("app.css", ".intro-display-corner .seg")], ["top-right", "bottom-right"], None),
    ("intro tabs (.intro-tabs [role=tab])", [("app.css", ".intro-tabs")], [("app.css", ".intro-tabs [role=tab]")],
     list(SIDES), None),
    ("management: view switch (.mg-switch button)", [("management.css", ".mg-switch")],
     [("management.css", ".mg-switch button")], list(SIDES), None),
    ("management: filter buttons (.mg-filter-row .lgs-btn)", [("management.css", ".mg-filter-row")],
     [("management.css", "body.mg .lgs-btn"), ("management.css", "body.mg .mg-filter-row .lgs-btn")], list(SIDES), None),
    ("management: legend swatch (.mg-legend i)", [("management.css", ".mg-legend button")],
     [("management.css", ".mg-legend i")], ["top-left", "bottom-left"], None),
    ("findings: tabs (.fd-tabs button)", [("findings.css", ".fd-tabs")], [("findings.css", ".fd-tabs button")],
     list(SIDES), None),
    ("services: host count in its pill (.svc-ip .svc-n)",
     [("settings.css", ".dz-pill"), ("services-kb.css", ".svc-ip")],
     [("services-kb.css", ".svc-n"), ("services-kb.css", ".dz-pill.svc-ip .svc-n")], ["top-right", "bottom-right"],
     "min-height"),
    ("services: KEV mark in its pill (.svc-ip .svc-kev)",
     [("settings.css", ".dz-pill"), ("services-kb.css", ".svc-ip")],
     [("services-kb.css", ".svc-kev"), ("services-kb.css", ".dz-pill.svc-ip .svc-kev")], ["top-left", "bottom-left"],
     "min-height"),
    ("map controls: first button", [("map-ctrl.css", ".mapboxgl-ctrl-group")],
     [("map-ctrl.css", ".mapboxgl-ctrl-group button:first-child")], ["top-left", "top-right"], None),
    ("map controls: last button", [("map-ctrl.css", ".mapboxgl-ctrl-group")],
     [("map-ctrl.css", ".mapboxgl-ctrl-group button:last-child")], ["bottom-left", "bottom-right"], None),
    ("map controls: a lone button", [("map-ctrl.css", ".mapboxgl-ctrl-group")],
     [("map-ctrl.css", ".mapboxgl-ctrl-group button:only-child")], list(SIDES), None),
]
# the pill's min-height comes from settings.css's ".dz-pill, .svc-ip" rule, merged above through ".dz-pill"
print(f"  {'pair':56} {'corner':13} outer border padding -> wanted  given")
for name, outer, inner, corners, half in PAIRS:
    try:
        for c in corners:
            r, bw, pad, want, got = rule_for(outer, inner, c, half)
            print(f"  {name[:56]:56} {c:13} {r:5g} {bw:6g} {pad:7g} -> {want:6g} {got:6g}")
            ok(f"{name} {c}: {got:g}px, the curve at R {r:g}, d {bw + pad:g}", abs(got - want) < 0.01,
               f"wanted {want:g}")
            ok(f"{name} {c}: a close pair (d <= R), the group the maintainer chose", bw + pad <= r)
    except (KeyError, ValueError) as ex:
        ok(f"{name}: read from the stylesheets", False, ex)


# blend, left by decision: 47 measured pairs sit further in than R (R < d < 2R; none at 2R or more), where the curve
# would blend towards the element's own radius. The maintainer chose the close pairs only (the lead, 2026-12-08), so
# these keep their own radius; a few of them, measured on the test machine (R, d), are held to it here.
LEFT = [("the day panel's drill button (.pill-btn)", "app.css", ".pill-btn", 7, 9, 15),
        ("the start page's portal icons (.portal-card .pc-ic)", "overview.css", ".portal-card .pc-ic", 15, 18, 23),
        ("the definitions cards' icons (.dz-icon)", "settings.css", ".dz-icon", 11, 12, 23)]
for name, f, sel, own, R, dd in LEFT:
    try:
        got = radius(merged([(f, sel)]), "top-left", {})
        ok(f"blend, left by decision: {name} keeps {own:g}px (R {R:g}, d {dd:g})", got == own and R < dd < 2 * R, got)
    except (KeyError, ValueError) as ex:
        ok(f"blend, left by decision: {name}: read from the stylesheets", False, ex)

# 3. order
def pos(f, sel):
    return max([p for s, _d, p in sheet(f) if sel in s] or [-1])


ok("order: the map corner's switch rule comes after the main one",
   pos("app.css", ".intro-display-corner .seg") > pos("app.css", ".intro-display .seg"))
ok("order: the pill's count rule comes after .svc-n", pos("services-kb.css", ".dz-pill.svc-ip .svc-n") > pos("services-kb.css", ".svc-n"))
ok("order: the pill's KEV rule comes after .svc-kev",
   pos("services-kb.css", ".dz-pill.svc-ip .svc-kev") > pos("services-kb.css", ".svc-kev"))
ok("order: the lone map button comes after first and last",
   pos("map-ctrl.css", ".mapboxgl-ctrl-group button:only-child") > pos("map-ctrl.css", ".mapboxgl-ctrl-group button:last-child"))
_idx = open(os.path.join(ROOT, "templates", "index.html"), encoding="utf-8").read()
ok("order: map-ctrl.css loads after the map library's stylesheet",
   0 <= _idx.find("mapbox-gl.css") < _idx.find("css/map-ctrl.css"))

print(f"\n{checks - len(fails)}/{checks} passed")
sys.exit(1 if fails else 0)
