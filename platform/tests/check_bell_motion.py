#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The bell moves calmly (n20; the user: "shouldnt they animate deliberate ... enterprise professional"; the architect's
M1-M10 and B-1-B-6). Static checks of the stylesheets and the bell's script; the behaviour in a browser (rapid open /
close / refresh leaves no class and no height behind) is tests/check_bell_motion_browser.py.

T  one set of motion tokens in app.css :root, used by the bell, the dropdowns and the header menu;
M6 every rule that animates or transitions has a prefers-reduced-motion rule and a Lite rule for the same selector
   (parsed, not a word search); under reduced motion nothing moves (no transform);
M1 the bell's motion is opacity and transform only, apart from the panel's height;
M3 the n18b notes (.lg-notif-warn) never animate or wait;
M4 a highlight only for ids not in the previous answer, in memory only, shown once; its colours leave the text's
   background as it is (contrast unchanged);
M5 the stagger is CSS (nth-of-type delays), capped at 8; no per-item timer or style from the script;
M9 / B-1 no innerHTML, no style attribute, no cssText, no "infinite"; the only style writes are top, right, height;
B-2 the height is cleared on transitionend, by a timer, on close and on a new answer; B-4 none under reduced motion;
M10 "Checking…" reuses loader.js's searching logo (class lg-loading), no second copy of it.
Run: .venv/bin/python tests/check_bell_motion.py"""
import os
import re
import sys

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def read(rel):
    return open(os.path.join(PLAT, rel), encoding="utf-8").read()


def nocomments(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def blocks(css):
    """[(media or None, [selectors], body)] for plain rules and rules one level inside @media; @keyframes left out."""
    out, i, n = [], 0, len(css)
    while i < n:
        j = css.find("{", i)
        if j < 0:
            break
        head = css[i:j].strip()
        if head.startswith("@media") or head.startswith("@supports"):
            depth, k = 1, j + 1
            while k < n and depth:
                depth += {"{": 1, "}": -1}.get(css[k], 0)
                k += 1
            for _m, sels, body in blocks(css[j + 1:k - 1]):
                out.append((head, sels, body))
            i = k
            continue
        k = css.find("}", j)
        if head.startswith("@keyframes"):
            depth, k = 1, j + 1
            while k < n and depth:
                depth += {"{": 1, "}": -1}.get(css[k], 0)
                k += 1
            i = k
            continue
        out.append((None, [s.strip() for s in head.split(",") if s.strip()], css[j + 1:k]))
        i = k + 1
    return out


def keyframes(css):
    return {m.group(1): m.group(2) for m in re.finditer(r"@keyframes\s+([\w-]+)\s*\{((?:[^{}]*\{[^{}]*\})*[^{}]*)\}", css)}


def moves(body):
    return bool(re.search(r"(?<![-\w])(animation|transition)\s*:(?!\s*none\b)", body))


app, notif = nocomments(read("static/css/app.css")), nocomments(read("static/css/notifications.css"))
js = read("static/js/notifications.js")

print("T  the shared motion tokens")
root = re.search(r":root\s*\{([^}]*)\}", app)
toks = dict(re.findall(r"(--(?:motion|ease)-[\w-]+)\s*:\s*([^;]+);", root.group(1) if root else ""))
ok("the tokens carry no \"lg-\" name (the sign-in pages inline app.css and show no such name: check_signin_inline)",
   not re.search(r"--lg-", app + notif))
ok("app.css :root defines --motion-in, --motion-out, --ease-out, --ease-in",
   set(toks) >= {"--motion-in", "--motion-out", "--ease-out", "--ease-in"}, toks)
ms = {k: int(v.strip().rstrip("ms")) for k, v in toks.items() if k.startswith("--motion") and v.strip().endswith("ms")}
ok("…calm durations: opening 150-200 ms, closing quicker", 150 <= ms.get("--motion-in", 0) <= 200
   and 0 < ms.get("--motion-out", 0) < ms.get("--motion-in", 0), ms)


# suitefix2 (B2, 2026-12-10): the logo's sway reads a custom property a served script sets from the clock
# (arrive-fade.js, LGLogo.phase); a rename on one side only (the "lg-" rule above) leaves the stylesheet reading a
# property nothing sets: the sway then starts at 0 s on every page and the hand-over between pages jumps
def unset_reads(css, scripts):
    """(the custom properties the logo sway's rules (.lg-logo-wrap) read with var(--x) that neither a served script sets
    (setProperty("--x")) nor a stylesheet defines (--x: ...), every one they read)."""
    reads = {v for _m, sels, body in blocks(css) if any(".lg-logo-wrap" in s for s in sels)
             for v in re.findall(r"var\(\s*(--[\w-]+)", body)}
    made = set(re.findall(r"setProperty\(\s*[\"'`](--[\w-]+)", scripts)) | set(re.findall(r"(--[\w-]+)\s*:", css))
    return sorted(reads - made), sorted(reads)


JS_ALL = "\n".join(read(os.path.join("static", "js", f)) for f in sorted(os.listdir(os.path.join(PLAT, "static", "js")))
                   if f.endswith(".js"))
_miss, _reads = unset_reads(app, JS_ALL)
ok(f"every custom property the logo sway reads is set by a served script or defined in a stylesheet ({', '.join(_reads)})",
   bool(_reads) and not _miss, _miss)
_pm, _pr = unset_reads(".lg-transition.on .lg-logo-wrap { animation: lgl-bob 2.4s ease-in-out var(--logo-phase, 0s) infinite; }",
                       'w.style.setProperty("--lg-phase", `-${Date.now() % 2400}ms`);')
ok("…planted: the stylesheet reading --logo-phase while the script sets --lg-phase (one side renamed) is caught",
   _pm == ["--logo-phase"], (_pm, _pr))


def anim_of(css, sel):
    return next((b for m, s, b in blocks(css) if m is None and sel in s and moves(b)), "")


for sel, tok in ((".lgs-pop", "--motion-in"), (".nav-menu[open] .nav-menu-list", "--motion-in")):
    b = anim_of(app, sel)
    ok(f"{sel} moves on the shared tokens ({tok}: every menu and dropdown opens with the bell's timing, the user's uniform rule; a pop-up has its own pair: check_popups.py)",
       f"var({tok})" in b and "var(--ease-out)" in b, b)
ok("the bell's panel opens on --motion-in and closes on --motion-out",
   "var(--motion-in" in anim_of(notif, ".lg-notif-panel.opening") and "var(--motion-out" in anim_of(notif, ".lg-notif-panel.closing"))

print("\nM6 every moving rule has a reduced-motion rule and a Lite rule for the same selector")
for name, css in (("notifications.css", notif), ("app.css (the rules n20 moved)", app)):
    bl = blocks(css)
    reduced = {s for m, ss, _b in bl if m and "prefers-reduced-motion" in m for s in ss}
    lite = {s for m, ss, b in bl for s in ss if s.startswith(".lite ") or s.startswith("html.lite ")}
    lite_star = ".lite *" in lite
    wanted = [s for m, ss, b in bl if m is None and moves(b) for s in ss]
    if name.startswith("app"):
        wanted = [s for s in wanted if s in (".lgs-pop", ".nav-menu[open] .nav-menu-list", ".lgs-pop.lgs-closing",
                                             ".nav-menu::details-content")]
        ok("app.css: the closing rules are there to check (n20c: .lgs-pop.lgs-closing, .nav-menu::details-content)",
           {".lgs-pop.lgs-closing", ".nav-menu::details-content"} <= set(wanted), wanted)
    for s in wanted:
        lite_ok = (".lite " + s) in lite or ("html.lite " + s) in lite or (lite_star and "transition" in anim_of(css, s) and "animation" not in anim_of(css, s))
        ok(f"{name}: {s}: reduced motion rule and Lite rule", s in reduced and lite_ok, (s in reduced, lite_ok))
red_bodies = " ".join(b for m, ss, b in blocks(notif) if m and "prefers-reduced-motion" in m)
kf = keyframes(notif)
used = set(re.findall(r"animation\s*:\s*([\w-]+)", red_bodies)) - {"none"}
ok("under reduced motion the bell has no transform, and its animations are opacity only",
   "transform" not in red_bodies and used and all("transform" not in kf.get(k, "transform") for k in used), (used, red_bodies[:300]))
ok("…and no stagger, no highlight, no badge settle, no height change (none / display none)",
   all(re.search(re.escape(s) + r"[^{]*\{[^}]*(animation:\s*none|display:\s*none|transition:\s*none)", notif) for s in
       (".lg-notif-list.arrive > .lg-notif", ".lg-notif.is-new", ".lg-bell-n.lgn-bump", ".lg-notif-panel.sizing", ".lg-notif-list > .lgn-ghost")))

print("\nM1 opacity and transform only (the panel's height apart)")
bad = {k: v for k, v in kf.items() if re.search(r"(?<![-\w])(top|left|right|bottom|width|height|margin|padding)\s*:", v)}
ok("no keyframe in notifications.css moves layout (top/left/width/height/margin/padding)", not bad, bad)
trans = [b for m, s, b in blocks(notif) if re.search(r"(?<![-\w])transition\s*:(?!\s*none\b)", b)]
ok("the one transition is the panel's height (option B)", len(trans) == 1 and re.search(r"transition:\s*height\b", trans[0]), trans)

print("\nM3 the n18b notes never animate or wait")
ok("no rule animates .lg-notif-warn", not any("lg-notif-warn" in s and (moves(b) or "animation-delay" in b)
                                              for m, ss, b in blocks(notif) for s in ss))

print("\nM4 the highlight: new ids only, in memory, once; text background unchanged")
ok("ids not in the previous answer only (prevIds), kept in memory (no storage)",
   "if (prevIds) for (const id of ids) if (!prevIds.has(id)) fresh.add(id);" in js
   and not re.search(r"localStorage|sessionStorage|indexedDB|document\.cookie", js))
ok("…shown once: cleared after an open panel showed them", "if (isOpen()) fresh.clear();" in js)
ok("the highlight changes no background or text colour (contrast as without it)",
   "lgn-new" in kf and not re.search(r"(background|(?<![-\w])color)\s*:", kf["lgn-new"]), kf.get("lgn-new"))
ok("the minute refresh never replays the arrival: the arrive class only after \"Checking…\" (the loading line was shown)",
   'if (motion && before && data) {' in js and 'list.classList.add("arrive")' in js)

print("\nM5 the stagger is CSS, capped at 8")
delays = re.findall(r"\.lg-notif-list\.arrive > \.lg-notif:nth-of-type\(([^)]*)\)\s*\{\s*animation-delay:\s*(\d+)ms", notif)
ok("nth-of-type delays 2..7 and n+8 (the rest wait with the 8th), at most 210 ms",
   [d[0] for d in delays] == ["2", "3", "4", "5", "6", "7", "n+8"] and max(int(d[1]) for d in delays) <= 210, delays)
loop = js[js.find("for (const n of items) {"):js.find("if (isOpen()) fresh.clear();")]
ok("no timer and no style per item in the script", loop and "setTimeout" not in loop and ".style" not in loop)

print("\nM9 / B-1 nothing unsafe; the only style writes are top, right and height")
ok('no innerHTML, outerHTML, insertAdjacentHTML, DOMParser, setAttribute("style"), cssText in the bell',
   not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|DOMParser|setAttribute\(\s*[\"']style|cssText", js))
ok('no "infinite" animation in notifications.css', "infinite" not in notif)
writes = set(re.findall(r"\.style\.(\w+)\s*=", js))
ok("style writes in notifications.js: top, right, height only", writes == {"top", "right", "height"}, writes)
ok("no style[...] or setProperty", not re.search(r"\.style\[|\.setProperty\(", js))
ok("no new request: one /api/notifications read and the clear, as before",
   sorted(re.findall(r'fetch\("([^"]+)"', js)) == ["/api/notifications", "/api/notifications/clear"], re.findall(r'fetch\("([^"]+)"', js))

print("\nB-2 / B-4 the height always back to auto; none under reduced motion")
ok("clearSize puts the height back to empty and drops the class", 'panel.classList.remove("sizing"); panel.style.height = "";' in js)
ok("…on transitionend of the height", 'e.propertyName === "height") clearSize();' in js)
ok("…by a timer whichever comes first", "sizeTimer = setTimeout(clearSize, 400);" in js)
cl = js[js.find("function close()"):js.find("function finishClose()")]
fc = js[js.find("function finishClose()"):]
ok("…on close and when the close finishes", "clearSize();" in cl and "clearSize();" in fc[:fc.find("}\n")] if fc else False)
fi = js[js.find("function fill(resize)"):js.find("panel.replaceChildren();")]
ok("…when a new answer comes mid-animation (fill reads the height, then clears it, before writing anything)",
   "const h0 = motion ? panel.getBoundingClientRect().height : 0;" in fi and fi.find("const h0") < fi.find("clearSize();"))
ok("…and no answer closes the panel by taking the bell away, Peace of mind's included", "b.remove()" not in js and ".peace" not in js)
ok("B-4: no height and no motion class under reduced motion or Lite (calm())",
   "const motion = !!resize && isOpen() && !calm();" in js and "if (calm()) { panel.hidden = true; return; }" in js
   and 'document.documentElement.classList.contains("lite")' in js and "prefers-reduced-motion: reduce" in js)

print("\nM2 closed in meaning at once; reopening cleans up")
ok("closing: aria-expanded false and inert at once, pointer-events none while it fades",
   'b.setAttribute("aria-expanded", "false")' in cl and "panel.inert = true;" in cl
   and re.search(r"\.lg-notif-panel\.closing\s*\{[^}]*pointer-events:\s*none", notif))
op = js[js.find("function open(b)"):js.find("function close()")]
ok("reopening while closing: the close timer cancelled, the class and inert removed",
   'clearTimeout(closeTimer); closeTimer = 0; panel.classList.remove("closing"); panel.inert = false;' in op)
ok("toggling and refills look at the panel as it means (isOpen), not at its fading frame",
   "isOpen() && openFor === b ? close() : open(b)" in js and "if (isOpen()) fill(true);" in js)

print("\nn20c the dropdowns and the header menu close with the same timing, never left half-shown")
sel = read("static/js/lg-select.js")
lc = sel[sel.find("function close(focusBack)"):sel.find("function choose(")]
fo = sel[sel.find("function fadeOut(pop)"):sel.find("function close(focusBack)")]
ok("a dropdown is closed in meaning first (open cleared, aria-expanded false, focus back), then fades out",
   lc.find("open = null;") < lc.find('setAttribute("aria-expanded", "false")') < lc.find("fadeOut(pop);") and "fadeOut(pop);" in lc)
ok("…while it fades: inert, no pointer events; always removed (animationend and a timer)",
   "pop.inert = true;" in fo and 'pop.addEventListener("animationend", gone, { once: true });' in fo
   and "setTimeout(gone, 200);" in fo and re.search(r"\.lgs-pop\.lgs-closing\s*\{[^}]*pointer-events:\s*none", app))
ok("…reduced motion or Lite: removed at once", "if (calm()) { pop.remove(); return; }" in fo
   and 'document.documentElement.classList.contains("lite")' in sel and "prefers-reduced-motion: reduce" in sel)
ok("the only place a dropdown list is removed is fadeOut", sel.count("remove()") == fo.count("remove()") == 2,
   (sel.count("remove()"), fo.count("remove()")))
ok("lg-select.js: no innerHTML or style attribute, no new style write (minWidth, left, top as before; maxHeight above a touch keyboard)",
   not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|setAttribute\(\s*[\"']style|cssText", sel)
   and set(re.findall(r"\.style\.(\w+)\s*=", sel)) == {"minWidth", "maxHeight", "left", "top"}, set(re.findall(r"\.style\.(\w+)\s*=", sel)))
dc = next((b for m, s, b in blocks(app) if m is None and ".nav-menu::details-content" in s), "")
ok("the header menu: CSS only, its open state changes at once (no script holds it open), content fades on --motion-out",
   "var(--motion-out)" in dc and "allow-discrete" in dc and "content-visibility" in dc
   and "m.open = false;" in read("static/js/header-tips.js"))

print("\nM10 the app's own loading logo")
ok('"Checking…" carries lg-loading (loader.js draws the searching logo), no logo markup in the bell',
   'el("p", "lg-notif-empty lg-loading", "Checking for notifications…")' in js and "lgl-" not in js)

print(f"\n{checks - len(fails)}/{checks} bell motion checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
