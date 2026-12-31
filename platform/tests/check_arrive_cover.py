#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Page to page with no flicker (n21, the user 2026-12-08: "the loading animation breaks and loads again when the page
is showing ... it has to be smooth enterprise professional"), no database, no browser (the browser check is
tests/check_arrive_cover_browser.py):
1. every page template that loads loader.js has arrive-fade.js in its <head>, before anything is painted (welcome.html
   with data-no-cover: that page is its own animation);
2. arrive-fade.js puts the logo up from the first frame for every load but the sign-in fade (n21e: a reload too), as the DOM's first
   thing in <body>, the mark as text only; a safety that takes it down should loader.js not run
   (while a script of the page is still on its way it stays, with a way out: tests/check_failures_said.py, section 11);
3. loader.js only fades it out: no fade-in on arrival, no minimum time on arrival, gone after ~150 ms at most unless
   the page handed over its first content (r26, LGLoader.holdArrival: ARRIVE_MAX at most, a set of its own, never a
   cover raised; the browser check is tests/check_arrive_holds.py);
   wait() never raises the full-screen logo; busy() only for something the person just did; one logo (LGLogo);
4. app.css: full strength from the first frame, the fade-out on the motion tokens (--motion-out), no new names.
Usage: tests/check_arrive_cover.py"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


S = os.environ.get("LG_HELD_DIR", "")


def src(name, live):
    p = os.path.join(S, name + ".new")
    return open(p if S and os.path.exists(p) else live, encoding="utf-8").read()


fade = src("arrive-fade.js", os.path.join(HERE, "static", "js", "arrive-fade.js"))
ljs = src("loader.js", os.path.join(HERE, "static", "js", "loader.js"))
css = src("app.css", os.path.join(HERE, "static", "css", "app.css"))
wjs = src("welcome.js", os.path.join(HERE, "static", "js", "welcome.js"))
ajs = src("app.js", os.path.join(HERE, "static", "js", "app.js"))

print("1. The pages")
pages = {}
for p in sorted(glob.glob(os.path.join(HERE, "templates", "*.html"))):
    t = src(os.path.basename(p), p)
    if "js/loader.js" in t:
        pages[os.path.basename(p)] = t
ok("the page templates that load loader.js are found", len(pages) >= 19, len(pages))
bad = []
for n, t in pages.items():
    head_end = t.find("</head>")
    i = t.find("js/arrive-fade.js")
    if not (0 <= i < head_end < t.find("<body") and t.count("js/arrive-fade.js") == 1 and i < t.find("js/loader.js")):
        bad.append(n)
ok("…every one has arrive-fade.js once, in <head>, before loader.js", not bad, bad)
nocover = [n for n, t in pages.items() if re.search(r"arrive-fade\.js[^>]*data-no-cover", t)]
ok("…only welcome.html says data-no-cover (the dive is its own animation)", nocover == ["welcome.html"], nocover)
ok("…as an external file, never an inline script", all("<script>" not in t.split("</head>")[0].replace(" ", "") for t in pages.values()))

print("2. arrive-fade.js (before the first paint)")
ok("an arrival (any mark but 'fade') sets html.lg-arriving", 'root.classList.add("lg-arriving")' in fade
   and fade.index('mark === "fade"') < fade.index('root.classList.add("lg-arriving")'))
ok("…the cover goes in as <body>'s first thing the moment <body> exists (a MutationObserver on <html>)",
   "document.body.prepend(o)" in fade and "new MutationObserver" in fade and "observe(root, { childList: true })" in fade)
ok("…from another page: already drawn, still and on (n21e: no motion while the new page boots, no drawing again)",
   'if (mark) { w.classList.remove("drawing"); w.classList.add("drawn"); }' in fade and 'o.classList.add("on")' in fade
   and '"searching"' not in fade)
ok("…every other load too (n21e, the user: \"every page, even on refresh, the loading screen happens\"): no early "
   "return for no mark, the logo drawing itself (the cover's own class), the words \"Loading\"",
   "if (!mark) return;" not in fade and 'textContent = mark || "Loading"' in fade
   and 'lg-logo-wrap drawing' in fade.split("function cover()", 1)[1].split("return o;", 1)[0]
   and fade.index('root.classList.add("lg-arriving")') > fade.index('if (mark === "fade")'))
ok("…the mark goes in as text only", '.textContent = mark' in fade and not re.search(r"innerHTML[^;]*mark", fade))
ok("…a page can opt out (data-no-cover), of both covers (the black one too)", "dataset.noCover" in fade
   and fade.index("dataset.noCover") < fade.index('if (mark === "fade")'))
ok("…it is taken down after SAFETY (10 s, r26) should loader.js not run or fail",
   "const SAFETY = 10000;" in fade and 'classList.remove("lg-arriving")' in fade)
ok("…it stays only while a script of the page is still on its way, with words and a link on it: to the Overview, there to Your account",
   fade.count('document.readyState === "loading"') == 1 and "out?.remove()" in fade and "out.href = to;" in fade
   and 'contains("ov-page") ? ["/account", "Go to Your account"] : ["/", "Go to the Overview"];' in fade)
ok("…both addresses are fixed in the script, nothing is taken from the page's own address", "location" not in fade)
ok("…it only reads the mark (loader.js clears it)", "sessionStorage.setItem" not in fade and "removeItem" not in fade)
ok("…the one logo and cover (LGLogo.svg, LGLogo.cover)", "window.LGLogo = { svg, cover }" in fade)
ok("the sign-in fade in from black is kept", "lg-fadein" in fade and "prefers-reduced-motion" in fade)
BLACK = ("html.lg-fadein body::before { content: \"\"; position: fixed; inset: 0; background: #000; z-index: 2147483000; pointer-events: none; "
         "opacity: 1; transition: opacity .7s ease; animation: lgFadeinSafety .7s ease 6s forwards; }",
         "html.lg-fadein.lg-fadein-go body::before { opacity: 0; }", "@keyframes lgFadeinSafety { to { opacity: 0; } }")
ok("…its black is in app.css (the page policy refuses a <style> made by a script)", all(x in css for x in BLACK) and "createElement(\"style\")" not in fade)


def head(t):
    """The page's <head>, a list of style sheets ({% for name in ("app", …) %}: activity_report.html) written out."""
    return re.sub(r"\{% for name in \(([^)\n]*)\) %\}\n(.*?)\{% endfor %\}", lambda m: "".join(m[2].replace("' ~ name ~ '", n) for n in re.findall(r'"([\w-]+)"', m[1])), t.split("</head>")[0], flags=re.S)


late = [n for n, t in pages.items() if "css/app.css" not in head(t)]
ok("…and every one of these pages has app.css in its <head>: black before the first paint", not late, late)
listed = pages.get("activity_report.html", "")
ok("…a page that lists its style sheets is read through its list: without app.css there it is found", "css/app.css" in head(listed) and "css/app.css" not in head(listed.replace('("app", ', "(")))

print("3. loader.js (it only fades out)")
ok("one logo: loader.js draws no SVG of its own, it takes LGLogo's", "<svg" not in ljs and "window.LGLogo.svg(" in ljs
   and "window.LGLogo.cover()" in ljs)
arr = ljs.split("    arrive() {", 1)[1].split("\n    },", 1)[0]
ok("arrive(): nothing raised when the cover is not up already (the page is painted)",
   'if (!document.documentElement.classList.contains("lg-arriving")) return;' in arr
   and '"still");' in arr and arr.index('contains("lg-arriving")') < arr.index('"still");'))
shw = ljs.split("  function show(label, carryOn) {", 1)[1].split("\n  }\n", 1)[0] if "  function show(label, carryOn) {" in ljs else ""
ok("…the arrival's logo stays still (show(text, \"still\") changes no class); busy() over it starts it searching",
   'if (carryOn === "still") return o;' in shw and 'add("searching")' in shw and shw.index('"still"') < shw.index('add("searching")')
   and 'remove("searching", "drawing", "drawn")' in shw)
go_ = ljs.split("    go(url, label) {", 1)[1].split("\n    },", 1)[0] if "    go(url, label) {" in ljs else ""
aft = ljs.split("  function afterDrawing(o, then) {", 1)[1].split("\n  }\n", 1)[0] if "  function afterDrawing(o, then) {" in ljs else ""
ok("go(): the page being left plays the drawing to its end (the arc's animation finished), then moves on",
   "afterDrawing(show(text), () => { said(); location.href = url; })" in go_ and "setTimeout(() => { location.href" not in go_
   and "a.finished.then(go, go)" in aft and ".lgl-arc" in aft and 'a.playState === "finished"' in aft)
ok("arrive(): no mark is an arrival too (no early return), its words kept",
   "if (!text) return;" not in arr and 'show(text || document.querySelector("#lgTransition .lg-transition-label")' in arr)
rdy_ = ljs.split("    ready() {", 1)[1].split("\n    },", 1)[0]
ok("ready(): a logo drawing itself is seen to its end, then the one fade (a busy() since keeps its logo)",
   'afterDrawing(document.getElementById("lgTransition"), () => { if (arrived == null) hide(true); })' in rdy_)
m = re.search(r"const DRAW_MAX = (\d+);", ljs)
ok("…never longer than DRAW_MAX, which is past the drawing's end in app.css (arc: .6 s delay + .45 s)",
   bool(m) and 1050 < int(m.group(1)) <= 3000 and "setTimeout(go, DRAW_MAX)" in aft
   and ".lg-logo-wrap.drawing .lgl-arc { animation: lgl-draw .45s ease .6s forwards; }" in css, m and m.group(1))
ok("…the page being left stands still while it draws (html.lg-leaving set before the wait; Back from the cache takes it off)",
   go_.find('classList.add("lg-leaving")') != -1 and go_.find('classList.add("lg-leaving")') < go_.find("afterDrawing(")
   and 'classList.remove("lg-arriving", "lg-leaving")' in ljs)
fr = ajs.split("  function frame(ts) {", 1)[1].split("\n  }\n", 1)[0] if "  function frame(ts) {" in ajs else ""
first = [ln.strip() for ln in fr.splitlines() if ln.strip() and not ln.strip().startswith("//")][:1]
ok("app.js frame(): its first statement holds the map and the replay while leaving (keeps asking for frames, does nothing)",
   first == ['if (document.documentElement.classList.contains("lg-leaving")) { lastTs = ts; requestAnimationFrame(frame); return; }'], first)
ok("…and that is the only n21f change in app.js's loop (one lg-leaving in the file)", ajs.count('contains("lg-leaving")') == 1 and ajs.count("lg-leaving") <= 2)
zt = re.search(r"\.lg-transition \{[^}]*z-index: (\d+)", css)
zo = re.search(r"\.lg-tour-offer \{[^}]*z-index: (\d+)", css)
ok("the cover sits above the tour's \"New here?\" (z-index)", bool(zt and zo) and int(zt.group(1)) > int(zo.group(1)),
   (zt and zt.group(1), zo and zo.group(1)))
ok("…Lite and reduced motion: no wait", 'if (!a || calm() || a.playState === "finished") { then(); return; }' in aft)
ok("…gone after ~150 ms at most (ready() at once when the page is ready)", "calm() ? 0 : 150" in arr and "1600" not in arr)
rdy = ljs.split("    ready() {", 1)[1].split("\n    },", 1)[0]
ok("ready(): an arrival fades out at once over --motion-out, no minimum on screen",
   "if (arriving) {" in rdy and "hide(true)" in rdy and rdy.index("if (arriving)") < rdy.index("700"))
wt = ljs.split("    wait(p) {", 1)[1].split("\n    },", 1)[0] if "    wait(p) {" in ljs else ""
ok("wait(): never raises the full-screen logo", wt and "busy(" not in wt and "show(" not in wt and "if (!fading) return p;" in wt)
# r26: the first content of the map and the Executive keeps the arrival's cover (holdArrival), within ARRIVE_MAX
ha = ljs.split("    holdArrival(p, label) {", 1)[1].split("\n    },", 1)[0] if "    holdArrival(p, label) {" in ljs else ""
mx = re.search(r"const ARRIVE_MAX = (\d+);", ljs)
ok("holdArrival(): a no-op once the cover is gone or under Lite / reduced motion, never a cover raised, a set of its own",
   ha.strip().startswith("if (!arriving || calm()) return p;") and "show(" not in ha and "busy(" not in ha
   and "held.add(" in ha and "pending" not in ha and "held" not in wt)
ok("…ARRIVE_MAX between 1 and 10 s, a timer from arrive() that lets go of what is held and calls ready()",
   bool(mx) and 1000 <= int(mx.group(1)) <= 10000 and "held.clear(); window.LGLoader.ready(); }, ARRIVE_MAX)" in arr,
   mx and mx.group(1))
ok("…ready() keeps an arrival's cover only while something is held, or while a declared hold is not taken yet",
   "if (held.size) {" in rdy and rdy.index("if (arriving)") < rdy.index("if (held.size)") and "if (declared && !taken) return;" in rdy)
ok("…the hold is declared in the page's markup and read in arrive(), before any timer (not under Lite / reduced motion)",
   'declared = !calm() && !!document.body?.hasAttribute("data-lg-hold-arrival")' in arr
   and arr.index("data-lg-hold-arrival") < arr.index("calm() ? 0 : 150"))
hold_pages = sorted(n for n, t in pages.items() if "data-lg-hold-arrival" in t)
# a page that declares it and never hands anything over keeps its cover the full ARRIVE_MAX: so each is named here, with the script that does.
# LG Activity (g2 r5, 2026-12-29): the user's rule that the loading screen stays until the first content is in; its Access locks wait for the locks alone (p8w4)
HOLDS = {"activity.html": "activity-shell.js", "index.html": "app.js", "management.html": "management.js"}
idle = [n for n, s in HOLDS.items() if not re.search(r"LGLoader(\?\.|\.)holdArrival(\?\.)?\(", src(s, os.path.join(HERE, "static", "js", s)))]
ok("…each page that declares it hands its first content over", not idle, idle)
ok("…only the map (index.html, in map mode), the Executive (management.html) and LG Activity (activity.html) declare it", hold_pages == sorted(HOLDS)
   and "{% if (page_mode or 'map') == 'map' %} data-lg-hold-arrival{% endif %}" in pages.get("index.html", ""), hold_pages)
ps_ = ljs.split('window.addEventListener("pageshow", (e) => {', 1)[1].split("\n  });", 1)[0] if 'window.addEventListener("pageshow", (e) => {' in ljs else ""
ok("…Back to a kept page lets go of what is held (pageshow, persisted)", "held.clear()" in ps_ and "clearTimeout(arriveMax)" in ps_)
sf = re.search(r"const SAFETY = (\d+);", fade)
ok("arrive-fade.js's safety: whatever loader.js did, SAFETY = ARRIVE_MAX + 2000 (it never cuts a hold short), both named in both files",
   bool(sf and mx) and int(sf.group(1)) == int(mx.group(1)) + 2000 and "}, SAFETY);" in fade
   and 'if (!root.classList.contains("lg-arriving")) return;' in fade and "window.LGLoader" not in fade
   and "ARRIVE_MAX" in fade and "SAFETY" in ljs, (sf and sf.group(1), mx and mx.group(1)))
bz = ljs.split("    busy(label, opts) {", 1)[1].split("\n    },", 1)[0] if "    busy(label, opts) {" in ljs else ""
ok("busy(): only for something the person just did (user activation), or {always: true}",
   "navigator.userActivation" in bz and "isActive" in bz and "opts.always" in bz and bz.index("return;") < bz.index("show("))
hd = ljs.split("  function hide(quick) {", 1)[1].split("\n  }\n", 1)[0] if "  function hide(quick) {" in ljs else ""
ok("hide(true): the quick fade-out, the cover's class cleared", "lg-quick" in hd and "130" in hd and 'remove("lg-arriving")' in hd)
ok("Back to a kept page: nothing left up", ljs.count('classList.remove("lg-arriving"') >= 3)
ok("welcome.js: its slow-dive logo with {always: true}", 'busy("Opening Looking Glass", { always: true })' in wjs)

print("4. app.css")
ok("arriving: full strength from the first frame, no fade-in, the words already in place",
   "html.lg-arriving .lg-transition.on { opacity: 1; animation: none; }" in css
   and "html.lg-arriving .lg-transition-label, html.lg-arriving .lg-transition-sub { animation: none; }" in css)
ok("…the fade-out on the motion token --motion-out", ".lg-transition.leaving.lg-quick { animation: lgt-out var(--motion-out)" in css)
ok("…a cover on its way out takes no clicks (the page answers the first one)", ".lg-transition.leaving { pointer-events: none; }" in css)
ok("…an arrival's drawn logo: no animation on it or inside it (n21e)",
   ".lg-logo-wrap.drawn .lg-logo, .lg-logo-wrap.drawn .lg-logo * { animation: none; }" in css)
ok("…the original drawing kept as it was (rim, handle, arc, records)", all(r in css for r in (
   ".lg-logo-wrap.drawing .lgl-rim { animation: lgl-draw .55s ease forwards; }",
   ".lg-logo-wrap.drawing .lgl-handle { animation: lgl-draw .3s ease .4s forwards; }",
   ".lg-logo-wrap.drawing .lgl-records { animation: lgl-scroll 1.6s linear .5s infinite; }",
   ".lg-logo-wrap .lgl-ring { animation: lgl-ping 1.6s ease-out infinite; }")))
ok("…no --lg- motion names", not re.search(r"--lg-[a-z-]*motion|--lg-motion", css))
# n21g (the user, 2026-12-09: "that animation is the trademark and you broke it"): the Overview's own logo (svg.intro-logo,
# the il-* parts) drew itself under the cover and was finished when the cover lifted
ok("the Overview's logo: its drawing as it was before n21 (rim, handle, glass, source, arc, hit, ring)", all(r in css for r in (
   ".il-rim, .il-handle { stroke-dasharray: 100; stroke-dashoffset: 100; animation: draw .9s ease-out forwards; }",
   ".il-handle { animation-delay: .55s; }",
   ".il-glass, .il-grid { opacity: 0; animation: fade .6s ease-out .3s forwards; }",
   ".il-src { opacity: 0; animation: fade .3s ease-out .7s forwards, blink 2.4s ease-in-out 2s infinite; }",
   ".il-arc { stroke-dasharray: 100; stroke-dashoffset: 100; animation: draw .8s ease-in-out .8s forwards, flowl 1.6s linear 2.2s infinite; }",
   ".il-hit { opacity: 0; transform-origin: 19.4px 11.6px; animation: pop .35s ease-out 1.5s forwards; }",
   ".il-ring { opacity: 0; transform-origin: 19.4px 11.6px; animation: ping 2.4s ease-out 1.6s infinite; }")))
ok("…held at its start while the cover is up (from the first frame, and while the cover is on and not leaving), so it is "
   "seen from empty to complete once the cover fades (n21g)",
   "html.lg-arriving .intro-logo *, :root:has(#lgTransition.on:not(.leaving)) .intro-logo * { animation-play-state: paused; }" in css)
ok("…held, never stopped or skipped: no animation: none on it but reduced motion's",
   not re.search(r"\.intro-logo[^{}]*\{[^}]*animation:\s*none", css) and not re.search(r"\.il-[a-z]+[^{}]*\{[^}]*animation:\s*none", css))
ok("…reduced motion: the finished logo, as before",
   "@media (prefers-reduced-motion: reduce) { .il-rim, .il-handle, .il-arc { stroke-dashoffset: 0; } .il-glass, .il-grid, .il-src, .il-hit { opacity: 1; } }" in css)
ok("…the cover's fade releases it: hide() takes lg-arriving off as it adds leaving",
   'remove("lg-arriving")' in hd and 'classList.add("leaving")' in hd)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
