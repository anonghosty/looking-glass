#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The bell's motion in a real browser (n20; the architect's M2, M4, M10, B-2, B-4), on a made-up page: no server, no
account, no data. This folder's notifications.js, loader.js, app.css and notifications.css are served by Playwright's
route and /api/notifications answers with made-up items, held until the test lets them through.
- open: visible and aria-expanded at once; the open animation (none under reduced motion);
- "Checking…" carries lg-loading and loader.js's searching logo;
- the answer: the loading line fades where it was, the height animates (option B) and is cleared after; under reduced
  motion no height is ever written;
- a new id is highlighted once; the same answer again rebuilds nothing and restarts nothing;
- rapid open / close / refresh and Escape: hidden, no motion class, no height, not inert;
- closing: closed in meaning at once (aria-expanded, inert, no pointer events), then hidden;
- opening moves nothing else on the page; no script error.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/browser_checks.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python tests/check_bell_motion_browser.py"""
import json
import os
import sys

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    _tools = os.path.expanduser("~/lg-shots")
    _shots = os.path.join(_tools, "venv", "bin", "python")
    if os.path.exists(_shots) and not os.environ.get("LG_BROWSER_REEXEC"):
        import glob
        _env = dict(os.environ, LG_BROWSER_REEXEC="1")
        _libs = glob.glob(os.path.join(_tools, "libs", "usr", "lib", "*-linux-gnu"))
        if _libs:
            _env["LD_LIBRARY_PATH"] = os.pathsep.join(_libs + [p for p in [os.environ.get("LD_LIBRARY_PATH", "")] if p])
        os.execve(_shots, [_shots, "-B", os.path.abspath(__file__)] + sys.argv[1:], _env)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the bell's browser check")
    sys.exit(77)
ORIGIN = "http://bell.test"
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


def src(rel):
    return open(os.path.join(PLAT, rel), "rb").read()


PAGE = b"""<!doctype html><html><head><meta name="csrf-token" content="made-up"><link rel="stylesheet" href="/static/css/app.css">
</head><body><div class="hud-right"><button id="btnSettings" class="demo-btn nav-ic">S</button></div>
<p id="far" style="margin-top:900px">below</p>
<script src="/static/js/loader.js"></script><script src="/static/js/notifications.js"></script></body></html>"""


def item(i):
    return {"id": f"made-up-{i}", "number": str(1000 + i), "case": False, "network": "", "title": f"Finding {i}",
            "status": "open", "status_label": "Open", "by": "Bob", "text": "made up", "updates": 1, "at": 0,
            "when": "today", "waiting": False, "link": "/findings"}


STATE = {"n": 3, "calls": 0, "hold": True}
HELD = []


def answer(r):
    items = [item(i) for i in range(STATE["n"])]
    r.fulfill(status=200, content_type="application/json",
              body=json.dumps({"count": len(items), "waiting": 0, "items": items, "system_ok": True}))


def release():
    STATE["hold"] = False
    while HELD:
        answer(HELD.pop(0))


def run(p, reduced):
    print(f"\n== {'reduced motion' if reduced else 'motion on'}")
    b = p.chromium.launch()
    ctx = b.new_context(reduced_motion="reduce" if reduced else "no-preference", viewport={"width": 1280, "height": 800})
    STATE.update(n=3, calls=0, hold=True)
    HELD.clear()

    def route(r):
        u = r.request.url[len(ORIGIN):]
        if u.startswith("/api/notifications/clear"):
            return r.fulfill(status=200, content_type="application/json", body=json.dumps({"count": 0, "waiting": 0}))
        if u.startswith("/api/notifications"):
            STATE["calls"] += 1
            if STATE["hold"]:
                HELD.append(r)                    # answered later by release(), so the panel shows "Checking…"
                return
            return answer(r)
        if u.startswith("/static/"):
            ct = "text/css" if u.endswith(".css") else "application/javascript"
            try:
                return r.fulfill(status=200, content_type=ct, body=src(u[1:].split("?")[0]))
            except OSError:
                return r.fulfill(status=404, body=b"")
        if u in ("/", "/bell"):
            return r.fulfill(status=200, content_type="text/html", body=PAGE)
        return r.fulfill(status=404, body=b"")

    ctx.route(ORIGIN + "/**", route)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(ORIGIN + "/bell")
    pg.wait_for_selector(".lg-bell")
    # record every height the script writes on the panel, from the start
    pg.evaluate("""() => { window.__h = []; window.__cls = new Set(); new MutationObserver(() => { const p = document.querySelector('.lg-notif-panel');
        if (p && p.style.height) window.__h.push(p.style.height); if (p) for (const c of p.classList) window.__cls.add(c); })
        .observe(document.body, {subtree: true, attributes: true, attributeFilter: ['style', 'class']}); }""")
    pg.click(".lg-bell")
    st = pg.evaluate("""() => { const p = document.querySelector('.lg-notif-panel'), c = p.querySelector('.lg-notif-empty');
        return {hidden: p.hidden, opening: window.__cls.has('opening'), exp: document.querySelector('.lg-bell').getAttribute('aria-expanded'),
                checking: c ? c.className : '', logo: !!(c && c.querySelector('.lg-logo-wrap'))}; }""")
    ok("open: visible at once, aria-expanded true", st["hidden"] is False and st["exp"] == "true", st)
    ok("…the open animation class " + ("absent (reduced motion)" if reduced else "present"), st["opening"] is (not reduced), st)
    pg.wait_for_timeout(150)
    st = pg.evaluate("""() => { const c = document.querySelector('.lg-notif-panel .lg-notif-empty'); return {checking: c ? c.className : '', logo: !!(c && c.querySelector('.lg-logo-wrap'))}; }""")
    ok("\"Checking…\" carries lg-loading and loader.js's searching logo (M10)", "lg-loading" in st["checking"] and st["logo"], st)
    release()
    pg.wait_for_timeout(80)
    seen = pg.evaluate("() => ({cls: [...window.__cls], ghost: !!document.querySelector('.lgn-ghost')})")
    ok("…the answer: " + ("no ghost, no sizing (reduced motion)" if reduced else "the loading line fades where it was, the height animates"),
       (not seen["ghost"] and "sizing" not in seen["cls"]) if reduced else (seen["ghost"] and "sizing" in seen["cls"]), seen)
    pg.wait_for_timeout(600)
    st = pg.evaluate("""() => { const p = document.querySelector('.lg-notif-panel'), l = p.querySelector('.lg-notif-list');
        return {items: l.querySelectorAll('.lg-notif').length, arrive: l.classList.contains('arrive'), h: p.style.height,
                cls: [...p.classList].join(' '), ghost: !!p.querySelector('.lgn-ghost')}; }""")
    ok("the answer arrived: 3 items" + ("" if reduced else ", arrive class (the stagger)"), st["items"] == 3 and st["arrive"] is (not reduced), st)
    ok("…afterwards: height empty, no sizing/opening class, the loading line gone (B-2)",
       st["h"] == "" and st["cls"] == "lg-notif-panel" and not st["ghost"], st)
    hs = pg.evaluate("() => window.__h")
    ok("height written during the change " + ("never (B-4)" if reduced else "(option B), then cleared"),
       (hs == []) if reduced else bool(hs), hs)
    # a new item on a refresh: highlighted once
    STATE["n"] = 4
    pg.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
    pg.wait_for_timeout(300)
    st = pg.evaluate("""() => [...document.querySelectorAll('.lg-notif')].map(a => a.classList.contains('is-new'))""")
    ok("a refresh with one new id: " + ("no highlight (reduced motion)" if reduced else "only that one highlighted (M4)"),
       (st == [False] * 4) if reduced else (st.count(True) == 1 and len(st) == 4), st)
    pg.evaluate("() => { window.__first = document.querySelector('.lg-notif.is-new'); document.dispatchEvent(new Event('visibilitychange')); }")
    pg.wait_for_timeout(300)
    st = pg.evaluate("""() => { const a = window.__first; const an = a ? a.getAnimations() : [];
        return {same: !!a && a.isConnected, t: an.length ? an[0].currentTime : null, others: [...document.querySelectorAll('.lg-notif.is-new')].filter(x => x !== a).length}; }""")
    ok("…the next refresh with the same answer: nothing rebuilt, the highlight not restarted, no other highlighted",
       (st["others"] == 0) if reduced else (st["same"] and (st["t"] is None or st["t"] >= 450) and st["others"] == 0), st)
    pg.wait_for_timeout(1200)
    ok("…and after it ran once, no highlight class left", pg.evaluate("() => !document.querySelector('.lg-notif.is-new')"))
    # rapid open / close / refresh, Escape in the middle
    for k in range(12):
        pg.click(".lg-bell", force=True)
        if k % 3 == 1:
            pg.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
        if k % 4 == 2:
            pg.keyboard.press("Escape")
        pg.wait_for_timeout(25)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(450)
    st = pg.evaluate("""() => { const p = document.querySelector('.lg-notif-panel');
        return {hidden: p.hidden, cls: [...p.classList].join(' '), h: p.style.height, inert: p.inert,
                exp: document.querySelector('.lg-bell').getAttribute('aria-expanded')}; }""")
    ok("rapid open/close/refresh then Escape: hidden, no motion class, height empty, not inert (M2, B-2)",
       st == {"hidden": True, "cls": "lg-notif-panel", "h": "", "inert": False, "exp": "false"}, st)
    # closing is closed in meaning at once
    pg.click(".lg-bell"); pg.wait_for_timeout(300)
    pg.keyboard.press("Escape")
    st = pg.evaluate("""() => { const p = document.querySelector('.lg-notif-panel');
        return {exp: document.querySelector('.lg-bell').getAttribute('aria-expanded'), inert: p.inert, hidden: p.hidden,
                pe: getComputedStyle(p).pointerEvents}; }""")
    ok("Escape: aria-expanded false at once; " + ("hidden at once" if reduced else "inert and no pointer events while it fades"),
       st["exp"] == "false" and (st["hidden"] if reduced else (st["inert"] and st["pe"] == "none")), st)
    pg.wait_for_timeout(400)
    ok("…then hidden, not inert", pg.evaluate("() => { const p = document.querySelector('.lg-notif-panel'); return p.hidden && !p.inert && p.className === 'lg-notif-panel'; }"))
    # nothing else on the page moved
    y = pg.evaluate("() => document.getElementById('far').getBoundingClientRect().top")
    pg.click(".lg-bell"); pg.wait_for_timeout(50)
    y2 = pg.evaluate("() => document.getElementById('far').getBoundingClientRect().top")
    ok("opening the panel moves nothing else on the page (M1)", y == y2, (y, y2))
    ok("no script error", not errs, errs)
    b.close()


with sync_playwright() as p:
    run(p, reduced=False)
    run(p, reduced=True)
print(f"\n{checks - len(fails)}/{checks} bell motion browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
