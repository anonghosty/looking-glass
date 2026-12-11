#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The dropdowns and the header menu close with the bell's timing and are never left half-shown (n20c; the user: "the
same timing everywhere"), in a real browser, on a made-up page: no server, no account, no data. This folder's
lg-select.js, header-tips.js and app.css are served by Playwright's route.
- a dropdown: closed in meaning at once (aria-expanded false, the list inert and letting no click through), then gone;
  under reduced motion gone at once;
- rapid open / close / Escape: in the end no list or one open list, never a closing one left, aria-expanded matching;
- the header menu (<details>): closed at once (its open state); its content fades and is hidden after; under reduced
  motion hidden at once;
- no script error.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/browser_checks.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python tests/check_menu_motion_browser.py"""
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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the menus' browser check")
    sys.exit(77)

ORIGIN = "http://menus.test"
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


PAGE = b"""<!doctype html><html><head><link rel="stylesheet" href="/static/css/app.css"></head><body>
<div class="hud-right"><details class="nav-menu nav-menu-settings"><summary class="demo-btn nav-menu-btn">Settings</summary>
<div class="nav-menu-list"><a class="nav-menu-item" href="#a">One</a><a class="nav-menu-item" href="#b">Two</a></div></details></div>
<p style="margin-top:80px"><select class="lg-enhance" id="pick" aria-label="Pick"><option value="">Any</option><option value="a">Alpha</option>
<option value="b">Beta</option><option value="c">Gamma</option></select></p>
<script src="/static/js/lg-select.js"></script><script src="/static/js/header-tips.js"></script></body></html>"""


def run(p, reduced):
    print(f"\n== {'reduced motion' if reduced else 'motion on'}")
    b = p.chromium.launch()
    ctx = b.new_context(reduced_motion="reduce" if reduced else "no-preference", viewport={"width": 1100, "height": 700})

    def route(r):
        u = r.request.url[len(ORIGIN):].split("?")[0]
        if u.startswith("/static/"):
            try:
                body = open(os.path.join(PLAT, u[1:]), "rb").read()
            except OSError:
                return r.fulfill(status=404, body=b"")
            return r.fulfill(status=200, content_type="text/css" if u.endswith(".css") else "application/javascript", body=body)
        if u == "/menus":
            return r.fulfill(status=200, content_type="text/html", body=PAGE)
        return r.fulfill(status=404, body=b"")

    ctx.route(ORIGIN + "/**", route)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(ORIGIN + "/menus")
    pg.wait_for_selector(".lgs-btn")
    btn = ".lgs-btn"
    pg.click(btn)
    ok("a dropdown opens: one list, aria-expanded true", pg.evaluate(
        "() => document.querySelectorAll('.lgs-pop').length === 1 && document.querySelector('.lgs-btn').getAttribute('aria-expanded') === 'true'"))
    pg.wait_for_timeout(250)
    pg.keyboard.press("Escape")
    st = pg.evaluate("""() => { const p = document.querySelector('.lgs-pop');
        return {n: document.querySelectorAll('.lgs-pop').length, exp: document.querySelector('.lgs-btn').getAttribute('aria-expanded'),
                inert: p ? p.inert : null, pe: p ? getComputedStyle(p).pointerEvents : null, focus: document.activeElement.className}; }""")
    if reduced:
        ok("Escape: the list gone at once, aria-expanded false, focus back on the button",
           st["n"] == 0 and st["exp"] == "false" and "lgs-btn" in st["focus"], st)
    else:
        ok("Escape: aria-expanded false and focus back at once; the list still fading, inert and letting no click through",
           st["exp"] == "false" and "lgs-btn" in st["focus"] and st["n"] == 1 and st["inert"] and st["pe"] == "none", st)
    pg.wait_for_timeout(300)
    ok("…then no list left", pg.evaluate("() => document.querySelectorAll('.lgs-pop').length === 0"))
    for k in range(11):
        pg.click(btn, force=True)
        if k % 4 == 3:
            pg.keyboard.press("Escape")
        pg.wait_for_timeout(20)
    pg.wait_for_timeout(350)
    st = pg.evaluate("""() => ({pops: [...document.querySelectorAll('.lgs-pop')].map(p => p.className + (p.inert ? ' inert' : '')),
        exp: document.querySelector('.lgs-btn').getAttribute('aria-expanded')})""")
    ok("rapid open / close / Escape: no closing list left behind; one open list exactly when aria-expanded is true",
       all(c == "lgs-pop" for c in st["pops"]) and len(st["pops"]) == (1 if st["exp"] == "true" else 0), st)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(300)
    ok("…Escape at the end: nothing left", pg.evaluate("() => document.querySelectorAll('.lgs-pop').length === 0"))
    # the header menu
    pg.click("summary")
    pg.wait_for_timeout(250)
    ok("the header menu opens", pg.evaluate("() => document.querySelector('details.nav-menu').open"))
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(30)
    st = pg.evaluate("""() => { const d = document.querySelector('details.nav-menu'), l = d.querySelector('.nav-menu-list');
        return {open: d.open, shown: l.checkVisibility(), op: getComputedStyle(d, '::details-content').opacity}; }""")
    if reduced:
        ok("Escape: closed at once and hidden at once", st["open"] is False and not st["shown"], st)
    else:
        ok("Escape: closed at once (its open state); the content still fading 30 ms later", st["open"] is False and st["shown"], st)
    pg.wait_for_timeout(300)
    ok("…then hidden", pg.evaluate("() => !document.querySelector('.nav-menu-list').checkVisibility()"))
    for _ in range(9):
        pg.click("summary", force=True)
        pg.wait_for_timeout(20)
    pg.wait_for_timeout(300)
    st = pg.evaluate("""() => { const d = document.querySelector('details.nav-menu'), l = d.querySelector('.nav-menu-list');
        return {open: d.open, shown: l.checkVisibility()}; }""")
    ok("rapid clicks on the header menu: what shows matches its open state", st["open"] == st["shown"], st)
    ok("no script error", not errs, errs)
    b.close()


with sync_playwright() as p:
    run(p, reduced=False)
    run(p, reduced=True)
print(f"\n{checks - len(fails)}/{checks} menu motion browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
