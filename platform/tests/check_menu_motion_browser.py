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
- a dropdown of more than 8 choices opened by touch, at 375 and 768 px: no cursor in its search by itself; a window made
  lower as a touch keyboard makes it, and the page moved with it, leave it open and inside what is in view; a search and
  a pick work; a turned device and a page moved by a finger close it. With a mouse, at 1280 px: the cursor is in the
  search, and a resize or a scroll closes it, as before;
- no script error.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/browser_checks.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python tests/check_menu_motion_browser.py"""
import os
import sys

from sees_letters import LETTERS, letters

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__)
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
# the list low on a long page: a touch keyboard would stand over its button
TREES = ("Acacia", "Birch", "Cedar", "Elm", "Hazel", "Juniper", "Larch", "Maple", "Oak", "Pine", "Rowan", "Willow")
LONG = ('<!doctype html><html style="overflow:auto;height:auto"><head><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/static/css/app.css"></head>'
        '<body style="overflow:visible;height:auto"><p style="margin:560px 20px 1500px"><select class="lg-enhance" id="pick" aria-label="Tree">'
        + "".join(f'<option value="{t.lower()}">{t}</option>' for t in TREES)
        + '</select></p><script src="/static/js/lg-select.js"></script></body></html>').encode()
# the open list: how many, whether it lies in what is in view, and whether the cursor is in its search
STATE = """() => { const p = document.querySelectorAll('.lgs-pop:not(.lgs-closing)'), v = window.visualViewport, q = p[0]?.getBoundingClientRect();
    return {n: p.length, inside: !!q && q.height > 60 && q.top >= v.offsetTop && q.bottom <= v.offsetTop + v.height, search: document.activeElement.className === 'lgs-search',
            value: document.getElementById('pick').value, at: q && [q.top, q.bottom, v.offsetTop, v.height]}; }"""


def route(r):
    u = r.request.url[len(ORIGIN):].split("?")[0]
    if u.startswith("/static/"):
        try:
            with open(os.path.join(PLAT, u[1:]), "rb") as fh:
                body = fh.read()
        except OSError:
            return r.fulfill(status=404, body=b"")
        return r.fulfill(status=200, content_type="text/css" if u.endswith(".css") else "application/javascript", body=body)
    if u in ("/menus", "/long"):
        return r.fulfill(status=200, content_type="text/html", body=PAGE if u == "/menus" else LONG)
    return r.fulfill(status=404, body=b"")


def long_page(b, width, height, touch):
    """The page with the long list in a window of its own, and what goes wrong in its scripts."""
    ctx = b.new_context(viewport={"width": width, "height": height}, has_touch=touch, is_mobile=touch)
    ctx.route(ORIGIN + "/**", route)
    pg, errs = ctx.new_page(), []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(ORIGIN + "/long")
    pg.wait_for_selector(".lgs-btn")
    return pg, errs


def after(pg, width=0, height=0, scroll=0):
    """The list's state once the window has another size or the page has moved, and a closing list has gone."""
    if width:
        pg.set_viewport_size({"width": width, "height": height})
    if scroll:
        pg.evaluate("(y) => window.scrollBy(0, y)", scroll)
    pg.wait_for_timeout(350)
    return pg.evaluate(STATE)


def touch_rows(b, width, height):
    print(f"\n== a long dropdown by touch, {width}x{height}")
    pg, errs = long_page(b, width, height, touch=True)
    keyboard = height - 336
    pg.tap(".lgs-btn")
    st = after(pg)
    ok("a tap opens it, inside the window, with no cursor in its search", st["n"] == 1 and st["inside"] and not st["search"], st)
    pg.tap(".lgs-search")
    st = after(pg, width, keyboard)
    ok("the search tapped, the window lower as with a keyboard: still open, above the keyboard, the cursor in the search", st["n"] == 1 and st["inside"] and st["search"], st)
    st = after(pg, scroll=60)
    ok("...the page moved by the keyboard: still open and in view", st["n"] == 1 and st["inside"], st)
    if st["n"] == 1:
        pg.keyboard.type("map")
        pg.tap(".lgs-opt")
    st = after(pg)
    ok("...a search and a tap pick the entry, and the list goes", st["value"] == "maple" and st["n"] == 0, st)
    after(pg, width, height)
    pg.tap(".lgs-btn")
    opened = after(pg)
    st = after(pg, height, width)
    ok("a turned device closes it", opened["n"] == 1 and st["n"] == 0, [opened, st])
    after(pg, width, height)
    pg.tap(".lgs-btn")
    opened = after(pg)
    pg.evaluate("() => document.body.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, pointerType: 'touch' }))")
    st = after(pg, scroll=60)
    ok("the page moved by a finger closes it", opened["n"] == 1 and st["n"] == 0, [opened, st])
    ok("no script error", not errs, errs)
    pg.context.close()


def mouse_rows(b):
    print("\n== a long dropdown with a mouse, 1280x800")
    pg, errs = long_page(b, 1280, 800, touch=False)
    for what, change in (("a resize", {"width": 1280, "height": 600}), ("a scroll", {"scroll": 60})):
        pg.click(".lgs-btn")
        opened = after(pg)
        st = after(pg, **change)
        ok(f"open with the cursor in its search; {what} closes it", opened["n"] == 1 and opened["search"] and st["n"] == 0, [opened, st])
    pg.click(".lgs-btn")
    pg.keyboard.type("map")
    pg.keyboard.press("Enter")
    st = after(pg)
    ok("typing and Enter pick the entry", st["value"] == "maple" and st["n"] == 0, st)
    ok("no script error", not errs, errs)
    pg.context.close()


def run(p, reduced):
    print(f"\n== {'reduced motion' if reduced else 'motion on'}")
    b = p.chromium.launch()
    ctx = b.new_context(reduced_motion="reduce" if reduced else "no-preference", viewport={"width": 1100, "height": 700})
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
    chromium = p.chromium.launch()
    blind = letters(chromium.new_page())
    ok(LETTERS, not blind, blind)
    run(p, reduced=False)
    run(p, reduced=True)
    touch_rows(chromium, 375, 812)
    touch_rows(chromium, 768, 1024)
    mouse_rows(chromium)
    chromium.close()
print(f"\n{checks - len(fails)}/{checks} menu motion browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
