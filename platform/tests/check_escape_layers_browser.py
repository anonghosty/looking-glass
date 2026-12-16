#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One Escape closes one layer (n20d, the user 2026-12-08: "esc button opens network communicatios": Esc to close the
bell on the Overview also closed the Overview and went to the map), in a real browser, on a made-up page: no account,
no data. This folder's loader.js, notifications.js, header-tips.js, lg-select.js and app.css are served by a small
local server on 127.0.0.1 (a free port, stopped at the end); the bell's answers are made up. The page has an "intro"
that closes on an Escape nothing used yet, as the Overview's does (app.js), registered BEFORE the bell's script (the
worst order).
- the bell opens on the first click right after the page loaded;
- bell open, Escape: the bell closes, focus back on it with no hover label, the intro stays; the next Escape closes it;
- the same with a header menu (<details class="nav-menu">), a drop-down (lg-select) and a showing hover label;
- no script error.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv); without either it is skipped (exit 77), which a release run (LG_NO_SKIP=1) counts as a failure.
Run: .venv/bin/python tests/check_escape_layers_browser.py"""
import ast
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the Escape layers' browser check")
    sys.exit(77)

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


PAGE = b"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="csrf-token" content="made-up">
<link rel="stylesheet" href="/static/css/app.css"><script src="/intro.js"></script><title>Overview</title></head><body>
<header class="hud"><div class="hud-right">
<details class="nav-menu nav-menu-settings"><summary class="demo-btn nav-menu-btn">Menu</summary>
<div class="nav-menu-list"><a class="nav-menu-item" href="#a">One</a></div></details>
<button id="btnSettings" class="demo-btn nav-ic" aria-label="Settings">S</button></div></header>
<section id="intro"><h1>Overview</h1>
<p style="margin-top:60px"><select class="lg-enhance" id="pick" aria-label="Pick"><option value="">Any</option><option value="a">Alpha</option></select></p>
</section>
<script src="/static/js/loader.js"></script><script src="/static/js/lg-select.js"></script>
<script src="/static/js/header-tips.js"></script><script src="/static/js/notifications.js"></script></body></html>"""
# the Overview's own Escape (app.js): it closes the intro, which leaves for the map, unless the Escape was used already
INTRO_JS = b"""document.addEventListener('keydown', (e) => {
  const i = document.getElementById('intro');
  if (e.key === 'Escape' && !e.defaultPrevented && i && !i.hidden) { i.hidden = true; history.replaceState(null, '', '/network-communications'); }
});"""
NOTES = json.dumps({"count": 2, "waiting": 0, "system_ok": True, "items": [
    {"id": f"made-up-{i}", "number": str(1000 + i), "case": False, "network": "", "title": f"Finding {i}", "status": "open",
     "status_label": "Open", "by": "Bob", "text": "made up", "updates": 1, "at": 0, "when": "today", "waiting": False,
     "link": "/findings"} for i in range(2)]}).encode()


class Pages(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        u = self.path.split("?")[0]
        body, kind = None, "text/html"
        if u.startswith("/static/") and ".." not in u:
            try:
                with open(os.path.join(PLAT, u[1:]), "rb") as fh:
                    body = fh.read()
                kind = "text/css" if u.endswith(".css") else "application/javascript"
            except OSError:
                body = None
        elif u == "/intro.js":
            body, kind = INTRO_JS, "application/javascript"
        elif u == "/api/notifications":
            body, kind = NOTES, "application/json"
        elif u == "/":
            body = PAGE
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *a):
        pass


STATE = """() => { const p = document.querySelector('.lg-notif-panel'), b = document.querySelector('.lg-bell'), t = document.getElementById('lgHtip');
  return { url: location.pathname, intro: !document.getElementById('intro').hidden,
           bell: !!p && !p.hidden && !p.classList.contains('closing'), expanded: b && b.getAttribute('aria-expanded'),
           focusBell: document.activeElement === b, tip: !!t && !t.hidden,
           menu: document.querySelector('details.nav-menu').open, pop: document.querySelectorAll('.lgs-pop:not(.lgs-closing)').length }; }"""


def fresh(pg, origin):
    pg.goto(origin + "/", wait_until="domcontentloaded")
    pg.wait_for_selector(".lg-bell", timeout=5000)


def run(p, origin):
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1280, "height": 800})
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    # 1. the bell on the first click, right after the page loaded
    pg.goto(origin + "/", wait_until="load")
    pg.click(".lg-bell", timeout=200 + 5000)
    pg.wait_for_timeout(250)
    st = pg.evaluate(STATE)
    ok("the bell opens on the first click right after the page loaded", st["bell"] and st["expanded"] == "true", st)
    # 2. bell open, Escape
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(300)
    st = pg.evaluate(STATE)
    ok("bell open, Escape: the bell closes, the intro stays, the address stays /",
       not st["bell"] and st["expanded"] == "false" and st["intro"] and st["url"] == "/", st)
    ok("...focus back on the bell, with no hover label popping up", st["focusBell"] and not st["tip"], st)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    st = pg.evaluate(STATE)
    ok("...the next Escape closes the intro, as before", not st["intro"] and st["url"] == "/network-communications", st)
    # 3. a header menu
    fresh(pg, origin)
    pg.click("summary")
    pg.wait_for_timeout(250)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    st = pg.evaluate(STATE)
    ok("header menu open, Escape: the menu closes, the intro stays", not st["menu"] and st["intro"] and st["url"] == "/", st)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    ok("...the next Escape closes the intro", not pg.evaluate(STATE)["intro"])
    # 4. a drop-down
    fresh(pg, origin)
    pg.wait_for_selector(".lgs-btn")
    pg.click(".lgs-btn")
    pg.wait_for_timeout(250)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(300)
    st = pg.evaluate(STATE)
    ok("drop-down open, Escape: the list closes, the intro stays", st["pop"] == 0 and st["intro"] and st["url"] == "/", st)
    # 5. a showing hover label
    fresh(pg, origin)
    pg.hover("#btnSettings")
    pg.wait_for_timeout(150)
    shown = pg.evaluate(STATE)["tip"]
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    st = pg.evaluate(STATE)
    ok("hover label showing, Escape: the label goes, the intro stays", shown and not st["tip"] and st["intro"] and st["url"] == "/", (shown, st))
    # 6. nothing open: Escape closes the intro at once (the bell's listener does not take it)
    fresh(pg, origin)
    pg.evaluate("document.activeElement && document.activeElement.blur()")
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    ok("nothing open: Escape closes the intro at once", not pg.evaluate(STATE)["intro"])
    ok("no script error", not errs, errs)
    b.close()


srv = ThreadingHTTPServer(("127.0.0.1", 0), Pages)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    with sync_playwright() as p:
        run(p, f"http://127.0.0.1:{srv.server_address[1]}")
finally:
    srv.shutdown()
with open(os.path.abspath(__file__), encoding="utf-8") as _fh:
    _pages = next(n for n in ast.walk(ast.parse(_fh.read())) if isinstance(n, ast.ClassDef) and n.name == "Pages")
_bare = [n.lineno for n in ast.walk(_pages) if isinstance(n, ast.Attribute) and n.attr == "read"
         and isinstance(n.value, ast.Call) and getattr(n.value.func, "id", "") == "open"]
ok("the made-up page server closes every file it reads (open() in a with block, never open().read())", not _bare, _bare)
print(f"\n{checks - len(fails)}/{checks} Escape layers browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
