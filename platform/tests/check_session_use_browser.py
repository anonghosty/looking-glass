#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What counts as use of the session, and what is left of a page whose session has ended (static/js/loader.js), in a real browser on
a made-up page: no account, no data. This folder's scripts are served by a small local server on 127.0.0.1 (a free port, stopped at
the end), which writes down every question and can say that the session has ended (401).
- a press, a key, a wheel turn and a finger's move each ask /api/me, once a minute at most; before a change the press comes first;
- somebody who saves now and then, on paths that are no use themselves, stays signed in past the idle time; without the ask, not;
- the pointer moving, a scroll, a wheel turn or a click made by a script, and a list that moves by itself ask nothing;
- the session ends with typed text: the texts, the notice and Sign in are all that is seen, reached by the keyboard or told to a
  screen reader; Escape and a window a script opens change nothing; nothing is asked any more; Sign in comes back to the same place;
- without typed text the sign-in opens at once.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python (~/lg-shots/venv), as
tests/browser_checks.py does; without either it is skipped (exit 77), which a release run (LG_NO_SKIP=1) counts as a failure.
Run: .venv/bin/python -B tests/check_session_use_browser.py"""
import ast
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sees_letters import LETTERS, browser_tools, letters

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    browser_tools(__file__)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the check of the session's use")
    sys.exit(77)

fails, checks = [], 0
asked, state = [], {"ended": False, "idle": None, "planted": False}
IDLE = 60                       # minutes
with open(os.path.join(PLAT, "auth.py"), encoding="utf-8") as fh:
    BY_ITSELF = next(ast.literal_eval(n.value.args[0]) for n in ast.parse(fh.read()).body
                     if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "BY_ITSELF")
ASK = b'window.fetch("/api/me"'


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><link rel="stylesheet" href="/static/css/app.css">
<script src="/static/js/arrive-fade.js"></script><title>Finding 7</title></head><body>
<header class="hud"><h1>Made-up finding</h1><a href="/other">A link</a> <button type="button" id="save">Change</button></header>
<main style="padding-top:160px"><p>192.0.2.7 is made up</p><label>Note <textarea id="one"></textarea></label><label>Reply <textarea id="two"></textarea></label>
<textarea id="old">as it was opened</textarea><textarea id="never"></textarea><input id="find" aria-label="Find">
<div id="list" style="height:200px;overflow:auto"><div style="height:4000px">a long list</div></div><div style="height:4000px">long</div>
<iframe title="A part" src="/part"></iframe>
<dialog id="win"><p>A window with 192.0.2.8</p><button type="button">In the window</button></dialog></main>
<script src="/static/js/loader.js"></script><script src="/static/js/dialog-focus.js"></script><script src="/page.js"></script></body></html>"""
PAGE_JS = """window.LGLoader.ready(); setInterval(() => { fetch("/api/notifications").catch(() => {}); }, 5000);
document.getElementById("save").addEventListener("click", () => { fetch(window.saveTo || "/api/admin/users", { method: "POST", body: "{}" }); });"""


class Pages(BaseHTTPRequestHandler):
    """the made-up page and this folder's static files, on 127.0.0.1 only"""
    def over(self, path):
        """Has the session reached its idle end? The rule of auth.Sessions.check, in minutes: a path of BY_ITSELF is no use."""
        idle = state["idle"]
        if idle and idle["now"] - idle["seen"] <= IDLE and not any(path == e or (e.endswith("/") and path.startswith(e)) for e in BY_ITSELF):
            idle["seen"] = idle["now"]
        return bool(idle) and idle["now"] - idle["seen"] > IDLE

    def answer(self):
        u, body, kind, code = self.path.split("?")[0], b"", "text/html", 200
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if u.startswith("/static/") and ".." not in u:
            with open(os.path.join(PLAT, u[1:]), "rb") as f:
                body, kind = f.read(), "text/css" if u.endswith(".css") else "application/javascript"
            if state["planted"] and u.endswith("/loader.js"):
                body = body.replace(ASK, b'Promise.resolve("/api/me"')
        elif u == "/page.js":
            body, kind = PAGE_JS.encode(), "application/javascript"
        elif u.startswith("/api/"):
            asked.append(u)
            body, kind, code = b"{}", "application/json", 401 if state["ended"] or self.over(u) else 200
            if self.command == "POST" and state["idle"]:
                state["idle"]["saves"].append(code)
        elif u == "/findings":
            body = PAGE.encode()
        else:
            body = b"<!doctype html><title>made up</title>"
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = answer  # noqa: N815

    def log_message(self, *a):
        pass


def opened(b, origin):
    ctx = b.new_context(viewport={"width": 1000, "height": 700}, has_touch=True, reduced_motion="reduce")
    pg = ctx.new_page()
    pg.clock.install()
    pg.goto(origin + "/findings#f7")
    pg.wait_for_function("() => window.LGDialogs")
    return ctx, pg


SCRIPTS = (("a scroll", "() => { scrollTo(0, 900); scrollBy(0, 200); document.getElementById('one').scrollIntoView(); }"),
           ("a list that moves by itself", "() => { const l = document.getElementById('list'); for (let y = 40; y < 800; y += 40) l.scrollTop = y; l.scrollTo({ top: 0, behavior: 'smooth' }); }"),
           ("a wheel turn, a finger's move or a press", "() => { for (const [k, n] of [[WheelEvent, 'wheel'], [Event, 'touchmove'], [PointerEvent, 'pointerdown'], [KeyboardEvent, 'keydown']]) document.body.dispatchEvent(new k(n, { bubbles: true })); }"))


def use(b, origin):
    print("1. What counts as use")
    ctx, pg = opened(b, origin)
    cdp = ctx.new_cdp_session(pg)

    def told(do, *given, wait=61000):
        """What was asked besides the page's own bell, when this is done a minute after the last use."""
        pg.clock.fast_forward(wait)
        asked.clear()
        do(*given)
        pg.wait_for_timeout(500)
        return [x for x in asked if x != "/api/notifications"]

    def finger():
        for kind, y in (("touchStart", 500), ("touchMove", 440), ("touchMove", 380), ("touchEnd", None)):
            cdp.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [] if y is None else [{"x": 400, "y": y}]})

    def pointer():
        for x in range(100, 500, 20):
            pg.mouse.move(x, 300)
    me = ["/api/me"]
    ok("nothing is told while nobody does anything", told(lambda: None) == [])
    pg.mouse.move(400, 300)
    got = told(pg.mouse.wheel, 0, 200)
    ok("a wheel turn is told, once", got == me, got)
    ok("…a second one in the same minute is not", told(pg.mouse.wheel, 0, 200, wait=1000) == [])
    got = told(finger)
    ok("a finger's move is told, once", got == me, got)
    got = told(pg.keyboard.press, "Shift")
    ok("a key is told", got == me, got)
    pg.evaluate("() => scrollTo(0, 0)")
    got = told(pg.click, "#save")
    ok("a change on a path that is no use: the press is told first", got == [*me, "/api/admin/users"], got)
    ok("the pointer moving is not told", told(pointer) == [])
    for name, script in SCRIPTS:
        got = told(pg.evaluate, script)
        ok(f"{name}, made by a script: not told", got == [], got)
    ctx.close()


def saves(b, origin, planted):
    """The answers to two saves, each after 40 quiet minutes: together longer than the idle time."""
    idle = {"now": 0, "seen": 0, "saves": []}
    state.update(planted=planted, idle=idle)
    ctx, pg = opened(b, origin)
    try:
        for path in ("/api/settings", "/api/findings"):
            idle["now"] += 40
            pg.clock.fast_forward(40 * 60000)
            if idle["now"] - idle["seen"] > IDLE:              # the page's own bell is told so, and the sign-in opens
                pg.wait_for_url("**/login")
                return [*idle["saves"], "signed out"]
            pg.evaluate("(to) => { window.saveTo = to; }", path)
            pg.click("#save")
            pg.wait_for_timeout(500)
        return idle["saves"]
    finally:
        ctx.close()
        state.update(planted=False, idle=None)


def past_idle(b, origin):
    print("1b. Saving now and then, past the idle time")
    ok("both paths are no use themselves", {"/api/settings", "/api/findings"} <= set(BY_ITSELF))
    got = saves(b, origin, False)
    ok("each press asks /api/me, so both saves are taken", got == [200, 200], got)
    with open(os.path.join(PLAT, "static/js/loader.js"), "rb") as f:
        ok("planted, a page that does not ask:", f.read().count(ASK) == 1)
    got = saves(b, origin, True)
    ok("…they are signed out before the second save, and the row above would say so", got == [200, "signed out"], got)


IN_SIGHT = """() => { const box = document.querySelector("html > div"), out = new Set();
  for (let x = 5; x < innerWidth; x += 45) for (let y = 5; y < innerHeight; y += 45) { const e = document.elementFromPoint(x, y); if (!box?.contains(e)) out.add(e?.tagName + "." + e?.id); }
  return [...out, ...[...document.body.querySelectorAll("*")].filter((e) => e.getClientRects().length).map((e) => e.tagName)]; }"""
FOCUSED = """() => { const a = document.activeElement; if (!a || a === document.body || a === document.documentElement) return "none";
  return a.closest("html > div") ? a.getAttribute("aria-label") || a.textContent : a.outerHTML; }"""


def left(b, origin):
    print("2. The session ended, with typed text")
    ctx, pg = opened(b, origin)
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    for box, text in (("one", "First text\nsecond line"), ("two", "Another text"), ("find", "searched")):
        pg.click(f"#{box}")
        pg.keyboard.type(text)
    pg.evaluate("() => { document.getElementById('never').value = 'put there by a script'; document.getElementById('win').showModal(); }")
    state["ended"] = True
    pg.clock.fast_forward(6000)
    pg.wait_for_selector("html > div textarea")
    ok("the page stays", pg.url.endswith("/findings#f7"), pg.url)
    fields = pg.get_by_role("textbox")
    ok("the texts typed are there to copy, and no other field", [fields.nth(i).input_value() for i in range(fields.count())] == ["First text\nsecond line", "Another text"])
    ok("…each with its name, none to write in", pg.evaluate("() => [...document.querySelectorAll('html > div textarea')].map((t) => [t.getAttribute('aria-label'), t.readOnly])") == [["Your text, 1 of 2", True], ["Your text, 2 of 2", True]])
    roles = {r: pg.get_by_role(r).count() for r in ("button", "link", "heading", "dialog", "alert", "list", "banner", "main")}
    ok("a screen reader finds the notice and Sign in, nothing else", roles == {"button": 1, "link": 0, "heading": 0, "dialog": 0, "alert": 1, "list": 0, "banner": 0, "main": 0}, roles)
    said = pg.evaluate("() => document.documentElement.innerText")
    ok("nothing of the page can be read, its title neither", "signed out" in said and not any(x in said + pg.title() for x in ("Made-up", "192.0.2", "Finding", "searched", "script")), said)
    ok("nothing of it is in sight", pg.evaluate(IN_SIGHT) == [], pg.evaluate(IN_SIGHT))
    reached = set()
    for key in ["Tab"] * 8 + ["Shift+Tab"] * 8:
        pg.keyboard.press(key)
        reached.add(pg.evaluate(FOCUSED))
    ok("the keyboard reaches the texts and Sign in alone", reached - {"none"} == {"Your text, 1 of 2", "Your text, 2 of 2", "Sign in"}, reached)
    for _ in range(3):
        pg.keyboard.press("Escape")
    pg.evaluate("() => { document.body.append(Object.assign(document.createElement('p'), { textContent: 'late 192.0.2.9' })); document.getElementById('win').showModal(); }")
    ok("Escape, a late drawing and a window a script opens change nothing", pg.evaluate(IN_SIGHT) == [] and pg.get_by_role("textbox").count() == 2 and pg.get_by_role("dialog").count() == 0)
    asked.clear()
    pg.clock.fast_forward(300000)
    pg.mouse.click(500, 300)
    pg.mouse.wheel(0, 100)
    pg.wait_for_timeout(800)
    ok("nothing is asked any more, by the page or by a press", asked == [], asked)
    ok("no script error", not errors, errors)
    pg.get_by_role("button", name="Sign in").click()
    pg.wait_for_url("**/login")
    ok("Sign in leaves; the place to come back to is not in the address", pg.url == f"{origin}/login", pg.url)
    ctx.close()
    state["ended"] = False
    print("3. The session ended, nothing typed")
    ctx, pg = opened(b, origin)
    pg.evaluate("() => { document.getElementById('one').value = 'put there by a script'; }")
    state["ended"] = True
    pg.clock.fast_forward(6000)
    pg.wait_for_url("**/login")
    ok("the sign-in opens at once", pg.url == f"{origin}/login", pg.url)
    ctx.close()


srv = ThreadingHTTPServer(("127.0.0.1", 0), Pages)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        blind = letters(browser.new_page())
        ok(LETTERS, not blind, blind)
        use(browser, f"http://127.0.0.1:{srv.server_address[1]}")
        past_idle(browser, f"http://127.0.0.1:{srv.server_address[1]}")
        left(browser, f"http://127.0.0.1:{srv.server_address[1]}")
        browser.close()
finally:
    srv.shutdown()
print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
