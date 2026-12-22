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
- the page's question window (confirm-list.js) over a window with its own Escape and over a <dialog>: on top, Tab stays
  in it, Escape closes it alone and the focus goes back; a double click on its opener gives no answer; a phone fits it;
- a drop-down inside a <dialog> (the logo tool's Background): its list is on top and has the keyboard, Escape closes the
  list alone, a choice arrives;
- the hover label of a question's Close button is above that window, by mouse and by keyboard;
- the same over an open bell or header menu; the "Confirm it is you" window (lg-stepup.js) above it has Tab and Escape;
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
# a window as the Notes one (kb-notes.js: its z-index, its own Escape), whose button asks a question
QUESTION = b"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/settings.css">
<link rel="stylesheet" href="/static/css/intel.css"><title>Question</title></head><body class="settings-page">
<section class="kbn-modal" id="notes" role="dialog" aria-modal="true" aria-label="Notes">
<button type="button" class="icon-btn" aria-label="Close">x</button><button type="button" id="remove">Remove</button></section>
<script src="/static/js/loader.js"></script><script src="/static/js/confirm-list.js"></script><script>
const notes = document.getElementById('notes'), answers = [];
const question = (title) => window.LGConfirmList.ask({ title, text: 'Made up.', yes: 'Remove the note', danger: true }).then((a) => answers.push(a));
notes.addEventListener('keydown', (e) => { if (e.key === 'Escape') notes.hidden = true; });
document.getElementById('remove').addEventListener('click', () => question('Remove this note?'));
</script></body></html>"""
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
        elif u in ("/", "/question"):
            body = PAGE if u == "/" else QUESTION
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


ASKED = """() => { const d = document.querySelector('dialog.cl-top'), b = d && d.querySelector('.cl-foot button:last-child');
  const r = b && b.getBoundingClientRect(), m = d && d.querySelector('.cl-modal'), box = m && m.getBoundingClientRect(), a = document.activeElement;
  return { open: !!d && d.open, answers, notes: !notes.hidden, focus: a.id || a.getAttribute('aria-label') || a.textContent,
           top: !!b && document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === b,
           fits: !!m && box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight && m.scrollWidth <= m.clientWidth }; }"""


def questions(pg, origin):
    pg.goto(origin + "/question", wait_until="load")
    pg.wait_for_function("() => window.LGDialogs")
    pg.click("#remove")
    pg.wait_for_selector("dialog.cl-top[open]")
    st = pg.evaluate(ASKED)
    ok("a question over the Notes window: on top of it, the focus on Cancel (a dangerous action)", st["top"] and st["focus"] == "Cancel", st)
    walk = []
    for _ in range(3):
        pg.keyboard.press("Tab")
        walk.append(pg.evaluate(ASKED)["focus"])
    ok("...Tab stays inside it", walk == ["Remove the note", "Close", "Cancel"], walk)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    st = pg.evaluate(ASKED)
    ok("...Escape closes it alone (No), the focus back on the button that asked",
       not st["open"] and st["notes"] and st["answers"] == [False] and st["focus"] == "remove", st)
    pg.dblclick("#remove")
    pg.wait_for_timeout(150)
    st = pg.evaluate(ASKED)
    ok("...a double click on that button opens one question and does not answer it", st["open"] and st["answers"] == [False], st)
    pg.click(".cl-foot button:last-child")
    pg.wait_for_timeout(150)
    st = pg.evaluate(ASKED)
    ok("...its own button answers Yes, once", not st["open"] and st["answers"] == [False, True], st)
    pg.evaluate("() => { const d = document.createElement('dialog'); d.textContent = 'made up'; document.body.append(d); d.showModal(); question('Over a dialog?'); }")
    pg.wait_for_selector("dialog.cl-top[open]")
    ok("a question over a <dialog>: on top of it", pg.evaluate(ASKED)["top"])
    pg.keyboard.press("Escape")
    pg.set_viewport_size({"width": 360, "height": 640})
    pg.evaluate("() => { document.querySelector('dialog').remove(); question(`Delete ${'x'.repeat(120)}?`); }")
    pg.wait_for_selector("dialog.cl-top[open]")
    st = pg.evaluate(ASKED)
    ok("on a phone, with a long name: inside the screen, its buttons in reach", st["fits"] and st["top"], st)
    pg.evaluate("() => { window.LGStepUp.ask({ stepup: 'code' }, {}); }")
    pg.wait_for_function("() => window.LGDialogs.open().at(-1)?.classList.contains('lg-stepup')")
    walk = []
    for _ in range(3):
        pg.keyboard.press("Tab")
        walk.append(pg.evaluate("() => { const a = document.activeElement; return a.closest('dialog.lg-stepup') && a.tagName; }"))
    ok("the fresh check above a question: Tab stays in the fresh check", walk == ["BUTTON", "BUTTON", "INPUT"], walk)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    now = pg.evaluate(ASKED)
    ok("...Escape closes it alone, the question stays unanswered",
       pg.locator("dialog.lg-stepup").count() == 0 and now["open"] and now["answers"] == st["answers"], now)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    now = pg.evaluate(ASKED)
    ok("...the next Escape is the question's No", not now["open"] and now["answers"] == st["answers"] + [False], now)


def over_header(pg, origin):
    for opener, layer in ((".lg-bell", "bell"), ("summary", "menu")):
        fresh(pg, origin)
        pg.add_script_tag(url=origin + "/static/js/confirm-list.js")
        pg.click(opener)
        pg.wait_for_timeout(250)
        pg.evaluate("() => { window.LGConfirmList.ask({ title: 'Made up?' }); }")
        pg.wait_for_selector("dialog.cl-top[open]")
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(300)
        st = pg.evaluate(STATE)
        ok(f"a question over the open {layer}, Escape: the question closes, the {layer} stays",
           pg.locator("dialog.cl-top").count() == 0 and st[layer] and st["intro"], st)
        ok("...with no hover label popping up on the button under the resting mouse", not st["tip"], st)
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(300)
        st = pg.evaluate(STATE)
        ok(f"...the next Escape closes the {layer} alone", not st[layer] and st["intro"], st)


# the label takes no click, so it is asked for what is drawn at its middle with the clicks let in for that moment
LABEL = """() => { const t = document.getElementById("lgHtip"); if (!t || t.hidden) return null;
  const r = t.getBoundingClientRect(); t.style.pointerEvents = "auto"; const seen = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === t;
  t.style.pointerEvents = ""; return [t.textContent, seen]; }"""


def label_in_question(pg, origin):
    fresh(pg, origin)
    pg.add_script_tag(url=origin + "/static/js/confirm-list.js")
    pg.wait_for_function("() => window.LGDialogs")
    pg.evaluate("() => { window.LGConfirmList.ask({ title: 'Made up?' }); }")
    pg.wait_for_selector("dialog.cl-top[open]")
    pg.hover("dialog.cl-top .icon-btn")
    pg.wait_for_timeout(150)
    st = pg.evaluate(LABEL)
    ok("the mouse on a question's Close button: its label is seen above the window", st == ["Close", True], st)
    pg.mouse.move(5, 5)
    pg.wait_for_timeout(100)
    pg.keyboard.press("Tab")
    pg.wait_for_timeout(150)
    st = pg.evaluate(LABEL)
    ok("...and with Tab", st == ["Close", True], st)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    ok("...Escape still closes the question, and the label goes with it", pg.locator("dialog.cl-top").count() == 0 and pg.evaluate(LABEL) is None)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    ok("...and the next Escape reaches the page under it", not pg.evaluate(STATE)["intro"])
    pg.hover("#btnSettings")
    pg.wait_for_timeout(150)
    st = pg.evaluate(LABEL)
    ok("...the header's labels are seen as before", st == ["Settings", True], st)


TOOL = """() => { const d = document.getElementById("tool"), s = d.querySelector("select"), pop = document.querySelector(".lgs-pop:not(.lgs-closing)");
  const o = pop && pop.querySelector(".lgs-opt"), r = o && o.getBoundingClientRect(), a = document.activeElement;
  return { open: d.open, list: !!pop, top: !!o && o.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)),
           focus: !!pop && pop.contains(a), button: a.classList.contains("lgs-btn") && d.contains(a), value: s.value }; }"""


def select_in_dialog(pg, origin):
    fresh(pg, origin)
    pg.evaluate("""() => { const d = document.createElement("dialog"), s = document.createElement("select"); d.id = "tool"; s.className = "lg-enhance";
      for (const v of ["clear", "white", "dark"]) s.append(new Option(v, v)); d.append(s); document.body.append(d); d.showModal(); }""")
    pg.click("#tool .lgs-btn")
    pg.wait_for_timeout(250)
    st = pg.evaluate(TOOL)
    ok("a drop-down inside a <dialog>: its list is on top and has the keyboard", st["top"] and st["focus"], st)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(300)
    st = pg.evaluate(TOOL)
    ok("...Escape closes the list alone: the <dialog> stays, the focus back on the drop-down", st["open"] and not st["list"] and st["button"], st)
    if not st["open"]:
        return
    pg.click("#tool .lgs-btn")
    pg.keyboard.press("ArrowDown")
    pg.keyboard.press("Enter")
    pg.wait_for_timeout(300)
    st = pg.evaluate(TOOL)
    ok("...an option chosen with the keyboard arrives, the <dialog> stays", st["value"] == "white" and st["open"] and not st["list"], st)
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(100)
    ok("...the next Escape closes the <dialog>", not pg.evaluate(TOOL)["open"])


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
    # 7. the page's question window
    questions(pg, origin)
    pg.set_viewport_size({"width": 1280, "height": 800})
    over_header(pg, origin)
    label_in_question(pg, origin)
    select_in_dialog(pg, origin)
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
