#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Back button in a real browser, on made-up pages (templates/_page_back.html, static/js/page-back.js, loader.js,
app.css, services.css): no account, no data. A small local server on 127.0.0.1 (a free port, stopped at the end).
- opened directly, or from another site: no button; from page to page: it goes back, by GET, with exactly one page request;
- a refused page and a page opened with other rights are not offered; a page the browser kept is loaded anew;
- the tab and the spot are as they were left; the browser's own Back does the same;
- unsaved entries, by Back and by a menu entry: the page asks (the browser where the page cannot), staying leaves a page that
  works, leaving shows the logo until the next page is there;
- Tab reaches it, Enter presses it; at 390, 768 and 1440 px, on every kind of page: inside the window, over nothing, and
  the page's content does not move when the page has loaded.
Not tried: a screen reader; Firefox and Safari.
Needs Playwright with Chromium, as check_hand_click_browser.py does (else exit 77; LG_NO_SKIP=1 counts it as a failure).
Run: .venv/bin/python -B tests/check_page_back_browser.py"""
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sees_letters import LETTERS, letters

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the Back button's browser check")
    sys.exit(77)

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


def text(*parts):
    with open(os.path.join(PLAT, *parts), encoding="utf-8") as fh:
        return fh.read()


WHO = ["me|view"]
part = re.sub(r"\{#.*?#\}", "", text("templates", "_page_back.html"), flags=re.S)
part = re.sub(r'data-who="[^>]*" hidden', 'data-who="WHO" hidden', part)
part = re.sub(r"\{\{[^}]*'js/page-back\.js'[^}]*\}\}", "/static/js/page-back.js", part)
part = re.sub(r'\{% if nav_here == "account" %\}.*?\{% endif %\}', "", part)      # the account page alone loads its script late
part = re.sub(r"\{%.*?%\}", "", part)
STAGE = re.search(r'<div class="stage-bar".*?(?=  <div class="stage-legend")', text("templates", "services.html"), re.S).group(0)
# one page of each kind the stylesheet knows, by the address it has: its template (its classes and stylesheets are read there)
KINDS = {"/overview": "overview", "/findings": "findings", "/settings": "settings", "/audit": "audit", "/activity": "activity", "/advisory": "advisory_portal", "/review/1": "review",
         "/unusual": "unusual", "/intel/made-up": "acode", "/intelligence": "intelligence", "/management": "management", "/publicly-accessible-services": "services"}
CARDS = "".join(f'<section class="st-card" style="height:300px"><h2>Card {i}</h2><a href="/findings">Findings</a></section>' for i in range(12))
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Made up</title><meta name="viewport" content="width=device-width, initial-scale=1">%(css)s</head>
<body class="%(body)s"><header class="%(head)s"><b>Made up</b>%(kpis)s<div class="hud-right">%(part)s</div></header>%(main)s
<script src="/static/js/loader.js"></script><script src="/made-up.js"></script></body></html>"""
OWN = """let tab = "open";
window.LGBack?.keep("tab", () => tab, (v) => { tab = v; });
window.madeUp = { get tab() { return tab; }, set tab(v) { tab = v; } };
if (["?unsaved", "?typed"].includes(location.search)) addEventListener("beforeunload", (e) => { e.preventDefault(); e.returnValue = ""; });
if (location.search === "?typed") { const s = document.createElement("script"); s.src = "/static/js/confirm-list.js"; document.head.append(s); }"""
FILES = {"/" + os.path.relpath(os.path.join(folder, name), PLAT): os.path.join(folder, name)      # what the server gives out, by address: these files, no others
         for folder, _, names in os.walk(os.path.join(PLAT, "static")) for name in names}
LET_GO = threading.Event()                         # the slow page is answered from then on
ASKED = []                                         # (how, address) of every page asked for
LOG = []                                           # (when, what), by one clock: pages asked for, presses, what the page says of its cover, where it is
# the page itself says every 0.1 s what lies over it, to the made-up server: [leaving, the logo is up, how opaque it is]
WATCH = """() => { setInterval(() => { const o = document.querySelector('#lgTransition');
  fetch('/made-up-cover?' + [document.documentElement.classList.contains('lg-leaving'), !!o?.classList.contains('on') && !o.classList.contains('leaving'), o ? getComputedStyle(o).opacity : 0]).catch(() => {}); }, 100); }"""


def note(what):
    LOG.append((time.monotonic(), what))
    return LOG[-1][0]


def steady(reads, start, rise=1.0):
    """The logo lies over the page at every read from the first: it may come up (it fades in), it never fades again, and after RISE seconds it is whole."""
    seen = [(t - start, what.removeprefix("cover ").split(",")) for t, what in reads]
    high = [float(x[2]) for _, x in seen]
    return bool(seen) and all(x[:2] == ["true", "true"] for _, x in seen) and high == sorted(high) and all(h == 1 for (t, _), h in zip(seen, high) if t >= rise) and high[-1] == 1


def told():
    """LOG as lines, in seconds from its first entry; what repeats itself stands once, with how often and until when."""
    rows = []
    for t, what in sorted(LOG, key=lambda x: x[0]):
        if rows and rows[-1][2] == what:
            rows[-1][1], rows[-1][3] = t, rows[-1][3] + 1
        else:
            rows.append([t, t, what, 1])
    return [f"{a - rows[0][0]:7.2f} s  {what}" + (f"  ({n} times, until {b - rows[0][0]:.2f} s)" if n > 1 else "") for a, b, what, n in rows]


def page_of(path):
    src, stage = text("templates", KINDS[path] + ".html"), KINDS[path] == "services"
    body, main = (m.group(1) if m else "" for m in (re.search(rf'<{t} class="([^"]*)"', src) for t in ("body", "main")))
    sheets = re.findall(r"<link href=\"\{\{ url_for\('static', filename='css/([\w-]+)\.css'\)", src.split("</head>")[0])
    main = main.replace(" st-pending", "")
    return PAGE % {"css": "".join(f'<link rel="stylesheet" href="/static/css/{s}.css">' for s in sheets), "body": body, "head": "mg-top" if body == "mg" else "hud",
                   "kpis": '<div class="kpis"></div>' if 'class="kpis"' in src else "", "part": part.replace("WHO", WHO[0]), "main": STAGE if stage else f'<main class="{main}">{CARDS}</main>'}


class Pages(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        path = self.path.partition("?")[0]
        code, kind, body = 200, "text/html", b""
        if path in FILES:
            with open(FILES[path], "rb") as fh:
                body = fh.read()
            kind = "text/css" if path.endswith(".css") else "image/svg+xml" if path.endswith(".svg") else "application/javascript"
        elif path == "/made-up.js":
            body, kind = OWN.encode(), "application/javascript"
        elif path == "/made-up-cover":
            note(f"cover {self.path.partition('?')[2]}")
        elif path in KINDS:
            ASKED.append((self.command, self.path))
            note(f"the server is asked for {self.path}")
            if self.path.endswith("?slow"):
                LET_GO.wait(20)
            body = page_of(path).encode()
        elif path == "/admin":
            ASKED.append((self.command, self.path))
            code, body = 403, b'<!doctype html><title>No access</title><a href="/findings">Findings</a>'
        elif path == "/made-up-file":
            body, kind = b"made up", "application/octet-stream"
        elif path == "/elsewhere":
            body = b'<!doctype html><title>Another site</title><a id="to" href="">to</a>'
        else:
            code = 404
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if path == "/made-up-file":
            self.send_header("Content-Disposition", "attachment; filename=made-up.txt")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        ASKED.append((self.command, self.path))
        self.send_response(404)
        self.end_headers()

    def log_message(self, *a):
        pass


PLACES = """() => {
  const b = document.querySelector("#pageBack button").getBoundingClientRect(), hits = [];
  for (const n of document.querySelectorAll("header, main > *, .stage-bar > *:not([hidden])")) {
    const r = n.getBoundingClientRect();
    if (r.width && r.height && r.left < b.right - 1 && r.right > b.left + 1 && r.top < b.bottom - 1 && r.bottom > b.top + 1) hits.push(n.className || n.tagName);
  }
  return { hits, inside: b.width > 0 && b.left >= 0 && b.right <= innerWidth && b.top >= 0 && b.bottom <= innerHeight, wide: document.documentElement.scrollWidth <= innerWidth };
}"""
SHIFT = """window.moved = []; new PerformanceObserver((l) => { for (const e of l.getEntries())
  if (e.sources.some((s) => s.node?.closest?.("main, #pageBack"))) window.moved.push(e.value); }).observe({ type: "layout-shift", buffered: true });"""


def run(p, origin, elsewhere):
    b = p.chromium.launch()
    blind = letters(b.new_page())
    ok(LETTERS, not blind, blind)
    errs = []

    def tab(**kw):
        pg = b.new_context(**kw).new_page()
        pg.on("pageerror", lambda e: errs.append(str(e)))
        return pg

    def settled(pg, path):
        pg.wait_for_url(origin + path)
        pg.wait_for_load_state("load")
        pg.wait_for_function("() => !document.documentElement.classList.contains('lg-asking')")

    def follow(pg, path):
        """As a person does: a link on the page."""
        pg.evaluate("(to) => { const a = document.createElement('a'); a.href = to; document.body.append(a); a.click(); }", path)
        settled(pg, path)

    def restored(pg):
        """The page as the browser gives a kept copy back: how the copy stands at once; then the page loaded anew."""
        ASKED.clear()
        at = pg.evaluate("""() => { window.copy = true; dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
          return { unseen: getComputedStyle(document.body).visibility === 'hidden', up: !!document.querySelector('#lgTransition.on') }; }""")
        try:
            pg.wait_for_function("() => !window.copy && !!window.madeUp && document.readyState === 'complete'", timeout=10000)
        except Exception:  # noqa: BLE001 - the rows after it judge the copy that is still there
            ok("the kept page was loaded anew", False, pg.evaluate("() => [location.href, document.readyState, document.documentElement.className]"))
        pg.wait_for_timeout(500)
        return at

    def shown(pg):
        return pg.locator("#pageBack button").is_visible()

    pg = tab()
    pg.goto(origin + "/overview")
    ok("opened directly: no button", not shown(pg))
    follow(pg, "/findings")
    ok("one page on: the button is there", shown(pg))
    pg.evaluate("() => { madeUp.tab = 'all'; scrollTo(0, 1500); }")
    follow(pg, "/settings")
    ASKED.clear()
    pg.locator("#pageBack button").click()
    settled(pg, "/findings")
    ok("it goes to the page before, asked for once more, by GET", ASKED == [("GET", "/findings")], ASKED)
    ok("...with the tab that was open", pg.evaluate("() => madeUp.tab") == "all")
    try:
        pg.wait_for_function("() => Math.abs(scrollY - 1500) < 3", timeout=5000)
        at = 1500
    except Exception:  # noqa: BLE001
        at = pg.evaluate("() => scrollY")
    ok("...and at the same spot", at == 1500, at)
    pg.wait_for_timeout(1500)
    pg.mouse.wheel(0, -4000)
    pg.wait_for_timeout(800)
    ok("...the person's own scroll is left alone", pg.evaluate("() => scrollY") < 100, pg.evaluate("() => scrollY"))
    pg.evaluate("() => { madeUp.tab = 'all'; }")
    follow(pg, "/settings")
    ASKED.clear()
    pg.go_back()
    settled(pg, "/findings")
    ok("the browser's own Back: the same tab, one page request", pg.evaluate("() => madeUp.tab") == "all" and ASKED == [("GET", "/findings")], ASKED)
    keys = pg.evaluate("() => Object.values(JSON.parse(sessionStorage.getItem('lg.back'))).flatMap((x) => Object.keys(x))")
    ok("kept in this tab: the mark, the spot, what the page hands over", set(keys) <= {"who", "y", "parts", "again"}, keys)
    pg.locator("#pageBack button").focus()
    pg.keyboard.press("Enter")
    settled(pg, "/overview")
    ok("Enter presses it; at the first page there is none", not shown(pg))
    ok("its name is Back", "Back" in (pg.locator("#pageBack button").text_content() or ""))

    pg.evaluate("() => { madeUp.tab = 'all'; scrollTo(0, 1500); }")
    at = restored(pg)
    ok("a page the browser kept: the copy is hidden at once, no cover on it", at == {"unseen": True, "up": False}, at)
    ok("...the page is loaded anew, with exactly one page request", ASKED == [("GET", "/overview")], ASKED)
    ok("...with the tab that was open", pg.evaluate("() => madeUp.tab") == "all")
    try:
        pg.wait_for_function("() => Math.abs(scrollY - 1500) < 3", timeout=5000)
        at = 1500
    except Exception:  # noqa: BLE001
        at = pg.evaluate("() => scrollY")
    ok("...and at the same spot", at == 1500, at)
    WHO[0] = "me|view|peace"
    restored(pg)
    ok("...with other rights now: one page request, as on a fresh visit", ASKED == [("GET", "/overview")] and pg.evaluate("() => madeUp.tab") == "open", ASKED)
    WHO[0] = "me|view"
    pg.reload()

    pg.goto(origin + "/admin")
    pg.locator("a").click()
    settled(pg, "/findings")
    ASKED.clear()
    pg.locator("#pageBack button").click()
    settled(pg, "/overview")
    ok("a refused page between is passed over", ASKED == [("GET", "/overview")], ASKED)
    follow(pg, "/findings")
    WHO[0] = "me|admin,view"
    follow(pg, "/settings")
    ok("a page opened with other rights is not offered", not shown(pg))
    WHO[0] = "me|view"

    def tabs(js):
        """What is noted after a tab in the address (#...), and after another one when the notes are gone, as a sign-out leaves them."""
        one = tab()
        one.route("**/static/js/page-back.js", lambda r: r.fulfill(body=js, content_type="application/javascript"))
        one.goto(origin + "/overview")
        got = []
        for gone, to in ((False, "#a"), (True, "#b")):
            got.append(one.evaluate("""async ([gone, to]) => { if (gone) sessionStorage.removeItem("lg.back"); location.hash = to; await new Promise((r) => setTimeout(r, 300));
              return Object.keys(JSON.parse(sessionStorage.getItem("lg.back")) || {}).length; }""", [gone, to]))
        one.context.close()
        return got
    script, check = text("static", "js", "page-back.js"), "if (read()[e.from.key]) note({});"
    at = tabs(script)
    ok("a tab in the address is noted as a page of its own; after a sign-out nothing is noted again", at == [2, 0], at)
    at = tabs(script.replace(check, "note({});"))
    ok("...planted: a page that notes it all the same is found", check in script and at == [2, 1], at)

    pg = tab()
    pg.goto(elsewhere + "/elsewhere")
    pg.evaluate("(to) => { document.getElementById('to').href = to; }", origin + "/findings?back=/admin")
    pg.locator("#to").click()
    settled(pg, "/findings?back=/admin")
    ok("from another site, with ?back= in the address: no button", not shown(pg))

    pg = tab()
    pg.goto(origin + "/overview")
    follow(pg, "/settings?unsaved")
    pg.locator("h2").first.click()                 # a browser asks only where the person has used the page
    asked = []

    def stay(d):
        asked.append(d.type)
        d.dismiss()
    pg.on("dialog", stay)
    pg.locator("#pageBack button").click()
    pg.wait_for_timeout(1500)
    ok("unsaved entries, no question window: the browser asks, the person stays", asked == ["beforeunload"] and pg.url == origin + "/settings?unsaved", (asked, pg.url))
    cover = """() => [document.documentElement.classList.contains('lg-leaving'), !!document.querySelector('#lgTransition')?.classList.contains('on'), sessionStorage.getItem('lg.arrive')]"""
    free = [False, False, None]
    ok("...no logo lies over the page, and the button is there", shown(pg) and pg.evaluate(cover) == free, pg.evaluate(cover))
    asked.clear()
    menu = "(to) => { const a = document.createElement('a'); a.href = to; document.body.append(a); a.click(); }"
    pg.evaluate(menu, "/findings")
    pg.wait_for_timeout(1500)
    ok("...the same by a menu entry", asked == ["beforeunload"] and pg.url == origin + "/settings?unsaved" and pg.evaluate(cover) == free, (asked, pg.url, pg.evaluate(cover)))

    own = tab()
    own.goto(origin + "/overview")
    follow(own, "/settings?typed")
    own.wait_for_function("() => window.LGConfirmList && window.LGDialogs")
    own.locator("h2").first.click()
    asked_too = []

    def leave_it(d):
        asked_too.append(d.type)
        d.accept()
    own.on("dialog", leave_it)

    def answered(words):
        """The page's question answered. By a press of the page's own: Playwright's click waits until the page it leads to is there."""
        own.locator("dialog[open] .cl-foot button", has_text=words).evaluate("(b) => { setTimeout(() => b.click()); }")

    def press(how, answer):
        """Back or a menu entry, then the page's own question answered; what lies over the page 1.5 s later."""
        if how == "Back":
            own.locator("#pageBack button").click()
        else:
            own.evaluate(menu, how)
        answered(answer)
        if answer == "Cancel":
            own.wait_for_timeout(1500)
            return own.url == origin + "/settings?typed" and shown(own) and own.locator("dialog[open]").count() == 0 and own.evaluate(cover) == free
        return None
    ok("unsaved entries: Back, and stay: the page asks, and nothing lies over it afterwards", press("Back", "Cancel"), (own.url, own.evaluate(cover)))
    ok("...a menu entry, and stay: the same", press("/findings", "Cancel"), (own.url, own.evaluate(cover)))

    up = [(0.1, "cover true,true,0.5"), (0.3, "cover true,true,1"), (2.9, "cover true,true,1")]
    ok("the rule for the logo: it may fade in; gone, fading out, see-through for long, or never read is found",
       [steady(x, 0) for x in (up, [], [*up, (3.0, "cover true,false,1")], [*up, (3.0, "cover true,true,0.9")], [(0.1, "cover true,true,0.5"), (1.2, "cover true,true,0.9"), (2.9, "cover true,true,1")], [(0.1, "cover false,false,0"), *up[1:]])] == [True] + [False] * 5)

    def let_go():
        note("the server lets the slow page go")
        LET_GO.set()

    def slow():
        """The page says itself what lies over it: Playwright is not asked before the server has let go. A read of its own is made after the
        3 s that are judged, for the list alone: whether it is answered while the next page is on its way."""
        ASKED.clear()
        LOG.clear()
        own.evaluate(WATCH)
        note("pressed: a menu entry, then Leave")
        press("/findings?slow", "Leave")
        until = time.monotonic() + 8
        while not ASKED and time.monotonic() < until:
            own.wait_for_timeout(50)
        own.wait_for_timeout(3000)
        there, end = own.url, note("3 s are over")
        start = next((t for t, what in LOG if what == "the server is asked for /findings?slow"), end)
        reads = [(t, what) for t, what in LOG if what.startswith("cover ") and start <= t <= end]
        times = [start, *(t for t, _ in reads), end]
        gap = max(b - a for a, b in zip(times, times[1:]))
        ok("...pressed again, and leave: the logo stays while the next page takes 3 s to answer", ASKED == [("GET", "/findings?slow")] and there == origin + "/settings?typed" and end - start >= 2.9 and gap < 1
           and steady(reads, start), (ASKED, there, f"{end - start:.1f} s, {len(reads)} reads, longest without one {gap:.1f} s", sorted({what for _, what in reads})))
        threading.Timer(1.5, let_go).start()
        note("Playwright asks the page")
        try:
            note(f"Playwright is answered: {own.evaluate(cover)}")
        except Exception as e:  # noqa: BLE001 - what it says is what is looked for
            note(f"Playwright is refused: {str(e).splitlines()[0]}")
        LET_GO.wait(5)
        settled(own, "/findings?slow")
        ok("...and it goes there, asked once, one page request", asked_too == [] and ASKED == [("GET", "/findings?slow")], (asked_too, ASKED))
    own.on("framenavigated", lambda frame: note(f"the page is now {frame.url}"))
    try:
        slow()
    except Exception as e:  # noqa: BLE001 - the rows after it run all the same
        ok("...the leaving runs to its end", False, repr(e))
        LET_GO.set()
        own.wait_for_timeout(1000)                 # a page still on its way comes in first
        own.goto(origin + "/findings?slow")
        asked_too.clear()
    print("       what happened, by one clock (the page gone before the server let go: the page's fault; only after it: a reading's):", *told(), sep="\n       ", flush=True)
    follow(own, "/settings?typed")
    own.wait_for_function("() => window.LGConfirmList && window.LGDialogs")
    own.locator("h2").first.click()
    ok("...Back, and stay", press("Back", "Cancel"), (own.url, own.evaluate(cover)))
    press("Back", "Leave")
    settled(own, "/findings?slow")
    ok("...Back again, and leave: it goes, asked once", asked_too == [], asked_too)
    for what, address in (("a file, which opens no page", "/made-up-file"), ("an address the browser opens elsewhere", "mailto:nobody@lg.example")):
        asked_too.clear()
        follow(own, "/settings?typed")
        own.wait_for_function("() => window.LGConfirmList && window.LGDialogs")
        own.locator("h2").first.click()
        own.evaluate("(to) => window.LGLoader.go(to)", address)
        answered("Leave")
        own.wait_for_timeout(3500)                 # the logo is drawn first, 2.5 s at the most
        still, before = own.url == origin + "/settings?typed", list(asked_too)
        own.keyboard.press("a")
        own.evaluate("() => { location.href = '/findings'; }")
        settled(own, "/findings")
        ok(f"Leave, to {what}: the page is still there, and what is entered then is asked about", still and before == [] and asked_too == ["beforeunload"], (still, before, asked_too))
    own.context.close()

    asked.clear()
    restored(pg)
    ok("a kept page with entries on it: loaded anew without a second question", asked == [] and ASKED == [("GET", "/settings?unsaved")], (asked, ASKED))

    for width, height in ((390, 844), (768, 1024), (1440, 900)):
        for path in KINDS:
            pg = tab(viewport={"width": width, "height": height})
            pg.add_init_script(SHIFT)
            pg.goto(origin + ("/overview" if path != "/overview" else "/settings"))
            follow(pg, path)
            pg.wait_for_function("() => !document.documentElement.classList.contains('lg-arriving')")
            at = pg.evaluate(PLACES)
            ok(f"{path} at {width} px: inside the window, over nothing", at["inside"] and at["wide"] and not at["hits"], at)
            ok("...the content does not move", pg.evaluate("() => window.moved") == [], pg.evaluate("() => window.moved"))
            if KINDS[path] == "services":
                on_top = pg.evaluate("""() => { const box = document.createElement("div"), b = document.querySelector("#pageBack button"), r = b.getBoundingClientRect();
                  box.className = "unsupported map-missing"; document.body.append(box); return b.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)); }""")
                ok("...the map's libraries missing: the button lies above that message", on_top)
            pg.context.close()
    ok("nothing was ever posted", not [a for a in ASKED if a[0] != "GET"], ASKED)
    ok("no script error", not errs, errs)
    b.close()


servers = [ThreadingHTTPServer(("127.0.0.1", 0), Pages) for _ in range(2)]
for srv in servers:
    threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    with sync_playwright() as p:
        run(p, *(f"http://127.0.0.1:{srv.server_address[1]}" for srv in servers))
finally:
    for srv in servers:
        srv.shutdown()
print(f"\n{checks - len(fails)} of {checks} Back button browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
