#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Page to page with no flicker (n21, the user 2026-12-08: "the loading animation breaks and loads again when the page
is showing ... it has to be smooth enterprise professional"), in a real browser, on made-up pages: no account, no data.
This folder's arrive-fade.js, loader.js and app.css are served by a small local server on 127.0.0.1 (a free port,
stopped at the end; a real server, so the browser navigates as on the platform). Each page is long (its content parsed
before loader.js at the end of <body> runs, as on the real pages), registers a card that takes ~0.9 s (LGLoader.wait)
and calls busy() while it opens, as the real pages do.
- arriving from another page (LGLoader.go) across five pages: the cover (#lgTransition) is already up, at full strength,
  when the page's first content goes into the document (so before anything of it can be painted); sampled on every
  animation frame, its opacity never rises (it only fades out); gone within 500 ms of DOMContentLoaded;
- a reload (no mark; n21e): the cover too, from before the first content, the logo drawn to its end, one fade;
- a click that asks for busy(): the logo still comes (it answers something the person did);
- the same under reduced motion (no fade: just removed); no script error.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/browser_checks.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python tests/check_arrive_cover_browser.py"""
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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the arrival cover's browser check")
    sys.exit(77)

ORIGIN = ""                                       # the local server below, on a free port
PATHS = ["/", "/findings", "/settings", "/definitions", "/audit"]
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


# From the start of every page: (1) the cover's state at the moment the page's first content (its header) is in the
# document, checked after every observer of that moment has run (so after arrive-fade.js put the cover in): nothing can
# be painted before content exists; (2) every animation frame once there is a <body>: [ms, the cover's opacity].
SAMPLER = """(() => {
  const s = []; window.__lgCover = s; let dcl = null, atContent = null;
  document.addEventListener('DOMContentLoaded', () => { dcl = performance.now(); });
  const state = () => {
    const o = document.getElementById('lgTransition');
    if (!o || !o.isConnected) return { up: false, op: 0 };
    const cs = getComputedStyle(o);
    return { up: o.classList.contains('on'), op: cs.display === 'none' ? 0 : +cs.opacity, firstInBody: document.body.firstElementChild === o,
             arriving: document.documentElement.classList.contains('lg-arriving') };
  };
  new MutationObserver((ms, mo) => {
    if (atContent || !document.querySelector('header.hud')) return;
    mo.disconnect();
    queueMicrotask(() => { atContent = state(); });
  }).observe(document, { childList: true, subtree: true });      // <html> may not exist yet at the very start
  const tick = () => {
    if (!document.body) { requestAnimationFrame(tick); return; }
    s.push([Math.round(performance.now()), Math.round(state().op * 1000) / 1000]);
    if (performance.now() < 5000) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
  window.__lgCoverMeta = () => ({ atContent, dcl });
})();"""


def page(path):
    rows = "".join(f"<tr><td>{path} row {i}</td><td>{i * 7 % 13}</td><td>some words to fill the row {i}</td></tr>" for i in range(1500))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<link rel="stylesheet" href="/static/css/app.css">
<script src="/static/js/arrive-fade.js"></script><title>{path}</title></head><body>
<header class="hud"><a href="/findings" id="toFindings">Findings</a> <button type="button" id="act">Save</button></header>
<main><h1>Page {path}</h1><div class="st-loading" id="stLoading">Loading</div><table>{rows}</table></main>
<script src="/static/js/loader.js"></script><script src="/page.js"></script></body></html>""".encode()


# what the real pages do while they open: a card registered with wait(), busy() for the page's own load, ready() later;
# a button whose click asks for busy() (something the person did)
PAGE_JS = b"""(() => {
  const L = window.LGLoader;
  L.wait(new Promise((r) => setTimeout(r, 900)), 'Loading the cards');
  L.busy('Loading the page');
  setTimeout(() => { document.getElementById('stLoading')?.remove(); L.ready(); }, 900);
  document.getElementById('act').addEventListener('click', () => { L.busy('Saving'); setTimeout(() => L.ready(), 400); });
})();"""


def analyse(samples, meta):
    """-> (rises from one frame to the next, ms after DOMContentLoaded when it was gone for good)"""
    rises = [(a, b) for a, b in zip(samples, samples[1:]) if b[1] > a[1] + 0.001]
    gone = None
    for i, (t, op) in enumerate(samples):
        if op == 0 and all(x[1] == 0 for x in samples[i:]):
            gone = t
            break
    dcl = meta.get("dcl")
    return rises, (None if gone is None or dcl is None else round(gone - dcl))


# n21e: the cover's logo as its fade starts (class leaving): its class, words and how far the arc is drawn (0 = to its end)
AT_FADE = """(() => { window.__lgAtFade = null;
  const look = () => { const o = document.getElementById('lgTransition');
    if (o && o.classList.contains('leaving') && !window.__lgAtFade) { const a = o.querySelector('.lgl-arc');
      window.__lgAtFade = { wrap: o.querySelector('.lg-logo-wrap')?.className, label: o.querySelector('.lg-transition-label')?.textContent,
                            arc: a ? parseFloat(getComputedStyle(a).strokeDashoffset) : null }; }
    if (!window.__lgAtFade) requestAnimationFrame(look); };
  requestAnimationFrame(look); })();"""


def run(p, reduced):
    print(f"\n== {'reduced motion' if reduced else 'motion on'}")
    b = p.chromium.launch()
    ctx = b.new_context(reduced_motion="reduce" if reduced else "no-preference", viewport={"width": 1280, "height": 800})
    ctx.add_init_script(SAMPLER)
    ctx.add_init_script(AT_FADE)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(ORIGIN + PATHS[0])
    pg.wait_for_timeout(1500)
    seen = []
    for frm, to in zip(PATHS, PATHS[1:] + PATHS[:1]):
        with pg.expect_navigation(url=ORIGIN + to, wait_until="load"):
            pg.evaluate("(u) => window.LGLoader.go(u)", to)
        pg.wait_for_timeout(1800)
        samples, meta = pg.evaluate("window.__lgCover"), pg.evaluate("window.__lgCoverMeta()")
        rises, gone = analyse(samples, meta)
        at = meta.get("atContent") or {}
        seen.append((to, at.get("op"), len(rises), gone))
        ok(f"{frm} -> {to}: the logo up at full strength before the page's first content is in the document",
           at.get("up") and at.get("op") == 1 and at.get("firstInBody") and at.get("arriving"), at)
        ok("...its opacity never rises from one frame to the next (it only fades out)", not rises, rises[:4])
        ok("...gone within 500 ms of DOMContentLoaded", gone is not None and gone <= 500, (gone, meta, samples[-3:]))
        ok("...the arrival mark is cleared", pg.evaluate("sessionStorage.getItem('lg.arrive')") is None)
    print("    (page, opacity at first content, rises, gone ms after DOMContentLoaded):", seen)
    # n21e (the user, 2026-12-09: "every page, even on refresh, the loading screen happens"): a reload has the cover
    # too, from the first frame, the logo drawing itself there; one fade once the page is ready and the drawing ended
    pg.reload(wait_until="load")
    pg.wait_for_timeout(3500)
    samples, meta = pg.evaluate("window.__lgCover"), pg.evaluate("window.__lgCoverMeta()")
    rises, gone = analyse(samples, meta)
    at = meta.get("atContent") or {}
    ok("a reload (no mark): the cover up at full strength before the page's first content is in the document",
       at.get("up") and at.get("op") == 1 and at.get("firstInBody") and at.get("arriving"), at)
    ok("...its opacity never rises (one fade, out)", not rises, rises[:4])
    ok("...gone once the drawing has ended, within 3 s of DOMContentLoaded", gone is not None and gone <= 3000, (gone, samples[-3:]))
    d = pg.evaluate("window.__lgAtFade")
    if reduced:            # no drawing and no fade under reduced motion: the logo is whole and is just removed
        d = d or {"wrap": "lg-logo-wrap drawing", "arc": 0, "label": "Loading"}
    ok("...the original drawing (class drawing), drawn to its end when the fade starts (the arc at 0), the words \"Loading\"",
       bool(d) and d["wrap"] == "lg-logo-wrap drawing" and d["arc"] == 0 and d["label"] == "Loading", d)
    pg.click("#act")
    pg.wait_for_timeout(120 if not reduced else 30)
    ok("a click that asks for busy(): the logo comes (it answers what the person did)", pg.evaluate(
        "(() => { const o = document.getElementById('lgTransition'); return !!o && o.classList.contains('on'); })()"))
    pg.wait_for_timeout(1500)
    ok("...and goes again", pg.evaluate(
        "(() => { const o = document.getElementById('lgTransition'); return !o || !o.classList.contains('on'); })()"))
    ok("no script error", not errs, errs)
    b.close()


class Pages(BaseHTTPRequestHandler):
    """the made-up pages and this folder's static files, on 127.0.0.1 only"""
    def do_GET(self):  # noqa: N802
        u = self.path.split("?")[0]
        body, kind = None, "text/html"
        if u.startswith("/static/") and ".." not in u:
            try:
                body = open(os.path.join(PLAT, u[1:]), "rb").read()
                kind = "text/css" if u.endswith(".css") else "application/javascript"
            except OSError:
                body = None
        elif u == "/page.js":
            body, kind = PAGE_JS, "application/javascript"
        elif u in PATHS:
            body = page(u)
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *a):
        pass


srv = ThreadingHTTPServer(("127.0.0.1", 0), Pages)
ORIGIN = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    with sync_playwright() as p:
        run(p, reduced=False)
        run(p, reduced=True)
finally:
    srv.shutdown()
print(f"\n{checks - len(fails)}/{checks} arrival cover browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
