#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The loading screen stays until the page's first content is in, at most 8 seconds (r26), for the map and the Executive
only (<body data-lg-hold-arrival> in their templates, LGLoader.holdArrival in static/js/loader.js, its callers app.js
and management.js), in a real browser.

In a platform copy (tests/lg_inproc.py: the copy's own data/, never the live one) app.py is imported and served on
127.0.0.1 at a free port with one made-up account (admin: it opens every page used here), on a TEST database
(tests/db_target.py: nothing set = skipped, a live port refused; port 27017 is refused here whatever is set). Answers are
made slower in the page itself (a planted delay on the page's own fetch, set for one arrival). Each page is opened as a
person opens it, from /account with LGLoader.go (which every header link calls), with NO user activation: every call
into a page goes through the DevTools protocol with userGesture false (Playwright's own evaluate counts as a gesture,
and busy() then showed its logo instead of the arrival's cover: run 130032). Each row's detail carries
navigator.userActivation.hasBeenActive. Times are the arriving page's own clock (ms from its start).

Rows. NEW = new behaviour, must FAIL on the files from before r26 (LG_ARRIVE_SERVE_DIR below); SAME = no regression,
may pass on both:
 0 SAME  no arrival carried a user activation (what makes the rows mean something)
 1 NEW   the Executive, /api/mgmt/comms 3 s late: the cover still up at 2.5 s; gone within 1 s of the answer
 1m NEW  the map, /api/stats 3 s late: the cover still up at 2.5 s
 2 NEW   the Executive, 20 s late: the cover gone at ARRIVE_MAX (8000 ms) +- 300 ms, 1 s or more before arrive-fade.js's
         SAFETY could; every card load() fills then has its loading line (cards and lines counted), and every
         Intelligence card (built by intelligence() from its own answer, after load()'s lines went up) has its content
 2c SAME ...and no cover comes back when the answer comes
 3 SAME  the page made its map, of the stand-ins below, and gave it layers (the map rows mean something)
 3a NEW  a tab that is not shown (visibilityState "hidden", no animation frames: the map's "idle" never comes),
         /api/stats 20 s late: the cover still up at 5 s
 3b SAME ...and gone when the tab is shown, ARRIVE_MAX at the latest
 3c SAME a tab not shown, nothing late: not held for the map's "idle"
 4 SAME  leaving the map and going Back leaves no cover up (live has no stuck cover either)
 4a NEW  ...and that Back is exactly one page request
 4b NEW  a page restored from the cache (pageshow, persisted) while its cover is held: the copy's cover down and the copy
         hidden at once, and the page loaded anew with exactly one page request (the Architect, 2026-12-29)
 4c SAME ...the loading screen of that load goes as on every load (ARRIVE_MAX at most) and never comes back
 5 SAME  reduced motion (Lite takes the same path, calm()): the cover goes at once although the answer is 3 s late
 5b NEW  ...holdArrival exists, is a no-op there and returns its promise
 6 SAME  the sign-in fade (mark "fade") on Definitions is unchanged (black while the wait() cards load, the logo as
         the fallback after ~1.5 s, gone once the cards are in)
 7 SAME  Definitions (wait() cards, every read 3 s late) loses the cover ~150 ms after arrive(), as before
 8a NEW  once the cover has gone, a late holdArrival raises nothing (a MutationObserver on #lgTransition)
 8b SAME ...nor do a late wait(), busy() without a click and the page's own load
 9 NEW   loader.js made to throw in ready() (served through the route): the cover gone by arrive-fade.js's SAFETY,
         10 s +- 300 ms
 10 NEW  the Executive with its page script (management.js) held by the route until 1.5 s after arrive(): the cover still
         up at 1.1 s, gone only after; the hold is declared in the markup, so script timing cannot release it early. Both
         times are read on the page's own clock: a hold counted from the script's request ran against arrive(), which
         comes later on a busy machine
 -- SAME no script error on any page (run before 9 and the negatives, which throw on purpose)
Negatives, a changed loader.js served in place of this one (each must make its check FAIL): holdArrival a pass-through
-> 1 (its second half: the markup's hold still keeps the cover, too long); ready() lets every hold go, as before r26 -> 1 and 1m, up
at 2.5 s; ARRIVE_MAX removed -> 2 (3b is an upper bound that arrive-fade.js's SAFETY also meets); busy() shown without a click -> 8b; wait() made to hold the arrival -> 7; the
markup's hold ignored -> 10.
LG_ARRIVE_SERVE_DIR=<folder> serves the loader.js, app.js, management.js and arrive-fade.js found in that folder (plain
names) instead of this platform's, to show the NEW rows failing on older files; the negatives then mean nothing.
Needs Playwright with Chromium (in .venv, or the test tools' Python ~/lg-shots/venv, which runs the browser part);
without either it is skipped (exit 77), which a release run (LG_NO_SKIP=1) counts as a failure. The map's
libraries (Mapbox GL, deck.gl) are stand-ins of this file (MAP_STANDIN): nothing outside this computer is asked.
tests/r26_count.py (not shipped) uses this file's browser helpers.
Run: .venv/bin/python tests/check_arrive_holds.py"""
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)            # the browser part runs with -I
from sees_letters import LETTERS, NOT_LOOSE, Loose, letters  # noqa: E402
PF = os.path.dirname(HERE)
UA = "Mozilla/5.0 (X11; Linux x86_64) lg-arrive-holds-check"
ARRIVE_MAX = 8000            # loader.js
SAFETY = 10000               # arrive-fade.js: ARRIVE_MAX + 2000
JS_FILES = ("loader.js", "app.js", "management.js", "arrive-fade.js")
# a page's first content (from the templates and page scripts, as tests/r26_driver.py): present = a visible match with
# text or children; changed = its text differs from the text it was first seen with (the server's "0")
CONDS = {"/network-communications": [["changed", "#kpiTotal"]], "/management": [["present", "#mgKpis > *"]]}

# ----------------------------------------------------------------------------------------------- the browser's part
# From the arriving page's first script on (before arrive-fade.js and loader.js): the planted slow answers and the
# hidden tab, both set for one arrival in sessionStorage ("ah.cfg"); arrive()'s moment; the cover's class changes; the
# moment the first content is in.
WATCH = r"""(() => {
  const CONDS = %CONDS%;
  let cfg = {};
  try { cfg = JSON.parse(sessionStorage.getItem('ah.cfg') || '{}'); sessionStorage.removeItem('ah.cfg'); } catch (e) {}
  const T = () => Math.round(performance.now());
  const w = { arrive: null, off: null, coverAt: null, content: null, recover: [], answered: [], persisted: null,
              delays: cfg.delays || [], hidden: !!cfg.hidden, first: {} };
  window.__ah = w;
  addEventListener('pageshow', (e) => { w.persisted = e.persisted; });
  // a read whose path matches a planted delay is answered that much later (loader.js binds this fetch as its own)
  const nf = window.fetch;
  window.fetch = function (input, init) {
    const url = String(typeof input === 'string' ? input : (input && input.url) || input);
    const path = url.replace(location.origin, '');
    const m = String((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    const d = m === 'GET' ? w.delays.find((x) => new RegExp(x[0]).test(path)) : null;
    const p = nf.apply(this, arguments);
    if (!d) return p;
    const later = (settle) => new Promise((ok) => setTimeout(() => { w.answered.push([path, T()]); ok(settle()); }, d[1]));
    return p.then((r) => later(() => r), (e) => later(() => Promise.reject(e)));
  };
  // a tab that is not shown: "hidden", and no animation frames for the page until it is shown (w.show())
  if (w.hidden) {
    let hidden = true; const q = []; const raf = window.requestAnimationFrame.bind(window);
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') });
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
    window.requestAnimationFrame = (f) => { if (!hidden) return raf(f); q.push(f); return 0; };
    w.show = () => { hidden = false; document.dispatchEvent(new Event('visibilitychange')); for (const f of q.splice(0)) raf(f); };
  }
  // arrive()'s moment
  let lg;
  Object.defineProperty(window, 'LGLoader', { configurable: true, enumerable: true, get() { return lg; }, set(v) {
    lg = v; try { const a = v.arrive; v.arrive = function () { w.arrive = T(); return a.apply(this, arguments); }; } catch (e) {} } });
  // the cover: up = on and not leaving; off = when it first stopped being up; recover = every time it was up again after
  const up = (o) => o.classList.contains('on') && !o.classList.contains('leaving');
  const watch = (o) => {
    w.coverAt = T();
    if (!up(o)) w.off = T();
    new MutationObserver(() => {
      if (!up(o)) { if (w.off == null) w.off = T(); }
      else if (w.off != null) w.recover.push(T());
    }).observe(o, { attributes: true, attributeFilter: ['class'] });
  };
  const find = new MutationObserver(() => { const o = document.getElementById('lgTransition'); if (o) { find.disconnect(); watch(o); } });
  find.observe(document, { childList: true, subtree: true });
  const vis = (e) => !!e && (e.offsetWidth > 0 || e.offsetHeight > 0) && getComputedStyle(e).visibility !== 'hidden';
  // the first content: looked for on every change of the document and every 20 ms, until it is in
  const C = CONDS[location.pathname] || [];
  const cond = () => C.length > 0 && C.every(([k, sel]) => {
    const els = [...document.querySelectorAll(sel)];
    if (k === 'present') return els.some((e) => vis(e) && ((e.textContent || '').trim().length > 0 || e.childElementCount > 0));
    const e = els[0]; if (!e) return false; const tx = (e.textContent || '').trim();
    if (!(sel in w.first)) w.first[sel] = tx; return vis(e) && tx !== w.first[sel]; });
  if (C.length) {
    let mo2 = null, iv = null;
    const look = () => { if (w.content == null && document.body && cond()) { w.content = T(); if (mo2) mo2.disconnect(); clearInterval(iv); } };
    mo2 = new MutationObserver(look); mo2.observe(document, { childList: true, subtree: true, characterData: true });
    iv = setInterval(look, 20);
  }
  w.up = () => { const o = document.getElementById('lgTransition'); return !!o && up(o); };
  w.label = () => (document.querySelector('#lgTransition .lg-transition-label') || {}).textContent || '';
  w.lines = () => [...document.querySelectorAll('.mg-card-load.on, .st-loading, .lg-pane-loading, .i-loading, .svc-loading, .kbn-loading, .mp-loading, .lg-loading')]
    .filter(vis).length;
  // the Executive's cards that load() fills, and how many of them show their loading line. The Intelligence cards
  // (.mg-intel-card) are not load()'s: intelligence() (management.js) builds them from their own answer
  // (/api/intelligence/totals) after load() has put its lines up, already drawn; they are counted apart, with how
  // many of them have their content in (a heading and the days' steps)
  w.cards = () => { const cs = [...document.querySelectorAll('.mg-card:not(.mg-intel-card), .mg-kpi')].filter(vis);
    const ic = [...document.querySelectorAll('.mg-intel-card')].filter(vis);
    return { cards: cs.length, with_line: cs.filter((c) => vis(c.querySelector(':scope > .mg-card-load.on'))).length,
             intel: ic.length, intel_drawn: ic.filter((c) => (c.querySelector('h2')?.textContent || '').trim() && c.querySelector('.mg-steps')?.childElementCount > 0).length }; };
})();""".replace("%CONDS%", json.dumps(CONDS))

# Stand-ins for the map's two libraries (Mapbox GL, deck.gl), before any script of the page: what app.js calls of them, no
# more. The map draws nothing, but keeps the libraries' order: style.load, load, then "idle" two pictures after the last
# change, through requestAnimationFrame, so never in a tab that is not shown (as the real one). The libraries' own files
# are never asked for (local_only), so no row waits for a site on the internet.
MAP_STANDIN = r"""(() => {
  const heard = () => { const on = {}; return {
    on(k, f) { (on[k] = on[k] || []).push(f); return this; },
    off(k, f) { on[k] = (on[k] || []).filter((x) => x !== f && x.once !== f); return this; },
    once(k, f) { const g = (e) => { this.off(k, g); f(e); }; g.once = f; return this.on(k, g); },
    fire(k, e) { for (const f of [...(on[k] || [])]) f(e || { type: k }); } }; };
  class Box { constructor(a, b) { this.a = [...a]; this.b = [...b]; }
    extend(p) { this.a = this.a.map((v, i) => Math.min(v, p[i])); this.b = this.b.map((v, i) => Math.max(v, p[i])); return this; }
    getWest() { return this.a[0]; } getSouth() { return this.a[1]; } getEast() { return this.b[0]; } getNorth() { return this.b[1]; }
    contains(p) { return p.every((v, i) => v >= this.a[i] && v <= this.b[i]); } }
  class Map { constructor(o) {
      Object.assign(this, heard(), { at: { bearing: o.bearing || 0 }, waits: 0, box: document.getElementById(o.container), canvas: document.createElement("canvas") });
      this.box.append(this.canvas); made.maps++;
      setTimeout(() => { this.fire("style.load"); this.fire("load"); this.triggerRepaint(); }, 20); }
    triggerRepaint() { const n = ++this.waits; requestAnimationFrame(() => requestAnimationFrame(() => { if (n === this.waits) { made.idle++; this.fire("idle"); } })); return this; }
    addControl() { return this; } getContainer() { return this.box; } getCanvas() { return this.canvas; }
    setPaintProperty() { return this.triggerRepaint(); } setFog() { return this.triggerRepaint(); } resize() { return this.triggerRepaint(); }
    fitBounds(b, o) { return this.easeTo(o || {}); } easeTo(o) { if ("bearing" in o) this.at.bearing = o.bearing; return this.triggerRepaint(); }
    setBearing(b) { this.at.bearing = b; return this; } getBearing() { return this.at.bearing; } getBounds() { return new Box([-180, -85], [180, 85]); }
    project([x, y]) { return { x: (x + 180) / 360 * this.box.clientWidth, y: (90 - y) / 180 * this.box.clientHeight }; }
    isEasing() { return false; } isZooming() { return false; } isRotating() { return false; } isMoving() { return false; } }
  const made = window.__mapMade = { maps: 0, idle: 0, layers: 0 };
  class Layer { constructor(o) { this.id = o.id; this.props = o; } }
  window.mapboxgl = { Map, LngLatBounds: Box, NavigationControl: class {} };
  window.deck = { PathLayer: Layer, ScatterplotLayer: Layer, PathStyleExtension: class {},
    MapboxOverlay: class { setProps(o) { if (o.layers) made.layers = Math.max(made.layers, o.layers.length); } pickObject() { return null; } } };
})();"""
OUTSIDE = re.compile(r"^https?://(?!127\.0\.0\.1[:/])")        # any address but the server of this check


def local_only(ctx, asked):
    """The stand-ins for the map's libraries, and every address outside this computer refused at once and noted in asked."""
    def refuse(route):
        asked.add(route.request.url.split("?", 1)[0][:120])
        route.abort()
    ctx.add_init_script(MAP_STANDIN)
    ctx.route(OUTSIDE, refuse)


STATE = """() => { const w = window.__ah; if (!w) return null;
  return { path: location.pathname, arrive: w.arrive, off: w.off, cover_at: w.coverAt, content: w.content, recover: w.recover.slice(),
           answered: w.answered.slice(), up: w.up(), label: w.label(), lines: w.lines(), cards: w.cards(), persisted: w.persisted,
           act: navigator.userActivation ? navigator.userActivation.hasBeenActive : null,
           fadein: document.documentElement.classList.contains('lg-fadein'),
           arriving: document.documentElement.classList.contains('lg-arriving'), leaving: document.documentElement.classList.contains('lg-leaving'),
           map: window.__mapMade || null, now: Math.round(performance.now()) }; }"""


class Tab:
    """One page, driven with NO user activation: every call into it goes through the DevTools protocol's
    Runtime.evaluate with userGesture false (Playwright's evaluate and wait_for_function count as a user gesture)."""

    def __init__(self, ctx, pg):
        self.ctx, self.pg = ctx, pg
        self.cdp = ctx.new_cdp_session(pg)
        self.held = []                     # new_tab's slow_js: the requests held; None once let go

    def ev(self, fn, arg=None):
        r = self.cdp.send("Runtime.evaluate", {"expression": f"({fn})({json.dumps(arg)})", "returnByValue": True,
                                                "awaitPromise": True, "userGesture": False})
        if r.get("exceptionDetails"):
            d = r["exceptionDetails"]
            raise RuntimeError(str((d.get("exception") or {}).get("description") or d.get("text") or "error")[:300])
        return (r.get("result") or {}).get("value")

    def state(self):
        return self.ev(STATE)

    def until(self, fn, arg=None, timeout=40000):
        end = time.time() + timeout / 1000
        while True:
            try:
                if self.ev(fn, arg):
                    return True
            except Exception:              # noqa: BLE001 (between two documents: asked again)
                pass
            if time.time() > end:
                raise TimeoutError(f"waited {timeout} ms for {fn[:90]}")
            self.pg.wait_for_timeout(50)

    def at(self, ms):
        """until the page's own clock reads ms"""
        self.until("(t) => performance.now() >= t", ms, timeout=int(ms) + 40000)

    def let_go(self):
        """the held script goes on to whatever serves it, and so does any later request for it"""
        held, self.held = self.held, None
        for route in held:
            route.fallback()

    def close(self):
        try:
            if self.held:                  # a scenario that broke off before let_go
                self.let_go()
            self.ctx.close()
        except Exception:                  # noqa: BLE001
            pass


def served(sd):
    """{name: text} of the page scripts found in folder sd (LG_ARRIVE_SERVE_DIR)"""
    out = {}
    for n in JS_FILES:
        if sd and os.path.isfile(os.path.join(sd, n)):
            out[n] = open(os.path.join(sd, n), encoding="utf-8").read()
    return out


def new_tab(b, tok, ua, serve, errors, reduced=False, loader=None, slow_js=None):
    ctx = b.new_context(user_agent=ua, viewport={"width": 1400, "height": 900},
                        reduced_motion="reduce" if reduced else "no-preference")
    ctx.add_cookies([{"name": "lg_session", "value": tok, "domain": "127.0.0.1", "path": "/"}])
    ctx.add_init_script("try { localStorage.setItem('lg.tour.never', '1') } catch (e) {}")
    ctx.add_init_script(WATCH)
    local_only(ctx, outside)
    files = dict(serve)
    if loader is not None:
        files["loader.js"] = loader

    # a handler of one argument: Playwright passes (route, request) to one of two, which would put the request in a
    # body=body default (run 125837: "Object of type Request is not JSON serializable")
    def handler(body):
        return lambda route: route.fulfill(status=200, body=body, content_type="application/javascript; charset=utf-8",
                                           headers={"Cache-Control": "no-store"})
    for name, body in files.items():
        ctx.route(f"**/static/js/{name}*", handler(body))
    if slow_js:
        # registered last, so asked first: the script held until t.let_go(), then whatever serves it (the file above, or the server)
        ctx.route(f"**/static/js/{slow_js}*", lambda route: route.fallback() if t.held is None else t.held.append(route))
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)[:200]))
    t = Tab(ctx, pg)
    return t


def arrive(t, origin, path, cfg=None, fade=False, acts=None):
    """path opened from /account with LGLoader.go (fade: as right after signing in), no user activation;
    -> arrive()'s moment on the arrived page"""
    t.pg.goto(origin + "/account", wait_until="load", timeout=60000)
    t.pg.wait_for_timeout(1200)
    t.ev("(c) => { sessionStorage.setItem('ah.cfg', JSON.stringify(c)); return true; }", cfg or {})
    if fade:
        t.ev("() => { sessionStorage.setItem('lg.arrive', 'fade'); return true; }")
        t.pg.goto(origin + path, wait_until="commit", timeout=60000)
    else:
        with t.pg.expect_navigation(wait_until="commit", timeout=60000):
            t.ev("(u) => { window.LGLoader.go(u); return true; }", path)
    t.until("(p) => location.pathname === p && !!window.__ah && window.__ah.arrive != null", path)
    s = t.state()
    if acts is not None:
        acts.append([path, s["act"]])
    return s["arrive"]


def warm(b, origin, tok, ua, errors):
    """the days in memory and the scripts cached, as in daily use (tests/r26_driver.py)"""
    t = new_tab(b, tok, ua, {}, errors)
    try:
        for path in ("/network-communications", "/management", "/definitions"):
            t.pg.goto(origin + path, wait_until="load", timeout=120000)
            t.pg.wait_for_timeout(8000)
            print("WARM", path, flush=True)
    finally:
        t.close()


fails, checks, errors, acts = [], 0, [], []
whys, outside = [], set()      # what each failed row measured, said again at the end (a suite keeps the last lines only); the outside addresses refused


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
        whys.append(f"  why: {label[:60]}: {str(info)[:900]}")
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" else ""), flush=True)
    return bool(cond)


def negative_caught(r, key=None):
    """A negative row's verdict: the changed file is caught only when the scenario answered and one of its own rows (the
    row named by key, when given) came out false. A scenario that broke ({"error": ...}), a row it never reported, or an
    answer with no row at all is not a catch (before, each counted as one: a negative could pass on a crash)."""
    if key:
        r = {key: r[key]} if key in r else {}
    vals = [v for v in r.values() if isinstance(v, bool)]
    return bool(vals) and not all(vals)


def negative_verdict_ok():
    """The verdict on made-up answers (tests/check_arrive_logo_loop.py uses it too)."""
    return (not negative_caught({"error": "broke"}) and not negative_caught({"error": "broke"}, "L1")
            and not negative_caught({"L2": False}, "L1") and not negative_caught({"x": "text"})
            and negative_caught({"a": True, "b": False}) and negative_caught({"L1": False, "L2": True}, "L1"))


def up_through(s, a, ms):
    """the cover stayed up until ms after arrive(), by the page's own record (WATCH: off); s is read after that
    moment, and how long after changes nothing"""
    if s["off"] is None:
        return s["up"]
    return s["cover_at"] is not None and s["off"] - a >= ms


MGMT = ["^/api/mgmt/comms(\\?|$)"]
STATS = ["^/api/stats(\\?|$)"]
ALL_API = ["^/api/"]


def delays(rxs, ms):
    return [[rx, ms] for rx in rxs]


def driver(origin, ck, ua):
    from playwright.sync_api import sync_playwright
    tok = open(ck, encoding="utf-8").read().strip()
    sd = os.environ.get("LG_ARRIVE_SERVE_DIR", "")
    serve = served(sd)
    if serve:
        print(f"serving from {sd}: {sorted(serve)}", flush=True)
    loader_src = serve.get("loader.js") or open(os.path.join(PF, "static", "js", "loader.js"), encoding="utf-8").read()

    def tab(b, **k):
        return new_tab(b, tok, ua, serve, errors, **k)

    def go(t, path, cfg=None, fade=False):
        return arrive(t, origin, path, cfg, fade, acts)

    def act(s):
        return {"user activation": s.get("act")} if s else {}

    # ---- the scenarios: each returns {check: passed}; the negatives run them again with a changed loader.js
    def slow3(b, loader=None, say=True):
        t = tab(b, loader=loader)
        try:
            a = go(t, "/management", {"delays": delays(MGMT, 3000)})
            t.at(a + 2500)
            s1 = t.state()
            t.until("() => window.__ah.answered.some((x) => x[0].startsWith('/api/mgmt/comms'))")
            ans = [x[1] for x in t.state()["answered"] if x[0].startswith("/api/mgmt/comms")][0]
            t.at(ans + 1200)
            s2 = t.state()
        finally:
            t.close()
        off = s2["off"]
        r = {"up at 2.5 s": up_through(s1, a, 2500) and not s1["leaving"],
             "gone within 1 s of the answer": off is not None and off >= ans - 50 and off - ans <= 1000}
        if say:
            ok("1. NEW the Executive, its answer 3 s late: the cover still up at 2.5 s after arrive()", r["up at 2.5 s"],
               {**act(s1), "arriving": s1["arriving"], "label": s1["label"], "off": s1["off"], "arrive": a})
            ok("...and gone within 1 s of the answer", r["gone within 1 s of the answer"],
               {"answer": ans, "off": off, "arrive": a, "content": s2["content"], **act(s2)})
        return r

    def slow_map(b, loader=None, say=True):
        t = tab(b, loader=loader)
        try:
            a = go(t, "/network-communications", {"delays": delays(STATS, 3000)})
            t.at(a + 2500)
            s1 = t.state()
        finally:
            t.close()
        r = {"up at 2.5 s": up_through(s1, a, 2500)}
        if say:
            ok("1m. NEW the map, /api/stats 3 s late: the cover still up at 2.5 s after arrive()", r["up at 2.5 s"],
               {**act(s1), "off": s1["off"], "arrive": a, "label": s1["label"]})
        return r

    def limit20(b, loader=None, say=True):
        t = tab(b, loader=loader)
        try:
            a = go(t, "/management", {"delays": delays(MGMT, 20000)})
            t.until("() => window.__ah.off != null", timeout=30000)
            s1 = t.state()
            t.at(s1["off"] + 600)
            s2 = t.state()
            t.until("() => window.__ah.answered.length > 0", timeout=40000)
            ans = t.state()["answered"][0][1]
            t.at(ans + 1500)
            s3 = t.state()
        finally:
            t.close()
        dt = s1["off"] - a
        c = s2["cards"] or {}
        # at ARRIVE_MAX after arrive(), and well before arrive-fade.js's SAFETY (10 s from the cover's first frame) could
        # have taken it down: so it was loader.js's limit that let it go, not the safety
        before_safety = s1["cover_at"] is not None and s1["off"] <= s1["cover_at"] + SAFETY - 1000
        r = {"gone at ARRIVE_MAX": abs(dt - ARRIVE_MAX) <= 300 and before_safety,
             "every card has its loading line": c.get("cards", 0) > 0 and c.get("with_line") == c.get("cards")
                                                and c.get("intel_drawn") == c.get("intel"),
             "no cover back": not s3["recover"] and not s3["up"]}
        if say:
            ok(f"2. NEW the same answer 20 s late: the cover gone at ARRIVE_MAX ({ARRIVE_MAX} ms) +- 300 ms, at least 1 s "
               f"before arrive-fade.js's SAFETY ({SAFETY} ms from the cover's first frame)", r["gone at ARRIVE_MAX"],
               {"off - arrive": dt, "off - cover in": None if s1["cover_at"] is None else s1["off"] - s1["cover_at"], **act(s1)})
            ok("...NEW once it has gone, no Executive card is empty without a loading line (load()'s cards / with a line; "
               "the Intelligence cards, drawn from their own answer / with their content)",
               r["every card has its loading line"], {"cards": c.get("cards"), "with a loading line": c.get("with_line"),
                                                      "lines on the page": s2["lines"], "Intelligence cards": c.get("intel"),
                                                      "drawn": c.get("intel_drawn")})
            ok("2c. SAME ...and no cover comes back when the answer comes", r["no cover back"], {"recover": s3["recover"], "up": s3["up"]})
        return r

    def background(b, loader=None, say=True):
        r = {}
        t = tab(b, loader=loader)
        try:
            a = go(t, "/network-communications", {"hidden": True, "delays": delays(STATS, 20000)})
            t.at(a + 5000)
            s0 = t.state()
            t.at(a + 10000)
            s1 = t.state()
            t.ev("() => { window.__ah.show(); return true; }")
            t.pg.wait_for_timeout(400)
            s2 = t.state()
        finally:
            t.close()
        made = s2["map"] or {}      # once shown: a tab that is not shown draws nothing
        r["map drawn"] = made.get("maps") == 1 and made.get("layers", 0) > 0
        r["held while hidden"] = up_through(s0, a, 5000)
        r["gone when shown"] = s1["off"] is not None and s1["off"] - a <= ARRIVE_MAX + 300 and not s2["up"]
        t = tab(b, loader=loader)
        try:
            a2 = go(t, "/network-communications", {"hidden": True})
            t.until("() => window.__ah.off != null", timeout=30000)
            s3 = t.state()
        finally:
            t.close()
        r["idle not waited for"] = s3["off"] - a2 < ARRIVE_MAX - 1000
        if say:
            ok("3. SAME the page made its map and gave it layers (the map rows mean something)", r["map drawn"], made)
            ok("3a. NEW a tab not shown, /api/stats 20 s late: the cover still up at 5 s", r["held while hidden"],
               {"up at 5 s": s0["up"], "off": s0["off"], "arrive": a, **act(s0)})
            # an upper bound only, so it cannot prove ARRIVE_MAX: live (no hold) passes it, and with the limit taken
            # out, arrive-fade.js's SAFETY (10 s from the cover's first frame, which in a tab not shown can come 1.3 s
            # and more before arrive()) also lands inside it. The limit's own row is 2 (and its negative).
            ok("3b. SAME ...and gone when the tab is shown, ARRIVE_MAX at the latest", r["gone when shown"],
               {"off - arrive": None if s1["off"] is None else s1["off"] - a,
                "off - cover in": None if s1["off"] is None or s1["cover_at"] is None else s1["off"] - s1["cover_at"],
                "arrive - cover in": None if s1["cover_at"] is None else a - s1["cover_at"], "up after shown": s2["up"]})
            ok("3c. SAME a tab not shown, nothing late: not held for the map's \"idle\" (gone well before ARRIVE_MAX)",
               r["idle not waited for"], {"off - arrive": s3["off"] - a2, "content - arrive": None if s3["content"] is None else s3["content"] - a2, **act(s3)})
        return r

    def page_requests(t):
        """The pages this tab asks for from now on (not the parts inside them)."""
        got = []
        t.pg.on("request", lambda q: got.append(q.url) if q.is_navigation_request() and q.frame == t.pg.main_frame else None)
        return got

    def back(b):
        t = tab(b)
        try:
            go(t, "/network-communications")
            t.until("() => window.__ah.off != null", timeout=30000)
            t.pg.wait_for_timeout(800)
            with t.pg.expect_navigation(wait_until="load", timeout=60000):
                t.ev("() => { window.LGLoader.go('/account'); return true; }")
            t.pg.wait_for_timeout(1500)
            asked = page_requests(t)
            t.pg.go_back(wait_until="commit", timeout=60000)
            t.pg.wait_for_timeout(1500)
            s1 = t.state()
            t.pg.wait_for_timeout(ARRIVE_MAX)
            s2 = t.state()
        finally:
            t.close()
        ok("4. SAME (live has no stuck cover either) leaving the map and going Back: no cover left up, 1.5 s after and once "
           "ARRIVE_MAX has passed", s2 is not None and not s2["up"] and not s2["leaving"] and not s2["arriving"],
           {"after 1.5 s": s1, "later": s2, "restored from the cache": (s1 or {}).get("persisted")})
        ok("4a. NEW ...and that Back is exactly one page request", asked == [origin + "/network-communications"], asked)
        t = tab(b)
        try:
            a = go(t, "/management", {"delays": delays(MGMT, 20000)})
            t.at(a + 1500)
            s0 = t.state()
            asked = page_requests(t)
            s1 = t.ev("() => { window.__copy = true; dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })); "
                      "return { up: window.__ah.up(), unseen: getComputedStyle(document.body).visibility === 'hidden' }; }")
            t.until("() => !window.__copy && !!window.__ah && window.__ah.arrive != null")
            a = t.state()["arrive"]
            t.at(a + ARRIVE_MAX + 1500)
            s2 = t.state()
        finally:
            t.close()
        ok("4b. NEW a page restored from the cache while its cover is held (pageshow, persisted): its cover down and the copy hidden at "
           "once, the page loaded anew with exactly one page request", s0["up"] and not s1["up"] and s1["unseen"] and asked == [origin + "/management"],
           {"held before": s0["up"], "at once": s1, "asked": asked, **act(s0)})
        ok("4c. SAME ...the loading screen of that load goes (ARRIVE_MAX at most) and never comes back", s2["off"] is not None and s2["off"] - a <= ARRIVE_MAX + 300
           and not s2["recover"] and not s2["up"], {"off - arrive": None if s2["off"] is None else s2["off"] - a, "recover": s2["recover"], "up": s2["up"]})

    def reduced(b):
        t = tab(b, reduced=True)
        try:
            a = go(t, "/management", {"delays": delays(MGMT, 3000)})
            t.until("() => window.__ah.off != null", timeout=30000)
            s1 = t.state()
            same = t.ev("""() => { const L = window.LGLoader;
              if (typeof L.holdArrival !== 'function') return 'holdArrival is missing';
              const p = new Promise(() => {}); return L.holdArrival(p, 'a check') === p; }""")
            t.pg.wait_for_timeout(1500)
            s2 = t.state()
        finally:
            t.close()
        ok("5. SAME reduced motion, the Executive's answer 3 s late: the cover goes at once (within 300 ms of arrive())",
           s1["off"] - a <= 300, {"off - arrive": s1["off"] - a, **act(s1)})
        ok("5b. NEW ...holdArrival exists, is a no-op there that returns its promise, and raises nothing",
           same is True and not s2["recover"] and not s2["up"], {"holdArrival": same, "recover": s2["recover"]})

    def fade(b):
        t = tab(b)
        try:
            a = go(t, "/definitions", {"delays": delays(ALL_API, 3000)}, fade=True)
            t.at(a + 1000)
            s1 = t.state()
            t.at(a + 2000)
            s2 = t.state()
            t.until("() => window.__ah.off != null", timeout=30000)
            s3 = t.state()
        finally:
            t.close()
        ok("6. SAME the sign-in fade: the black stays at 1 s while the cards load, no logo yet", s1["fadein"] and not s1["up"], s1)
        ok("...SAME the logo comes as the fallback after ~1.5 s (\"Opening Looking Glass\")", s2["up"] and s2["label"] == "Opening Looking Glass",
           {"up": s2["up"], "label": s2["label"]})
        last = max([x[1] for x in s3["answered"]] or [0])
        ok("...SAME and goes once the cards are in (after their 3 s answers, not at 150 ms)",
           s3["off"] is not None and 2500 <= s3["off"] - a <= 9000, {"off - arrive": s3["off"] - a, "last answer - arrive": last - a})

    def unchanged(b, loader=None, say=True):
        t = tab(b, loader=loader)
        try:
            a = go(t, "/definitions", {"delays": delays(ALL_API, 3000)})
            t.until("() => window.__ah.off != null", timeout=30000)
            s1 = t.state()
        finally:
            t.close()
        r = {"as before": s1["off"] - a <= 700}
        if say:
            ok("7. SAME Definitions (wait() cards, every read 3 s late): the cover goes ~150 ms after arrive(), as before",
               r["as before"], {"off - arrive": s1["off"] - a, **act(s1)})
        return r

    def norecover(b, loader=None, say=True):
        t = tab(b, loader=loader)
        try:
            go(t, "/management")
            t.until("() => window.__ah.off != null", timeout=30000)
            t.pg.wait_for_timeout(600)
            hold = t.ev("""() => { const L = window.LGLoader;
              if (typeof L.holdArrival !== 'function') return 'holdArrival is missing';
              L.holdArrival(new Promise((r) => setTimeout(r, 1500)), 'late'); return 'called'; }""")
            t.pg.wait_for_timeout(2000)
            sa = t.state()
            t.ev("""() => { const L = window.LGLoader;
              L.wait(new Promise((r) => setTimeout(r, 1500)));
              L.busy('Loading the figures');
              const d = document.getElementById('mgDay'); if (d) d.dispatchEvent(new Event('change')); return true; }""")
            t.pg.wait_for_timeout(2500)
            sb = t.state()
        finally:
            t.close()
        r = {"8a": hold == "called" and not sa["recover"] and not sa["up"],
             "8b": len(sb["recover"]) == len(sa["recover"]) and not sb["up"]}
        if say:
            ok("8a. NEW once gone, no cover comes back: a late holdArrival raises nothing", r["8a"],
               {"holdArrival": hold, "recover": sa["recover"], "up": sa["up"], **act(sa)})
            ok("8b. SAME ...nor a late wait(), busy() without a click, the page's own load", r["8b"],
               {"recover": sb["recover"], "up": sb["up"], **act(sb)})
        return r

    def slow_script(b, loader=None, say=True):
        t = tab(b, loader=loader, slow_js="management.js")
        try:
            a = go(t, "/management")
            t.at(a + 1100)
            s1 = t.state()
            t.at(a + 1500)
            t.let_go()
            t.until("() => window.__ah.off != null", timeout=30000)
            s2 = t.state()
            js_in = t.ev("() => { const e = performance.getEntriesByType('resource').find((x) => "
                         "x.name.includes('/static/js/management.js')); return e ? Math.round(e.responseEnd) : null; }")
        finally:
            t.close()
        # judged on the page's own record (WATCH: off = the moment the cover first stopped being up, from a
        # MutationObserver), not on a sample read "at 1.1 s": the late management.js, when it was held 1 s from its request, arrived ~1 s after arrive() and
        # runs and fills the first content on the main thread, so a DevTools read queued for 1.1 s is answered only
        # after the content is in and the cover has gone (suitefix, three runs on the test machine: off 1124-1137 ms,
        # content 1121-1136 ms, the sample "not up" 3 of 3). Up through 1.1 s = off at 1100 ms or later; gone only after
        # the content = off no earlier than the content (20 ms: the content's own look-up interval); never back up.
        off_a = None if s2["off"] is None else s2["off"] - a
        content_a = None if s2["content"] is None else s2["content"] - a
        r = {"held past the late script": off_a is not None and off_a >= 1100 and content_a is not None
             and off_a >= content_a - 20 and not s2["recover"]}
        if say:
            ok("10. NEW the Executive's page script held until 1.5 s after arrive(): the cover still up at 1.1 s and gone only after it "
               "(the hold is declared in the markup)", r["held past the late script"],
               {"off - arrive": off_a, "content - arrive": content_a, "recover": s2["recover"],
                "management.js in - arrive": None if js_in is None else js_in - a,
                "sampled up at 1.1 s (information only)": s1["up"], **act(s1)})
        return r

    def throw_ready(b):
        src = changed("    ready() {\n", "    ready() {\n      throw new Error('r26 check: ready() made to throw');\n")
        if src is None:
            ok("9. NEW loader.js made to throw in ready(): its anchor is in loader.js", False, "anchor not found")
            return
        t = tab(b, loader=src)
        try:
            go(t, "/definitions")
            t.until("() => window.__ah.off != null", timeout=SAFETY + 20000)
            s = t.state()
        finally:
            t.close()
        hi = (s["cover_at"] or 0) + SAFETY + 300
        ok(f"9. NEW loader.js made to throw in ready(): the cover gone by arrive-fade.js's SAFETY ({SAFETY} ms) +- 300 ms",
           s["off"] is not None and SAFETY - 300 <= s["off"] <= hi, {"off": s["off"], "cover in at": s["cover_at"], "latest": hi})

    def changed(anchor, repl):
        return loader_src.replace(anchor, repl, 1) if anchor in loader_src else None

    def safely(fn, b, label):
        """a scenario that could not run is a FAIL row with its error, never a crash"""
        try:
            fn(b)
        except Exception as e:             # noqa: BLE001
            ok(f"{label}: ran to its end", False, str(e)[:400])

    loose = Loose()
    with sync_playwright() as p:
        b = p.chromium.launch(args=["--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"])
        blind = letters(b.new_page())
        ok(LETTERS, not blind, blind)
        warm(b, origin, tok, ua, errors)
        print("\n== the arrival holds (r26)", flush=True)
        for fn, label in ((slow3, "1"), (slow_map, "1m"), (limit20, "2"), (background, "3"), (back, "4"), (reduced, "5"),
                          (fade, "6"), (unchanged, "7"), (norecover, "8"), (slow_script, "10")):
            safely(fn, b, label)
        with_act = [x for x in acts if x[1] is not False]
        ok("0. SAME no arrival carried a user activation (navigator.userActivation.hasBeenActive false on every arrived page)",
           acts and not with_act, {"arrivals": len(acts), "with activation or unknown": with_act[:6]})
        ok("SAME no script error on any page", not errors, errors[:5])
        safely(throw_ready, b, "9")
        print("\n== negatives: a changed loader.js must make its check fail", flush=True)
        ok("the negatives' verdict: a scenario that broke, or a row it never reported, is not a catch", negative_verdict_ok())
        negs = [
            ("holdArrival made a pass-through", [(slow3, None)],
             changed("    holdArrival(p, label) {\n", "    holdArrival(p, label) {\n      return p;\n")),
            # the pass-through leaves the markup's hold, so the cover is still up at 2.5 s: that half has its own fault
            ("ready() lets every hold go", [(slow3, "up at 2.5 s"), (slow_map, "up at 2.5 s")],
             changed("    ready() {\n", "    ready() {\n      held.clear(); declared = false;\n")),
            # row 2 only: 3b is an upper bound that arrive-fade.js's SAFETY also meets (see 3b), and 3a (held at 5 s)
            # holds with or without the limit
            ("ARRIVE_MAX removed", [(limit20, "gone at ARRIVE_MAX")],
             changed("const ARRIVE_MAX = 8000;", "const ARRIVE_MAX = 600000;")),
            ("busy() shown without a click", [(norecover, "8b")],
             changed("if (!acted && !(opts && opts.always)) return;", "")),
            ("wait() made to hold the arrival", [(unchanged, None)],
             changed("      if (!fading) return p;\n", "      if (!fading) return arriving ? window.LGLoader.holdArrival(p) : p;\n")),
            ("the markup's hold ignored", [(slow_script, None)],
             changed('declared = !calm() && !!document.body?.hasAttribute("data-lg-hold-arrival")', "declared = false")),
        ]
        try:                               # goto()/expect_navigation() time out with Playwright's own error class
            from playwright.sync_api import TimeoutError as PwTimeout
        except ImportError:
            PwTimeout = TimeoutError
        for name, scen, src in negs:
            if src is None:
                ok(f"negative: {name}: its anchor is in loader.js", False, "anchor not found")
                continue
            for fn, key in scen:
                try:
                    r = fn(b, loader=src, say=False)
                except (TimeoutError, PwTimeout) as e:  # the page never reached what the scenario waits for: the change shows
                    r = {key or "ran to its end": False, "timed out": str(e)[:200]}
                except Exception as e:     # noqa: BLE001 (a scenario that broke shows nothing about the change)
                    r = {"error": str(e)[:200]}
                ok(f"negative: {name}: {fn.__name__} fails", negative_caught(r, key), r)
        b.close()
    ok(NOT_LOOSE, not loose.all(), loose.said)
    print(f"\n(refused, outside this computer: {', '.join(sorted(outside)) or 'nothing was asked'})")
    print("\n".join(["", *whys]))
    print(f"\n{checks - len(fails)}/{checks} arrival hold checks passed" + (f"; FAILED: {fails}" if fails else ""), flush=True)
    return 1 if fails else 0


# ----------------------------------------------------------------------------------------------- the server's part
def playwright_python():
    """(python, env) that has Playwright: this one, else the test tools' (~/lg-shots/venv); None when neither has"""
    try:
        import playwright.sync_api  # noqa: F401
        return sys.executable, dict(os.environ)
    except ImportError:
        pass
    tools = os.path.expanduser("~/lg-shots")
    py = os.path.join(tools, "venv", "bin", "python")
    if not os.path.exists(py):
        return None
    env = dict(os.environ)
    libs = glob.glob(os.path.join(tools, "libs", "usr", "lib", "*-linux-gnu"))
    if libs:
        env["LD_LIBRARY_PATH"] = os.pathsep.join(libs + [x for x in [env.get("LD_LIBRARY_PATH", "")] if x])
    return py, env


def run_with_server(script, timeout, what):
    """The platform copy served on 127.0.0.1 with one made-up admin account, on the test database; then script runs
    itself with --driver <origin> <cookie file> <user agent> under a Python that has Playwright. Exits with its code."""
    pw = playwright_python()
    if not pw:
        print(f"SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run {what}")
        sys.exit(77)
    import db_target
    host, port = db_target.mongo(need=True)          # nothing set: skipped (77); a live port: refused (3)
    if int(port) == 27017:
        db_target.refuse("MONGO_PORT is 27017 (MongoDB's standard port, where a live database usually runs): never used here")
    os.environ.setdefault("LG_QUIET", "1")
    import lg_inproc
    lg_inproc.platform_copy("lg-arrive-holds")
    import app as A
    import auth
    from werkzeug.serving import make_server
    print(f"database: {host}:{port} (the test database)", flush=True)
    with tempfile.TemporaryDirectory(prefix="lg-arrive-holds-") as tmp:
        acc = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + "arrive", UA, ["admin"])
        srv = make_server("127.0.0.1", 0, A.app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        origin = f"http://127.0.0.1:{srv.server_port}"
        ck = os.path.join(tmp, "cookie_admin")          # the session cookie for the browser part, never printed
        fd = os.open(ck, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(acc["admin"][0].get_cookie("lg_session").value)
        t0 = time.time()
        try:
            rc = subprocess.run([pw[0], "-I", "-B", os.path.abspath(script), "--driver", origin, ck, UA],
                                env=pw[1], timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            print(f"FAIL: the browser part took longer than {timeout // 60} minutes")
            rc = 1
        srv.shutdown()
    print(f"(browser part: exit {rc}, {time.time() - t0:.0f} s)")
    sys.exit(rc)


if __name__ == "__main__":
    if len(sys.argv) > 4 and sys.argv[1] == "--driver":
        sys.exit(driver(sys.argv[2], sys.argv[3], sys.argv[4]))
    run_with_server(__file__, 1500, "the arrival hold browser check")
