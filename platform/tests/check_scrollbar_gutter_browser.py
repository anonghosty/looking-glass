#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The header does not shift sideways when a page grows or loses its scrollbar (n23, 2026-12-09: on Admin the header
moved about 11 px between Users and Sign-up conflicts as the scrollbar came and went). In a real browser with real
scrollbars (Playwright's headless default hides them), on made-up pages: no server, no account, no data. This folder's
app.css and each page kind's own CSS are served by Playwright's route. For each kind of page that scrolls as a document
(the settings pages and the Executive portal: html scrolls; the platforms and the sign-in pages never scroll the
document: app.css's html, body overflow hidden, so they have no scrollbar to come and go):
- a short page has no scrollbar and a long page has one (so the check measures what it means to);
- the header's right edge is at the same place on both (scrollbar-gutter: stable on the scroller);
- the control: with the gutter switched off the same pair DOES shift, so this browser draws real scrollbars;
- no script error.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/browser_checks.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python tests/check_scrollbar_gutter_browser.py"""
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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the scrollbar gutter browser check")
    sys.exit(77)

ORIGIN = "http://gutter.test"
fails, checks = [], 0
# kind: (its stylesheet after app.css, the body's class, the header's markup)
KINDS = {
    "settings": ("settings.css", "settings-page admin-page",
                 '<header class="hud"><div class="hud-left">Admin</div><div class="hud-right" id="edge">Menu</div></header>'),
    "executive": ("management.css", "mg", '<div id="edge">Executive</div>'),
}
OFF = "<style>html, body { scrollbar-gutter: auto !important; }</style>"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


def page(kind, long, off):
    css, cls, head = KINDS[kind]
    body = f'<div style="height:{4000 if long else 60}px">content</div>'
    return (f'<!doctype html><html><head><link rel="stylesheet" href="/static/css/app.css">'
            f'<link rel="stylesheet" href="/static/css/{css}">{OFF if off else ""}</head>'
            f'<body class="{cls}">{head}{body}</body></html>').encode()


MEASURE = """() => { const e = document.getElementById('edge'), sc = [document.documentElement, document.body];
    return {right: e.getBoundingClientRect().right,
            scrolls: sc.some(s => s.scrollHeight > s.clientHeight && getComputedStyle(s).overflowY !== 'hidden' && getComputedStyle(s).overflowY !== 'clip')}; }"""


def route(r):
    u = r.request.url[len(ORIGIN):]
    path, _, q = u.partition("?")
    if path.startswith("/static/"):
        try:
            body = open(os.path.join(PLAT, path[1:]), "rb").read()
        except OSError:
            return r.fulfill(status=404, body=b"")
        return r.fulfill(status=200, content_type="text/css" if path.endswith(".css") else "application/javascript", body=body)
    kind = path.strip("/")
    if kind in KINDS:
        return r.fulfill(status=200, content_type="text/html", body=page(kind, "long=1" in q, "off=1" in q))
    return r.fulfill(status=404, body=b"")


with sync_playwright() as p:
    # Playwright's headless Chromium starts with --hide-scrollbars (overlay, no width): the jump would never show
    b = p.chromium.launch(ignore_default_args=["--hide-scrollbars"])
    ctx = b.new_context(viewport={"width": 1280, "height": 720})
    ctx.route(ORIGIN + "/**", route)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))

    def measure(kind, long, off):
        pg.goto(f"{ORIGIN}/{kind}?long={int(long)}&off={int(off)}")
        pg.wait_for_selector("#edge")
        return pg.evaluate(MEASURE)

    for kind in KINDS:
        print(f"\n== {kind}")
        s, lg = measure(kind, False, False), measure(kind, True, False)
        ok(f"{kind}: the short page has no scrollbar and the long one has", not s["scrolls"] and lg["scrolls"], (s, lg))
        ok(f"{kind}: the header's right edge is the same on the short and the long page", abs(s["right"] - lg["right"]) < 0.5, (s, lg))
        s0, l0 = measure(kind, False, True), measure(kind, True, True)
        ok(f"{kind}: control: with the gutter off the long page's scrollbar does move the header (real scrollbars here)",
           s0["right"] - l0["right"] > 5, (s0, l0))
    ok("no script error", not errs, errs)
    b.close()
print(f"\n{checks - len(fails)}/{checks} scrollbar gutter browser checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
