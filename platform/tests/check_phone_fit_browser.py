#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Phones and tablets (the user, 2026-12-17: "Yes, fix first"), in a real browser, on made-up pages: no account, no
data. This folder's app.css, hud-fit.js, settings.css, pipeline-settings.css, findings.css and audit.css are served by
a small local server on 127.0.0.1 (a free port, stopped at the end). Phone 375x812 and tablet 768x1024 as a mobile
browser (touch; its viewport grows to the content, so the checks compare with the device width), desktop 1600x900:
- the map pages' top bar with every button an admin has: each button inside the screen (on a phone the account button
  and log-out sat at 610..646 px), the bar no taller than the --hud-h the map is placed under;
- the Settings tabs inside the screen (they ran to 677 px), the sticky bar inside the screen (8 px past);
- a Findings card holding long pills, a long button and a sub-card with its "global" line: nothing past the card's
  edge (the card cuts it off);
- an Audit check with a long made-up code: the page stays the device's width;
- desktop: the same pages fit as before.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/check_arrive_cover_browser.py does; without either it is skipped (exit 77), which a release
run (LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python -B tests/check_phone_fit_browser.py"""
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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the phone and tablet fit check")
    sys.exit(77)

STATIC = {"/static/css/app.css", "/static/js/hud-fit.js", "/static/css/settings.css", "/static/css/pipeline-settings.css",
          "/static/css/findings.css", "/static/css/audit.css"}
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


HEAD = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">'
BTN = '<a class="demo-btn account-btn" href="/x" title="{t}"><svg width="16" height="16"></svg><span>{t}</span></a>'
# the map page's bar as an admin sees it (templates/index.html): name, figures, clocks, then every button
MAP = (HEAD + '<link rel="stylesheet" href="/static/css/app.css"><title>map</title></head><body>'
       '<header class="hud"><div class="hud-left"><button class="demo-btn" id="btnDrawer">=</button><div class="brand">'
       '<div class="brand-title">Looking Glass</div><div class="brand-sub"><span>Reported network communications</span></div></div></div>'
       '<div class="kpis"><div class="kpi"><span class="kpi-label">Events yesterday</span><span class="kpi-value">29,033</span></div>'
       '<div class="kpi"><span class="kpi-label">Replayed so far</span><span class="kpi-value">11,690</span></div>'
       '<div class="kpi"><span class="kpi-label">Critical</span><span class="kpi-value">25,104</span></div></div>'
       '<div class="hud-right"><div class="clocks"><span class="kpi-label" id="clockDate">Replay</span>'
       '<span class="clock-time" id="replayDate">2026-12-16 11:33:32</span></div>'
       '<a class="demo-btn" id="btnOverview" href="/overview"><span>Overview</span></a><button class="demo-btn" id="btnGlossary"><span>Glossary</span></button>'
       + "".join(BTN.format(t=t) for t in ("Definitions", "Executive", "Combinations", "Findings", "Unusual", "Advisory"))
       + '<button class="demo-btn" id="btnDemo"><span>Demo</span></button>'
       '<form method="post" action="/logout" class="account-form"><button class="demo-btn mg-logout" id="btnLogout"><span>Log out</span></button></form>'
       '</div></header><main style="height:2000px"></main><script src="/static/js/hud-fit.js"></script></body></html>').encode()
TABS = "".join(f'<button role="tab" aria-selected="{"true" if i == 0 else "false"}">{t}</button>'
               for i, t in enumerate(("General", "Workers", "Quarterly", "Configuration", "Constituency", "Organisation")))
SETTINGS = (HEAD + '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/settings.css">'
            '<link rel="stylesheet" href="/static/css/pipeline-settings.css"><title>settings</title></head>'
            '<body class="settings-page"><header class="hud"><div class="hud-left"><div class="brand"><div class="brand-title">Looking Glass</div>'
            '<div class="brand-sub"><span>Settings</span></div></div></div><div class="hud-right"><button class="demo-btn" id="b1">A</button></div></header>'
            f'<main class="st-main" id="stMain"><nav class="st-tabs" role="tablist" aria-label="Settings">{TABS}</nav>'
            '<section class="card" style="height:1500px">Settings</section></main></body></html>').encode()
LONG = "p-madeup0000example0000" * 2   # an invented account name, as long as a real one
FINDINGS = (HEAD + '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/findings.css"><title>findings</title>'
            '<style>@media (max-width: 640px) { #sub { max-width: 193px; } }</style></head>'   # a sub-card as narrow as on a phone (f16, f17)
            '<body><main style="padding:16px">'
            f'<article class="fd-card" id="card1"><span class="fd-pill">Back with the researcher · {LONG}</span>'
            '<span class="fd-pill">0 of 0 devices in the latest report again (16 Dec 2026)</span>'
            '<div class="fd-codes"><div class="fd-code"><code>LG-A-0000TEST</code><span>Analyst selection on 2026-12-15</span>'
            '<div class="fd-code-acts"><a class="lg-btn" href="/x">Open as Researcher/Trusted analyst</a></div></div></div>'
            '<details class="fd-subd" id="sub" open><summary>Sub</summary><article class="fd-card fd-sub" id="card2">'
            '<div class="fd-global"><span>This finding is shared with every organisation that saw the same devices.</span>'
            '<a class="lg-btn" href="/x">Open</a></div></article></details></article></main></body></html>').encode()
AUDIT = (HEAD + '<link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/settings.css">'
         '<link rel="stylesheet" href="/static/css/audit.css"><title>audit</title></head><body class="settings-page audit-page">'
         '<header class="hud"><div class="hud-left"><div class="brand"><div class="brand-title">Looking Glass</div></div></div></header>'
         '<main class="st-main"><div class="au-checks"><button class="au-check" type="button"><b>LG-07</b>'
         '<div><code>' + "LG-AUDIT-MADE-UP-" + "0123456789ABCDEF" * 3 + '</code><p>A made-up check with a long code.</p></div>'
         '<span class="au-check-go">View →</span></button></div>'
         '<div class="table-wrap"><table class="hosts adm-table au-table"><thead><tr><th>Time (UTC)</th><th>Event</th><th>By</th><th>Account</th>'
         '<th>Address</th><th>Location</th><th>Browser</th><th>Detail</th></tr></thead><tbody><tr><td class="mono">2026-12-20 09:14</td>'
         '<td>Password accepted at sign-in<div class="adm-flag warn" id="odd"><b>Suspicious: look at this first</b>'
         '<div>Password accepted, passkey step not finished: no finish recorded</div><div>From 203.0.113.9</div></div></td>'
         '<td>–</td><td>example-analyst</td><td class="mono">203.0.113.9</td><td>–</td><td>Chrome · Windows</td>'
         '<td class="adm-detail">sign-in card in place</td></tr></tbody></table></div></main></body></html>').encode()
PAGES = {"/map": MAP, "/settings": SETTINGS, "/findings": FINDINGS, "/audit": AUDIT}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.split("?")[0]
        if p in PAGES:
            body, ctype = PAGES[p], "text/html; charset=utf-8"
        elif p in STATIC:
            body = open(os.path.join(PLAT, p.lstrip("/")), "rb").read()
            ctype = "text/css" if p.endswith(".css") else "application/javascript"
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


OUTSIDE = """(sel) => { const W = window.__lgVW; return [...document.querySelectorAll(sel)].filter(e => e.checkVisibility())
  .map(e => [e.id || e.textContent.trim().slice(0, 20), Math.round(e.getBoundingClientRect().left), Math.round(e.getBoundingClientRect().right)])
  .filter(([, l, r]) => l < -1 || r > W + 1); }"""
CUT = """(sel) => [...document.querySelectorAll(sel)].map(card => { const edge = card.getBoundingClientRect().right;
  return [card.id, [...card.querySelectorAll('*')].filter(e => e.checkVisibility() && e.getBoundingClientRect().right > edge + 1).length]; })
  .filter(([, n]) => n)"""


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with sync_playwright() as p:
            b = p.chromium.launch()
            for size, (w, h) in {"phone": (375, 812), "tablet": (768, 1024), "desktop": (1600, 900)}.items():
                print(f"\n== {size} {w}x{h}")
                mobile = size != "desktop"
                ctx = b.new_context(viewport={"width": w, "height": h}, is_mobile=mobile, has_touch=mobile)
                ctx.add_init_script(f"window.__lgVW = {w};")
                pg = ctx.new_page()
                errs = []
                pg.on("pageerror", lambda e: errs.append(str(e)))
                pg.goto(origin + "/map"); pg.wait_for_timeout(600)
                out = pg.evaluate(OUTSIDE, ".hud-right > *, .hud-right .account-form button")
                ok(f"map bar: every button inside the {w} px screen (account button, log-out)", not out, out)
                hud = pg.evaluate("() => [document.querySelector('.hud').offsetHeight, parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--hud-h'))]")
                ok("map bar: no taller than the --hud-h the map is placed under", hud[0] <= hud[1] + 1, hud)
                pg.goto(origin + "/settings"); pg.wait_for_timeout(300)
                out = pg.evaluate(OUTSIDE, ".st-tabs button, header.hud")
                ok("Settings: every tab and the sticky bar inside the screen", not out, out)
                ok("Settings: the page is the device's width", pg.evaluate("innerWidth") == w, pg.evaluate("innerWidth"))
                pg.goto(origin + "/findings"); pg.wait_for_timeout(300)
                cut = pg.evaluate(CUT, "article.fd-card")
                ok("Findings: nothing past a card's edge (pills, the long button, the sub-card's global line)", not cut, cut)
                pg.goto(origin + "/audit"); pg.wait_for_timeout(300)
                ok("Audit: a long code keeps the page the device's width", pg.evaluate("innerWidth") == w
                   and pg.evaluate("document.documentElement.scrollWidth") <= w, [pg.evaluate("innerWidth"), pg.evaluate("document.documentElement.scrollWidth")])
                out = pg.evaluate(OUTSIDE, "#odd, #odd div")
                ok("Audit: a suspicious entry's reasons are in sight without scrolling sideways", not out, out)
                ok("no script error", not errs, errs)
                ctx.close()
            b.close()
    finally:
        srv.shutdown()
    print(f"\n{checks - len(fails)}/{checks} passed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
