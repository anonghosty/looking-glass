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
- Settings, Update with a command to run on the server: no text under another text or box, the whole command in sight;
- desktop: the same pages fit as before;
- the real pages: every page that loads settings.css, as the app gives it to each role that may open it (page_render.py:
  made-up accounts, no database), at 375 and 768 px: every control of the header, asked for by its name, is in the
  window with nothing over it, an opened menu and the opened list of the bell lie in the window, every line of the list
  can be read, and the header covers nothing of the first card. A
  failing row names the page, the width, the role and the controls; the last rows name each role without Log out;
- the Combinations page on a phone, on made-up answers: a selection with its analysis is no wider than the window,
  and the list across reports names each report by its title.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/check_arrive_cover_browser.py does; without either it is skipped (exit 77), which a release
run (LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python -B tests/check_phone_fit_browser.py"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
import unit_check  # noqa: E402
PLATFORM_PY = os.environ.get("LG_PLATFORM_PY") or sys.executable      # the app runs in it; this file may run in the test tools'
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    _tools = os.path.expanduser("~/lg-shots")
    _shots = os.path.join(_tools, "venv", "bin", "python")
    if os.path.exists(_shots) and not os.environ.get("LG_BROWSER_REEXEC"):
        import glob
        _env = dict(os.environ, LG_BROWSER_REEXEC="1", LG_PLATFORM_PY=sys.executable)
        _libs = glob.glob(os.path.join(_tools, "libs", "usr", "lib", "*-linux-gnu"))
        if _libs:
            _env["LD_LIBRARY_PATH"] = os.pathsep.join(_libs + [p for p in [os.environ.get("LD_LIBRARY_PATH", "")] if p])
        os.execve(_shots, [_shots, "-B", os.path.abspath(__file__)] + sys.argv[1:], _env)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the phone and tablet fit check")
    sys.exit(77)

# address: file; a request only picks one of these, its text never becomes a path
STATIC = {"/" + f: os.path.join(PLAT, f) for f in (
    "static/css/app.css", "static/js/hud-fit.js", "static/css/settings.css", "static/css/pipeline-settings.css",
    "static/css/findings.css", "static/css/audit.css", "static/css/task-monitor.css", "static/js/platform-update.js")}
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
UPDATE_CARD = re.search(r'<section class="st-card up-pane" id="tabUpdate" hidden>.*?</section>',
                        open(os.path.join(PLAT, "templates", "settings.html"), encoding="utf-8").read(), re.S).group(0).replace(" hidden>", ">", 1)


def update_page(**more):
    """Settings, Update as the page draws it (its card and platform-update.js), from a made-up answer."""
    data = dict({"helper": True, "unit": "looking-glass-update", "command": "deploy/update_helper.sh install", "release_install": True,
                 "installed": "v2026.12.21", "built_on": "", "installed_known": "ok", "busy": False, "waiting": False, "left": {}, "log_lines": 400,
                 "log": [{"t": 90, "step": "start", "level": "info", "msg": "an older run"}, {"t": 101, "step": "start", "level": "info", "msg": "this run"}],
                 "status": {"state": "done", "kind": "update", "tag": "v2026.12.21", "started": 100, "ended": 120, "result": "Updated to v2026.12.21."}}, **more)
    return (HEAD + "".join(f'<link rel="stylesheet" href="/static/css/{c}.css">' for c in ("app", "settings", "pipeline-settings", "task-monitor"))
            + f'<title>update</title></head><body class="settings-page"><main class="st-main">{UPDATE_CARD}</main>'
            f'<script>window.LGLoader = {{ errorText: String, later: (p) => p }}; window.fetch = async () => ({{ ok: true, json: async () => ({json.dumps(data)}) }});</script>'
            '<script src="/static/js/platform-update.js"></script>'
            '<script>document.dispatchEvent(new CustomEvent("lg:settings-tab", { detail: "update" }));</script></body></html>').encode()


# a tick box of Settings, Workers, open and shut, and a shut choice there: how strongly its box and its words are drawn, every element around it counted
DIMMED = """() => { const drawn = (e) => { let o = 1; for (; e; e = e.parentElement) o *= +getComputedStyle(e).opacity; return Math.round(o * 100) / 100; };
  return [['wk-sender', 'checkbox', false], ['wk-sender', 'checkbox', true], ['wk-field wk-choice', 'radio', true]].map(([around, type, shut]) => {
    const w = document.createElement('div'), l = document.createElement('label'), i = document.createElement('input'), s = document.createElement('span');
    w.className = around; l.className = 'check-row wk-check'; i.type = type; i.disabled = shut; s.textContent = 'words'; l.append(i, s); w.append(l);
    document.querySelector('#stMain').append(w); const got = [drawn(i), drawn(s)]; w.remove(); return got; }); }"""
PAGES = {"/map": MAP, "/settings": SETTINGS, "/findings": FINDINGS, "/audit": AUDIT, "/update-helper": update_page(helper=False),
         "/update-left": update_page(left={"out_of_date": ["looking-glass-hostpat.timer", "looking-glass-unusual.timer"],
                                           "not_active": unit_check.TIMERS, "command": unit_check.COMMAND})}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.split("?")[0]
        if p in PAGES:
            body, ctype = PAGES[p], "text/html; charset=utf-8"
        elif p in STATIC:
            with open(STATIC[p], "rb") as fh:
                body = fh.read()
            ctype = "text/css" if p.endswith(".css") else "application/javascript"
        elif p in STATIC_FILES:                          # what the real pages load (header_rows, combination_rows)
            with open(STATIC_FILES[p], "rb") as fh:
                body = fh.read()
            ctype = TYPES.get(os.path.splitext(p)[1], "application/octet-stream")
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
# inside a card: a text that shares more than 2 px each way with another text, or with a drawn box it is not in. What
# scrolls or is cut by a box counts only where it shows
OVERLAP = """(sel) => { const card = document.querySelector(sel), out = [];
  const shown = (r, e) => { let [l, t, x, b] = [r.left, r.top, r.right, r.bottom];
    for (let p = e; p && p !== card; p = p.parentElement) if (getComputedStyle(p).overflowY !== "visible") { const c = p.getBoundingClientRect();
      l = Math.max(l, c.left); t = Math.max(t, c.top); x = Math.min(x, c.right); b = Math.min(b, c.bottom); }
    return [l, t, x, b]; };
  const hit = (a, b) => Math.min(a[2], b[2]) - Math.max(a[0], b[0]) > 2 && Math.min(a[3], b[3]) - Math.max(a[1], b[1]) > 2;
  const texts = [], walk = document.createTreeWalker(card, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) { const n = walk.currentNode; if (!n.data.trim() || !n.parentElement.checkVisibility()) continue;
    const r = document.createRange(); r.selectNodeContents(n); texts.push({ n, say: n.data.trim().slice(0, 40), at: [...r.getClientRects()].map((q) => shown(q, n.parentElement)) }); }
  const drawn = [...card.querySelectorAll("*")].filter((e) => { const s = getComputedStyle(e);
    return e.checkVisibility() && (!/^(transparent|rgba\\(.*, 0\\))$/.test(s.backgroundColor) || parseFloat(s.borderTopWidth) > 0); });
  texts.forEach((a, i) => { for (const b of texts.slice(i + 1)) if (a.at.some((p) => b.at.some((q) => hit(p, q)))) out.push(`${a.say} | ${b.say}`);
    for (const e of drawn) if (!e.contains(a.n) && [...e.getClientRects()].some((q) => a.at.some((p) => hit(p, shown(q, e.parentElement))))) out.push(`${a.say} | the box ${e.className || e.tagName}`); });
  return out; }"""


# ---- the real pages (page_render.py): every page that loads settings.css, for each role that may open it
STATIC_FILES = {"/" + os.path.relpath(os.path.join(d, f), PLAT).replace(os.sep, "/"): os.path.join(d, f)
                for d, _dirs, files in os.walk(os.path.join(PLAT, "static")) for f in files}
TYPES = {".css": "text/css", ".js": "application/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png"}
# the header's own scripts: the bell, the Tutorial button, the menus and hover labels, and the arrival's cover
HEADER_JS = {"arrive-fade.js", "loader.js", "lg-copy.js", "header-tips.js", "notifications.js", "tour.js"}
# a notification with long words, one of them without a place to break
NOTE = {"id": "made-up", "number": "F-0001", "case": False, "waiting": False, "network": "Example Network with a long made-up name", "by": "Check Manager",
        "title": "A made-up finding with a title as long as a real one, " + "example" * 12 + ".example.org", "when": "2026-12-20 09:14 UTC", "status_label": "Back with the researcher",
        "text": "A made-up text of several lines: these devices were in the latest report again. " * 3 + "203.0.113.9," * 12, "updates": 2, "link": "/findings"}
ANSWERS = {"/api/tour": {"pages": [], "never": True}, "/api/notifications": {"count": 1, "waiting": 0, "items": [NOTE], "system_ok": True}}
ALWAYS = ("1 notification", "Tutorial", "Log out")      # the bell with its count, and what else every role has in every header
# every control the header holds, shown or not: [kind, accessible name]; an open menu's entries apart
HELD = """() => [...document.querySelectorAll("header.hud a, header.hud button, header.hud summary")].filter((e) => !e.hidden && !e.closest(".nav-menu-list"))
  .map((e) => [e.tagName === "A" ? "link" : e.tagName === "BUTTON" ? "button" : "menu", (e.getAttribute("aria-label") || e.innerText || e.title).trim()])"""
WHERE = """(e) => { const r = e.getBoundingClientRect(), at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
  if (r.left < -1 || r.top < -1 || r.right > window.__lgVW + 1 || r.bottom > window.__lgVH + 1) return `outside the window, ${Math.round(r.left)} to ${Math.round(r.right)} px`;
  return at && (at === e || e.contains(at)) ? "" : `covered by ${at ? at.className || at.tagName : "nothing"}`; }"""
CARD = """() => { const bar = document.querySelector("header.hud").getBoundingClientRect().bottom;
  const card = [...document.querySelectorAll("main *")].find((e) => e.checkVisibility() && e.getBoundingClientRect().height > 0);
  return [scrollY, Math.round(bar), card ? Math.round(card.getBoundingClientRect().top) : null]; }"""
# the bell's opened list: why it, or a line in it, cannot be read; "" when all of it can
NOTES = """(words) => { const box = document.querySelector(".lg-notif-panel"), list = box?.querySelector(".lg-notif-list");
  if (!list?.checkVisibility()) return "not shown";
  const r = box.getBoundingClientRect(), out = [];
  if (r.left < 0 || r.right > window.__lgVW) return `outside the window, ${Math.round(r.left)} to ${Math.round(r.right)} px`;
  for (const w of words) if (!list.textContent.includes(w)) out.push(`not in the list: ${w.slice(0, 40)}`);
  const walk = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) { const at = document.createRange(); at.selectNodeContents(walk.currentNode);
    if ([...at.getClientRects()].some((q) => q.left < r.left || q.right > r.right)) out.push(`wider than the list: ${walk.currentNode.data.slice(0, 40)}`); }
  return out.join(", "); }"""


def app_pages():
    """What page_render.py makes with the platform's own Python: {"templates", "roles", "pages"}."""
    with tempfile.TemporaryDirectory(prefix="lg-phone-fit-") as tmp:
        out = os.path.join(tmp, "pages.json")
        r = subprocess.run([PLATFORM_PY, "-B", os.path.join(PLAT, "tests", "page_render.py"), out], capture_output=True, text=True, timeout=300)
        if r.returncode or not os.path.exists(out):
            ok("the app gives its pages to the check", False, f"exit {r.returncode}: {r.stderr[-300:]}")
            return {"templates": [], "roles": [], "pages": []}
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)


def answers(extra=None):
    """A page's own requests: the answers given here, else 404; never a server's data."""
    table = {**ANSWERS, **(extra or {})}

    def give(route):
        got = table.get(urlsplit(route.request.url).path)
        route.fulfill(status=200 if got is not None else 404, content_type="application/json", body=json.dumps(got if got is not None else {}))
    return give


def header_js_only(route):
    if os.path.basename(urlsplit(route.request.url).path) in HEADER_JS:
        route.continue_()
    else:
        route.fulfill(status=200, content_type="application/javascript", body="")


def by_name(pg, kind, name):
    """A header control asked for by what it is, never by its place among the others."""
    bar = pg.locator("header.hud")
    if kind == "menu":                                 # a <summary> has no role of its own: its label
        return bar.locator("summary").and_(bar.get_by_label(name, exact=True))
    return bar.get_by_role(kind, name=name, exact=True)


def why_not(found):
    """Why this control cannot be reached; "" when it can."""
    if not found.count():
        return "hidden"
    for one in found.all():
        why = one.evaluate(WHERE) if one.is_visible() else "hidden"
        if why:
            return why
    return ""


def unreached(pg):
    """{control: why} of the header's controls that cannot be reached, and their number."""
    held = [(k, n) for k, n in pg.evaluate(HELD)]
    lacks = {n: "not in the header" for n in ALWAYS if n not in {name for _k, name in held}}
    # Log out is asked for inside its form: a hidden field stands before its button there
    out = pg.locator('header.hud form[action="/logout"]').get_by_role("button", name="Log out", exact=True)
    found = {"Log out": why_not(out), **{n: why_not(by_name(pg, k, n)) for k, n in held if n != "Log out"}}
    return {**lacks, **{n: why for n, why in found.items() if why}}, len(found)


def menu_entries_out(pg):
    """{"menu > entry": why} of the header's menus, each opened: the entries that do not lie inside the window."""
    out = {}
    for menu in pg.locator("header.hud details.nav-menu").all():
        if not menu.is_visible():
            continue
        menu.evaluate("(d) => { d.open = true; }")
        pg.wait_for_timeout(250)
        for entry in menu.locator(".nav-menu-item").all():
            why = why_not(entry)
            if why:
                out[f"{menu.locator('summary').get_attribute('aria-label')} > {entry.get_attribute('aria-label')}"] = why
        menu.evaluate("(d) => { d.open = false; }")
    return out


def said(lacks):
    return "missing: " + ", ".join(f"{n} ({why})" for n, why in lacks.items())


def header_rows(b, origin, app):
    """Phone and tablet, every page, every role that may open it: the header's controls, its menus, the first card."""
    ok(f"the search finds the pages with settings.css ({len(app['templates'])}), and a role opens each of them",
       app["templates"] and {p["template"] for p in app["pages"]} == set(app["templates"]), sorted(set(app["templates"]) - {p["template"] for p in app["pages"]}))
    for w, h in ((375, 812), (768, 1024)):
        print(f"\n== the header of the real pages, {w}x{h}")
        ctx = b.new_context(viewport={"width": w, "height": h}, is_mobile=True, has_touch=True, reduced_motion="reduce")
        ctx.add_init_script(f"window.__lgVW = {w}; window.__lgVH = {h};")
        ctx.route("**/static/js/**", header_js_only)
        ctx.route("**/api/**", answers())
        no_way_out, seen = {}, {}
        for i, p in enumerate(app["pages"]):
            pg = ctx.new_page()
            pg.goto(f"{origin}/page/{i}")
            pg.wait_for_selector('header.hud .lg-bell[aria-label="1 notification"]', state="attached")
            pg.wait_for_selector("header.hud .lg-tour-btn", state="attached")
            pg.wait_for_function("() => !document.documentElement.classList.contains('lg-arriving') && !document.querySelector('#lgTransition')?.checkVisibility({ opacityProperty: true })")
            who = f"{w} px, {p['path']}, {p['role']}"
            lacks, n = unreached(pg)
            ok(f"{who}: every control of the header can be reached ({n})", not lacks, said(lacks))
            seen[p["role"]] = seen.get(p["role"], 0) + 1
            if "Log out" in lacks:
                no_way_out.setdefault(p["role"], []).append(p["path"])
            top, bar, card = pg.evaluate(CARD)
            ok(f"{who}: the header covers nothing of the first card", top == 0 and card is not None and bar <= card + 1, [top, bar, card])
            lacks = menu_entries_out(pg)
            ok(f"{who}: every entry of an opened menu lies inside the window", not lacks, said(lacks))
            bell = by_name(pg, "button", "1 notification")
            why = why_not(bell)                        # a bell that cannot be reached is not waited for
            if not why:
                pg.wait_for_function("() => document.querySelector(`link[href*=\"css/notifications.css\"]`)?.sheet")      # the script asks for it itself
                bell.click()
                why = pg.evaluate(NOTES, [NOTE["network"], NOTE["title"], NOTE["text"]])
            ok(f"{who}: the bell's list opens inside the window, and every line of it can be read", not why, why)
            pg.close()
        for role in app["roles"]:
            ok(f"{w} px, {role}: Log out can be reached on each of the {seen.get(role, 0)} pages this role opens",
               seen.get(role) and role not in no_way_out, "not on " + ", ".join(no_way_out.get(role, ["any: it opened none"])))
        ctx.close()


# ---- the Combinations page as the app gives it to an analyst, with its own scripts, on made-up answers
SELECTION, SSH = "LG-A-0A0B0C0D", "LG-C-0A0B0C0E"
FOUND = {"devices": 3, "records": 6, "repeat": 0, "same_day": 0, "networks": 1, "networks_all": [{"label": "Example Net", "asn": "64501", "devices": 3, "records": 6}],
         "regions": [], "cities": 0, "peak_hour": 3, "per_day": [["2026-12-20", 6]], "across": {}}
CROSS = [{"code": "LG-X-0A0B0C0D", "hosts": 3, "parts": [{"title": "Accessible SSH Service", "items": ["Product: ExampleServer"]}, {"title": "Accessible HTTP Service", "items": []}]}]
EVERY = {"days": ["2026-12-20"], "any_of": [], "infections": [], "infections_hosts": 0, "issues": [], "issues_total": 0,
         "cross": CROSS, "cross_total": 1, "cross_smaller": None, "multi_hosts": 3}
DAYS = {"notes": [], "memory_days": ["2026-12-20"], "report_day": "2026-12-20"}
SERVICES = {"kind": "r", "section": "services", "name": "scan_ssh", "report": "scan_ssh", "items": ["Product: ExampleServer"], "text": "made-up"}


def combination(b, origin, page, code, entry, summary):
    """The page after one code was looked up and searched."""
    ctx = b.new_context(viewport={"width": 375, "height": 812}, is_mobile=True, has_touch=True, reduced_motion="reduce")
    ctx.add_init_script("window.__lgVW = 375;")
    ctx.route("**/api/**", answers({
        f"/api/combo-codes/{code}": {"code": code, **entry, **DAYS}, "/api/combos/search": {"id": "made-up"}, "/api/findings/people": {"people": []},
        "/api/combos/search/made-up": {"state": "done", "done": 1, "total": 1, "log": [], "summary": summary, "networks": [], "preview": {}, "needs_review": False}}))
    pg = ctx.new_page()
    pg.goto(origin + page)
    pg.wait_for_function("() => !document.documentElement.classList.contains('lg-arriving')")
    pg.get_by_label("Combination or pattern code").fill(code)
    pg.get_by_role("button", name="Look up", exact=True).click()
    pg.get_by_role("button", name="Search", exact=True).click()
    pg.wait_for_selector("#cbStep3Box:not([hidden]) .ce-box h3")
    return pg


def combination_rows(b, origin, app):
    page = next((f"/page/{i}" for i, p in enumerate(app["pages"]) if (p["template"], p["role"]) == ("combinations.html", "analyst")), None)
    print("\n== Combinations, 375x812")
    if not page:
        ok("the Combinations page opens for an analyst", False)
        return
    pg = combination(b, origin, page, SELECTION, {"kind": "a", "section": "issues", "platform": "services", "day": "2026-12-20", "text": "made-up",
                                                  "label": "made-up selection", "records": 6, "hosts": 3, "names": []}, {**FOUND, "enrich": EVERY})
    pg.wait_for_selector(".ce-out .ce-sec.svc .ce-svc")
    wide = pg.evaluate("() => ({ window: innerWidth, document: document.documentElement.scrollWidth, body: document.body.scrollWidth })")
    ok("a selection with its analysis: the page is no wider than the window (document and body)", max(wide.values()) <= 375, wide)
    cut = pg.evaluate(CUT, ".ce-box")
    ok("…the analysis lies inside its card", not cut, cut)
    pg.context.close()
    # a services report's code: its list across reports, the second report without a title (a search kept from before too)
    parts = [{"report": "scan_ssh", "title": "Accessible SSH Service", "items": []}, {"report": "scan_made_up", "items": []}]
    across = {"multi": 3, "patterns_total": 1, "patterns": [{"code": "LG-X-0A0B0C0E", "devices": 3, "parts": parts}]}
    pg = combination(b, origin, page, SSH, SERVICES, {**FOUND, "across": across})
    names = pg.locator(".cb-x .cb-rep").all_inner_texts()
    ok("a services search: Across reports names each report by its title, by its own name without one", names == ["Accessible SSH Service 3", "scan_made_up 3"], names)
    said_there = [pg.locator("#cbEntry .cb-sec").inner_text(), pg.locator("#cbEntry > .cb-hint").first.inner_text()]
    ok("…and the code's own card says what a services report's code is", said_there == ["Publicly accessible services · report",
       "Exactly: the record carries these indicators and no other of the report's pattern fields (the values 5 or more hosts share)."], said_there)
    pg.context.close()
    for section, words in (("issues", ["Publicly accessible services · issue", "Exactly: the record carries these associated tags and CVEs and no other."]),
                           ("infections", ["Network communications · infection / category",
                                           "Exactly: the record carries these indicators and no other C2 domain, DNS lookup, TLS name, user agent or tag."])):
        pg = combination(b, origin, page, SSH, {**SERVICES, "section": section}, FOUND)
        said_there = [pg.locator("#cbEntry .cb-sec").inner_text(), pg.locator("#cbEntry > .cb-hint").first.inner_text()]
        ok(f"…the card of a code for {section} says what it said", said_there == words, said_there)
        pg.context.close()


def main():
    app = app_pages()
    PAGES.update({f"/page/{i}": p["html"].encode() for i, p in enumerate(app["pages"])})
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
                dim = pg.evaluate(DIMMED)
                ok("Settings, Workers: a tick box that cannot be used is dim with its words, one that can is not, and nothing is dimmed twice",
                   dim[:2] == [[1, 1], [.55, .55]] and dim[2][0] == .55, dim)
                pg.goto(origin + "/findings"); pg.wait_for_timeout(300)
                cut = pg.evaluate(CUT, "article.fd-card")
                ok("Findings: nothing past a card's edge (pills, the long button, the sub-card's global line)", not cut, cut)
                pg.goto(origin + "/audit"); pg.wait_for_timeout(300)
                ok("Audit: a long code keeps the page the device's width", pg.evaluate("innerWidth") == w
                   and pg.evaluate("document.documentElement.scrollWidth") <= w, [pg.evaluate("innerWidth"), pg.evaluate("document.documentElement.scrollWidth")])
                out = pg.evaluate(OUTSIDE, "#odd, #odd div")
                ok("Audit: a suspicious entry's reasons are in sight without scrolling sideways", not out, out)
                for page, what in (("/update-helper", "the update helper is not installed"), ("/update-left", "timers left to replace")):
                    pg.goto(origin + page); pg.wait_for_selector("#upBody .up-state")
                    over = pg.evaluate(OVERLAP, "#tabUpdate")
                    ok(f"Settings, Update, {what}: no text lies under another text or box", not over, over)
                    cmd = pg.evaluate("() => [...document.querySelectorAll('#tabUpdate .st-access .tm-cmd')].map(e => [e.textContent, getComputedStyle(e).display, e.scrollWidth <= e.clientWidth])")
                    ok("…the command on a line of its own, whole, nothing past the card's edge", len(cmd) == 1 and cmd[0][1:] == ["block", True]
                       and not pg.evaluate(CUT, "#tabUpdate"), cmd)
                ok("no script error", not errs, errs)
                ctx.close()
            header_rows(b, origin, app)
            combination_rows(b, origin, app)
            b.close()
    finally:
        srv.shutdown()
    print(f"\n{checks - len(fails)}/{checks} passed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
