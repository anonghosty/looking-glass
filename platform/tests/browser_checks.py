#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every page, for every role, in a real browser (the user, 2026-11-18: "tests always to be done"). Signs in as each
test account on a RUNNING install and opens every page the role's Overview links to. On each page it checks:
1. keyboard: every visible control is reached by the Tab key, or by the arrow keys from the one control of its group
   that Tab reaches (tabs, the marks of a chart); focus is never trapped, and nothing that looks clickable (pointer
   cursor) sits outside a control the keyboard can reach;
2. lists: a list (ul/ol) holds list items only, and no list item is itself made into a button (screen readers);
3. cut-off text: once the page has settled, no text is cut with "…"; and no MITRE ATT&CK technique or mitigation is
   shown twice in one box (a rule, 2026-11-19); a header button shows its hover label at once (header-tips.js);
4. errors: no script error and no server error (5xx) while the page opens;
5. loading: the loading logo shows at most once and draws itself at most once, loading lines do not come back after
   they have finished, and nothing is still loading after 30 s;
6. each destination once: no page offers the same destination twice on one screen (visible, uncovered navigation;
   a deep link to another #part or ?query is another destination) (r90);
7. the external account (r90): its three pages and every API answer they bring carry no IP address, e-mail address,
   registry or record name; every route outside external_access.ALLOWED is refused to it.
8. layout and hover values (the user, 2026-11-23: "all of this are supposed to be checked"): on the two platforms the
   figures strip stays inside the top bar at wide sizes (also when the buttons need a second row) and nothing under the
   bar starts above its bottom; the first event or record's connector has its label midway between the two places and
   its line spans the gap; on the Executive portal every chart element shows its value on hover, and every region the
   map shows shows its figures.
9. the page policy (Content-Security-Policy): no page, sign-in page, refused page or error page does anything its policy
   refuses (an inline style, say); an inline style planted on a page is refused and reported, so the row can fail; the
   map is drawn under the policy, so a map that never loaded is no pass; the black cover after sign-in is still there.
Needs Playwright with Chromium, a test system and its test accounts (never production, never real accounts):
    LG_BROWSER_BASE=http://127.0.0.1:5088 LG_BROWSER_ACCOUNTS=accounts.json python tests/browser_checks.py [role ...]
accounts.json: {"analyst": {"name": "...", "pw": "...", "secret": "<TOTP secret>"}, ...}. Without Playwright in .venv
the file runs itself again with the test tools' Python (~/lg-shots/venv) when that is there. Without these the check
is skipped (exit 77, SKIPPED), so the suite runs anywhere; a release run (LG_NO_SKIP=1) counts that as a failure.
Exit 1 when a page has a problem.
`browser_checks.py --layout-keys` needs no browser: it reads the platform's routes and shows that check 8's two
platform pages are real pages with the figures strip and the rows (not a redirect, not the Overview), and proves the
rules check 8 fails by (a 'view' role not answered 200, a platform page measured for no role, no rows, no detail window)."""
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
from urllib.parse import urljoin, urlparse

from sees_letters import LETTERS, letters

# 8. the two platform pages (the map left "/" for /network-communications, services left "/services" for
# /publicly-accessible-services on 2026-12-02; "/" is the Overview and "/services" a 302 since)
LAYOUT_PATHS = ("/network-communications", "/publicly-accessible-services")


MEASURED = set()                                       # the LAYOUT_PATHS check 8 ran on, by any role


def layout_access_problems(perms, peace, statuses):
    """A role with 'view' and Peace of mind off must be answered 200 on each LAYOUT_PATH (statuses: path -> status,
    asked without following redirects); a role without 'view', or in Peace of mind, is refused or redirected: fine."""
    if "view" not in perms or peace:
        return []
    return [f"check 8: {p} answered {statuses.get(p)} to a role with 'view' (not 200)" for p in LAYOUT_PATHS
            if statuses.get(p) != 200]


# 9. the browser tells the page what its policy refused, in every frame and on every page; lgCspReport hands it to this run
CSP_WATCH = """document.addEventListener('securitypolicyviolation',
  (e) => window.lgCspReport([e.effectiveDirective, e.blockedURI, location.pathname]));"""
MAP_PATH = LAYOUT_PATHS[0]


def watch_policy(ctx):
    """The list every page of this browser window adds to when its policy refuses something."""
    reports = []
    ctx.expose_function("lgCspReport", lambda report: reports.append(report))   # not reports.append: Playwright marks the function
    ctx.add_init_script(CSP_WATCH)
    return reports


def csp_problems(reports):
    """What the policy refused, [directive, what, page]: each is a problem but one, the WebAssembly the map library asks
    for on the map's page, which the policy refuses on purpose (docs/SECURITY.md)."""
    return sorted({f"the page policy refused: {rule} {what or 'inline'} on {at}" for rule, what, at in reports
                   if (what, at) != ("wasm-eval", MAP_PATH)})


def plant_problems(took, reports):
    """An inline style planted on a page, as a <style> and as an attribute (CSP_PLANT: did each take effect?): both must
    be refused and both reported, or the rows of 9 could not fail."""
    told = {rule for rule, _what, _at in reports}
    return [f"a planted {kind} was {'applied' if on else 'refused'} and {'reported' if rule in told else 'not reported'}"
            for kind, rule, on in zip(("<style>", "style attribute"), ("style-src-elem", "style-src-attr"), took)
            if on or rule not in told]


def unmeasured(measured):
    """The LAYOUT_PATHS check 8 measured for no role: the run fails on any (check 8 did not run there)."""
    return [p for p in LAYOUT_PATHS if p not in measured]


def route_problem(n_rows, r):
    """The first row's connector (ROUTE_JS's answer r): no rows is its own line (the data), no window a layout problem."""
    if not n_rows:
        return "no rows to open (data): counted as a FAIL, the connector was not measured"
    if not r:
        return "no detail window with its connector opened from the first row (no visible #modal .m-route)"
    if r["off"] > 4 or r["gapL"] > 40 or r["gapR"] > 40:
        return f"the detail window's connector is not centred between the two places ({r})"
    return ""


def held_or(pf, name, rel):
    """The held copy (LG_HELD_DIR/<name>.new) when there is one, else the tree's file: the rule of the other checks."""
    held = os.environ.get("LG_HELD_DIR", "")
    h = os.path.join(held, name + ".new") if held else ""
    return h if h and os.path.isfile(h) else os.path.join(pf, rel)


def platform_page_of(path, pf):
    """The template the route `path` answers with in the platform at `pf`, read from its code, or why not: the handler's
    last return must render a template (directly, or through a helper the app hands in), never redirect. Only the
    platform's own top-level modules (every route lives there; never .venv*, tests/ or site-packages), each the held
    copy when LG_HELD_DIR holds one."""
    srcs = {}
    for f in sorted(os.listdir(pf)):
        if f.endswith(".py") and os.path.isfile(os.path.join(pf, f)):
            srcs[f] = open(held_or(pf, f, f), encoding="utf-8").read()
    for src in srcs.values():
        m = re.search(r'^([ \t]*)@app\.route\("' + re.escape(path) + r'"[,)].*?\n(?:\1@.*\n)*\1def \w+\(.*\n((?:\1[ \t]+.*\n|\s*\n)*)', src, re.M)
        if not m:
            continue
        rets = re.findall(r"^\s*return (.*)$", m.group(2), re.M)
        last = rets[-1] if rets else ""
        if not last or "redirect(" in last:
            return None, f"{path} answers with {last or 'nothing'}"
        t = re.match(r'render_template\("([^"]+)"', last)
        if t:
            return t.group(1), ""
        c = re.match(r"(\w+)\(", last)                    # a helper handed in: page = ctx["platform_page"], then its def
        key = None
        for lhs, rhs in re.findall(r"^\s*([\w ,]+?)\s*=\s*(ctx\[.*)$", src, re.M):
            names, keys = [n.strip() for n in lhs.split(",")], re.findall(r'ctx\["(\w+)"\]', rhs)
            if c and c.group(1) in names and len(names) == len(keys):
                key = keys[names.index(c.group(1))]
        fn = None
        for s in srcs.values():
            fm = key and re.search(r'"' + key + r'":\s*(\w+)', s)
            fn = fn or (fm and fm.group(1))
        for s in srcs.values():
            dm = fn and re.search(r"^def " + fn + r"\(.*\n((?:[ \t]+.*\n|\s*\n)*)", s, re.M)
            t = dm and re.search(r'render_template\("([^"]+)"', dm.group(1))
            if t:
                return t.group(1), ""
        return None, f"{path}: cannot tell what {last[:60]} renders"
    return None, f"{path} is no route"


def layout_keys_check(paths, pf):
    """[] when every path is a platform page check 8 can measure, else the problems: HUD_JS needs `.hud > .kpis` (the
    figures strip a direct child of the top bar) and the rows (#rows)."""
    probs = []
    for p in paths:
        tpl, why = platform_page_of(p, pf)
        html = open(held_or(pf, tpl, os.path.join("templates", tpl)), encoding="utf-8").read() if tpl else ""
        if not tpl:
            probs.append(why)
        elif not (hud_kpis_child(html) and 'id="rows"' in html):
            probs.append(f"{p} renders {tpl}: no figures strip right inside the top bar and rows (not a platform page)")
    return probs


def hud_kpis_child(html):
    """True when an element of class "kpis" is a direct child of the <header class="hud"> (what `.hud > .kpis` finds)."""
    m = re.search(r'<(\w+)[^>]*\bclass="(?:[^"]* )?hud(?: [^"]*)?"[^>]*>', html)
    if not m:
        return False
    depth, voids = 0, {"br", "img", "input", "meta", "link", "hr", "source", "wbr", "area", "col", "embed", "track"}
    for t in re.finditer(r"<!--.*?-->|<(/?)(\w+)([^>]*?)(/?)>", html[m.end():], re.S):
        if not t.group(2):
            continue
        closing, tag, attrs = t.group(1), t.group(2).lower(), t.group(3)
        if closing:
            depth -= 1
            if depth < 0:
                return False                               # the top bar ended
        elif tag not in voids and not t.group(4):
            if depth == 0 and re.search(r'\bclass="(?:[^"]* )?kpis(?: [^"]*)?"', attrs):
                return True
            depth += 1
        elif depth == 0 and re.search(r'\bclass="(?:[^"]* )?kpis(?: [^"]*)?"', attrs):
            return True
    return False


VIEWPORT = {"width": 1400, "height": 900}             # each role's browser window (new_context), and after a failed page


def run_pages(role, paths, check, out=print, page=None):
    """Each page its own result: check(path) -> (problems, words for an ok line). An exception on one page (a goto
    timeout, a script run after it navigated away) is a FAIL line for that page, counted, and the next page and the
    next roles still run; the page's window is put back to VIEWPORT and Escape pressed (a check left it resized or a
    window open), each step guarded. Returns the number of pages that failed."""
    failed = 0
    for path in paths:
        try:
            probs, tail = check(path)
        except Exception as e:                          # noqa: BLE001 (counted as a FAIL: never a silent pass)
            probs, tail = [f"the page could not be checked: {type(e).__name__}: {str(e)[:200]}"], ""
            if page is not None:
                try:
                    page.set_viewport_size(dict(VIEWPORT))
                except Exception:                       # noqa: BLE001 (the FAIL above is already counted)
                    pass
                try:
                    page.keyboard.press("Escape")
                except Exception:                       # noqa: BLE001
                    pass
        if probs:
            failed += 1
            out(f"  FAIL {role} {path}: " + " | ".join(probs))
        else:
            out(f"  ok   {role} {path} {tail}".rstrip())
    return failed


def code_words(src):
    """The code's tokens, comments and line breaks left out, one space apart: a wiring check that does not hang on
    whitespace, line wrapping or a comment (a fragment's unclosed bracket ends the list there)."""
    import io
    import tokenize
    skip = {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER}
    out = []
    try:
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type not in skip:
                out.append(t.string)
    except (tokenize.TokenError, SyntaxError):
        pass
    return " ".join(out)


def code_depths(src, needle):
    """The columns at which the logical lines holding `needle` (as code_words) start: the block depth, which
    code_words leaves out (a line moved under another block starts further right; a wrapped line does not)."""
    import io
    import tokenize
    want, cols, cur, col = f" {code_words(needle)} ", [], [], None
    skip = {tokenize.COMMENT, tokenize.NL, tokenize.INDENT, tokenize.DEDENT}
    try:
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                if cur and want in f" {' '.join(cur)} ":
                    cols.append(col)
                cur, col = [], None
            elif t.type not in skip:
                col = t.start[1] if col is None else col
                cur.append(t.string)
    except (tokenize.TokenError, SyntaxError):
        pass
    return cols


if sys.argv[1:2] == ["--layout-keys"]:
    _pf = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    _new, _old = layout_keys_check(LAYOUT_PATHS, _pf), layout_keys_check(("/", "/services"), _pf)
    _nest = (hud_kpis_child('<header class="hud"><a href="/">x</a><div class="kpis" id="kpis"></div></header>'),
             hud_kpis_child('<header class="hud"><div class="wrap"><div class="kpis" id="kpis"></div></div></header>'),
             hud_kpis_child('<header class="hud"></header><div class="kpis" id="kpis"></div>'))
    print(f"  {'ok  ' if not _new else 'FAIL'} 8. check 8's pages {LAYOUT_PATHS} are platform pages" + (f": {_new}" if _new else ""))
    print(f"  {'ok  ' if len(_old) == 2 else 'FAIL'} ...the planted negative (the old keys '/', '/services') is caught: {_old}")
    print(f"  {'ok  ' if _nest == (True, False, False) else 'FAIL'} ...a figures strip wrapped or outside the top bar is "
          f"caught, one right inside passes (.hud > .kpis): {_nest}")
    _ok200 = dict.fromkeys(LAYOUT_PATHS, 200)
    _acc = (layout_access_problems(["view"], False, _ok200), layout_access_problems(["view"], False, {**_ok200, LAYOUT_PATHS[0]: 403}),
            layout_access_problems(["view", "users"], False, {**_ok200, LAYOUT_PATHS[0]: 302}),
            layout_access_problems(["view", "users"], True, dict.fromkeys(LAYOUT_PATHS, 302)), layout_access_problems(["audit"], False, dict.fromkeys(LAYOUT_PATHS, 403)))
    _acc_ok = [bool(a) for a in _acc] == [False, True, True, False, False]
    print(f"  {'ok  ' if _acc_ok else 'FAIL'} ...a 'view' role refused (403) or redirected (302) on a platform page fails; 200, "
          f"Peace of mind and a role without 'view' do not: {[len(a) for a in _acc]}")
    _um = (unmeasured(set()), unmeasured({LAYOUT_PATHS[0]}), unmeasured(set(LAYOUT_PATHS)))
    _um_ok = [len(u) for u in _um] == [2, 1, 0]
    print(f"  {'ok  ' if _um_ok else 'FAIL'} ...a platform page check 8 measured for no role fails the run: {_um}")
    _rt = (route_problem(0, None), route_problem(5, None), route_problem(5, {"off": 9, "gapL": 0, "gapR": 0}), route_problem(5, {"off": 1, "gapL": 3, "gapR": 3}))
    _rt_ok = _rt[0].startswith("no rows to open (data): counted as a FAIL") and _rt[1].startswith("no detail window") and "not centred" in _rt[2] and _rt[3] == ""
    print(f"  {'ok  ' if _rt_ok else 'FAIL'} ...no rows is its own line (data), no detail window and an off-centre connector "
          f"are layout problems: {_rt}")
    _src = open(os.path.abspath(__file__), encoding="utf-8").read().split("\nBASE = os.environ", 1)[-1]   # the browser part
    _me = code_words(_src)
    _wired = [w for w in ("try:\n    paths, access = pages_of(pg)\nexcept Exception as e:", "if access:", "MEASURED.add(path)",
                          "rp = route_problem(n_rows, r)", "if unmeasured(MEASURED):", 'pg.wait_for_selector("#modal .m-route", state="visible"',
                          "fails += run_pages(role, paths,", "reports = watch_policy(ctx)", "+ csp_problems(reports) + load_probs",
                          'fails += run_pages(role, ["(the page policy)"],', 'fails += run_pages("signed out", SIGNED_OUT,')
              if f" {_me} ".count(f" {code_words(w)} ") != 1]
    # the block each sits in (code_words has no depth): in the role loop (8), the page list inside its try (12)
    _wired += [f"{w} at column {code_depths(_src, w)}, not [{c}]" for w, c in
               (("if access:", 8), ("paths, access = pages_of(pg)", 12), ("fails += run_pages(role, paths,", 8))
               if code_depths(_src, w) != [c]]
    print(f"  {'ok  ' if not _wired else 'FAIL'} ...the browser run uses them (each once, in its block)" + (f": missing {_wired}" if _wired else ""))

    class _StubPage:                                   # a page object whose goto times out on one page; records the reset
        def __init__(self, broken=False):
            self.went, self.reset, self.broken = [], [], broken
            self.keyboard = self

        def goto(self, url, **_k):
            if url.endswith("/b"):
                raise TimeoutError("made-up goto timeout")
            self.went.append(url)

        def set_viewport_size(self, size):
            self.reset.append(("viewport", size))
            if self.broken:
                raise RuntimeError("made-up closed page")

        def press(self, key):
            self.reset.append(("key", key))
            if self.broken:
                raise RuntimeError("made-up closed page")
    _sp, _sb, _lines = _StubPage(), _StubPage(broken=True), []
    _n = run_pages("stub", ["/a", "/b", "/c"], lambda path: (_sp.goto("http://x" + path), ([], "(stub)"))[1], _lines.append, _sp)
    _n2 = run_pages("stub", ["/a"], lambda path: (["a made-up problem"], ""), _lines.append, _sp)
    _n3 = run_pages("stub", ["/b", "/c"], lambda path: (_sb.goto("http://x" + path), ([], "(stub)"))[1], _lines.append, _sb)
    _reset = [("viewport", VIEWPORT), ("key", "Escape")]
    _pg_ok = ((_n, _n2, _n3, _sp.went, _sp.reset, _sb.reset, _sb.went) == (1, 1, 1, ["http://x/a", "http://x/c"], _reset, _reset, ["http://x/c"])
              and _lines[1].startswith("  FAIL stub /b: the page could not be checked: TimeoutError"))
    print(f"  {'ok  ' if _pg_ok else 'FAIL'} ...a page that raises (a goto timeout) is a FAIL line for that page, counted, its window "
          f"reset ({VIEWPORT}, Escape; a reset that raises too ends nothing), and the next page still runs; a page with a problem "
          f"is counted: {(_n, _n2, _n3, _sp.went)} {_sp.reset} {_lines[:3]}")
    _wasm = ["script-src", "wasm-eval", MAP_PATH]
    _csp = (csp_problems([]), csp_problems([_wasm]), csp_problems([["script-src", "wasm-eval", "/overview"]]),
            csp_problems([["style-src-attr", "inline", MAP_PATH], _wasm]))
    _csp_ok = [len(c) for c in _csp] == [0, 0, 1, 1]
    print(f"  {'ok  ' if _csp_ok else 'FAIL'} 9. anything the page policy refused is a problem, on the map too; only the map's "
          f"WebAssembly is not: {_csp}")
    _both = [["style-src-elem", "inline", "/"], ["style-src-attr", "inline", "/"]]
    _plant = (plant_problems([False, False], _both), plant_problems([True, True], []), plant_problems([False, False], _both[:1]))
    _plant_ok = [len(x) for x in _plant] == [0, 2, 1]
    print(f"  {'ok  ' if _plant_ok else 'FAIL'} ...a planted inline style that is applied, or refused without a report, fails: {_plant}")
    class _Window:                                      # a window that marks the function it is given, as Playwright does
        def expose_function(self, _name, function):
            function.marked, self.function = True, function

        def add_init_script(self, script):
            self.script = script
    _w, _seen = _Window(), None
    try:
        _seen = watch_policy(_w)
        _w.function(_both[0])
    except AttributeError as e:
        _seen = str(e)
    _watch_ok = _seen == _both[:1] and _w.script == CSP_WATCH
    print(f"  {'ok  ' if _watch_ok else 'FAIL'} ...the browser takes the function that collects the reports, and a report reaches the list: {_seen}")
    _bad = bool(_new) + (len(_old) != 2) + (_nest != (True, False, False)) + (not _acc_ok) + (not _um_ok) + (not _rt_ok) + bool(_wired) + (not _pg_ok) + (not _csp_ok) + (not _plant_ok) + (not _watch_ok)
    print(f"\n{11 - _bad}/11 checks passed" + (f"; {_bad} FAILED" if _bad else ""))
    sys.exit(1 if _bad else 0)

BASE = os.environ.get("LG_BROWSER_BASE", "")
ACC = os.environ.get("LG_BROWSER_ACCOUNTS", "")
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    # not in .venv: run again with the test tools' Python, so the suite runs the check instead of skipping it (2026-11-26)
    from sees_letters import browser_tools
    if BASE and ACC:
        browser_tools(__file__)
if not (BASE and ACC and os.path.exists(ACC) and sync_playwright):
    print("SKIPPED: set LG_BROWSER_BASE and LG_BROWSER_ACCOUNTS (a test system's test accounts) and install Playwright "
          "with Chromium to run the browser checks")
    sys.exit(77)
ACCOUNTS = json.load(open(ACC, encoding="utf-8"))
ROLES = sys.argv[1:] or list(ACCOUNTS)
NEVER = ("logout", "/api/", "download", "export", ".csv", ".pdf", ".zip", "/static/")
MAX_PAGES = 40          # more than any role has; a page past it is a problem, never left out without a word

# 5. loading (the user, 2026-11-18: "check the loading screens load properly and don't load twice"): watched from the
# first moment of every page. The centred logo (loader.js #lgTransition) is on screen at most once and draws itself at
# most once; the pages' loading lines (st-loading, i-loading, ...) do not come back once they have gone; and nothing
# is still loading once the page has settled (30 s at most).
LOAD_WATCH = """(() => {
  const ev = []; window.__lgLoad = ev; const t0 = performance.now(); const now = () => Math.round(performance.now() - t0);
  const SEL = '.i-loading, .st-loading, .lg-loading, .svc-loading, .kbn-loading, .mp-loading';
  let lineOn = false, ovOn = false;
  const tick = () => {
    const vis = [...document.querySelectorAll(SEL)].some(e => e.offsetParent !== null);
    if (vis !== lineOn) { lineOn = vis; ev.push(['line', vis, now()]); }
    const o = document.getElementById('lgTransition');
    const on = !!o && o.classList.contains('on') && !o.classList.contains('leaving');
    if (on !== ovOn) { ovOn = on; ev.push(['overlay', on, now()]); }
  };
  const go = () => {
    setInterval(tick, 40); tick();
    new MutationObserver(ms => { for (const m of ms) { const t = m.target;
      if (t.classList && t.classList.contains('lg-logo-wrap') && t.closest('#lgTransition') && t.classList.contains('drawing')
          && !String(m.oldValue || '').includes('drawing')) ev.push(['draw', true, now()]); } })
      .observe(document.documentElement, {subtree: true, attributes: true, attributeFilter: ['class'], attributeOldValue: true});
  };
  if (document.body) go(); else document.addEventListener('DOMContentLoaded', go);
})();"""


def loading_problems(ev, settled):
    """What the watch saw: [(kind, on, ms)] -> the problems a person would see."""
    probs = []
    shows = [e for e in ev if e[0] == "overlay" and e[1]]
    draws = [e for e in ev if e[0] == "draw"]
    lines = [e for e in ev if e[0] == "line"]
    if len(shows) > 1:
        probs.append(f"the loading logo came {len(shows)} times (at {[e[2] for e in shows]} ms)")
    if len(draws) > 1:
        probs.append(f"the loading logo drew itself {len(draws)} times (at {[e[2] for e in draws]} ms)")
    # a loading line that went away and came back more than a moment later: the page loaded twice
    for a, b in zip(lines, lines[1:]):
        if not a[1] and b[1] and b[2] - a[2] > 150:
            probs.append(f"loading lines came back at {b[2]} ms after finishing at {a[2]} ms")
            break
    if not settled:
        probs.append("still loading after 30 s")
    return probs


FOCUSABLE = "a[href], button, input:not([type=hidden]), select, textarea, summary, [tabindex]:not([tabindex='-1']), [contenteditable='true']"
PAGE_JS = """(sel) => {
  // what a person can see and use: rendered, not transparent (a native select under a custom one), not in a closed
  // <details>, not under an open modal panel (the controls behind it are out of reach on purpose)
  const modal = [...document.querySelectorAll('dialog[open], [aria-modal="true"]')].find(m => m.getBoundingClientRect().width > 0);
  const vis = (e) => { const r = e.getBoundingClientRect();
    const seen = e.checkVisibility ? e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true, contentVisibilityAuto: true}) : true;
    return seen && r.width > 1 && r.height > 1 && !e.closest('[hidden],[inert]') && !e.disabled && (!modal || modal.contains(e))
      && !e.closest('details:not([open]) > :not(summary)') && parseFloat(getComputedStyle(e).opacity) > .05; };
  // a radio group is one Tab stop, as browsers make it: its chosen option (or its first, when none is chosen); the
  // others are reached with the arrow keys (Security → Sign-in check, 2026-11-25)
  const otherRadio = (e) => { if (e.type !== 'radio' || !e.name) return false;
    const g = [...document.querySelectorAll(`input[type=radio][name="${CSS.escape(e.name)}"]`)].filter(x => !x.disabled);
    const stop = g.find(x => x.checked) || g[0]; return stop !== e; };
  let n = 0; for (const e of document.querySelectorAll(sel)) { if (vis(e) && !otherRadio(e)) e.dataset.kb = String(++n); }
  const name = (e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + ': ' + (e.getAttribute('aria-label') || e.textContent || '').trim().slice(0, 40);
  const pointer = [...document.querySelectorAll('body *')].filter(e => vis(e) && getComputedStyle(e).cursor === 'pointer'
      && !e.matches(sel) && !e.closest(sel) && !(e.tagName === 'LABEL' && e.control) && !e.closest('label')?.control && !(e.parentElement && getComputedStyle(e.parentElement).cursor === 'pointer')
      && !e.closest('canvas, svg, .maplibregl-canvas-container')).map(name).slice(0, 8);
  const lists = [...document.querySelectorAll('ul, ol')].filter(l => vis(l) && !l.getAttribute('role')).flatMap(l => [...l.children]
      .filter(c => !['LI', 'SCRIPT', 'TEMPLATE'].includes(c.tagName) || (c.tagName === 'LI' && c.getAttribute('role'))).map(c => name(l) + ' > ' + name(c))).slice(0, 8);
  const cut = [...document.querySelectorAll('body *')].filter(e => vis(e) && e.children.length <= 2 && e.textContent.trim()
      && getComputedStyle(e).textOverflow === 'ellipsis' && e.scrollWidth > e.clientWidth + 2).map(name).slice(0, 8);
  // RULE (the user, 2026-11-19): no MITRE ATT&CK technique or mitigation shown twice in one box (a card, the advisory's
  // list, a dialog); the advisor's review queues (suggested / removed mappings, one per source on purpose) left out
  const rx = /^\\s*((?:T\\d{4}(?:\\.\\d{3})?)|(?:M\\d{4}))\\b/, boxes = new Map(), dup = [];
  for (const e of document.querySelectorAll('body *')) {
    if (!vis(e) || e.closest('.av-tech-pending, .av-tech-removed, .av-tech-removedlist')) continue;
    if ([...e.children].some(c => rx.test(c.textContent || ''))) continue;
    const t = (e.textContent || '').trim(), m = rx.exec(t); if (!m || t.length > 160) continue;
    let b = e.closest('.av-tech-out, .av-attack, article, section, dialog, [role=dialog], .card, details, body');
    if (b && b.classList.contains('av-tech-out')) b = b.parentElement;
    let s = boxes.get(b); if (!s) boxes.set(b, s = new Map()); s.set(m[1], (s.get(m[1]) || 0) + 1);
  }
  for (const [b, s] of boxes) for (const [k, c] of s) if (c > 1) dup.push(k + ' x' + c + ' in ' + String(b.className || b.tagName).slice(0, 40));
  return {n, pointer, lists, cut, dup: dup.slice(0, 8)}; }"""


# what Tab did not reach: [its number, its words], every one of them
MISSED = """(got) => [...document.querySelectorAll('[data-kb]')].filter(e => !got.includes(e.dataset.kb) && e.isConnected && e.getBoundingClientRect().width > 0)
  .map(e => [e.dataset.kb, e.tagName.toLowerCase() + ': ' + (e.getAttribute('aria-label') || e.textContent || e.value || '').trim().slice(0, 40)])"""
# the groups with one stop for Tab: for each control left out of the Tab order (tabindex -1), the nearest box that holds a control of its
# kind Tab does stop at; it is a group only with exactly one such stop, one that Tab reached. Tabs last: another view may be drawn anew
ONE_STOP = """(got) => { const boxes = new Map();
  for (const e of document.querySelectorAll('[data-kb][tabindex="-1"]')) {
    const alike = (x) => x.tagName === e.tagName && x.getAttribute('role') === e.getAttribute('role');
    let box = e.parentElement; while (box && ![...box.querySelectorAll('[tabindex="0"]')].some(alike)) box = box.parentElement;
    if (!box || boxes.has(box)) continue;
    const all = [...box.querySelectorAll('[data-kb][tabindex]')].filter(alike), stops = all.filter((x) => x.tabIndex === 0);
    if (stops.length === 1 && got.includes(stops[0].dataset.kb)) boxes.set(box, [stops[0].dataset.kb, all.length, e.getAttribute('role') === 'tab']); }
  return [...boxes.values()].sort((a, b) => a[2] - b[2]); }"""
FOCUSED = "() => document.activeElement?.dataset.kb || ''"


# LG Activity asks for new events by itself and then draws its charts anew: the controls the keys are counted on would be gone.
# "waiting" is the server's own answer when there is nothing new; the page asks again later
LIVE = "**/api/activity/live"


def nothing_new(route):
    route.fulfill(status=200, content_type="application/json", body='{"state": "waiting"}')


def by_arrows(pg, reached):
    """What the arrow keys reach from the one stop of each group (Home, then ArrowRight through it), and what is wrong on the way back to that stop."""
    found, wrong = set(), []
    for stop, size, _tabs in pg.evaluate(ONE_STOP, sorted(reached)):
        pg.evaluate("(k) => document.querySelector(`[data-kb=\"${k}\"]`)?.focus()", stop)
        pg.keyboard.press("Home")
        for _ in range(size):
            found.add(pg.evaluate(FOCUSED))
            pg.keyboard.press("ArrowRight")
        pg.keyboard.press("Home")
        for _ in range(size):                                # the view and the stop the page had
            if pg.evaluate(FOCUSED) == stop:
                break
            pg.keyboard.press("ArrowRight")
        else:
            wrong.append(f"the arrow keys do not come back to where Tab stops in a group of {size}")
        pg.wait_for_timeout(500)
    return found - {""}, wrong


def not_reached(pg, reached):
    """[the controls neither Tab nor the arrow keys reach, what is wrong with a group, how many the arrow keys reached]"""
    missed = pg.evaluate(MISSED, sorted(reached))            # before the arrow keys: they may open another view
    arrows, wrong = by_arrows(pg, reached) if missed else (set(), [])
    left = [words for kb, words in missed if kb not in arrows]
    return left, wrong, len({kb for kb, _words in missed} & arrows)


# a group whose arrow keys work (one of its marks is the stop, not the first), and the ways it can fail
GROUP = """<!doctype html><html lang="en"><title>Made-up</title><div id="g">%s</div>%s<script>{      // its own scope: each group is set into the same tab
  const all = [...document.querySelectorAll("#g button")];
  document.getElementById("g").addEventListener("keydown", (ev) => { const i = all.indexOf(ev.target), to = { ArrowRight: i + STEP, ArrowLeft: i - 1, Home: 0 }[ev.key]; if (to === undefined || !STEP) return;
    const next = all[Math.min(all.length - 1, to)]; all[i].tabIndex = -1; next.tabIndex = 0; next.focus(); });
  document.body.dataset.ran = "STEP"; }
</script></html>"""
MARKS = "".join(f'<button tabindex="{0 if i == 2 else -1}">mark {i}</button>' for i in range(12))
GROUPS = (("a group the arrow keys go through", MARKS, "", 1, [], 11), ("a group whose arrow keys do nothing", MARKS, "", 0, [f"button: mark {i}" for i in range(12) if i != 2], 0),
          ("a group whose arrow keys leave marks out", MARKS, "", 2, [f"button: mark {i}" for i in (1, 3, 5, 7, 9)], 6),
          ("a control on its own that Tab leaves out", "", '<button tabindex="-1">alone</button>', 1, ["button: alone"], 0),
          ("a group with two stops", MARKS.replace('"-1">mark 5', '"0">mark 5'), "", 1, [f"button: mark {i}" for i in range(12) if i not in (2, 5)], 0))


PARTS = 12      # presses inside one date and time field: day, month, year, hour, minutes, AM or PM and the calendar are a stop each


def tab_walk(pg, n):
    """(what Tab reaches, whether it stays on one control for good)"""
    reached, prev, same = set(), None, 0
    for _ in range(min(4000, n * 4 + 80)):            # long pages: enough presses to reach the end
        pg.keyboard.press("Tab")
        # inside an embedded page (the review page's Executive views) focus moves within the frame: not a trap
        k = pg.evaluate("""(() => { const a = document.activeElement; if (!a) return '';
            if (a.tagName === 'IFRAME') { try { const i = a.contentDocument.activeElement; return 'frame:' + (i ? i.tagName + (i.textContent || '').slice(0, 20) + i.className : ''); } catch (e) { return 'frame'; } }
            // every element its own identity: several unlabelled inputs in a row are not one stuck element
            window.__kbid = window.__kbid || new WeakMap(); window.__kbn = window.__kbn || 0;
            if (!window.__kbid.has(a)) window.__kbid.set(a, 'u' + (++window.__kbn));
            return a.dataset.kb || window.__kbid.get(a); })()""")
        reached.add(k)
        same = same + 1 if k == prev else 0
        prev = k
        if same > (PARTS if pg.evaluate("() => (document.activeElement?.type || '').startsWith('date')") else 5):
            return reached, True
    return reached, False


# a page of made-up fields; the last one is reached unless a field keeps the keyboard
FIELDS = "<input type='datetime-local'><input type='datetime-local'><button>the last</button><script>%s</script>"
KEEPS = "document.querySelectorAll('input')[%d].addEventListener('keydown', (e) => { if (e.key === 'Tab') e.preventDefault(); });"


def planted_groups(pg):
    """The keyboard row can fail: [] when each made-up group is judged as it is."""
    wrong = []
    for name, marks, beside, step, want, arrows in GROUPS:
        pg.set_content((GROUP % (marks, beside)).replace("STEP", str(step)))
        if pg.evaluate("() => document.body.dataset.ran") != str(step):
            wrong.append(f"{name}: its script did not run")
        pg.evaluate(PAGE_JS, FOCUSABLE)
        stops = set(pg.evaluate("() => [...document.querySelectorAll('[data-kb]')].filter((e) => e.tabIndex === 0).map((e) => e.dataset.kb)"))
        left, _wrong, n = not_reached(pg, stops)
        if (left, n) != (want, arrows):
            wrong.append(f"{name}: {left}, {n} by the arrow keys")
    for name, script, want in (("two date and time fields", "", (3, False)), ("one of them keeps the keyboard", KEEPS % 1, (2, True))):
        pg.set_content(FIELDS % script)
        n = pg.evaluate(PAGE_JS, FOCUSABLE)["n"]
        got, trapped = tab_walk(pg, n)
        if (len([k for k in got if k.isdigit()]), trapped) != want:
            wrong.append(f"{name}: {sorted(got)}, trapped {trapped}")
    return wrong


_TOTP_LAST = {}          # the last 30-second step used per account: each code works once (sign-in and step-up alike)


def totp(secret):
    """A fresh authenticator code: never the step used last for this account, never in a step's last seconds."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    while 30 - int(time.time()) % 30 < 6 or _TOTP_LAST.get(secret) == int(time.time()) // 30:
        time.sleep(1)
    step = int(time.time()) // 30
    _TOTP_LAST[secret] = step
    d = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


# the fresh check before high-value actions (stepup.py, lg-stepup.js): the sweep answers it as a person would, with
# a fresh authenticator code, so downloads and other high-value actions carry on (internal installations ask for a code)
STEPUP_AUTO = """(() => { const fix = () => {
    if (!window.LGStepUp || window.LGStepUp.lgAuto) return;
    window.LGStepUp.ask = async (info, target) => {
      if (info.stepup !== 'code' || !window.lgStepupCode) return { ok: false };
      const code = await window.lgStepupCode();
      const r = await fetch('/api/stepup/code', { method: 'POST', credentials: 'same-origin', lgStepupDone: true,
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]')?.content || '' },
        body: JSON.stringify({ code, ...target }) });
      return r.ok ? r.json() : { ok: false };
    };
    window.LGStepUp.lgAuto = true; };
  document.addEventListener('DOMContentLoaded', fix); setInterval(fix, 250); })();"""


_STEPUP_CTX = set()


def sign_in(ctx, acc):
    if acc.get("secret") and id(ctx) not in _STEPUP_CTX:
        ctx.expose_function("lgStepupCode", lambda: totp(acc["secret"]))
        ctx.add_init_script(STEPUP_AUTO)
        _STEPUP_CTX.add(id(ctx))
    pg = ctx.new_page()
    pg.goto(urljoin(BASE, "/login"))
    with pg.expect_navigation():
        # the form that has the username field, not forms[0]: with sign-up on, the page's first form is /register's
        # (2026-12-09, on the test system: "Cannot set properties of undefined" on forms[0].username)
        pg.evaluate("([u, p]) => { const f = document.querySelector('form input[name=username]').form; f.username.value = u; f.password.value = p; f.submit(); }", [acc["name"], acc["pw"]])
    if acc.get("secret"):
        with pg.expect_navigation():
            pg.evaluate("(c) => { const i = document.querySelector('input[name=code]'); i.value = c; i.form.submit(); }", totp(acc["secret"]))
    time.sleep(1.5)
    if "/login" in pg.url:
        raise RuntimeError(f"sign-in failed for {acc['name']}")
    return pg


def pages_of(pg):
    # the page itself, not every file it loads from outside (Mapbox, deck.gl, fonts): "load" waited for those and timed
    # the row out at 30 s on a machine where outside hosts are slow (2 Dec); the same wait as the per-page checks (:561)
    # and the sweep; an answer that is not the page fails the row
    r = pg.goto(urljoin(BASE, "/overview"), wait_until="domcontentloaded", timeout=120000)
    if r is None or r.status >= 400:
        raise RuntimeError(f"/overview answered {r.status if r else 'nothing'}")
    time.sleep(3)
    hrefs = pg.eval_on_selector_all("a[href]", "as => as.map(a => a.getAttribute('href'))")
    # "/" is the Overview (the map moved to /network-communications on 2026-12-02); check 8's two platform pages come
    # first for every role they open for, so the page cap never leaves check 8 out. A role that should see them
    # ('view' in /api/me, Peace of mind not on: the Overview's .ov-peace line) and is not answered 200 is a problem
    perms = (pg.request.get(urljoin(BASE, "/api/me")).json() or {}).get("perms") or []
    peace = pg.evaluate("!!document.querySelector('.ov-peace')")
    st = {p: pg.request.get(urljoin(BASE, p), max_redirects=0).status for p in LAYOUT_PATHS}
    out = ["/overview", "/"] + [p for p in LAYOUT_PATHS if st[p] == 200]
    for h in hrefs:
        u = urlparse(urljoin(BASE, h))
        if u.netloc != urlparse(BASE).netloc or any(w in u.path for w in NEVER) or u.path in out:
            continue
        out.append(u.path)
    past = [f"not opened, past {MAX_PAGES} pages: {out[MAX_PAGES:]}"] if len(out) > MAX_PAGES else []
    return out[:MAX_PAGES], layout_access_problems(perms, peace, st) + past


def tour_walk(pg):
    """The guided tour on this page (tour.js, 2026-11-20): the Tutorial button in the header, every step of the page whose
    part is on it, each step spotlighting something visible with its card on the screen, walked by keyboard to the end;
    Escape ends it; the focus goes back to the button. Returns the problems found."""
    if not pg.evaluate("!!document.querySelector('.hud-right, .mg-top-actions')"):
        return []
    probs = []
    if not pg.evaluate("!!window.LGTour"):
        return ["the tour (tour.js) is not loaded"]
    btn = pg.query_selector(".lg-tour-btn")
    if not btn or not btn.is_visible():
        return ["no Tutorial button in the header"]
    want = pg.evaluate("""() => { const T = window.LGTour, own = T.STEPS[T.pageKey()] || [];
        const vis = (n) => { const r = n.getBoundingClientRect(); return r.width > 2 && r.height > 2 && getComputedStyle(n).visibility !== 'hidden'; };
        return own.filter(([sel]) => [...document.querySelectorAll(sel)].some(vis)).map(s => s[1]); }""")
    have = pg.evaluate("window.LGTour.steps().map(s => s.title)")
    lost = [t for t in want if t not in have]
    if lost:
        probs.append(f"tour steps left out though their part is on the page: {lost}")
    if not pg.evaluate("(window.LGTour.STEPS[window.LGTour.pageKey()] || []).length") and pg.evaluate("location.pathname") != "/":
        probs.append(f"no tour steps for this page ({pg.evaluate('window.LGTour.pageKey()')})")
    # pressed as a keyboard user does: the map's Overview dialog over the page would block a mouse click (the tour
    # explains that dialog then)
    btn.evaluate("b => { b.focus(); b.click(); }")    # focused first, as a click or Enter on it leaves it
    time.sleep(.4)
    # the steps the tour walks are the ones start() lists at the click (tour.js: list = steps(), its card says
    # "1 of <n>"), not `have` above, read before the click: the page can change in between (a test system 2026-12-16, admin
    # on /management: `have` held 30 with the 8 items of the two header menus, open at that moment; at the click the
    # tour listed and walked 22, the menus' items not among them)
    n_tour = pg.evaluate("""() => { const c = document.querySelector('.lg-tour-count');
        const m = c && /^1 of (\\d+)$/.exec(c.textContent.trim()); return m ? +m[1] : null; }""")
    if n_tour is None:
        probs.append("the tour did not open at its first step (no '1 of <n>' on its card)")
        n_tour = len(have)
    seen, bad = 0, []
    for _ in range(n_tour + 2):
        st = pg.evaluate("""() => { const c = document.querySelector('.lg-tour-card'); if (!c) return null;
            const s = document.querySelector('.lg-tour-spot').getBoundingClientRect(), r = c.getBoundingClientRect();
            return {t: c.querySelector('.lg-tour-title').textContent, x: (c.querySelector('.lg-tour-text').textContent || '').length,
                    spot: s.width > 4 && s.height > 4, on: r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight + 1 && r.right <= innerWidth + 1,
                    focus: c.contains(document.activeElement)}; }""")
        if st is None:
            break
        seen += 1
        if not (st["spot"] and st["on"] and st["x"] and st["focus"]):
            bad.append(st["t"])
        pg.keyboard.press("ArrowRight")
        time.sleep(.35)                      # as a person reads: the step settled (scrolled, placed) before it is measured
    if seen != n_tour:
        probs.append(f"the tour showed {seen} of its {n_tour} steps")
    if pg.evaluate("!!document.querySelector('.lg-tour')"):
        probs.append("the tour did not end after its last step")
    if bad:
        probs.append(f"tour steps off screen, pointing at nothing or losing the focus: {bad[:4]}")
    if not pg.evaluate("document.activeElement && document.activeElement.classList.contains('lg-tour-btn')"):
        probs.append("the focus did not go back to the Tutorial button")
    btn.evaluate("b => { b.focus(); b.click(); }")
    time.sleep(.3)
    pg.keyboard.press("Escape")
    time.sleep(.2)
    if pg.evaluate("!!document.querySelector('.lg-tour')"):
        probs.append("Escape did not end the tour")
    return probs


# RULE (the user, 2026-11-20: "this has to be a check ... make sure everywhere that needs a loading screen is well done"):
# every link to another page opens with the loading animation. Each such link on the page is clicked (a mouse click
# event), the loader's go() is watched instead of leaving the page, and a link the loader does not take is a problem.
LOADER_LINKS = r"""() => {
  if (!window.LGLoader) return ['the loader (loader.js) is not on this page'];
  const real = window.LGLoader.go, went = [];
  window.LGLoader.go = (u) => { went.push(u); };
  // after every other listener: never leave the page during the check
  const stop = (e) => { e.preventDefault(); };
  window.addEventListener('click', stop);
  const skip = /^\/(api|static|login|logout|forgot|enrol|welcome|organisation\/logo)(\/|$)/;
  const files = /\.(pdf|csv|zip|json|txt|png|svg)$/i, dl = /\/(report|preview|export|download|file)(\/|$)/;   // LGLoader.isDownload
  const out = [], seen = new Set();
  try {
    for (const a of document.querySelectorAll('a[href]')) {
      const r = a.getBoundingClientRect();
      if (!r.width || !r.height || a.target === '_blank' || a.hasAttribute('download') || a.dataset.noLoader != null) continue;
      const href = a.getAttribute('href'); if (!href.startsWith('/') || href.startsWith('//')) continue;
      const u = new URL(href, location.href);
      if (skip.test(u.pathname) || files.test(u.pathname) || dl.test(u.pathname)) continue;
      if (u.pathname === location.pathname && u.search === location.search) continue;
      const key = u.pathname + u.search; if (seen.has(key)) continue; seen.add(key);
      const n = went.length;
      a.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, button: 0, view: window }));
      if (went.length === n) out.push(`${(a.textContent || a.getAttribute('aria-label') || '').trim().slice(0, 30)} -> ${key}`);
    }
  } finally {
    window.removeEventListener('click', stop);
    window.LGLoader.go = real;
  }
  return out.length ? ['opens without the loading animation: ' + out.slice(0, 6).join('; ')] : [];
}"""


# RULE (the user, r90): each destination is offered once per screen. The navigation a person can see and reach (links,
# data-go buttons and the platforms' JS page buttons), not covered by another layer, is collected; one destination
# offered twice is a problem. A deep link to another part (another #fragment or ?query) is another destination; two
# parts of one item (a table row's number and title, a card) are one offer.
NAV_ONCE = r"""() => {
  const JS = { btnOverview: '/', btnExplore: '/network-communications', btnSettings: '/settings?for=comms' };
  const vis = (n) => { if (n.closest('[hidden],[inert]')) return false;
    if (n.checkVisibility && !n.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const r = n.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
  const uncovered = (n) => { const r = n.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return true;      // scrolled away: still on the page
    const t = document.elementFromPoint(x, y); return !t || t === n || n.contains(t) || t.contains(n) || !!t.closest('.lg-htip'); };
  const skip = /^\/(api|static|logout|login|organisation\/logo)(\/|$)/, files = /\.(pdf|csv|zip|json|txt|png|svg)$/i;
  const offers = new Map();
  for (const n of document.querySelectorAll('a[href], [data-go], button[id]')) {
    if (n.closest('.lg-tour, .lg-tour-offer') || !vis(n) || !uncovered(n)) continue;
    let raw = n.getAttribute('data-go') || (n.tagName === 'A' ? n.getAttribute('href') : '') || JS[n.id] || '';
    if (!raw || !raw.startsWith('/') || raw.startsWith('//') || n.target === '_blank' || n.hasAttribute('download')) continue;
    const u = new URL(raw, location.href);
    if (skip.test(u.pathname) || files.test(u.pathname)) continue;
    const key = u.pathname + u.search + (raw.includes('#') ? '#' + raw.split('#')[1] : '');
    const head = n.closest('header, .hud, .mg-top-actions, .intro-gear-wrap');
    const item = head ? n : (n.closest('.fd-card, .portal-card') || n.closest('tr, li, article') || n);
    const s = offers.get(key) || new Set(); s.add(item); offers.set(key, s);
  }
  const name = (n) => (n.getAttribute('aria-label') || n.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 30);
  const out = [];
  for (const [k, s] of offers) if (s.size > 1) out.push(`${k} x${s.size} (${[...s].map(name).join(' / ')})`);
  return out.length ? ['a destination offered twice on one screen: ' + out.slice(0, 6).join('; ')] : [];
}"""


def nav_once(pg):
    try:
        return pg.evaluate(NAV_ONCE)
    except Exception as e:  # noqa: BLE001
        return [f"the destinations check could not finish: {str(e)[:120]}"]


def loader_links(pg):
    if pg.evaluate("!document.querySelector('.hud-right, .mg-top-actions')"):
        return []                                    # not a signed-in page with a header
    try:
        return pg.evaluate(LOADER_LINKS)
    except Exception as e:  # noqa: BLE001  a page that navigated anyway is itself the problem
        return [f"the loader check could not finish: {str(e)[:120]}"]


# 7. RULE (the user, 2026-11-21): an external account opens exactly three pages, all masked. As the external test account:
# the map (its Overview too), the services platform and Abused or Compromised are opened, each analysis and record the
# page offers first is opened, and every answer of the server (its APIs) is read: none may carry an IP address, an
# e-mail address, a name from the network registry (data/asns.json of this copy, or LG_BROWSER_NAMES: a JSON list of
# made-up names of the test system's data) or a host name of the records (LG_BROWSER_NAMES too). Masked host labels
# ("Host 3f9a…") and network aliases are what is expected. Then every route outside the allow-list
# (external_access.py) is asked for and must be refused (403, or a redirect away from it).
EXT_PAGES = ("/", "/network-communications", "/publicly-accessible-services", "/intelligence")
EXT_REFERENCE = ("/api/infections", "/api/report_glossary", "/api/svc/glossary")   # write-ups: names only, no generic scan
# an address, not a version ("openresty/1.9.3.1", "v10.4.0.12") or a clock time ("12:41:40"): an IPv4 address is not
# glued to a letter, digit, dot, slash or dash; an IPv6 address has "::" or at least five groups (r90 staging found both)
EXT_IP = r"(?<![\w./-])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
EXT_IP6 = r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?)(?![\w:])"
EXT_MAIL = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"


def external_names():
    import re as _re
    names = []
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # the names of the system under test (LG_BROWSER_REGISTRY: its data/asns.json, copied from the test system), never
    # this computer's own registry: r90 staging matched a device vendor on a test system against a name in another registry
    reg_path = os.environ.get("LG_BROWSER_REGISTRY") or os.path.join(here, "data", "asns.json")
    try:
        reg = json.load(open(reg_path, encoding="utf-8")).get("asns", {})
        names += [str(v.get(k) or "").strip() for v in reg.values() for k in ("name", "holder")]
    except (OSError, ValueError):
        pass
    extra = os.environ.get("LG_BROWSER_NAMES", "")
    if extra and os.path.exists(extra):
        names += [str(x) for x in json.load(open(extra, encoding="utf-8"))]
    # a name that is also a report's own name ("Microsoft Sinkhole HTTP") is the report, not a network
    try:
        ref = open(os.path.join(here, "reference", "service_reports.json"), encoding="utf-8").read()
    except OSError:
        ref = ""
    return sorted({n for n in names if len(n) >= 6 and not _re.search(r"(?<![\w])" + _re.escape(n) + r"(?![\w])", ref + " Microsoft", _re.I)})


def external_audit(pg):
    import re as _re
    names, probs, seen = external_names(), [], []

    def on_response(r):
        u = urlparse(r.url)
        if u.netloc != urlparse(BASE).netloc or not u.path.startswith("/api/"):
            return
        try:
            body = r.text()
        except Exception:                                  # noqa: BLE001 (a redirect or an aborted request)
            return
        seen.append(u.path)
        generic = u.path not in EXT_REFERENCE
        kinds = []
        if generic and _re.search(EXT_IP, body):
            kinds.append("IPv4 address")
        if generic and _re.search(EXT_IP6, body, _re.I):
            kinds.append("IPv6 address")
        if generic and any("<email>" not in m for m in _re.findall(EXT_MAIL, body)):
            kinds.append("e-mail address")
        if any(_re.search(r"(?<![\w])" + _re.escape(n) + r"(?![\w])", body, _re.I) for n in names):
            kinds.append("a registry or record name")
        if kinds:
            probs.append(f"{u.path}: {', '.join(kinds)}")
    pg.on("response", on_response)
    try:
        for path in EXT_PAGES:
            pg.goto(urljoin(BASE, path), wait_until="domcontentloaded")
            time.sleep(6)
            # the first analysis and record each page offers (the map's stream, a services record, a report's records)
            for sel in ("#stream li", "#stream .ev", ".it-card button", ".it-card", "#intelCol li"):
                el_ = pg.query_selector(sel)
                if el_ and el_.is_visible():
                    try:
                        el_.click(timeout=2000)
                        time.sleep(2.5)
                        pg.keyboard.press("Escape")
                    except Exception:                      # noqa: BLE001 (covered or gone: the next one)
                        pass
        # every route outside the allow-list: refused
        try:
            sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            import external_access
            allowed = external_access.ALLOWED
        except ImportError:
            return probs + ["external_access.py not found: the refused routes were not checked"]
        try:
            if "app" not in sys.modules:                   # importing app writes data/: in a temporary copy of the
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # platform (tests/lg_inproc.py)
                import lg_inproc
                lg_inproc.platform_copy("lg-test-browser")
            import app as _app                             # the routes of this copy (the running install's own)
            rules = sorted({_re.sub(r"<(?:[^:>]+:)?[^>]+>", "1", r.rule) for r in _app.app.url_map.iter_rules()})
        except Exception:                                  # noqa: BLE001 (this copy cannot start the app here)
            rules = ["/admin", "/settings", "/definitions", "/management", "/advisory", "/audit", "/combinations", "/findings",
                     "/review/1", "/intel/LG-A-1", "/api/settings", "/api/networks", "/api/findings", "/api/copy/record",
                     "/api/lookups/1", "/api/malpedia", "/api/kb/services", "/api/sources", "/api/diagnostics",
                     "/api/svc/hosts.csv", "/api/insight/report", "/api/svc/report", "/api/intelligence/export.csv",
                     "/api/beacon/unknown", "/api/admin/users", "/api/audit/events", "/api/mgmt/report", "/api/organisation"]
        for path in rules:
            if path.startswith(("/static/", "/login", "/logout", "/register", "/forgot", "/healthz")) or path in allowed:
                continue
            r = pg.request.get(urljoin(BASE, path), max_redirects=0)
            if r.status not in (401, 403) and not (300 <= r.status < 400):
                probs.append(f"{path} answered {r.status} (should be refused)")
    finally:
        pg.remove_listener("response", on_response)
    if not seen:
        probs.append("no API answer was seen on the three pages")
    return probs


HUD_JS = """() => { const h = document.querySelector('.hud'), k = document.querySelector('.hud > .kpis');
  if (!h || !k || k.getBoundingClientRect().height < 1) return null;
  const below = [...document.querySelectorAll('.drawer, .stage-bar, .intel-col')].map(e => e.getBoundingClientRect()).filter(r => r.height > 0);
  const hb = h.getBoundingClientRect().bottom, kb = k.getBoundingClientRect().bottom;
  return {inside: kb <= hb + 1, under: below.every(r => r.top >= hb - 1), hud: Math.round(hb), kpis: Math.round(kb)}; }"""
ROUTE_JS = """() => { const m = document.querySelector('#modal .m-route'); if (!m || m.offsetParent === null) return null;
  const [a, w, b] = [...m.children]; const wire = w.querySelector('.wire'), lab = w.querySelector('span');
  if (!wire || !lab || getComputedStyle(m).gridTemplateColumns.split(' ').length < 3) return null;      // phones: one column
  const right = (els) => Math.max(...[...els].map(e => e.getBoundingClientRect().right));
  const left = (els) => Math.min(...[...els].map(e => e.getBoundingClientRect().left));
  const aT = right(a.querySelectorAll('.ep-k, .ep-place > *, .ep-ip')), bT = left(b.querySelectorAll('.ep-k, .ep-place, .ep-ip'));
  const wr = wire.getBoundingClientRect(), lr = lab.getBoundingClientRect();
  return {off: Math.round(Math.abs((aT + bT) / 2 - (lr.left + lr.right) / 2)), gapL: Math.round(wr.left - aT), gapR: Math.round(bT - wr.right)}; }"""
SPOT_JS = """(t) => { const r = t.getBoundingClientRect(); if (r.width < 1 || r.height < 1) return null;
  const f = t.ownerSVGElement ? t.ownerSVGElement.getBoundingClientRect() : null;
  const L = f ? Math.max(r.left, f.left) : r.left, T = f ? Math.max(r.top, f.top) : r.top;
  const W = (f ? Math.min(r.right, f.right) : r.right) - L, H = (f ? Math.min(r.bottom, f.bottom) : r.bottom) - T;
  if (W < 1 || H < 1) return null;
  for (let k = 0; k < 400; k++) { const x = L + W * ((k * 0.618 + .5) % 1), y = T + H * ((k * 0.382 + .5) % 1);
    const u = document.elementFromPoint(x, y); if (u && (u === t || t.contains(u))) return [x, y]; }
  return 'covered'; }"""


def layout_checks(pg, path):
    """8. what a person sees fit together (the user, 2026-11-23): see the module's docstring."""
    probs = []
    if path in LAYOUT_PATHS:
        for w, h in ((1536, 860), (1680, 900), (1920, 1000)):
            pg.set_viewport_size({"width": w, "height": h}); time.sleep(1.2)
            r = pg.evaluate(HUD_JS)
            if not r:                                      # a platform page always has its figures strip
                probs.append(f"at {w}px no figures strip right inside the top bar (.hud > .kpis) to measure")
            elif not (r["inside"] and r["under"]):
                probs.append(f"at {w}px the figures strip is outside the top bar or something starts under it ({r})")
        MEASURED.add(path)
        try:                                               # the first row, as soon as the page has one (15 s at most)
            pg.wait_for_selector("#rows li", state="attached", timeout=15000)
        except Exception:                                  # noqa: BLE001 (none came: counted below)
            pass
        n_rows = pg.locator("#rows li").count()
        r = None
        if n_rows:
            pg.evaluate("() => { const r = document.querySelector('#rows li'); if (r) r.click(); }")
            try:                                           # its detail window, both pages have .m-route (10 s at most)
                pg.wait_for_selector("#modal .m-route", state="visible", timeout=10000); time.sleep(.4)
            except Exception:                              # noqa: BLE001 (not shown: ROUTE_JS answers null)
                pass
            r = pg.evaluate(ROUTE_JS)
        rp = route_problem(n_rows, r)
        if rp:
            probs.append(rp)
        pg.keyboard.press("Escape"); time.sleep(.5)
        pg.set_viewport_size(dict(VIEWPORT)); time.sleep(.8)
    if path == "/management":
        pg.set_viewport_size({"width": 1920, "height": 1100}); time.sleep(2)
        n = pg.evaluate("""() => { let i = 0; for (const e of document.querySelectorAll('.mg-card [title], .mg-card [data-tip], .mg-card svg title')) {
            const t = e.tagName.toLowerCase() === 'title' ? e.parentNode : e; if (t.closest('svg.mg-map')) continue; t.dataset.hv = String(i++); } return i; }""")
        silent = []
        for i in range(min(n, 300)):
            loc = pg.locator(f'[data-hv="{i}"]').first
            try:
                loc.scroll_into_view_if_needed(timeout=1500)
            except Exception:                              # noqa: BLE001 (gone after a redraw)
                continue
            pt = loc.evaluate(SPOT_JS)
            if not pt:
                continue
            if pt == "covered":
                silent.append(loc.evaluate("e => (e.dataset.tip || e.getAttribute('title') || e.textContent || '').trim().slice(0, 40)") + " (covered)")
                continue
            pg.mouse.move(0, 0); pg.mouse.move(*pt); time.sleep(.08)
            if not pg.evaluate("() => { const t = document.querySelector('.mg-charttip'); return !!t && !t.hidden && t.textContent.trim().length > 0; }"):
                silent.append(loc.evaluate("e => (e.dataset.tip || e.getAttribute('title') || e.textContent || '').trim().slice(0, 40)"))
        if silent:
            probs.append(f"{len(silent)} chart element(s) show no value on hover: {silent[:6]}")
        regions = pg.locator("svg.mg-map path.rg")
        mute = []
        for i in range(regions.count()):
            loc = regions.nth(i)
            pt = loc.evaluate(SPOT_JS)
            if not pt or pt == "covered":
                continue
            pg.mouse.move(0, 0); pg.mouse.move(*pt); time.sleep(.08)
            if not pg.evaluate("() => { const t = document.getElementById('mgMapTip'); return !!t && !t.hidden; }"):
                mute.append(loc.get_attribute("aria-label"))
        if mute:
            probs.append(f"map regions show no figures on hover: {mute[:6]}")
        pg.set_viewport_size(dict(VIEWPORT)); time.sleep(.8)
    return probs


# 9. the page policy. Both planted styles are taken off the page again
CSP_PLANT = """() => { const s = document.createElement('style'); s.textContent = '#lgPlant { outline-style: dotted; }';
  const d = document.createElement('div'); d.innerHTML = '<p id="lgPlant" style="color: rgb(1, 2, 3)">planted</p>';
  document.body.append(s, d);
  const c = getComputedStyle(document.getElementById('lgPlant')), took = [c.outlineStyle === 'dotted', c.color === 'rgb(1, 2, 3)'];
  s.remove(); d.remove(); return took; }"""
# the map drew something of its own (names, borders, roads), its tiles in: 60 s at most. ?debug hands the map over (app.js)
MAP_DRAWN = """async () => { const end = performance.now() + 60000;
  while (performance.now() < end) {
    const m = window.__lg && window.__lg.map;
    const n = m && m.loaded() && m.areTilesLoaded() ? m.queryRenderedFeatures().length : 0;
    if (n) return n;
    await new Promise((r) => setTimeout(r, 500));
  }
  return 0; }"""
BLACK_COVER = """() => { const h = document.documentElement; h.classList.add('lg-fadein');
  const c = getComputedStyle(document.body, '::before'), is = [c.backgroundColor, c.position, c.zIndex].join(' ');
  h.classList.remove('lg-fadein'); return is; }"""
SIGNED_OUT = ("/login", "/register", "/forgot", "/no-such-page")
REFUSABLE = ("/settings", "/definitions", "/audit", "/advisory")


def policy_visit(pg, reports, path):
    """One page opened and left alone for a moment: what its policy refused."""
    reports.clear()
    pg.goto(urljoin(BASE, path), wait_until="domcontentloaded")
    pg.wait_for_timeout(4000)
    return csp_problems(reports)


def planted(pg, reports):
    reports.clear()
    took = pg.evaluate(CSP_PLANT)
    pg.wait_for_timeout(500)
    return plant_problems(took, reports)


def policy_checks(pg, reports):
    """9. for a signed-in role: the way in (/welcome), an error page, a refused page, the planted style, the map."""
    status = {p: pg.request.get(urljoin(BASE, p), max_redirects=0).status for p in (MAP_PATH, *REFUSABLE)}
    refused = next((p for p in REFUSABLE if status[p] == 403), None)
    probs = []
    for path in ("/no-such-page", refused, "/welcome", "/overview"):
        probs += policy_visit(pg, reports, path) if path else []
    black = pg.evaluate(BLACK_COVER)
    if black != "rgb(0, 0, 0) fixed 2147483000":
        probs.append(f"the black cover after sign-in has lost its look ({black})")
    probs += planted(pg, reports)
    drawn = "no map for this role"
    if status[MAP_PATH] == 200:
        probs += policy_visit(pg, reports, MAP_PATH + "?debug")
        n = pg.evaluate(MAP_DRAWN)
        probs += csp_problems(reports)
        drawn = f"the map drew {n} things"
        if not n:
            probs.append("the map was not drawn within 60 s (no Mapbox token or no way out?): the policy was not tried on it")
    return sorted(set(probs)), f"({f'the refused page {refused}' if refused else 'no page answers this role with a refusal'}; {drawn})"


fails = 0
with sync_playwright() as p:
    br = p.chromium.launch()
    blind = letters(br.new_page())
    if blind:
        print(f"  FAIL {LETTERS}: {blind}"); fails += 1
    unseen = planted_groups(br.new_page())
    print(f"  {'FAIL' if unseen else 'ok  '} planted: a control neither Tab nor the arrow keys reach is found, one the arrow keys reach is not; a date and time field is walked through, one that keeps the keyboard is found{': ' + ' | '.join(unseen) if unseen else ''}")
    fails += bool(unseen)
    ctx = br.new_context(ignore_https_errors=True, viewport=dict(VIEWPORT))
    out_reports, out_page = watch_policy(ctx), ctx.new_page()
    fails += run_pages("signed out", SIGNED_OUT,
                       lambda path: (policy_visit(out_page, out_reports, path) + planted(out_page, out_reports), "(the page policy)"), page=out_page)
    ctx.close()
    for role in ROLES:
        ctx = br.new_context(ignore_https_errors=True, viewport=dict(VIEWPORT))
        ctx.add_init_script(LOAD_WATCH)                   # before the page's own scripts, on every page
        reports = watch_policy(ctx)
        # the tour's first-visit offer (tour.js) is not shown, so it never covers what is checked; the tour itself is
        # walked below on every page
        ctx.add_init_script("try { localStorage.setItem('lg.tour.never', '1') } catch (e) {}")
        try:
            pg = sign_in(ctx, ACCOUNTS[role])
        except Exception as e:                          # noqa: BLE001
            print(f"  FAIL {role}: {e}"); fails += 1; ctx.close(); continue
        way_in = csp_problems(reports)                    # 9. the sign-in form to the first page
        if way_in:
            fails += 1
            print(f"  FAIL {role} signing in: " + " | ".join(way_in))
        errs = []
        pg.on("pageerror", lambda e: errs.append(f"script error: {str(e)[:120]}"))
        pg.on("response", lambda r: errs.append(f"server error {r.status} {urlparse(r.url).path}") if r.status >= 500 else None)
        pg.evaluate("try { sessionStorage.setItem('lg.introSeen', '1') } catch (e) {}")
        try:                                              # one role's page list never ends the run for the others
            paths, access = pages_of(pg)
        except Exception as e:                          # noqa: BLE001 (/overview 400 or more, /api/me not JSON)
            print(f"  FAIL {role}: its page list (/overview, /api/me): {str(e)[:200]}"); fails += 1; ctx.close(); continue
        if access:                                        # 8. a role that should open the platform pages and does not
            fails += 1
            print(f"  FAIL {role}: " + " | ".join(access))
        def check(path):                                  # one page (run_pages: an exception here is that page's FAIL)
            errs.clear()
            reports.clear()
            # arriving as a person does from a page button (LGLoader.go): the logo the last page drew carries on
            pg.evaluate("try { sessionStorage.setItem('lg.arrive', 'Opening') } catch (e) {}")
            pg.goto(urljoin(BASE, path), wait_until="domcontentloaded")
            t0, quiet, settled = time.time(), 0, False
            while time.time() - t0 < 30:                  # settled: nothing loading for 3 s in a row (not before 4 s)
                time.sleep(.5)
                busy = pg.evaluate("(() => { const e = window.__lgLoad || []; const last = (k) => { const x = e.filter(v => v[0] === k).pop(); return x ? x[1] : false; };"
                                   " return last('line') || last('overlay'); })()")
                quiet = 0 if busy else quiet + .5
                if quiet >= 3 and time.time() - t0 >= 4:
                    settled = True
                    break
            events = pg.evaluate("window.__lgLoad || []")
            load_probs = loading_problems(events, settled)
            if load_probs:                                # what was loading, for whoever reads the failure
                load_probs.append("loading timeline " + str(events[-8:]) + " still showing: " + str(pg.evaluate(
                    "[...document.querySelectorAll('.i-loading, .st-loading, .lg-loading, .svc-loading, .kbn-loading, .mp-loading')]"
                    ".filter(e => e.offsetParent !== null).map(e => e.textContent.trim().slice(0, 40)).slice(0, 3)")))
            pg.route(LIVE, nothing_new)                   # until the keys are through
            info = pg.evaluate(PAGE_JS, FOCUSABLE)
            once = nav_once(pg)                           # as the page first shows, before anything is opened
            # hover labels (header-tips.js, 2026-11-19): a header button says what it is at once, on hover
            tip = pg.evaluate("""() => { const b = [...document.querySelectorAll('.nav-ic, .hud-right a, .hud-right button, .mg-top-actions a, .mg-top-actions button')]
                .find(e => e.getBoundingClientRect().width > 0); if (!b) return 'none';
              b.dispatchEvent(new MouseEvent('mouseover', {bubbles: true}));
              const t = document.querySelector('.lg-htip'), r = t && !t.hidden ? t.textContent.trim() : '';
              b.dispatchEvent(new MouseEvent('mouseout', {bubbles: true, relatedTarget: document.body})); return r; }""")
            info["tip"] = tip
            pg.evaluate("document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0)")
            reached, trapped = tab_walk(pg, info["n"])
            missed, astray, arrows = not_reached(pg, reached)
            pg.unroute(LIVE, nothing_new)
            tour = once + tour_walk(pg) + loader_links(pg) + layout_checks(pg, path)
            probs = tour + astray + ([f"not reached by Tab or the arrow keys: {len(missed)}, {missed[:8]}"] if missed else []) + (["focus trapped"] if trapped else []) + \
                    ([f"clickable but not a control: {info['pointer']}"] if info["pointer"] else []) + \
                    ([f"list holds a non-item: {info['lists']}"] if info["lists"] else []) + \
                    ([f"cut off with '…': {info['cut']}"] if info["cut"] else []) + \
                    ([f"MITRE ATT&CK shown twice: {info['dup']}"] if info.get("dup") else []) + \
                    (["a header button shows no hover label"] if info.get("tip") == "" else []) + csp_problems(reports) + load_probs + errs[:4]
            return probs, f"({len([r for r in reached if r.isdigit()]) + arrows}/{info['n']} controls by keyboard{f', {arrows} of them by the arrow keys' if arrows else ''})"
        fails += run_pages(role, paths, check, page=pg)
        fails += run_pages(role, ["(the page policy)"], lambda _p: policy_checks(pg, reports), page=pg)
        if role == "external":                            # 7. the external account's masking audit (r90)
            probs = external_audit(pg)
            if probs:
                fails += 1
                print("  FAIL external masking: " + " | ".join(probs[:12]))
            else:
                print("  ok   external masking: the three pages and their APIs carry nothing of a host; every other route refused")
        ctx.close()
    br.close()
if unmeasured(MEASURED):                                  # 8. never a silent pass: each platform page measured once
    fails += 1
    print(f"  FAIL check 8 (layout) ran for no role on {unmeasured(MEASURED)}")
print(f"\n{'all pages passed' if not fails else f'{fails} page(s) with a problem'}")
sys.exit(1 if fails else 0)
