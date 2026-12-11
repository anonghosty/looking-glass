#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every page, for every role, in a real browser (the user, 2026-11-18: "tests always to be done"). Signs in as each
test account on a RUNNING install and opens every page the role's Overview links to. On each page it checks:
1. keyboard: every visible control is reached by the Tab key, focus is never trapped, and nothing that looks
   clickable (pointer cursor) sits outside a control the keyboard can reach;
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
Needs Playwright with Chromium, a test system and its test accounts (never production, never real accounts):
    LG_BROWSER_BASE=http://127.0.0.1:5088 LG_BROWSER_ACCOUNTS=accounts.json python tests/browser_checks.py [role ...]
accounts.json: {"analyst": {"name": "...", "pw": "...", "secret": "<TOTP secret>"}, ...}. Without Playwright in .venv
the file runs itself again with the test tools' Python (~/lg-shots/venv) when that is there. Without these the check
is skipped (exit 77, SKIPPED), so the suite runs anywhere; a release run (LG_NO_SKIP=1) counts that as a failure.
Exit 1 when a page has a problem."""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from urllib.parse import urljoin, urlparse

BASE = os.environ.get("LG_BROWSER_BASE", "")
ACC = os.environ.get("LG_BROWSER_ACCOUNTS", "")
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    # not in .venv: run again with the test tools' Python (~/lg-shots/venv: Playwright + Chromium, test-only, never the
    # platform's), with the system libraries Chromium needs when they were unpacked beside it without sudo
    # (~/lg-shots/libs), as tests/pdf_pages_check.py does, so the suite runs the check instead of skipping it (2026-11-26)
    _tools = os.path.expanduser("~/lg-shots")
    _shots = os.path.join(_tools, "venv", "bin", "python")
    if BASE and ACC and os.path.exists(_shots) and not os.environ.get("LG_BROWSER_REEXEC"):
        import glob
        _env = dict(os.environ, LG_BROWSER_REEXEC="1")
        _libs = glob.glob(os.path.join(_tools, "libs", "usr", "lib", "*-linux-gnu"))
        if _libs:
            _env["LD_LIBRARY_PATH"] = os.pathsep.join(_libs + [p for p in [os.environ.get("LD_LIBRARY_PATH", "")] if p])
        os.execve(_shots, [_shots, os.path.abspath(__file__)] + sys.argv[1:], _env)
if not (BASE and ACC and os.path.exists(ACC) and sync_playwright):
    print("SKIPPED: set LG_BROWSER_BASE and LG_BROWSER_ACCOUNTS (a test system's test accounts) and install Playwright "
          "with Chromium to run the browser checks")
    sys.exit(77)
ACCOUNTS = json.load(open(ACC, encoding="utf-8"))
ROLES = sys.argv[1:] or list(ACCOUNTS)
NEVER = ("logout", "/api/", "download", "export", ".csv", ".pdf", ".zip", "/static/")
MAX_PAGES = 14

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
    out = ["/overview", "/"]                              # the map page is the home page: not always among the links
    for h in hrefs:
        u = urlparse(urljoin(BASE, h))
        if u.netloc != urlparse(BASE).netloc or any(w in u.path for w in NEVER) or u.path in out:
            continue
        out.append(u.path)
    return out[:MAX_PAGES]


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
    seen, bad = 0, []
    for _ in range(len(have) + 2):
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
    if seen != len(have):
        probs.append(f"the tour showed {seen} of its {len(have)} steps")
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
    if path in ("/", "/services"):
        for w, h in ((1536, 860), (1680, 900), (1920, 1000)):
            pg.set_viewport_size({"width": w, "height": h}); time.sleep(1.2)
            r = pg.evaluate(HUD_JS)
            if r and not (r["inside"] and r["under"]):
                probs.append(f"at {w}px the figures strip is outside the top bar or something starts under it ({r})")
        pg.evaluate("() => { const r = document.querySelector('#rows li'); if (r) r.click(); }"); time.sleep(2.5)
        r = pg.evaluate(ROUTE_JS)
        if r and (r["off"] > 4 or r["gapL"] > 40 or r["gapR"] > 40):
            probs.append(f"the detail window's connector is not centred between the two places ({r})")
        pg.keyboard.press("Escape"); time.sleep(.5)
        pg.set_viewport_size({"width": 1400, "height": 900}); time.sleep(.8)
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
        pg.set_viewport_size({"width": 1400, "height": 900}); time.sleep(.8)
    return probs


fails = 0
with sync_playwright() as p:
    br = p.chromium.launch()
    for role in ROLES:
        ctx = br.new_context(ignore_https_errors=True, viewport={"width": 1400, "height": 900})
        ctx.add_init_script(LOAD_WATCH)                   # before the page's own scripts, on every page
        # the tour's first-visit offer (tour.js) is not shown, so it never covers what is checked; the tour itself is
        # walked below on every page
        ctx.add_init_script("try { localStorage.setItem('lg.tour.never', '1') } catch (e) {}")
        try:
            pg = sign_in(ctx, ACCOUNTS[role])
        except Exception as e:                          # noqa: BLE001
            print(f"  FAIL {role}: {e}"); fails += 1; ctx.close(); continue
        errs = []
        pg.on("pageerror", lambda e: errs.append(f"script error: {str(e)[:120]}"))
        pg.on("response", lambda r: errs.append(f"server error {r.status} {urlparse(r.url).path}") if r.status >= 500 else None)
        pg.evaluate("try { sessionStorage.setItem('lg.introSeen', '1') } catch (e) {}")
        for path in pages_of(pg):
            errs.clear()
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
            reached, prev, same = set(), None, 0
            for _ in range(min(4000, info["n"] * 4 + 80)):            # long pages: enough presses to reach the end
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
                if same > 5:
                    break
            missed = pg.evaluate("(got) => [...document.querySelectorAll('[data-kb]')].filter(e => !got.includes(e.dataset.kb) && e.isConnected"
                                 " && e.getBoundingClientRect().width > 0).map(e => e.tagName.toLowerCase() + ': ' + (e.getAttribute('aria-label') ||"
                                 " e.textContent || e.value || '').trim().slice(0, 40)).slice(0, 8)", sorted(reached))
            tour = once + tour_walk(pg) + loader_links(pg) + layout_checks(pg, path)
            probs = tour + ([f"not reached by Tab: {missed}"] if missed else []) + (["focus trapped"] if same > 5 else []) + \
                    ([f"clickable but not a control: {info['pointer']}"] if info["pointer"] else []) + \
                    ([f"list holds a non-item: {info['lists']}"] if info["lists"] else []) + \
                    ([f"cut off with '…': {info['cut']}"] if info["cut"] else []) + \
                    ([f"MITRE ATT&CK shown twice: {info['dup']}"] if info.get("dup") else []) + \
                    (["a header button shows no hover label"] if info.get("tip") == "" else []) + load_probs + errs[:4]
            if probs:
                fails += 1
                print(f"  FAIL {role} {path}: " + " | ".join(probs))
            else:
                print(f"  ok   {role} {path} ({len([r for r in reached if r.isdigit()])}/{info['n']} controls by keyboard)")
        if role == "external":                            # 7. the external account's masking audit (r90)
            probs = external_audit(pg)
            if probs:
                fails += 1
                print("  FAIL external masking: " + " | ".join(probs[:12]))
            else:
                print("  ok   external masking: the three pages and their APIs carry nothing of a host; every other route refused")
        ctx.close()
    br.close()
print(f"\n{'all pages passed' if not fails else f'{fails} page(s) with a problem'}")
sys.exit(1 if fails else 0)
