#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every pop-up of the platform, opened in a real browser at 1600, 768 and 390 px (the user, 2026-12-29: "all popups should fit looking
glass standards and enterprise"). The pages are the app's own (page_render.py: made-up accounts, no database), filled with made-up answers
as in check_narrow_pages_browser.py, whose small server is used; LG Activity comes from check_activity_page_browser.py --serve.
1. each window: in the middle of what the reader sees (a page keeps the room of its scroll bar), of its size; at 390 px in a phone's own browser, whose bar takes no room: 10 px at both sides; with the shared corners, shadow, dimmed page and head (icon, title, round Close); made long, only
   the part between the head and the buttons scrolls, its scroll bar clear of both and of the round corners, by the keys too; nothing runs out sideways; the keyboard is in it and Tab stays in it; the page behind does not move, by a turn
   of the wheel neither; Escape closes it, the keyboard is back on what opened it, the page is where it was; no script error;
2. on every page that has them, the page's question and the fresh check are opened too;
3. BY NAME, the windows that ask for a password (Code check, Password policy, Pipeline settings, the quarterly purge) or for the key of an
   outside source, and the fresh check: their own field, the keyboard in it, what was typed is sent as typed, what is left of it after a
   refusal, nothing left of it once the window is closed, nor while it fades; a press outside closes the first four and never the others or the logo's window;
4. the fresh check on the main page, Settings, the account page and the Audit portal, as the server's refusal opens it, with
   dialog-focus.js coming late: it is there before lg-stepup.js all the same;
5. the movement is there, and is not for who asked for less;
   While the request of the first, third and fourth runs, nothing closes them, and the refusal is read in them;
6. a button pressed twice while the answer for its window is on its way opens one window; an answer that fails is said once, and the button works again.
Nothing leaves the machine. Needs Playwright with Chromium (or ~/lg-shots/venv); without it skipped (exit 77), which a release run counts
as a failure. The style sheets and scripts are read by check_popups.py.
Run: .venv/bin/python -B tests/check_popups_browser.py"""
import asyncio
import json
import os
import subprocess
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
PLATFORM_PY = os.environ.get("LG_PLATFORM_PY") or sys.executable
sys.path.insert(0, HERE)
try:
    from playwright.async_api import async_playwright
except ImportError:
    async_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not async_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the browser check of the pop-ups")
    sys.exit(77)
from check_narrow_pages_browser import ORIGIN, READ, STAND_IN, app_pages, server  # noqa: E402
from narrow_pages_data import made_up  # noqa: E402
from sees_letters import LETTERS, answered, letters  # noqa: E402

WIDTHS, GROUPS = (1600, 768, 390), 5
QUESTION, FRESH, ASKS = "dialog.cl-top .cl-modal", "dialog.lg-stepup", ".wk-modal"
TYPED = "made-up1"                       # what is typed into the password fields and the code's
STEP_UP = "LGStepUp.ask({ stepup: 'code', action: 'do this', confirm: '/api/made-up' }, { method: 'POST', path: '/api/made-up' });"
LOGO = "const c = document.createElement('canvas'); c.width = 400; c.height = 200; c.getContext('2d').fillRect(40, 40, 300, 100); c.toBlob((b) => LGLogoTool.open(new File([b], 'made-up.png', { type: 'image/png' })));"
ASSESS = "if (document.getElementById('incPanel').hidden) document.getElementById('incForm').requestSubmit();"      # once: a second answer would put new buttons in place of the pressed one
SLOT = """document.getElementById('lgSlot')?.remove(); const s = document.createElement('div'); s.id = 'lgSlot'; document.body.append(s);
  document.body.dispatchEvent(new CustomEvent('lg:pattern-hosts', { detail: { slot: s, code: 'LG-XO-0A0B0C0D', total: 3, max: 5000, day: '2026-12-20', asn: '', ticks: [] } }));"""


def shows(scrim, window):
    return f"for (const id of ['{scrim}', '{window}']) document.getElementById(id).hidden = false;"


def pressed(button):
    return f"document.getElementById('{button}').click();"


# (what it is, the window, its width, the steps to it): a step is a press on what a page shows, or a call the page's own scripts make, from a button put on the page
PASSWORDS = {      # by name: (template, the window, the steps, its field, after a refusal, does a press outside close it)
    "Code check": ("security.html", ASKS, [("click", "main button", "added files to quarantine")], "password", "current-password", "emptied", True),
    "Password policy": ("security.html", ASKS, [("click", ".pp-force", ""), ("click", "dialog.cl-top[open] .cl-foot .lg-btn:last-child", "")], "password", "current-password", None, True),
    "Pipeline settings": ("settings.html", ASKS, [("click", "[data-st-tab=workers]", ""), ("click", "#wkBody .wk-lock button", "Edit")], "password", "current-password", "selected", True),
    "the quarterly purge": ("settings.html", ".q-modal", [("click", "[data-st-tab=quarterly]", ""), ("click", "#qPurgeBtn", "")], "password", "current-password", "emptied", True),
    "the fresh check": ("security.html", FRESH, [("call", STEP_UP, "")], "text", "one-time-code", "selected", False),
    # a key is no password (LGDialogs.secret): text drawn as dots here; a browser that cannot draw them gets "password", "new-password" (check_connector_key_field.py)
    "a source's key": ("settings.html", ".kx-win", [("click", "[data-st-tab=keys]", ""), ("click", "#kxBody [data-k='key malpedia']", "")], "text", "off", "emptied", False),
}
WINDOWS = {
    "index.html": [("the details of an event", "#modal", 860, [("call", shows("modalScrim", "modal"), "")]),
                   ("the analysis", "#insight", 1240, [("click", ".kpi[role=button]", "")]),
                   ("an analyst code, over the analysis", ".ac-modal", 560, [("click", ".kpi[role=button]", ""), ("click", "#iAcode", "")])],
    "services.html": [("the details of a host", "#modal", 860, [("call", shows("modalScrim", "modal"), "")]),
                      ("the analysis", "#insight", 1240, [("click", ".kpi[data-open=total]", "")])],
    "definitions.html": [("a definition", "#kbModal", 860, [("click", "#infAdd", "")]), ("the notes", ".kbn-modal", 860, [("call", "LGNotes.open('avalanche-andromeda', 'infections');", "")]),
                         ("Intel gathered", ".ig-modal", 1240, [("call", "LGIntel.open('scan_exchange', 'services');", "")]),
                         ("a look-up", ".lk-modal", 560, [("call", "LGLookup.run({ kind: 'cve', values: ['CVE-2023-1389'], title: 'A made-up look-up', intro: 'Made up.' }).catch(() => {});", "")]),
                         ("a list to confirm", QUESTION, 560, [("call", "LGConfirmList.open({ title: 'All of them?', intro: 'What changes.', rows: Array.from({ length: 40 }, (_, i) => ({ title: `Row ${i}`, sub: 'made up' })), confirm: 'Process' });", "")]),
                         ("a note", QUESTION, 480, [("call", "LGConfirmList.tell({ title: 'Said', text: 'Made up.' });", "")]),
                         ("a name", QUESTION, 480, [("call", "LGConfirmList.name({ title: 'Rename it', label: 'A new name', value: 'made up', max: 40, yes: 'Rename' });", "")])],
    "unusual.html": [("a pattern's analysis", "#ptWin", 1240, [("call", "LGPatternTable.open('LG-XO-0A0B0C0D');", "")])],
    "intelligence.html": [("a host", ".it-host", 560, [("click", ".it-acts button", ""), ("click", ".it-ip", "")]), ("an analyst code from a pattern", ".ac-modal", 560, [("call", SLOT, ""), ("click", "#lgSlot button", "")])],
    "management.html": [("the data does not match the map", ".mg-dlg", 480, [("call", pressed("mgReport"), "")])],
    "settings.html": [("identifying networks", "#idModal", 560, [("call", shows("idBack", "idModal"), "")]), ("the logo", ".lt-dialog", 860, [("call", LOGO, "")])],
    "security.html": [],
    "audit.html": [("recording a damaged line as known", QUESTION, 480, [("click", "[data-tab=evidence]", ""), ("click", "#vfRun", ""), ("click", ".au-dam-line .lg-btn", "")])],
    "incident.html": [("the evidential value", ".lgp-win", 860, [("click", "#incSayAll", "")]), ("the changes to confirm", ".lgp-win", 860, [("call", ASSESS, ""), ("click", "#incAskedGo", "")]),
                      ("an entry", ".lgp-win", 860, [("call", ASSESS, ""), ("click", "#incPanel .lga-link", "")]), ("what a key figure counts", ".lgp-win", 860, [("call", ASSESS, ""), ("click", "#incFigures button", "Accounts")])],
}
for _name, (_page, _window, _steps, *_more) in PASSWORDS.items():
    if _window != FRESH:
        WINDOWS[_page].append((f"the password for {_name}", _window, 560 if _window == ".q-modal" else 480, _steps))
ACTIVITY = [("a host", "#insight", 860, [("call", "LGActivity.openHost('192.0.2.1');", "")]), ("a data source", ".lgp-win", 860, [("call", "LGActivityKit.window('Data source', 'Made up', [], (b) => b.append('Made up.'));", "")]),
            ("external sources", QUESTION, 860, [("call", "LGActivityBase.partOf('outside').ask({ ips: ['192.0.2.1'], title: 'Made up' });", "")])]
EVERYWHERE = [("the page's question", QUESTION, 480, [("call", "LGConfirmList.ask({ title: 'Remove the made-up account?', text: 'It cannot be brought back.', yes: 'Remove', danger: true });", "")], "LGConfirmList"),
              ("the fresh check", FRESH, 480, [("call", STEP_UP, "")], "LGStepUp"),
              ("the glossary", ".gl-win", 860, [("call", pressed("btnGlossary"), "")], "LGGlossary")]
FIRST_STEP = {"the password for Password policy"}      # what opened it is the first step's button: the question between them is gone
TWICE = {"Intel gathered"}                             # its search has the keyboard first: one Escape leaves the search, the next closes
REFUSED = {"/api/admin/code-check/quarantine-all": 403, "/api/pipeline/unlock": 403, "/api/admin/quarterly/purge": 403, "/api/made-up/code": 403, "/api/password-policy/force": 403, "/api/admin/keys/save": 400}
KEYS = {"note": "", "problem": "", "keys": [{"source": "malpedia", "name": "Malpedia", "word": "token", "account": False, "where": "", "saved": False, "by": "", "at": None}]}
NOT_RIGHT = "Made up: that is not right."
STAYS = ("Code check", "Pipeline settings", "the quarterly purge")      # while their request runs, with the refusal in them then
PUSH = "([s, what]) => { const b = [...document.querySelectorAll(`${s} button`)].find((e) => (e.getAttribute('aria-label') || e.textContent).trim().startsWith(what)); b?.click(); return Boolean(b); }"
NEEDS = "/api/made-up/needs"      # refused until there was a fresh check, as a high-value action is
ASKED = [("call", f"fetch('{NEEDS}', {{ method: 'POST' }}).catch(() => {{}});", "")]
FRESH_PAGES = {"index.html": "the main page", "settings.html": "Settings", "account.html": "the account page", "audit.html": "the Audit portal"}
# notes, as lg-stepup.js runs, whether dialog-focus.js did
NOTE = """Object.defineProperty(window, "LGStepUp", { configurable: true, get: () => undefined,
  set(v) { window.lgFirst = Boolean(window.LGDialogs); Object.defineProperty(window, "LGStepUp", { value: v, writable: true, configurable: true }); } });"""

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if not cond and info != "" else ""), flush=True)


# ---- in the page
SHOWN = "(s) => [...document.querySelectorAll(s)].some((w) => !w.hidden && w.checkVisibility() && (w.closest('dialog')?.open ?? true))"
PRESS = """([kind, what, words, mark]) => { let b;
  if (kind === "click") b = [...document.querySelectorAll(what)].find((x) => x.checkVisibility() && !x.closest("[inert]") && x.textContent.includes(words));
  else { document.getElementById("lgPopProbe")?.remove(); b = document.createElement("button"); b.id = "lgPopProbe"; b.type = "button"; b.textContent = "A made-up opener";
    b.addEventListener("click", () => { /*ACT*/ }); document.body.append(b); }
  if (!b) return false;
  b.scrollIntoView({ block: "center", behavior: "instant" }); b.focus({ preventScroll: true });
  if (mark) { window.lgOpener = b; window.lgWas = { y: scrollY, top: b.getBoundingClientRect().top, wide: document.scrollingElement.scrollWidth, open: window.LGDialogs.open().length }; }
  b.click(); return true; }"""
LOOK = """([s, size, screen]) => { const out = [], say = (good, words) => { if (!good) out.push(words); }, px = (n) => Math.round(n * 10) / 10;
  const w = [...document.querySelectorAll(s)].find((x) => !x.hidden && x.checkVisibility() && (x.closest("dialog")?.open ?? true)), r = w.getBoundingClientRect(), c = getComputedStyle(w), root = document.documentElement, phone = screen <= 700, seen = document.createElement("div");
  seen.style.position = "fixed"; seen.style.inset = "0"; document.body.append(seen); const room = seen.getBoundingClientRect(); seen.remove();
  say(innerWidth === screen, `the page is ${innerWidth} px wide, not ${screen}`); if (phone) say(Math.abs(r.left - 10) <= 1 && Math.abs(screen - r.right - 10) <= 1, `not 10 px at both sides: ${px(r.left)} and ${px(screen - r.right)}`);
  const want = phone ? screen - 20 : Math.min(size, screen - 32);
  say(Math.abs(r.left + r.width / 2 - room.left - room.width / 2) <= 2 && Math.abs(r.top + r.height / 2 - innerHeight / 2) <= 2, `not in the middle: ${px(r.left)}, ${px(r.top)}, ${px(r.width)} x ${px(r.height)}`);
  say(Math.abs(r.width - want) <= 1.5, `${px(r.width)} px wide, not ${want}`); say(r.top >= 9.5 && r.bottom <= innerHeight - 9.5, `past the screen: ${px(r.top)} to ${px(r.bottom)}`);
  say(w.scrollWidth <= w.clientWidth + 1, `runs out sideways by ${w.scrollWidth - w.clientWidth} px: ${[...w.querySelectorAll("*")].filter((x) => x.getBoundingClientRect().right > r.right + 1).slice(0, 3).map((x) => `${x.tagName}.${x.className?.baseVal ?? x.className}`)}`);
  say(document.scrollingElement.scrollWidth <= Math.max(window.lgWas.wide, innerWidth), "the page became wider");
  say(c.borderTopLeftRadius === (phone ? "16px" : "18px") && c.boxShadow !== "none" && c.position === "fixed" && c.opacity === "1" && c.transitionDuration.startsWith("0.22s"), `its look: ${c.borderTopLeftRadius}, ${c.position}, ${c.opacity}, ${c.transitionDuration}`);
  const dim = w.matches("dialog") ? [getComputedStyle(w, "::backdrop")] : [...document.querySelectorAll(".pop-back")].filter((b) => !b.hidden && b.checkVisibility()).map((b) => getComputedStyle(b));
  say(dim.length > 0 && dim.every((b) => b.backgroundColor === "rgba(7, 8, 12, 0.58)" && b.backdropFilter.startsWith("blur(7px)")), `the page behind: ${dim.map((b) => `${b.backgroundColor} ${b.backdropFilter}`)}`);
  const h = w.querySelector(".m-head"), ic = h?.querySelector(".pop-ic svg")?.parentElement.getBoundingClientRect(), x = [...(h?.querySelectorAll("button") || [])].find((b) => (b.getAttribute("aria-label") || "").startsWith("Close")), at = x?.getBoundingClientRect(), name = h?.querySelector("h2");
  if (!ic || !at || !name) return [...out, "its head has no icon, title or Close"];
  say(name.textContent.trim() !== "", "its title is empty"); say(Math.abs(ic.top - at.top) <= 4 && ic.right <= at.left && at.right <= r.right && name.getBoundingClientRect().left >= ic.right, "the head is not on one line");
  say(at.width >= 34 && Math.abs(at.width - at.height) <= 1 && getComputedStyle(x).borderTopLeftRadius === "50%", "its Close is not the round one");
  const foot = [...w.querySelectorAll(".pop-foot, .m-foot")].filter((f) => f.checkVisibility()).at(-1), buttons = foot ? [...foot.querySelectorAll("button, a")].filter((b) => b.checkVisibility()) : [];
  if (!phone && buttons.length > 1) say(buttons.every((b) => b.getBoundingClientRect().right <= buttons.at(-1).getBoundingClientRect().right), "its last button is not at the right");
  const part = w.querySelector(".pop-body"), long = document.createElement("div"); if (!part) return [...out, "it has no part that scrolls"];
  const y = part.scrollTop, to = (top) => part.scrollTo({ top, behavior: "instant" }), box = (e) => e.getBoundingClientRect(); long.style.height = "3000px"; long.style.flex = "none"; part.append(long);
  const whole = box(w), top = box(h).top, end = foot ? box(foot).bottom : 0, p = box(part); to(1e6);
  say(part.scrollTop > 1000 && w.scrollHeight <= w.clientHeight + 1, `made long, the window scrolls, not the part in it: ${part.scrollTop}, ${w.scrollHeight} of ${w.clientHeight}`);
  say(whole.top >= 9.5 && whole.bottom <= innerHeight - 9.5, `made long, it is past the screen: ${px(whole.top)} to ${px(whole.bottom)}`);
  say(Math.abs(box(h).top - top) <= 1 && Math.abs(top - whole.top) <= 3 && (!foot || Math.abs(box(foot).bottom - end) <= 1 && Math.abs(whole.bottom - end) <= 3), "its head or its buttons move with the content");
  say(p.top >= box(h).bottom - 5 && p.bottom <= (foot ? box(foot).top + 1 : whole.bottom - 12) && p.right <= whole.right && p.left >= whole.left, `its scroll bar runs beside the head or the buttons, or into the corners: ${px(p.top)} to ${px(p.bottom)}`);
  long.remove(); to(y);
  say(w.contains(document.activeElement), `the keyboard is not in it: ${document.activeElement?.tagName}`); say(root.classList.contains("pop-held"), "the page behind is not held");
  return out; }"""
# the keys that scroll, with the keyboard on Close, which stands outside the part that scrolls
LONG = """([s, onClose]) => { const w = [...document.querySelectorAll(s)].find((x) => !x.hidden && x.checkVisibility()), part = w.querySelector(".pop-body"), long = document.createElement("div"), last = document.createElement("p");
  long.id = "lgLong"; long.style.height = "3000px"; long.style.flex = "none"; long.style.display = "grid"; long.style.alignContent = "end"; last.id = "lgLast"; last.textContent = "The made-up last line"; long.append(last); window.lgHad = document.activeElement; window.lgY = part.scrollTop; part.append(long); if (onClose) w.querySelector(".m-head button[aria-label^=Close]").focus({ preventScroll: true }); }"""
SHORT = """() => { const long = document.getElementById("lgLong"), part = long.parentElement, y = part.scrollTop; long.remove(); part.scrollTo({ top: window.lgY, behavior: "instant" }); window.lgHad?.focus({ preventScroll: true }); return y; }"""
# the last line stands whole in the part that scrolls, with nothing over it
LAST = """() => { const l = document.getElementById("lgLast"), r = l.getBoundingClientRect(), p = l.closest(".pop-body").getBoundingClientRect();
  return r.height > 0 && r.top >= p.top && r.bottom <= p.bottom + 1 && l.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)); }"""
KEEPS_END = "() => Boolean(document.activeElement?.matches('input, select, textarea, [role=tab], [role=radio]'))"      # there End is a key of its own
# looks at a field as its window begins to go and at every picture drawn until it is gone: how many looks, and in how many something still stood in it
FADE = """(f) => { const seen = window.lgFade = { looks: 0, left: 0 }, mine = () => window.lgFade === seen && f.isConnected;
  const look = () => { if (mine() && f.closest("[inert]")) { seen.looks++; if (f.value) seen.left++; } }, on = () => { look(); if (mine()) requestAnimationFrame(on); };
  new MutationObserver(look).observe(document.body, { subtree: true, attributeFilter: ["inert"] }); on(); }"""
KEPT = """() => { const box = document.createElement("dialog"), f = document.createElement("input"); f.id = "lgKept"; box.className = "pop pop-s"; box.append(f); f.value = "made up"; window.LGDialogs.show(box); }"""
LABEL = "() => Number(Boolean(document.getElementById('lgHtip')?.checkVisibility()))"
INSIDE = "(s) => [...document.querySelectorAll(s)].some((w) => w.contains(document.activeElement))"
# How far the page behind a window moved for the reader: by its scroll, unless what opened the window still stands where it stood on the screen (above it a card
# was filled meanwhile, and the browser kept the place). An opener that is gone, or that the page's own scroll does not move, says nothing: then the scroll alone counts.
MOVED = """() => { const b = window.lgOpener, was = window.lgWas, by = scrollY - was.y; if (Math.abs(by) <= 1 || !b?.isConnected || !b.checkVisibility()) return by;
  for (let n = b; n; n = n.parentElement) if (["fixed", "sticky"].includes(getComputedStyle(n).position)) return by;
  return was.top - b.getBoundingClientRect().top; }"""
AFTER = """(s) => { const out = [], a = document.activeElement, was = window.lgWas, open = window.LGDialogs.open().length;
  if (a !== window.lgOpener) out.push(`the keyboard is on ${a?.tagName}.${a?.className} ${(a?.textContent || "").slice(0, 30)}, not on what opened it`);
  const by = (/*MOVED*/)(); if (Math.abs(by) > 1) out.push(`the page moved by ${by} px`);
  if ([...document.querySelectorAll(s)].some((w) => w.checkVisibility())) out.push("it is still seen after 3 seconds");
  if (open !== was.open || !open && document.documentElement.classList.contains("pop-held")) out.push(`${open} windows count as open, ${was.open} before`);
  return out; }""".replace("/*MOVED*/", MOVED)
# after a new width or a step the page has come to rest: its place and height the same for 600 ms (LG Activity draws its graphs again 200 ms after a new
# width, which moves the page's end). Counted by the page's own pictures, so a slow machine waits longer. One that never rests is measured as it is, after 6 seconds.
RESTS = """() => new Promise((done) => { let y = -1, h = -1, since = 0; const begun = performance.now();
  const look = () => { const now = performance.now(), tall = document.scrollingElement.scrollHeight;
    if (scrollY !== y || tall !== h) { y = scrollY; h = tall; since = now; }
    if (now - since >= 600 || now - begun > 6000) done(); else requestAnimationFrame(look); };
  look(); })"""
READY = "() => !document.documentElement.classList.contains('lg-arriving') && !document.querySelector('#lgTransition')?.checkVisibility({ opacityProperty: true })"


# the window's own movement and its backdrop's have ended, however slow the machine
STILL = """(s) => Promise.all([...document.querySelectorAll(s), ...document.querySelectorAll(".pop-back, dialog.cl-top")].flatMap((w) => w.getAnimations()).map((a) => a.finished.catch(() => {}))).then(() => true)"""
GONE = "(s) => ![...document.querySelectorAll(s)].some((w) => w.checkVisibility()) && window.LGDialogs.open().length === window.lgWas.open"
PHONE = {"viewport": {"width": WIDTHS[-1], "height": 844}, "is_mobile": True, "has_touch": True}


async def press(pg, step, mark):
    kind, what, words = step
    return await pg.evaluate(PRESS.replace("/*ACT*/", what if kind == "call" else ""), [kind, "" if kind == "call" else what, words, mark])


async def opened(pg, window, steps, first=False):
    """Goes the steps to a window; [] once it stands there, else what is missing."""
    for i, step in enumerate(steps):
        if i:      # the page an earlier step moves (a report glides to its records) comes to rest first: a button is measured where it stays
            await pg.evaluate(RESTS)
        for _ in range(20):      # what an earlier step asked for may still be on its way
            if await press(pg, step, i == 0 if first else step is steps[-1]):
                break
            await pg.wait_for_timeout(250)
        else:
            return [f"what opens it is not there: {step[1][:80]} {step[2]}"]
    try:
        await pg.wait_for_function(SHOWN, arg=window, timeout=8000)
    except Exception:  # noqa: BLE001 - said in the row
        return ["it does not open"]
    await pg.evaluate(STILL, window)
    await pg.wait_for_timeout(100)      # the keyboard comes into it 80 ms after it opened (dialog-focus.js)
    return []


async def leave(pg):
    """Nothing stays open for the next window."""
    for _ in range(5):
        if not await pg.evaluate("() => window.LGDialogs.open().length"):
            break
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(250)


async def to_last_line(pg, tabs=40):
    """Whether the keyboard alone, from where it stands, brings the last line of a long window in sight: End, else on with Tab."""
    for _ in range(tabs):
        if not await pg.evaluate(KEEPS_END):
            await pg.keyboard.press("End")
            for _ in range(7):
                await pg.wait_for_timeout(100)
                if await pg.evaluate(LAST):
                    return True
        await pg.keyboard.press("Tab")
    return False


# where the page stands, how tall it is, and which way it can still go: a page at its end is turned back, else a turn could never move it
PLACE = "() => { const r = document.scrollingElement; return [scrollY, r.scrollHeight, scrollY + innerHeight >= r.scrollHeight - 1 ? -3000 : 3000]; }"
TURNS = "() => { window.lgTurns = 0; if (!window.lgCounts) { window.lgCounts = true; window.addEventListener('wheel', () => { window.lgTurns++; }, { capture: true, passive: true }); } }"


async def turned(pg):
    """What a turn of the wheel does to the page behind the open window, over the window and beside it. A turn during which the page itself changed its height says nothing: it is done again."""
    wrong = []
    for name, x, y in (("over it", pg.viewport_size["width"] / 2, pg.viewport_size["height"] / 2), ("beside it", 4, 4)):
        await pg.mouse.move(x, y)
        for _ in range(8):
            await pg.evaluate(TURNS)
            was, tall, way = await pg.evaluate(PLACE)
            await pg.mouse.wheel(0, way)
            try:
                await pg.wait_for_function("() => window.lgTurns > 0", timeout=5000)
            except Exception:  # noqa: BLE001 - said in the row
                wrong.append(f"a turn of the wheel {name} never came to the page")
                break
            await pg.wait_for_timeout(120)
            now, high, _way = await pg.evaluate(PLACE)
            if high == tall:
                if abs(now - was) > 1:
                    wrong.append(f"the wheel, turned {name}, moves the page behind it by {now - was:.0f} px")
                break
        else:
            wrong.append(f"the page behind it changed its height at each of 8 turns {name}")
    return wrong


async def one(pg, errors, what, window, size, steps):
    """What is wrong with one window at the page's present width."""
    errors.clear()
    if pg.lg_late:
        return [f"not measured: the page still waited for {pg.lg_late} after a minute"]
    wrong = await opened(pg, window, steps, what in FIRST_STEP)
    if wrong:
        await leave(pg)
        return wrong
    wrong += await pg.evaluate(LOOK, [window, size, pg.viewport_size["width"]])
    await pg.evaluate(LONG, [window, False])
    if not await to_last_line(pg):
        wrong.append("made long, its last line is not reached by the keyboard alone")
    await pg.evaluate(SHORT)
    await pg.evaluate(LONG, [window, True])
    await pg.keyboard.press("End")
    await pg.wait_for_timeout(500)
    if (y := await pg.evaluate(SHORT)) < 1000:
        wrong.append(f"the key End, pressed on Close, does not scroll it: {y} px after half a second")
    for key in ("Tab", "Tab", "Tab", "Shift+Tab", "Shift+Tab"):
        await pg.keyboard.press(key)
        if not await pg.evaluate(INSIDE, window):
            wrong.append(f"{key} leaves it")
            break
    wrong += await turned(pg)
    if abs(by := await pg.evaluate(MOVED)) > 1:
        wrong.append(f"the page behind it moved by {by:.0f} px while it stood open")
    for _ in range(1 + (what in TWICE) + await pg.evaluate(LABEL)):      # a showing hover label takes an Escape of its own (header-tips.js)
        if await pg.evaluate(SHOWN, window):
            await pg.keyboard.press("Escape")
            await pg.wait_for_timeout(120)
    if await pg.evaluate(SHOWN, window):
        wrong.append("Escape does not close it")
    try:
        await pg.wait_for_function(GONE, arg=window, timeout=3000)
    except Exception:  # noqa: BLE001 - said by the next look
        pass
    await pg.wait_for_timeout(100)
    wrong += await pg.evaluate(AFTER, window)
    wrong += [f"script error: {e}" for e in errors]
    await leave(pg)
    return wrong


FIELD = """(s) => { const w = [...document.querySelectorAll(s)].find((x) => x.checkVisibility()), f = w?.querySelector("input"); if (!f) return null;
  return { type: f.type, complete: f.autocomplete, focus: document.activeElement === f, value: f.value.length, all: f.selectionStart === 0 && f.selectionEnd === f.value.length, name: f.closest("label")?.textContent || f.getAttribute("aria-label") || f.placeholder || "", fields: w.querySelectorAll("input").length }; }"""


async def faded(pg):
    """[] when the field was empty at every look while its window went."""
    seen = await pg.evaluate("() => window.lgFade")
    return [] if seen["looks"] and not seen["left"] else [f"{seen['looks']} looks while it fades, something in its field in {seen['left']}"]


async def secret(pg, sent, window, steps, kind, complete, refused, outside, first):
    """What is wrong with a window that asks for a password or a code: its field, what is sent, what stays of it; and, apart, while it fades."""
    wrong = await opened(pg, window, steps, first)
    if wrong:
        return wrong, wrong
    fade = []
    at = await pg.evaluate(FIELD, window)
    if not at or (at["type"], at["complete"], at["focus"], at["value"], at["fields"]) != (kind, complete, True, 0, 1):
        wrong.append(f"its field: {at}")
    field = await pg.query_selector(f"{window} input")
    sent.clear()
    await field.evaluate(FADE)
    await field.fill(TYPED)
    await field.press("Enter")
    await pg.wait_for_timeout(700)
    if [body for _path, body in sent if TYPED in body] != [body for _path, body in sent] or len(sent) != 1:
        wrong.append(f"sent {len(sent)} times, or not as typed")
    at = await pg.evaluate(FIELD, window)
    if refused is None:
        if await pg.evaluate(SHOWN, window) or await field.evaluate("(f) => f.value"):
            wrong.append("it is still open, or its field is not emptied")
        fade += await faded(pg)
        wrong += [f"again: {w}" for w in await opened(pg, window, steps, first)]
        field = await pg.query_selector(f"{window} input")
    elif not at or not at["focus"] or (at["value"] != 0 if refused == "emptied" else not (at["value"] and at["all"])):
        wrong.append(f"after a refusal: {at}")
    await field.evaluate(FADE)
    await field.fill(TYPED)
    await pg.mouse.click(5, 5)
    await pg.wait_for_timeout(300)
    if await pg.evaluate(SHOWN, window) == outside:
        wrong.append("a press outside " + ("does not close it" if outside else "closes it"))
    if not outside:
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
    if await field.evaluate("(f) => f.value"):
        wrong.append("what was typed is still in the field of the closed window")
    fade += await faded(pg)
    if first and not await pg.evaluate("() => document.activeElement === window.lgOpener"):
        wrong.append("the keyboard is not back on what opened it")
    await leave(pg)
    return wrong, fade


async def planted(browser, handler, address):
    """Whether the two looks above find a fault: a window that keeps what was typed, and one where the key End does nothing."""
    ctx, pg, _errors = await page_of(browser, handler, address)
    try:
        await pg.evaluate(KEPT)
        await pg.evaluate(f"() => ({FADE})(document.getElementById('lgKept'))")
        await pg.evaluate("() => window.LGDialogs.leave(document.getElementById('lgKept').closest('dialog'))")
        await pg.wait_for_timeout(400)
        kept = await pg.evaluate("() => window.lgFade")
        wrong = await opened(pg, QUESTION, EVERYWHERE[0][3])
        await pg.evaluate(LONG, [QUESTION, False])
        free = await to_last_line(pg, 3)
        await pg.evaluate(SHORT)
        await pg.evaluate(LONG, [QUESTION, False])
        await pg.evaluate("() => window.addEventListener('keydown', (e) => { if (e.key === 'End') { e.preventDefault(); e.stopImmediatePropagation(); } }, true)")
        return {"kept": kept["looks"] > 0 and kept["left"] == kept["looks"], "opens": not wrong, "free": free, "held": await to_last_line(pg, 3)}
    finally:
        await ctx.close()


async def reached(browser, handler, address, free):
    """What turned() says of a window on Definitions; free: the page behind it is not held, so the wheel goes through to it."""
    ctx, pg, _errors = await page_of(browser, handler, address)
    try:
        _what, window, _size, steps = WINDOWS["definitions.html"][1]
        wrong = await opened(pg, window, steps)
        await pg.evaluate(RESTS)
        if free:
            await pg.evaluate("() => document.documentElement.style.setProperty('overflow', 'auto', 'important')")
        return wrong or await turned(pg)
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


async def shifted(browser, handler, address):
    """[how far the page moved for the reader, how far its scroll] after a card above grew behind an open window, then after the page itself was moved."""
    ctx, pg, _errors = await page_of(browser, handler, address)
    try:
        _what, window, _size, steps = WINDOWS["definitions.html"][0]
        wrong, out = await opened(pg, window, steps, True), []
        await pg.evaluate(RESTS)
        for change in ("const d = document.createElement('div'); d.style.height = '500px'; document.querySelector('main').prepend(d);", "scrollBy({ top: -78, behavior: 'instant' });"):
            await pg.evaluate("() => { window.lgWas.y = scrollY; window.lgWas.top = window.lgOpener.getBoundingClientRect().top; " + change + " }")
            await pg.wait_for_timeout(300)
            out.append([round(await pg.evaluate(MOVED)), round(await pg.evaluate("() => scrollY - window.lgWas.y"))])
        return wrong or out
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


NO_PLACE = "document.addEventListener('DOMContentLoaded', () => { document.documentElement.style.overflowAnchor = 'none'; });"
OLDER = "{ const real = CSS.supports.bind(CSS); CSS.supports = (...a) => !String(a[0]).includes('overflow-anchor') && real(...a); }"


async def late_card(browser, handler, address, older=True):
    """How far what is read on Definitions moves on the screen when the card "Looking Glass asks" above it grows by 600 px, then shrinks by 200, then grows
    by 100 after a press in the card (which must not move the page), in a browser that does not keep the place; older: whether it says so. Else (planted) the page believes that the browser does it."""
    ctx, pg, _errors = await page_of(browser, handler, address, note=NO_PLACE + (OLDER if older else ""))
    try:
        await pg.evaluate("() => { document.getElementById('cardLeads').hidden = false; }")
        await pg.evaluate(RESTS)
        await pg.evaluate("() => { const b = document.getElementById('infAdd'); b.scrollIntoView({ block: 'center', behavior: 'instant' }); window.lgRead = b.getBoundingClientRect().top; }")
        await pg.evaluate(RESTS)
        out = []
        for by in (600, -200, 100):
            if by == 100:
                await pg.evaluate("() => document.getElementById('cardLeads').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))")
            await pg.evaluate("(by) => { const c = document.getElementById('cardLeads'); c.style.boxSizing = 'border-box'; c.style.height = `${c.offsetHeight + by}px`; }", by)
            await pg.wait_for_timeout(300)
            out.append(round(await pg.evaluate("() => document.getElementById('infAdd').getBoundingClientRect().top - window.lgRead")))
        return out
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


# the cards of Findings are drawn anew: true, or false after 9 seconds without
REDRAWN = """() => new Promise((done) => { new MutationObserver((l, o) => { if (l.some((m) => [...m.addedNodes].some((n) => n.matches?.(".fd-card") || n.querySelector?.(".fd-card")))) { o.disconnect(); done(true); } })
  .observe(document.getElementById("fdList"), { childList: true }); setTimeout(() => done(false), 9000); })"""


async def rereads(browser, make, address, still, note=""):
    """Findings, whose answer says that a code is still being worked out: it reads its list again every 4 seconds, the second time with a first card that
    is much longer. [the list was drawn anew, how far the card the reader looks at moved on the screen]; still: a window stands open meanwhile."""
    given = {}
    ctx, pg, _errors = await page_of(browser, make(given), address, note=note)
    try:
        await pg.evaluate(RESTS)
        found = json.loads(json.dumps(given["/api/findings"]))
        found["findings"][0]["title"] = "A made-up title that runs over many lines. " * 40
        await pg.evaluate("() => { const c = [...document.querySelectorAll('#fdList .fd-card')].filter((c) => c.checkVisibility()).at(-1); c.scrollIntoView({ block: 'start', behavior: 'instant' }); window.lgCard = c; }")
        if still:
            wrong = await opened(pg, FRESH, [("call", STEP_UP, "")])
            if wrong:
                return wrong
            await pg.evaluate("() => window.lgCard.scrollIntoView({ block: 'start', behavior: 'instant' })")
        top = await pg.evaluate("() => window.lgCard.getBoundingClientRect().top")
        given["/api/findings"] = found
        await pg.wait_for_timeout(9000)
        return await pg.evaluate("(top) => { const now = document.getElementById(window.lgCard.id); return [now !== window.lgCard, Math.round(now.getBoundingClientRect().top - top)]; }", top)
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


async def after_redraw(browser, make, address, note=""):
    """How far Findings moves behind a window that opens, without a press or a key, right after the page has drawn its list anew, while parts of its cards are still to come."""
    rest = make({})

    async def give(route):
        if urlsplit(route.request.url).path.startswith("/api/beacon/finding/"):
            await asyncio.sleep(0.7)
        await rest(route)
    ctx, pg, _errors = await page_of(browser, give, address, note=note)
    try:
        await pg.evaluate(RESTS)
        await pg.evaluate("() => scrollTo({ top: 1e6, behavior: 'instant' })")
        if not await pg.evaluate(REDRAWN):
            return "the list is not drawn anew"
        await press(pg, ("call", STEP_UP, ""), True)
        await pg.wait_for_timeout(2500)
        return await pg.evaluate(MOVED) if await pg.evaluate(SHOWN, FRESH) else "no window"
    except Exception as e:  # noqa: BLE001 - said in its row
        return f"broke off: {str(e)[:200]}"
    finally:
        await ctx.close()


async def held(browser, handler, gate, sent, address, window, steps):
    """What is wrong with a password's window while its request runs, whose answer waits for the gate: no press closes it, and the refusal is read in it."""
    ctx, pg, _errors = await page_of(browser, handler, address)
    try:
        wrong = await opened(pg, window, steps)
        if wrong:
            return wrong
        field = await pg.query_selector(f"{window} input")
        await field.fill(TYPED)
        await field.press("Enter")
        await pg.wait_for_timeout(300)
        if len(sent) != 1:
            return [f"sent {len(sent)} times"]
        for what in ("Close", "Cancel", "a press outside", "Escape"):
            if what == "Escape":
                await pg.keyboard.press("Escape")
            elif what == "a press outside":
                await pg.mouse.click(5, 5)
            elif not await pg.evaluate(PUSH, [window, what]):
                return [f"no button {what}"]
            await pg.wait_for_timeout(300)
            if not await pg.evaluate(SHOWN, window):
                return [f"{what} closes it while its request runs"]
        gate.set()
        await pg.wait_for_timeout(700)
        said = await pg.evaluate("(s) => document.querySelector(s)?.textContent || ''", window)
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(500)
        return ([] if NOT_RIGHT in said else ["the refusal is not read in it"]) + (["Escape no longer closes it after the answer"] if await pg.evaluate(SHOWN, window) else [])
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        gate.set()
        await ctx.close()


def loose(handler):
    """The same pages, with a purge window that a press closes while its request runs."""
    with open(os.path.join(PLAT, "static", "js", "quarterly.js"), encoding="utf-8") as f:
        text = f.read().replace("if (!busy) close();", "close();")

    async def more(route):
        if urlsplit(route.request.url).path.endswith("/quarterly.js"):
            return await route.fulfill(content_type="text/javascript", body=text)
        await handler(route)
    return more


def answers(give, sent, late=0, keys=None, gate=None):
    """The narrow pages' server, with what these windows need more: two added files, a locked pipeline, a source without its key, and a
    refusal of what is confirmed. late: the seconds dialog-focus.js takes longer than every other script.
    keys: {"wait": seconds, "fail": bool} for the list of keys, changed by the check as it goes. gate: an event the refusals wait for."""
    async def more(route):
        path, post = urlsplit(route.request.url).path, route.request.method == "POST"
        body = status = None
        if late and path.endswith("/dialog-focus.js"):
            await asyncio.sleep(late)
        if post:
            if path == NEEDS:
                status, body = 403, {"stepup": "code", "action": "do this", "confirm": "/api/made-up"}
            elif path in REFUSED:
                sent.append((path, route.request.post_data or ""))
                if gate:
                    await gate.wait()
                status, body = REFUSED[path], {"error": NOT_RIGHT}
        elif path == "/api/pipeline/settings":
            body = READ
        elif path == "/api/admin/keys":
            await asyncio.sleep((keys or {}).get("wait", 0))
            status, body = (500, {"error": "Made up: no list."}) if keys and keys.get("fail") else (200, KEYS)
        elif path == "/api/admin/code-check":
            body = made_up(path, "", {})
            added = body["findings"][0]
            body["findings"].append({**added, "key": f"{added['key']}.more"})
        if body is None:
            return await give(route)
        await route.fulfill(status=status or 200, content_type="application/json", body=json.dumps(body))
    return more


async def page_of(browser, handler, address, note="", **how):
    ctx = await browser.new_context(**{"viewport": {"width": WIDTHS[0], "height": 900}, **how})
    if handler:
        await ctx.route("**/*", handler)
        await ctx.add_init_script(STAND_IN + "\n" + note)
    else:
        await ctx.request.get(f"{address}/as/admin")
        address = f"{address}/activity"
    pg, errors = await ctx.new_page(), []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.lg_waits = {}      # the page's own questions that have no answer yet
    pg.on("request", lambda q: pg.lg_waits.update({q: urlsplit(q.url).path}) if "/api/" in q.url else None)
    pg.on("response", lambda a: pg.lg_waits.pop(a.request, None))      # not "requestfinished": it never comes for an answer whose text the page does not read (a 404)
    pg.on("requestfailed", lambda q: pg.lg_waits.pop(q, None))
    answered(await pg.goto(address, wait_until="load"))
    try:
        await pg.wait_for_function(READY, timeout=10000)
        await pg.wait_for_load_state("networkidle", timeout=8000)
        await pg.wait_for_function("() => window.LGDialogs", timeout=5000)
    except Exception:  # noqa: BLE001 - a page without the shared script has no window to open; one that never rests is measured as it is
        pass
    calm = 0      # a slow machine gives the answers late, and a page that is still being filled moves by itself: at most a minute until none is open for 0.6 s
    for _ in range(600):
        calm = 0 if pg.lg_waits else calm + 1
        if calm > 6:
            break
        await pg.wait_for_timeout(100)
    pg.lg_late = [] if calm > 6 else sorted(pg.lg_waits.values())[:4] or ["one answer after the other"]
    return ctx, pg, errors


async def walk(browser, handler, address, windows):
    """{(window, width): what is wrong} of one page, those of every page included; {} for a page without scripts of ours."""
    said = {}
    for widths, how in ((WIDTHS[:-1], {}), (WIDTHS[-1:], PHONE)):
        ctx, pg, errors = await page_of(browser, handler, address, **how)
        here = windows + [w[:4] for w in EVERYWHERE if await pg.evaluate("(n) => Boolean(window[n])", w[4])] if await pg.evaluate("() => Boolean(window.LGDialogs)") else []
        for width in widths if here else ():
            if not how:
                await pg.set_viewport_size({"width": width, "height": 900})
                await pg.evaluate(RESTS)
            for what, window, size, steps in here:
                try:
                    said[what, width] = await one(pg, errors, what, window, size, steps)
                except Exception as e:  # noqa: BLE001 - one window that breaks off is one row, the others are still opened
                    said[what, width] = [f"broke off: {str(e)[:200]}"]
        await ctx.close()
    return said


async def fresh(browser, handler, address):
    """What is wrong with the fresh check as a refused request opens it, on a page where dialog-focus.js comes late."""
    ctx, pg, errors = await page_of(browser, handler, address, note=NOTE)
    try:
        wrong = [] if await pg.evaluate("() => window.lgFirst") else ["lg-stepup.js ran before dialog-focus.js"]
        return wrong + await one(pg, errors, "the fresh check", FRESH, 480, ASKED)
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


async def thin(browser, address):
    """What is wrong with the window of the external sources when the answer lacks what it draws."""
    ctx, pg, errors = await page_of(browser, None, address)
    try:
        await pg.route("**/api/activity/outside", lambda route: route.fulfill(json={}))
        errors.clear()
        _what, window, _size, steps = ACTIVITY[-1]
        wrong = await opened(pg, window, steps)
        await pg.wait_for_timeout(500)
        said = await pg.evaluate("(s) => document.querySelector(s)?.textContent || ''", window)
        return wrong + ([] if "Could not show the external sources" in said else [f"it does not say so: {said[:200]}"]) + [f"script error: {e}" for e in errors]
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


async def twice(browser, handler, address):
    """Whether the glossary stands after a double click on its button, whose second click falls beside the window."""
    ctx, pg, _errors = await page_of(browser, handler, address)
    try:
        await pg.locator("#btnGlossary").dblclick(timeout=8000)
        await pg.wait_for_timeout(500)
        return [] if await pg.evaluate(SHOWN, ".gl-win") else ["it is closed again"]
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}"]
    finally:
        await ctx.close()


async def movement(browser, handler, address):
    """How the page's question comes in, for everyone and for who asked for less movement."""
    out = {}
    for how in ("no-preference", "reduce"):
        ctx, pg, _errors = await page_of(browser, handler, address, reduced_motion=how)
        await press(pg, EVERYWHERE[0][3][0], True)
        out[how] = await pg.evaluate("(s) => { const c = getComputedStyle(document.querySelector(s)); return [c.transitionProperty, document.getAnimations().filter((a) => a.effect.target?.closest?.('dialog.cl-top')).length > 0, c.opacity]; }", QUESTION)
        await ctx.close()
    return out


async def pressed_twice(browser, make, address):
    """{what: what is wrong} for the two windows that are built only after an answer, their button pressed three times meanwhile."""
    keys, out = {}, {"a key's window": [], "a key's window, the list not read": [], "the logo's window": []}
    ctx, pg, errors = await page_of(browser, make([], keys=keys), address)
    button, count, told = "#kxBody [data-k='key malpedia']", "(s) => document.querySelectorAll(s).length", "dialog[open]"
    here = "(s) => { const b = document.querySelector(s); return [document.activeElement === b, b.getAttribute('aria-busy'), b.disabled]; }"
    try:
        await pg.evaluate("() => document.querySelector('[data-st-tab=keys]').click()")
        await pg.wait_for_selector(button, timeout=8000)
        for what, fail in (("a key's window, the list not read", True), ("a key's window", False)):      # the one that fails first: the button then works
            wrong = out[what]
            keys.update(wait=0.8, fail=fail)
            await pg.evaluate("(s) => { const b = document.querySelector(s); b.focus(); b.click(); b.click(); }", button)
            await pg.wait_for_timeout(250)
            if await pg.evaluate(here, button) != [True, "true", False]:
                wrong.append(f"not busy, or without the keyboard: {await pg.evaluate(here, button)}")
            await pg.evaluate("(s) => document.querySelector(s).click()", button)
            await pg.wait_for_selector(told, timeout=12000)
            await pg.wait_for_timeout(1200)
            if (await pg.evaluate(count, told), await pg.evaluate(count, ".kx-win")) != (1, 0 if fail else 1):
                wrong.append(f"{await pg.evaluate(count, told)} windows, {await pg.evaluate(count, '.kx-win')} of them for the key")
            await pg.keyboard.press("Escape")
            await pg.wait_for_timeout(500)
            if await pg.evaluate(count, told) or await pg.evaluate(here, button) != [True, None, False]:
                wrong.append(f"after closing: {await pg.evaluate(count, told)} windows, the button {await pg.evaluate(here, button)}")
            await leave(pg)
        await pg.evaluate("() => { " + LOGO.replace("(b) => LGLogoTool.open(new File([b], 'made-up.png', { type: 'image/png' }))", "(b) => { const f = new File([b], 'made-up.png', { type: 'image/png' }); LGLogoTool.open(f); LGLogoTool.open(f); }") + " }")
        await pg.wait_for_selector(".lt-dialog", timeout=8000)
        await pg.wait_for_timeout(800)
        if await pg.evaluate(count, ".lt-dialog") != 1:
            out["the logo's window"].append(f"{await pg.evaluate(count, '.lt-dialog')} windows")
        out["a key's window"] += [f"script error: {e}" for e in errors]
    except Exception as e:  # noqa: BLE001 - said in its row
        out["the logo's window"].append(f"broke off: {str(e)[:200]}")
    finally:
        await ctx.close()
    return out


GLIDE = """([s, loose]) => new Promise((done) => { const e = document.scrollingElement, b = [...document.querySelectorAll(s)].find((n) => n.getClientRects().length), all = window.scrollTo;
  if (loose) window.scrollTo = (...a) => { if (a[0]?.behavior !== "instant") all.apply(window, a); };
  e.scrollTo({ top: 0, behavior: "instant" }); const far = e.scrollHeight - innerHeight; e.scrollTo({ top: far, behavior: "smooth" });
  const look = () => { if (scrollY < 20) return requestAnimationFrame(look); const y = scrollY; b.click(); done([y, far]); }; look(); })"""


async def glide(browser, handler, address, loose=False):
    """[how far the page still moves after a host's window opened in the middle of its glide, how far the glide had to go]; loose: planted, nothing ends the glide."""
    ctx, pg, _errors = await page_of(browser, handler, address, **PHONE)
    try:
        _what, window, _size, steps = WINDOWS["intelligence.html"][0]
        for _ in range(20):
            if await press(pg, steps[0], False):
                break
            await pg.wait_for_timeout(250)
        await pg.wait_for_selector(steps[1][1], timeout=8000)
        await pg.evaluate(RESTS)
        y, far = await pg.evaluate(GLIDE, [steps[1][1], loose])
        await pg.wait_for_function(SHOWN, arg=window, timeout=8000)
        await pg.evaluate(RESTS)
        return [abs(await pg.evaluate("() => scrollY") - y), far - y]
    except Exception as e:  # noqa: BLE001 - said in its row
        return [f"broke off: {str(e)[:200]}", 0]
    finally:
        await ctx.close()


async def outside_logo(browser, handler, address):
    ctx, pg, _errors = await page_of(browser, handler, address)
    wrong = await opened(pg, ".lt-dialog", WINDOWS["settings.html"][1][3])
    await pg.mouse.click(5, 5)
    await pg.wait_for_timeout(300)
    if not wrong and not await pg.evaluate(SHOWN, ".lt-dialog"):
        wrong = ["a press outside closes it"]
    await ctx.close()
    return wrong


async def main():
    app = await asyncio.to_thread(app_pages)
    pages = {f"/page/{i}": p["html"] for i, p in enumerate(app["pages"]) if p["role"] == "admin"}
    names = {f"/page/{i}": p["template"] for i, p in enumerate(app["pages"]) if p["role"] == "admin"}
    at = {t: path for path, t in names.items()}
    ok("the app gives every page that has windows of its own", set(WINDOWS) <= set(at), sorted(set(WINDOWS) - set(at)))
    serve = subprocess.Popen([PLATFORM_PY, "-B", os.path.join(HERE, "check_activity_page_browser.py"), "--serve"], cwd=PLAT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        line = await asyncio.to_thread(serve.stdout.readline)
        ok("LG Activity's page is served", line.startswith("READY "), line.strip()[:200])
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            blind = await letters(await browser.new_page())
            ok(LETTERS, not blind, blind)
            turn = asyncio.Semaphore(GROUPS)

            def handler(sent, late=0, keys=None, gate=None):
                return answers(server(pages, app["answers"]), sent, late, keys, gate)

            async def stays(name, change=lambda h: h):
                page, window, steps = PASSWORDS[name][:3]
                if page not in at:
                    return ["its page is not there"]
                gate, sent = asyncio.Event(), []
                return await held(browser, change(handler(sent, gate=gate)), gate, sent, ORIGIN + at[page], window, steps)

            async def one_page(path):
                async with turn:
                    return names[path], await walk(browser, handler([]), ORIGIN + path, WINDOWS.get(names[path], []))

            async def activity():
                async with turn:
                    try:
                        return "LG Activity", await walk(browser, None, f"http://127.0.0.1:{json.loads(line[6:])['port']}", ACTIVITY) if line.startswith("READY ") else {}
                    except Exception as e:      # said in its row, the other pages' rows still come
                        return "LG Activity", {("the page itself", WIDTHS[0]): [f"broke off: {str(e)[:400]}"]}

            async def named(name):
                page, window, steps, kind, complete, refused, outside = PASSWORDS[name]
                async with turn:
                    if page not in at:
                        return ["its page is not there"], ["its page is not there"]
                    sent = []
                    ctx, pg, _errors = await page_of(browser, handler(sent), ORIGIN + at[page])
                    try:
                        return await secret(pg, sent, window, steps, kind, complete, refused, outside, len(steps) > 1 and name == "Password policy")
                    except Exception as e:  # noqa: BLE001 - said in its row
                        return [f"broke off: {str(e)[:200]}"], ["broke off"]
                    finally:
                        await ctx.close()
            found = await asyncio.gather(*(one_page(p) for p in at.values()), activity())
            secrets = await asyncio.gather(*map(named, PASSWORDS))
            stay = {name: await stays(name) for name in STAYS}
            gone = await stays("the quarterly purge", loose)
            checked = {page: await fresh(browser, handler([], 0.6), ORIGIN + at[page]) if page in at else ["its page is not there"] for page in FRESH_PAGES}
            lacking = await thin(browser, f"http://127.0.0.1:{json.loads(line[6:])['port']}") if line.startswith("READY ") else ["its page is not served"]
            double = await twice(browser, handler([]), ORIGIN + at.get("definitions.html", "/"))
            moves = await movement(browser, handler([]), ORIGIN + at.get("definitions.html", "/"))
            logo = await outside_logo(browser, handler([]), ORIGIN + at.get("settings.html", "/"))
            presses = await pressed_twice(browser, handler, ORIGIN + at.get("settings.html", "/"))
            late, lost = [await late_card(browser, handler([]), ORIGIN + at.get("definitions.html", "/"), older) for older in (True, False)]
            def looks(given):      # the list is answered from given itself: the narrow pages' server would put its own list in its place, the second time too
                given["/api/findings"] = made_up("/api/findings", "", {**app["answers"]["/api/findings"], "looking": True})
                rest = answers(server(pages, app["answers"]), [])

                async def give(route):
                    if urlsplit(route.request.url).path == "/api/findings":
                        return await route.fulfill(content_type="application/json", body=json.dumps(given["/api/findings"]))
                    await rest(route)
                return give

            blind = "addEventListener('load', () => { const real = window.LGDialogs.open; window.LGDialogs.open = () => (new Error().stack.includes('findings.js') ? [] : real()); });"
            where = ORIGIN + at.get("findings.html", "/")
            once = "{ const Real = ResizeObserver; window.ResizeObserver = class extends Real { observe(n) { if (n.id !== 'fdList') super.observe(n); } }; }"
            behind, seen_on, unseen, unkept, early = await asyncio.gather(rereads(browser, looks, where, True), rereads(browser, looks, where, False, NO_PLACE), rereads(browser, looks, where, True, blind),
                                                                  rereads(browser, looks, where, False, NO_PLACE + "window.scrollBy = () => {};"), rereads(browser, looks, where, False, NO_PLACE + once))
            stands, pulled = await asyncio.gather(after_redraw(browser, looks, where), after_redraw(browser, looks, where, blind))
            shift = await shifted(browser, handler([]), ORIGIN + at.get("definitions.html", "/"))
            wheel = [await reached(browser, handler([]), ORIGIN + at.get("definitions.html", "/"), free) for free in (False, True)]
            still, glides = [await glide(browser, handler([]), ORIGIN + at.get("intelligence.html", "/"), loose) for loose in (False, True)]
            faults = await planted(browser, handler([]), ORIGIN + at.get("definitions.html", "/"))
            await browser.close()
    finally:
        serve.stdin.close()
        try:
            serve.wait(timeout=10)
        except subprocess.TimeoutExpired:
            serve.kill()
    print("1. and 2. Every window")
    for page, said in sorted(found):
        for (what, width), wrong in said.items():
            ok(f"{page}, {what}, at {width} px: in the middle, whole, the keyboard in it and enough to reach its last line, Escape closes it, all is as before", not wrong, wrong)
    seen = {(page, what) for page, said in found for what, _width in said}
    want = {(page, w[0]) for page, ws in (*WINDOWS.items(), ("LG Activity", ACTIVITY)) for w in ws}
    ok(f"{len(seen)} windows were opened, {len(want)} of them a page's own", want <= seen, sorted(want - seen))
    asked = {page for page, what in seen if what == EVERYWHERE[0][0]}
    ok("the page's question and the fresh check were opened on many pages", len(asked) >= 6 and len({page for page, what in seen if what == EVERYWHERE[1][0]}) >= 10, sorted(asked))
    print("3. The windows that ask for a password, and the fresh check")
    for name, (wrong, fade) in zip(PASSWORDS, secrets):
        ok(f"{name}: while its window fades, its field is empty already", not fade, fade)
        ok(f"{name}: its own field with the keyboard in it, sent as typed, {PASSWORDS[name][5] or 'closed'} after a try, emptied when it closes, a press outside {'closes it' if PASSWORDS[name][6] else 'does not'}", not wrong, wrong)
    for name, wrong in stay.items():
        ok(f"{name}: while its request runs, Close, Cancel, a press outside and Escape leave its window, and the refusal is read in it", not wrong, wrong)
    ok("planted: a window that goes while its request runs is found", gone == ["a press outside closes it while its request runs"], gone)
    ok("the logo's window: a press outside does not close it", not logo, logo)
    ok("planted: a window that keeps what was typed is found while it fades, and one whose last line the key End does not reach", faults == {"kept": True, "opens": True, "free": True, "held": False}, faults)
    print("4. The fresh check, on the pages where it is due")
    for page, wrong in checked.items():
        ok(f"{FRESH_PAGES[page]}: a refused request opens it, though dialog-focus.js comes late; whole, the keyboard in it, Escape closes it", not wrong, wrong)
    ok("...and it was opened there at all three widths", all((page, EVERYWHERE[1][0]) in seen for page in FRESH_PAGES), sorted(set(FRESH_PAGES) - {page for page, what in seen if what == EVERYWHERE[1][0]}))
    print("5. The movement")
    ok("a window comes in with a movement", "opacity" in moves["no-preference"][0] and moves["no-preference"][1], moves)
    ok("...and is there at once for who asked for less", moves["reduce"] == ["none", False, "1"], moves)
    ok("Definitions, in a browser that does not keep the place: the card of the asks grows and shrinks above, what is read stays; after a press in the card the page is left alone", late == [0, 0, 100], late)
    ok("planted: ...and without the page's own step it moves", lost == [600, 400, 500], lost)
    ok("Findings reads itself again every 4 seconds: never behind an open window, and what is read stays where it is, also in a browser that does not keep the place", behind == [False, 0] and seen_on == [True, 0], [behind, seen_on])
    ok("planted: ...a page that does not know of the window, and one that does not keep the place, are found", unseen[0] is True and unkept[0] is True and abs(unkept[1]) > 50, [unseen, unkept])
    ok("planted: ...and one that keeps the place once only, before the parts of a card that come later", early[0] is True and early[1] != 0, early)
    ok("...and a window that opens by itself right after such a reading: the page behind it is not scrolled, also when a part of a card comes later", isinstance(stands, (int, float)) and abs(stands) <= 1, stands)
    ok("planted: ...a page that does not know of the window is found", isinstance(pulled, (int, float)) and abs(pulled) > 10, pulled)
    ok("planted: a card that grows above, behind a window, does not move the page for the reader; a page that is moved is found", len(shift) == 2 and shift[0][0] == 0 and shift[0][1] >= 500 and shift[1] == [-78, -78], shift)
    ok("a turn of the wheel, over a window and beside it, towards where the page could go: the page behind it stands", wheel[0] == [], wheel[0])
    ok("planted: a page behind a window that is not held is moved by the wheel, and that is found", any("moves the page behind it" in w for w in wheel[1]), wheel[1])
    ok("a host's window opened while the page glides to its records: the page behind it stands still", isinstance(still[0], (int, float)) and still[0] <= 1 and still[1] > 100, still)
    ok("planted: a glide that nothing ends is found", isinstance(glides[0], (int, float)) and glides[0] > 100, glides)
    print("6. A button pressed more than once")
    for what, wrong in presses.items():
        ok(f"{what}: pressed again while the answer is on its way, it opens once; closed, the button works again", not wrong, wrong)
    ok("the glossary: a double click on its button opens it, and the second click does not close it", not double, double)
    print("7. An answer that lacks what the window draws")
    ok("the external sources say so in the window, without a script error", not lacking, lacking)
    print(f"\n{checks - len(fails)}/{checks} browser checks of the pop-ups passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
