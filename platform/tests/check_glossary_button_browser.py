#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Glossary's button and window (templates/_glossary_button.html, static/js/glossary-window.js) in a real browser, on
every page, for every built-in role that may open it, at 1440, 768 and 390 px: the pages as the app gives them
(page_render.py: made-up accounts, no database), every answer made up.
- the button is in the header or in one of its menus, inside the window, and the header is no taller than without it;
- a press opens the window with the keyboard in its search; what is typed leaves only terms that hold it; Escape closes it,
  the keyboard is back on the button (or its menu) and the page has not moved;
- glossary.js is fetched by the press, unless the page explains its labels with it; the reports' own terms are asked for by the
  roles with 'view' alone;
- unsaved text stays as it was; a file of terms that does not come is said in the window, and the next press tries again;
- the "New here?" offer (tour.js), its answer held back so that it comes at a known moment: after the window closed, while it is
  open (then it waits, and comes once the window has closed), and while somebody types, the keyboard stays where it is; where nothing
  has it, the offer takes it. An offer without the keyboard is told to a screen reader once. Every visitor here is a first-time one:
  each page has a browser context of its own, with nothing remembered;
- a window that opens under a mouse that did not move shows no hover label, which would take the first Escape (header-tips.js).
How it looks and holds the keyboard, as every window: check_popups_browser.py. Not tried: Firefox and Safari.
Needs Playwright with Chromium (else exit 77; LG_NO_SKIP=1 counts it as a failure). LG_PLATFORM_PY: the platform's Python.
Run: .venv/bin/python -B tests/check_glossary_button_browser.py"""
import asyncio
import os
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.async_api import async_playwright
except ImportError:
    async_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not async_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the browser check of the Glossary button")
    sys.exit(77)
from check_narrow_pages_browser import ORIGIN, STAND_IN, server  # noqa: E402
from check_phone_fit_browser import app_pages  # noqa: E402
from sees_letters import LETTERS, answered, letters  # noqa: E402

ROLES = ("admin", "analyst", "external", "researcher", "management", "advisor", "auditor")
WIDTHS, GROUPS = (1440, 768, 390), 5
REPORTS = {"/api/report_glossary", "/api/svc/glossary"}
FIRST = {"index.html", "overview.html"}      # these explain labels with glossary.js; the Overview for the roles with the report day
READY = "() => !document.documentElement.classList.contains('lg-arriving') && !document.querySelector('#lgTransition')?.checkVisibility({ opacityProperty: true })"
# where it stands, and whether it makes the header taller than it is without it
STANDS = """() => { const b = document.getElementById("btnGlossary"), bar = b.closest("header"), menu = b.closest("details"), out = [];
  const r = (menu ? menu.querySelector("summary") : b).getBoundingClientRect(), h = bar.offsetHeight, own = b.classList.contains("nav-ic") || menu;
  if (!r.width || r.left < 0 || r.right > innerWidth + 1 || r.top < 0) out.push(`outside the window: ${Math.round(r.left)} to ${Math.round(r.right)} px`);
  b.hidden = true; const without = bar.offsetHeight; b.hidden = false;
  if (own && bar.querySelector("details.nav-menu") && h > without + 1) out.push(`the header is ${h} px high, ${without} without it`);
  if (document.documentElement.scrollWidth > innerWidth + 1) out.push("the page is wider than the window");
  return out; }"""
OPEN = """() => { const w = document.querySelector("dialog.gl-win[open]"); if (!w) return null; const t = [...w.querySelectorAll("dt")];
  return { terms: t.length, focus: document.activeElement === w.querySelector("input"), count: w.querySelector(".m-badges").textContent, text: w.querySelector(".gl-groups").textContent.slice(0, 200),
    all: t.every((x) => `${x.textContent} ${x.nextElementSibling.textContent}`.toLowerCase().includes(w.querySelector("input").value.toLowerCase())) }; }"""
BACK = """() => { const b = document.getElementById("btnGlossary"), a = document.activeElement; return !document.querySelector("dialog.gl-win[open]") && (a === b || a === b.closest("details")?.querySelector("summary")); }"""

# what has the keyboard, and what could have it or take an Escape: said with every failure about the focus
STATE = """() => { const a = document.activeElement, tip = document.querySelector(".lg-htip"), box = document.querySelector(".lg-tour-offer");
  return { focus: a ? a.outerHTML.slice(0, 120) : "nothing", windows: [...document.querySelectorAll("dialog[open], [aria-modal='true']")].filter((w) => w.checkVisibility()).map((w) => w.id || w.className),
    offer: !box ? "none" : box.checkVisibility() ? "in sight" : "there, not in sight", label: tip?.checkVisibility() ? tip.textContent : "" }; }"""
IN_OFFER = "() => Boolean(document.activeElement.closest('.lg-tour-offer'))"
CLOSE = "dialog.gl-win[open] .m-head > .icon-btn"
# keeps every text a screen reader is told of the offer; false: the part for it is not there yet, or not empty
LISTEN = """() => { const s = document.getElementById("lgTourSaid"); window.lgHeard = []; if (!s) return false;
  new MutationObserver(() => { if (s.textContent) window.lgHeard.push(s.textContent); }).observe(s, { childList: true, characterData: true, subtree: true });
  return s.getAttribute("role") === "status" && !s.textContent; }"""

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if not cond and info != "" else ""), flush=True)


async def press(pg):
    """As a person does: the button, its menu first where it stands in one."""
    if await pg.evaluate("() => Boolean(document.getElementById('btnGlossary').closest('details'))"):
        await pg.locator("details:has(#btnGlossary) > summary").click()
    await pg.locator("#btnGlossary").click()
    await pg.wait_for_function("() => document.querySelector('dialog.gl-win[open] dt, dialog.gl-win[open] .gl-groups > .muted:not(:empty)') && !document.querySelector('dialog.gl-win[open]').textContent.includes('Loading the terms')", timeout=8000)


async def one(browser, give, page, path, width):
    """What is wrong with the button and its window on this page at this width."""
    asked, wrong = [], []
    ctx = await browser.new_context(viewport={"width": width, "height": 900}, reduced_motion="reduce")
    await ctx.route("**/*", give)
    await ctx.add_init_script(STAND_IN)
    pg = await ctx.new_page()
    pg.on("pageerror", lambda e: wrong.append(f"script error: {e}"))
    pg.on("request", lambda r: asked.append(urlsplit(r.url).path))
    try:
        answered(await pg.goto(ORIGIN + path, wait_until="load"))
        await pg.wait_for_function(READY, timeout=10000)
        await pg.wait_for_timeout(300)
        wrong += await pg.evaluate(STANDS)
        early = "/static/js/glossary.js" in asked
        if early and page["template"] not in FIRST:
            wrong.append("glossary.js came before the press")
        at = await pg.evaluate("() => scrollY")
        asked.clear()
        await press(pg)
        await pg.wait_for_timeout(300)
        seen = await pg.evaluate(OPEN)
        if not seen or not seen["terms"] or not seen["focus"]:
            wrong.append(f"after the press: {seen}")
        may, got = page["role"] in ("admin", "analyst", "external"), REPORTS & set(asked)
        if got and not may or not may and "report" in (seen or {}).get("count", ""):
            wrong.append(f"asked for the reports' terms: {sorted(got)}")
        await pg.keyboard.type("severity")
        few = await pg.evaluate(OPEN)
        if seen and not (few and 0 < few["terms"] < seen["terms"] and few["all"]):
            wrong.append(f"'severity' typed: {few}, {seen['terms']} before")
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(250)
        if not await pg.evaluate(BACK):
            wrong.append(f"after Escape: {await pg.evaluate(STATE)}")
        if await pg.evaluate("() => scrollY") != at:
            wrong.append("the page moved")
    except Exception as e:  # noqa: BLE001 - said in the page's row
        wrong.append(f"broke off: {str(e)[:300]}")
    finally:
        await ctx.close()
    return wrong


async def kept(browser, give, path):
    """Text not saved yet, and a file of terms that does not come at the first press."""
    out, down = {}, {"yes": True}

    async def broken(route):
        if down["yes"] and urlsplit(route.request.url).path == "/static/js/glossary.js":
            return await route.abort()
        return await give(route)
    ctx = await browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
    await ctx.route("**/*", broken)
    await ctx.add_init_script(STAND_IN)
    pg = await ctx.new_page()
    try:
        answered(await pg.goto(ORIGIN + path, wait_until="load"))
        await pg.wait_for_function(READY, timeout=10000)
        await pg.evaluate("() => { const t = document.createElement('textarea'); t.id = 'lgKept'; document.querySelector('main').prepend(t); }")
        await pg.fill("#lgKept", "made up, not saved")
        await press(pg)
        out["lost"] = await pg.evaluate(OPEN)
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
        down["yes"] = False
        await press(pg)
        out["again"] = await pg.evaluate(OPEN)
        out["text"] = await pg.input_value("#lgKept")
        out["there"] = urlsplit(pg.url).path == path
    except Exception as e:  # noqa: BLE001 - said in its row
        out["broke"] = str(e)[:300]
    finally:
        await ctx.close()
    return out


async def offered(browser, give, path, moment):
    """The offer of a tour comes at this moment -> what is wrong with the keyboard then, or with what a screen reader is told."""
    wrong, come = [], asyncio.Event()

    async def held(route):
        if urlsplit(route.request.url).path != "/api/tour":
            return await give(route)
        await come.wait()
        await route.fulfill(content_type="application/json", body='{"pages": [], "never": false}')
    ctx = await browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
    await ctx.route("**/*", held)
    await ctx.add_init_script(STAND_IN)
    pg = await ctx.new_page()
    try:
        answered(await pg.goto(ORIGIN + path, wait_until="load"))
        await pg.wait_for_function(READY, timeout=10000)
        if moment == "somebody types":
            await pg.evaluate("() => { const t = document.createElement('textarea'); t.id = 'lgKept'; document.querySelector('main').prepend(t); }")
            text = pg.locator("#lgKept")
            await text.wait_for(state="visible", timeout=10000)      # Settings shows its parts once they are read; a field not shown yet takes no focus
            await text.focus()
            await pg.keyboard.type("made up, ")
            if await text.input_value() != "made up, ":
                wrong.append(f"nobody was typing before the offer: {await pg.evaluate(STATE)}")
        elif moment != "nothing has the keyboard":
            await press(pg)
            if moment == "the window has closed":
                await pg.keyboard.press("Escape")
                await pg.wait_for_timeout(250)
        if await pg.locator(".lg-tour-offer").count():
            wrong.append("the offer came before its answer")
        if not await pg.evaluate(LISTEN):
            wrong.append("no empty part for a screen reader before the offer")
        come.set()
        if moment == "the window is open":
            await pg.wait_for_timeout(3000)      # well after the moment it comes without a window
            if not (await pg.evaluate(OPEN) or {}).get("focus"):
                wrong.append("the open window lost the keyboard")
            if await pg.locator(".lg-tour-offer").count() or await pg.evaluate("() => lgHeard.length"):
                wrong.append("offered or told under the open window")
            await pg.keyboard.press("Escape")
        await pg.wait_for_selector(".lg-tour-offer", state="attached", timeout=20000)
        await pg.wait_for_timeout(1200)
        if moment == "somebody types":
            await pg.keyboard.type("not saved")
            good = await pg.input_value("#lgKept") == "made up, not saved"
        else:
            good = await pg.evaluate(IN_OFFER if moment == "nothing has the keyboard" else BACK)
        seen = {**await pg.evaluate(STATE), "heard": await pg.evaluate("() => lgHeard")}
        if not good or seen["offer"] != "in sight":
            wrong.append(seen)
        if len(seen["heard"]) != (0 if moment == "nothing has the keyboard" else 1):
            wrong.append(f"told {len(seen['heard'])} times: {seen['heard']}")
    except Exception as e:  # noqa: BLE001 - said in its row
        wrong.append(f"broke off: {str(e)[:300]}")
    finally:
        come.set()
        await ctx.close()
    return wrong


async def under_the_mouse(browser, give, path):
    """The window opens by the keyboard with its Close under a mouse that lies still -> what is wrong with the label and Escape."""
    wrong = []
    ctx = await browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
    await ctx.route("**/*", give)
    await ctx.add_init_script(STAND_IN)
    pg = await ctx.new_page()
    try:
        answered(await pg.goto(ORIGIN + path, wait_until="load"))
        await pg.wait_for_function(READY, timeout=10000)
        await press(pg)
        x = await pg.locator(CLOSE).bounding_box()
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(250)
        await pg.mouse.move(x["x"] + x["width"] / 2, x["y"] + x["height"] / 2)
        await pg.locator("#btnGlossary").focus()
        await pg.keyboard.press("Enter")
        await pg.wait_for_selector(CLOSE, timeout=8000)
        await pg.wait_for_timeout(400)
        seen = await pg.evaluate(STATE)
        if seen["label"]:
            wrong.append(f"a label though the mouse did not move: {seen}")
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(250)
        if not await pg.evaluate(BACK):
            wrong.append(f"after one Escape: {await pg.evaluate(STATE)}")
        await pg.mouse.move(5, 5)
        await press(pg)
        await pg.hover(CLOSE)
        if (await pg.evaluate(STATE))["label"] != "Close glossary":
            wrong.append(f"no label where the mouse did move there: {await pg.evaluate(STATE)}")
    except Exception as e:  # noqa: BLE001 - said in its row
        wrong.append(f"broke off: {str(e)[:300]}")
    finally:
        await ctx.close()
    return wrong


async def main():
    app = await asyncio.to_thread(app_pages, ",".join(ROLES))
    pages = {f"/page/{i}": p for i, p in enumerate(app["pages"]) if 'id="btnGlossary"' in p["html"]}
    ok(f"the app gives its pages with the button ({len(pages)}), to every role", {p["role"] for p in pages.values()} == set(ROLES), sorted({p["role"] for p in pages.values()}))
    lacks = sorted({p["template"] for p in app["pages"] if "<header" in p["html"] and 'action="/logout"' in p["html"]} - {p["template"] for p in pages.values()})
    ok("...and no page with a header is without it", not lacks, lacks)
    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        blind = await letters(await browser.new_page())
        ok(LETTERS, not blind, blind)
        give, turn = server({path: p["html"] for path, p in pages.items()}, app.get("answers", {})), asyncio.Semaphore(GROUPS)

        async def at(path, width):
            async with turn:
                return path, width, await one(browser, give, pages[path], path, width)
        for path, width, wrong in await asyncio.gather(*(at(p, w) for p in pages for w in WIDTHS)):
            p = pages[path]
            ok(f"{p['template']}, {p['role']}, {width} px: the button in place, its window opens with the search, finds and closes", not wrong, wrong)
        settings = next((path for path, p in pages.items() if p["template"] == "settings.html"), "")
        got = await kept(browser, give, settings)
        for moment, words in (("the window has closed", "the keyboard stays on the button, told once"),
                              ("the window is open", "it waits, the keyboard stays in the window, then goes back to the button; the offer is there after it closed, told once"),
                              ("somebody types", "the keyboard stays in the text, told once"), ("nothing has the keyboard", "the offer takes it, and nothing is told beside it")):
            wrong = await offered(browser, give, settings, moment)
            ok(f"the offer of a tour comes when {moment}: {words}", not wrong, wrong)
        wrong = await under_the_mouse(browser, give, settings)
        ok("a window that opens under a mouse at rest shows no label and closes with one Escape; a mouse that moves there gets it", not wrong, wrong)
        await browser.close()
    ok("terms that do not come are said in the window; the next press brings them", "Could not load the terms: " in (got.get("lost") or {}).get("text", "") and (got.get("again") or {}).get("terms", 0) > 0, got)
    ok("...and text not saved yet is still there, on the same page", got.get("text") == "made up, not saved" and got.get("there"), got)
    print(f"\n{checks - len(fails)}/{checks} browser checks of the Glossary button passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
