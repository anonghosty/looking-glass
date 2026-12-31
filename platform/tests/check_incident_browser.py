#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The page Incident assessment in a real browser at 1600, 768 and 390 px, on a made-up case (narrow_pages_data.py): the app's own page
(page_render.py: made-up accounts, no database), its real scripts and styles; nothing leaves the machine.
- seven tiles of one height, in full rows, each state in words and with an icon; nothing wider than the screen; no half-empty column;
- a chosen tile, an opened row and the browser's own redraw leave the reader where he is, with the keyboard on what was pressed;
- pressed twice: one question to the server, one window, one confirmation;
- the keyboard: one stop for the tiles and one for the timeline, the arrow keys go on; Enter on a mark shows its row;
- "Was it you?" is there while a change waits and gone after the confirmation; the first sentence of the evidential value needs no press;
- nothing moves with reduced motion; the address typed in stands in no address of ours.
Needs Playwright with Chromium (or ~/lg-shots/venv); without it skipped (exit 77), which a release run counts as a failure.
Run from the platform's folder: .venv/bin/python -B tests/check_incident_browser.py"""
import asyncio
import json
import os
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    from playwright.async_api import async_playwright
except ImportError:
    async_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not async_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the browser check of the incident assessment")
    sys.exit(77)
from check_narrow_pages_browser import ORIGIN, STAND_IN, app_pages, server  # noqa: E402
from narrow_pages_data import IPS, incident_answer  # noqa: E402
from sees_letters import LETTERS, letters  # noqa: E402

ROWS = {1600: [7], 768: [4, 3], 390: [2, 2, 2, 1]}      # the tiles of each row
READY = "() => !document.documentElement.classList.contains('lg-arriving') && !document.querySelector('#lgTransition')?.checkVisibility({ opacityProperty: true })"
TILES = "() => [...document.querySelectorAll('#incAnswers [role=tab]')].map((t) => { const r = t.getBoundingClientRect(); return { x: r.left, y: r.top, right: r.right, high: r.height, on: t.getAttribute('aria-selected') === 'true', stop: t.tabIndex === 0, said: Boolean(t.querySelector('.inc-state svg') && t.querySelector('.inc-state').textContent.trim()) }; })"
WIDER = "() => document.scrollingElement.scrollWidth - innerWidth"
HALF = "() => { const b = document.querySelector('.inc-body.beside'), [l, r] = b && innerWidth >= 1100 ? [...b.children].map((x) => [...x.children].at(-1).getBoundingClientRect().bottom - x.getBoundingClientRect().top) : [1, 1]; return Math.min(l, r) / Math.max(l, r); }"
PLACE = "(s) => { const e = document.querySelector(s); return [e.getBoundingClientRect().top, document.activeElement === e]; }"
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if not cond and info != "" else ""), flush=True)


def answers(give, asked):
    """The narrow pages' server; a slow answer to an assessment, and a confirmation that counts from then on."""
    state = {"confirmed": False}

    async def more(route):
        path, post = urlsplit(route.request.url).path, route.request.method == "POST"
        asked.append((route.request.url, path if post else ""))
        if post and path == "/api/incident/confirm":
            state["confirmed"] = True
            return await route.fulfill(content_type="application/json", body="{}")
        if post and path == "/api/incident":
            await asyncio.sleep(.3)
            return await route.fulfill(content_type="application/json", body=json.dumps(incident_answer(confirmed=state["confirmed"])))
        return await give(route)
    return more


async def stays(pg, label, control, press):
    """A press on a control in the middle of the screen: where it stands and what has the keyboard afterwards."""
    await pg.evaluate("(s) => { const e = document.querySelector(s); e.scrollIntoView({ block: 'center', behavior: 'instant' }); e.focus({ preventScroll: true }); }", control)
    before = await pg.evaluate(PLACE, control)
    await press()
    await pg.wait_for_timeout(250)
    after = await pg.evaluate(PLACE, control)
    ok(label, abs(after[0] - before[0]) <= 1 and after[1], [before, after])


async def one(browser, give, path, width):
    asked, errors = [], []
    ctx = await browser.new_context(viewport={"width": width, "height": 900 if width > 700 else 844}, has_touch=width < 1000, reduced_motion="reduce" if width == 768 else "no-preference")
    await ctx.route("**/*", answers(give, asked))
    await ctx.add_init_script(STAND_IN)
    pg = await ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    await pg.goto(ORIGIN + path, wait_until="load")
    await pg.wait_for_function(READY, timeout=10000)
    await pg.wait_for_selector("#incSayAll", timeout=8000)
    ok("before the first assessment: seven questions that wait, the evidential value's first sentence, no figure, no file", await pg.locator("#incAnswers > div").count() == 7
       and "second computer" in (await pg.inner_text("#incSay")).lower() and not await pg.is_visible("#incFigures") and not await pg.is_visible("#incPdf"))
    await pg.fill("#incAddress", IPS[0])
    await pg.evaluate("() => { const f = document.getElementById('incForm'); f.requestSubmit(); f.requestSubmit(); }")
    await pg.wait_for_selector("#incPanel", timeout=8000)
    await pg.wait_for_function(READY, timeout=8000)
    await pg.wait_for_timeout(500)
    ok("Assess, pressed twice: asked once", [p for _u, p in asked if p] == ["/api/incident"], [p for _u, p in asked if p])
    tiles, rows = await pg.evaluate(TILES), {}
    for t in tiles:
        rows.setdefault(round(t["y"]), []).append(t)
    ok(f"seven tiles of one height in rows of {ROWS[width]}, each row as wide as the others", [len(r) for _y, r in sorted(rows.items())] == ROWS[width] and max(t["high"] for t in tiles) - min(t["high"] for t in tiles) <= 1
       and max(r[-1]["right"] for r in rows.values()) - min(r[-1]["right"] for r in rows.values()) <= 1, tiles)
    ok("each state in words and with an icon; the first one seen here is chosen; one stop for the keyboard", all(t["said"] for t in tiles) and [t["on"] for t in tiles] == [t["stop"] for t in tiles] == [True] + [False] * 6, tiles)
    ok("seven key figures", await pg.locator("#incFigures > *").count() == 7)
    beside = []
    for i in range(7):
        tile = f"#incAnswers > :nth-child({i + 1})"
        await stays(pg, f"tile {i + 1}: chosen, it keeps its place and the keyboard", tile, lambda tile=tile: pg.dblclick(tile))
        ok("...nothing wider than the screen, no half-empty column", await pg.evaluate(WIDER) <= 0 and await pg.evaluate(HALF) >= .5, [await pg.evaluate(WIDER), await pg.evaluate(HALF)])
        beside.append(await pg.evaluate("() => document.querySelector('.inc-body').classList.contains('beside')"))
    ok("what settles it stands beside one table of four rows or more, else under the rows (tile 4 has two tables)", beside == [False, False, True, False, False, False, False], beside)
    await pg.focus("#incAnswers [aria-selected=true]")
    await pg.keyboard.press("Home")
    await pg.keyboard.press("ArrowRight")
    ok("the arrow keys go from tile to tile and choose", (await pg.evaluate(PLACE, "#incAnswers > :nth-child(2)"))[1] and [t["on"] for t in await pg.evaluate(TILES)].index(True) == 1)

    print("  the evidence")
    await pg.click("#incq-data")
    fold, count = "#incPanel .inc-fold", pg.locator("#incPanel tbody tr")
    was = await count.count()
    ok("equal entries in a row are one row", "times" in await pg.inner_text(fold), await pg.inner_text(fold))
    await stays(pg, "it opens in its place", fold, lambda: pg.keyboard.press("Enter"))
    now = await count.count()
    await stays(pg, "...and closes in its place", fold, lambda: pg.keyboard.press("Enter"))
    ok("every entry of it was there", now >= was + 2 and await count.count() == was, [was, now])
    await pg.click("#incq-affected")
    await pg.focus("#incPanel .lga-link")
    key = await pg.evaluate("() => document.activeElement.dataset.k")
    await pg.evaluate("() => { const r = document.querySelector('#incPanel tbody tr'); r.click(); }")
    ok("a press on a row opens its entry", await pg.locator(".lgp-win[open]").count() == 1)
    await pg.keyboard.press("Escape")
    await pg.wait_for_selector(".lgp-win", state="detached", timeout=3000)
    ok("...Escape closes it, the keyboard is back on the row", await pg.evaluate("() => document.activeElement.dataset.k") == key, key)

    print("  the timeline")
    marks = pg.locator("#incTime .inc-mark")
    ok("one stop for the keyboard", await marks.count() > 4 and await pg.locator("#incTime .inc-mark[tabindex='0']").count() == 1)
    await pg.focus("#incTime .inc-mark[tabindex='0']")
    await pg.keyboard.press("End")
    await pg.keyboard.press("Enter")
    await pg.wait_for_timeout(700)
    seen = await pg.evaluate("() => { const r = document.querySelector('#incPanel .inc-on')?.getBoundingClientRect(); return [Boolean(r && r.bottom > 0 && r.top < innerHeight), document.querySelectorAll('#incTime .inc-mark.on').length, document.activeElement.matches('.inc-mark')]; }")
    ok("Enter on a mark: its question, its row in view and marked, the keyboard still on the mark", seen == [True, 1, True], seen)

    print("  was it you?")
    ok("one line while a change waits", await pg.is_visible("#incAsked") and "1 change" in await pg.inner_text("#incAsked"))
    await pg.click("#incAskedGo")
    await pg.click(".lgp-win[open] .lg-btn.primary")
    await pg.click("dialog.cl-top[open] .cl-foot .lg-btn:last-child")
    await pg.wait_for_selector("#incAsked", state="hidden", timeout=8000)
    await pg.wait_for_timeout(500)
    ok("confirmed once: the line is gone, the open window says so, the keyboard is in it", [p for _u, p in asked if p.endswith("/confirm")] == ["/api/incident/confirm"]
       and "Confirmed" in await pg.inner_text(".lgp-win[open]") and await pg.evaluate("() => document.querySelector('.lgp-win').contains(document.activeElement)"))
    ok("beside the confirmation, one line: how that account came to be", await pg.locator(".lgp-win[open] .st-hint", has_text="The confirming account was approved by").count() == 1)
    await pg.keyboard.press("Escape")
    if width == 768:
        ok("reduced motion: nothing moves", await pg.evaluate("() => [...document.querySelectorAll('.lga-pane > *')].every((e) => getComputedStyle(e).animationName === 'none')"))
    ok("the address typed in stands in no address of ours", not [u for u, _p in asked if IPS[0] in u] and IPS[0] not in pg.url)
    ok("no script error", not errors, errors)
    await ctx.close()


async def main():
    app = await asyncio.to_thread(app_pages)
    pages = {f"/page/{i}": p["html"] for i, p in enumerate(app["pages"]) if p["role"] == "admin"}
    path = next((f"/page/{i}" for i, p in enumerate(app["pages"]) if p["role"] == "admin" and p["template"] == "incident.html"), None)
    ok("the app gives the page to an administrator, and to nobody else", path and {p["role"] for p in app["pages"] if p["template"] == "incident.html"} == {"admin"})
    if path:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            blind = await letters(await browser.new_page())
            ok(LETTERS, not blind, blind)
            for width in ROWS:
                print(f"== {width} px")
                try:
                    await one(browser, server(pages, app["answers"]), path, width)
                except Exception as e:  # noqa: BLE001 - a width that breaks off is a failure, the others still run
                    ok(f"{width} px: runs to its end", False, repr(e))
            await browser.close()
    print(f"\n{checks - len(fails)}/{checks} browser checks of the incident assessment passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
