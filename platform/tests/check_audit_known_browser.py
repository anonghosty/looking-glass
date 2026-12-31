#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal → Integrity and evidence, the damaged lines of the audit log (audit-known.js), in a real browser at 1280 and 375 px. The
page is the app's own (page_render.py: made-up accounts, no database), its answers are made up; nothing leaves the machine.
An administrator: the question with its three points; Cancel sends nothing; the fresh check; each refusal in the server's words beside the
button; recorded, with the name and the date, with and without a checkpoint. After every press the page has not moved, the keyboard is on
the line that was pressed, the other lines are the same ones and the log was not verified again. Copy copies the whole SHA-256. On both
widths nothing is wider than the page, and the label SHA-256 stands beside its value. The auditor: the same lines, no button to record.
A name with page code in it stays text. After a reload a recorded line says the same day and time as after the press, and from when it counts
as long as no signed checkpoint is newer. Needs Playwright with Chromium; without it skipped (exit 77), which a release run counts as a failure.
Run: .venv/bin/python -B tests/check_audit_known_browser.py"""
import ast
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the browser check of the damaged lines")
    sys.exit(77)
from check_narrow_pages_browser import ORIGIN, STAND_IN, app_pages, server  # noqa: E402
from check_popups_browser import READY  # noqa: E402
from sees_letters import LETTERS, answered, letters  # noqa: E402

EVIL = "<img src=x onerror=window.__hit=1> & Co"
WANTED = "To record a damaged line of the audit log as known, confirm with a code from your authenticator app."
SIZES = {1280: {"viewport": {"width": 1280, "height": 800}}, 375: {"viewport": {"width": 375, "height": 740}, "is_mobile": True, "has_touch": True}}
LINES = [{"entry": 4 + 5 * i, "sha256": f"{i:02x}" * 32, "found": f"2026-11-{i + 1:02d} 03:12 UTC", "known": {"at": "2026-12-01 08:05 UTC", "by": EVIL, "entry": 200} if i == 2 else None} for i in range(23)]
REFUSED = ((409, "That is not a damaged line of the log as it is now. Verify the log again."), (503, "It could not be written to the audit log. Nothing was recorded."),
           (403, "Made up: this sign-in is too old. Sign in again."))
COPIED = "Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (t) => { window.lgCopied = t; } } });"
LINE = "[...document.querySelectorAll('.au-dam-line')]"
NOW = "(i) => { const li = " + LINE + "[i]; return { y: Math.round(scrollY), text: li.textContent, inside: li.contains(document.activeElement), on: document.activeElement.className, button: Boolean(li.querySelector('.lg-btn')), same: " + LINE + ".every((x, k) => x === window.lgLines[k]) }; }"
LABEL = """() => [...document.querySelectorAll('.au-dam-line')].map((li) => { const mid = (e) => { const b = e.getBoundingClientRect(); return b.top + b.height / 2; };
  return Math.abs(mid([...li.querySelectorAll('dt')].at(-1)) - mid(li.querySelector('.au-dam-sum span'))); }).reduce((a, b) => Math.max(a, b), 0)"""
# the logo over the page is gone: by its class, as in the first frame of its rise it is still see-through, and READY takes it for gone
UNCOVERED = "() => !document.querySelector('#lgTransition')?.classList.contains('on')"
# the button of a line, in the middle of the screen: where to press it, or what lies over it
SPOT = "(i) => { const b = " + LINE + "[i].querySelector('.lg-btn'); b.scrollIntoView({ block: 'center', behavior: 'instant' }); const r = b.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2, top = document.elementFromPoint(x, y); return { x, y, over: b.contains(top) ? '' : `${top?.tagName}#${top?.id}.${top?.className}` }; }"
MOMENT, LATER = 1798553459.9, " It counts from the next daily checkpoint."      # the last moment of 14:10: neither side may round it up
HAS = """() => [...[["LGCopy", "copy"], ["LGCopy", "tell"], ["LGConfirmList", "ask"], ["LGLoader", "ask"], ["LGLoader", "errorText"]].filter(([o, f]) => typeof window[o]?.[f] !== "function").map((x) => x.join(".")),
  ...(document.body.dataset.perms || "no data-perms").split(",").filter((x) => ["no data-perms", "audit", "settings"].includes(x)).sort()]"""
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


def server_time(t):
    """The words audit_portal.py has for a moment: its own _when(), taken out of the file, as the module needs the platform's Python."""
    with open(os.path.join(os.path.dirname(HERE), "audit_portal.py"), encoding="utf-8") as fh:
        own = [n for n in ast.parse(fh.read()).body if isinstance(n, ast.FunctionDef) and n.name == "_when"]
    names = {"datetime": datetime, "timezone": timezone}
    exec(compile(ast.Module(own, []), "audit_portal.py", "exec"), names)
    return names["_when"](t)


def answers(give, lines, plan, seen):
    """The narrow pages' server with this page's own answers. plan: what the route says next, (status, answer); seen: what was asked."""
    async def more(route):
        path, asked = urlsplit(route.request.url).path, route.request
        if path == "/api/audit/verify":
            seen["verified"] += 1
            status, body = 200, {"ok": False, "told": "NOT verified. Made up.", "entries": 210, "chained": 210, "archives": 0, "head": "ab" * 32, "damaged_lines": lines, "signing": {"latest": {"entry": 205, "made": "2026-12-28 02:00 UTC"}, "latest_signed": True, **seen.get("signing", {})}}
        elif path == "/api/admin/audit/known":
            if asked.headers.get("x-lg-stepup") == "made-up-grant":
                seen["sent"].append(json.loads(asked.post_data))
                status, body = plan.pop(0)
            else:
                status, body = 403, {"error": "Confirm it first.", "stepup": "code", "action": "record a damaged line of the audit log as known", "every_time": True, "confirm": "/api/made-up"}
        elif path == "/api/made-up/code":
            status, body = 200, {"ok": True, "grant": "made-up-grant"}
        elif path == "/api/copy/record":
            seen["copied"].append(json.loads(asked.post_data)["text"])
            status, body = 200, {"ok": True}
        else:
            return await give(route)
        await route.fulfill(status=status, content_type="application/json", body=json.dumps(body))
    return more


async def opened(browser, give, address, how):
    ctx = await browser.new_context(**how)
    await ctx.route("**/*", give)
    await ctx.add_init_script(STAND_IN + "\n" + COPIED)
    pg, errors = await ctx.new_page(), []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    answered(await pg.goto(address, wait_until="load"))
    await verified(pg)
    return ctx, pg, errors


async def verified(pg):
    """From a page just loaded to its damaged lines."""
    await pg.wait_for_function(READY, timeout=15000)
    await pg.click("[data-tab=evidence]")
    await pg.click("#vfRun")
    await pg.wait_for_selector(".au-dam-line", timeout=8000)
    await pg.wait_for_function(UNCOVERED, timeout=15000)
    await pg.evaluate("() => { window.lgLines = " + LINE + "; }")


async def press(pg, i, code=True):
    """Presses "Record as known" of a line and goes on to the server's answer: (what the question says, what the page is like then)."""
    spot = await pg.evaluate(SPOT, i)
    if spot["over"]:
        raise RuntimeError(f"over the button lies {spot['over']}")
    before = await pg.evaluate(NOW, i)
    await pg.mouse.click(spot["x"], spot["y"])      # not locator.click(): that one scrolls the page itself when something is in its way
    await pg.wait_for_selector("dialog.cl-top[open]", timeout=8000)
    asked = await pg.evaluate("() => { const d = document.querySelector('dialog.cl-top[open]'); return [d.querySelector('h2').textContent, [...d.querySelectorAll('.cl-points li')].map((x) => x.textContent)]; }")
    await pg.click(f"dialog.cl-top[open] .cl-foot .lg-btn{'.primary' if code else '.ghost'}")
    if code:
        await pg.wait_for_selector("dialog.lg-stepup[open]", timeout=8000)
        asked.append(await pg.inner_text(".lg-stepup-text"))
        await pg.fill(".lg-stepup-code", "123456")
        await pg.keyboard.press("Enter")
    await pg.wait_for_function("(i) => !document.querySelector('dialog[open]') && !" + LINE + "[i].querySelector('[aria-busy]')", arg=i, timeout=8000)
    await pg.wait_for_timeout(400)      # the windows have faded and dialog-focus.js has given the keyboard back
    after = await pg.evaluate(NOW, i)
    return asked, dict(after, moved=abs(after["y"] - before["y"]))


def stays(now, on):
    """The page has not moved, the keyboard is on that part of the pressed line, and every line is the one it was."""
    return now["moved"] <= 1 and now["inside"] and on in now["on"].split() and now["same"]


async def administrator(browser, give, address, width):
    lines, seen = LINES[:6], {"verified": 0, "sent": [], "copied": []}
    done = {"ok": True, "at": MOMENT, "by": EVIL}
    plan = [*((status, {"error": words}) for status, words in REFUSED), (200, {**done, "checkpoint": None}), (200, {**done, "checkpoint": {"entry": 211, "signed": True}})]
    ctx, pg, errors = await opened(browser, answers(give, lines, plan, seen), address, SIZES[width])
    try:
        ok(f"{width} px: the page the app gives has the scripts the lines need, and the permissions on its body", await pg.evaluate(HAS) == ["audit", "settings"], await pg.evaluate(HAS))
        ok(f"{width} px: the page is no wider than the screen, and the label SHA-256 stands beside its value", await pg.evaluate("() => document.scrollingElement.scrollWidth <= innerWidth") and await pg.evaluate(LABEL) <= 4,
           (await pg.evaluate("() => [document.scrollingElement.scrollWidth, innerWidth]"), await pg.evaluate(LABEL)))
        asked, now = await press(pg, 3, code=False)
        ok(f"{width} px: the question has its three points; Cancel sends nothing and leaves the keyboard on the button", asked[0] == "Record this line as known?" and len(asked[1]) == 3 and not seen["sent"]
           and now["button"] and stays(now, "lg-btn"), (asked, now))
        for status, words in REFUSED:
            asked, now = await press(pg, 3)
            ok(f"{width} px: refused with {status}: the server's words on that line, once; the button stays, the page and the keyboard too", now["text"].count(words) == 1 and now["button"] and stays(now, "lg-btn")
               and not await pg.is_visible("#banner"), now)
        ok(f"{width} px: ...and the fresh check says what for", WANTED in asked[2], asked)
        _asked, now = await press(pg, 3)
        ok(f"{width} px: recorded without a checkpoint: on which day, by whom, and from when it counts; the button is gone, the keyboard on the words", now["text"].endswith(
            f"Recorded as known on 2026-12-29 14:10 UTC by {EVIL}. It counts from the next daily checkpoint.") and not now["button"] and stays(now, "au-dam-said"), now)
        pressed = await pg.locator(".au-dam-line").nth(3).locator(".au-dam-said").text_content()
        _asked, now = await press(pg, 4)
        ok(f"{width} px: recorded with its checkpoint: no such words", now["text"].endswith(f"by {EVIL}.") and stays(now, "au-dam-said"), now)
        ok(f"{width} px: what was sent is the place and the SHA-256 of the pressed line, and the log was not verified again", seen["sent"] == [{k: lines[i][k] for k in ("entry", "sha256")} for i in (3, 3, 3, 3, 4)] and seen["verified"] == 1, seen)
        await pg.locator(".au-dam-line").nth(1).locator(".pill-btn").click()
        await pg.wait_for_function("() => window.lgCopied", timeout=5000)
        ok(f"{width} px: Copy copies the whole SHA-256, recorded before", await pg.evaluate("() => window.lgCopied") == lines[1]["sha256"] and seen["copied"] == [lines[1]["sha256"]], seen["copied"])
        lines[3], after = dict(lines[3], known={"at": server_time(MOMENT), "by": EVIL, "entry": 210}), {}
        for signed in (False, True):
            seen["signing"] = {"latest": {"entry": 211, "made": "2026-12-29 14:11 UTC"}, "latest_signed": signed}
            answered(await pg.reload(wait_until="load"))
            await verified(pg)
            after[signed] = await pg.locator(".au-dam-line").nth(3).locator(".au-dam-said").text_content()
        ok(f"{width} px: after a reload, the newest checkpoint not signed: it counts from the next daily one; signed: no such words", after[False].endswith(LATER) and LATER not in after[True], after)
        ok(f"{width} px: the day and time after the press and after the reload read the same", after[False] == pressed and after[True] == pressed.removesuffix(LATER), (pressed, after))
        # it moves when the keyboard comes back from the window, not at the press: moved between down and up, the mouse would press nothing
        await pg.evaluate("() => { let asked = false; window.addEventListener('focusin', (e) => { if (e.target.closest('dialog')) asked = true; else if (asked) window.scrollBy({ top: 40, behavior: 'instant' }); }); }")
        _asked, now = await press(pg, 0, code=False)
        ok(f"{width} px: planted: a page that moves with the keyboard is found, all else as after a Cancel", now["moved"] >= 40 and not stays(now, "lg-btn") and stays(dict(now, moved=0), "lg-btn"), now)
        ok(f"{width} px: a name with page code in it stays text; no script error", not await pg.evaluate("() => window.__hit || document.querySelectorAll('#vfBody img').length") and not errors, errors)
    finally:
        await ctx.close()


async def auditor(browser, give, address, width):
    ctx, pg, errors = await opened(browser, answers(give, LINES, [], {"verified": 0, "sent": [], "copied": []}), address, SIZES[width])
    try:
        ok(f"{width} px, the auditor: the same scripts, without the permission to record", await pg.evaluate(HAS) == ["audit"], await pg.evaluate(HAS))
        got = await pg.evaluate("() => { const l = " + LINE + "; return [l.length, l.filter((x) => x.querySelector('.lg-btn')).length, l.filter((x) => x.querySelector('.pill-btn')).length]; }")
        ok(f"{width} px, the auditor: 20 of 23 lines and 'and 3 more.', each to copy, none to record; no script error", got == [20, 0, 20] and "and 3 more." in await pg.inner_text("#vfBody") and not errors, (got, errors))
        ok(f"{width} px: the page says what is true for every role", await pg.inner_text(".au-read") == "Nothing here changes what the log recorded." and "read only" not in (await pg.inner_text(".brand-sub")).lower())
    finally:
        await ctx.close()


async def main():
    app = await asyncio.to_thread(app_pages, "admin,auditor")
    pages = {f"/page/{p['role']}": p["html"] for p in app["pages"] if p["template"] == "audit.html"}
    ok("the app gives the page to the administrator and to the auditor", sorted(pages) == ["/page/admin", "/page/auditor"], sorted(pages))
    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        blind = await letters(await browser.new_page())
        ok(LETTERS, not blind, blind)
        give = server(pages, app["answers"])
        for role, look in (("admin", administrator), ("auditor", auditor)):
            for width in SIZES:
                try:
                    await look(browser, give, f"{ORIGIN}/page/{role}", width)
                except Exception as e:  # noqa: BLE001 - one that breaks off is a failure, the others still run
                    ok(f"{width} px, {role}: runs to its end", False, repr(e))
        await browser.close()
    print(f"\n{checks - len(fails)}/{checks} browser checks of the damaged lines passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
