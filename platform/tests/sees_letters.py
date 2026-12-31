# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Asked by every browser test that reads the size of something drawn (check_suite_split.py finds them): can this browser
draw the app's two fonts? On a machine without any font of its own it cannot: a word that waits for its font has no
stand-in, Chromium gives the font up, every word is 0 px wide, and nothing is then too wide, cut or on two lines.
Not a check itself. It closes the page it was given. blind = letters(browser.new_page()); ok(LETTERS, not blind, blind); with an async page, await it.
And for every browser test: browser_tools, the start with a Python that has a browser; answered, a page that opened; Kept and Loose, for
one that leaves requests of a page without an answer."""
import base64
import gc
import glob
import inspect
import logging
import os
import sys

SAID = "x-check-said"      # the header in which a test's own server says why it answered 500 (template_names.py)
LETTERS = "the browser draws the app's two fonts (a word of each is wider than nothing)"
FONTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "fonts")
# the word stands on the page before its font is there, as on the app's pages: a font loaded first is drawn on any machine
DRAW = """async (files) => { const wrong = []; for (const [name, data] of files) { const face = document.createElement("style"), word = document.createElement("span");
    face.textContent = `@font-face { font-family: "${name}"; src: url("data:font/woff2;base64,${data}") }`; word.style.cssText = `position: absolute; font: 16px "${name}"`; word.textContent = "Administrator";
    document.head.append(face); document.body.append(word); word.getBoundingClientRect(); let said = "loaded"; try { await document.fonts.load(`16px "${name}"`); } catch (e) { said = String(e); }
    const wide = word.getBoundingClientRect().width; if (said !== "loaded" || !(wide > 0)) wrong.push(`${name}: ${said}, a word is ${wide} px wide`); face.remove(); word.remove(); } return wrong; }"""


def letters(page):
    """What is wrong with each of the two fonts on this page: [] when both are drawn."""
    files = []
    for name in ("ui.woff2", "mono.woff2"):
        with open(os.path.join(FONTS, name), "rb") as fh:
            files.append([name, base64.b64encode(fh.read()).decode()])
    said = page.evaluate(DRAW, files)
    if inspect.isawaitable(said):
        async def closed():
            try:
                return await said
            finally:
                await page.close()
        return closed()
    page.close()
    return said


def answered(r):
    """What page.goto() brought. A server that answered 500 is said at once in its own words, not after the wait for what its page never draws."""
    if r is not None and r.status >= 500:
        raise RuntimeError(f"{r.url} answered {r.status}: {r.headers.get(SAID, 'the server said no more')}")
    return r


class Kept(list):
    """The requests a check leaves without an answer on purpose: ctx.route(what, kept.hold). kept.close(ctx) ends these, and only these, before
    the page closes: a page that closes over an open request makes Playwright print a traceback that looks like a fault."""
    over = False

    def hold(self, route):
        if self.over:
            route.abort()
        else:
            self.append(route)

    def close(self, ctx):
        self.over = True
        while self:
            self.pop().abort()
        ctx.close()


NOT_LOOSE = "nothing broke off beside the rows: Playwright printed no traceback of its own"


class Loose(logging.Handler):
    """What breaks off inside Playwright is only printed, by asyncio's own logger: printed here too, and kept for the row
    ok(NOT_LOOSE, not loose.all(), loose.said), asked after the browser has ended."""

    def __init__(self):
        super().__init__()
        self.said = []
        logging.getLogger("asyncio").addHandler(self)

    def emit(self, record):
        self.said.append(f"{record.getMessage()[:160]} {record.exc_info[1]!r}" if record.exc_info else record.getMessage()[:200])
        print(self.format(record), file=sys.stderr, flush=True)

    def all(self):
        gc.collect()      # a task left behind is said when it is cleared away
        return self.said


def browser_tools(script, **env):
    """Called where this Python has no Playwright: the script starts again with the test tools' Python (~/lg-shots/venv:
    Playwright and Chromium, for tests only), with the system libraries Chromium needs when they were unpacked beside it
    (~/lg-shots/libs). It returns, and the script says SKIPPED, when there are no such tools or it is that second start.
    env: more for the second start (check_isolated_python.py holds the -B: the #! line is not read then)."""
    tools = os.path.expanduser("~/lg-shots")
    shots = os.path.join(tools, "venv", "bin", "python")
    if os.environ.get("LG_BROWSER_REEXEC") or not os.path.exists(shots):
        return
    again = {**os.environ, "LG_BROWSER_REEXEC": "1", **env}
    libs = glob.glob(os.path.join(tools, "libs", "usr", "lib", "*-linux-gnu"))
    if libs:
        again["LD_LIBRARY_PATH"] = os.pathsep.join(libs + [p for p in [os.environ.get("LD_LIBRARY_PATH", "")] if p])
    os.execve(shots, [shots, "-B", os.path.abspath(script)] + sys.argv[1:], again)
