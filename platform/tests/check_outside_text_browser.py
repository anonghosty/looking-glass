#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Outside text in a real browser: what check_outside_text.py cannot show without one. Made-up pages from a small local
server on 127.0.0.1 (a free port, stopped at the end); no account, no data.

1. The page policy (security.CSP as it is in the code) stops a script written into a page: a <script> without the page's
   nonce, an <img onerror>, an <svg onload> and a javascript: link do not run, and the page's own script with the nonce
   does. The same page without the policy runs all four (so the made-up text is a real case).
2. A name card (static/js/mp-cards.js) with such text in every field shows it as text: no element comes of it, nothing
   runs, also without the policy.
3. An advisory's text field (static/js/advisory.js, its form drawn from a made-up answer) keeps its limit: text put in with
   the keyboard stops at 6,000 characters, so drawing its preview takes no longer for a longer text.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/check_phone_fit_browser.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python -B tests/check_outside_text_browser.py"""
import ast
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.sync_api import TimeoutError as Late
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the outside text check")
    sys.exit(77)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


def page_policy():
    """security.CSP, read from the code (the test tools' Python has no Flask to import it with)."""
    with open(os.path.join(PLAT, "security.py"), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    return next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "CSP")


NONCE = "made-up-nonce"
POLICY = page_policy().replace("{nonce}", NONCE)
SCRIPTS = {"/" + f: os.path.join(PLAT, "static", "js", f) for f in ("mp-cards.js", "loader.js", "text-tools.js", "advisory.js")}
FOUR = ["attribute", "link", "script", "svg"]
RAW = ("<script>lgRun('script')</script><img src=/none onerror=\"lgRun('attribute')\"><svg onload=\"lgRun('svg')\"></svg>"
       "<a id=\"out\" href=\"javascript:lgRun('link')\">a link</a>")
OWN = ("window.hits = []; window.stopped = 0; window.lgRun = (w) => window.hits.push(w);"
       "document.addEventListener('securitypolicyviolation', () => { window.stopped += 1; });")
TEXT = f'outside words {RAW} " onmouseover="lgRun(1)'
CARD = {"found": True, "name": TEXT, "family": "win.examplebot", "description": TEXT, "alt_names": [TEXT], "attribution": [TEXT],
        "url": "javascript:lgRun('link')", "references": ["javascript:lgRun('link')", "https://www.example.org/reference"]}
HEAD = f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title><script nonce="{NONCE}">{OWN}</script></head><body>'
# the advisory page as advisory.js needs it: one organisation, so its form opens by itself; nothing in it but the two texts
NETWORK = "Example Telecom"
ANSWERS = {
    "/card.json": CARD,
    "/api/advisory/7": {"finding": {"number": 7, "title": "Made-up finding"}, "organisation": "Example CSIRT", "org_set": True, "can_edit": True,
                        "limits": {"text": 6000, "subject": 200, "recipients": 30}, "networks": [{"network": NETWORK, "devices": 1, "records": 1}]},
    "/api/advisory/7/net": {"devices_total": 0, "advisory": {
        "network": NETWORK, "affected": {"devices": 1, "records": 1, "cves": [], "issues": [], "categories": []}, "data_title": "a made-up report",
        "subject": "", "description": "", "recommended_actions": "", "reports": [], "devices": [], "impact": [], "recipients": [], "history": [],
        "sends": [], "status": "draft"}},
}
PAGES = {
    "/raw": f"{HEAD}{RAW}</body></html>",
    "/card": (f'{HEAD}<main id="box"></main><script nonce="{NONCE}" src="/mp-cards.js"></script><script nonce="{NONCE}">'
              "fetch('/card.json').then((r) => r.json()).then((x) => { document.getElementById('box').append(window.LGMp.mpCard(x, 'examplebot')); });"
              "</script></body></html>"),
    "/advisory": (HEAD.replace("<body>", '<body data-fid="7">') + '<main id="avMain"></main>'
                  + "".join(f'<script nonce="{NONCE}" src="/{s}.js"></script>' for s in ("loader", "text-tools", "advisory")) + "</body></html>"),
}


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in PAGES:
            body, ctype = PAGES[path].encode(), "text/html; charset=utf-8"
        elif path in SCRIPTS:
            with open(SCRIPTS[path], "rb") as fh:
                body = fh.read()
            ctype = "application/javascript"
        elif path in ANSWERS:
            body, ctype = json.dumps(ANSWERS[path]).encode(), "application/json"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if query != "open":
            self.send_header("Content-Security-Policy", POLICY)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def until(pg, words):
    """Waits for the page to reach a state; what it did reach is what the row then judges."""
    try:
        pg.wait_for_function(words, timeout=10000)
    except Late:
        pass


# how long the page takes to draw the preview of what the field holds: the best of nine, in milliseconds
DRAWN = """(ta) => { const took = []; for (let i = 0; i < 9; i += 1) { const t = performance.now(); ta.dispatchEvent(new Event("input")); took.push(performance.now() - t); }
  return Math.min(...took); }"""


def text_field(pg, origin):
    pg.goto(f"{origin}/advisory")
    until(pg, "() => document.querySelector('textarea[data-fk=description]')")
    field = pg.query_selector("textarea[data-fk=description]")
    ok("the advisory's form is drawn, with its Description", field is not None, pg.evaluate("document.body.textContent"))
    if field is None:
        return

    def put(text):
        """The text put in with the keyboard, in place of what was there: (how much of it the field holds, the time its preview takes)."""
        field.fill("")
        field.focus()
        pg.keyboard.insert_text(text)
        return len(field.input_value()), pg.evaluate(DRAWN, field)

    for label, text in (("one word", lambda n: "- " + "a" * n), ("blanks", lambda n: "- " + " " * n + "x\u2028y")):
        (held, once), (longer, four) = put(text(5990)), put(text(24000))
        ok(f"a line of {label}: the field holds {held:,} characters, and 6,000 of one four times as long", held in (5992, 5995) and longer == 6000, (held, longer))
        ok(f"...the longer one's preview takes no longer ({once:.1f} and {four:.1f} ms)", four < 4 * once + 1, (once, four))


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_page()
            print("1. a script written into a page")
            pg.goto(f"{origin}/raw?open")
            pg.click("#out")
            until(pg, "() => window.hits.length >= 4")
            ok("without the policy all four run (the made-up text is a real case)", sorted(pg.evaluate("window.hits")) == FOUR, pg.evaluate("window.hits"))
            pg.goto(f"{origin}/raw")
            pg.click("#out")
            until(pg, "() => window.stopped >= 4")
            ok("with the page policy the browser stops all four", pg.evaluate("window.stopped") >= 4, pg.evaluate("window.stopped"))
            ok("...none of them ran, and the page's own script did", pg.evaluate("window.hits") == [], pg.evaluate("window.hits"))
            print("2. the same text in a name card")
            for query, words in (("", "with the page policy"), ("?open", "also without it")):
                pg.goto(f"{origin}/card{query}")
                until(pg, "() => document.querySelector('#box .mp-card')")
                pg.wait_for_timeout(500)        # a picture that is not there answers after the card is drawn
                got = pg.evaluate("""() => { const c = document.getElementById("box"); return { text: c.textContent,
                  made: c.querySelectorAll("script, img, svg, [onerror], [onload], [onmouseover]").length,
                  links: [...c.querySelectorAll("a")].map((a) => a.href), hits: window.hits, stopped: window.stopped }; }""")
                ok(f"{words}: the text shown whole in its four places", got["text"].count(TEXT) == 4, got["text"])
                ok("...no element came of it, nothing ran and nothing had to be stopped", got["made"] == 0 and got["hits"] == [] and got["stopped"] == 0, got)
                ok("...only the http(s) reference is a link", got["links"] == ["https://www.example.org/reference"], got["links"])
            print("3. an advisory's text field")
            text_field(pg, origin)
            b.close()
    finally:
        srv.shutdown()
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
