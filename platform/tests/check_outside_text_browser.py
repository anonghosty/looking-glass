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
FOUR = ["attribute", "link", "script", "svg"]
RAW = ("<script>lgRun('script')</script><img src=/none onerror=\"lgRun('attribute')\"><svg onload=\"lgRun('svg')\"></svg>"
       "<a id=\"out\" href=\"javascript:lgRun('link')\">a link</a>")
OWN = ("window.hits = []; window.stopped = 0; window.lgRun = (w) => window.hits.push(w);"
       "document.addEventListener('securitypolicyviolation', () => { window.stopped += 1; });")
TEXT = f'outside words {RAW} " onmouseover="lgRun(1)'
CARD = {"found": True, "name": TEXT, "family": "win.examplebot", "description": TEXT, "alt_names": [TEXT], "attribution": [TEXT],
        "url": "javascript:lgRun('link')", "references": ["javascript:lgRun('link')", "https://www.example.org/reference"]}
HEAD = f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title><script nonce="{NONCE}">{OWN}</script></head><body>'
PAGES = {
    "/raw": f"{HEAD}{RAW}</body></html>",
    "/card": (f'{HEAD}<main id="box"></main><script nonce="{NONCE}" src="/mp-cards.js"></script><script nonce="{NONCE}">'
              "fetch('/card.json').then((r) => r.json()).then((x) => { document.getElementById('box').append(window.LGMp.mpCard(x, 'examplebot')); });"
              "</script></body></html>"),
}


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in PAGES:
            body, ctype = PAGES[path].encode(), "text/html; charset=utf-8"
        elif path == "/mp-cards.js":
            with open(os.path.join(PLAT, "static", "js", "mp-cards.js"), "rb") as fh:
                body = fh.read()
            ctype = "application/javascript"
        elif path == "/card.json":
            body, ctype = json.dumps(CARD).encode(), "application/json"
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
            b.close()
    finally:
        srv.shutdown()
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
