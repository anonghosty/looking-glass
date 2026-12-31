#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A click made by a script, in a real browser, on a made-up page (static/js/hand-click.js, loader.js; the user,
2026-12-25): no account, no data. This folder's loader.js and what it loads are served by a small local server on
127.0.0.1 (a free port, stopped at the end), which answers every request with the X-LG-Scripted word it got.
- a script's click on a page nobody used: the request it starts carries the word, by address and by Request object, and
  keeps its own headers; so does one started within 10 seconds, not one after 11;
- a real click, Enter and Space on the button: no word; a real click takes a script's mark off, a real key too;
- a script's click right after a real one (as our own pages do) is not marked, nor the click that saves a download;
- the server's refusal is on the page in its own words, for a download and for an action;
- an action that asks for a code every time (lg-stepup.js): after the code the same request goes once more, with its
  one-time grant; the next one asks again; cancelled, it is not sent again;
- nothing is sent to another address, nothing is kept in the browser's storage; a browser without userActivation is
  never marked; no script error.
Not tried: screen readers, voice control and other tools that press a button for a person.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv); without either it is skipped (exit 77), which a release run (LG_NO_SKIP=1) counts as a failure.
Run: .venv/bin/python -B tests/check_hand_click_browser.py"""
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the scripted clicks' browser check")
    sys.exit(77)

with open(os.path.join(PLAT, "stepup.py"), encoding="utf-8") as src:
    WORDS = re.search(r'"(This was not started by a person\.[^"]*)"', src.read()).group(1)      # the server's own
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


# The page does its own steps (?do=...) and the server writes down what arrives: a test tool that runs a line of script in
# the page counts as the person using it (userActivation), so nothing here asks the page anything after it is open.
PAGE = b"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="csrf-token" content="made-up">
<title>Made up</title><style>#go, #other { position: fixed; left: 20px; top: 20px; width: 160px; height: 60px; }</style></head><body>
<button id="other" type="button" style="top:200px">Other</button><button id="go" type="button">Export</button>
<script src="/static/js/loader.js"></script><script>
const q = new URLSearchParams(location.search), go = document.getElementById("go"), other = document.getElementById("other");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const url = (name) => `/api/made-up/${name}?kept=${localStorage.length + sessionStorage.length + document.cookie.length}`;
const ask = (name) => fetch(url(name), { headers: { "X-Mine": "kept" } });
const STEPS = { press: () => go.click(), mark: () => other.click(), ask: () => ask("ask"), ready: () => ask("ready"), wait: () => sleep(11000),
  request: () => fetch(new Request(url("request"), { headers: { "X-Mine": "kept" } })), focus: () => go.focus(),
  words: async () => {
    const d = await LGLoader.download(url("refused")), e = new Error(d.data?.error || "");
    await fetch(`/api/made-up/said?${new URLSearchParams({ file: d.message, action: LGLoader.errorText(e, true) })}`);
  },
  blob: () => LGLoader.saveBlob(new Blob(["made up"]), "made-up.txt"), far: () => fetch(`${q.get("far")}/api/made-up/far`),
  save: async () => {
    const r = await fetch("/api/made-up/save", { method: "POST", headers: { "Content-Type": "application/json", "X-Mine": "kept" }, body: '{"on":true}' });
    await fetch(`/api/made-up/saved-${r.status}`);
  } };
let again = q.get("again");
go.addEventListener("click", async () => { await ask("export"); if (again) { again = ""; go.click(); } });
if (q.get("key")) addEventListener("keydown", () => ask("key"));
addEventListener("load", async () => {
  while (!window.LGHand || !window.LGStepUp) await sleep(20);
  for (const s of q.get("do").split(",")) await STEPS[s]();
});
</script></body></html>"""
FILES = {"/" + os.path.relpath(os.path.join(folder, name), PLAT): os.path.join(folder, name)      # what the server gives out, by address: these files, no others
         for folder, _, names in os.walk(os.path.join(PLAT, "static")) for name in names}
GOT = []                                           # (what the page asked for, the word, its own header, what storage holds)
SENT = []                                          # what the page posted: (address, its grant, its own header, body)


class Pages(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        u, _, query = self.path.partition("?")
        body, kind, code = None, "text/html", 200
        if u in FILES:
            with open(FILES[u], "rb") as fh:
                body = fh.read()
            kind = "text/css" if u.endswith(".css") else "application/javascript"
        elif u.startswith("/api/made-up/"):
            GOT.append((u.rsplit("/", 1)[1], self.headers.get("X-LG-Scripted"), self.headers.get("X-Mine"), query))
            body, kind = b"{}", "application/json"
            if u.endswith("/refused"):
                body, code = json.dumps({"error": WORDS, "scripted": True}).encode(), 403
        elif u == "/":
            body = PAGE
        self.send_response(code if body is not None else 404)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body or b"")

    def do_POST(self):  # noqa: N802
        """An action that asks every time, and the place that takes the code: each right code gives a grant of its own."""
        said, grant = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(), self.headers.get("X-LG-Stepup")
        codes = sum(1 for s in SENT if s[0] == "/api/stepup/code")
        SENT.append((self.path, grant, self.headers.get("X-Mine"), said))
        code, out = 200, {"ok": True}
        if self.path == "/api/stepup/code":
            out["grant"] = f"grant-{codes + 1}"
        elif grant != f"grant-{codes}":
            code, out = 403, {"error": "Confirm it is you.", "stepup": "code", "every_time": True, "action": "change a made-up setting"}
        body = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def came(n, seconds=20):
    """The first n requests of this page, waited for here and not in the page."""
    end = time.monotonic() + seconds
    while len(GOT) < n and time.monotonic() < end:
        time.sleep(0.05)
    return [(name, word) for name, word, _, _ in GOT[:n]]


def run(p, origin, elsewhere):
    b = p.chromium.launch()
    ctx, errs = b.new_context(), []

    def page(steps, more="", where=None):
        """A page nobody has used yet, doing these steps."""
        GOT.clear()
        pg = (where or ctx).new_page()
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(f"{origin}/?do={steps}{more}", wait_until="commit")
        return pg

    def done(pg):
        pg.close()
        time.sleep(0.05)

    pg = page("press,ask,request,wait,ask")
    got = came(4)
    ok("a script's click: the request it starts says so", got[:1] == [("export", "1")], got)
    ok("...so does the next one, by address and by Request object", sorted(got[1:3]) == [("ask", "1"), ("request", "1")], got)
    ok("...each keeps its own headers", [g[2] for g in GOT[:3]] == ["kept"] * 3, GOT)
    ok("...one 11 seconds later says nothing", len(GOT) == 4 and GOT[3][:3] == ("ask", None, "kept"), GOT)
    ok("...nothing is kept in the browser's storage", {g[3] for g in GOT} == {"kept=0"}, GOT)
    done(pg)

    pg = page("mark,ready", "&key=1")
    came(1)
    pg.keyboard.press("Shift")
    ok("a real key takes a script's mark off", came(2) == [("ready", "1"), ("key", None)], GOT)
    done(pg)

    pg = page("mark,ready", "&again=1")
    came(1)
    pg.mouse.click(60, 50)
    got = came(3)
    ok("a real click takes a script's mark off", got[:2] == [("ready", "1"), ("export", None)], got)
    ok("a script's click right after a real one, as our own pages do: says nothing", got[2:] == [("export", None)], got)
    done(pg)

    for key in ("Enter", "Space"):
        pg = page("focus,ready")
        came(1)
        pg.keyboard.press(key)
        ok(f"{key} on the button: says nothing", came(2) == [("ready", None), ("export", None)], GOT)
        done(pg)

    pg = page("mark,words")
    came(2)
    said = parse_qs(GOT[-1][3])
    ok("a refusal is worded by the server, for a download and for an action",
       said == {"file": [f"The download did not finish: {WORDS}"], "action": [WORDS]}, said)
    done(pg)

    pg = page("blob,ask")
    ok("the click that saves a finished download is not marked", came(1) == [("ask", None)], GOT)
    done(pg)

    pg = page("mark,far,ask", f"&far={elsewhere}")         # a second server: another port is another address to the browser
    ok("a request to another address never carries the word", came(2) == [("far", None), ("ask", "1")], GOT)
    done(pg)

    pg = page("save,save,save")
    for made_up in ("111111", "222222"):
        pg.locator("dialog.lg-stepup[open] input").fill(made_up)
        pg.locator("dialog.lg-stepup[open] input").press("Enter")
        pg.wait_for_function("(v) => document.querySelector('dialog.lg-stepup[open] input')?.value !== v", arg=made_up)
    says = pg.locator("dialog.lg-stepup[open] .lg-stepup-text").inner_text()
    pg.locator("dialog.lg-stepup[open] button", has_text="Cancel").click()
    got = came(3)
    save = ("/api/made-up/save", "kept", '{"on":true}')
    asked = [s for s in SENT if s[0] == save[0]]
    ok("after the code the same request goes once more, with its one-time grant", [s[1] for s in asked[:2]] == [None, "grant-1"], asked)
    ok("...the next one asks again and takes a grant of its own", [s[1] for s in asked[2:4]] == [None, "grant-2"], asked)
    ok("...each time with its own header and body", {(s[0], s[2], s[3]) for s in asked} == {save}, asked)
    ok("...the code goes with the request it is for", [json.loads(s[3]) for s in SENT if s[0] == "/api/stepup/code"]
       == [{"code": c, "method": "POST", "path": save[0]} for c in ("111111", "222222")], SENT)
    ok("cancelled: not sent again, the refusal stands", len(asked) == 5 and asked[4][1] is None
       and [g[0] for g in got] == ["saved-200", "saved-200", "saved-403"], (asked, got))
    ok("the window names the action and says that it asks every time", "change a made-up setting" in says and "asks every time" in says, says)
    done(pg)

    old = b.new_context()
    old.add_init_script("Object.defineProperty(Navigator.prototype, 'userActivation', { get: () => undefined })")
    pg = page("press,ask", where=old)
    ok("a browser without userActivation: no judgement, nothing is said", sorted(came(2)) == [("ask", None), ("export", None)], GOT)
    done(pg)
    ok("no script error", not errs, errs)
    b.close()


servers = [ThreadingHTTPServer(("127.0.0.1", 0), Pages) for _ in range(2)]
for srv in servers:
    threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    with sync_playwright() as p:
        run(p, *(f"http://127.0.0.1:{srv.server_address[1]}" for srv in servers))
finally:
    for srv in servers:
        srv.shutdown()
print(f"\n{checks - len(fails)} of {checks} scripted click checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
