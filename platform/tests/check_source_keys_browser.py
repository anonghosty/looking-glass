#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Keys in a real browser, at 1600 and 390 pixels: the tab's own part of the page with its script and styles, and its
window opened from another page, as LG Activity does. The routes are key_box.py's own on a small server on 127.0.0.1, over a
temporary folder; the sources are a stand-in in that server, so nothing is asked of any of them. Every key is made up.

What is judged: six cards and no key; the field for a key is a password field no password manager fills; after a try, refused or
accepted, the page holds no copy (fields, page text, storage, addresses); the focus goes back to the button; nothing is wider than
the screen; what is only on the server is listed. Without Playwright and Chromium: skipped (77).
Run: .venv/bin/python -B tests/check_source_keys_browser.py"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

from sees_letters import LETTERS, answered, letters

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RIGHT, WRONG = "planted-right-0123456789", "planted-wrong-0123456789"


def pane():
    """The tab's part of the real template, shown."""
    with open(os.path.join(PLAT, "templates", "settings.html"), encoding="utf-8") as f:
        part = re.search(r'<section class="st-card kx-pane" id="tabKeys" hidden>.*?</section>', f.read(), re.S)[0]
    return part.replace(" hidden>", ">", 1)


def page(body):
    css = "".join(f'<link rel="stylesheet" href="/static/css/{c}.css">' for c in ("app", "settings", "source-keys"))
    js = "".join(f'<script src="/static/js/{s}.js"></script>' for s in ("loader", "dialog-focus", "confirm-list", "source-keys", "check"))
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="csrf-token" content="check"><title>Check</title>{css}</head><body><main>{body}</main>{js}</body></html>')


def serve(folder):
    sys.path.insert(0, PLAT)
    os.environ.update({"LG_QUIET": "1", "CONNECTOR_KEY_SECRET": "ab" * 32})
    import types

    from flask import Flask, Response, g, request
    from template_names import say_why
    from werkzeug.serving import make_server

    import key_box
    import source_keys
    for k in source_keys.OF_ENV:
        os.environ.pop(k, None)
    os.environ["NVD_API_KEY"] = "planted-of-the-server-0123"
    source_keys.BOX = source_keys.Box(os.path.join(folder, source_keys.FILE))
    source_keys.BOX.save("greynoise", ["planted-saved-too-0123"], "Check Person", 1)
    os.environ["GREYNOISE_API_KEY"] = "planted-of-the-server-0123"

    def stand_in(_method, url, headers=None, body=None, public=False, seconds=None):
        good = RIGHT in json.dumps(headers or {}) or RIGHT in url
        answer = {"data": {"abuseConfidenceScore": 0, "totalReports": 0}} if "abuseipdb" in url else {"code": "TokenValid" if good else "TokenInvalid"}
        return (200 if good or "mapbox" in url else 401), json.dumps(answer).encode(), {}
    key_box.connector_net.request = stand_in
    app = Flask(__name__, static_folder=os.path.join(PLAT, "static"))
    say_why(app)

    @app.before_request
    def person():
        g.user = {"user": "lg-test-check"}

    @app.after_request
    def policy(r):
        r.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.route("/settings")
    def settings():
        return page(pane())

    @app.route("/other")
    def other():
        return page('<h1>External sources</h1><button type="button" class="pill-btn" data-k="key abuseipdb">Add key</button><p id="said"></p>')

    @app.route("/static/js/check.js")
    def script():
        return Response('document.querySelector("main > button")?.addEventListener("click", () => void LGKeys.open("abuseipdb", { place: "External sources", '
                        'done: () => { document.getElementById("said").textContent = "drawn anew"; } }));', mimetype="text/javascript")
    key_box.install(app, {"has_perm": lambda _p: True, "csrf_ok": lambda: request.headers.get("X-CSRF-Token") == "check", "fresh": lambda: True, "old_session": lambda t: t,
                          "audit": types.SimpleNamespace(add=lambda *_a, **_k: None), "people_name": lambda _u: "Check Person", "public_demo": lambda: False, "data_dir": folder, "logger": app.logger})
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("READY " + json.dumps({"port": srv.server_port}), flush=True)
    sys.stdin.read()
    srv.shutdown()


if sys.argv[1:2] == ["--serve"]:
    serve(sys.argv[2])
    sys.exit(0)

PLATFORM_PY = os.environ.get("LG_PLATFORM_PY", sys.executable)
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the browser check of Settings, Keys")
    sys.exit(77)

checks, fails = 0, []
HOLDS = """(planted) => { const all = [document.documentElement.outerHTML, ...[...document.querySelectorAll('input, textarea')].map((i) => i.value), JSON.stringify(localStorage),
  JSON.stringify(sessionStorage), JSON.stringify(history.state), location.href, ...performance.getEntries().map((e) => e.name), ...Object.values(window).filter((v) => typeof v === 'string')].join(' ');
  return planted.filter((p) => all.includes(p)); }"""
WIDER = "() => document.documentElement.scrollWidth - innerWidth"
AT = "() => document.activeElement?.dataset?.k || document.activeElement?.tagName"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if not cond and info != "" else ""), flush=True)


def tried(p, key, words):
    p.locator(".kx-win input[data-secret]").fill(key)
    p.locator(".kx-win .cl-foot .primary").click()
    p.locator(".kx-out", has_text=words).wait_for(timeout=8000)
    return p.evaluate(HOLDS, [RIGHT, WRONG])


def gone(p, what):
    p.locator(what).wait_for(state="detached", timeout=8000)


def one(browser, where, width):
    print(f"{width} pixels")
    ctx = browser.new_context(viewport={"width": width, "height": 900})
    p, wrong = ctx.new_page(), []
    p.on("pageerror", lambda e: wrong.append(str(e)))
    p.on("console", lambda m: wrong.append(m.text) if m.type == "error" and "400" not in m.text else None)
    answered(p.goto(f"{where}/settings#keys"))
    p.locator(".kx-card").first.wait_for(timeout=8000)
    text = p.locator("#tabKeys").inner_text()
    ok("six cards; the one of the settings file says so and offers no Replace", p.locator(".kx-card").count() == 6 and "Saved in the settings file" in text and p.locator('[data-k="key nvd"]').count() == 0, text)
    ok("what is only on the server is listed", all(x in text for x in ("Only on the server", "Database and report mailbox", "The API key of the report pipeline")))
    ok("Mapbox's card says that its token goes to the browsers", "give it to the browser" in p.locator(".kx-card", has_text="Mapbox").inner_text())
    ok("nothing is wider than the screen", p.evaluate(WIDER) <= 0, p.evaluate(WIDER))
    p.locator('[data-k="key malpedia"]').click()
    field = p.locator(".kx-win input[data-secret]")
    field.wait_for(timeout=8000)      # the window opens when the list has been asked for
    ok("the window: one field for the key, its letters drawn as dots, no password field a browser would fill in", field.count() == 1 and p.locator("input[type=password]").count() == 0
       and field.evaluate("(e) => [e.type, e.autocomplete, e.spellcheck, getComputedStyle(e).webkitTextSecurity]") == ["text", "off", False, "disc"], field.evaluate("(e) => e.outerHTML"))
    ok("...it has the focus; Test and save waits for it", field.count() == 1
       and p.evaluate(AT) == "INPUT" and p.locator(".kx-win .cl-foot .primary").is_disabled())
    r = p.locator(".kx-win").bounding_box()
    ok("the window fits the screen", r["x"] >= 0 and r["x"] + r["width"] <= width and r["height"] <= 900, r)
    held = tried(p, WRONG, "did not accept")
    ok("refused: said, and the page holds no copy", held == [] and field.input_value() == "" and "Nothing was saved" in p.locator(".kx-out").inner_text(), held)
    held = tried(p, RIGHT, "Saved, encrypted")
    ok("accepted: said, no field left, and the page holds no copy", held == [] and p.locator(".kx-win input").count() == 0, held)
    p.keyboard.press("Escape")
    gone(p, ".kx-win")
    ok("closed: the focus is back on the card's button, which now says Replace", p.evaluate(AT) == "key malpedia" and "Replace" in p.locator('[data-k="key malpedia"]').inner_text(), p.evaluate(AT))
    card = p.locator(".kx-card", has_text="Malpedia").first.inner_text()
    ok("...the card: saved, by whom, no part of the key", "Saved, encrypted" in card and "Check Person" in card and "planted" not in card, card)
    p.locator('[data-k="key geolite"]').click()
    p.locator(".kx-win").wait_for(timeout=8000)
    ok("MaxMind asks for both, the account as text", p.locator(".kx-win input:not([data-secret])").count() == 1 and p.locator(".kx-win input[data-secret]").count() == 1)
    p.locator(".kx-win input[data-secret]").fill(RIGHT)
    p.locator(".kx-win .cl-foot .ghost").click()
    gone(p, ".kx-win")
    ok("cancelled with a key typed in: no copy, the focus back", p.evaluate(HOLDS, [RIGHT]) == [] and p.evaluate(AT) == "key geolite", p.evaluate(AT))
    p.locator('[data-k="remove malpedia"]').click()
    p.locator(".cl-foot .danger").click()
    gone(p, '[data-k="remove malpedia"]')
    ok("removed: Missing again, the focus on the same card", "Missing" in p.locator(".kx-card", has_text="Malpedia").first.inner_text() and p.evaluate(AT) == "key malpedia", p.evaluate(AT))
    answered(p.goto(f"{where}/other"))
    p.locator("main > button").click()
    p.locator(".kx-win").wait_for(timeout=8000)
    text = p.locator(".kx-win").inner_text()
    ok("from another page: the same window, with its place and what the test costs", "external sources" in text.lower() and "counts as one of the day's 500" in text, text)
    held = tried(p, RIGHT, "Saved, encrypted")
    p.locator(".kx-win .cl-foot button").click()
    gone(p, ".kx-win")
    ok("...saved, that page is told, no copy, the focus back", held == [] and p.locator("#said").inner_text() == "drawn anew" and p.evaluate(AT) == "key abuseipdb", (held, p.evaluate(AT)))
    answered(p.goto(f"{where}/settings#keys"))
    p.locator('[data-k="remove greynoise"]').click()
    p.locator(".cl-foot .danger").wait_for(timeout=8000)
    text = p.locator("dialog[open]").last.inner_text()
    ok("one in .env as well: that one stays in use, and nothing is said of a disabled source", "stays in use" in text and "disabled" not in text, text)
    p.keyboard.press("Escape")
    gone(p, ".cl-foot .danger")
    p.locator('[data-k="remove abuseipdb"]').click()
    p.locator(".cl-foot .danger").wait_for(timeout=8000)
    text = p.locator("dialog[open]").last.inner_text()
    ok("the only key: its source will be disabled, and that is said before", "disabled in LG Activity" in text, text)
    p.locator(".cl-foot .danger").click()
    gone(p, '[data-k="remove abuseipdb"]')
    ok("no error of the page or its policy", not wrong, wrong)
    ctx.close()


folder = tempfile.mkdtemp(prefix="lg-test-keys-page-")
srv = subprocess.Popen([PLATFORM_PY, "-B", os.path.abspath(__file__), "--serve", folder], cwd=PLAT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    line = srv.stdout.readline()
    if not line.startswith("READY "):
        print(f"FAIL the check's server did not start: {line.strip()[:300]}")
        sys.exit(1)
    with sync_playwright() as play:
        chromium = play.chromium.launch()
        blind = letters(chromium.new_page())
        ok(LETTERS, not blind, blind)
        for size in (1600, 390):
            try:
                one(chromium, f"http://127.0.0.1:{json.loads(line[6:])['port']}", size)
            except Exception as e:      # a size that breaks off is a failure, the other one still runs
                ok(f"{size} pixels: runs to its end", False, repr(e))
        chromium.close()
finally:
    try:
        srv.stdin.close()
        srv.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        srv.kill()
    shutil.rmtree(folder, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} browser checks of Settings, Keys passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
