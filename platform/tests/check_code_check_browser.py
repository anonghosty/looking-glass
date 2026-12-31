#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Security -> Code check in a real browser: what "Check now" shows. The card's own script (static/js/code-integrity.js)
asks the code check's own routes (code_integrity.py), served by a small local server on 127.0.0.1 (a free port, ended
with this test) over a throwaway folder of made-up files. No account, no database, no service; the text is judged, never
a size or a font.

1. A check that finishes: the card gives its time, and the status line says it was done just now.
2. One that ends with an error: the card says so, never "Last checked", also when the page is loaded again; what the last
   whole check found stays listed; the button can be used again, and the next whole check takes the words away.
3. A file whose name is not UTF-8: listed in plain characters; the command the page gives, run by bash as it is shown,
   moves exactly that file. Its text is judged first: anything but that one command over the throwaway folder is red, and
   is not run.
4. An editor's temporary copy of .env: named as such, with what to do and no button; no line of it on the page.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/check_outside_text_browser.py does; without either it is skipped (exit 77), which a release
run (LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python -B tests/check_code_check_browser.py"""
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

from sees_letters import answered

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ODD = os.fsdecode(b"odd\xff.py")               # a name the disk holds that is not UTF-8
PLAIN = "platform/tools/odd\\udcff.py"          # as the page shows it
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title></head><body><main><div id="ciBody"></div></main>
<script src="/static/js/loader.js"></script><script src="/static/js/code-integrity.js"></script></body></html>"""


def serve(base):
    """The platform's Python: the code check's routes over the folder base. Prints its port; then a word a line from this
    test ("break": a check ends with an error, "mend": it no longer does), each answered; ends with this test."""
    sys.path[:0] = [PLAT, os.path.join(PLAT, "deploy")]
    os.environ.update(LG_QUIET="1", PIPELINE_DIR=os.path.join(base, "no-pipeline"))
    from flask import Flask
    from template_names import say_why
    from werkzeug.serving import make_server

    import auth
    import code_integrity
    import password_policy
    import stale_files
    password_policy.check_own_password = lambda *_a: None       # the password has its own rows in check_code_integrity.py
    for d in ("data", "deploy"):
        os.mkdir(os.path.join(base, d))
    for f in ("stale_files.py", "verify_install.py"):
        shutil.copy2(os.path.join(PLAT, "deploy", f), os.path.join(base, "deploy", f))
    shutil.copy2(os.path.join(PLAT, "pipeline_link.py"), os.path.join(base, "pipeline_link.py"))
    stale_files.write_list(base, history=[])
    put(base, "tools/kept.py")
    app = Flask("code-check", static_folder=os.path.join(PLAT, "static"), static_url_path="/static")
    say_why(app)
    app.logger.disabled = True
    logging.getLogger("werkzeug").setLevel(logging.ERROR)       # not a line a request
    app.route("/")(lambda: PAGE)
    code_integrity.install(app, {"base_dir": base, "has_perm": lambda _p: True, "csrf_ok": lambda: True, "fresh": lambda: True,
                                 "audit": auth.Audit(os.path.join(base, "data", "audit.log")), "serving": False,
                                 "people_name": lambda _u: "Ada Admin", "users": 1, "throttle": 1, "client": 1})
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(srv.server_port, flush=True)
    whole = code_integrity.scan

    def broken(_base):
        raise KeyError("made up")
    for word in sys.stdin:
        code_integrity.scan = broken if word.strip() == "break" else whole
        print("done", flush=True)


def put(base, rel):
    p = os.path.join(base, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("x = 1\n")
    return p


if sys.argv[1:2] == ["--serve"]:
    serve(sys.argv[2])
    sys.exit(0)

try:
    from playwright.sync_api import TimeoutError as Late
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_BROWSER_REEXEC=sys.executable)      # the platform's Python: it serves the routes
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the code check's page")
    sys.exit(77)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


class Card:
    """The card as a person sees it: its first line, its status line, its whole text."""

    def __init__(self, pg):
        self.pg = pg
        self.open()

    def open(self):
        answered(self.pg.goto("/"))
        self.pg.wait_for_selector("#ciBody .pp-state", timeout=20000)

    def text(self, where="#ciBody"):
        return self.pg.inner_text(where)

    def until(self, words, arg=None):
        """Waits for the page to reach a state; what it did reach is what the row then judges."""
        try:
            self.pg.wait_for_function(words, arg=arg, timeout=10000)
        except Late:
            pass

    def check_now(self):
        """Presses "Check now"; back when the status line has its answer."""
        self.pg.click("#ciBody button[data-fk='*now*']")
        self.until("() => !/^(Checking|$)/.test(document.querySelector('#ciBody .ci-msg').textContent)")
        return self.text("#ciBody .pp-state"), self.text("#ciBody .ci-msg")


def the_command(text, base):
    """Is the text one line of plain ASCII, deploy/verify_install.py --quarantine over the folder base, and one name after it?"""
    start = f"python3 {base}/deploy/verify_install.py --folder {base} --part platform --quarantine "
    return text.isascii() and text.startswith(start) and bool(re.fullmatch(r"\$'(?:[^'\\\n]|\\[0-7]{3})+'", text[len(start):]))


def rows(card, tell, base):
    print("1. A check that finishes")
    line, said = card.check_now()
    ok("the card gives its time and what it found", re.match(r"Last checked \d{4}-\d\d-\d\d \d\d:\d\d UTC: 1 code file is not", line), line)
    ok("...the status line says it was done just now", said.startswith("Checked just now."), said)

    print("2. A check that ends with an error")
    tell("break")
    line, said = card.check_now()
    ok("the card says that it was not checked, never \"Last checked\"", line == "Not checked: the last check could not finish."
       and "Last checked" not in card.text(), line)
    ok("...and why, with the time of the last whole check", re.search(r"could not finish \(KeyError\); the last whole check was at \d{4}-", card.text()), card.text())
    ok("...the status line says it too, not \"Checked just now\"", "could not finish" in said and "just now" not in said, said)
    ok("...what the last whole check found stays listed", card.pg.locator("#ciBody td", has_text="platform/tools/kept.py").count() == 1, card.text())
    ok("...the button can be used again", card.pg.is_enabled("#ciBody button[data-fk='*now*']"))
    card.open()
    ok("...the page loaded again says the same", card.text("#ciBody .pp-state") == "Not checked: the last check could not finish.", card.text("#ciBody .pp-state"))
    tell("mend")
    line, said = card.check_now()
    ok("the next whole check takes the words away", line.startswith("Last checked") and "could not" not in card.text() and said.startswith("Checked just now."), (line, said))

    print("3. A file whose name is not UTF-8")
    odd, kept = put(base, f"tools/{ODD}"), os.path.join(base, "tools", "kept.py")
    line, said = card.check_now()
    row = card.pg.locator("#ciBody tr", has_text=PLAIN)
    moves = "...the command the page gives, run by bash as it is shown, moves exactly that file"
    ok("it is listed, its name in plain characters", row.count() == 1 and "2 code files" in line, (line, said))
    if row.count() != 1:
        ok(moves, False, "there is no such row")
        return
    row.locator("button[data-fv='quarantine']").click()
    card.pg.fill(".wk-pw input", "made-up")
    card.pg.click(".wk-pw button[type=submit]")
    card.until("(name) => [...document.querySelectorAll('#ciBody tr')].some((r) => r.textContent.includes(name) && r.querySelector('.ci-cmd pre'))", PLAIN)
    pasted = row.locator(".ci-cmd pre")
    pasted = pasted.inner_text() if pasted.count() else ""
    if not the_command(pasted, base):
        ok(moves, False, f"not the tool's one command over the throwaway folder, so not run: {pasted!r}")
        return
    ran = subprocess.run(["bash", "-c", pasted], capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL)
    ok(moves, ran.returncode == 0 and not os.path.exists(odd) and os.path.exists(kept), (pasted, ran.returncode, ran.stdout[-200:], ran.stderr[-200:]))


def env_copy_rows(card, base):
    print("4. An editor's temporary copy of .env")
    path = os.path.join(base, ".env.swp")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("a made-up line of the file\n")
    card.check_now()
    row = card.pg.locator("#ciBody tr", has_text="platform/.env.swp")
    text = row.inner_text() if row.count() == 1 else ""
    ok("it is listed as what it is, with what to do", "an editor's temporary copy of .env, it can hold passwords" in text and "Close the editor. If none is open, delete the file." in text, text)
    ok("...with no button", row.count() == 1 and row.locator("button").count() == 0, text)
    ok("...and no line of it on the page", bool(text) and "made-up line" not in card.pg.content())
    os.remove(path)


def main():
    top = tempfile.mkdtemp(prefix="lg-codepage-")
    base = os.path.join(top, "platform")
    for r in ("app.py", "tools/helper.py"):
        put(base, r)
    platform_python = os.environ.get("LG_BROWSER_REEXEC") or sys.executable
    srv = subprocess.Popen([platform_python, "-B", os.path.abspath(__file__), "--serve", base], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def tell(word):
        print(word, file=srv.stdin, flush=True)
        srv.stdout.readline()
    try:
        port = int(srv.stdout.readline())
        with sync_playwright() as p:
            b = p.chromium.launch()
            card = Card(b.new_page(base_url=f"http://127.0.0.1:{port}"))
            rows(card, tell, base)
            env_copy_rows(card, base)
            b.close()
    finally:
        srv.stdin.close()
        srv.wait(timeout=20)
        shutil.rmtree(os.fsencode(top), ignore_errors=True)
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
