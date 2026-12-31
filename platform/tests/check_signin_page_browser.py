#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Which page opens after signing in, in a real browser (page_asked.py, static/js/loader.js and welcome.js), against the platform's own
server and pages: a temporary copy with made-up accounts on 127.0.0.1 (a free port, ended with this test), no database.
a. signed out, a page is asked for: /login, which does not name it; name, password and code typed in; the page opens
b. the session ends on a page with a "#" part: /login; the same person signs in; that page opens, with its "#" part
c. another person signs in in the same tab: the start page
d. signed out, a page that does not exist: the start page, not "not found"
e. an account is made on /register to its last step, the recovery codes. Its e-mail domain is looked up by the platform's own rule; the
   name service's answers are made up here, and nothing is asked outside this computer
f. management opens a review: the Executive view is drawn in its frame, under the headers the platform itself sends (security.py), and the
   console names no policy. The figures are made up (narrow_pages_data.py)
g. the page right after the sign-in when none of its scripts comes, or the Overview does not answer: black, and after 6 s "Still loading" with a link that opens the Overview
Planted: a server that forgets the page (a), one that judges nothing (d), a page that notes nothing (b), one that does not look who it is (c),
an Executive that nobody may frame (f).
A step of the sign-in that does not come is red with what the page says instead.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python (~/lg-shots/venv), as
tests/check_code_check_browser.py does; without either it is skipped (exit 77), which a release run (LG_NO_SKIP=1) counts as a failure.
Run: .venv/bin/python -B tests/check_signin_page_browser.py"""
import json
import os
import re
import subprocess
import sys
from urllib.parse import urlsplit

from narrow_pages_data import DAY, made_up

HERE = os.path.dirname(os.path.abspath(__file__))
PW = "Steady-Harbour-Lantern-63!"
DOMAIN = "made-up-mail-domain.org"                 # the platform refuses the names kept for examples; this one is asked of the stand-in alone

try:
    from playwright.sync_api import Error as Broke
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_BROWSER_REEXEC=sys.executable)      # the platform's Python: it serves the pages
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the check of the page after the sign-in")
    sys.exit(77)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if not cond and info != "" else ""), flush=True)


class NotCome(Exception):
    """A step of the sign-in did not come: what the page says instead."""


SAYS = """() => [document.querySelector(".auth-card")?.innerText, ...[...document.querySelectorAll("input")].filter((i) => i.validationMessage).map((i) => `${i.name}: ${i.validationMessage}`)]"""


class Tab:
    """A new browser with one tab, and every address it opened."""

    def __init__(self, b, origin, tell, still=True, change=()):
        """change: (script, what stands in it, what stands there instead)."""
        self.origin, self.tell, self.opened, self.changed = origin, tell, [], 0
        self.ctx = b.new_context(viewport={"width": 1200, "height": 850}, reduced_motion="reduce" if still else "no-preference")
        self.ctx.route(lambda url: not url.startswith(origin + "/"), lambda route: route.abort())      # nothing outside this computer
        if change:
            script, old, new = change

            def other(route):
                r = route.fetch()
                text = r.text()
                self.changed += text.count(old)
                route.fulfill(response=r, body=text.replace(old, new))
            self.ctx.route(f"**/static/js/{script}*", other)
        self.pg = self.ctx.new_page()
        self.pg.set_default_timeout(30000)
        self.pg.on("request", lambda r: self.opened.append(r.url) if r.is_navigation_request() else None)
        self.sent = []                                 # each form that was sent: where to, and the status of the answer
        self.pg.on("response", lambda r: self.sent.append((urlsplit(r.url).path, r.status)) if r.request.method == "POST" else None)

    def here(self):
        u = urlsplit(self.pg.url)
        return u.path + (f"?{u.query}" if u.query else "") + (f"#{u.fragment}" if u.fragment else "")

    def comes(self, what):
        """Waits for this part of the next step, or for the page's own words that it does not come."""
        try:
            self.pg.locator(f"{what}:visible, .auth-alert.err:visible").first.wait_for()
        except Broke:
            pass                                       # what stands there instead is said below
        if not self.pg.locator(f"{what}:visible").count():
            raise NotCome(f"{what} did not come; sent {self.sent[-3:]}; the page says {self.pg.evaluate(SAYS)}")

    def ask(self, path):
        self.pg.goto(self.origin + path)
        return self.here()

    def signs_in(self, name):
        """By the form and the code; the address that opens in the end, and how the server answered it."""
        pg = self.pg
        pg.click('.auth-view[data-v="choice"] [data-show="signin"]')
        pg.fill("#s-user", name)
        pg.fill("#s-pw", PW)
        pg.click('form[data-v="signin"] button[type="submit"]')
        self.comes("#m-code")
        pg.fill("#m-code", self.tell("code", name))
        pg.click('form[data-v="mfa"] button[type="submit"]')
        pg.wait_for_url(lambda u: urlsplit(u).path not in ("/login", "/welcome"), wait_until="load")
        return self.here(), pg.evaluate("() => performance.getEntriesByType('navigation')[0].responseStatus")

    def session_ends(self, name):
        """The page asks something a moment after the session is over; the address that opens."""
        self.pg.evaluate("() => { setTimeout(() => { fetch('/api/me').catch(() => {}); }, 1500); }")
        self.tell("end", name)
        self.pg.wait_for_url("**/login", wait_until="load")
        return self.here()

    def named(self):
        """The sign-in's own addresses that carry more than they should."""
        return [u for u in self.opened if urlsplit(u).path in ("/login", "/welcome") and urlsplit(u).query]


NOTED = "/audit?x=1#sessions"


def ended(b, origin, tell, first, then, change=()):
    """(the page the session ended on, the sign-in page, what opened) for one person, then another or the same."""
    t = Tab(b, origin, tell, change=change)
    try:
        t.ask("/account")
        t.signs_in(first)
        t.ask(NOTED)
        was = t.here()
        return was, t.session_ends(first), t.signs_in(then), t.named(), t.changed
    finally:
        t.ctx.close()


REVIEW, DRILL = "/review/1", "/api/combo-codes/LG-A-0A0B0C0D"       # the made-up review; the code its first view opens on
ANSWERS = {path: made_up(path, "", None) for path in ("/api/review/1", "/api/mgmt/comms")}
ANSWERS[DRILL] = {"kind": "a", "section": "infections", "day": DAY, "text": "a made-up selection"}
HEADLINE = ANSWERS["/api/mgmt/comms"]["findings"][0]
POLICY = re.compile(r"Content Security Policy|X-Frame-Options|frame-ancestors|refused to", re.I)


def framed(b, origin, tell, name):
    """A review opened by management: (what opened, whether the Executive's figures are in sight in its frame, what the console says of a
    policy, the headers of both pages)."""
    t = Tab(b, origin, tell)
    said, heads = [], {}

    def answer(route):
        body = ANSWERS.get(urlsplit(route.request.url).path)
        if body is None:
            return route.fallback()
        return route.fulfill(content_type="application/json", body=json.dumps(body))
    t.ctx.route("**/api/**", answer)
    t.pg.on("console", lambda m: said.append(m.text) if POLICY.search(m.text) else None)
    t.pg.on("response", lambda r: heads.update({urlsplit(r.url).path: r.headers}) if r.request.is_navigation_request() else None)
    try:
        t.ask(REVIEW)
        opened = t.signs_in(name)
        inside = t.pg.frame_locator("iframe.rv-frame")
        drawn = False
        for _ in range(300):                           # 30 s at most
            drawn = (t.pg.locator("iframe.rv-frame").is_visible() and inside.locator("#mgHeadline", has_text=HEADLINE).is_visible()
                     and inside.locator(".mg-kpi").count() == 6 and not inside.locator("#lgTransition.on").count() and not t.pg.locator("#lgTransition.on").count())
            if drawn or said:
                break
            t.pg.wait_for_timeout(100)
        t.pg.wait_for_timeout(300)                     # a word on the console that comes a moment later
        return opened, drawn, said, heads
    finally:
        t.ctx.close()


def word_of(t):
    """What the page right after the sign-in says when it has stood too long, as far as it is seen."""
    word = t.pg.locator(".lg-slow:visible")
    return word.inner_text() if word.count() else ""


def rows(b, origin, tell, one, two, manager):
    print("a. The page asked for")
    for still in (False, True):
        t = Tab(b, origin, tell, still=still)
        at = t.ask("/findings?x=1")
        got = t.signs_in(one)
        ok(f"{'without' if still else 'with'} motion: /login, then the page asked for", (at, got) == ("/login", ("/findings?x=1", 200)), (at, got))
        ok("…no address of the sign-in named it", not t.named(), t.named())
        t.ctx.close()
    tell("plant", "forgets")
    t = Tab(b, origin, tell)
    t.ask("/findings?x=1")
    got = t.signs_in(one)
    tell("plant", "")
    ok("planted, a server that forgets it: the start page opens, and the row above would say so", got == ("/", 200), got)
    t.ctx.close()

    print("b. The session ended on a page with a \"#\" part")
    was, at, got, named, _n = ended(b, origin, tell, one, one)
    ok("the same person: /login, then that page with its \"#\" part", (was, at, got) == (NOTED, "/login", (NOTED, 200)) and not named, (was, at, got, named))
    was, at, got, named, n = ended(b, origin, tell, one, one, ("loader.js", "keepPlace();", ""))
    ok("planted, a page that notes nothing: the start page opens, and the row above would say so", n > 0 and (was, at, got) == (NOTED, "/login", ("/", 200)), (n, was, at, got))

    print("c. Another person in the same tab")
    was, at, got, named, _n = ended(b, origin, tell, one, two)
    ok("the start page", (was, at, got) == (NOTED, "/login", ("/", 200)) and not named, (was, at, got, named))
    was, at, got, named, n = ended(b, origin, tell, one, two, ("welcome.js", "left[0] !== user", "false"))
    ok("planted, a page that does not look who it is: the first person's page opens, and the row above would say so", n > 0 and got == (NOTED, 200), (n, was, at, got))

    print("d. A page that does not exist")
    t = Tab(b, origin, tell)
    at = t.ask("/no-such-page?x=1")
    got = t.signs_in(one)
    ok("/login, then the start page", (at, got) == ("/login", ("/", 200)) and not t.named(), (at, got, t.named()))
    t.ctx.close()
    tell("plant", "judges nothing")
    t = Tab(b, origin, tell)
    t.ask("/no-such-page?x=1")
    got = t.signs_in(one)
    tell("plant", "")
    ok("planted, a server that judges nothing: \"not found\" opens, and the row above would say so", got == ("/no-such-page?x=1", 404), got)
    t.ctx.close()

    print("e. A new account")
    t = Tab(b, origin, tell)
    pg, name = t.pg, "made.up.person"
    t.ask("/register")
    for field, text in (("#r-name", "Ada Example"), ("#r-org", "Example Organisation"), ("#r-mail", f"ada@{DOMAIN}"), ("#r-user", name), ("#r-pw", PW), ("#r-pw2", PW)):
        pg.fill(field, text)
    pg.click('form[data-v="register"] button[type="submit"]')
    said, codes = "", 0
    try:
        t.comes("#e-code")
        pg.fill("#e-code", tell("code_of", pg.text_content(".auth-key code").strip()))
        pg.click('form.auth-card button[type="submit"]')
        t.comes(".auth-codes li")
        said, codes = pg.inner_text(".auth-card"), pg.locator(".auth-codes li").count()
    except NotCome as e:
        said = str(e)
    sent, state = [status for path, status in t.sent if path == "/register"], tell("status", name)
    ok(f"made to its last step, both forms answered 200 (they were: {sent}): the recovery codes, waiting for approval", sent == [200, 200] and codes == 8
       and "waiting for approval" in said and state == "pending", (codes, state, said))
    looked = tell("looked_up", None)
    ok("…its e-mail domain was looked up, of the stand-in", looked == [[DOMAIN, "MX"]], looked)
    t.ctx.close()

    print("f. The Executive view in a review")
    opened, drawn, said, heads = framed(b, origin, tell, manager)
    ok("management opens a review: the Executive's figures are drawn in its frame, no policy named on the console", opened == (REVIEW, 200) and drawn and not said, (opened, drawn, said))
    both = [(heads.get(path, {}).get("x-frame-options"), heads.get(path, {}).get("content-security-policy", "")) for path in (REVIEW, "/management")]
    (review, may_frame), (executive, framed_by) = both
    ok("…with the platform's own headers: the review may frame this site and is framed by nobody, the Executive is framed by this site",
       (review, executive) == ("DENY", "SAMEORIGIN") and "frame-src 'self'" in may_frame and "frame-ancestors 'none'" in may_frame and "frame-ancestors 'self'" in framed_by, both)
    tell("plant", "framed by nobody")
    opened, drawn, said, _heads = framed(b, origin, tell, manager)
    tell("plant", "")
    ok("planted, an Executive that nobody may frame: its frame stays empty, for that reason, and the row above would say so",
       opened == (REVIEW, 200) and not drawn and bool(said) and all("frame-ancestors" in x or "X-Frame-Options" in x for x in said), (opened, drawn, said))

    print("g. Right after the sign-in, and no script comes")
    t = Tab(b, origin, tell)
    t.ask("/findings?x=1")
    t.signs_in(one)
    t.ctx.route("**/static/js/**", lambda route: route.fulfill(status=401, body=""))
    t.ask("/welcome")
    early = word_of(t)
    t.pg.wait_for_timeout(6500)
    late = (t.here(), word_of(t))
    ok("not at once; after 6 s the page says so, with a link", not early and late == ("/welcome", "Still loading. Go to the Overview"), (early, late))
    t.ctx.unroute("**/static/js/**")
    if late[1]:
        t.pg.locator(".lg-slow a").click()
        t.pg.wait_for_url("**/", wait_until="load")
    ok("…and the link opens the Overview", t.here() == "/", t.here())
    t.ctx.close()
    t = Tab(b, origin, tell, still=False)
    t.ask("/")                                         # a page asked for before the sign-in would be opened instead of the Overview
    t.signs_in(one)
    held, said = [], []
    t.pg.on("console", lambda m: said.append(m.text) if m.text.startswith("slow: ") else None)       # the page says it itself: while the next page is awaited it cannot be asked
    t.ctx.add_init_script("if (location.pathname === '/welcome') setTimeout(() => { const p = document.querySelector('.lg-slow'); console.log(`slow: ${p ? getComputedStyle(p).visibility : 'no words'}`); }, 8000)")
    t.ctx.route(lambda url: url == origin + "/", lambda route: held.append(route))
    t.ask("/welcome")
    t.pg.wait_for_timeout(9000)
    late = (len(held), t.here(), said)
    ok("the scripts are there, and the Overview does not answer: the same words over the black", late == (1, "/welcome", ["slow: visible"]), late)
    if held:
        held[0].continue_()
        t.pg.wait_for_url("**/", wait_until="load")
    ok("…and when its answer comes after all, it opens by itself", t.here() == "/", t.here())
    t.ctx.close()


def main():
    python = os.environ.get("LG_BROWSER_REEXEC") or sys.executable
    srv = subprocess.Popen([python, "-B", os.path.join(HERE, "signin_page_server.py"), PW, DOMAIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def tell(what, value):
        print(json.dumps([what, value]), file=srv.stdin, flush=True)
        return json.loads(srv.stdout.readline())
    try:
        port, *names = json.loads(next(line for line in srv.stdout if line.startswith("[")))
        with sync_playwright() as p:
            b = p.chromium.launch()
            try:
                rows(b, f"http://127.0.0.1:{port}", tell, *names)
            except (Broke, NotCome) as e:
                ok("every way was walked to its end", False, e)
            b.close()
    finally:
        srv.stdin.close()
        srv.wait(timeout=20)
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
