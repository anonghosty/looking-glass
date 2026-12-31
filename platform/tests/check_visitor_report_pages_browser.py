#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The activity report's pages in a real browser, on the made-up attack of visitor_reports_made_up.py: no account, no database, no log,
nothing outside. The real routes of visitor_reports.py answer on 127.0.0.1 (a free port, stopped at the end), under a policy without
inline scripts; the person is chosen per browser context. One report goes its whole way through the pages:
1 the administrator's window on LG Activity: the hosts by country, one tick for a country, the questions, the code
1b the same window opened by each button of LG Activity that opens it, on answers activity.py makes from made-up lines, up to the report
2 the analyst: each technique confirmed or removed, on to management
3 management, and an administrator on management's page: NO address in the whole HTML, in any answer or address, whatever is pressed;
  regions, networks and hosts focus every chart; a comment and an advisor are needed; approved
4 the advisor: the four steps, words that are not saved stay, copied, generated, drafted
5 the Findings page: marked as sent; the search leads to the report by its code
6 everybody else is refused on all three pages
7 the map of the regions: the wheel, a drag, a pinch (phone), the keys and the buttons move it and never the page; closer it names more; a press focuses; no
  town and no address however close
8 phone (390) and desk: nothing wider than the screen; a press never moves the reader; no script error, no policy violation, nobody else asked
9 the finding closed before every report went out: the advisor's page and the Findings page say so and offer nothing to send
Needs Playwright with Chromium (or ~/lg-shots/venv); without it skipped (exit 77), which a release run counts as a failure.
Run from the platform's folder: .venv/bin/python tests/check_visitor_report_pages_browser.py"""
import json
import os
import re
import subprocess
import sys
import time
import traceback
import types
import urllib.parse

from sees_letters import LETTERS, answered, letters

HERE = os.path.dirname(os.path.abspath(__file__))
SERVE = len(sys.argv) > 1 and sys.argv[1] == "--serve"
ORDER = ("", "analyst", "management", "advisor", "drafted", "sent")      # how far a report is, for the parts below


def people(kind, users):
    """/api/findings/people, as findings.py answers it."""
    return {"kind": kind, "people": [{"name": f"Person {n}", "code": u, "role": kind} for n, u in enumerate(users)]}


def with_log(app, s, m):
    """LG Activity's own answers, made by activity.py from made-up lines: two hosts that asked for the same files in the same order, two more
    with another list, and one alone."""
    from flask import jsonify, request

    import activity
    import offline_networks
    import offline_regions
    lists, now = {(m.BR1, m.BR2): ("/.env", "/.git/config", "/backup.zip", "/wp-login.php"), (m.DE, m.HOME): ("/dump.sql", "/config.ini", "/site.bak", "/info.php"), (m.SIX,): ("/.env",)}, time.time()
    got = {"state": "ok", "bad": 0, "older": False, "t": now, "by": {ip: [m.line(ip, now - 3600 + 60 * i + n, path) for n, path in enumerate(paths)] for ips, paths in lists.items() for i, ip in enumerate(ips)}}
    off = {"state": "off", "said": "", "source": "", "date": "", "old": False, "credit": None}      # no file of regions and cities on this server
    offline_networks.status = lambda: {"fetched": "2026-12-28", "state": "ready", "old": False}
    offline_regions.status = lambda page=False: off
    offline_regions.with_city = lambda _ip: offline_regions.Place(offline_regions.Region("", "", "", "", "", "no file"), None, None)
    act = activity.Activity(types.SimpleNamespace(got=got, read=lambda: got, exists=lambda p: p == "/login"), {"audit": s.audit})

    @app.route("/api/activity", methods=["POST"])
    def whole():
        return jsonify(act.answer(activity.parse(request.get_json())))

    @app.route("/api/activity/live", methods=["POST"])
    def live():
        return jsonify(act.live(activity.parse(request.get_json())))

    @app.route("/api/activity/profile", methods=["POST"])
    def profile():
        found = act.profile(activity.parse(request.get_json()))
        return jsonify(found[0]) if found else (jsonify(error="No events of this host or pattern in the event log."), 404)


def serve():
    import threading

    sys.path.insert(0, HERE)
    from flask import abort, g, jsonify, make_response, redirect, render_template, request
    from werkzeug.serving import make_server
    srv = make_server("127.0.0.1", 0, None, threaded=True)      # before the next line: from there on this program opens no connection and looks up no name
    import visitor_reports_made_up as M
    from findings import OPEN, STATUSES
    s = M.Scene()
    s.events += [M.line(M.DE, s.now + 10 + n / 100, "/search.php", query=f"n={n}") for n in range(1, 246)]      # more than an excerpt shows
    app = s.app
    s.findings.activity_of = s.made["state_of"]      # as features.py joins them
    if "log" in sys.argv[2:]:
        with_log(app, s, M)

    @app.before_request
    def guard():
        if request.method == "POST" and request.headers.get("X-CSRF-Token") != "made-up" and "X-Test-User" not in request.headers:      # that is until(), below
            abort(400)

    @app.after_request
    def policy(r):
        r.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.route("/as/<who>")
    def become(who):
        r = make_response("")
        r.set_cookie("test_user", who, samesite="Strict")
        return r

    @app.route("/check/record")
    def record():
        code = next(iter(s.desk.store.codes()), "")
        rec = s.desk.store.read(code) if code else None
        return jsonify(code=code, parts=rec and rec["parts"], status=rec and s.findings.get(rec["finding"])["status"])

    @app.route("/check/close")
    def close():
        rec = s.desk.store.read(next(iter(s.desk.store.codes())))
        return jsonify(ok=bool(s.findings.set_status(rec["finding"], "closed", "Withdrawn.", M.MAX, "management", is_manager=True, acted="management")[0]))

    @app.route("/check/until/<step>")
    def until(step):
        """The report brought on to where this step begins, by the same routes as the pages use; what is there already stays. So a part that
        broke off does not take the later ones with it."""
        s.code = next(iter(s.desk.store.codes()), "")
        said, far = [] if s.code else [s.create(comment="They looked for the same files.")], ORDER.index(step) if s.code else 0
        for at, status, go in (("management", "analyst", s.confirm), ("advisor", "management", s.decide)):
            if far >= ORDER.index(at) and s.findings.get(s.record()["finding"])["status"] == status:
                said.append(go())
        if far >= ORDER.index("drafted") and s.part("BR")["state"] == "advisor" and not s.part("BR")["drafted"]:
            said += [s.step("BR", x) for x in ("save", "make", "drafted")]
        if far == ORDER.index("sent") and s.part("BR")["state"] == "advisor":
            said.append(s.step("BR", "sent"))
        return jsonify(brought=len(said), refused=[(code, (answer or {}).get("error")) for code, answer in said if code != 200])

    @app.route("/activity")
    def activity():
        return render_template("activity.html")

    @app.route("/combinations")
    def combinations():
        return render_template("combinations.html")

    @app.route("/findings")
    def findings():
        return render_template("findings.html")

    @app.route("/organisation/logo")
    def logo():
        return redirect("/static/img/logo-mark.svg")

    @app.route("/api/findings/people")
    def picked():
        return jsonify(people(request.args["kind"], M.KINDS[request.args["kind"]]))

    @app.route("/api/findings/stamp")
    def stamp():
        return jsonify(stamp="1")

    @app.route("/api/findings")
    def all_findings():
        """The list findings.py makes. The closed ones too, whatever is asked: part 9 looks at them."""
        who, admin = g.user["user"], "settings" in g.perms
        g.user = {**g.user, "perms": sorted(g.perms)}      # as auth.py has it: findings.py asks it who sees hosts
        return jsonify(findings=s.findings.list(False, None, who, admin, strict=True), looking=False, statuses=[{"key": k, "label": v, "open": k in OPEN} for k, v in STATUSES], can_search={"unmasked", "export"} <= g.perms,
                       can_portal="management" in g.perms, can_decide=bool({"management", "settings"} & g.perms), can_advise="advisory" in g.perms, can_research=bool({"definitions", "settings"} & g.perms))

    @app.route("/api/<path:_rest>", methods=["GET", "POST"])
    def other(_rest):      # the other parts of these pages, the bell: nothing there, said as the platform says it
        return jsonify(error="Nothing here in this check."), 404

    srv.app = app
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("READY " + json.dumps({"port": srv.server_port, "ada": M.ADA, "ana": M.ANA, "max": M.MAX, "ade": M.ADE, "others": [M.AUD, M.RIT, M.EXT], "ips": list(M.HOSTS), "hosts": [h.split("/")[0] for h in M.HOSTS], "town": M.TOWN, "pairs": [[M.BR1, M.BR2], [M.DE, M.HOME]], "alone": M.SIX_KEY}), flush=True)
    sys.stdin.read()
    srv.shutdown()
    s.close()


if SERVE:
    serve()
    sys.exit(0)

PLATFORM_PY = os.environ.get("LG_PLATFORM_PY", sys.executable)
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the activity report's browser check")
    sys.exit(77)

fails, checks = [], 0
WAIT = 10_000      # milliseconds, the longest for one thing on a page
BUSY = ".rp-busy, main .st-loading"
NEAR = 4      # pixels
DESK, PHONE = {"width": 1360, "height": 900}, {"width": 390, "height": 844}
SPY = "window.__csp = []; document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));"
KEYED = "(k) => [...document.querySelectorAll('[data-k]')].find((x) => x.dataset.k === k)"
WHERE = f"(k) => {{ const n = ({KEYED})(k); return n ? n.getBoundingClientRect().top : null; }}"
# everything the page holds, not only what is seen: attributes, keys, ids, titles, what stands in fields and in the browser's storage
WHOLE = """() => [document.documentElement.outerHTML, document.title, location.href, JSON.stringify(Object.entries(localStorage)), JSON.stringify(Object.entries(sessionStorage)),
  ...[...document.querySelectorAll('input, textarea, select')].map((x) => x.value), ...[...document.querySelectorAll('*')].filter((x) => x.lgTip).map((x) => JSON.stringify(x.lgTip()))].join('\\n')"""
ADDRESS = re.compile(r"(?:192[.-]0[.-]2|198[.-]51[.-]100|203[.-]0[.-]113)[.-]\d|2001[:-]+0?db8|%2E\d|%3A\d", re.I)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if not cond and info != "" else ""), flush=True)


class Page:
    """One person's browser with a page open in it; every answer of the platform's own questions is kept. busy: what says that something is still read."""
    last = None      # the page opened last, for a part that breaks off

    def __init__(self, browser, at, who, path, size=None, ready="#rpMain:not(:has(#rpLoading))", busy=BUSY, before=None):
        self.at, self.busy, self.errors, self.console, self.urls, self.answers = at, busy, [], [], [], []
        self.ctx = browser.new_context(viewport=size or DESK, has_touch=size is PHONE, accept_downloads=True)
        self.ctx.add_init_script(SPY)
        self.ctx.request.get(f"{at['origin']}/as/{who}")
        self.ctx.set_default_timeout(WAIT)
        if before:      # what a check puts in the place of a file of the page
            before(self.ctx)
        self.pg = self.ctx.new_page()
        Page.last = self
        self.pg.on("pageerror", lambda e: self.errors.append(str(e)))
        self.pg.on("console", lambda m: self.console.append(m.text) if m.type == "error" else None)
        self.pg.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "404" not in m.text and "400" not in m.text else None)
        self.pg.on("request", lambda r: self.urls.append(r.url))
        self.pg.on("response", self.keep)
        answered(self.pg.goto(at["origin"] + path))
        self.pg.wait_for_selector(ready)
        self.settled()

    def keep(self, r):
        if "/api/activity" in r.url and "zip" not in r.headers.get("content-type", ""):
            self.answers.append(r)

    def settled(self):
        """The loading screen is gone and no question of ours is on its way."""
        self.pg.wait_for_function("(busy) => !document.getElementById('lgTransition')?.classList.contains('on') && ![...document.querySelectorAll(busy)].some((x) => x.offsetParent)", arg=self.busy)
        self.pg.wait_for_timeout(500)

    def node(self, key):
        return self.pg.evaluate_handle(KEYED, key).as_element()

    def press(self, key, stays=True):
        n = self.node(key)
        n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
        self.pg.wait_for_timeout(100)
        before = self.pg.evaluate(WHERE, key)
        n.click()
        self.settled()
        after = self.pg.evaluate(WHERE, key)
        if stays:
            ok(f"\"{key}\": the reader stays where he is", after is not None and abs(after - before) <= NEAR, (before, after))

    def keys(self, start):
        return self.pg.evaluate("(s) => [...document.querySelectorAll('[data-k]')].map((x) => x.dataset.k).filter((k) => k.startsWith(s))", start)

    def stood(self):
        """Where the page was when a part broke off: its address, the last requests, the errors, its own words."""
        try:
            covered, words = self.pg.evaluate("() => [!!document.querySelector('#lgTransition.on'), document.body.innerText]")
        except Exception as e:      # noqa: BLE001 - a page that is closed or never opened says that
            covered, words = "not known", f"no page to read: {str(e).splitlines()[0]}"
        return {"at": self.pg.url, "last requests": [u.removeprefix(self.at["origin"]) for u in self.urls[-3:]], "script errors": self.errors[-3:], "console": self.console[-3:],
                "loading screen": covered, "words": " | ".join(words.split("\n"))[:700]}

    def choose(self, label, value):
        self.pg.wait_for_selector(f"select[aria-label=\"{label}\"] option[value=\"{value}\"]", state="attached")      # the list of people comes from the server
        self.pg.locator(f"select[aria-label=\"{label}\"]").evaluate("(s, v) => { s.value = v; s.dispatchEvent(new Event('change', { bubbles: true })); }", value)

    def text(self):
        """What stands on the page, in the letters it was written in (the styles make some of it capitals)."""
        return self.pg.evaluate("() => [...document.querySelectorAll('main *')].filter((x) => x.offsetParent).flatMap((x) => [...x.childNodes]).filter((n) => n.nodeType === 3).map((n) => n.data).join('\\n')")

    def no_address(self, name):
        found = ADDRESS.search(self.pg.evaluate(WHOLE))
        ok(f"{name}: no address in the whole HTML", not found, found)

    def common(self, name, addresses=True):
        ok(f"{name}: no script error", not self.errors, self.errors)
        ok(f"{name}: no policy violation", not self.pg.evaluate("() => window.__csp"), self.pg.evaluate("() => window.__csp"))
        ok(f"{name}: nobody else is asked", not [u for u in self.urls if not u.startswith((self.at["origin"], "data:", "blob:"))])
        leaks = [u for u in self.urls if ADDRESS.search(u) or ADDRESS.search(urllib.parse.unquote(u))]
        ok(f"{name}: no address of a host in an address of ours", not leaks, leaks)
        wide = self.pg.evaluate("() => [document.documentElement.scrollWidth, innerWidth]")
        ok(f"{name}: nothing wider than the screen", wide[0] <= wide[1], wide)
        if not addresses:
            said = [r.text() for r in self.answers]
            ok(f"{name}: no address in any of its {len(said)} answers", said and not [t for t in said if ADDRESS.search(t)], [ADDRESS.search(t)[0] for t in said if ADDRESS.search(t)][:3])
        self.ctx.close()

    def record(self):
        return self.ctx.request.get(f"{self.at['origin']}/check/record").json()


def administrator(b, at, _code):
    print("1. The administrator's window")
    p = Page(b, at, at["ada"], "/activity", ready="#pane-activity", busy="#iBody .st-loading")      # the window alone: the page's own events are not answered here
    p.pg.evaluate("(ips) => window.LGActivity.openReport({ ips, pattern: 'seq' })", at["ips"])
    p.pg.wait_for_selector("#iBody .vr-land")
    said = p.pg.inner_text("#iBody")
    ok("every host in a table, by country, with its organisation", all(h in said for h in at["hosts"]) and "Brazil, 2 hosts" in said and "Example Hosting (AS64497)" in said and "Ghana, your constituency" in said, said[:600])
    ok("one code, four receivers", "5 hosts, one code. 4 receivers later" in said, said[-600:])
    land = p.pg.locator(".vr-land", has_text="Brazil, 2 hosts").locator(".check-row input").first
    land.uncheck()
    ok("one tick takes a whole country out", "3 hosts, one code. 3 receivers later" in p.pg.inner_text("#iBody"))
    land.check()
    p.pg.fill("#iBody textarea", "They looked for the same files.")
    go = p.pg.get_by_role("button", name="Create the code and send to the analyst")
    go.click()
    ok("no analyst chosen: nothing is made", p.record()["code"] == "")
    p.choose("Send to (analyst)", at["ana"])
    go.click()
    p.pg.wait_for_selector("#iBody a[href^='/combinations/activity/LG-T-']")
    ok("made: the code and the way to it", p.record()["code"] in p.pg.inner_text("#iBody"))
    p.common("the administrator's window")


# the three buttons of LG Activity that open the window: (its name, how the reader comes to it, its key, which hosts)
OPENERS = (("the chosen pattern's card", "", "pattern report", 0), ("the pattern profile", "(x) => window.LGActivity.openPattern(x.id)", "report several", 1), ("the host profile", "(x) => window.LGActivity.openProfile(x.ip)", "report host", None))
OLD_LINE = ("window.LGActivity.answer?.patterns?.rows || []", "window.LGActivity.answer?.patterns || []")


def opened(b, at, way, key, pair, before=None):
    """LG Activity on a real answer, and the window opened by one of its buttons: the page and the hosts it is about."""
    p = Page(b, at, at["ada"], "/activity", ready="#pPatterns .pt-card", busy="#iBody .st-loading", before=before)
    ips = [at["alone"]] if pair is None else at["pairs"][pair]
    ident = p.pg.evaluate("(ip) => window.LGActivity.answer.patterns.rows.find((x) => x.kind === 'seq' && x.ips.includes(ip))?.id || ''", ips[0])
    if way:
        p.pg.evaluate(way, {"id": ident, "ip": ips[0]})
    else:
        p.press(f"pattern {ident}", stays=False)
    p.pg.wait_for_function(f"(k) => !!({KEYED})(k)", arg=key)
    p.settled()
    p.press(key, stays=False)
    p.pg.wait_for_selector("#iBody :text('Try again')" if before else "#iBody .vr-land")
    return p, ips


def openers(b, at, _code):
    print("1b. The window from each button, on real answers")
    for name, way, key, pair in OPENERS:
        p, ips = opened(b, at, way, key, pair)
        said = p.pg.inner_text("#iBody")
        ok(f"{name}: its hosts, and the pattern by its name where there is one", all(ip in said for ip in ips) and p.pg.locator("#iBody tbody tr").count() == len(ips) and ("Identical resource sequence" in said) is (pair is not None), said[:600])
        p.choose("Send to (analyst)", at["ana"])
        p.pg.get_by_role("button", name="Create the code and send to the analyst").click()
        p.pg.wait_for_selector("#iBody a[href^='/combinations/activity/LG-T-']")
        p.settled()
        p.common(name)

    def planted(ctx):
        def answer(route):
            r = route.fetch()
            ok("planted: the line is in the script, once", r.text().count(OLD_LINE[0]) == 1)
            route.fulfill(response=r, body=r.text().replace(*OLD_LINE))
        ctx.route("**/js/visitor-report.js*", answer)
    p, _ips = opened(b, at, *OPENERS[0][1:], before=planted)
    ok("planted: with the line as it was no form comes on a real answer, only \"Try again\"", p.pg.locator("#iBody .vr-land").count() == 0 and "Try again" in p.pg.inner_text("#iBody"), p.pg.inner_text("#iBody")[:300])
    p.ctx.close()


def to_the_map(p):
    if p.pg.locator(".rp-lands .mg-mini", has_text="Brazil").count():
        p.press("land BR")
    p.pg.locator(".mg-map").evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
    p.pg.locator(".mg-map .mg-frame").click()
    p.pg.wait_for_timeout(300)


def map_pinch(p, name):
    """Two fingers on the region map of a phone, as check_activity_page_browser.py has it for the world map."""
    state = "() => [Number(/scale\\(([\\d.]+)/.exec(document.querySelector('.mg-map g > g').getAttribute('transform'))[1]), scrollY]"
    to_the_map(p)
    before, asked, box = p.pg.evaluate(state), len(p.answers), p.pg.locator(".mg-map").bounding_box()
    x, y, hand = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, p.ctx.new_cdp_session(p.pg)
    for kind, gap in (("touchStart", 20), *(("touchMove", 20 + 6 * i) for i in range(1, 9)), ("touchEnd", None)):
        hand.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [] if gap is None else [{"x": x - gap, "y": y, "id": 1}, {"x": x + gap, "y": y, "id": 2}]})
        p.pg.wait_for_timeout(30)
    p.pg.wait_for_timeout(500)
    after = p.pg.evaluate(state)
    ok(f"{name}: a pinch zooms the map, is no press and does not scroll the page", after[0] > 2 * before[0] and after[1] == before[1] and len(p.answers) == asked and "Focused on" not in p.text(), (before, after))


def map_moves(p, name, picks):
    """The region map under the reader's hand. picks: a press on a region focuses the charts (management); else it does nothing."""
    pg = p.pg
    state = """() => [document.querySelector('.mg-map g > g').getAttribute('transform'), scrollY, [...document.querySelectorAll('.mg-map .rl')].map((x) => x.textContent)]"""
    to_the_map(p)

    def after(what):
        what()
        pg.wait_for_timeout(1200)      # it glides
        return pg.evaluate(state)
    first = pg.evaluate(state)
    small = pg.locator(".mg-map .rg[aria-label^='Sergipe']").bounding_box()
    pg.mouse.move(small["x"] + small["width"] / 2, small["y"] + small["height"] / 2)
    near = after(lambda: pg.mouse.wheel(0, -480))
    ok(f"{name}: the wheel zooms the map, not the page", near[0] != first[0] and near[1] == first[1], (first[:2], near[:2]))
    ok(f"{name}: closer, names that had no room before", "Sergipe" in near[2] and set(near[2]) - set(first[2]), (first[2], near[2]))

    def drag():
        pg.mouse.down()
        pg.mouse.move(small["x"] - 60, small["y"] + 40, steps=6)
        pg.mouse.up()
    moved = after(drag)
    ok(f"{name}: a drag moves the map and is no press", moved[0] != near[0] and moved[1] == near[1] and "Focused on" not in p.text(), (near[:2], moved[:2]))
    pg.locator(".mg-map").evaluate("(x) => x.focus({ preventScroll: true })")
    keyed = after(lambda: pg.keyboard.press("ArrowLeft"))
    ok(f"{name}: the arrow keys move the map, not the page", keyed[0] != moved[0] and keyed[1] == moved[1], (moved[:2], keyed[:2]))
    back = after(p.node("map Reset the view").click)
    ok(f"{name}: Reset the view", back[0] == first[0] and back[2] == first[2], back[0])
    closer = after(p.node("map Zoom in").click)
    ok(f"{name}: the button zooms", closer[0] != back[0] and closer[1] == back[1], closer[:2])
    region = pg.locator(".mg-map .rg[aria-label^='Tocantins']")

    def place():
        """The map on the screen, and the middle of the region in it: its box holds its line, which is thicker while it is chosen."""
        box, r = pg.locator(".mg-map").bounding_box(), region.bounding_box()
        return [round(v, 1) for v in (*box.values(), r["x"] + r["width"] / 2, r["y"] + r["height"] / 2)]

    def pressed_at():
        """A press on the region: (where all that was on the screen, where it is now)."""
        region.scroll_into_view_if_needed()      # the click would do it otherwise, after the first look
        was = place()
        region.click()
        p.settled()
        return was, place()

    def stayed(was, now):
        return all(abs(a - b) <= NEAR for a, b in zip(was, now, strict=True))
    held, now = pressed_at()
    pressed = pg.evaluate(state)
    # on the screen, for the page may scroll: the chosen filter's line comes in above the map, and the page scrolls by its height to hold the map there
    still = pressed[0] == closer[0] and stayed(held, now) and (picks or pressed[1] == closer[1])
    ok(f"{name}: a press on a region {'focuses every chart' if picks else 'does nothing'}, the map and the page stay", ("Focused on" in p.text()) == picks and still, (closer[:2], pressed[:2], held, now))
    ok(f"{name}: no town, however close", p.at["town"] not in pg.evaluate(WHOLE))
    if picks:
        p.no_address(f"{name}, the map from near")
        pg.evaluate("() => { const R = window.LGReport; R.kept = R.keep; R.keep = (draw) => draw(); document.documentElement.style.overflowAnchor = 'none'; }")
        held, now = pressed_at()      # the second press takes the filter off, and its line goes
        pg.evaluate("() => { const R = window.LGReport; R.keep = R.kept; document.documentElement.style.overflowAnchor = ''; }")
        ok(f"{name}: planted, a page that does not hold its place: the same press is seen to move the map", "Focused on" not in p.text() and not stayed(held, now), (held, now))
    p.node("map Reset the view").click()
    p.settled()


def analyst(b, at, code):
    print("2. The analyst")
    p = Page(b, at, at["ana"], f"/combinations/activity/{code}", PHONE)
    ok("on a phone too: the hosts with their addresses, the comment and the estimate", all(h in p.text() for h in at["hosts"]) and "They looked for the same files." in p.text() and "Regions are an estimate: DB-IP City Lite of 2026-12-01" in p.text())
    p.common("the analyst's page on a phone")
    p = Page(b, at, at["ana"], f"/combinations/activity/{code}")
    first = p.keys("remove ")[0]
    p.press(first)
    ok("removed: said, and it can be taken back", p.node(first).get_attribute("aria-pressed") == "true")
    p.press(first.replace("remove ", "confirm ", 1))
    ok("a request that resembles an exploit: how sure it is stands beside it", "Requests that resemble known exploits" in p.text() and "CVE-2023-1389 (Matches published exploit)" in p.text() and "xploits attempted" not in p.text())
    p.press("host Host 1")
    ok("a host's details and its log lines, texts of strangers as text", "Is the host itself compromised?" in p.text() and "/cgi-bin/luci/;stok=/locale?form=country&country=$(id)" in p.text())
    ok("the map opens on a country, not on the hosts whose country is not known", p.pg.locator(".mg-map .rg").count() > 1 and "The country of these hosts is not known." not in p.text())
    p.press("land none")
    ok("those hosts have no map, said so", "The country of these hosts is not known." in p.text() and not p.pg.locator(".mg-map").is_visible())
    p.press("host Host 1")      # closed again; without a map the page above is shorter
    p.press("host Host 4")
    ok("a long log: each different request with a part after the \"?\" up to the most a page shows, and how many more there are", "n=100\n" in p.text() and 'between them each different request with a part after the "?": 240 of 247. '
       "7 more of these requests are in the log extract alone." in p.text(), p.text()[-900:])
    p.press("send", stays=False)
    ok("not everything decided: said, nothing sent", p.record()["status"] == "analyst" and "first" in p.pg.inner_text("#rpSay"))
    p.press("confirm all")
    p.choose("Send to (management)", at["max"])
    p.press("send", stays=False)
    ok("on to management", p.record()["status"] == "management" and "Confirmed" in p.text(), p.pg.inner_text("#rpSay"))
    p.common("the analyst's page")


def through(p, name):
    """Everything there is to press on management's page before the decision, looked at after each press."""
    p.no_address(name)
    for key in ("side exposure", "side activity", *p.keys("tab p")[:4], "tab all"):
        p.press(key)
        p.no_address(f"{name}, {key}")
    region = p.keys("region BR")[0]
    p.press(region)
    ok("a region focuses every chart, and says so", "Focused on" in p.text() and "Region: Tocantins, Brazil" in p.text() and "2 hosts from 2 networks" in p.text(), p.text()[:900])
    p.press("net 0")
    ok("a network on top of it", "Network: " in p.text() and "1 host from 1 network" in p.text())
    p.press("focused none", stays=False)
    ok("Reset all", "Focused on" not in p.text() and "5 hosts from" in p.text())
    p.press("host Host 1")
    ok("a host by its number, with its lines", "Is the host itself compromised?" in p.text() and "Log excerpt" in p.text() and "?form=country&country=$(id)" in p.text())
    p.no_address(f"{name}, the details of a host")
    p.press("held Host 1")
    ok("the lines after a sign-in, before their release", "after-the-sign-in" in p.text())
    p.no_address(f"{name}, the held lines")


def management(b, at, code):
    print("3. Management")
    p = Page(b, at, at["max"], f"/review/activity/{code}", PHONE)
    map_pinch(p, "management on a phone")
    p.no_address("management on a phone")
    p.common("management on a phone", addresses=False)
    p = Page(b, at, at["ada"], f"/review/activity/{code}")
    through(p, "an administrator on management's page")
    p.common("an administrator on management's page", addresses=False)
    p = Page(b, at, at["max"], f"/review/activity/{code}")
    through(p, "management")
    map_moves(p, "management", True)
    ok("the region's source, day and credit", "Regions are an estimate: DB-IP City Lite of 2026-12-01" in p.text() and p.pg.locator("a[href='https://db-ip.com']").count() > 0)
    p.press("land GH")      # its one host is placed in another country by the location file, so its region is not known
    ok("a region that is not known is counted", "Region not known: 1 host." in p.pg.text_content(".rp-regions"), p.pg.text_content(".rp-regions"))
    ok("who holds the addresses", "You approve 2 hosts to National CSIRT, Brazil. The addresses are held by the analyst and the advisor." in p.text())
    ok("no way to send it back", "back" not in p.pg.inner_text(".rv-decide").lower())
    with p.pg.expect_download() as got:
        p.node("executive report").click()
    ok("the Executive report: its name holds the code, no address", got.value.suggested_filename == f"{code}_executive_report.zip", got.value.suggested_filename)
    p.settled()
    p.press("decide send", stays=False)
    ok("no comment: nothing is decided", p.record()["status"] == "management" and "comment" in p.pg.inner_text("#rpSay"))
    p.node("decide comment").fill("Go ahead.")
    one = next(k for k in p.keys("send p") if "Germany" in p.node(k).evaluate("(x) => x.closest('.rc-row').innerText"))
    p.node(one).uncheck()
    ok("the button says how many", "Approve 3 reports and send to the advisor" in p.node("decide send").inner_text())
    p.node(one).check()
    p.press("side exposure")
    ok("a comment being written stays while the charts are drawn anew", p.node("decide comment").input_value() == "Go ahead.")
    p.choose("Send to (advisor)", at["ade"])
    p.press("decide send", stays=False)
    ok("approved, with the advisor", p.record()["status"] == "advisor" and all(x["state"] == "advisor" for x in p.record()["parts"]), p.pg.inner_text("#rpSay"))
    p.no_address("management after the decision")
    p.common("management", addresses=False)


def advisor(b, at, code):
    print("4. The advisor")
    p = Page(b, at, at["ade"], f"/advisory/activity/{code}")
    parts = {x["suffix"]: x["id"] for x in p.record()["parts"]}
    ok("nothing chosen: the organisations alone", "0 of 4 sent" in p.text() and not re.search(r"^[2-4] · ", p.text(), re.M), p.text()[:900])
    p.press(f"net {parts['BR']}", stays=False)
    ok("its own hosts, nobody else's", at["hosts"][2] in p.text() and at["hosts"][1] not in p.text() and "Example Hosting (AS64497)" in p.text(), p.text()[:900])
    ok("the four steps, and never the word of the other page", all(f"{n} · " in p.text() for n in (1, 2, 3, 4)) and "advisory" not in p.text().lower())
    ok("the TLP label is shown and cannot be changed", p.pg.locator(".av-tlp-opt.on").inner_text().startswith("TLP:AMBER") and p.pg.locator(".av-tlp-opt:not(:disabled)").count() == 0)
    map_moves(p, "the advisor", False)
    p.node(f"title {parts['BR']}").fill("Hosts of yours")
    p.press("host Host 1")
    ok("words that are not saved stay while the page is drawn anew", p.node(f"title {parts['BR']}").input_value() == "Hosts of yours" and "Not saved yet." in p.text())
    p.press("generate", stays=False)
    ok("saved and generated", next(x for x in p.record()["parts"] if x["suffix"] == "BR")["words"]["title"] == "Hosts of yours" and p.node("file").inner_text() == f"{code}-BR.zip", p.pg.inner_text("#rpSay"))
    ok("the preview opens as a PDF of its own", p.ctx.request.get(at["origin"] + p.node("preview").get_attribute("href")).headers["content-type"] == "application/pdf")
    with p.pg.expect_download() as got:
        p.node("file").click()
    ok("the file", got.value.suggested_filename == f"{code}-BR.zip", got.value.suggested_filename)
    p.settled()
    p.node("copy").click()
    p.pg.get_by_role("button", name="Copy the words").click()
    p.settled()
    ok("copied to every other one", all(x["words"]["title"] == "Hosts of yours" for x in p.record()["parts"]), p.pg.inner_text("#rpSay"))
    p.press("drafted", stays=False)
    ok("drafted", "ready to go out by mail" in p.text())
    p.press(f"net {parts['DE']}", stays=False)
    ok("another organisation: its own hosts", at["hosts"][1] in p.text() and at["hosts"][2] not in p.text())
    p.common("the advisor's page")
    p = Page(b, at, at["ade"], f"/advisory/activity/{code}", PHONE)
    p.press(f"net {parts['BR']}", stays=False)
    map_pinch(p, "the advisor on a phone")
    p.common("the advisor's page on a phone")


def around(b, at, code):
    print("5. The Findings page and the search")
    p = Page(b, at, at["max"], "/findings", ready=".fd-card")
    p.no_address("the Findings page for management")
    ok("the way to the review, and no decision on the card", p.pg.locator(f"a[href='/review/activity/{code}']").count() == 1 and p.pg.locator(".fd-decide").count() == 0)
    p.common("the Findings page")
    p = Page(b, at, at["ade"], "/findings", ready=".fd-card")
    p.pg.get_by_role("button", name="Mark as sent").click()
    p.pg.wait_for_selector(".fd-adv.sent")
    ok("marked as sent, one of four", "Report sent (1 of 4)" in p.text(), p.text()[:600])
    p.common("the Findings page of the advisor")
    p = Page(b, at, at["ana"], "/combinations", ready="#cbCode")
    p.pg.fill("#cbCode", code.lower())
    p.pg.press("#cbCode", "Enter")
    p.pg.wait_for_url(f"**/combinations/activity/{code}")
    ok("the search leads to the report", True)
    p.ctx.close()


def others(b, at, code):
    print("6. Everybody else")
    for who in at["others"]:
        ctx = b.new_context()
        ctx.request.get(f"{at['origin']}/as/{who}")
        for path in ("combinations", "review", "advisory"):
            r = ctx.request.get(f"{at['origin']}/{path}/activity/{code}")
            ok(f"{who}: /{path}/activity is refused, and says nothing of the report", r.status == 403 and code not in r.text() and not ADDRESS.search(r.text()), r.status)
        ctx.close()


def closed(b, at, code):
    print("9. The finding closed before every report went out")
    p = Page(b, at, at["ade"], f"/advisory/activity/{code}")
    ok("closed by management", p.ctx.request.get(f"{at['origin']}/check/close").json()["ok"])
    part = next(x["id"] for x in p.record()["parts"] if x["suffix"] == "DE")
    p = Page(b, at, at["ade"], f"/advisory/activity/{code}")
    p.press(f"net {part}", stays=False)
    ok("the advisor's page says so, with the reason in its history", all(w in p.text() for w in ("Closed by management (1 of 4 reports sent)", "Closed by management: Withdrawn.", "nothing goes out")), p.text()[:900])
    ok("nothing to generate, to preview or to fetch", not any(p.pg.locator(f"[data-k='{k}']:not(:disabled)").count() for k in ("generate", "preview", "file", "drafted")))
    p.common("the advisor's page, closed")
    p = Page(b, at, at["ade"], "/findings", ready=".fd-closed-group")
    for fold in (".fd-closed-group", ".fd-closed-one"):      # the closed ones stand folded at the end of the list, one line each
        p.pg.locator(f"{fold} > summary").click()
    p.pg.wait_for_selector(".fd-card")
    ok("the Findings page: closed, nothing to mark as sent", "Closed by management (1 of 4 reports sent)" in p.text() and p.pg.get_by_role("button", name="Mark as sent").count() == 0, p.text()[:600])
    p.common("the Findings page, closed")
    p.ctx.close()


def run(part, step, b, at):
    """One part, from where it begins. One that breaks off is one failure with what its page said, and the others still run."""
    Page.last = None
    try:
        code = ""
        if step:
            ctx = b.new_context()
            said = ctx.request.get(f"{at['origin']}/check/until/{step}").json()
            code = ctx.request.get(f"{at['origin']}/check/record").json()["code"]
            ctx.close()
            if said["brought"]:
                print(f"  (an earlier part ended early: the report was brought here by {said['brought']} steps outside the pages; refused: {said['refused']})")
        part(b, at, code)
    except Exception as e:      # noqa: BLE001 - a part that breaks off is a failure, the others still run
        ok(f"{part.__name__}: runs to its end", False, {"stopped by": f"{type(e).__name__}: {str(e)[:300]}", "line": [x.lineno for x in traceback.extract_tb(e.__traceback__) if os.path.basename(x.filename) == os.path.basename(__file__)][-2:], **(Page.last.stood() if Page.last else {})})
    for ctx in b.contexts:
        ctx.close()


def served(b, parts, *how):
    """These parts on a made-up platform of their own. False: it did not start."""
    child = subprocess.Popen([PLATFORM_PY, os.path.abspath(__file__), "--serve", *how], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        ready = next((ln for ln in child.stdout if ln.startswith("READY ")), "")
        if not ready:
            print("FAIL the made-up platform did not start")
            return False
        where = json.loads(ready[6:])
        where["origin"] = f"http://127.0.0.1:{where['port']}"
        for part, step in parts:
            run(part, step, b, where)
        return True
    finally:
        child.stdin.close()
        child.wait(timeout=20)


with sync_playwright() as pw:
    chromium = pw.chromium.launch()
    blind = letters(chromium.new_page())
    ok(LETTERS, not blind, blind)
    started = (served(chromium, ((administrator, ""), (analyst, "analyst"), (management, "management"), (advisor, "advisor"), (around, "drafted"), (others, "drafted"), (closed, "sent")))
               and served(chromium, ((openers, ""),), "log"))
    chromium.close()
if not started:
    sys.exit(1)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
