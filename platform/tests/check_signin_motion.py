#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The sign-in's motion and the dive after it (the user, 2026-11-19), no database:
1. /welcome (signin_welcome.py): signed out -> the sign-in page, never the product's logo; signed in -> the page with
   the next page, which is a path on this site only (//elsewhere, http://..., a loop to /welcome -> the Overview);
2. a successful sign-in goes to /welcome?next=... (auth.start_session), the session cookie set as before;
3. the pages: the old look (no soft-card classes), the card turns (auth-turn.js before sign-in, in the page),
   the welcome page clears an earlier "arriving" mark before loader.js, motion off for people who turn it off,
   and no logo or tab icon before sign-in.
Usage: tests/check_signin_motion.py"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


S = os.environ.get("LG_HELD_DIR", "")


def src(name, live):
    p = os.path.join(S, name + ".new")
    return open(p if S and os.path.exists(p) else live, encoding="utf-8").read()


print("1. /welcome")
from flask import Flask, g  # noqa: E402
import signin_welcome as SW  # noqa: E402
import auth  # noqa: E402
app = Flask(__name__, template_folder=os.path.join(HERE, "templates"))
who = {"u": None}


@app.before_request
def _u():
    g.user = who["u"]


if S and os.path.exists(os.path.join(S, "welcome.html.new")):    # the held template, before it is copied in
    import jinja2
    app.jinja_loader = jinja2.ChoiceLoader([jinja2.DictLoader({"welcome.html": src("welcome.html", "")}), app.jinja_loader])
SW.install(app, {"safe_next": auth._safe_next})
c = app.test_client()
r = c.get("/welcome?next=/findings")
ok("signed out: sent to the sign-in page, nothing else", r.status_code in (302, 303) and r.headers["Location"].endswith("/login")
   and b"Looking Glass" not in r.data)
who["u"] = {"user": "analyst1"}
r = c.get("/welcome?next=/findings")
body = r.get_data(as_text=True)
ok("signed in: the page, with the page asked for next", r.status_code == 200 and 'data-next="/findings"' in body, r.status_code)
ok("…never kept by a browser or proxy", "no-store" in r.headers.get("Cache-Control", ""))
for bad in ("//example.org/x", "https://example.org/", "/welcome", "/welcome?next=/welcome", "javascript:alert(1)", "", "/\t/example.org", "/a\\b", "/\x01x"):
    b = c.get("/welcome", query_string={"next": bad}).get_data(as_text=True)
    ok(f"next {bad!r}: the Overview instead (\"/\", its own address since 2026-12-02)", 'data-next="/"' in b and '<a href="/">' in b, bad)
who["u"] = {"user": "automation", "automation": True}
ok("the automation key gets no welcome page", c.get("/welcome").status_code in (302, 303))
asrc = open(os.path.join(HERE, "auth.py"), encoding="utf-8").read()
# the target is built once; the plain sign-in redirects to it, and the wrong-codes notice (L2, shown at sign-in) is a
# page that goes on to the same target: both ways end at /welcome?next=..., the cookie set as before
ok("2. a successful sign-in goes to /welcome?next=..., the cookie set as before",
   'target = "/welcome?next=" + quote(nxt, safe="/")' in asrc and "resp = redirect(target)" in asrc
   and "notice=notice, target=target" in asrc and "resp.set_cookie(cookie_name(), token" in asrc)
ok("…/welcome is not a public page (signed out it is the sign-in)", not any("/welcome".startswith(p) for p in auth.PUBLIC_PATHS))
ok("…the turn script loads before sign-in (in the page: signin_assets.py)", '"auth-turn"' in open(
   os.path.join(HERE, "templates", "auth_base.html"), encoding="utf-8").read() and "auth-turn" in __import__("signin_assets").JS)

print("3. The pages")
login = src("login.html", os.path.join(HERE, "templates", "login.html"))
base = src("auth_base.html", os.path.join(HERE, "templates", "auth_base.html"))
welcome = src("welcome.html", os.path.join(HERE, "templates", "welcome.html"))
turn = src("auth-turn.js", os.path.join(HERE, "static", "js", "auth-turn.js"))
card = src("auth-card.js", os.path.join(HERE, "static", "js", "auth-card.js"))
wjs = src("welcome.js", os.path.join(HERE, "static", "js", "welcome.js"))
css = src("auth.css", os.path.join(HERE, "static", "css", "auth.css"))
ok("the old look: no soft-card parts", not any(k in login + css for k in ("auth-round", "auth-orbs", "auth-badge", "auth-swap")))
ok("the card turns over (a real 3D turn) for Create an account, Sign in and Back", "window.LGTurn.turn(card" in card
   and "rotateY(90deg)" in css and ".auth-wrap { perspective" in css and '"auth-turn"' in base)
ok("…the entrance never replays and the inside never fades during a turn (the fade the user saw)",
   ".auth-card.lg-settled { animation: none; }" in css and 'v.classList.remove("auth-in")' in turn)
ok("…the next step turns in when it changed; the last step's button and the card leave", 'sessionStorage.setItem("lg.turn"' in turn
   and "lg-going" in turn and "lg-leaving" in turn and "body.lg-leaving .auth-card" in css)
# the Overview fades in from the black of the dive, no loading screen (the maintainer, 2026-12-02); the logo only as the
# fallback when the page is slow; any other page asked for at sign-in keeps the logo carrying on into it
fade = src("arrive-fade.js", os.path.join(HERE, "static", "js", "arrive-fade.js"))
ljs = src("loader.js", os.path.join(HERE, "static", "js", "loader.js"))
index_t = src("index.html", os.path.join(HERE, "templates", "index.html"))
ovw_t = src("overview.html", os.path.join(HERE, "templates", "overview.html"))
to_overview = wjs.split('pathname === "/") {', 1)[1].split("return;", 1)[0] if 'pathname === "/") {' in wjs else ""
ok("the dive to the Overview: the globe to black, then the Overview opens with no loading screen (no LGLoader on that path)",
   "transform: scale(14)" in css and 'sessionStorage.setItem("lg.arrive", "fade")' in to_overview
   and "location.replace(safe)" in to_overview and "LGLoader" not in to_overview)
ok("…any other page asked for at sign-in: the logo on the black carries on into it, as before",
   'LGLoader.busy("Opening Looking Glass", { always: true })' in wjs and "LGLoader.go(safe" in wjs)
ok("…the Overview pages cover themselves in black before the first paint (arrive-fade.js in <head>, an external file)",
   all("js/arrive-fade.js" in t and t.index("js/arrive-fade.js") < t.index("</head>") < t.index("<body") for t in (index_t, ovw_t))
   and "<script>" not in fade and "lg-fadein" in fade)
ok("…and fade in when ready; the logo only after ~1.5 s as the fallback; one mark (lg.arrive), cleared on read",
   'text === "fade"' in ljs and "1500" in ljs and 'show("Opening Looking Glass")' in ljs and "lg-fadein-go" in ljs
   and 'sessionStorage.removeItem("lg.arrive")' in ljs and fade.count("sessionStorage.setItem") == 0)
ok("…motion off: no cover, no fade (arrive-fade.js), straight there (welcome.js)", "prefers-reduced-motion" in fade)
ok("…an earlier page's 'arriving' mark is cleared before loader.js reads it (no double logo)",
   'sessionStorage.removeItem("lg.arrive")' in wjs and welcome.index("js/welcome.js") < welcome.index("js/loader.js"))
ok("…next is a path on this site in the page too", "/^\\/(?!\\/)" in wjs)
ok("motion off (the person's setting): no turn, no dive", "prefers-reduced-motion" in turn and "prefers-reduced-motion" in wjs
   and "location.replace(safe)" in wjs)
ok("no logo or tab icon before sign-in", "<img" not in login + base and 'href="data:,"' in base and "signin_logo" not in login + base)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
