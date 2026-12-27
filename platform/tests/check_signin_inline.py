#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The sign-in pages carry their files; nothing under /static/ answers signed out (anti-fingerprinting A, 2026-12-08,
signin_assets.py). The Security Architect's list: no static file answers signed out; the sign-in pages' CSS and JS
inline, minified, without comments, built per installation; no "lg-" names on the sign-in pages; no typeface before
sign-in; a signed-out services.css is refused.
1. the build: the app.css rules the pages can use (the variables, the dropdown's), not the platform's others, no
   @font-face; auth.css and pw-meter.css; every script; no comment, no "</", no "lg-" name; the same key gives the
   same text, another key other names; the globe's outline as the file, refused when it is not the file auth-bg.js pins;
2. where it lives: in memory only (no file written), made again when a source file changes;
3. the pages, signed out: no /static/ address, no "lg-" name, one <style>, it and every script with the page's nonce, the
   outline's block named as auth-bg.js looks for it, the country list's class as lg-select.js looks for it;
4. the files, signed out: every one refused (404), services.css and the ten the pages loaded before included;
   signed in they are served as before.
The real app is only read from (GET), in a temporary copy of the platform.
Usage: tests/check_signin_inline.py"""
import json
import os
import re
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-signin-inline")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.setdefault("LG_QUIET", "1")

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:220]}]" if info and not cond else ""), flush=True)


import signin_assets as SA  # noqa: E402
# A plain search, no look-behind (the lead and the Security Architect, 2026-12-08: the word-boundary pattern before
# could not match after a hyphen, so data-lg-scroll and sel._lgs slipped through): "lg-", "lgs" and "lg." in any case,
# and "LG", anywhere. A hit is allowed only when its surroundings hold one of EXCEPTIONS (each with its reason);
# the nonce attribute's value is random text and is taken out before the search.
LGNAME = re.compile(r"(?i:lg-|lgs|lg\.)|LG")
EXCEPTIONS = {}
NONCE_ATTR = re.compile(r'nonce="[^"]*"')


def lg_hits(text):
    """The hits of the plain search that no exception covers, each with 20 characters either side."""
    text = NONCE_ATTR.sub('nonce=""', text)
    out = []
    for m in LGNAME.finditer(text):
        around = text[max(0, m.start() - 20):m.end() + 20]
        if not any(e in around for e in EXCEPTIONS):
            out.append(around)
    return out
FORMER = ["/static/" + f for f in ("css/app.css", "css/auth.css", "css/pw-meter.css", "js/auth-bg.js", "js/lg-select.js",
                                   "js/auth-card.js", "js/enrol.js", "js/auth-turn.js", "js/auth-passkey.js", "data/land-110m.json")]

print("1. The build")
K1, K2 = b"k" * 32, b"j" * 32
b1, b1b, b2 = SA.build(HERE, K1), SA.build(HERE, K1), SA.build(HERE, K2)
rn1, rn2 = SA.renamer(K1), SA.renamer(K2)
css = b1["css"]
ok("a style sheet and every script are built", len(css) > 2000 and set(b1["js"]) == set(SA.JS) | set(SA.VENDOR) and all(b1["js"].values()),
   (len(css), sorted(b1["js"])))
ok("…the same key gives the same text", b1 == b1b)
ok("…another key, other names (two installations share no name)", rn1("lg-enhance") != rn2("lg-enhance")
   and b1["css"] != b2["css"] and rn1("lg-enhance") in b1["css"] + b1["js"]["lg-select"] and rn2("lg-enhance") not in b1["js"]["lg-select"])
many = 100_000
ok("100,000 names get 100,000 different ones", len({rn1(f"lg-name-{i}") for i in range(many)}) == many)
allt = css + "".join(b1["js"].values())
ok("no \"lg-\" name in the style or the scripts (classes, data- attributes, animation names, globals, properties, "
   "the tab's key): the plain search", not lg_hits(allt), lg_hits(allt)[:6])
ok("no comment and no white-space indentation in the style", "/*" not in css and "\n" not in css)
ok("no comment in the scripts", all(__import__("comment_strip").strip_js(t) == t for t in b1["js"].values()))
ok("nothing that ends the <style> or <script> early", not re.search(r"</|<!--", allt))
ok("no typeface before sign-in (no @font-face, no fonts/ address)", "@font-face" not in css and "fonts/" not in css)
ok("app.css's variables and base rules are kept", "--font:" in css and "box-sizing:border-box" in css)
ok("…the dropdown's rules (lg-select), renamed", f".{rn1('lgs-btn')}{{" in css or f".{rn1('lgs-btn')}," in css
   or f".{rn1('lgs-btn')}:" in css, rn1("lgs-btn"))
ok("…the platform's other rules are not (map, admin pages, the copy guard)", "mapboxgl" not in css and "admin-page" not in css
   and "st-main" not in css)
pwm = re.findall(r"\.([A-Za-z][\w-]*)", __import__("comment_strip").strip_css(
    open(os.path.join(HERE, "static", "css", "pw-meter.css"), encoding="utf-8").read()))
ok("auth.css and pw-meter.css are in whole (the card, the strength meter)", ".auth-card" in css and bool(pwm)
   and all(f".{x}" in css for x in set(pwm)), sorted(x for x in set(pwm) if f".{x}" not in css))
land_file = json.load(open(os.path.join(HERE, "static", SA.LAND), encoding="utf-8"))
ok("the globe's outline is the file", json.loads(b1["land"]) == land_file)
ok("a data- attribute and a leading-underscore property are renamed too (the forms a word-boundary pattern missed)",
   SA.rename("[data-lg-scroll]:focus{}", rn1) == f"[data-{rn1('lg-scroll')}]:focus{{}}"
   and SA.rename("sel._lgs.btn", rn1) == f"sel._{rn1('lgs')}.btn" and SA.rename("x_lgs", rn1) == "x_lgs"
   and bool(lg_hits("[data-lg-scroll]")) and bool(lg_hits("sel._lgs.x")) and bool(lg_hits("w.LGTurn"))
   and bool(lg_hits("Lg.x")) and not lg_hits('<script nonce="aLG-lgs">'),
   (SA.rename("[data-lg-scroll]:focus{}", rn1), SA.rename("sel._lgs.btn", rn1)))
tmp = tempfile.mkdtemp(prefix="lg-signin-inline-")
try:
    for d in ("templates", os.path.join("static", "css"), os.path.join("static", "js"), os.path.join("static", "data")):
        os.makedirs(os.path.join(tmp, d), exist_ok=True)
    for f in SA.sources(HERE):
        os.makedirs(os.path.dirname(os.path.join(tmp, os.path.relpath(f, HERE))), exist_ok=True)   # static/js/vendor too
        shutil.copy2(f, os.path.join(tmp, os.path.relpath(f, HERE)))
    with open(os.path.join(tmp, "static", SA.LAND), "a", encoding="utf-8") as fh:
        fh.write(" ")
    try:
        SA.build(tmp, K1)
        refused = False
    except SA.BuildError:
        refused = True
    ok("an outline that is not the file auth-bg.js pins is refused (BuildError)", refused)
    shutil.copy2(os.path.join(HERE, "static", SA.LAND), os.path.join(tmp, "static", SA.LAND))

    print("2. Where it lives: in memory")
    from flask import Flask, render_template_string  # noqa: E402
    fa = Flask("signin-inline-check")
    fa.secret_key = "made-up"
    before = {os.path.relpath(os.path.join(dp, f), tmp) for dp, _, fs in os.walk(tmp) for f in fs}
    SA.install(fa, {"base_dir": tmp})
    with fa.test_request_context("/login"):
        one = render_template_string("{{ signin_css() }}")
    ok("drawn from the platform's files", len(one) > 2000)
    after = {os.path.relpath(os.path.join(dp, f), tmp) for dp, _, fs in os.walk(tmp) for f in fs}
    ok("no file is written", before == after, sorted(after - before))
    p = os.path.join(tmp, "static", "css", "auth.css")
    with open(p, "a", encoding="utf-8") as fh:
        fh.write("\n.made-up-check-rule { color: red; }\n")
    t = time.time() + 5
    os.utime(p, (t, t))
    with fa.test_request_context("/login"):
        two = render_template_string("{{ signin_css() }}")
    ok("a changed source file is picked up at the next page", ".made-up-check-rule{color:red}" in two and two != one)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("3. The pages, signed out")
import app as A  # noqa: E402
import auth  # noqa: E402
c = A.app.test_client()
ENV = {"REMOTE_ADDR": "127.0.0.1"}
if os.environ.get("TRUST_PROXY") == "1":
    ENV["HTTP_X_FORWARDED_FOR"] = "127.0.0.1"
with A.app.test_request_context("/login"):
    ctx = {}
    for f in A.app.template_context_processors[None]:
        ctx.update(f())
    rn = ctx["sn"]
pages = {}
for p in ("/login", "/login?form=signin", "/register", "/forgot"):           # every page drawn signed out
    r = c.get(p, environ_base=ENV)
    pages[p] = (r.status_code, r.get_data(as_text=True), r.headers.get("Content-Security-Policy", ""))
for p, (code, body, csp) in pages.items():
    nonce = (re.search(r"'nonce-([^']+)'", csp) or [None, None])[1]
    tags = re.findall(r"<script\b([^>]*)>", body)
    bad_tags = [t for t in tags if "src=" not in t and 'type="application/json"' not in t and f'nonce="{nonce}"' not in t]
    ok(f"{p}: {code}, nothing from /static/, no \"lg-\" name, one <style>, it and every script with the page's nonce",
       code == 200 and "/static/" not in body and not lg_hits(body) and re.findall(r"<style\b([^>]*)>", body) == [f' nonce="{nonce}"']
       and nonce and not bad_tags and len(tags) >= 4, (code, "/static/" in body, lg_hits(body)[:4], bad_tags[:2]))
body = pages["/login"][1]
land_id = rn(SA.LAND_ID)
ok("the outline's block has the id auth-bg.js looks for", f'<script type="application/json" id="{land_id}">' in body
   and f'getElementById("{land_id}")' in body, land_id)
reg = pages["/register"][1]
cls = rn("lg-enhance")
ok("the country list's class is the one lg-select.js looks for", f'name="country" class="{cls}"' in reg
   and f'select.{cls}' in reg, cls)
ok("the scripts' globals match each other (the card turn: auth-turn.js sets it, auth-card.js reads it)",
   body.count(rn("LGTurn")) >= 2, rn("LGTurn"))
# the Security Architect's R4 (ISSUES row 27, 2026-12-09): the passkey script (and the card-in-place script) on every
# sign-in page and view, the same scripts whatever the view, so nothing on the signed-out page depends on the account
scripts = {p: [s for s in re.findall(r"<script nonce=\"[^\"]*\">(.*?)</script>", pages[p][1], re.S)]
           for p in ("/login", "/login?form=signin")}
pk = [s for s in scripts["/login"] if "/login/passkey-options" in s]
ok("the passkey script is on /login and /login?form=signin, the same scripts on both (R4)",
   # every script of the list since row 27d (one list for every signed-out page; enrol.js draws only on the set-up page)
   len(pk) == 1 and scripts["/login"] == scripts["/login?form=signin"] and len(scripts["/login"]) == len(SA.JS),
   (len(pk), len(scripts["/login"]), len(scripts["/login?form=signin"])))

print("4. The files")
refused = {p: c.get(p, environ_base=ENV).status_code for p in FORMER + ["/static/css/services.css", "/static/fonts/ui.woff2"]}
ok("signed out, every file is refused (404): services.css, the typeface and the ten the sign-in pages loaded before",
   all(v == 404 for v in refused.values()) and not auth.PUBLIC_STATIC, {k: v for k, v in refused.items() if v != 404})
key = open(os.path.join(PLAT, "data", "automation.key")).read().strip() if os.path.exists(os.path.join(PLAT, "data", "automation.key")) else ""
if key:
    got = {p: c.get(p, environ_base=ENV, headers={"X-LG-Automation": key}).status_code for p in FORMER + ["/static/css/services.css"]}
    ok("signed in, they are served as before", all(v == 200 for v in got.values()), {k: v for k, v in got.items() if v != 200})
else:
    ok("signed in, they are served as before: needs data/automation.key in the platform copy (none here)", False)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
