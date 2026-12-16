#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The sign-in page name (signin_name.py, the user 2026-12-08): the one name the sign-in pages show, set by an
administrator in Settings, apart from the organisation's name; none by default.
1. the route: signed out 401; without 'settings' 403 (read and write); a write needs CSRF, JSON and a recent sign-in;
   nothing is saved by a refused request;
2. what is saved: spaces tidied, at most 120 characters, no < > or control characters, text only; "" clears it; the
   file is owner-only; each change is one audit event with the old and new name, an unchanged save none;
3. a damaged or hand-edited file shows no name (never markup);
4. the sign-in template: no name, the title is "Sign in" and no heading; a name, "Sign in · name" and the heading,
   escaped;
5. the wiring: features.py installs it, the fresh check covers its POST (stepup.py), the audit portal names the event
   and counts it as privileged, the Settings card is for administrators and its script calls the route.
Everything runs on a throwaway app with a scratch folder; the real app is not touched.
Usage: tests/check_signin_name.py"""
import atexit
import json
import os
import re
import shutil
import stat
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:220]}]" if info else ""), flush=True)


def read(*p):
    return open(os.path.join(HERE, *p), encoding="utf-8").read()


from flask import Flask, g  # noqa: E402
import signin_name as SN  # noqa: E402

_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-signin-name-"))
fa = Flask("sn-check")
who = {"user": "", "perms": set(), "csrf": True, "fresh": True}
events = []


class Audit:
    def add(self, kind, **kw):
        events.append((kind, kw))


@fa.before_request
def _u():
    g.user = {"user": who["user"]} if who["user"] else None


store = SN.install(fa, {"base_dir": tmp, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: who["csrf"],
                        "fresh": lambda: who["fresh"], "audit": Audit()})["store"]
fc = fa.test_client()
URL = "/api/admin/signin-name"
FILE = os.path.join(tmp, "data", "signin_name.json")


def post(body, mimetype="application/json"):
    data = body if isinstance(body, str) else json.dumps(body)
    return fc.post(URL, data=data, content_type=mimetype)


print("1. Who may read and change it")
ok("signed out: 401 on read", fc.get(URL).status_code == 401)
ok("signed out: 401 on write", post({"name": "X"}).status_code == 401)
who["user"] = "lg-test-signin-admin"
ok("signed in without 'settings': 403 on read", fc.get(URL).status_code == 403)
ok("…and 403 on write", post({"name": "X"}).status_code == 403)
who["perms"] = {"settings"}
r = fc.get(URL)
ok("an administrator reads it: empty by default, the limit 120", r.status_code == 200 and r.get_json() == {"name": "", "max": 120},
   r.get_json())
who["csrf"] = False
ok("a write without the page's CSRF token: 403", post({"name": "X"}).status_code == 403)
who["csrf"] = True
ok("a write that is not JSON: 403", post("name=X", "application/x-www-form-urlencoded").status_code == 403)
who["fresh"] = False
r = post({"name": "X"})
ok("a session older than 12 hours: 403, asked to sign in again", r.status_code == 403 and r.get_json().get("reauth") is True)
who["fresh"] = True
ok("nothing was saved by the refused requests, nothing audited", not os.path.exists(FILE) and not events, events)

print("2. What is saved")
r = post({"name": "  Front \t  door  "})
ok("a name is saved with its spaces tidied", r.status_code == 200 and r.get_json()["name"] == "Front door" and store.get() == "Front door",
   r.get_json())
ok("the file is owner-only (600)", stat.S_IMODE(os.stat(FILE).st_mode) == 0o600, oct(os.stat(FILE).st_mode))
ok("one audit event: signin_name_set, by whom, old -> new", events == [("signin_name_set", {"user": "lg-test-signin-admin", "target": "Front door",
                                                                                          "detail": "(none) -> Front door"})], events)
post({"name": "Front door"})
ok("saving the same name again writes no second event", len(events) == 1, events)
for bad, why in (("<b>x</b>", "< or >"), ("a" * 121, "121 characters"), ("Front\x07door", "a control character"),
                 ("Front\x7fdoor", "DEL"), (123, "a number"), (["x"], "a list")):
    r = post({"name": bad})
    ok(f"refused: {why} (400), nothing changed", r.status_code == 400 and store.get() == "Front door" and len(events) == 1,
       (r.status_code, r.get_json()))
ok("refused: no name field at all (400)", post({}).status_code == 400 and store.get() == "Front door")
ok("refused: a list as the body (400)", post([{"name": "x"}]).status_code == 400 and store.get() == "Front door")
ok("120 characters are allowed", post({"name": "b" * 120}).status_code == 200 and store.get() == "b" * 120)
r = post({"name": ""})
ok("an empty name clears it: no name on the sign-in pages", r.status_code == 200 and r.get_json()["name"] == "" and store.get() == "")
ok("…audited as old -> (none)", events[-1] == ("signin_name_set", {"user": "lg-test-signin-admin", "target": "(none)",
                                                                   "detail": f"{'b' * 120} -> (none)"}), events[-1])
r = post({"name": None})
ok("null counts as empty (200, still none, no event)", r.status_code == 200 and store.get() == "" and len(events) == 3, len(events))

print("3. A damaged or hand-edited file")
for content, why in (("{not json", "not JSON"), ('["x"]', "not an object"), ('{"name": 5}', "a number"),
                     ('{"name": "<script>alert(1)</script>"}', "markup"), (json.dumps({"name": "c" * 121}), "too long"),
                     ('{"name": "a\\nb"}', "a line break")):
    open(FILE, "w", encoding="utf-8").write(content)
    ok(f"a file with {why}: no name shown", store.get() == "", store.get())
os.remove(FILE)
ok("no file: no name", store.get() == "")

print("4. The sign-in template")
import jinja2  # noqa: E402
env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(HERE, "templates")), autoescape=True)
tpl = env.get_template("auth_base.html")
common = dict(url_for=lambda ep, filename="": f"/static/{filename}",
              signin_css=lambda: "", signin_js=lambda *n: "", signin_land=lambda: "", sn=lambda n: n)   # signin_assets.py: the page's own style and scripts
html = tpl.render(signin_name="", **common)
title = re.search(r"<title>(.*?)</title>", html, re.S)
ok("no name: the tab title is just \"Sign in\"", title and title.group(1).strip() == "Sign in", title and title.group(1))
ok("…and no heading above the card", "auth-hero-title" not in html)
html = tpl.render(signin_name="Front <door>", **common)
title = re.search(r"<title>(.*?)</title>", html, re.S)
ok("a name: \"Sign in · name\" in the tab, escaped", title and title.group(1).strip() == "Sign in · Front &lt;door&gt;",
   title and title.group(1))
ok("…and the heading, escaped", '<h2 class="auth-hero-title">Front &lt;door&gt;</h2>' in html)
src = read("templates", "auth_base.html")
ok("the template no longer reads the organisation's name", "signin_org" not in src and "signin_name" in src)
html = tpl.render(signin_org="Made-up CSIRT", **common)
ok("…an organisation name handed to it is not shown", "Made-up CSIRT" not in html)

print("5. The wiring")
feat = read("features.py")
ok("features.py installs signin_name", re.search(r"^\s+import signin_name\s*$", feat, re.M) and "signin_name.install(app" in feat)
ok("neutral.py no longer puts the organisation's name on the sign-in pages", "signin_org" not in read("neutral.py"))
import stepup  # noqa: E402
rule = [r for r in stepup.RULES if r[1] == r"/api/admin/signin-name"]
ok("stepup.py: the POST needs the fresh check (kind settings)", rule and rule[0][0] == {"POST"} and rule[0][3] == "settings", rule)
ok("stepup.py: the route's own permission is 'settings'",
   any(re.fullmatch(p, URL) and perms == ("settings",) for p, perms in stepup.NEEDS_PERMS))
import audit_portal  # noqa: E402
ok("the audit portal names the event", audit_portal.LABEL.get("signin_name_set") == "Sign-in page name set"
   and audit_portal.TAB_OF.get("signin_name_set") == "config")
ok("…and counts it as privileged", "signin_name_set" in audit_portal.PRIVILEGED)
st = read("templates", "settings.html")
sec = read("templates", "security.html")                  # the card moved to the Security page (item 8 phase 1)
card = re.search(r'\{% if "settings" in lg_perms %\}\s*<section class="st-card sn-card" id="cardSigninName">.*?</section>\s*\{% endif %\}', sec, re.S)
ok("Security: the card is for administrators only, and no longer on Settings", bool(card) and 'id="cardSigninName"' not in st)
ok("…its text says what an empty name means", card and "no name at all" in card.group(0))
ok("…the organisation card no longer says the sign-in pages show its name",
   "The sign-in pages show the organisation's name" not in st)
js = read("static", "js", "password-policy.js")
ok("the card's script calls the route and sends the CSRF token", '"/api/admin/signin-name"' in js and "snBody" in js and "X-CSRF-Token" in js)

print(f"\n{checks - len(fails)}/{checks} sign-in page name checks passed" + (f"; FAILED: {'; '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
