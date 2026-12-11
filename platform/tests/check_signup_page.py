#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The sign-up form only on /register (anti-fingerprinting C, 2026-12-08): the sign-in page carried the whole sign-up
form too (full_name, email, organisation, country, password2), one page whose set of fields named the product.
1. sign-up open: /login (every view) has no sign-up field, its "Create an account" fetches /register (GET, its card
   turned in in place, row 27c), /login?form=register is sent to /register, and /register has the form;
2. sign-up closed (REGISTRATION=0, run as a second process): /register is refused (403) and shows no sign-up field;
   /login shows no "Create an account";
3. the form posts to /register as before (its CSRF check, rate limits and setup code are /register's, unchanged).
The real app is only read from (GET), in a temporary copy of the platform.
Usage: tests/check_signup_page.py"""
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
CLOSED = os.environ.get("LG_SIGNUP_CLOSED") == "1"
if CLOSED:
    os.environ["REGISTRATION"] = "0"
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-signup-page")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.setdefault("LG_QUIET", "1")

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:220]}]" if info and not cond else ""), flush=True)


SIGNUP = re.compile(r'name="(full_name|organisation|email|country|password2|setup_code)"')
import app as A  # noqa: E402
import auth  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402
# an active administrator in a temporary users file: without one the page shows the first-administrator set-up
# (and sign-up stays open for it), not the views this check is about
tmp = tempfile.mkdtemp(prefix="lg-signup-page-")
users = A.AUTH["users"]
ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {ADMIN: {"hash": generate_password_hash(secrets.token_urlsafe(24)), "role": "admin",
                                 "status": "active", "changed": 0, "pw_set_at": int(time.time()),
                                 "profile": {"full_name": "Page Admin", "email": "admin@example.org"}}}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
c = A.app.test_client()
ENV = {"REMOTE_ADDR": "127.0.0.1"}
if os.environ.get("TRUST_PROXY") == "1":
    ENV["HTTP_X_FORWARDED_FOR"] = "127.0.0.1"
fields = lambda r: sorted(set(SIGNUP.findall(r.get_data(as_text=True))))  # noqa: E731

if not CLOSED:
    print("1. Sign-up open")
    for p in ("/login", "/login?form=signin", "/login?notice=x", "/login?next=/settings"):
        r = c.get(p, environ_base=ENV)
        ok(f"{p}: {r.status_code}, no sign-up field on the sign-in page", r.status_code == 200 and not fields(r), fields(r))
    body = c.get("/login", environ_base=ENV).get_data(as_text=True)
    # since row 27c a card button that fetches /register's card and turns it in (auth-card.js data-go), not a GET form
    ok("/login: \"Create an account\" fetches /register (no form hidden in the page)",
       '<button type="button" class="auth-btn ghost" data-go="/register"><span>Create an account</span></button>' in body
       and 'data-show="register"' not in body and 'method="get"' not in body)
    r = c.get("/login?form=register", environ_base=ENV)
    ok("/login?form=register is sent to /register", r.status_code == 302 and r.headers.get("Location", "").endswith("/register"),
       (r.status_code, r.headers.get("Location")))
    r = c.get("/register", environ_base=ENV)
    f = fields(r)
    ok("/register: 200 with the sign-up form", r.status_code == 200 and {"full_name", "organisation", "email", "country", "password2"} <= set(f), (r.status_code, f))
    b = r.get_data(as_text=True)
    # Back is a card button that turns to the choice already in the card (ISSUES row 27b), not a link that loads /login
    ok("…posting to /register, and its Back turns the card to the choice in place", 'method="post" action="/register"' in b
       and '<button type="button" class="auth-btn ghost" data-show="choice"><span>Back</span></button>' in b
       and '<a href="/login">Back</a>' not in b and 'data-v="choice"' in b)
    print("2. Sign-up closed (a second process with REGISTRATION=0)")
    env = dict(os.environ, LG_SIGNUP_CLOSED="1")
    p = subprocess.run([sys.executable, os.path.abspath(__file__)], env=env, capture_output=True, text=True, timeout=600)
    print(p.stdout.rstrip())
    ok("the closed run passed", p.returncode == 0, (p.returncode, p.stderr[-300:]))
else:
    r = c.get("/register", environ_base=ENV)
    ok("/register, sign-up closed: refused (403) with no sign-up field", r.status_code == 403 and not fields(r), (r.status_code, fields(r)))
    r = c.get("/login", environ_base=ENV)
    b = r.get_data(as_text=True)
    ok("/login, sign-up closed: no \"Create an account\" and no sign-up field", r.status_code == 200 and "Create an account" not in b
       and not fields(r), fields(r))

# the card is in templates/_login_card.html, included by login.html (ISSUES row 27, the Security Architect's R3)
src = "".join(open(os.path.join(HERE, "templates", n), encoding="utf-8").read() for n in ("login.html", "_login_card.html"))
if not CLOSED:
    print("3. The template")
    ok("login.html: the sign-up form is drawn only for the register view",
       '{% if registration and view == "register" %}\n  <form class="auth-view" data-v="register" method="post" action="/register"' in src)

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
