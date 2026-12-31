#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The fresh check (stepup.py): a one-time grant covers exactly the request it was asked for, and a restart asks too.

1. An action that asks every time is refused once; the check that follows gives a grant for that request: the same
   method, path, query string and body. The grant is refused with another body, another query string, or a body
   with one value changed; it passes with the same body, once.
2. A check with no request asked about before (or for another path) gives no grant: the window only.
3. A grant asked for one body and used with another is used up all the same (never tried twice).
4. Restarting the service (POST /api/admin/config/restart) is a settings change: refused without a fresh check,
   allowed within the window after one.
5. Static: every rule's grant is stored with the body fingerprint (stepup.py keeps the "body" key in each grant).
6. The audit log names the account in every entry of the two changes that carry it in their body: asked, refused, passed,
   used. A name that is no account's gets a fixed word, never what was typed.
In-process on a temporary copy of the platform; nothing is written outside a temporary folder; no database, no network.
Run: .venv/bin/python tests/check_stepup_grant_body.py"""
import base64
import atexit
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-stepup-body")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ.pop("LG_STEPUP_TESTS_OFF", None)            # this check tests the gate itself
os.environ["ACCESS_MODE"] = "local"
os.environ["SIGNIN_CHECK"] = "code"
os.environ.pop("VIEWER_NETWORKS", None)
os.environ["SLOW_REQUEST_S"] = "0"

from werkzeug.security import generate_password_hash  # noqa: E402

import app as A  # noqa: E402
import auth  # noqa: E402
import stepup  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-stepup-body-"))
AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
AUDIT = []
audit.add = lambda ev, **k: AUDIT.append((ev, k))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
A.FEATURES["insider"]["sealer"].path = os.path.join(tmp, "copy_seals.jsonl")
sessions.s.clear()
throttle.fail.clear()
A.FEATURES["stepup"]["store"].path = os.path.join(tmp, "passkeys.json")
ADMIN, OTHER = ("lg-test-" + str(secrets.randbelow(10**9)) for _ in range(2))
SECRET = {n: base64.b32encode(os.urandom(20)).decode().rstrip("=") for n in (ADMIN, OTHER)}
ROLE = {ADMIN: "admin", OTHER: "analyst"}
H = generate_password_hash("Quiet-Meadow-Compass-58!")
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {n: {"hash": H, "role": ROLE[n], "status": "active", "totp": SECRET[n], "changed": 0, "created": 1,
                             "pw_set_at": int(time.time()), "profile": {"full_name": n}} for n in SECRET}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-stepup-body"
STEP = {n: int(time.time() // 30) - 1 for n in SECRET}


def code(name):
    """A fresh authenticator code (each step once; the store's 'last used' is cleared when the steps run out)."""
    now_c = int(time.time() // 30)
    if STEP[name] > now_c + 1:
        with users.lock:
            users._load()
            users.data["users"][name]["totp_last"] = None
            users.save()
        STEP[name] = now_c - 1
    s = STEP[name] = max(STEP[name], now_c - 1)
    STEP[name] += 1
    return auth.totp_at(SECRET[name], s)


def client(name):
    tok = sessions.create(name, "127.0.0.1", UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    return c, sessions.s[auth._h(tok)]["csrf"], auth._h(tok)


def call(c, csrf, method, path, body=None, headers=None, raw=None):
    h = {"User-Agent": UA, "X-CSRF-Token": csrf, **(headers or {})}
    if raw is not None:
        return c.open(path, method=method, data=raw, content_type="application/json", headers=h)
    return c.open(path, method=method, json=body if method != "GET" else None, headers=h)


def asked(r):
    j = r.get_json(silent=True) if r.is_json else None
    j = j if isinstance(j, dict) else {}
    return r.status_code == 403 and bool(j.get("stepup")), j


def confirm(c, csrf, method, path, name=None):
    r = call(c, csrf, "POST", "/api/stepup/code", {"code": code(name or ADMIN), "method": method, "path": path})
    return r.status_code, (r.get_json(silent=True) or {})


ad, ad_csrf, ad_key = client(ADMIN)
PATH = "/api/admin/users/change"
BODY_A = {"name": OTHER, "role": "analyst", "status": "active"}
BODY_B = {"name": OTHER, "role": "admin", "status": "active"}

print("== 1. a grant covers the body it was asked for")
r = call(ad, ad_csrf, "POST", PATH, BODY_A)
a, j = asked(r)
ok("an every-time action without a check is asked", a and j.get("every_time") is True, (r.status_code, j))
st, g = confirm(ad, ad_csrf, "POST", PATH)
ok("…the check gives a grant", st == 200 and bool(g.get("grant")), (st, g))
r = call(ad, ad_csrf, "POST", PATH, BODY_B, {"X-LG-Stepup": g.get("grant", "")})
ok("the grant with another body: asked again", asked(r)[0], (r.status_code, r.get_json(silent=True)))
r = call(ad, ad_csrf, "POST", PATH, BODY_A, {"X-LG-Stepup": g.get("grant", "")})
ok("…and the grant is used up by that try (the asked body does not pass with it afterwards)", asked(r)[0], r.status_code)

call(ad, ad_csrf, "POST", PATH, BODY_A)
st, g = confirm(ad, ad_csrf, "POST", PATH)
r = call(ad, ad_csrf, "POST", PATH, BODY_A, {"X-LG-Stepup": g.get("grant", "")})
ok("the grant with the same body: passes the check", st == 200 and not asked(r)[0], (st, r.status_code, r.get_json(silent=True)))
r = call(ad, ad_csrf, "POST", PATH, BODY_A, {"X-LG-Stepup": g.get("grant", "")})
ok("…once", asked(r)[0], r.status_code)

raw_a = json.dumps(BODY_A).encode()
call(ad, ad_csrf, "POST", PATH, raw=raw_a)
st, g = confirm(ad, ad_csrf, "POST", PATH)
r = call(ad, ad_csrf, "POST", PATH, raw=raw_a.replace(b"analyst", b"external"), headers={"X-LG-Stepup": g.get("grant", "")})
ok("one value changed in the same body: asked again", asked(r)[0], r.status_code)

call(ad, ad_csrf, "POST", PATH, BODY_A)
st, g = confirm(ad, ad_csrf, "POST", PATH)
r = call(ad, ad_csrf, "POST", PATH + "?x=1", BODY_A, {"X-LG-Stepup": g.get("grant", "")})
ok("the same body with another query string: asked again", asked(r)[0], r.status_code)

# the account stands in the body, not in the address: the check for one account must not cover another
for path in (PATH, "/api/admin/users/passkeys/reset"):
    call(ad, ad_csrf, "POST", path, {"name": OTHER, "action": "kick"})
    st, g = confirm(ad, ad_csrf, "POST", path)
    r = call(ad, ad_csrf, "POST", path, {"name": ADMIN, "action": "kick"}, {"X-LG-Stepup": g.get("grant", "")})
    ok(f"{path}: the check for one account does not cover another", st == 200 and bool(g.get("grant")) and asked(r)[0], (st, r.status_code))

# ...and the audit log names it in each entry, as before the name left the address, also when nothing is confirmed
def entries_of(path, body, wrong=False, scripted=False):
    """[(event, target)] of one try: asked, then a wrong code or a right one and the change sent with its grant."""
    AUDIT.clear()
    if scripted:
        stepup.SCRIPTED_LOG_SECONDS = 0                # else one entry a minute
        call(ad, ad_csrf, "POST", path, body, {"X-LG-Scripted": "1"})
        return [(e, k.get("target", "")) for e, k in AUDIT if e == "scripted_click"]
    call(ad, ad_csrf, "POST", path, body)
    if wrong:
        call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": "not-a-code", "method": "POST", "path": path})
        throttle.fail.clear()
    else:
        _, given = confirm(ad, ad_csrf, "POST", path)
        call(ad, ad_csrf, "POST", path, body, {"X-LG-Stepup": given.get("grant", "")})
    return [(e, k.get("target", "")) for e, k in AUDIT if e.startswith("stepup_")]


def not_named(got, events, target):
    """What is wrong with these entries: an event missing, or one that does not name the target."""
    return [e for e in events if e not in [x for x, _ in got]] + [e for e, t in got if t != target]


TYPED = "lg-test-typed-by-mistake"
PASSED, REFUSED = ("stepup_asked", "stepup_ok", "stepup_used"), ("stepup_asked", "stepup_failed")
# an account each change stops at after the check, so nothing is changed: an unknown action, one's own passkeys
for path, shown, account in ((PATH, "/api/admin/users/{}", OTHER), ("/api/admin/users/passkeys/reset", "/api/admin/users/{}/passkeys/reset", ADMIN)):
    for what, name, word in (("an account", account, account), ("a name that is no account's", TYPED, stepup.NO_ACCOUNT),
                             ("a list as the name", [TYPED], stepup.NO_ACCOUNT), ("no name", None, stepup.NO_ACCOUNT)):
        body, target = {"name": name, "action": "made-up"}, shown.format(word)
        got = entries_of(path, body)
        ok(f"{path}, {what}: asked, passed and used, each entry names it in the words of before", not not_named(got, PASSED, target), got)
        ok("...the first one is written when it is asked, so also when nobody confirms", got[:1] == [("stepup_asked", target)], got)
        got = entries_of(path, body, wrong=True)
        ok("...a wrong code: the refusal names it too", not not_named(got, REFUSED, target), got)
        got = entries_of(path, body, scripted=True)
        ok("...a script's click: the refusal names it too", got == [("scripted_click", target)], got)
        ok("...nothing typed is in the log", TYPED not in repr(AUDIT), AUDIT)
ok("planted: an entry without the account is found, and one that is missing",
   not_named([("stepup_asked", PATH), ("stepup_ok", "/api/admin/users/x")], PASSED, "/api/admin/users/x") == ["stepup_used", "stepup_asked"])

CERT_PATH = "/api/pipeline/mail-certificate"      # accepting the mail server's expired certificate: that one only
CERT_A, CERT_B = {"sha256": "ab12" * 16, "serial": ""}, {"sha256": "cd34" * 16, "serial": ""}
a, j = asked(call(ad, ad_csrf, "POST", CERT_PATH, CERT_A))
ok("accepting an expired certificate is asked, right after another check too", a and j.get("every_time") is True and j.get("kind") == "mailcert", j)
st, g = confirm(ad, ad_csrf, "POST", CERT_PATH)
r = call(ad, ad_csrf, "POST", CERT_PATH, CERT_B, {"X-LG-Stepup": g.get("grant", "")})
ok("…the check for one certificate does not cover another", st == 200 and asked(r)[0], r.status_code)
with A.app.test_request_context(CERT_PATH + "/off", method="POST", json={}):
    ok("…switching it off is never asked", stepup.rule_for("POST", CERT_PATH + "/off") is None)

print("== 2. no grant without a request asked about")
st, g = confirm(ad, ad_csrf, "POST", "/api/admin/roles")
ok("a check for an action never asked about: no grant (the window only)", st == 200 and not g.get("grant"), (st, g))
r = call(ad, ad_csrf, "POST", "/api/admin/roles", {}, {"X-LG-Stepup": g.get("grant", "")})
ok("…the action is still asked", asked(r)[0], r.status_code)
call(ad, ad_csrf, "POST", "/api/admin/roles", {})
st, g = confirm(ad, ad_csrf, "POST", "/api/admin/invites")
ok("a check for another path than the one asked about: no grant", st == 200 and not g.get("grant"), (st, g))
ot, ot_csrf, _ = client(OTHER)
call(ad, ad_csrf, "POST", "/api/admin/roles", {})
st, g = confirm(ot, ot_csrf, "POST", "/api/admin/roles", name=OTHER)
ok("another session's check for the request asked here: no grant", st == 200 and not g.get("grant"), (st, g))

print("== 3. restarting the service asks for a fresh check")
with sessions.lock:
    sessions.s[ad_key]["stepup_at"] = 0
with A.app.test_request_context("/api/admin/config/restart", method="POST", json={}):
    ok("POST /api/admin/config/restart is a settings rule", stepup.rule_for("POST", "/api/admin/config/restart") == ("settings", False),
       stepup.rule_for("POST", "/api/admin/config/restart"))
r = call(ad, ad_csrf, "POST", "/api/admin/config/restart", {})
a, j = asked(r)
ok("a restart without a fresh check: 403, asking for the check", a and j.get("kind") == "settings", (r.status_code, j))
st, g = confirm(ad, ad_csrf, "POST", "/api/admin/config/restart")
r = call(ad, ad_csrf, "POST", "/api/admin/config/restart", {})
ok("…after the check: past the gate (outside the running service the route itself answers 409)",
   st == 200 and not asked(r)[0] and r.status_code != 403, (st, r.status_code, r.get_json(silent=True)))
ok("…the check is audited", any(e == "stepup_ok" and k.get("target") == "/api/admin/config/restart" for e, k in AUDIT))

print("== 4. static: the grant keeps the body's fingerprint and the gate compares it")
src = open(os.path.join(os.path.dirname(HERE), "stepup.py"), encoding="utf-8").read()
ok("stepup.py stores a body fingerprint in each grant", re.search(r'"body":\s*a\["body"\]', src) is not None)
ok("…and the gate compares it before a grant is accepted", 'gr.get("body") == body' in src)

print(f"\n{checks - len(fails)} of {checks} grant-body checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
