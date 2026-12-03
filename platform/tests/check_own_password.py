#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Your account -> Password (own_password.py, 2026-12-02; the architect's list): on a throwaway app and temporary
files, never an installation's accounts. Wrong current password: refused and counted; the same as the current one,
one of the last five, one with the name in it: refused; success: hash changed, the old one remembered, every session
ended, audited, the bell told; the automation key, a missing CSRF token, a stale session: refused; a name in the
body is ignored; the step-up gate asks for this route every time.
Run: .venv/bin/python tests/check_own_password.py"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from flask import Flask, g  # noqa: E402
from werkzeug.security import check_password_hash, generate_password_hash  # noqa: E402

import auth  # noqa: E402
import own_password  # noqa: E402
import stepup  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))


CUR = "Corr3ct-Horse-Batt"
OLD = ["Earl1er-Pass-0001!", "Earl1er-Pass-0002!", "Earl1er-Pass-0003!", "Earl1er-Pass-0004!", "Earl1er-Pass-0005!"]
NEW = "Fresh-Mango-Rain-77"
tmp = tempfile.mkdtemp()
path = os.path.join(tmp, "users.json")
json.dump({"users": {"lg-test-pw": {"hash": generate_password_hash(CUR), "role": "analyst", "status": "active",
                                    "pw_old": [generate_password_hash(p) for p in OLD],
                                    "profile": {"full_name": "Kwame Mensah"}},
                     "lg-test-other": {"hash": generate_password_hash("Someone-Else-9!x"), "role": "analyst", "status": "active"}}},
          open(path, "w"))
users = auth.Users(path)


class Sessions:
    ended = []

    def end_user(self, name):
        self.ended.append(name)
        return 2


class Throttle:
    failed_n = 0

    def locked(self, ip, name): return False
    def wait_minutes(self, ip, name): return 0

    def failed(self, ip, name):
        Throttle.failed_n += 1


class Audit:
    events = []

    def add(self, ev, user="", detail="", **kw):
        self.events.append((ev, user, detail))


S, A = Sessions(), Audit()
state = {"csrf": True, "fresh": True, "user": {"user": "lg-test-pw"}}
app = Flask(__name__)


@app.before_request
def who():
    g.user = state["user"]


own_password.install(app, {"users": users, "sessions": S, "audit": A, "throttle": Throttle(), "csrf_ok": lambda: state["csrf"],
                           "fresh": lambda: state["fresh"], "data_dir": tmp, "client": lambda: ("192.0.2.1", "ua")})
c = app.test_client()


def post(body):
    return c.post("/api/account/password", data=json.dumps(body), content_type="application/json")


r = post({"new": NEW, "new2": NEW})
ok("no current password at all: 400, not counted", r.status_code == 400 and Throttle.failed_n == 0, r.status_code)
r = post({"password": "wrong-one", "new": NEW, "new2": NEW})
ok("a wrong current password: 403, counted towards the sign-in lock", r.status_code == 403 and Throttle.failed_n == 1, r.status_code)
ok("...and audited as password_change_failed", any(e[0] == "password_change_failed" for e in A.events))
r = post({"password": CUR, "new": CUR, "new2": CUR})
ok("the current password as the new one: refused", r.status_code == 400 and "not used before" in r.get_json()["error"], r.get_json())
r = post({"password": CUR, "new": OLD[3], "new2": OLD[3]})
ok("one of the last five: refused", r.status_code == 400 and "not used before" in r.get_json()["error"], r.get_json())
r = post({"password": CUR, "new": "Kwame-Garden-2026!", "new2": "Kwame-Garden-2026!"})
ok("the person's name in it: refused", r.status_code == 400, r.get_json())
r = post({"password": CUR, "new": NEW, "new2": NEW + "x"})
ok("the two new ones differ: refused", r.status_code == 400, r.get_json())
state["csrf"] = False
ok("without the page's CSRF token: refused", post({"password": CUR, "new": NEW, "new2": NEW}).status_code == 403)
state["csrf"], state["fresh"] = True, False
ok("a session older than 12 hours: refused", post({"password": CUR, "new": NEW, "new2": NEW}).status_code == 403)
state["fresh"], state["user"] = True, {"user": "lg-test-pw", "automation": True}
ok("the automation key: refused", post({"password": CUR, "new": NEW, "new2": NEW}).status_code == 401)
state["user"] = {"user": "lg-test-pw"}
before_other = users.get("lg-test-other")["hash"]
r = post({"password": CUR, "new": NEW, "new2": NEW, "user": "lg-test-other", "name": "lg-test-other"})
u = users.get("lg-test-pw")
ok("success: 200, the cache told not to keep it", r.status_code == 200 and r.headers.get("Cache-Control") == "no-store", r.status_code)
ok("the new password works, the old does not", check_password_hash(u["hash"], NEW) and not check_password_hash(u["hash"], CUR))
ok("the old one is remembered first, five at most", check_password_hash(u["pw_old"][0], CUR) and len(u["pw_old"]) == 5)
ok("a name in the body is ignored: the other account is untouched", users.get("lg-test-other")["hash"] == before_other)
ok("every session of the account ended", S.ended == ["lg-test-pw"], S.ended)
ok("audited as password_changed_self, no password in it",
   any(e[0] == "password_changed_self" and NEW not in e[2] and CUR not in e[2] for e in A.events))
ev = json.load(open(os.path.join(tmp, "passkey_events.json")))["events"]
ok("the person's bell is told", any(e["what"] == "password" and e["user"] == "lg-test-pw" for e in ev), ev)
r = post({"password": NEW, "new": CUR, "new2": CUR})
ok("going back to the password just replaced: refused", r.status_code == 400, r.get_json())
with app.test_request_context("/api/account/password", method="POST", json={}):
    ok("the step-up gate asks for this route every time", stepup.rule_for("POST", "/api/account/password") == ("password", True))
ok("every role reaches it (auth.OWN_PATHS)", "/api/account/password" in auth.OWN_PATHS)
print(f"\n{checks - len(fails)} of {checks} own-password checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
