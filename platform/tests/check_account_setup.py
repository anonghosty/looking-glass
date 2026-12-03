#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Setting up the authenticator after an administrator's reset (auth.py enrol_submit) counts once: each set-up page is
bound to the account's authenticator version when it opened, and confirming one moves the version on, so a second
set-up page opened before it is refused and never replaces the authenticator just set up.
In-process on a temporary copy of the platform with made-up accounts; nothing real touched.
Run: .venv/bin/python tests/check_account_setup.py"""
import json
import os
import re
import secrets
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-account-setup")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SIGNIN_CHECK"] = "code"
os.environ["SLOW_REQUEST_S"] = "0"

from werkzeug.security import generate_password_hash  # noqa: E402

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
tmp = tempfile.mkdtemp(prefix="lg-account-setup-")
AUDIT = []
audit.add = lambda ev, **k: AUDIT.append((ev, k))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
AU["setup"].path = os.path.join(tmp, "setup_code")
sessions.s.clear(); throttle.fail.clear()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
NAME, ADMIN = RUN + "-person", RUN + "-admin"
PW = "Steady-Harbour-Lantern-63!"
H = generate_password_hash(PW)
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {
        # the person: the authenticator was reset by an administrator (none set), the account still active
        NAME: {"hash": H, "role": "analyst", "status": "active", "totp": None, "changed": 0, "created": 1,
               "pw_set_at": int(time.time()), "profile": {"full_name": "Check Person"}},
        ADMIN: {"hash": H, "role": "admin", "status": "active", "totp": "JBSWY3DPEHPK3PXP", "changed": 0, "created": 1,
                "pw_set_at": int(time.time()), "profile": {"full_name": "Check Admin"}}}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = {"User-Agent": "lg-check-account-setup"}


def open_setup():
    c = A.app.test_client()
    r = c.post("/login", data={"username": NAME, "password": PW}, headers=UA)
    m = re.search(rb"secret=([A-Z2-7]{16,})", r.data)
    return c, (m.group(1).decode() if m else None), r.status_code


older, secret_old, s1 = open_setup()
newer, secret_new, s2 = open_setup()
ok("two set-up pages open (each with its own secret)", secret_old and secret_new and secret_old != secret_new, (s1, s2))
now = int(time.time() // 30)
r = newer.post("/login", data={"step": "enrol", "code": auth.totp_at(secret_new, now)}, headers=UA)
ok("the newer page is confirmed: the authenticator is set up", r.status_code == 200 and (users.get(NAME) or {}).get("totp") == secret_new,
   r.status_code)
r = older.post("/login", data={"step": "enrol", "code": auth.totp_at(secret_old, now)}, headers=UA)
ok("the older page, confirmed after it, is refused", r.status_code in (401, 403, 409), r.status_code)
ok("…and the authenticator set up first is kept", (users.get(NAME) or {}).get("totp") == secret_new)
ok("…the refusal is in the audit log", any(e == "mfa_enrol_refused" and k.get("user") == NAME for e, k in AUDIT), AUDIT[-3:])
ok("the version moved on with the set-up", int((users.get(NAME) or {}).get("totp_ver") or 0) == 1)

print(f"\n{checks - len(fails)} of {checks} account set-up checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
