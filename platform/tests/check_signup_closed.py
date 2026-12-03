#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sign-up closed (REGISTRATION=0, the installer's default since 2026-11-28): people are refused, the installation's
own self-test is not.

The security retest the installer runs signs up its reserved test accounts (lg-selftest-..., with the automation key
from this computer). With sign-up closed it was refused before that was looked at, so every new default installation's
security check failed. Now:
- a person (any name, also the reserved prefix without the key, or the key from another computer) gets 403 closed
- the self-test (reserved prefix + the key, from this computer) reaches the authenticator step
- the sign-up page itself (GET) still says closed
In-process, on throwaway accounts and a throwaway data folder: no server, nothing of the installation touched.
Run: .venv/bin/python tests/check_signup_closed.py"""
import base64, json, os, re, secrets, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-signup-closed")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["REGISTRATION"] = "0"                    # sign-up closed for this check only
import app as A  # noqa: E402
import auth  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-signup-closed-")
AU = A.AUTH
users, sessions, throttle, audit, setup = AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["setup"]
saved = dict(users=(users.path, users.mtime, users.data), sessions=(sessions.path, dict(sessions.s)),
             throttle=(throttle.path, dict(throttle.fail)), audit=audit.add, setup=setup.path, profile=auth.profile_problem)
audit.add = lambda ev, **k: None
setup.path = os.path.join(tmp, "setup_code")
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
sessions.s.clear(); throttle.fail.clear()
auth.profile_problem = lambda *a, **k: None
KEY = base64.b32encode(os.urandom(20)).decode().rstrip("=")
ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the checks' reserved name, made once per run
with open(os.path.join(tmp, "users.json"), "w") as fh:          # an active administrator: sign-up is really closed
    json.dump({"users": {ADMIN: {"hash": generate_password_hash("Steady-Harbour-Lantern-63!"), "role": "admin",
                                       "status": "active", "totp": KEY, "changed": 0, "pw_set_at": int(time.time()),
                                       "profile": {"full_name": "Closed Admin", "email": "admin@example.org"}}}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
AKEY = open(os.path.join(PLAT, "data", "automation.key")).read().strip()     # read only, the copy's
HD = {"User-Agent": "lg-check-signup-closed"}
PW = "Bright-Ocean-Window-58!"


def post(name, key=None, far=False):
    h = dict(HD, **({"X-LG-Automation": key} if key else {}))
    env = {"REMOTE_ADDR": "198.51.100.7"} if far else {}
    form = {"username": name, "full_name": "Self Test", "organisation": "Looking Glass retest", "email": "t@example.org",
            "country": "GH", "password": PW, "password2": PW}
    return A.app.test_client().post("/register", data=form, base_url="https://localhost", headers=h, environ_base=env)


try:
    print("Sign-up closed: people are refused, the installation's own self-test is not")
    r = A.app.test_client().get("/register", base_url="https://localhost", headers=HD)
    ok("the sign-up page: 403, closed", r.status_code == 403 and "Registration is closed" in r.get_data(as_text=True), r.status_code)
    r = post("someone-new")
    ok("a person signing up: 403, closed", r.status_code == 403 and "Registration is closed" in r.get_data(as_text=True), r.status_code)
    r = post(auth.TEST_PREFIX + "x")
    ok("the reserved test prefix without the key: 403, closed", r.status_code == 403 and "Registration is closed" in r.get_data(as_text=True), r.status_code)
    r = post("someone-new", key=AKEY)
    ok("the key with an ordinary name: 403, closed (the exemption is for the self-test's names only)",
       r.status_code == 403 and "Registration is closed" in r.get_data(as_text=True), r.status_code)
    r = post(auth.TEST_PREFIX + "x", key="wrong-key")
    ok("the reserved prefix with a wrong key: 403, closed", r.status_code == 403, r.status_code)
    r = post(auth.TEST_PREFIX + "x", key=AKEY, far=True)
    # refused with 403 either way: "closed" here, or "Forbidden" earlier where ACCESS_MODE=local refuses other computers
    # at the front door (a test system); never a 200 (the authenticator step) or a 400 (the name rule)
    t_ = r.get_data(as_text=True)
    ok("the reserved prefix with the key from another computer: 403 (closed, or refused at the front door)",
       r.status_code == 403 and ("Registration is closed" in t_ or "Forbidden" in t_) and "secret=" not in t_, r.status_code)
    throttle.fail.clear()
    r = post(auth.TEST_PREFIX + "closed-check", key=AKEY)
    ok("the self-test (reserved prefix + the key, this computer): the authenticator step",
       r.status_code == 200 and re.search(r"secret=([A-Z2-7]+)", r.get_data(as_text=True)) is not None, r.status_code)
finally:
    users.path, users.mtime, users.data = saved["users"]
    sessions.path = saved["sessions"][0]; sessions.s.clear(); sessions.s.update(saved["sessions"][1])
    throttle.path = saved["throttle"][0]; throttle.fail.clear(); throttle.fail.update(saved["throttle"][1])
    audit.add, setup.path, auth.profile_problem = saved["audit"], saved["setup"], saved["profile"]
    shutil.rmtree(tmp, ignore_errors=True)

print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
