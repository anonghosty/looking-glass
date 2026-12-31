#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A known browser may still sign in while its address is locked (known_browsers.py), and nothing else changes by it.
1. it becomes known only after the password and the second step; the cookie, and what the server keeps
2. at a locked address it gets the form and signs in; every other visitor gets what they got before, whatever they send
3. its tries have a count of their own, one for all known browsers of the account, and an end
4. everything that ends the account's sessions, or removes a passkey, ends it; signing out does not
5. a new token at each sign-in; two people on one browser; the file missing, damaged or not writable
In-process on a temporary copy of the platform with made-up accounts; no database, no network.
Run: ./tests/check_known_browsers.py"""
import concurrent.futures
import json
import logging
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-known-browsers")
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", SIGNIN_CHECK="code", SLOW_REQUEST_S="0",
                  ACCESS_MODE="private", VIEWER_NETWORKS="198.51.100.0/24,203.0.113.0/24", ALLOWED_HOSTS="lg.test")
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(PLAT)     # no database: decided before app is imported
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions is tested in check_stepup.py
import auth  # noqa: E402
import known_browsers as KB  # noqa: E402
import signin_assets  # noqa: E402
from flask import Flask  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


# inside the folder of the platform's copy: lg_inproc.platform_copy's watcher removes both when this process has ended
tmp = tempfile.mkdtemp(prefix="lg-known-browsers-", dir=os.path.dirname(PLAT))
data = os.path.join(tmp, "data")
os.makedirs(data)
users, sessions, throttle, audit = (A.AUTH[k] for k in ("users", "sessions", "throttle", "audit"))
store = auth.PASSKEYS["store"]
known = next(c.cell_contents for c in A.AUTH["forget_browsers"].__closure__ if isinstance(c.cell_contents, KB.Store))
FILE = known.path = os.path.join(data, KB.FILE)
users.path, users.mtime = os.path.join(data, "users.json"), None
for thing, filename in ((sessions, "sessions.json"), (throttle, "login_counters.json"), (A.AUTH["roles"], "roles.json"),
                        (A.AUTH["setup"], "setup_code"), (store, "passkeys.json")):
    thing.path = os.path.join(data, filename)
audited = []
audit.add = lambda ev, **k: audited.append((ev, k))
shift = [0.0]
auth._now = lambda: time.time() + shift[0]
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ADMIN, WHO, OTHER = RUN + "-admin", RUN + "-person", RUN + "-other"
PW, NEW, RECOVERY = "Steady-Harbour-Lantern-63!", "Fresh-Kettle-Morning-58!", "ab12-cd34-ef56"
HASH, RHASH = auth.generate_password_hash(PW), auth.generate_password_hash(RECOVERY)
SECRET = {n: auth.totp_new_secret() for n in (ADMIN, WHO, OTHER)}
SHARED, FAR = "203.0.113.7", "198.51.100.9"               # the locked address, and one nobody locked
COOKIE = "__Host-lg_known"


def reset():
    shift[0] = 0.0
    acc = {n: {"hash": HASH, "role": "admin" if n == ADMIN else "analyst", "status": "active", "totp": SECRET[n], "changed": 0, "created": 1,
               "recovery": [RHASH], "pw_set_at": int(time.time()), "sessions_mark": secrets.token_hex(8)} for n in SECRET}
    with open(users.path, "w", encoding="utf-8") as fh:
        json.dump({"users": acc}, fh)
    with open(store.path, "w", encoding="utf-8") as fh:
        json.dump({"users": {WHO: [{"id": c * 20, "pk": "x", "count": 0, "name": "Key"} for c in "ab"]}}, fh)
    if os.path.lexists(FILE):
        os.unlink(FILE)
    sessions.s.clear()
    throttle.fail.clear()
    audited.clear()
    users.mtime = None
    users.all()


def ask(c, method, path, ip=FAR, **kw):
    kw["headers"] = {"User-Agent": "lg-check-known-browsers", **kw.get("headers", {})}
    return c.open(path, method=method, base_url="https://lg.test", environ_overrides={"REMOTE_ADDR": ip}, **kw)


def code_of(name):
    """A code that was not used: the account forgets the last one."""
    with users.lock:
        users.mtime = None
        users._load()
        users.data["users"][name]["totp_last"] = None
        users.save()
    return auth.totp_at(SECRET[name], int(time.time() // 30))      # a code is asked of the real clock, whatever `shift` says


def token(c):
    k = c.get_cookie(COOKIE, domain="lg.test")
    return k.value if k else None


def browser(value=None):
    c = A.app.test_client()
    if value is not None:
        c.set_cookie(COOKIE, value, domain="lg.test", secure=True)
    return c


def step1(c, name=WHO, pw=PW, ip=FAR):
    return ask(c, "POST", "/login", ip, data={"username": name, "password": pw})


def sign_in(c=None, name=WHO, pw=PW, ip=FAR, code=None):
    """(the browser, the last answer, whether a session was opened)."""
    c = c or browser()
    r = step1(c, name, pw, ip)
    if r.status_code == 200:
        r = ask(c, "POST", "/login", ip, data={"step": "mfa", "code": code or code_of(name)})
    return c, r, "__Host-lg_session=" in " ".join(r.headers.getlist("Set-Cookie"))


def lock(ip=SHARED):
    throttle.fail[(auth.addr_key(ip), None)] = [auth._now()] * throttle.address_fails


def opens(c, name=WHO, pw=PW):
    """Does this browser get in from the locked address?"""
    return sign_in(c, name, pw, SHARED)[2]


def shape(r):
    """An answer without what is new in every page."""
    return r.status_code, re.sub(r'nonce[-="\w+/]*|\d+ minutes?', "", r.get_data(as_text=True)), sorted(k for k, _ in r.headers)


def post(c, path, body):
    s = sessions.s.get(auth._h(c.get_cookie("__Host-lg_session", domain="lg.test").value)) or {}
    return ask(c, "POST", path, json=body, headers={"X-CSRF-Token": s.get("csrf", "")})


print("1. When a browser becomes known")
reset()
c, r, _ = sign_in(code="000000")
ok("the right password and a wrong code: no cookie, no file", r.status_code == 401 and not token(c) and not os.path.exists(FILE), r.status_code)
c, r, inside = sign_in(c)
line = next((h for h in r.headers.getlist("Set-Cookie") if h.startswith(COOKIE + "=")), "")
ok("after the code: a cookie no script reads, for this site and HTTPS only, 90 days",
   inside and all(x in line for x in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/", f"Max-Age={90 * 86400}")), line[len(COOKIE) + 45:])
kept = open(FILE, encoding="utf-8").read()
ok("the server keeps its hash, not the token, and no address or browser name; the file is its owner's only",
   token(c) not in kept and auth._h(token(c)) in kept and FAR not in kept and "lg-check" not in kept and stat.S_IMODE(os.stat(FILE).st_mode) == 0o600)
said = [k["detail"] for e, k in audited if e == "login"]
ok("the audit log says that it is known now", len(said) == 1 and "this browser is known" in said[0], audited)
os.environ["MFA_REQUIRED"] = "0"                 # a closed lab: the password alone
try:
    base = os.path.join(tmp, "no-code")
    os.makedirs(os.path.join(base, "data"))
    acc = json.load(open(users.path, encoding="utf-8"))
    acc["users"][WHO]["totp"] = None
    json.dump(acc, open(os.path.join(base, "data", "users.json"), "w", encoding="utf-8"))
    lab = Flask("lab", root_path=PLAT)
    auth.install(lab, base, logging.getLogger("lab"))
    signin_assets.install(lab, {"base_dir": PLAT})
    r = ask(lab.test_client(), "POST", "/login", data={"username": WHO, "password": PW})
finally:
    del os.environ["MFA_REQUIRED"]
got = " ".join(r.headers.getlist("Set-Cookie"))
ok("an account without a second step (MFA_REQUIRED=0): signed in, not known", "__Host-lg_session=" in got and COOKIE + "=" not in got, got[:80])

print("2. At a locked address")
reset()
mine, _, _ = sign_in()
anna = token(mine)
lock()
r = ask(browser(anna), "GET", "/login?form=signin", SHARED)
ok("a known browser gets the form", r.status_code == 200 and b'name="password"' in r.get_data() and b"Too many failed" not in r.get_data(), r.status_code)
audited.clear()
ok("...and signs in with the password and the code; the audit log says from where", opens(browser(anna)) and "known to this account while its address was locked"
   in " ".join(k.get("detail", "") for e, k in audited if e == "login"), audited)
reset()
mine, _, _ = sign_in()
anna = token(mine)
gone, _, _ = sign_in(name=OTHER)
A.AUTH["forget_browsers"](OTHER)
lock()
card, refused = shape(ask(browser(), "GET", "/login", SHARED)), shape(step1(browser(), ip=SHARED))
ok("(without a cookie: the card, and the try refused)", card[0] == refused[0] == 429 and "Too many failed" in card[1] and "Too many failed" in refused[1])
for label, value in (("a made-up token", secrets.token_urlsafe(32)), ("one letter cut", anna[:-1]), ("its hash", auth._h(anna)), ("empty", ""),
                     ("10,000 letters", anna + "x" * 10000), ("not ASCII", "\u00e9" * 20), ("one that was ended", token(gone))):
    b = browser(value)
    ok(f"{label}: exactly the answers of a browser without one", shape(ask(b, "GET", "/login", SHARED)) == card and shape(step1(b, ip=SHARED)) == refused)
two = ask(browser(), "GET", "/login", SHARED, headers={"Cookie": f"{COOKIE}=made-up; {COOKIE}={secrets.token_urlsafe(9)}"})
ok("two cookies of the name, both wrong: the card", shape(two) == card)
audited.clear()
r = step1(browser(anna), OTHER, ip=SHARED)
ok("another account's name from a known browser: refused, its password not tried", r.status_code == 429 and [e for e, _ in audited] == ["login_locked"], audited)
ok("sign-up and the reset page stay closed to it", all(ask(browser(anna), "GET", p, SHARED).status_code == 429 for p in ("/register", "/forgot")))
used, real = [], known.names
known.names = lambda *a: used.append(1) or real(*a)
try:
    ask(browser(anna), "GET", "/login", FAR)
    step1(browser(anna))
finally:
    known.names = real
ok("where nothing is locked the cookie is not even looked up", not used, used)
throttle.fail.clear()
throttle.fail[(SHARED, WHO)] = [auth._now()] * throttle.account_fails
ok("the name alone locked from there: a known browser gets in, another does not", opens(browser(anna)) and not opens(browser()))

print("3. Its own count")
reset()
first, second = (token(sign_in()[0]) for _ in range(2))
lock()
wrong = [step1(browser(t), pw="Wrong-Guess-Again-41!", ip=SHARED).status_code for t in ([first, second] * throttle.account_fails)[:throttle.account_fails]]
ok("wrong passwords from two known browsers fill one count", set(wrong) == {401} and not opens(browser(first)) and not opens(browser(second)), wrong)
ok("...then they get the card, like everybody", shape(ask(browser(first), "GET", "/login", SHARED))[1] == shape(ask(browser(), "GET", "/login", SHARED))[1])
ok("...another address is not locked by it", sign_in(browser())[2])
reset()
first = token(sign_in()[0])
lock()
for value in (None, "made-up", secrets.token_urlsafe(32)) * throttle.account_fails:
    step1(browser(value), pw="Wrong-Guess-Again-41!", ip=SHARED)
ok("tries without a known browser never touch that count", (KB.seat(WHO), WHO) not in throttle.fail and opens(browser(first)))
second = token(sign_in()[0])
for _ in range(throttle.account_fails):
    step1(browser(second), pw="Wrong-Guess-Again-41!", ip=SHARED)
shift[0] = throttle.account_window + 5
throttle.fail.pop((SHARED, None), None)
lock()
ok("...and it ends by itself", opens(browser(second)))
reset()
first = token(sign_in()[0])
lock()
throttle.fail[(KB.seat(WHO), WHO)] = [auth._now()] * throttle.account_fails
held = not opens(browser(first))
throttle.unlock(FAR, WHO)
ok("an administrator's lift of the account's lock lifts it", held and opens(browser(first)))
reset()
first = token(sign_in()[0])
lock()
with concurrent.futures.ThreadPoolExecutor(20) as pool:
    codes = list(pool.map(lambda _: step1(browser(first), pw="Wrong-Guess-Again-41!", ip=SHARED).status_code, range(40)))
ok("40 wrong tries at once: no more get through than the threads that asked together", codes.count(401) < 40 and not opens(browser(first)), codes)
throttle2 = auth.Throttle(throttle.path, known=lambda n: n == WHO)
ok("the count outlives a restart", throttle2.locked(KB.seat(WHO), WHO))
ok("...and is no address in the list of locks", not [x for x in throttle.lockouts() if "known" in x["ip"]], throttle.lockouts())

print("4. What ends it")


def by_admin(action, **more):
    return post(sign_in(name=ADMIN)[0], "/api/admin/users/change", {"name": WHO, "action": action, **more}).status_code == 200


def of_session():
    s = next(x for x in sessions.list() if x["user"] == WHO)
    return post(sign_in(name=ADMIN)[0], f"/api/admin/sessions/{s['id']}/end", {}).status_code == 200


def reset_page():
    return ask(browser(), "POST", "/forgot", data={"username": WHO, "code": code_of(WHO), "recovery": RECOVERY, "password": NEW, "password2": NEW}).status_code == 302


ENDS = (("their own new password", lambda c: post(c, "/api/account/password", {"password": PW, "new": NEW, "new2": NEW}).status_code == 200),
        ("the reset page", lambda _c: reset_page()), ("another role", lambda _c: by_admin("role", role="external")),
        ("Disable", lambda _c: by_admin("revoke")), ("Disable and Restore", lambda _c: by_admin("revoke") and by_admin("restore")),
        ("Reset authenticator", lambda _c: by_admin("reset_mfa")), ("Delete", lambda _c: by_admin("delete")),
        ("End sessions", lambda _c: by_admin("kick")), ("one session ended by an administrator", lambda _c: of_session()),
        ("passkeys reset by an administrator", lambda _c: post(sign_in(name=ADMIN)[0], "/api/admin/users/passkeys/reset", {"name": WHO}).status_code == 200),
        ("a passkey removed", lambda c: post(c, "/api/passkeys/" + "a" * 16 + "/remove", {}).status_code == 200),
        ("Forget them all", lambda c: post(c, KB.ROUTE, {}).get_json() == {"ok": True, "browsers": 0}))
for label, end in ENDS:
    reset()
    c, _, _ = sign_in()
    mark = token(c)
    lock()
    before = ask(browser(mark), "GET", "/login", SHARED).status_code
    done = end(c)
    ok(f"{label}: no longer known", before == 200 and done and ask(browser(mark), "GET", "/login", SHARED).status_code == 429
       and not opens(browser(mark), pw=NEW if "password" in label or "page" in label else PW), (before, done))
reset()
c, _, _ = sign_in()
mark = token(c)
ask(c, "POST", "/logout")
ask(c, "GET", "/logout")
lock()
ok("a normal sign-out keeps it", opens(browser(mark)))
reset()
mark = token(sign_in()[0])
seen = []
for shift[0] in (KB.KEEP_S - 60, KB.KEEP_S + 60):
    lock()
    seen.append(ask(browser(mark), "GET", "/login", SHARED).status_code)
ok("90 days without a sign-in end it, not a minute before", seen == [200, 429] and not opens(browser(mark)), seen)
reset()
c, _, _ = sign_in()
with users.lock:
    users._load()
    users.data["users"][WHO]["sessions_mark"] = secrets.token_hex(8)      # what the server's commands do (auth.end_sessions)
    users.save()
lock()
ok("a change made on the server ends it", not opens(browser(token(c))))
r = ask(browser(), "POST", KB.ROUTE, json={})
ok("nobody signed in: no count and nothing to forget", r.status_code in (401, 403) and ask(browser(), "GET", KB.ROUTE).status_code == 401, r.status_code)

print("5. New tokens, two people, the file")
reset()
c, _, _ = sign_in()
old = token(c)
sign_in(c)
lock()
ok("each sign-in gives a new one, and the old one is worth nothing", token(c) != old and not opens(browser(old)) and opens(browser(token(c))))
reset()
planted = secrets.token_urlsafe(32)
c = browser(planted)
sign_in(c)
lock()
ok("one planted before the sign-in is not taken over", token(c) != planted and not opens(browser(planted)))
reset()
c, _, _ = sign_in()
sign_in(c, OTHER)
both = token(c)
lock()
ok("two people on one browser: known to both", opens(c, WHO) and opens(c, OTHER))
reset()
c, _, _ = sign_in()
for _ in range(KB.PER_ACCOUNT + 2):
    shift[0] += 1
    last, _, _ = sign_in()
n = ask(last, "GET", KB.ROUTE).get_json()
lock()
ok("the eleventh browser takes the place of the one longest unused", n == {"browsers": KB.PER_ACCOUNT} and not opens(browser(token(c))) and opens(browser(token(last))), n)
for label, text in (("missing", None), ("damaged", "{"), ("another shape", '{"browsers": [1]}'), ("a damaged entry", '{"browsers": {"x": {"y": 1}}}')):
    reset()
    c, _, _ = sign_in()
    if text is None:
        os.unlink(FILE)
    else:
        with open(FILE, "w", encoding="utf-8") as fh:
            fh.write(text)
    lock()
    ok(f"the file {label}: no browser is known, and signing in elsewhere works", not opens(browser(token(c))) and sign_in()[2])
reset()
real = known._save


def full(_rows):
    raise OSError(28, "No space left on device")


known._save = full
try:
    c, _, inside = sign_in()
finally:
    known._save = real
ok("the disk is full: signed in all the same, without a cookie", inside and not token(c))
ok("it is in no backup", 'data/known_browsers.json*"' in open(os.path.join(PLAT, "manage", "backup.sh"), encoding="utf-8").read())

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
shutil.rmtree(tmp, ignore_errors=True)
os._exit(1 if fails else 0)
