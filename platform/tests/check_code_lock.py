#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Wrong authenticator codes are counted per account across every address (auth.Throttle), and an IPv6 address counts by
its /64 for the address counters.

- LOGIN_CODE_FAILS (10, 5..50) wrong codes within LOGIN_CODE_WINDOW_MIN (60, 15..1440) minutes, from any number of
  addresses, stop the sign-in's authenticator step for that account; the lock ends after its window, an administrator
  can see it on Admin (lockouts) and lift it (unlock), and the per-address lock a passkey sign-in uses is not touched
- wrong codes on the reset page (/forgot) are counted apart: they stop the reset with the authenticator for the account,
  never its sign-in; after 10 of them an administrator's allowed reset ends (audited) and must be allowed again
- the counters are kept across a restart, and their keys are account names, never a typed value
- wrong codes followed by the right one in the same sign-in step from the same address are typos: not reported to the
  person or the bell; a wrong code from another address or from an earlier step still is; the lock counts them all
- IPv6: one /64 is one address for the counters; an IPv4-mapped IPv6 address is its IPv4 address
In-process on a temporary copy of the platform: made-up accounts, documentation addresses, nothing real touched.
Run: .venv/bin/python tests/check_code_lock.py"""
import base64
import atexit
import json
import os
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-code-lock")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "public"                  # sign-ins from several (documentation) addresses
os.environ["SIGNIN_CHECK"] = "code"                   # the authenticator code at sign-in (no passkeys in force)
os.environ["ALLOW_INSECURE_REMOTE_LOGIN"] = "1"       # the test client speaks plain HTTP
os.environ["SLOW_REQUEST_S"] = "0"
for k in ("LOGIN_CODE_FAILS", "LOGIN_CODE_WINDOW_MIN", "LOGIN_ACCOUNT_FAILS", "LOGIN_ADDRESS_FAILS"):
    os.environ.pop(k, None)

from werkzeug.security import generate_password_hash  # noqa: E402

import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def safely(fn, default=None):
    try:
        return fn()
    except Exception as e:                       # noqa: BLE001 (a missing method on an older version: a FAIL line)
        return ("error", f"{type(e).__name__}: {e}") if default is None else default


print("== the throttle on its own")
t = auth.Throttle()
ok("defaults: 10 wrong codes in 60 minutes per account", (getattr(t, "code_fails", None), getattr(t, "code_window", None)) == (10, 3600),
   (getattr(t, "code_fails", None), getattr(t, "code_window", None)))
os.environ.update(LOGIN_CODE_FAILS="1", LOGIN_CODE_WINDOW_MIN="1")
lo = auth.Throttle()
os.environ.update(LOGIN_CODE_FAILS="999", LOGIN_CODE_WINDOW_MIN="99999")
hi = auth.Throttle()
os.environ.pop("LOGIN_CODE_FAILS"); os.environ.pop("LOGIN_CODE_WINDOW_MIN")
ok("within bounds: at least 5 / 15 minutes, at most 50 / 24 hours",
   (getattr(lo, "code_fails", None), getattr(lo, "code_window", None), getattr(hi, "code_fails", None), getattr(hi, "code_window", None))
   == (5, 900, 50, 86400))
ok("the old records are kept as long as the code window", t.sweeper.longest >= getattr(t, "code_window", 10**9))
ADDR = [f"192.0.2.{i}" for i in range(10, 22)]
for ip in ADDR[:9]:
    safely(lambda ip=ip: t.code_failed("grace"))
ok("9 wrong codes from 9 addresses: not locked yet", safely(lambda: t.code_locked("grace")) is False)
safely(lambda: t.code_failed("grace"))
ok("the 10th, from a 10th address: the account's codes are locked", safely(lambda: t.code_locked("grace")) is True)
ok("…while no single address is locked (each tried once): a passkey sign-in still goes through",
   not any(t.locked(ip, "grace") for ip in ADDR))
L = safely(lambda: t.lockouts(), [])
row = next((x for x in L if x.get("kind") == "code"), None)
ok("Admin's list of locks shows it: kind code, the account, 10 failures, every address", bool(row) and row["name"] == "grace"
   and row["failures"] == 10 and row["ip"] == getattr(auth.Throttle, "EVERY_ADDRESS", "?"), L)
ok("…another account is not locked", safely(lambda: t.code_locked("rachel")) is False)
ok("an administrator lifts it: unlock with the address lockouts() gave and the name",
   safely(lambda: t.unlock(row["ip"] if row else "0.0.0.0", "grace"), 0) >= 1 and safely(lambda: t.code_locked("grace")) is False)
for _ in range(10):
    safely(lambda: t.code_failed("grace"))
real_now = auth._now
try:
    auth._now = lambda: real_now() + 3601
    ok("the lock ends on its own after the window (60 minutes)", safely(lambda: t.code_locked("grace")) is False)
finally:
    auth._now = real_now
for _ in range(10):
    safely(lambda: t.code_failed("grace", reset=True))
ok("wrong codes on the reset page are counted apart: the reset is locked, the sign-in is not",
   safely(lambda: t.code_locked("grace", reset=True)) is True and safely(lambda: t.code_locked("grace")) is False)
ok("…and listed as kind code-reset", any(x.get("kind") == "code-reset" for x in safely(lambda: t.lockouts(), [])))
ok("there is no way to clear the count with a right code (it slides: each wrong code ages out after the window)",
   not hasattr(t, "code_ok"))
tl = safely(lambda: t.take_tally("grace"), None)
ok("the account's tally holds every wrong code since its last sign-in (sign-in and reset page)", isinstance(tl, dict)
   and tl.get("n") == 30, tl)
ok("…taken once (at sign-in), and the sliding count stays", safely(lambda: t.take_tally("grace"), "x") is None
   and safely(lambda: t.code_count("grace", reset=True)) == 10)

print("== kept across a restart, never a typed value")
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

d = _tmp(tempfile.mkdtemp(prefix="lg-code-lock-"))
p = os.path.join(d, "login_counters.json")
accounts = {"kofi"}
t = auth.Throttle(p, known=lambda n: n.lower() in accounts)
for _ in range(10):
    safely(lambda: t.code_failed("kofi"))
typed = "Typed-Value-" + secrets.token_hex(4)
safely(lambda: t.code_failed(typed))
t2 = auth.Throttle(p, known=lambda n: n.lower() in accounts)
ok("after a restart the account's codes are still locked", safely(lambda: t2.code_locked("kofi")) is True)
raw = open(p, encoding="utf-8").read()
ok("a typed name that is no account is not counted and never written", typed.lower() not in raw.lower() and typed not in raw)

print("== IPv6 counts by its /64, IPv4-mapped as IPv4")
ak = getattr(auth, "addr_key", lambda ip: ip)
ok("two addresses of one /64 are one counter address", ak("2001:db8:1:2::10") == ak("2001:db8:1:2:ffff::20") == "2001:db8:1:2::")
ok("…another /64 is another", ak("2001:db8:1:3::1") != ak("2001:db8:1:2::1"))
ok("an IPv4-mapped address is its IPv4 address; IPv4 unchanged; this computer's ::1 stays ::1",
   ak("::ffff:192.0.2.5") == "192.0.2.5" and ak("198.51.100.7") == "198.51.100.7" and ak("::1") == "::1")
t = auth.Throttle()
for i in range(5):
    t.failed(f"2001:db8:aa:bb::{i + 1:x}", "ama")
ok("5 wrong passwords from 5 addresses of one /64: that account is locked from the whole /64",
   t.locked("2001:db8:aa:bb::99", "ama") and not t.locked("2001:db8:aa:bc::1", "ama"))
for i in range(20):
    t.failed(f"2001:db8:cc:dd:{i:x}::1", f"n{i}")
ok("20 failures from one /64 lock the address (the whole /64)", t.locked("2001:db8:cc:dd:abcd::5", "someone"))
L = t.lockouts()
ok("Admin's list names the /64", any(x.get("range") == "2001:db8:cc:dd::/64" for x in L), L)
ok("…and Unlock with the address shown lifts it", t.unlock("2001:db8:cc:dd::") >= 1 and not t.locked("2001:db8:cc:dd::5", "x"))
for _ in range(5):
    t.failed("::ffff:203.0.113.9", "esi")
ok("an IPv4-mapped address locks its IPv4 address", t.locked("203.0.113.9", "esi"))
t.count(("register", "2001:db8:ee::1"), 3600, add=True)
ok("the labelled counters (sign-ups) count the /64 too", t.count(("register", "2001:db8:ee::2"), 3600) == 1)

print("== in the running app: sign-in, step-up and reset")
import app as A  # noqa: E402

AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
tmp = _tmp(tempfile.mkdtemp(prefix="lg-code-lock-app-"))
AUDIT = []
audit.add = lambda ev, **k: AUDIT.append((ev, k))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
AU["setup"].path = os.path.join(tmp, "setup_code")
sessions.s.clear(); throttle.fail.clear()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
U1, U2, U3, U4 = RUN + "-a", RUN + "-b", RUN + "-c", RUN + "-d"
U5, U6, U7, U8, U9 = RUN + "-e", RUN + "-f", RUN + "-g", RUN + "-h", RUN + "-i"
PW = "Steady-Harbour-Lantern-63!"
SECRET = {n: base64.b32encode(os.urandom(20)).decode().rstrip("=") for n in (U1, U2, U3, U4, U5, U6, U7, U8, U9)}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {n: {"hash": generate_password_hash(PW), "role": "analyst", "status": "active", "totp": SECRET[n],
                             "changed": 0, "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": "Check Person"}}
                         for n in SECRET}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = {"User-Agent": "lg-check-code-lock"}


def wrong(name):
    c = int(time.time() // 30)
    right = {auth.totp_at(SECRET[name], s) for s in (c - 1, c, c + 1)}
    return next(f"{x:06d}" for x in range(123456, 999999, 7919) if f"{x:06d}" not in right)


def code_step(data):
    """The page is the authenticator step: the card's data-view (as check_fix_b13.py) and its form rendered. Never a
    plain search for 'data-v="mfa"': the page carries auth.css whole (signin_assets.py, since 2026-12-08), whose
    selectors name every step, so that text is on every sign-in page."""
    import re
    card = re.search(rb'<div class="auth-card" id="authCard" data-view="([a-z]+)"', data)
    return bool(card and card.group(1) == b"mfa" and re.search(rb'<form class="auth-view" data-v="mfa"', data))


def signin(ip, name, code):
    c, env = A.app.test_client(), {"REMOTE_ADDR": ip}
    r = c.post("/login", data={"username": name, "password": PW}, headers=UA, environ_base=env)
    if not code_step(r.data):
        return r, False
    return c.post("/login", data={"step": "mfa", "code": code}, headers=UA, environ_base=env), True


def signed_in(r):
    """The session opened: straight to the welcome, or first the page telling of wrong codes, leading there."""
    cookie = "lg_session=" in " ".join(r.headers.getlist("Set-Cookie"))
    return cookie and ((r.status_code in (302, 303) and "/welcome" in r.headers.get("Location", ""))
                       or (r.status_code == 200 and b'href="/welcome' in r.data))


for ip in ADDR[:10]:
    signin(ip, U1, wrong(U1))
ok("10 wrong codes at sign-in from 10 addresses: the account's codes are locked",
   safely(lambda: throttle.code_locked(U1)) is True, safely(lambda: throttle.code_count(U1)))
c_now = int(time.time() // 30)
r, reached = signin(ADDR[10], U1, auth.totp_at(SECRET[U1], c_now))
ok("…an 11th address with the RIGHT code is still refused (429), saying an administrator can lift it",
   r.status_code == 429 and b"administrator" in r.data, (r.status_code, reached))
ok("…written to the audit log", any(e == "login_code_locked" for e, _ in AUDIT) and any(e == "login_locked" for e, _ in AUDIT))
ok("…no single address is locked by it (the passkey sign-in asks only that one)", not throttle.locked(ADDR[11], U1))
src = open(os.path.join(os.path.dirname(HERE), "auth.py"), encoding="utf-8").read()
pk = src[src.find("def passkey_submit"):src.find("def expired_submit")]
ok("…and the passkey step never asks the code count", pk and "code_locked" not in pk)
throttle.unlock(getattr(auth.Throttle, "EVERY_ADDRESS", "0.0.0.0"), U1)
time.sleep(0)
c_now = int(time.time() // 30)
r, reached = signin(ADDR[11], U1, auth.totp_at(SECRET[U1], c_now + 1))
ok("after an administrator lifts it, the right code signs in (first the notice of the wrong codes, then on)",
   signed_in(r), (r.status_code, reached))


def forgot(ip, name):
    c = A.app.test_client()
    code = wrong(name) if name in SECRET else "123456"
    return c.post("/forgot", data={"mode": "self", "username": name, "code": code, "recovery": "0000-0000-0000",
                                   "password": "Another-Harbour-Lantern-64?", "password2": "Another-Harbour-Lantern-64?"},
                  headers=UA, environ_base={"REMOTE_ADDR": ip})


for ip in ADDR[:10]:
    forgot(ip, U2)
ok("10 wrong codes on the reset page from 10 addresses: the reset is locked for that account",
   safely(lambda: throttle.code_locked(U2, reset=True)) is True)
ok("…the account's sign-in is not (a stranger on /forgot cannot lock it out)", safely(lambda: throttle.code_locked(U2)) is False)
r, reached = signin(ADDR[11], U2, auth.totp_at(SECRET[U2], int(time.time() // 30)))
ok("…and it signs in with its right code", signed_in(r) and reached, (r.status_code, reached))
r = forgot(ADDR[11], "no-such-" + RUN)
ok("an unknown name gets the same answer as an account (401, nothing told)", r.status_code == 401, r.status_code)

with users.lock:
    users._load()
    users.data["users"][U3]["reset_allowed_until"] = int(time.time()) + 86400
    users.save()
for ip in ADDR[:10]:
    forgot(ip, U3)
ok("an administrator's allowed reset ends after 10 wrong codes", not (users.get(U3) or {}).get("reset_allowed_until"),
   (users.get(U3) or {}).get("reset_allowed_until"))
ok("…audited, so the administrator allows it again if needed", any(e == "reset_allowance_cancelled" and k.get("user") == U3 for e, k in AUDIT))
rq = (users.get(U3) or {}).get("reset_requested") or {}
ok("…back on the administrators' list of reset requests, saying why", "cancelled after 10 wrong codes" in str(rq.get("why")), rq)
ok("…and kept for the Admin page and the bell (reset_cancelled)", ((users.get(U3) or {}).get("reset_cancelled") or {}).get("wrong") == 10,
   (users.get(U3) or {}).get("reset_cancelled"))
with throttle.lock:                      # the reset page's lock has passed (its window), the cancellation stays
    throttle.fail.pop((getattr(auth.Throttle, "CODE_RESET", "code-reset"), U3.lower()), None)
c = A.app.test_client()
r = c.post("/forgot", data={"mode": "self", "username": U3, "code": auth.totp_at(SECRET[U3], int(time.time() // 30)),
                            "recovery": "", "password": "Another-Harbour-Lantern-64?", "password2": "Another-Harbour-Lantern-64?"},
           headers=UA, environ_base={"REMOTE_ADDR": ADDR[11]})
ok("the person, back with a right code, is told the allowed reset was cancelled and why", r.status_code == 401
   and b"was cancelled after" in r.data, (r.status_code, r.data[-300:]))
r = forgot(ADDR[11], "no-such-" + RUN)
# the sentence itself, as above: since row 27c /forgot carries the passkey script, whose own message has "was cancelled"
ok("…someone with no right code is not (the usual answer)", b"was cancelled after" not in r.data)

print("== a right code does not clear the count (it slides)")
for ip in ADDR[:9]:
    signin(ip, U4, wrong(U4))
ok("9 wrong codes for an account from 9 addresses", safely(lambda: throttle.code_count(U4)) == 9)
r, reached = signin(ADDR[9], U4, auth.totp_at(SECRET[U4], int(time.time() // 30)))
ok("the real person signs in with the right code", signed_in(r) and reached, (r.status_code, reached))
ok("…and is told: 9 wrong codes since the last sign-in, from 9 addresses, change the password if not them",
   r.status_code == 200 and b"9 wrong authenticator codes were entered for your account since you last signed in, from 9 addresses"
   in r.data and b"change your password" in r.data, r.data[-400:])
ok("…written to the audit log", any(e == "wrong_codes_reported" and k.get("user") == U4 for e, k in AUDIT))
ok("…kept for the administrators' bell (5 or more)", ((users.get(U4) or {}).get("wrong_codes_seen") or {}).get("n") == 9,
   (users.get(U4) or {}).get("wrong_codes_seen"))
ok("the sign-in did not clear the count: still 9", safely(lambda: throttle.code_count(U4)) == 9, safely(lambda: throttle.code_count(U4)))
signin(ADDR[10], U4, wrong(U4))
ok("so the next wrong code (the 10th in the window) locks: 9 + 9 never stays under the limit", safely(lambda: throttle.code_locked(U4)) is True)
r, reached = signin(ADDR[11], U4, auth.totp_at(SECRET[U4], int(time.time() // 30) + 1))
ok("…the right code is refused until the window has passed", r.status_code == 429, r.status_code)

print("== typos in the same step from the same address are not reported (the lock still counts them)")


def same_step(ip, name, codes):
    """One sign-in: the password, then each code in turn in the SAME authenticator step (one browser, one address)."""
    c, env = A.app.test_client(), {"REMOTE_ADDR": ip}
    c.post("/login", data={"username": name, "password": PW}, headers=UA, environ_base=env)
    r = None
    for code in codes:
        r = c.post("/login", data={"step": "mfa", "code": code}, headers=UA, environ_base=env)
    return r


AUDIT.clear()
r = same_step(ADDR[0], U5, [wrong(U5), auth.totp_at(SECRET[U5], int(time.time() // 30))])
ok("one typo, then the right code in the same step: signed in with no notice (straight to the welcome)",
   signed_in(r) and r.status_code in (302, 303), (r.status_code, r.data[-300:]))
ok("…nothing reported to the person, the audit log or the bell", not any(e == "wrong_codes_reported" for e, _ in AUDIT)
   and not (users.get(U5) or {}).get("wrong_codes_seen"), (users.get(U5) or {}).get("wrong_codes_seen"))
ok("…while the lock's count keeps the typo", safely(lambda: throttle.code_count(U5)) == 1, safely(lambda: throttle.code_count(U5)))
signin(ADDR[1], U6, wrong(U6))                  # address A: a step that never succeeds
r, reached = signin(ADDR[2], U6, auth.totp_at(SECRET[U6], int(time.time() // 30)))   # address B: the right code
ok("a wrong code from address A, then the right code from address B: the person is told (1 wrong code)",
   r.status_code == 200 and b"wrong authenticator code" in r.data and signed_in(r), (r.status_code, r.data[-300:]))
signin(ADDR[3], U7, wrong(U7))                  # an earlier step from this address that never succeeded
r = same_step(ADDR[3], U7, [wrong(U7), auth.totp_at(SECRET[U7], int(time.time() // 30))])
ok("an earlier step that never succeeded, from the same address: still reported (that code only)",
   r.status_code == 200 and ((users.get(U7) or {}).get("wrong_codes_seen") or {}).get("n") == 1,
   (r.status_code, (users.get(U7) or {}).get("wrong_codes_seen")))
ok("…and the lock's count keeps both", safely(lambda: throttle.code_count(U7)) == 2, safely(lambda: throttle.code_count(U7)))
print("== the notice page: its Continue link cannot be set by the caller; the session is the full one")
import html as _html  # noqa: E402
from urllib.parse import unquote as _unq  # noqa: E402


def notice_with_next(name, nxt, ip_wrong, ip_right):
    signin(ip_wrong, name, wrong(name))                        # a wrong code in a step that never succeeds
    c, env = A.app.test_client(), {"REMOTE_ADDR": ip_right}
    c.post("/login", data={"username": name, "password": PW, "next": nxt}, headers=UA, environ_base=env)
    r = c.post("/login", data={"step": "mfa", "code": auth.totp_at(SECRET[name], int(time.time() // 30)), "next": nxt},
               headers=UA, environ_base=env)
    m = re.search(rb'<a class="auth-btn" href="([^"]+)"><span>Continue</span></a>', r.data or b"")
    return c, r, (_html.unescape(m.group(1).decode()) if m else "")


import re  # noqa: E402
for who, nxt, ips in ((U8, "//evil.example.org/x", (ADDR[4], ADDR[5])), (U9, "javascript:alert(1)", (ADDR[6], ADDR[7]))):
    c, r, link = notice_with_next(who, nxt, *ips)
    target = _unq(link.split("next=", 1)[1]) if "next=" in link else ""
    ok(f"next={nxt!r}: the notice's Continue goes to /welcome with a page of this site only",
       r.status_code == 200 and link.startswith("/welcome?next=/") and not target.startswith("//")
       and "javascript:" not in link.lower() and "evil.example.org" not in link, (r.status_code, link))
    tok = next((x.split("=", 1)[1].split(";")[0] for x in r.headers.getlist("Set-Cookie") if x.startswith("lg_session=")), "")
    s = sessions.s.get(auth._h(tok)) if tok else None
    ok("…the session it opens is the ordinary one (same fields as a sign-in without wrong codes; no half-open state)",
       bool(s) and s.get("user") == who and s.get("csrf") and not s.get("needs_passkeys") and not s.get("pending"), s)
    ok("…and the notice page itself carries no session data (not the session's CSRF token, not the sign-in name)",
       bool(s) and str(s.get("csrf")).encode() not in r.data and who.encode() not in r.data, r.data[-300:])

t = auth.Throttle()
for i in range(9):
    t.code_failed("hana", ip=ADDR[i], step=f"s{i}")
ok("9 wrong codes from 9 addresses in 9 steps; one step forgiven only by its own address",
   t.forgive_step("hana", "s0", ADDR[1]) == 0 and t.forgive_step("hana", "s0", ADDR[0]) == 1)
for i in range(9):
    t.code_failed("hana", ip=ADDR[i], step="t")
ok("…the lock's count still reaches 10 by the 9 + 9 pattern", t.code_locked("hana") is True, t.code_count("hana"))
tl = t.take_tally("hana")
ok("…the tally keeps the other 17 and their 9 addresses; the steps never leave the counters", tl and tl["n"] == 17
   and len(tl["addrs"]) == 9 and "codes" not in tl, tl)

PROOF_IP = "198.51.100.77"                     # an address no row above uses (documentation range)
nc = A.app.test_client().post("/login", data={"username": U3, "password": PW + "-not-it"}, headers=UA,
                              environ_base={"REMOTE_ADDR": PROOF_IP})
yc = A.app.test_client().post("/login", data={"username": U3, "password": PW}, headers=UA,
                              environ_base={"REMOTE_ADDR": PROOF_IP})
ok("the step test tells the pages apart: a page without the code step (wrong password) is not it, though its inlined "
   "style names data-v=\"mfa\" (the old plain search took every page for the code step); the right password's page is",
   not code_step(nc.data) and b'data-v="mfa"' in nc.data and code_step(yc.data), (nc.status_code, yc.status_code))

print(f"\n{checks - len(fails)} of {checks} code lock checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
