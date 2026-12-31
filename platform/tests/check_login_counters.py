#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A damaged data/login_counters.json, and an unlock that lifts nothing (2026-12-21).
1. Any damage: the service still starts, what can be read is kept (a readable lock stays), the damage is told
   (Throttle.damaged) and the damaged file is kept beside the new one, never while only reading.
2. The service's start writes one audit entry about it, named in the Audit portal.
3. manage/unlock_signin.py: list tells the damage and ends with an error; unlock lifts a lock that can still be read,
   keeps the damaged file aside and audits both; nothing readable: nothing changed.
4. LG Activity > Access locks: a wrong name, or a name while the ADDRESS is what is locked, is an error and no
   login_unlocked entry; an account's lock lifted under a locked address says the person still waits.
5. A start while data/users.json cannot be read: once it can, without a restart, an account's lock is still that
   account's; a typed name an older version kept as typed is shown to nobody and leaves the file.
Made-up names and documentation addresses; everything in a temporary copy, no database.
Run: ./tests/check_login_counters.py"""
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-login-counters")   # before app: every write lands in a temporary copy
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(PLAT)
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info != "" and not cond else ""), flush=True)


IP, OTHER = "192.0.2.61", "192.0.2.62"
COUNTERS = os.path.join(PLAT, "data", "login_counters.json")
ASIDE = COUNTERS + ".damaged"


def put(text):
    if os.path.exists(ASIDE):
        os.remove(ASIDE)
    with open(COUNTERS, "w", encoding="utf-8") as fh:
        fh.write(text)


def text():
    with open(COUNTERS, encoding="utf-8") as fh:
        return fh.read()


print("1. Damaged counters")
now = time.time()
good = [IP, "ama", [now - 5] * 5]
WHOLE = {"not JSON": "{not json", "cut short": json.dumps({"fail": [good]})[:-9], "empty": "", "a list": "[1]", "a number": "5",
         "the failures a number": '{"fail": 5}', "the failures a text": '{"fail": "x"}'}
for what, body in WHOLE.items():
    put(body)
    try:
        t = auth.Throttle(COUNTERS)
        said = (t.fail, bool(getattr(t, "damaged", "")))
    except Exception as e:                      # noqa: BLE001  (the fault itself: the service could not start)
        said = f"{type(e).__name__}: {e}"
    ok(f"{what}: starts, says it is damaged, and only reading changes no file", said == ({}, True)
       and text() == body and not os.path.exists(ASIDE), said)
ROWS = {"a number": 5, "null": None, "two values": [IP, "x"], "no list of times": [IP, "x", 7], "a text as time": [IP, "x", ["y"]],
        "a list as name": [IP, ["x"], [now]], "a list as address": [[IP], "x", [now]], "a huge number": [IP, "x", [10 ** 400]]}
for what, row in ROWS.items():
    put(json.dumps({"fail": [row, good]}))
    try:
        t = auth.Throttle(COUNTERS)
        said = (t.locked(IP, "ama"), bool(getattr(t, "damaged", "")), len(t.fail))
    except Exception as e:                      # noqa: BLE001
        said = f"{type(e).__name__}: {e}"
    ok(f"one damaged entry ({what}): told, and the readable lock beside it stays", said == (True, True, 1), said)
real_now, clock = auth._now, [now]
auth._now = lambda: clock[0]
try:
    put('{"fail": [["%s", "ama", [Infinity, Infinity, Infinity, Infinity, Infinity]], ["%s", "kofi", [NaN, -Infinity]],'
        ' ["address-lock", "%s", [%r, Infinity]], ["address-lock", "%s", [Infinity, Infinity]]],'
        ' "tally": {"ama": {"n": Infinity, "last": Infinity, "first": 0}}, "clock": [Infinity, NaN, "x"]}' % (IP, IP, OTHER, now, IP))
    t = auth.Throttle(COUNTERS)
    ok("endless times: locked now, no error", t.locked(IP, "ama") and t.locked(OTHER, "x") and not t.locked(IP, "kofi"), t.fail)
    clock[0] += t.account_window + 1
    ok("...and never for ever: the account lock ends after its window", not t.locked(IP, "ama"), t.fail)
    clock[0] += t.address_lock_max
    ok("...the address lock at the cap", not t.locked(OTHER, "x"), t.fail)
finally:
    auth._now = real_now
put(json.dumps({"fail": [5, good]}))
before = text()
t = auth.Throttle(COUNTERS)
t.failed(OTHER, "esi")
kept = open(ASIDE, encoding="utf-8").read() if os.path.exists(ASIDE) else None
ok("the next failure writes a whole file; the damaged one is kept beside it, byte for byte", kept == before
   and not auth.Throttle(COUNTERS).damaged and auth.Throttle(COUNTERS).locked(IP, "ama"), kept)
t.failed(OTHER, "esi")
ok("...and a later write leaves it alone", open(ASIDE, encoding="utf-8").read() == before)
os.remove(ASIDE)
ok("no file at all (a new installation) is not damage", not auth.Throttle(COUNTERS + ".none").damaged)

print("3. The tool")
sys.path.insert(0, os.path.join(PLAT, "manage"))
import unlock_signin as U  # noqa: E402
U.BASE, U.DATA = PLAT, os.path.join(PLAT, "data")
U.service_running = lambda: ""
asked = []
U.administrator = lambda *a: asked.append(1) or "lg-test-7"


def tool(*args):
    asked.clear()
    try:
        return U.main(list(args))
    except SystemExit as e:
        return e.code


def tool_entries():
    path = os.path.join(PLAT, "data", "audit.log")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [e for e in map(json.loads, fh) if "unlock_signin" in str(e.get("detail"))]


part = json.dumps({"fail": [5, good]})
for what, body in (("nothing readable", "{not json"), ("a readable lock beside the damage", part)):
    put(body)
    r = tool("list")
    ok(f"list, {what}: says the file is damaged, ends with an error, changes nothing", "damaged" in str(r) and text() == body, r)
put("{not json")
r = tool("unlock", IP, "ama")
ok("unlock, nothing readable: says so, asks nobody, changes nothing", "damaged" in str(r) and not asked and text() == "{not json"
   and not os.path.exists(ASIDE), r)
put(part)
r = tool("unlock", IP, "ama")
kept = open(ASIDE, encoding="utf-8").read() if os.path.exists(ASIDE) else None
ok("unlock, a readable lock: an administrator lifts it, the damaged file is kept beside the new one", r == 0 and asked
   and kept == part and not auth.Throttle(COUNTERS).damaged and not auth.Throttle(COUNTERS).lockouts(), (r, kept))
ok("...and the damage and the lift are both in the audit log",
   [e["event"] for e in tool_entries()] == ["login_counters_damaged", "login_unlocked"], tool_entries())
real_dump, real_replace = auth.json.dump, auth.os.replace


def no_space(*a, **k):
    raise OSError(28, "No space left on device")


def no_last_rename(a, b):
    return no_space() if b == COUNTERS else real_replace(a, b)


put(part)
n = len(tool_entries())
auth.json.dump = no_space
try:
    r = tool("unlock", IP, "ama")
    t = auth.Throttle(COUNTERS)
    t.failed(OTHER, "esi")
finally:
    auth.json.dump = real_dump
ok("a damaged file on a full disk: the tool says it failed, the old file stays as it was, no entry says lifted",
   "could not be written" in str(r) and text() == part and not os.path.exists(ASIDE) and len(tool_entries()) == n, r)
t.failed(OTHER, "esi")
ok("...the service writes it at the next failure, the damaged one kept beside it", os.path.exists(ASIDE)
   and open(ASIDE, encoding="utf-8").read() == part and not auth.Throttle(COUNTERS).damaged)
put(part)
auth.os.replace = no_last_rename
try:
    r = tool("unlock", IP, "ama")
finally:
    auth.os.replace = real_replace
ok("the new file cannot be put in place after the old one was moved: said as a failure, never as unlocked",
   "No sign-in lock is kept" in str(r) and not os.path.exists(COUNTERS) and len(tool_entries()) == n, r)
put(part)                                       # damaged again, for the service's start below

print("2. The service's start")
AUDIT = os.path.join(PLAT, "data", "audit.log")


def damage_entries():
    if not os.path.exists(AUDIT):
        return []
    with open(AUDIT, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if "login_counters_damaged" in x]


earlier = len(damage_entries())
import app as A  # noqa: E402
import audit_portal  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()
told = damage_entries()[earlier:]
ok("it starts, and one audit entry says the counters were damaged", len(told) == 1
   and "may be lost" in told[0].get("detail", ""), told)
ok("...which the Audit portal names and marks", audit_portal.LABEL.get("login_counters_damaged")
   and audit_portal.TAB_OF.get("login_counters_damaged") and audit_portal.ALERT.search("login_counters_damaged"))

print("4. An unlock that lifts nothing")
users, sessions, throttle, audit = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["throttle"], A.AUTH["audit"]
throttle.fail.clear()
real_get, real_add, logged = users.get, audit.add, []
audit.add = lambda ev, **k: logged.append((ev, k))
ADMIN, UA = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-counters"
users.get = lambda n: {"status": "active", "role": "admin", "changed": 0} if n == ADMIN else real_get(n)
tok = sessions.create(ADMIN, "127.0.0.1", UA)
c = A.app.test_client()
c.set_cookie("lg_session", tok)
H = {"User-Agent": UA, "X-CSRF-Token": sessions.s[auth._h(tok)]["csrf"]}


def unlock(**body):
    logged.clear()
    r = c.post("/api/admin/lockouts/unlock", json=body, headers=H)
    return r.status_code, r.get_json(silent=True) or {}, [k for e, k in logged if e == "login_unlocked"]


try:
    s, j, rows = unlock(ip=IP, name="nobody-here")
    ok("a wrong name: an error, no audit entry", s == 409 and "Nothing was locked" in j.get("error", "") and not rows, (s, j, rows))
    throttle.failed(IP, "kofi")
    s, j, rows = unlock(ip=IP, name="kofi")
    ok("a name with one wrong try, not locked: the same, and its count stays", s == 409 and not rows
       and throttle.left(IP, "kofi") == throttle.account_fails - 1, (s, j, rows))
    throttle.fail.clear()
    s, j, rows = unlock(ip=IP)
    ok("an address that is not locked: the same", s == 409 and not rows, (s, j, rows))
    for i in range(throttle.address_fails):
        throttle.failed(IP, f"n{i}")
    s, j, rows = unlock(ip=IP, name="nobody-here")
    ok("a name while the whole ADDRESS is locked: an error that says so, the address stays locked", s == 409
       and "whole address" in j.get("error", "") and not rows and throttle.locked(IP, "x"), (s, j, rows))
    ok("...no answer repeats the typed name", "nobody-here" not in str(j.get("error")))
    for _ in range(throttle.account_fails):
        throttle.failed(IP, "ama")
    s, j, rows = unlock(ip=IP, name="ama")
    ok("an account's lock under a locked address: lifted, and the answer and the entry say the address stays locked",
       s == 200 and j.get("address_locked") is True and len(rows) == 1 and "stays locked" in rows[0].get("detail", ""), (s, j, rows))
    ok("...the rows it answers with have their minutes left", j.get("locked") and all(r["minutes_left"] >= 1 for r in j["locked"]), j)
    s, j, rows = unlock(ip="192.0.2.99")
    ok("...an error's rows too", s == 409 and j.get("locked") and all(r["minutes_left"] >= 1 for r in j["locked"]), j)
    s, j, rows = unlock(ip=IP)
    ok("the address itself: lifted, one entry with who", s == 200 and j.get("address_locked") is False and len(rows) == 1
       and rows[0].get("user") == ADMIN and not throttle.locked(IP, "x"), (s, j, rows))
finally:
    users.get, audit.add = real_get, real_add
    sessions.end(token=tok)

print("5. A start while the accounts cannot be read")
import logging  # noqa: E402
from flask import Flask  # noqa: E402
LOCKED, TYPED = auth.CHECK_PREFIX + "locked", "quiet-orchard-kettle-91"        # TYPED: a password typed into the name box
START = os.path.join(PLAT, "unreadable-start")
os.makedirs(os.path.join(START, "data"))
PEOPLE, KEPT = (os.path.join(START, "data", filename) for filename in ("users.json", "login_counters.json"))


def put_people(content):
    with open(PEOPLE, "w", encoding="utf-8") as fh:
        fh.write(content)


def kept_text():
    with open(KEPT, encoding="utf-8") as fh:
        return fh.read()


now = time.time()
with open(KEPT, "w", encoding="utf-8") as fh:
    json.dump({"fail": [[IP, LOCKED, [now - 5] * 5], [OTHER, TYPED, [now - 5] * 5]]}, fh)
first = kept_text()
put_people("{damaged")
t = auth.install(Flask("unreadable-start", root_path=PLAT), START, logging.getLogger("check"))["throttle"]
ok("while it cannot be read: the start writes nothing, and no list shows a name as typed", kept_text() == first
   and len(t.lockouts()) == 2 and not any(x in json.dumps(t.lockouts()) for x in (LOCKED, TYPED)), t.lockouts())
t.failed("192.0.2.63", "kofi")
ok("...a failure counted meanwhile keeps both locks", len(json.loads(kept_text())["fail"]) == 4, kept_text())
put_people(json.dumps({"users": {LOCKED: {"role": "analyst", "status": "active", "changed": 0}}}))
listed = {r["ip"]: r for r in t.lockouts()}
ok("readable again, without a restart: the list names the account", listed.get(IP, {}).get("name") == LOCKED, listed)
ok("...and the typed name is an unknown one, with a key and never as typed", TYPED not in json.dumps(listed)
   and listed.get(OTHER, {}).get("name") == t.UNKNOWN and listed[OTHER]["key"].startswith("?"), listed)
ok("...the account is still locked from that address, and not from another", t.locked(IP, LOCKED) and not t.locked("192.0.2.64", LOCKED))
ok("...the typed name still counts too, and is no longer in the file", t.locked(OTHER, TYPED) and TYPED not in kept_text()
   and LOCKED in kept_text(), kept_text())
again = auth.Throttle(KEPT, known=lambda typed: typed == LOCKED)
ok("...nor lost at the next start", again.locked(IP, LOCKED) and again.locked(OTHER, TYPED))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
