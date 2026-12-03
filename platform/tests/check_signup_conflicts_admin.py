#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Admin -> Users -> Sign-ups that made no account (the user's live test, 2026-11-29).

Before, the bell named a sign-up that used a name or e-mail address already in use and linked to the Admin page, which
had no list of them; the sign-in name typed was not recorded; and one entry whose time was not a number made every
/register a 500. Now:
1. GET /api/admin/signup-conflicts: administrators only (permission 'users'); a non-administrator gets 403, a visitor
   not signed in no rows
2. an administrator gets the last 7 days, newest first: time, full name, e-mail address, the sign-in name typed, why
3. an entry whose time is not a number is skipped (the list and /register keep working)
4. a real sign-up with an e-mail address in use records the sign-in name typed (auth.py passes it on)
5. two processes recording at once lose no entry (a file lock, a temp file per process)
In-process, on a temporary copy of the platform with made-up accounts in a throwaway folder: nothing of the
installation touched. Run: .venv/bin/python tests/check_signup_conflicts_admin.py"""
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-signup-conflicts")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["REGISTRATION"] = "1"
import app as A  # noqa: E402
import auth  # noqa: E402
import signup_conflicts  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-signup-conflicts-")
PREFIX = f"lg-test-{random.randint(100000, 999999)}"
cl = lg_inproc.accounts(A, auth, tmp, PREFIX, "lg-check-signup-conflicts", ["admin", "analyst"])
AU = A.AUTH
users, throttle = AU["users"], AU["throttle"]
auth.profile_problem = lambda *a, **k: None               # no DNS look-up of the example e-mail domains
ADMIN_EMAIL = "admin-signup-check@example.org"
with open(users.path) as fh:
    U = json.load(fh)
U["users"][f"{PREFIX}-admin"]["profile"]["email"] = ADMIN_EMAIL
with open(users.path, "w") as fh:
    json.dump(U, fh)
users.mtime = None
CF = os.path.join(tmp, "signup_conflicts.json")
URL = "/api/admin/signup-conflicts"


def get(who):
    c, _ = cl[who]
    r = c.get(URL, base_url="https://localhost", headers={"User-Agent": "lg-check-signup-conflicts"})
    try:
        return r.status_code, r.get_json(silent=True) or {}
    except Exception:                                     # noqa: BLE001  (an HTML page: no rows)
        return r.status_code, {}


try:
    now = time.time()
    signup_conflicts.record(tmp, "name", "Older Person", "older@example.org", now=now - 3600, username="typed-older")
    signup_conflicts.record(tmp, "email", "Newer Person", "newer@example.org", now=now - 60, username="typed-newer")
    signup_conflicts.record(tmp, "name", "Too Old", "old@example.org", now=now - 8 * 86400, username="typed-too-old")

    print("1. Who may see the list")
    s, d = get("analyst")
    ok("a non-administrator (analyst): 403, no rows", s == 403 and "rows" not in d, (s, d))
    s, d = get("signed out")
    ok("a visitor not signed in: refused (401/403 or the sign-in page), no rows", s in (302, 401, 403) and "rows" not in d, (s, d))

    print("2. An administrator gets the rows")
    s, d = get("admin")
    rows = d.get("rows") or []
    ok("200 with the entries of the last 7 days (the 8-day-old one left out)", s == 200 and len(rows) == 2, (s, d))
    ok("…newest first", [r.get("full_name") for r in rows] == ["Newer Person", "Older Person"], rows)
    ok("…with the sign-in name typed", [r.get("username") for r in rows] == ["typed-newer", "typed-older"], rows)
    ok("…time, e-mail address and why in words", rows and rows[0].get("email") == "newer@example.org"
       and isinstance(rows[0].get("at"), int) and rows[0].get("why") == "The e-mail address already has an account"
       and rows[1].get("why") == "The sign-in name already has an account", rows)

    print("3. A bad entry is skipped, never an exception")
    with open(CF) as fh:
        raw = json.load(fh)
    # json writes and reads Infinity: a "+Infinity" time passed the old check and int() of it made the list a 500
    # (review 2026-11-29; FAILS on the old code: recent() kept it)
    raw += [{"at": "not a number", "reason": "name", "full_name": "Bad Row", "email": "bad@example.org"},
            {"at": None, "reason": "name", "full_name": "Null Row"}, {"at": [1], "full_name": "List Row"}, "not a dict",
            {"at": float("inf"), "reason": "name", "full_name": "Infinite Row"},
            {"at": float("-inf"), "reason": "name", "full_name": "Minus Infinite Row"},
            {"at": float("nan"), "reason": "name", "full_name": "NaN Row"}, {"at": 10 ** 400, "full_name": "Huge Row"}]
    with open(CF, "w") as fh:
        json.dump(raw, fh)
    try:
        got = signup_conflicts.recent(tmp)
        ok("recent() skips them", [r["full_name"] for r in got] == ["Older Person", "Newer Person"], got)
    except Exception as e:                                # noqa: BLE001  (the old code: ValueError)
        ok("recent() skips them", False, repr(e))
    s, d = get("admin")
    ok("…the list still answers, the bad rows left out", s == 200 and len(d.get("rows") or []) == 2, (s, d))
    c = A.app.test_client()
    TRY_PW = "Bright-Ocean-Window-58!"
    TYPED = f"scx{random.randint(100000, 999999)}-typed"
    form = {"username": TYPED, "full_name": "Someone Typing", "organisation": "Made-up CSIRT", "email": ADMIN_EMAIL,
            "country": "GH", "password": TRY_PW, "password2": TRY_PW}
    throttle.fail.clear()
    r1 = c.post("/register", data=form, base_url="https://localhost", headers={"User-Agent": "lg-check-signup-conflicts"})
    ok("…and /register is not a 500 (the authenticator step)", r1.status_code == 200 and "secret=" in r1.get_data(as_text=True),
       r1.status_code)

    print("4. A real sign-up with an e-mail address in use records the sign-in name typed")
    m = re.search(r"secret=([A-Z2-7]+)", r1.get_data(as_text=True))
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    code = auth.totp_at(m.group(1), int(time.time() // 30)) if m else "000000"
    r2 = c.post("/register", data={"step": "enrol", "code": code}, base_url="https://localhost",
                headers={"User-Agent": "lg-check-signup-conflicts"})
    users.mtime = None
    ok("the last page as any sign-up, no account made", r2.status_code == 200 and not users.get(TYPED), r2.status_code)
    mine = [r for r in signup_conflicts.recent(tmp) if r.get("full_name") == "Someone Typing"]
    ok("…recorded with the sign-in name typed and the reason 'email'",
       len(mine) == 1 and mine[0].get("username") == TYPED and mine[0].get("reason") == "email", mine)
    ok("…never the password", TRY_PW not in open(CF).read())
    s, d = get("admin")
    ok("…and the administrator's list shows it first, with that name",
       s == 200 and (d.get("rows") or [{}])[0].get("username") == TYPED, d)
    long = signup_conflicts.record(tmp, "name", "Long Name", "l@example.org", username="x" * 500)
    ok("the sign-in name is cut like the others (64 characters)",
       long and [r for r in signup_conflicts.recent(tmp) if r.get("full_name") == "Long Name"][0]["username"] == "x" * 64)

    print("5. Two processes at once (WORKERS > 1; review 2026-11-30)")
    import fcntl
    import multiprocessing
    mp = multiprocessing.get_context("fork")
    N = 60
    par = tempfile.mkdtemp(prefix="lg-signup-conflicts-mp-", dir=tmp)

    def writer(tag, gate):
        gate.wait()
        for i in range(N):
            signup_conflicts.record(par, "name", f"Person {tag}{i}", f"p{tag}{i}@example.org", username=f"typed-{tag}{i}")
    gate = mp.Barrier(2)
    ps = [mp.Process(target=writer, args=(t, gate)) for t in "ab"]
    for p in ps:
        p.start()
    for p in ps:
        p.join(60)
    try:
        with open(os.path.join(par, "signup_conflicts.json")) as fh:
            both = json.load(fh)
        valid = isinstance(both, list)
    except (OSError, ValueError) as e:
        both, valid = [], False
        print("   the list:", repr(e))
    # FAILS on the old code (most runs: each process's own thread lock, one shared temp name): entries lost
    ok(f"two processes, {N} entries each at once: all {2 * N} kept, the file valid JSON",
       valid and sorted(r["username"] for r in both) == sorted(f"typed-{t}{i}" for t in "ab" for i in range(N)),
       f"{len(both)} entries, valid {valid}")
    ok("…no temp file left behind", not [n for n in os.listdir(par) if n.endswith(".tmp")], os.listdir(par))
    # the two parts proved directly (deterministic): the temp file is this process's own, and a writer waits for the
    # file lock another process holds (FAILS on the old code: one ".tmp" for all, no file lock)
    seen, real_replace = [], os.replace
    os.replace = lambda s, d: (seen.append(s), real_replace(s, d))[1]
    try:
        signup_conflicts.record(par, "name", "Temp Name", "t@example.org", username="typed-temp")
    finally:
        os.replace = real_replace
    ok("the temp file carries the process id", seen == [os.path.join(par, f"signup_conflicts.json.{os.getpid()}.tmp")], seen)
    lockp = os.path.join(par, "signup_conflicts.lock")
    with open(lockp, "a") as held:
        fcntl.flock(held.fileno(), fcntl.LOCK_EX)
        p = mp.Process(target=lambda: signup_conflicts.record(par, "name", "Waiter", "w@example.org", username="typed-waiter"))
        p.start()
        p.join(1.0)
        waited = p.is_alive()
        fcntl.flock(held.fileno(), fcntl.LOCK_UN)
    p.join(30)
    ok("…and a writer in another process waits while the file lock is held, then writes",
       waited and p.exitcode == 0 and any(r.get("username") == "typed-waiter" for r in signup_conflicts.recent(par)),
       f"waited {waited}, exit {p.exitcode}")
except Exception as e:                                    # noqa: BLE001
    ok("the check ran to the end", False, repr(e))
finally:                                                  # the throwaway folder goes, whatever happened
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
