#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The failed-login counter clears out old records (throttle_prune.py, external review 2026-11-11) and the locks
still work exactly as before: 5 wrong tries for one name in 15 minutes, 20 from one address in an hour.
Uses a clock it controls; touches no file, account or service.
Run: .venv/bin/python tests/check_login_throttle.py"""
import atexit, os, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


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

clock = [1_000_000.0]
real_now = auth._now
auth._now = lambda: clock[0]
try:
    print("The locks are unchanged")
    t = auth.Throttle()
    for _ in range(4):
        t.failed("10.0.0.1", "grace")
    ok("4 wrong tries: not locked, 1 left", not t.locked("10.0.0.1", "grace") and t.left("10.0.0.1", "grace") == 1)
    t.failed("10.0.0.1", "grace")
    ok("5th wrong try locks the name from that address", t.locked("10.0.0.1", "grace"))
    ok("…not the same name from another address", not t.locked("10.0.0.2", "grace"))
    clock[0] += 901
    ok("the name lock ends after 15 minutes", not t.locked("10.0.0.1", "grace"))
    t2 = auth.Throttle()
    for i in range(20):
        t2.failed("10.0.0.3", f"name{i}")
    ok("20 wrong tries from one address in an hour lock the address", t2.locked("10.0.0.3", "someone-else"))
    clock[0] += 3601
    ok("…and the address lock ends after an hour", not t2.locked("10.0.0.3", "someone-else"))

    print("Tries at a locked name count towards the address's lock")
    refused = getattr(auth.Throttle, "refused", lambda *_: None)           # an older program: not counted, the rows are red
    t3 = auth.Throttle()
    for _ in range(5):
        t3.failed("10.0.0.5", "guess")
    for _ in range(14):
        refused(t3, "10.0.0.5")
    ok("5 wrong tries and 14 refused: the address is not locked yet", not t3.address_locked("10.0.0.5"))
    refused(t3, "10.0.0.5")
    ok("the 20th locks the whole address, for an hour", t3.address_locked("10.0.0.5") and t3.wait_minutes("10.0.0.5") == 60, t3.wait_minutes("10.0.0.5"))
    ok("…and no other address", not t3.address_locked("10.0.0.6"))
    for _ in range(50):
        refused(t3, "10.0.0.5")
    clock[0] += 901
    ok("the name's own lock still ends after 15 minutes, however often it was tried", not t3.account_locked("10.0.0.5", "guess"))
    clock[0] += 2700
    ok("tries at the locked address do not make its lock longer", not t3.address_locked("10.0.0.5"))

    t.failed("10.0.0.4", "rachel"); t.ok("10.0.0.4", "rachel")
    ok("a good login clears that name's count", t.left("10.0.0.4", "rachel") == 5)

    print("Old records are cleared out")
    t = auth.Throttle()
    for i in range(500):                          # one-off guessed names from many addresses, never seen again
        t.failed(f"10.1.{i // 250}.{i % 250}", f"guess{i}")
    t.count(("register", "10.2.0.1"), 3600, add=True)
    before = len(t.fail)
    clock[0] += 3601                              # more than an hour later, one new failure
    t.failed("10.9.9.9", "daniel")
    ok("records older than an hour are dropped on the next failure", len(t.fail) == 2, f"{before} -> {len(t.fail)}")
    ok("the new failure is kept", t.left("10.9.9.9", "daniel") == 4)
    clock[0] += 10
    t.failed("10.9.9.8", "sarah")
    ok("it sweeps at most once a minute (a second failure 10 s later adds, no sweep needed)", len(t.fail) == 4)
    clock[0] += 120
    t.locked("10.8.8.8", "nobody"); t.left("10.8.8.7", "nobody"); t.count(("setup", "10.8.8.6"), 3600)
    ok("look-ups alone leave no empty records behind", not any(k[0].startswith("10.8.") or k[1] == "10.8.8.6" for k in t.fail))
    ok("a registration count still adds up", t.count(("register", "10.7.0.1"), 3600, add=True) == 1
       and t.count(("register", "10.7.0.1"), 3600, add=True) == 2 and t.count(("register", "10.7.0.1"), 3600) == 2)
    clock[0] += 1000
    ok("a name failure from 18 minutes ago no longer counts, the address one still does",
       t.left("10.9.9.9", "daniel") == 5 and len(t.fail.get(("10.9.9.9", None), [])) == 1)

    # review 2026-11-15: the messages said "15 minutes" whatever LOGIN_ACCOUNT_LOCK_MIN was
    print("The message tells the real time left")
    os.environ["LOGIN_ACCOUNT_LOCK_MIN"] = "60"
    try:
        t = auth.Throttle()
    finally:
        os.environ.pop("LOGIN_ACCOUNT_LOCK_MIN", None)
    for _ in range(5):
        t.failed("10.5.0.1", "grace")
    ok("a 60-minute lock: 60 minutes left at once", t.wait_minutes("10.5.0.1", "grace") == 60, t.wait_minutes("10.5.0.1", "grace"))
    clock[0] += 25 * 60 + 30
    ok("…35 after 25 and a half minutes (rounded up)", t.wait_minutes("10.5.0.1", "grace") == 35, t.wait_minutes("10.5.0.1", "grace"))
    ok("nothing locked: the configured lock", t.wait_minutes("10.5.0.2", "grace") == 60)
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "auth.py"), encoding="utf-8").read()
    ok("no sign-in message says a fixed 15 minutes", "Try again in 15 minutes" not in src and "a 15-minute lock" not in src)

    # review of d82a436: a restart wiped the counters
    print("Kept across a restart (data/login_counters.json)")
    import stat
    import tempfile
    d = _tmp(tempfile.mkdtemp(prefix="lg-login-throttle-"))
    p = os.path.join(d, "login_counters.json")
    t = auth.Throttle(p)
    for _ in range(5):
        t.failed("10.6.0.1", "kofi")
    t.count(("register", "10.6.0.2"), 3600, add=True)
    ok("written as they happen, readable only by the service (0600)", os.path.exists(p) and stat.S_IMODE(os.stat(p).st_mode) == 0o600)
    t2 = auth.Throttle(p)                       # the service restarted
    ok("after a restart the account is still locked", t2.locked("10.6.0.1", "kofi"), t2.left("10.6.0.1", "kofi"))
    ok("…and the sign-up counter kept too", t2.count(("register", "10.6.0.2"), 3600) == 1)
    t2.unlock("10.6.0.1", "kofi")
    ok("an administrator's unlock is kept as well", not auth.Throttle(p).locked("10.6.0.1", "kofi"))
    t2.clear_address("10.6.0.2")
    ok("the self-test's clearing of its own address is kept", auth.Throttle(p).count(("register", "10.6.0.2"), 3600) == 0)
    t3 = auth.Throttle(p)
    for _ in range(5):
        t3.failed("10.6.0.3", "ama")
    clock[0] += 24 * 3600 + 60                  # a day later (longer than every window)
    ok("failures older than the longest window are not read back", not auth.Throttle(p).fail)
    open(p, "w").write("{not json")
    ok("a damaged file starts empty, never an error", auth.Throttle(p).fail == {})
    ok("without a path (scripts, checks): memory only, as before", auth.Throttle().path is None)
finally:
    auth._now = real_now

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
