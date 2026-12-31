#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Repeated locks of one address grow up to a cap in hours (address_jail.py), and the offline unlock tool
(manage/unlock_signin.py) works for administrators only, with the service stopped, and says who lifted which lock.
1. The first lock lasts the window, the next ones 4 hours, 24 hours and 7 days, never beyond LOGIN_ADDRESS_LOCK_MAX_HOURS
   and never below the window; the account lock is as before; 30 days without a lock start afresh.
2. The setting's range; kept across a restart; a lowered cap shortens a kept lock; lifted and cleared like any counter.
3. A guesser over a whole year, before and now, by address and by account; one who stays just below the lock; many
   addresses on one account never lock its owner out.
4. The clock set back or forward, also across a restart, and failures counted from many threads while one unlocks.
5. The tool: refused while the service runs (also when it starts during the sign-in), for anyone but an active
   administrator with password and a fresh code; the audit entry; nothing written when refused.
7. A hundred tries at a locked address: 24 hours at once; this computer's own address and a known browser's place never
   beyond 4 hours; the bell's message, one a day, without an address.
A clock it controls, a temporary folder, made-up accounts, documentation addresses: no service, no database.
Run: ./tests/check_address_lock.py"""
import atexit
import importlib.machinery
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
TMP = tempfile.mkdtemp(prefix="lg-check-address-lock-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["LG_PERSON_CODE_DIR"] = TMP                 # the key for unknown names: never the installation's
LIMITS = ("LOGIN_ACCOUNT_FAILS", "LOGIN_ACCOUNT_LOCK_MIN", "LOGIN_ADDRESS_FAILS", "LOGIN_ADDRESS_WINDOW_MIN",
          "LOGIN_ADDRESS_LOCK_MAX_HOURS", "LOGIN_CODE_FAILS", "LOGIN_CODE_WINDOW_MIN")
for k in LIMITS:
    os.environ.pop(k, None)
import address_jail  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def with_env(path=None, **kv):
    os.environ.update({k: str(v) for k, v in kv.items()})
    try:
        return auth.Throttle(path)
    finally:
        for k in kv:
            os.environ.pop(k, None)


clock, steady = [1_000_000.0], [5_000.0]           # the wall clock, and the computer's steady one
real_now, real_steady = auth._now, auth._steady
auth._now, auth._steady = lambda: clock[0], lambda: steady[0]
IP, H = "192.0.2.10", 3600


def fill(t, ip=IP):
    """Wrong tries, each for another name, until the address locks; how many it took."""
    n = 0
    while not t.locked(ip, "nobody") and n < 1000:
        t.failed(ip, f"name{n}")
        n += 1
    return n


def lock_hours(t, ip=IP):
    """How long the address stays locked from now (the clock moves to the lock's end)."""
    start = clock[0]
    while t.locked(ip, "nobody") and clock[0] - start < 200 * H:
        clock[0] += 60
    return (clock[0] - start) / H


try:
    print("1. Each repeated lock is longer, up to the cap")
    t = auth.Throttle()
    got = []
    for _ in range(5):
        n = fill(t)
        got.append((n, round(lock_hours(t), 1)))
    ok("20 failures each time; 1 hour, 4 hours, 24 hours, 7 days, 7 days", got == [(20, 1.0), (20, 4.0), (20, 24.0), (20, 168.0), (20, 168.0)], got)
    clock[0] += 29 * 86400
    fill(t)
    ok("29 days later: still remembered", round(lock_hours(t), 1) == 168.0)
    clock[0] += 30 * 86400 + 60
    fill(t)
    ok("after 30 days without a lock the first length again", round(lock_hours(t), 1) == 1.0)
    fill(t)
    ok("while locked: 0 tries left, for any name", t.left(IP, "nobody") == 0)
    clock[0] += 90 * 60                                # its failures are older than the window, the lock still runs
    ok("a lock longer than the window holds after the failures aged out", t.locked(IP, "nobody"))
    ok("...the message tells the real time left", t.wait_minutes(IP, "nobody") == 150, t.wait_minutes(IP, "nobody"))
    row = [x for x in t.lockouts() if x["ip"] == IP]
    ok("...and the administrators' list shows it once, as an address, with its end",
       len(row) == 1 and row[0]["kind"] == "address" and row[0]["failures"] == 20 and row[0]["until"] == round(clock[0] + 150 * 60), row)
    ok("another address is not locked", not t.locked("192.0.2.11", "nobody"))
    clock[0] += 151 * 60
    ok("an ended lock leaves the list", not t.lockouts(), t.lockouts())
    for _ in range(5):
        t.failed("192.0.2.12", "grace")
    ok("the account lock is as before: 5 tries, 15 minutes", t.locked("192.0.2.12", "grace") and not t.locked("192.0.2.12", "x")
       and t.wait_minutes("192.0.2.12", "grace") == 15)
    t.ok("192.0.2.12", "grace")
    for window in (60, 15):
        t = with_env(LOGIN_ADDRESS_WINDOW_MIN=window)
        fill(t)
        lock_hours(t)
        fill(t)                                    # the second lock is longer than the window
        clock[0] += (window + 1) * 60              # its failures are out of the window, and nobody looked meanwhile
        first, again = t.lockouts(), t.lockouts()
        ok(f"a long lock is listed once, at the first look too (window {window} minutes)",
           len(first) == 1 and first == again and first[0]["kind"] == "address", (first, again))
    t = auth.Throttle()
    for i in range(18):
        t.failed(IP, f"n{i}")
    ok("the address is the nearer limit: its lock is the one ahead", t.left(IP, "nobody") == 2 and t.address_next(IP, "nobody"))
    ok("...and the account's is, elsewhere", not t.address_next("192.0.2.11", "nobody") and t.left("192.0.2.11", "nobody") == 5)
    took, before = fill(t), t.lockouts()               # two more tries, then locked
    for name in ("name0", "name1", *(f"n{i}" for i in range(18))):      # every name tried here signs in after all
        t.ok(IP, name)
    ok("a right sign-in never clears an address lock", took == 2 and len(before) == 1 and before[0]["kind"] == "address"
       and t.locked(IP, "nobody") and t.lockouts() == before, (took, before, t.lockouts()))

    print("2. The setting, restarts, lifting")
    ok("default 7 days; too low is raised to 1 hour, too high is capped at 7 days, nonsense is the default",
       [auth.Throttle().address_lock_max / H] + [with_env(LOGIN_ADDRESS_LOCK_MAX_HOURS=v).address_lock_max / H
                                                for v in (0, -1, 99999, "lots", "")] == [168, 1, 1, 168, 168, 168])
    t = with_env(LOGIN_ADDRESS_LOCK_MAX_HOURS=1, LOGIN_ADDRESS_WINDOW_MIN=1440)
    fill(t)
    ok("a cap below the window never shortens the lock the window gives", round(lock_hours(t)) == 24)
    p = os.path.join(TMP, "kept.json")
    t = auth.Throttle(p)
    for _ in range(2):
        fill(t); lock_hours(t)
    fill(t)
    clock[0] += 2 * H
    ok("a restart keeps a lock longer than the window", auth.Throttle(p).locked(IP, "nobody"))
    ok("...and its length, for the next one", round(lock_hours(auth.Throttle(p)), 1) == 22.0)
    fill(t)
    ok("a lowered cap holds for a kept lock too", with_env(p, LOGIN_ADDRESS_LOCK_MAX_HOURS=1).wait_minutes(IP) <= 60)
    ok("an administrator lifts it", t.unlock(IP) >= 1 and not t.locked(IP, "nobody") and not auth.Throttle(p).locked(IP, "nobody"))
    fill(t)
    ok("...and the address starts afresh: 20 tries, then the first length", round(lock_hours(t), 1) == 1.0)
    fill(t)
    clock[0] += 90 * 60
    t = auth.Throttle(p)
    ok("a lock with no counters left is lifted and counted as one", t.unlock(IP) == 1 and not t.locked(IP, "nobody"))
    fill(t)
    ok("the self-test's clearing of its own address clears the lock", t.clear_address(IP) and not t.locked(IP, "nobody"))
    json.dump({"fail": [[address_jail.KEY, IP, [clock[0], clock[0] + 10**9]], [address_jail.KEY, "192.0.2.11", ["x"]],
                        [address_jail.KEY, "192.0.2.12", [1]]]}, open(p, "w"))
    t = auth.Throttle(p)
    ok("a damaged file never locks an address beyond the cap, and never fails", t.wait_minutes(IP) == 168 * 60
       and not t.locked("192.0.2.11", "x") and not t.locked("192.0.2.12", "x"), t.wait_minutes(IP))

    print("3. What a guesser gets in a year")

    def year(t, name=None):
        """Tries in 365 days by one who tries at once whenever allowed: one name, or a new name each time."""
        n, end, last = 0, clock[0] + 365 * 86400, []
        while clock[0] < end:
            who = name or f"g{n}"
            if t.locked(IP, who):
                clock[0] += max(1, t.wait_minutes(IP, who) * 60 - 59)
            else:
                t.failed(IP, who)
                n += 1
                last = [x for x in last if clock[0] - x < H] + [clock[0]]
                most[0] = max(most[0], len(last))
        return n

    def below(t, days):
        """The same for one who always stops one short of the lock, asked once a minute."""
        n, end = 0, clock[0] + days * 86400
        while clock[0] < end:
            if t.left(IP, f"b{n}") > 1:
                t.failed(IP, f"b{n}")
                n += 1
            else:
                clock[0] += 60
        return n
    most = [0]                                         # the most tries let through within any 60 minutes
    before = auth.Throttle()
    before._jailed = lambda ip: 0                      # as it was: the window alone
    LIMIT = 20 * 24 * 365                              # 175,200: 20 an hour, all names together or one name
    was = year(before)
    many, one, low = year(auth.Throttle()), year(auth.Throttle(), "grace"), below(auth.Throttle(), 30)
    print(f"  one address in a year: {was:,} tries before; now {many:,} (many names), {one:,} (one account); "
          f"just below the lock {low / 30 * 365:,.0f}")
    ok("before: 20 an hour, 175,200 a year (and the first 20)", LIMIT * 0.95 < was <= LIMIT + 20, was)
    ok("never more than 20 tries within any 60 minutes, before and now", most[0] == 20, most[0])
    ok("now, many names: about 20 a week", many <= 20 * 60, many)
    ok("now, one account: no more", one <= 20 * 60, one)
    ok("just below the lock: 19 an hour at most, fewer than before", low <= 30 * 24 * 19 + 19, low)
    t, longest = auth.Throttle(), 0
    for _ in range(3):
        times = []
        while not t.locked(IP, "x"):
            t.failed(IP, f"n{len(times)}")
            times.append(clock[0])
            clock[0] += 30
        longest = max(longest, len(times))
        lock_hours(t)
    ok("after every lock at most 20 more before the next", longest == 20, longest)
    t = auth.Throttle()
    for i in range(200):
        for _ in range(4):
            t.failed(f"198.51.100.{i}", "grace")
    ok("200 addresses with 4 tries each on one account: its owner still signs in from another address",
       not t.locked("203.0.113.5", "grace") and t.left("203.0.113.5", "grace") == 5)
    t = auth.Throttle()
    fill(t, "2001:db8:1:2::5")
    ok("IPv6: the lock holds for the whole /64 and not for its neighbour", t.locked("2001:db8:1:2:ffff::9", "x")
       and not t.locked("2001:db8:1:3::5", "x") and t.lockouts()[0]["range"] == "2001:db8:1:2::/64")

    import lockouts
    ok("...and the audit entry of its lifting names the /64", "2001:db8:1:2::/64" in lockouts.audit_entry(t, "2001:db8:1:2::5", None, 1)[1])
    ends = []
    for cap in (1, 24):
        t = with_env(LOGIN_ADDRESS_LOCK_MAX_HOURS=cap)
        for _ in range(5):
            t.failed(IP, "grace")
        for _ in range(10):
            t.code_failed("grace")
        ends.append([(r["kind"], r["until"]) for r in t.lockouts()])
    t = auth.Throttle()
    for _ in range(5):
        t.failed(IP, "grace")
    t.code_failed("grace")
    n, target, detail = lockouts.lift(t, IP, "grace")
    ok("an account's lock lifted with its wrong-code count: the entry says both", (n, target) == (2, "grace")
       and "account grace from" in detail and "wrong-code count" in detail, detail)
    for _ in range(5):
        t.failed(IP, "grace")
    ok("...and without one it does not", "wrong-code" not in lockouts.lift(t, IP, "grace")[2])
    for _ in range(10):
        t.code_failed("grace")
    detail = lockouts.lift(t, t.EVERY_ADDRESS, "grace")[2]
    ok("a code lock: the entry names the codes and every address, never 0.0.0.0", "authenticator codes of grace, every address" in detail
       and "0.0.0.0" not in detail, detail)
    ok("the cap changes nothing about an account's or a code lock", ends[0] == ends[1] and len(ends[0]) == 2, ends)

    print("4. The clock, restarts, threads")

    def wait(seconds):
        clock[0] += seconds
        steady[0] += seconds
    for restart in (False, True):
        for repeat in (0, 2):
            p = os.path.join(TMP, f"clock-{restart}-{repeat}.json")
            t = auth.Throttle(p)
            for _ in range(repeat):                    # longer locks first: 1 and 4 hours, then 24
                fill(t)
                wait(t.wait_minutes(IP) * 60)
            fill(t)
            for _ in range(5):
                t.failed("192.0.2.12", "grace")
            for _ in range(10):
                t.code_failed("grace")
            full = 24 * H if repeat else H
            wait(600)
            clock[0] -= 6 * H
            if restart:
                t = auth.Throttle(p)
            what = f"{full // H} h lock, the clock set back 6 h" + (", then a restart" if restart else "")
            ok(f"{what}: still locked, the minutes shown are right", t.locked(IP, "x") and t.wait_minutes(IP) == full // 60 - 10
               and all(0 < r["until"] - clock[0] <= full for r in t.lockouts()),
               t.wait_minutes(IP))
            wait(301)
            ok("...the account lock ends 15 minutes after it began", not t.locked("192.0.2.12", "grace"))
            wait(H - 902)
            ok("...the code lock ends after its hour", t.code_locked("grace"))
            wait(1)
            ok("...to the second", not t.code_locked("grace"))
            wait(full - H)
            ok("...and the address lock ends when it would have", not t.locked(IP, "x"), t.wait_minutes(IP))
    p = os.path.join(TMP, "off.json")
    t = auth.Throttle(p)
    fill(t)
    d = json.load(open(p))
    d["clock"][2] = "another-start"
    json.dump(d, open(p, "w"))
    clock[0] -= 6 * H
    ok("set back while the computer was off: at most the lock's own length from the start", auth.Throttle(p).wait_minutes(IP) == 60)
    t = auth.Throttle(os.path.join(TMP, "until.json"))
    fill(t)
    end = t.lockouts()[0]["until"]
    for _ in range(3):
        wait(300)
        t = auth.Throttle(t.path)
    ok("three restarts do not move the end of a lock", t.lockouts()[0]["until"] == end)
    clock[0] += 86400
    ok("the clock set forward a day: the lock ends early, once", not t.locked(IP, "x"))
    ok("...and 20 new failures lock again", fill(t) == 20 and t.locked(IP, "x"))
    t = auth.Throttle()
    clock[0] += 6 * H
    fill(t)
    clock[0] -= 6 * H
    ok("a lock made while the clock was ahead is no longer once it is put right", round(lock_hours(t), 1) == 1.0)
    t = auth.Throttle(os.path.join(TMP, "threads.json"))
    for _ in range(5):
        t.failed("192.0.2.1", "ama")

    def failing(i):
        for j in range(15):
            t.failed(f"198.51.100.{i}", f"t{j}")
    lifted = []
    work = ([threading.Thread(target=failing, args=(i,)) for i in range(8)]
            + [threading.Thread(target=lambda: lifted.append(t.unlock("192.0.2.1", "ama"))) for _ in range(2)])
    for w in work:
        w.start()
    for w in work:
        w.join()
    ok("two lift one lock at the same moment: one of them did it", sorted(lifted) == [0, 1], lifted)
    ok("...no failure counted meanwhile is lost, and the file says the same as the memory",
       all(len(t.fail[(f"198.51.100.{i}", None)]) == 15 for i in range(8)) and auth.Throttle(t.path).fail == t.fail)

    print("7. A machine's pace, the addresses that stay short, the bell")
    said = [address_jail.words(m) for m in (1, 60, 119, 120, 230, 1440, 2879, 2880, 10080)]
    ok("a wait in words, rounded up", said == ["1 minute", "60 minutes", "119 minutes", "2 hours", "4 hours", "24 hours", "48 hours", "2 days", "7 days"], said)

    def knock(t, n, ip=IP):
        for _ in range(n):
            t.refused(ip)
        return t.wait_minutes(ip)
    p = os.path.join(TMP, "knocks.json")
    t = auth.Throttle(p)
    fill(t)
    clock[0] += 600
    ok("99 tries while locked change nothing", knock(t, 99) == 50, t.wait_minutes(IP))
    ok("...the hundredth makes it 24 hours from its start", knock(t, 1) == 24 * 60 - 10, t.wait_minutes(IP))
    ok("...many more make it no longer", knock(t, 1000) == 24 * 60 - 10, t.wait_minutes(IP))
    ok("...a restart keeps that", auth.Throttle(p).wait_minutes(IP) == 24 * 60 - 10)
    lock_hours(t)
    fill(t)
    ok("...the next lock is the step after it, and a hundred tries never shorten it", knock(t, 100) == 168 * 60, t.wait_minutes(IP))
    clock[0] += 168 * H
    fill(t)
    t.unlock(IP)
    fill(t)
    ok("lifted: the first length again, and the tries are counted anew", knock(t, 99) == 60, t.wait_minutes(IP))
    t = auth.Throttle()
    fill(t, "2001:db8:1:2::5")
    ok("a public IPv6 address too, by its /64", knock(t, 100, "2001:db8:1:2:ffff::9") == 24 * 60 and t.wait_minutes("2001:db8:1:3::5") == 15, t.lockouts())
    t = with_env(LOGIN_ADDRESS_LOCK_MAX_HOURS=2)
    fill(t)
    ok("a hundred tries never pass the setting", knock(t, 100) == 120, t.wait_minutes(IP))
    for place, what in (("127.0.0.1", "this computer's own address"), ("::1", "...its IPv6 one"),
                        ("10.0.0.7", "a private address"), ("100.64.0.7", "a carrier's shared one"), ("fd00:1::7", "a private IPv6 one"), (auth.known_browsers.seat("grace"), "a known browser's place")):
        t, longest = auth.Throttle(), []
        for _ in range(4):
            fill(t, place)
            longest.append(knock(t, 150, place))
            lock_hours(t, place)
        ok(f"{what}: 1 hour, then 4 at most, and 150 tries while locked change nothing", longest == [60, 240, 240, 240], longest)
        ok("...in the bell only when it is another computer's", bool(t.told) == (what.startswith("a ") and "browser" not in what), t.told)
    t = auth.Throttle()
    real_kept, address_jail.KEPT = address_jail.KEPT, 50
    try:
        for i in range(60):
            fill(t, f"198.51.100.{i}")
        running = sum(1 for k in t.fail if k[0] == address_jail.KEY)
        clock[0] += 2 * H
        for i in range(60, 120):
            fill(t, f"198.51.100.{i}")
        kept = {k[1] for k in t.fail if k[0] == address_jail.KEY}
    finally:
        address_jail.KEPT = real_kept
    ok("very many addresses: a running lock is never forgotten, the ended ones are, first those that ended first", running == 60
       and kept == {f"198.51.100.{i}" for i in range(60, 120)}, (running, sorted(kept)[:5], len(kept)))
    p = os.path.join(TMP, "bell.json")
    clock[0] = 86400 * 20000.0 + 3600                  # one in the morning, UTC
    t = auth.Throttle(p)
    ok("no lock: no message", address_jail.bell(t.told, clock[0]) == [])
    fill(t)
    knock(t, 1500)
    fill(t, "192.0.2.11")
    told = address_jail.bell(json.load(open(p))["told"], clock[0])
    ok("two locks and 1,500 refused tries: one message, with both numbers", len(told) == 1 and "2 locks of addresses" in told[0]["title"] and "at least 1,500 more tries" in told[0]["text"], told)
    ok("...without an address, for administrators only, opening Access locks", "192.0.2." not in json.dumps(told) and told[0]["perms"] == ("users",)
       and told[0]["perms_all"] == ("audit",) and told[0]["link"] == "/activity#locked", told)
    key = told[0]["key"]
    knock(t, 100)
    ok("...more of them the same day: the same message, it does not ring again", [x["key"] for x in address_jail.bell(t.told, clock[0])] == [key])
    t = auth.Throttle(p)
    ok("...kept across a restart", address_jail.bell(t.told, clock[0])[0]["text"].count("1,600") == 1, t.told)
    clock[0] += 86400
    fill(t, "192.0.2.12")
    ok("the next day: a message of its own", len({x["key"] for x in address_jail.bell(t.told, clock[0])}) == 2, t.told)
    ok("a week later none is left", address_jail.bell(t.told, clock[0] + 7 * 86400) == [])
    ahead = {**t.told, "2099-01-01": [1, 0, 4070908800.0]}
    said = address_jail.bell(ahead, clock[0])
    address_jail.tell(ahead, clock[0], 1)
    ok("a day the clock was ahead: no message, and gone at the next try", len(said) == 2 and "2099-01-01" not in ahead, (said, ahead))
    p = os.path.join(TMP, "month.json")
    t, jail = auth.Throttle(p), (address_jail.KEY, "192.0.2.30")
    for _ in range(4):                                 # up to the 7 days: start and end far apart
        fill(t, "192.0.2.30")
        end = t.fail[jail][1]
        clock[0] = end + 1
    clock[0] = end + 30 * 86400 - 60
    t.failed("192.0.2.31", "someone")
    kept = list(auth.Throttle(p).fail.get(jail, []))   # as saved and read back
    clock[0] += 120
    t.failed("192.0.2.31", "someone")
    ok("a lock is remembered 30 days from its end, start and end together, then forgotten", len(kept) == 2 and kept[1] - kept[0] == 7 * 86400
       and jail not in t.fail and jail not in auth.Throttle(p).fail, (kept, t.fail.get(jail)))
    ok("damaged numbers in the file: no message and no error", address_jail.bell({"x": [1], "y": ["a", 1, 2], "z": None}, clock[0]) == [] and address_jail.bell([1], clock[0]) == [])
finally:
    auth._now, auth._steady = real_now, real_steady

print("5. The offline tool")
spec = importlib.util.spec_from_loader("lg_unlock_signin", importlib.machinery.SourceFileLoader(
    "lg_unlock_signin", os.path.join(PLAT, "manage", "unlock_signin.py")))
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
real_running = T.service_running
T.BASE, T.DATA = TMP, os.path.join(TMP, "data")
os.makedirs(T.DATA)
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ADMIN, ANALYST, OFF = RUN + "-admin", RUN + "-analyst", RUN + "-off"
PW, SECRET = "Steady-Harbour-Lantern-63!", auth.totp_new_secret()
HASH = auth.generate_password_hash(PW)
COUNTERS, LOG, PEOPLE = (os.path.join(T.DATA, n) for n in ("login_counters.json", "audit.log", "users.json"))


def reset():
    """The made-up accounts as they started, and one locked address."""
    acc = {person: {"hash": HASH, "role": r, "status": s, "totp": SECRET, "changed": 0}
           for person, r, s in ((ADMIN, "admin", "active"), (ANALYST, "analyst", "active"), (OFF, "admin", "disabled"))}
    with open(PEOPLE, "w") as fh:
        json.dump({"users": acc}, fh)
    if os.path.exists(COUNTERS):
        os.remove(COUNTERS)
    t = auth.Throttle(COUNTERS, known=lambda n: n in acc)
    for i in range(20):
        t.failed(IP, f"typed{i}")


def code():
    return auth.totp_at(SECRET, int(time.time()) // 30)


def entries():
    return [json.loads(x) for x in open(LOG, encoding="utf-8")] if os.path.exists(LOG) else []


def tool(*args, who=ADMIN, pw=PW, otp=None, running=("", "")):
    """(exit code or message, questions asked) of one run; running: what the service check answers, in turn."""
    asked, answers = [], iter(running)
    T.service_running = lambda: next(answers, running[-1])
    secret = iter((pw, otp or code()))
    T.input = lambda q: asked.append(q) or who
    T.getpass.getpass = lambda q: asked.append(q) or next(secret)
    try:
        return T.main(list(args)), asked
    except SystemExit as e:
        return e.code, asked


def is_locked():
    return auth.Throttle(COUNTERS).locked(IP, "nobody")


reset()
def state():
    """The counters file: its bytes, owner and mode."""
    st = os.stat(COUNTERS)
    return open(COUNTERS, "rb").read(), st.st_uid, st.st_mode & 0o777


start = state()
r, asked = tool("unlock", IP, running=("systemctl says active",))
ok("...the file is byte for byte the same", state() == start)
ok("the service runs: refused before any question, nothing changed", "Refused: the service is running" in str(r)
   and not asked and is_locked() and not entries(), (r, asked))
r, asked = tool("unlock", IP, running=("", "it started"))
ok("the service starts while the password is typed: refused, the lock stays", "service is running" in str(r)
   and len(asked) == 3 and state() == start, r)
real_uid = os.geteuid
T.os.geteuid = lambda: real_uid() + 1                  # as another user, root included
try:
    r, asked = tool("unlock", IP)
finally:
    T.os.geteuid = real_uid
ok("run as root or another user: refused, the file keeps its owner, mode and content", "own user" in str(r) and not asked
   and state() == start, r)
for label, kw in (("an analyst", {"who": ANALYST}), ("a disabled administrator", {"who": OFF}), ("an unknown name", {"who": RUN + "-none"}),
                  ("a wrong password", {"pw": "not-it"}), ("a wrong code", {"otp": "abc"})):
    reset()
    n = len(entries())
    r, _ = tool("unlock", IP, **kw)
    new = entries()[n:]
    ok(f"{label}: refused, the lock stays, the try is in the audit log", "Refused" in str(r) and is_locked()
       and [e["event"] for e in new] == ["login_failed"], (r, new))
    ok("...an unknown name is never written down", label != "an unknown name" or new[0]["user"] == "", new)
reset()
otp = code()
r, _ = tool("unlock", IP, otp=otp)
last = entries()[-1]
ok("an administrator lifts it", r == 0 and not is_locked(), r)
ok("...the file keeps its owner and mode 0600, and no temporary file is left", state()[1:] == (start[1], 0o600)
   and not os.path.exists(COUNTERS + ".tmp"))
ok("the audit entry says who and which lock", last["event"] == "login_unlocked" and last["user"] == ADMIN
   and last["target"] == IP and f"address {IP}" in last["detail"], last)
people = json.load(open(PEOPLE))
t = auth.Throttle(COUNTERS)
for i in range(20):
    t.failed(IP, f"typed{i}")
r, _ = tool("unlock", IP, otp=otp)
ok("the same code never works twice", "Refused" in str(r) and is_locked() and people["users"][ADMIN]["totp_last"], r)
reset()
start, n = state(), len(entries())
with open(PEOPLE, "w") as fh:
    fh.write("{damaged")
said = [tool("unlock", IP), tool("unlock", IP, ANALYST)]
ok("the accounts file cannot be read: said so, not that the sign-in was wrong; asks nothing, writes nothing", all(
    str(r).startswith("The accounts file cannot be read (") and not asked for r, asked in said) and state() == start
   and len(entries()) == n and open(PEOPLE).read() == "{damaged", said)
ok("...list still shows the lock", tool("list") == (0, []))
reset()
r, asked = tool("unlock", "192.0.2.99")
ok("nothing locked there: says so, asks nothing", "Nothing is locked" in str(r) and not asked, r)
ok("its help works on every installation: data/'s owner, no fixed user name, and list before the service is stopped",
   '-u "$(stat -c %U data)" manage/unlock_signin.py list' in T.HELP and "-u lookingglass" not in T.HELP
   and T.HELP.index("unlock_signin.py list") < T.HELP.index("systemctl stop"))
ok("text, a range, an empty value, any without a name: not an address", all(
    tool("unlock", x)[0] == "Not an address." for x in ("not-an-ip", "192.0.2.0/24", "", "any")))
ok("0.0.0.0 without a name lifts nothing", "Nothing is locked" in str(tool("unlock", "0.0.0.0")[0]))
reset()
start, n, typed = state(), len(entries()), "typed-Secret-77"
r, asked = tool("unlock", IP, typed)
ok("a wrong name while the ADDRESS is locked: no success, says what is locked, writes nothing (the typed value nowhere)",
   "the whole address is" in str(r) and not asked and state() == start and len(entries()) == n
   and typed.lower() not in str(r).lower(), r)
t = auth.Throttle(COUNTERS, known=lambda n: n == ANALYST)
for _ in range(5):
    t.failed(IP, ANALYST)
r, _ = tool("unlock", IP, ANALYST)
ok("an account's lock lifted while its address is locked too: says the person still waits",
   "still waits" in str(r) and is_locked() and entries()[-1]["target"] == ANALYST, r)
real_replace = auth.os.replace


def full_disk(a, b):
    if b == COUNTERS:
        raise OSError(28, "No space left on device")
    return real_replace(a, b)


reset()
n = len(entries())
auth.os.replace = full_disk
try:
    r, _ = tool("unlock", IP)
finally:
    auth.os.replace = real_replace
ok("the file cannot be written: says so, the lock stays, no entry says it was lifted", "could not be written" in str(r)
   and is_locked() and len(entries()) == n, r)
reset()
t = auth.Throttle(COUNTERS, known=lambda n: n == ANALYST)
for _ in range(10):
    t.code_failed(ANALYST)
r, _ = tool("unlock", "any", ANALYST)
ok("one account's code lock is lifted by name, the address lock stays", r == 0 and is_locked()
   and not auth.Throttle(COUNTERS).code_locked(ANALYST) and entries()[-1]["target"] == ANALYST, r)
last = entries()[-1]
ok("...the entry names whose codes, by whom, and every address, never 0.0.0.0", last["event"] == "login_unlocked"
   and last["user"] == ADMIN and f"the authenticator codes of {ANALYST}, every address" in last["detail"]
   and auth.Throttle.EVERY_ADDRESS not in json.dumps(last), last)
n = len(entries())
r, asked = tool("unlock", "any", ANALYST)
ok("...lifted already: says so, asks nothing, writes nothing", "Nothing is locked" in str(r) and not asked and len(entries()) == n, r)
ok("list works while the service runs, and asks nothing", tool("list", running=("active",)) == (0, []))

print("6. When the service counts as running")
T.service_running, real_run, real_list = real_running, T.subprocess.run, os.listdir


def says(word):
    def run(*a, **k):
        if isinstance(word, Exception):
            raise word
        return subprocess.CompletedProcess(a, 0, word + "\n", "")
    T.subprocess.run = run
    try:
        return T.service_running()
    finally:
        T.subprocess.run = real_run


os.listdir = lambda p=".": [] if p == "/proc" else real_list(p)
try:
    ok("active, activating, reloading, deactivating, no answer, a time-out: running", all(
        says(w) for w in ("active", "activating", "reloading", "deactivating", "", subprocess.TimeoutExpired("x", 1))))
    ok("no systemctl, or an unknown state: counts as running", says(FileNotFoundError()) and says("unknown"))
    ok("inactive, failed: stopped", not says("inactive") and not says("failed"))
finally:
    os.listdir = real_list
child = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(60)", "app.py"], cwd=TMP)
try:
    ok("no unit, but a process serves this folder: running", "serves this folder" in says("inactive"), says("inactive"))
finally:
    child.kill()
    child.wait()

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
