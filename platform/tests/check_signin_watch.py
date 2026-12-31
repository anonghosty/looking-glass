#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Suspicious sign-ins on the Audit portal (signin_watch.py): the cases T1 to T21 and T7b agreed for it, on made-up rows.
1 the judge alone: rows, a clock and thresholds in, findings out; each group ends with a planted fault it must catch
2 the portal on a temporary copy of the platform: roles, the filter, its count, midnight, self-tests, the CSV, the proof
  package's copy without any of it, nothing written, no flow id in any answer
The sign-in itself (the step and flow id on its entries; T8, T10, T11 against the routes) is in check_signin_swap.py."""
import csv
import io
import json
import os
import random
import re
import shutil
import sys
import tempfile
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-signin-watch")   # before any platform module: every write lands in a copy
DATA_BEFORE = lg_inproc.data_snapshot()
for _k in [k for k in os.environ if k.startswith(("AUDIT_STALL_", "AUDIT_TRIED_", "AUDIT_FAMILIAR_"))]:
    del os.environ[_k]
import signin_watch as W  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


T0 = 1_800_000_000
WAIT = W.config()["wait"]
LATER = T0 + 86400
A1, A2, B1 = "192.0.2.10", "198.51.100.7", "203.0.113.9"
CH = "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36"
FF = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
WHO = "example-analyst"


def ev(event, t, user=WHO, ip=A1, ua=CH, **k):
    return dict({"t": T0 + t, "event": event, "user": user, "target": "", "detail": "", "ip": ip, "location": "", "ua": ua}, **k)


def start(t, flow="", step="passkey", **k):
    return ev("password_ok", t, step=step, flow=flow or f"f{t}", **k)


def judge(rows, now=LATER):
    return W.judge(sorted(rows, key=lambda r: r["t"]), now)


def words(f):
    return " | ".join(f["reasons"])


print("1. The judge")
one = [start(0, "a")]
f = judge(one)
ok("T1 gives up: one finding, the lower level, in words", len(f) == 1 and f[0]["level"] == "look"
   and "Password accepted, passkey step not finished: no finish recorded" in f[0]["reasons"], f)
ok("T1 inside the step's life and up to the waiting time: nothing yet", not judge(one, T0 + 599) and not judge(one, T0 + WAIT - 1)
   and len(judge(one, T0 + WAIT)) == 1)
ok("no reason says abandoned, attack, leaked or stolen", not any(w in " ".join([*W.STEPS.values(), words(f[0])]).lower()
   for w in ("abandon", "attack", "leak", "stolen", "hack")))
slow = [start(0, "a"), ev("login", 480, flow="a")]
ok("T2 finishes after 8 minutes: never listed", not judge(slow[:1], T0 + 301) and not judge(slow, T0 + 481) and not judge(slow))
os.environ["AUDIT_STALL_MINUTES"] = "3"
ok("T2 planted: a waiting time of 3 minutes in .env is lifted over the step's own life", W.config()["wait"] > W.STEP_SECONDS
   and not judge(slow[:1], T0 + 301))
del os.environ["AUDIT_STALL_MINUTES"]
src = open(os.path.join(os.path.dirname(HERE), "auth.py"), encoding="utf-8").read()
ok("T2 the sign-in step's life is that same constant in auth.py", src.count("signin_watch.STEP_SECONDS") == 3)
ok("T3 another device finishes it, 4 minutes: not listed", not judge([start(0, "a"), ev("login", 240, flow="a")]))
moved = [start(0, "a", ip=A1), start(80, "b", ip=A2), ev("login", 90, ip=A2, flow="b")]
home = [ev("login", -86400, ip=A1, flow="h")]
ok("T4 the address changes mid-step, same browser, from an address the account uses: settled", not judge(home + moved), judge(home + moved))
f = judge(moved)
ok("T4 ... from an address it never signed in from: one line, the lower level", len(f) == 1 and f[0]["level"] == "look" and len(f[0]["rows"]) == 1, f)
ok("T4 ... an address last used longer ago than the days compared with is not familiar",
   len(judge([ev("login", -91 * 86400, ip=A1, flow="h")] + moved)) == 1)
ok("T5 sent twice, finished once: not listed", not judge([start(0, "a"), start(0.2, "b"), ev("login", 30, flow="b")]))
f = judge([start(0, "a"), start(0.2, "b")])
ok("T5 sent twice, never finished: one finding, 2 times, still the lower level", len(f) == 1 and "2 times" in words(f[0])
   and f[0]["level"] == "look" and len(f[0]["rows"]) == 2, f)
plain = [start(0, "a", step="again"), start(0.3, "b", step="none"), ev("login", 0.4, flow="b")]
ok("T5 an account without a second step (the page sends the form again): never listed", not judge(plain), judge(plain))
f = judge([start(0, "a", step="again"), start(0.3, "b", step="setup")])
ok("T5 ... its authenticator set-up left open: one entry, not called a passkey", len(f) == 1 and "set-up" in words(f[0])
   and "passkey" not in words(f[0]) and "times" not in words(f[0]), f)
f = judge([start(0, "a", step="again")])
ok("a tool sends the card's header and stops there: listed, not slipped past", len(f) == 1 and "nothing was sent after it" in words(f[0]), f)
f = judge([start(0, "a", step="code")])
ok("an account with a code: named as the code step, not a passkey", len(f) == 1 and "code step" in words(f[0]) and "passkey" not in words(f[0]))
two = [start(0, "a"), start(20, "b"), ev("login", 60, flow="b")]
ok("T6 two tabs, the second finishes: nothing listed", not judge(two))
other = [start(0, "a"), start(20, "b", user="example-second"), ev("login", 60, user="example-second", flow="b")]
ok("T6 ... the finish of another account does not settle it", [r for x in judge(other) for r in x["rows"]] == [0], judge(other))
five = [start(i * 40, f"r{i}") for i in range(5)]
ok("T7 five tries, the last one signs in: nothing listed", not judge(five + [ev("login", 200, flow="r4")]))
f = judge(five)
ok("T7 ... none signs in: one finding, 5 times, first", len(f) == 1 and "5 times" in words(f[0]) and f[0]["level"] == "first", f)
usual = [ev("login", -86400 * d, ip=A2, ua=FF, flow=f"u{d}") for d in (1, 2, 3)]
t7b = usual + [start(0, "x", ip=B1, ua=CH), start(110, "y", ip=A2, ua=FF), ev("login", 120, ip=A2, ua=FF, flow="y")]
f = judge(t7b)
ok("T7b a password tried from elsewhere, then the owner signs in as usual: it STAYS listed, first", len(f) == 1
   and f[0]["level"] == "first" and "signed in later from another address and browser" in words(f[0])
   and "New address" in words(f[0]) and "New browser" in words(f[0]) and f"From {B1}" in words(f[0]), f)
ok("T7b ... without any earlier sign-in to compare with: still listed, first", [x["level"] for x in judge(t7b[3:])] == ["first"])
same = [dict(r, ua=CH) for r in t7b]
f = judge(same)
ok("T7b ... with the owner's own browser text (many computers send the same): it stays listed", len(f) == 1
   and "New address" in words(f[0]) and f"From {B1}" in words(f[0]), f)
chain = [dict(r, ua=CH) for r in usual] + [start(i * 720, f"c{i}", ip=B1) for i in range(50)] + [start(49 * 720 + 90, "own", ip=A2),
                                                                                          ev("login", 49 * 720 + 100, ip=A2, flow="own")]
f = judge(chain, T0 + 3 * 86400)
ok("T7b ... every 12 minutes for 10 hours, then the owner signs in: all 50 stay, first", len(f) == 1 and len(f[0]["rows"]) == 50
   and f[0]["level"] == "first" and "50 times within 10 hours" in words(f[0]), f)
daily = [ev("login", -86400 * d + h, ip=i, ua=u, flow=f"d{d}{h}") for d in range(1, 9) for h, i, u in ((0, A1, FF), (40000, A2, CH))]
f = judge(daily + [start(0, "x", ip=A1, ua=FF), ev("login", 40000, ip=A2, ua=CH, flow="desk")])
ok("the usual phone, given up once, then the desk next morning: the lower level, the later sign-in still said", len(f) == 1
   and f[0]["level"] == "look" and "signed in later from another address and browser" in words(f[0]) and "New" not in words(f[0]), f)
V6 = "2001:db8:1:2:"
six = [ev("login", -86400, ip=V6 + ":a", flow="s")]
ok("IPv6: another address of the same /64 is no new address, and settles a retry", "New address" not in words(judge(six + [start(0, "a", ip=V6 + ":b")])[0])
   and not judge([start(0, "a", ip=V6 + ":b"), ev("login", 60, ip=V6 + ":c", ua=FF, flow="z")]))
f = judge(six + [start(0, "a", ip="2001:db8:9:9::b")])
ok("IPv6 ... another /64 is one, shown as logged", "New address" in words(f[0]) and "From 2001:db8:9:9::b" in words(f[0]), f)
f = judge(usual + [start(0, "a", ip=A2, ua=FF), start(60, "b", ip=B1, ua=FF)])
ok("two addresses, one of them new: said so", "At least one address is new" in words(f[0]), f)
f = judge([start(i * 3000, f"l{i}") for i in range(144)], T0 + 9 * 86400)
ok("a long run reads in days, not thousands of minutes", "144 times within 5 days" in words(f[0]), f)
upd = usual + [start(0, "x", ip=A2, ua=FF.replace("140.0", "141.0"))]
ok("an updated browser is not a new one", "New browser" not in words(judge(upd)[0]), judge(upd))
flood = [ev("login_locked", i, ip=B1) for i in range(200)]
f = judge(flood)
ok("T8 200 locked tries on a real name: one finding, about whoever tried, with the address", len(f) == 1
   and "Someone tried this account 200 times" in words(f[0]) and "wrong password or code, or locked out" in words(f[0]) and B1 in words(f[0]) and "Password accepted" not in words(f[0]), f)
ok("T8 ... never the first level, however many (anyone can write these)", f[0]["level"] == "look"
   and judge([ev("login_failed", i, ip=f"192.0.2.{i % 250}") for i in range(3000)])[0]["level"] == "look")
ok("T8 ... a few wrong tries: nothing", not judge(flood[:9]))
many = judge([ev("login_failed", i, ip=f"192.0.2.{i % 20 + 1}") for i in range(40)])
ok("T8 ... many addresses: three named, the rest counted", "and 17 more" in words(many[0]), many)


def nobody(t, ip, event="login_failed", **k):
    return ev(event, t, user="", ip=ip, detail="typed-by-example", **k)


def sizes(found):
    return sorted(len(x["rows"]) for x in found)


KINDS = ("login_failed", "login_locked", "reset_requested", "reset_failed")
eight = [nobody(i * 40, B1, KINDS[i % 4]) for i in range(8)]
four = [nobody(i * 60, f"198.51.100.{i + 20}") for i in range(4)]
f = judge(eight + four)
ok("T22 names that do not exist: 8 tries from one address, 4 from four addresses of one /24: two findings", sizes(f) == [4, 8], f)
said = {len(x["rows"]): words(x) for x in f}
ok("T22 ... the number and the address are said, sign-ins and resets alike", "8 times within 5 minutes" in said.get(8, "")
   and said.get(8, "").endswith(f"from {B1} | A lock refused 2 of the 8 tries without a look at the password or code") and "do not exist" in said.get(8, "") and "/24" not in said.get(8, ""), said)
ok("T22 ... no lock refused any: nothing said of locks", "lock" not in said.get(4, "lock"), said)
ok("T22 ... a lock made longer is no try", not judge([nobody(i * 40, B1, "lock_lengthened") for i in range(8)]))
ok("T22 ... several addresses of one /24: said as such, with their number and no wider", "4 times" in said.get(4, "")
   and "from 4 addresses of one network (198.51.100.0/24)" in said.get(4, ""), said)
ok("T22 ... never the first level, however many", len(f) == 2 and all(x["level"] == "look" for x in f)
   and [x["level"] for x in judge([nobody(i, f"192.0.2.{i % 250}") for i in range(3000)])] == ["look"])
ok("T22 ... nothing typed is said", len(f) == 2 and not any("typed" in w for w in said.values()), said)
ok("T22 ... mistyped twice, then right: nothing", not judge(eight[:2] + [ev("login", 90, ip=B1, flow="m")]))
ok("T22 ... two addresses of different /24, two tries each: not added up", not judge([nobody(i, ip) for i in (0, 60) for ip in (A1, A2)]))
ok("T22 ... IPv6 by its /64: one /64 is added up, the next one is not", sizes(judge([nobody(i, f"2001:db8:0:1::{i + 1}") for i in range(3)]
   + [nobody(i, f"2001:db8:0:2::{i + 1}") for i in range(2)])) == [3])
ok("T22 ... a text that is no address: such entries are not put together, and the others are still judged",
   sizes(judge([nobody(i, ip) for i in range(3) for ip in ("not-an-address", "300.1.2.3")] + eight)) == [8])
ok("T22 ... apart by more than the quiet time: not together", not judge([nobody(i * 3700, B1) for i in range(9)]))
f = judge(eight + [ev("login_failed", 100 + i, ip=B1) for i in range(4)])
ok("T23 four tries on an account from that address too: one finding, both numbers", sizes(f) == [12] and "8 times" in words(f[0])
   and "Accounts that exist were tried 4 times" in words(f[0]), f)
f = judge(eight + [ev("login_failed", 100 + i, ip=B1) for i in range(12)])
ok("T23 ... twelve, so the account has its own line: still one finding, told there", sizes(f) == [20] and f[0]["level"] == "look"
   and "Someone tried this account 12 times" in words(f[0]) and "Names that do not exist were tried too, 8 times" in words(f[0]), f)
f = judge(eight + [ev("login_failed", 100 + i, ip=A1) for i in range(12)])
ok("T23 ... the account tried from another address: two findings", sizes(f) == [8, 12], f)
ok("T23 ... nine tries on an account alone stay under its own threshold", not judge([ev("login_failed", i, ip=B1) for i in range(9)] + eight[:2]))
f = judge([start(i, f"n{i}") for i in range(500)])
ok("T9 500 starts on one account: one finding, count 500", len(f) == 1 and "500 times" in words(f[0]) and len(f[0]["rows"]) == 500)
planted = [start(0, "same"), start(5, "same", user="example-second", ip=A2, ua=FF), ev("login", 9, user="example-second", ip=A2, ua=FF, flow="same")]
ok("T11 one id on two accounts: each judged apart", [r for x in judge(planted) for r in x["rows"]] == [0], judge(planted))
gap = [start(0, "a"), ev("audit_write_failed", 300, user="", ip="", ua="")]
f = judge(gap + usual)
ok("T12 a gap in the log over the wait: said, and never the first level", len(f) == 1 and "gap" in words(f[0]) and f[0]["level"] == "look", f)
f = judge([start(i, f"g{i}") for i in range(5)] + [ev("service_restarted", 60, user="example-admin")])
ok("T12 ... a restart: said, and never the first level", len(f) == 1 and "restarted" in words(f[0]) and f[0]["level"] == "look", f)
f = judge(usual + [start(i * 720, f"n{i}", ip=B1) for i in range(50)] + [ev("update_done", 25 * 720 + 60, user="example-admin")])
ok("T12 ... one update in the middle of ten hours of tries: said, and the run stays first", len(f) == 1 and len(f[0]["rows"]) == 50
   and "An update restarted" in words(f[0]) and f[0]["level"] == "first", f)
old = [ev("password_ok", i * 5000) for i in range(50)] + [ev("login", -50, flow="zz"), start(0, "n", user="example-second", ip=A2, ua=FF)]
f = judge(old)
ok("T13 entries from before the step was written, and a finish without a start: not judged", len(f) == 1 and "example" not in words(f[0])
   and sorted(old, key=lambda r: r["t"])[f[0]["rows"][0]]["user"] == "example-second", f)
for e_ in ("update_done", "update_rolled_back"):
    f = judge([start(i, f"g{i}") for i in range(5)] + [ev(e_, 60, user="example-admin")])
    ok(f"T12 ... {e_}: said, and never the first level", len(f) == 1 and "An update restarted" in words(f[0]) and f[0]["level"] == "look", f)
for detail, restarted in (("Not updated, and the previous release could NOT be put back: git failed.", True),
                          ("Not updated: the backup failed. The code was not changed.", False)):
    f = judge([start(i, f"g{i}") for i in range(5)] + [ev("update_failed", 60, user="example-admin", detail=detail)])
    ok(f"T12 ... update_failed, {'after' if restarted else 'before'} the restart: {'said' if restarted else 'not said'}",
       len(f) == 1 and ("An update restarted" in words(f[0])) == restarted, f)
ok("T14 the expired-password step is a finish", not judge([start(0, "a"), ev("password_expired", 30, flow="a")]))
f = judge([start(0, "a", step="again"), start(0.3, "b", step="none"), ev("password_expired", 0.4, flow="b")])
ok("T14 ... also without a second step, where the page sends the form again: never 'nothing was sent after it'", not f, f)
ok("T15 refused in the step: its own entry says so, not also this", not judge([start(0, "a"), ev("login_refused", 30, flow="a")]))
codes = [start(0, "a", step="code")] + [ev("login_failed", 10 + i, flow="a") for i in range(5)]
f = judge(codes)
ok("T15 a right password, then five wrong codes: listed, with their number", len(f) == 1 and "wrongly 5 times" in words(f[0])
   and "Password accepted" in words(f[0]), f)
f = judge(codes + [ev("login_locked", 20, flow="a")])
ok("T15 ... then the account's code step locked: still listed, and said", len(f) == 1 and "locked after too many wrong codes" in words(f[0]), f)
f = judge([start(0, "a", step="code"), ev("login_locked", 0.1, flow="a")])
ok("T15 ... a right password while that step is locked already: listed", len(f) == 1 and "locked after" in words(f[0]), f)
f = judge(codes + [ev("login_locked", 30 + i) for i in range(12)])
ok("T15 ... then the address locked (no flow on those entries): both lines", len(f) == 2
   and any("Password accepted" in words(x) for x in f) and any("Someone tried" in words(x) for x in f), f)
f = judge(usual + [start(i * 60, f"q{i}", step="code", ip=B1) for i in range(10)]
          + [ev("login_failed", i * 60 + 1 + k, flow=f"q{i}", ip=B1) for i in range(10) for k in range(5)])
ok("T15 ... ten times five wrong codes from a new address: one line, first", len(f) == 1 and f[0]["level"] == "first"
   and "wrongly 50 times" in words(f[0]), f)
ok("T15 ... the owner's typing errors, then signed in from the same address: settled",
   not judge(codes + [start(60, "b", step="code"), ev("login", 80, flow="b")]))
f = judge([start(0, "a"), start(30, "b"), ev("login_refused", 40, flow="b")])
ok("T15 ... a refusal settles only its own sign-in", len(f) == 1 and len(f[0]["rows"]) == 1, f)
f = judge([start(0, "a"), ev("login_failed", 20, flow="a"), ev("login_failed", 30, flow="a")])
ok("T15 ... two wrong answers and then nothing: listed, with their number", len(f) == 1 and "wrongly 2 times" in words(f[0]), f)
ok("T16 the clock stepped back: a finish dated before its start pairs by the flow id", not judge([start(120, "a"), ev("login", 0, flow="a")]))
ok("T16 a start dated in the future: not judged", not judge([start(99 * 86400, "a")]))


class Once(list):
    passes = 0

    def __iter__(self):
        self.passes += 1
        return super().__iter__()


noise = [ev("login", -(i % 80) * 86400 - i % 5000, user=f"example-{i % 400}", ip=A2, ua=FF, flow=f"k{i}") for i in range(200_000)]
mine = [start(0, "a"), start(30, "b")]
rows = Once(sorted(noise + mine, key=lambda r: r["t"]))
f = W.judge(rows, LATER)
small = judge(mine)
ok("T17 200,000 more entries: the same finding, the log read once", len(f) == 1 and f[0]["reasons"] == small[0]["reasons"]
   and rows.passes == 1, (rows.passes, f))
ok("T18 the first entry kept is a finish whose start is gone: nothing", not judge([ev("login", 0, flow="gone")]))
bad = [start(0, "a", ua='<img src=x onerror=1>'), start(40, "b", ua='=HYPERLINK("http://example.test")'), start(80, "c", ua="\u202e" + "x" * 5000)]
f = judge(bad)
ok("T20 reasons are fixed words: nothing of the browser text in them", len(f) == 1 and not any(
   s in words(f[0]) for s in ("<", "HYPERLINK", "\u202e", "xxx")), f)
SAYS = "calls itself"
guess = lambda agents, **k: judge([ev("login_failed", i, user="", ip=B1, ua=a, **k) for i, a in enumerate(agents)])  # noqa: E731
plain, tool = guess([CH] * 4), guess(["curl/8.18.0", "python-requests/2.34", CH, "curl/7.1"])
ok("a program that says what it is: named once each, as its own claim", len(tool) == 1
   and tool[0]["reasons"][-1] == "Tried with a program that calls itself Python requests, curl; anyone can write that", tool)
ok("... and nothing else of the finding changes", [{**f, "reasons": f["reasons"][:-1]} for f in tool] == plain and SAYS not in words(plain[0]), (tool, plain))
ok("every word of the list is found by its beginning", all(W.claim(a + "1") == n for a, n in getattr(W, "CLAIMS", [("", "missing")])))
for odd in ("Mozilla/5.0 curl/8", "<b>curl/8</b>", " curl/8", "\u202ecurl/8", "x" * 10000, "Curl", ""):
    f = guess([odd] * 4)
    ok(f"no word for {odd[:20]!a}, and nothing of it is written", len(f) == 1 and f[0] == plain[0], f)
f = guess(["curl/<img src=x>" + "x" * 5000] * 4)
ok("of a text that begins as a tool's and goes on: only the list's own word", len(f) == 1 and f[0]["reasons"][-1].endswith("itself curl; anyone can write that")
   and "<" not in words(f[0]), f)
def groups(rows):
    return [(x.get("group"), x["level"]) for x in judge(rows)]


tries = lambda n, **k: [ev("login_failed", i * 10, ip=B1, **k) for i in range(n)]  # noqa: E731
ok("the groups: 10 tries with names that do not exist are a sign of an attack, 9 are not", groups(tries(10, user="")) == [("attack", "look")]
   and groups(tries(9, user="")) == [("look", "look")], (groups(tries(10, user="")), groups(tries(9, user=""))))
f = judge(tries(10))
ok("... 10 tries on one account and no sign-in after them: a sign of an attack, and it says why", len(f) == 1 and f[0].get("group") == "attack"
   and "No sign-in to this account from there followed" in words(f[0]), f)
for label, done_, want in (("the person then signed in from there", ev("login", 200, ip=B1), "look"),
                           ("the owner signed in elsewhere", ev("login", 200, ip=A2), "attack"),
                           ("a sign-in from there, but long after", ev("login", 90 + W.config()["wait"] + 60, ip=B1), "attack"),
                           ("an administrator lifted the lock, which is no sign-in", ev("login_unlocked", 200, user="example-admin", ip=B1), "attack")):
    f = judge(tries(10) + [done_])
    ok(f"... {label}: {want}", [x.get("group") for x in f] == [want] and ("from one of these addresses followed" in words(f[0])) == (want == "look"), f)
two = [start(i * 60, f"w{i}", user=f"example-{i}", ip=B1) for i in range(2)]
ok("... unfinished sign-ins of 3 accounts from one address: a sign of an attack, of 2 not", {g for g, _l in groups([*two, start(150, "w2", user="example-2", ip=B1)])} == {"attack"}
   and {g for g, _l in groups(two)} == {"look"}, groups(two))
home = [ev("login", -86400, ip=A1, flow="h")]
code = lambda ip, *after: [start(0, "c", step="code", ip=ip), *after]  # noqa: E731
bad_code, shut = ev("login_failed", 9, flow="c", ip=B1), ev("login_locked", 9, flow="c", ip=B1)
for label, rows_, want in (("a right password and a wrong code from a new address", code(B1, bad_code), "attack"), ("... or a locked one", code(B1, shut), "attack"),
                           ("... from an address the account knows", code(A1, dict(bad_code, ip=A1)), "look"), ("... given up without a wrong code", code(B1), "look")):
    ok(f"{label}: {want}", [g for g, _l in groups(home + rows_)] == [want], judge(home + rows_))
ok("... an account with no sign-in to compare with: not told apart, so not a sign of an attack", [g for g, _l in groups(code(B1, bad_code))] == ["look"])
ok("... a restart explains every missing finish: no sign of an attack", {g for g, _l in groups([*two, start(150, "w2", user="example-2", ip=B1),
   ev("service_restarted", 200, user="example-admin")])} == {"look"})
ok("the program a try was done with never changes the group", groups([dict(r, ua="sqlmap/1.9") for r in tries(9, user="")]) == [("look", "look")])
spray = [start(i * 60, f"s{i}", user=f"example-{i}", ip=B1) for i in range(3)]
ok("three accounts from one address: first, with the number", all(x["level"] == "first" and "3 accounts from the same address" in words(x)
   for x in judge(spray)) and len(judge(spray)) == 3)
tests_ = [start(i * 60, f"v{i}", user=f"lg-selftest-{i}", ip=B1) for i in range(3)]
is_test = lambda r: r["user"].startswith("lg-selftest-")  # noqa: E731
f = W.judge(sorted([*tests_, start(200, "p", ip=B1)], key=lambda r: r["t"]), LATER, is_test)
by_row = {x["rows"][0]: x for x in f}
ok("a person beside three self-test accounts at one address: judged alone, the lower level", len(f) == 4 and by_row[3]["level"] == "look"
   and "accounts from the same address" not in words(by_row[3]), f)
ok("... the self-test's own three keep their finding: first, with their number", all(by_row[i]["level"] == "first"
   and "3 accounts from the same address" in words(by_row[i]) for i in range(3)), f)
for k, lo in (("AUDIT_STALL_REPEAT", "repeat"), ("AUDIT_TRIED_COUNT", "tried"), ("AUDIT_UNKNOWN_COUNT", "unknown"), ("AUDIT_FAMILIAR_DAYS", "familiar")):
    was = W.config()[lo]
    os.environ[k] = "not a number"
    ok(f"{k} not a number: the default", W.config()[lo] == was)
    os.environ[k] = "-5"
    ok(f"{k} under its least value: clamped", 0 < W.config()[lo] < was)
    del os.environ[k]

print("2. The page")
import page_harness as H  # noqa: E402
if H.NODE:
    JS = H.extract(H.page_src("audit.js"), ["el", "oddBox"]) + r"""
const D = JSON.parse(process.argv[1]);
const b = oddBox(D);
const c = oddBox({ ...D, level: "look" });
console.log(JSON.stringify({ text: b.textContent, kids: b.children.length, points: b.children[1].children.map((x) => x.textContent), cls: [b.className, c.className] }));
"""
    o, err = H.run(JS, {"level": "first", "reasons": ["<img src=x onerror=1>", "second"]})
    ok("T20 the page writes the reasons as plain text, a bullet each, with the level in words", bool(o) and o.get("kids") == 2
       and o.get("points") == ["<img src=x onerror=1>", "second"] and "look at this first" in o.get("text", ""), o or err)
    ok("... in the note style Admin already has", bool(o) and o.get("cls") == ["adm-flag warn", "adm-flag"], o or err)
    # the list itself: the page's own loadLog and its listeners, the answers made up
    src_js = H.page_src("audit.js")
    m = re.search(r"^  let logTab = .*?^  \$\(\"logMore\"\)\.addEventListener[^\n]*\n", src_js, re.M | re.S)
    ok("the log part of the page is found", bool(m))
    JS = H.extract(src_js, ["$", "el", "fmt"]) + "".join(re.findall(r"^  function banner\([^\n]*\n", src_js, re.M)) + r"""
const fmtT = String, shortUA = String, per = () => "p=1";
window.LGLoader = { errorText: (e) => e.message };
$("logTable").append(new N("tbody"));
$("logOdd").title = "Only what may need a look"; $("logOdd").setAttribute("aria-pressed", "false"); $("banner").hidden = true;
let answer, asked = [];
const getJSON = async (u) => { asked.push(u); if (answer instanceof Error) throw answer; return answer; };
""" + (m.group(0) if m else "") + r"""
(async () => {
  const D = JSON.parse(process.argv[1]), out = {};
  const wait = async () => { for (let i = 0; i < 20; i++) await null; };
  const see = () => ({ list: $("logTable").children[0].textContent, button: $("logOdd").textContent, on: $("logOdd").getAttribute("aria-pressed"),
    alerts: !!$("logAlerts").checked, since: $("logSince").hidden ? "" : $("logSince").textContent, banner: $("banner").hidden ? "" : $("banner").textContent, asked: asked[asked.length - 1] });
  $("logAlerts").checked = true; answer = D.none; $("logOdd").click(); await wait(); out.none = see();
  answer = D.older; $("logOdd").click(); $("logOdd").click(); await wait(); out.older = see();
  answer = D.hidden; $("logOdd").click(); $("logOdd").click(); await wait(); out.hidden = see();
  $("logAlerts").checked = true; $("logAlerts").fire("change"); await wait(); out.alerts = see();
  answer = D.broken; $("logOdd").click(); await wait(); out.broken = see();
  answer = new Error("made-up failure"); $("logOdd").click(); await wait(); out.failed = see();
  answer = D.unread; $("logOdd").setAttribute("aria-pressed", "false"); $("logOdd").click(); await wait(); out.unread = see(); $("logOdd").click();
  answer = D.found; $("logOdd").click(); await wait(); out.found = see();
  const tr = $("logTable").children[0].children[0];
  out.cell = tr.children[1].textContent; out.row = tr.className;
  const lines = () => $("logTable").children[0].children.map((x) => (x.className === "au-group" ? x.textContent : x.children[2].textContent));
  for (const k of ["both", "one"]) {
    $("logOdd").setAttribute("aria-pressed", "false"); answer = D[k][0]; $("logOdd").click(); await wait(); out[k] = [lines()];
    answer = D[k][1]; $("logMore").click(); await wait(); out[k].push(lines());
  }
  console.log(JSON.stringify(out));
})();
"""
    row = {"t": 1, "label": "Password accepted at sign-in", "user": WHO, "detail": "", "alert": False}
    base_ = {"rows": [], "total": 0, "counts": {"auth": 3}, "suspicious": 0, "wait_minutes": 20}
    heads_ = lambda a, b: [{"key": "attack", "label": "Signs of an attack", "n": a}, {"key": "look", "label": "Worth a look", "n": b}]  # noqa: E731
    part = lambda who, group, a, b: dict(base_, total=a + b, groups=heads_(a, b), rows=[  # noqa: E731
        dict(row, user=w, suspicious={"level": "look", "group": group[i], "reasons": []}) for i, w in enumerate(who)])
    o, err = H.run(JS, {"both": [part(["p1", "p2", "p3"], ["attack", "attack", "look"], 2, 2), part(["p4"], ["look"], 2, 2)],
                        "one": [part(["p1"], ["look"], 0, 2), part(["p2"], ["look"], 0, 2)], "none": base_, "unread": dict(base_, unread="made-up words"), "older": dict(base_, not_judged_before=True, judged_from="2026-01-02"), "hidden": dict(base_, suspicious=4), "broken": dict(base_, suspicious=None, rows=[row], total=1),
                        "found": dict(base_, suspicious=1, total=1, rows=[dict(row, suspicious={"level": "look", "reasons": ["made-up reason"]})])})
    o = o or {}
    ok("the page: both headings with their numbers, each once, also where a second page begins inside a group", o.get("both") == [
        ["Signs of an attack (2)", "p1", "p2", "Worth a look (2)", "p3"], ["Signs of an attack (2)", "p1", "p2", "Worth a look (2)", "p3", "p4"]], o.get("both") or err)
    ok("... an empty group says 0, before or after the other", o.get("one") == [["Signs of an attack (0)", "Worth a look (2)", "p1"],
                                                                         ["Signs of an attack (0)", "Worth a look (2)", "p1", "p2"]], o.get("one") or err)
    s = lambda k, w: (o.get(k) or {}).get(w)  # noqa: E731
    ok("Suspicious releases 'Alerts only', which would hide most of them", s("none", "on") == "true" and s("none", "alerts") is False
       and "alerts=0" in (s("none", "asked") or "") and "suspicious=1" in (s("none", "asked") or ""), o or err)
    ok("... and 'Alerts only' releases Suspicious", s("alerts", "on") == "false" and "alerts=1" in (s("alerts", "asked") or "")
       and "suspicious=0" in (s("alerts", "asked") or ""), o.get("alerts") or err)
    ok("nothing suspicious in the period: said, with the waiting time in use", "No suspicious sign-ins in the period" in (s("none", "list") or "")
       and "after 20 minutes" in (s("none", "list") or "") and s("none", "button") == "Suspicious (0)", o.get("none") or err)
    NOTE = "Unfinished sign-ins are judged from 2026-01-02 on; earlier ones are not."
    ok("... a period from before the first flow id: said that those days are not judged, and only then",
       NOTE in (s("older", "list") or "") and "No suspicious sign-ins" in (s("older", "list") or "") and s("none", "list")
       and NOTE not in s("none", "list"), o.get("older") or err)
    ok("... said beside the count too, and only then", s("older", "since") == NOTE and s("none", "since") == ""
       and s("found", "since") == "", o.get("older") or err)
    ok("only the search hides them: said, with their number", "None of the 4 suspicious sign-ins" in (s("hidden", "list") or ""), o.get("hidden") or err)
    ok("could not be worked out: the list is there, said in words, never (0)", "Password accepted" in (s("broken", "list") or "")
       and s("broken", "button") == "Suspicious" and "could not be worked out" in (s("broken", "banner") or ""), o.get("broken") or err)
    ok("a failed read: the list says so, not 'Searching' for good", s("failed", "list") == "Could not load."
       and "made-up failure" in (s("failed", "banner") or ""), o.get("failed") or err)
    ok("... and the next good read takes the message away", s("found", "banner") == "", o.get("found") or err)
    ok("a log that could not be read in full: the page says so with the server's words, no count of 0 and no 'No suspicious sign-ins'",
       s("unread", "banner") == "made-up words" and s("unread", "button") == "Suspicious" and s("unread", "list")
       and "No suspicious" not in s("unread", "list"), o.get("unread") or err)
    ok("the reasons are under the event, in sight on a phone; the row gets no colour of its own", "made-up reason" in o.get("cell", "")
       and not o.get("row"), o or err)
else:
    H.no_node(ok, "the reasons under an entry (node)")

print("3. The portal")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import auth  # noqa: E402

TMP = tempfile.mkdtemp(prefix="lg-test-signin-watch-")
try:
    audit = A.AUTH["audit"]
    real_add = audit.add
    PREFIX = f"lg-test-{random.randint(100000, 999999)}"
    cl = lg_inproc.accounts(A, auth, TMP, PREFIX, "lg-check-signin-watch", lg_inproc.builtin_roles(auth))
    audit.add = real_add
    audit.path = os.path.join(TMP, "audit.log")
    audit.chain = audit_chain.Chain(audit.path)
    audit.gap_path, audit.failing = os.path.join(TMP, "audit_write_failed.json"), None
    A.FEATURES["insider"]["sealer"].path = os.path.join(TMP, "copy_seals.jsonl")
    HD = {"User-Agent": "lg-check-signin-watch"}
    now = int(time.time())
    day = now // 86400 * 86400                              # today 00:00 UTC
    D = lambda n: time.strftime("%Y-%m-%d", time.gmtime(day - n * 86400))  # noqa: E731
    base = day - T0                                         # ev()'s t counts from T0
    MARK = "example-marked"
    EVIL = '=HYPERLINK("http://example.test")<img src=x onerror=1>'
    for r in sorted([
            start(base - 3 * 86400 - 120, "mid1", user="example-midnight"),                     # 23:58, three days ago
            ev("login", base - 3 * 86400 + 60, user="example-midnight", flow="mid1"),           # 00:01, the day after
            ev("login", base - 6 * 86400, user=MARK, ip=A2, ua=FF, flow="usual"),               # so B1 is new: first
            start(base - 3 * 86400 - 40000, "secretflow01", user=MARK, ip=B1, ua=EVIL),
            start(base - 3 * 86400 - 39000, "secretflow02", user=MARK, ip=B1, ua=EVIL),
            start(base - 3 * 86400 - 30000, "st1", user="lg-selftest-example"),
            start(base - 3 * 86400 - 30000, "st2", user="lg-test-example", ip=A2),
            *[nobody(base - 5 * 86400 + 60 * i, f"203.0.113.{i + 30}", KINDS[i]) for i in range(4)],      # 5 days ago, nobody's
            *[nobody(base - 5 * 86400 + 60 * i, "127.0.0.1", ua="LookingGlass-retest") for i in range(5)],
            # a person's entry that names a check's account (the client's name from outside: check_auditor_portal.py)
            start(base - 3 * 86400 - 20000, "imit", user="example-imitated", target=auth.CHECK_PREFIX + "example", ip=B1.replace("9", "8"))],
            key=lambda r: r["t"]):
        audit.chain.append(r)
    size = os.path.getsize(audit.path)
    P = f"from={D(4)}&to={D(4)}"
    get = lambda role, path: cl[role][0].get(path, headers=HD)  # noqa: E731
    j = get("auditor", f"/api/audit/events?tab=auth&suspicious=1&{P}").json
    users = [r["user"] for r in j["rows"]]
    ok("T18 a finish just after midnight, outside the period, still finishes it", "example-midnight" not in users, users)
    ok("the filter: one line per finding, the count beside it", sorted(users) == ["example-imitated", MARK]
       and j["suspicious"] == j["total"] == 2 and "2 times" in " ".join(next(r for r in j["rows"] if r["user"] == MARK)["suspicious"]["reasons"]), j)
    ok("T21 self-test accounts only with the tick; a person's entry that names a check's account stays", "example-imitated" in users
       and get("auditor", f"/api/audit/events?tab=auth&suspicious=1&selftests=1&{P}").json["total"] == 4)
    j2 = get("auditor", f"/api/audit/events?tab=auth&{P}").json
    ok("without the filter every entry is there, two of them marked", j2["total"] == 4 and sum(1 for r in j2["rows"] if r.get("suspicious")) == 2, j2["total"])
    d5 = f"tab=auth&suspicious=1&from={D(5)}&to={D(5)}"
    j5 = get("auditor", f"/api/audit/events?{d5}").json
    ok("names that do not exist: listed and counted, the self-test's own only with the tick", j5["suspicious"] == j5["total"] == 1
       and "4 addresses of one network (203.0.113.0/24)" in " ".join(j5["rows"][0]["suspicious"]["reasons"]) and j5["rows"][0]["user"] == ""
       and get("auditor", f"/api/audit/events?{d5}&selftests=1").json["total"] == 2, j5)
    first = [r["suspicious"]["level"] for r in j["rows"]]
    ok("the filter: look at this first comes first, although it is the older one", first == ["first", "look"], [(r["user"], r["t"]) for r in j["rows"]])
    pg1 = get("auditor", f"/api/audit/events?tab=auth&suspicious=1&limit=1&{P}").json["rows"]
    ok("... on the first page of the list too", len(pg1) == 1 and pg1[0]["suspicious"]["level"] == "first", pg1)
    ok("a period that reaches before the first entry with a flow id is marked, one that starts with it is not",
       get("auditor", f"/api/audit/events?tab=auth&suspicious=1&from={D(7)}&to={D(4)}").json["not_judged_before"] is True
       and get("auditor", f"/api/audit/events?tab=auth&suspicious=1&from={D(6)}&to={D(4)}").json["not_judged_before"] is False)
    ok("... with the day they are judged from", get("auditor", f"/api/audit/events?tab=auth&from={D(7)}&to={D(4)}").json["judged_from"] == D(6)
       and get("auditor", f"/api/audit/events?tab=auth&from={D(7)}&to={D(7)}").json["judged_from"] == "")
    ok("the older audit list's search does not look inside the flow id, and finds the account beside it",
       [cl["auditor"][0].post("/api/admin/audit?selftests=1", json={"q": q}, headers={**HD, "X-CSRF-Token": cl["auditor"][1]}).json["total"] > 0
        for q in ("secretflow", MARK)] == [False, True])
    ok("with a search the pairs are still judged first", cl["auditor"][0].post(f"/api/audit/events?tab=auth&suspicious=1&{P}", json={"q": "midnight"}, headers={**HD, "X-CSRF-Token": cl["auditor"][1]}).json["total"] == 0)
    ok("nothing is written by looking", os.path.getsize(audit.path) == size)
    for role in cl:
        ev_, cs = get(role, f"/api/audit/events?tab=auth&suspicious=1&{P}"), get(role, f"/api/audit/export.csv?tab=auth&suspicious=1&{P}")
        pg, ad = get(role, "/audit"), get(role, "/api/admin/audit?limit=1000")
        texts = [x.get_data(as_text=True) for x in (ev_, cs, ad)]
        if role in ("auditor", "admin"):
            ok(f"{role}: the tab, the filter and the CSV", (ev_.status_code, cs.status_code, pg.status_code) == (200, 200, 200)
               and MARK in texts[0] and MARK in texts[1])
            ok(f"{role}: no flow id in any answer, the older audit list included", ad.status_code == 200 and MARK in texts[2]
               and '"suspicious":' not in texts[2] and not any("secretflow" in t for t in texts))
        else:
            want = (302, 303, 401, 403) if role == "signed out" else (403,)
            ok(f"{role}: refused everywhere, no name and no reason", all(x.status_code in want for x in (ev_, cs, pg, ad))
               and not any(MARK in t or "Password accepted" in t for t in texts), [x.status_code for x in (ev_, cs, pg, ad)])
    raw = get("auditor", f"/api/audit/export.csv?tab=auth&suspicious=1&{P}").get_data().decode("utf-8-sig")
    cr = list(csv.reader(io.StringIO(raw)))
    want = {r["when"]: "; ".join(r["suspicious"]["reasons"]) for r in j["rows"]}
    col = {h: i for i, h in enumerate(cr[0])}               # by name: every downloaded CSV ends in the two stamp columns
    ok("T19 the CSV: the same rows and words as the page",
       cr[0][-5:] == ["suspicious", "suspicious_reasons", "suspicious_group", "Downloaded by", "Downloaded at"]
       and all(r[col["suspicious_group"]] in ("Signs of an attack", "Worth a look") for r in cr[1:])
       and {r[col["time_utc"]]: r[col["suspicious_reasons"]] for r in cr[1:]} == want
       and len(cr) == 3 and all(r[col["suspicious"]] for r in cr[1:]), cr)
    ok("T20 ... the browser text cannot become a formula", any("HYPERLINK" in c for r in cr for c in r) and not any(c.startswith("=") for r in cr for c in r))
    last = json.loads(open(audit.path, encoding="utf-8").read().splitlines()[-1])
    ok("T19 ... its own log entry says the filter was on", last["event"] == "audit_export" and "suspicious only" in last["detail"], last)

    real, calls = W.judge, []
    log = A.app.logger
    was_off, log.disabled = log.disabled, True             # the made-up failure is not printed

    def broken(*a):
        calls.append(1)
        raise RuntimeError("made-up failure")
    W.judge = broken
    try:
        ov = get("auditor", f"/api/audit/overview?{P}")
        ok("a judging error: the dashboard does not judge and answers", ov.status_code == 200 and not calls, (ov.status_code, calls))
        e1, e2 = get("auditor", f"/api/audit/events?tab=auth&{P}"), get("auditor", f"/api/audit/events?tab=auth&suspicious=1&{P}")
        ok("... the list still shows every entry, the number is null, never 0", all(x.status_code == 200 and x.json["total"] == 4
           and "suspicious" in x.json and x.json["suspicious"] is None for x in (e1, e2)) and calls, (e1.status_code, e2.status_code))
        x1, x2 = get("auditor", f"/api/audit/export.csv?tab=auth&{P}"), get("auditor", f"/api/audit/export.csv?tab=auth&suspicious=1&{P}")
        rows_ = list(csv.reader(io.StringIO(x1.get_data().decode("utf-8-sig"))))
        ok("... the CSV says 'not worked out' on every line; with the filter on no file, but the reason", x1.status_code == 200
           and len(rows_) == 5 and all(r[rows_[0].index("suspicious")] == "not worked out" for r in rows_[1:]) and x2.status_code == 503
           and "could not be worked out" in x2.json["error"], (x1.status_code, x2.status_code, rows_[:2]))
    finally:
        W.judge, log.disabled = real, was_off

    def proof():
        z = zipfile.ZipFile(io.BytesIO(get("auditor", "/api/audit/proof.zip").get_data()))
        return next(z.read(n) for n in z.namelist() if n.endswith("audit_log.csv")).decode("utf-8-sig").splitlines()
    on = proof()
    real, W.judge = W.judge, lambda *a: []
    off = proof()
    W.judge = real
    n = min(len(on), len(off))
    ok("T19 the proof package's copy: no such column, the same bytes with the feature on or off", n > 7 and on[:n] == off[:n]
       and "suspicious" not in on[0] and "Password accepted, " not in "\n".join(on), on[0])

    print("4. A log that cannot be read in full")
    arch = os.path.join(TMP, "audit_archive", "audit-20200101-000000.log.gz")

    def said(name):
        """What the readers say while a file of the log cannot be read: each must name it."""
        e = get("auditor", f"/api/audit/events?tab=auth&suspicious=1&{P}").json
        ok(f"{name}: the Suspicious list says so", name in (e.get("unread") or ""), {k: e.get(k) for k in ("unread", "total", "suspicious")})
        c = list(csv.reader(io.StringIO(get("auditor", f"/api/audit/export.csv?tab=auth&suspicious=1&{P}").get_data().decode("utf-8-sig"))))
        ok(f"{name}: ... its CSV too, as its last row", name in " ".join(c[-1]) and len({len(r) for r in c}) == 1, c[-1])
        v = get("auditor", f"/api/audit/overview?{P}").json
        told = {x["id"] for x in v["checks"] if name in x["evidence"]}
        ok(f"{name}: ... the overview, and each check counted from the entries", name in (v.get("unread") or "")
           and {"LG-06", "LG-07", "LG-08", "LG-13", "LG-15"} <= told, (v.get("unread"), told))
        a = get("auditor", "/api/admin/audit?limit=5").json
        ok(f"{name}: ... the older audit list", name in (a.get("unread") or ""), a.get("unread"))
        return e

    whole = get("auditor", f"/api/audit/events?tab=auth&suspicious=1&{P}").json
    ok("a whole log: nothing said", whole["total"] == 2 and not whole.get("unread"), whole.get("unread"))
    os.chmod(audit.path, 0)
    try:
        said("audit.log")
        r_ = get("auditor", f"/api/audit/report.pdf?{P}")
        ok("audit.log: the evidence report is still made", r_.status_code == 200 and r_.get_data()[:4] == b"%PDF", r_.status_code)
    finally:
        os.chmod(audit.path, 0o600)
    os.makedirs(os.path.dirname(arch), exist_ok=True)
    with open(arch, "wb") as fh:
        fh.write(b"not an archive")
    e = said(os.path.basename(arch))
    ok("... what can be read is still listed", e["total"] == 2, e["total"])
    os.remove(arch)
    os.rename(audit.path, audit.path + ".away")
    e = get("auditor", f"/api/audit/events?tab=auth&suspicious=1&{P}").json
    ok("audit.log gone while audit.head knows its entries: said", "audit.log" in (e.get("unread") or ""), e.get("unread"))
    os.rename(audit.path + ".away", audit.path)
    listing, turned = audit.chain.archives, []

    def rotated_meanwhile():
        now_ = listing()
        if not turned:
            turned.append(1)
            audit.chain.rotate()
        return now_
    audit.chain.archives = rotated_meanwhile
    try:
        e = get("auditor", f"/api/audit/events?tab=auth&suspicious=1&{P}").json
    finally:
        del audit.chain.archives
    ok("the log moved to its archive while it is read: every entry is there, nothing said", turned and e["total"] == 2
       and not e.get("unread"), (e["total"], e.get("unread")))
finally:
    shutil.rmtree(TMP, ignore_errors=True)

changed, notes = lg_inproc.data_changes(DATA_BEFORE, lg_inproc.data_snapshot())
for n in notes:
    print(n)
ok("the live data/ folder is untouched (the routes ran on a copy of it)", not changed, changed[:10])

print("5. The administrators' bell")
import notifications  # noqa: E402
import people  # noqa: E402
import system_alerts as SA  # noqa: E402


class Log:
    """A made-up log for the bell: its entries as lines, a file that cannot be read, an error or a wait on request."""
    is_selftest = staticmethod(auth.Audit.is_selftest)

    def __init__(self, rows, bad=()):
        self.rows, self.bad, self.reads, self.hold, self.chain = rows, bad, 0, 0, self
        self.path = "audit.log"

    def lines(self, unread=None, hold=True):
        self.reads += 1
        if self.hold:
            time.sleep(self.hold)
        unread.extend(self.bad)
        return [json.dumps(r, ensure_ascii=False) for r in sorted(self.rows, key=lambda r: r["t"])]


OLD = "audit-20200101-000000.log.gz"                          # an archive's name

class People(Log):
    """The same, with its lg-test- accounts taken for people."""
    is_selftest = staticmethod(lambda _r: False)


def bell(rows, now=LATER, bad=(), log=Log):
    b = W.Bell()
    b.look(log(rows, bad), now=now)
    return b


def shown(b, now=LATER):
    return b.items(now, lambda _n: "Ada Example", people.person_label, lambda t: time.strftime("%H:%M UTC", time.gmtime(t)))


new_place = usual + [start(0, "x", ip=B1, ua=CH)]
for name, rows_, n in (("three or more together", five, 1), ("one, from a new address and browser", new_place, 1),
                       ("no earlier sign-in, then one from elsewhere", t7b[3:], 1), ("three accounts from one address", spray, 3)):
    ok(f"rings: {name}", len(shown(bell(rows_))) == n, shown(bell(rows_)))
for name, rows_ in (("one unfinished sign-in", one), ("3,000 wrong tries", [ev("login_failed", i, ip=f"192.0.2.{i % 250}") for i in range(3000)]),
                    ("names that do not exist", eight + four), ("self-tests", [dict(r, user=f"lg-selftest-{r['user']}") for r in spray + five])):
    ok(f"does not ring: {name}", shown(bell(rows_)) == [], shown(bell(rows_)))
i1, i5 = shown(bell(new_place))[0], shown(bell(five))[0]
ok("the words: what the log holds, both explanations, what to do", i1["title"] == "Right password, sign-in not finished: Ada Example"
   and "was accepted at 08:00 UTC and the audit log has no finished sign-in for it." in i1["text"] and "may have given up, or someone else may know" in i1["text"]
   and "Ask them." in i1["text"] and i5["title"].endswith("(5 times)") and "5 times between 08:00 UTC and 08:02 UTC" in i5["text"], (i1, i5))
ok("no sign-in name, address, browser or flow id in an item", not any(w in json.dumps(shown(bell(new_place + five))) for w in (WHO, B1, A1, "Chrome", '"flow')))
ok("its link opens the Suspicious list", i1["link"] == "/audit#suspicious")
rnd = random.Random(12)
for k in range(30):
    log_ = [ev("audit_write_failed" if rnd.random() < .1 else rnd.choice(("login", "login_failed", "login_locked", "data_viewed", "update_done", "login_refused")),
               rnd.randrange(80000), user=f"example-{rnd.randrange(4)}", ip=rnd.choice((A1, A2, B1)), ua=rnd.choice((CH, FF)), flow=f"f{rnd.randrange(60)}")
            for _ in range(60)] + [start(rnd.randrange(80000), f"f{i}", user=f"example-{rnd.randrange(4)}", ip=rnd.choice((A1, A2, B1)), ua=rnd.choice((CH, FF)))
                                   for i in range(60)]
    log_.sort(key=lambda r: r["t"])
    want_ = sorted((log_[f["rows"][0]]["user"], len(f["rows"])) for f in judge(log_, LATER - W.SLACK) if f["level"] == "first")
    if sorted((f[0], f[3]) for f in bell(log_).found) != want_ or (k == 0 and not want_):
        ok("30 made-up logs: the bell's findings are the list's", False, (k, want_, bell(log_).found))
        break
else:
    ok("30 made-up logs: the bell's findings are the list's", True)
hourly = [start(i * 3000, f"h{i}") for i in range(60)]
keys = lambda n: [x["key"] for x in shown(bell(hourly[:n], T0 + 60 * 3000), T0 + 60 * 3000)]  # noqa: E731
ok("a finding that grows keeps its key; each further 24 hours of it is a new one", keys(3) == keys(25) and len(keys(3)) == 1
   and keys(3) != keys(31) != keys(59) and keys(31) == keys(40), (keys(3), keys(25), keys(31), keys(59)))
ok("gone 7 days after the last try, not before", shown(bell(five), T0 + 160 + W.RECENT - 1) and not shown(bell(five), T0 + 160 + W.RECENT))
runs = [start(i * 3700 + j, f"r{i}-{j}") for i in range(30) for j in range(3)]
many_ = shown(bell(runs, T0 + 31 * 3700), T0 + 31 * 3700)
ok("30 findings of one account: 10 messages and one for the rest", len(many_) == 11 and many_[-1]["title"].startswith("20 more")
   and len({x["key"] for x in many_}) == 11, [x["title"] for x in many_])
both = shown(bell(runs, T0 + 31 * 3700, [OLD]), T0 + 31 * 3700)
ok("... with a file that cannot be read: still 11 of the bell's places, and it is said", len(both) == 11 < notifications.MAX_ITEMS
   and OLD in both[0]["text"] and both[-1]["title"].startswith("21 more"), [x["title"] for x in both])

b = W.Bell()
lg = Log(five)
b.look(lg, now=LATER)
kept = b.found
b.changed = LATER                                            # a sign-in since
real, W.judge = W.judge, lambda *a: 1 / 0
b.look(lg, now=LATER + W.EVERY)
W.judge = real
its = shown(b, LATER)
ok("the judge fails: nothing is raised, it is said, and the last findings stay", b.found == kept and len(its) == 2
   and its[0]["key"] == "signin-unread:failed" and "could not be worked out" in its[0]["text"], its)
b.look(lg, now=LATER + 2 * W.EVERY)
ok("... the next good look takes the message away", [x["title"] for x in shown(b, LATER)] == [i5["title"]], shown(b, LATER))
quiet, reads = W.Bell(), lg.reads
quiet.look(lg, now=LATER)
for i in range(1, 50):
    quiet.look(lg, now=LATER + i * W.EVERY)
ok("no sign-in since: the log is read once, then not again", lg.reads == reads + 1, lg.reads - reads)
young = W.Bell()
ok("in the first minutes after a start nothing is claimed; without an answer after 10 minutes it is said",
   young.items(young.born + 60, str, str, str) == [] and len(young.items(young.born + W.LATEST, str, str, str)) == 1)
upd_ = [start(i, f"o{i}") for i in range(3)]
ok("an update's own entry has its time to arrive: nothing rings in between", bell(upd_, T0 + WAIT + 60).found == []
   and bell(upd_ + [ev("update_done", 60, user="Settings")], T0 + WAIT + W.SLACK + 10).found == [] and bell(upd_, T0 + WAIT + W.SLACK + 10).found)

PERSON = "lg-test-analyst"
five_ = [dict(r, user=PERSON) for r in five]
BASE = tempfile.mkdtemp(prefix="lg-test-signin-bell-")
try:
    os.makedirs(os.path.join(BASE, "data"))
    with open(os.path.join(BASE, "data", "users.json"), "w", encoding="utf-8") as fh:
        json.dump({"users": {PERSON: {"role": "analyst", "status": "active", "profile": {"full_name": "Ada Example"}}}}, fh)
    al, was = SA.Alerts(BASE, env={}), W.BELL
    W.BELL = bell(five_, bad=[OLD], log=People)
    mine = lambda who, perms: [x for x in al.for_user(who, now=LATER, has_perm=lambda p: p in perms) if x["id"].startswith("sys:signin-")]  # noqa: E731
    try:
        seen_by = {r: len(mine("someone", set(A.AUTH["roles"].perms(r)))) for r in lg_inproc.builtin_roles(auth)}
        ok("only administrators see them, the 'could not be read' one too", seen_by.get("admin") == 2 and len(seen_by) > 4
           and not any(n for r, n in seen_by.items() if r != "admin"), seen_by)
        adm = {"users", "audit", "settings"}
        ok("neither permission alone is enough", not mine("someone", {"users"}) and not mine("someone", {"audit"}))
        ok("the person is named by full name", any("Ada Example" in x["title"] for x in mine("a", adm)))
        W.judge = lambda *a: 1 / 0
        ok("a bell answer neither reads the log nor judges", len(mine("a", adm)) == 2)
        W.judge = real
        W.BELL, read_json, SA._read_json = W.Bell(), SA._read_json, lambda _p: 1 / 0
        try:
            ok("no finding: no file is read for it", al._signins(time.time()) == [])
        finally:
            W.BELL, SA._read_json = bell(five_, bad=[OLD], log=People), read_json
        real_now, SA.time.time = SA.time.time, lambda: LATER
        try:
            al.clear("a", [x["id"] for x in mine("a", adm)])
            ok("cleared: gone for that administrator, there for another", not mine("a", adm) and len(mine("b", adm)) == 2)
            W.BELL = W.Bell()                              # a restart: nothing worked out yet
            al.clear("a", ["sys:something-else"])
            W.BELL = bell(five_, log=People)
            ok("... and stays cleared when another alert is cleared right after a restart", not mine("a", adm) and len(mine("b", adm)) == 1)
        finally:
            SA.time.time = real_now
    finally:
        W.BELL, W.judge = was, real

    # a real log with an archive that cannot be read: no writer waits for the bell
    import fcntl
    import audit_chain  # noqa: E402
    real_log = auth.Audit(os.path.join(BASE, "data", "audit.log"))
    os.makedirs(real_log.chain.dir, exist_ok=True)
    with open(os.path.join(real_log.chain.dir, "audit-20200101-000000.log.gz"), "wb") as fh:
        fh.write(b"not an archive")
    real_log.add("login", user=PERSON, ip=A1, ua=FF)
    asked, flock = [], fcntl.flock
    fcntl.flock = lambda fd, how: (asked.append(how), flock(fd, how))[1]
    b, t_ = W.Bell(), time.time()
    try:
        for i in range(10):
            b.changed = t_ + i * W.EVERY                          # a sign-in since the last look
            b.look(real_log, now=t_ + i * W.EVERY)
    finally:
        fcntl.flock = flock
    ok("an archive that cannot be read, ten looks: each reads, none takes the log's lock, and it is said", b.tried == t_ + 9 * W.EVERY
       and fcntl.LOCK_SH not in asked and b.unread == ["audit-20200101-000000.log.gz"], (b.tried - t_, asked, b.unread, b.failed))
    read_, reading, looker = audit_chain.Chain._read, threading.Event(), []

    def slowly(self):
        if threading.get_ident() in looker:
            reading.set()
            time.sleep(1.5)
        return read_(self)

    def look_():
        looker.append(threading.get_ident())
        W.Bell().look(real_log)
    audit_chain.Chain._read = slowly
    try:
        th = threading.Thread(target=look_)
        th.start()
        reading.wait(10)
        longest, until = 0.0, time.time() + 2.6                    # over the first read and the second
        while time.time() < until:
            s_ = time.time()
            real_log.add("data_viewed", user=PERSON, ip=A1, ua=FF)
            longest = max(longest, time.time() - s_)
            time.sleep(0.1)
        still = th.is_alive()
        th.join(10)
    finally:
        audit_chain.Chain._read = read_
    ok("entries written during both 1.5 s reads of a look are not held up", still and longest < 0.7, (still, round(longest, 2)))

    # a look while an entry is being added: the log's last line is half there (the look takes no lock)
    import types
    half = os.path.join(BASE, "half", "audit.log")
    os.makedirs(os.path.dirname(half))
    chain_ = audit_chain.Chain(half)
    for r in five_:
        if os.path.exists(half):
            with open(chain_.head_path, "rb") as fh:
                head_before = fh.read()                           # audit.head is written after the line: it still names the fourth
        chain_.append(dict(r, detail="Zoë"))
    with open(half, "rb") as fh:
        whole = fh.read()
    with open(chain_.head_path, "rb") as fh:
        head_after = fh.read()
    last = whole.rindex(b"\n", 0, -1) + 1                          # where the fifth entry starts
    people_log = types.SimpleNamespace(chain=audit_chain.Chain(half), is_selftest=lambda _r: False)
    for name, cut, count in (("in the middle of the JSON", whole.index(b'"password_ok"', last) + len(b'"password_ok"'), 4),
                             ("in the middle of a character", whole.index("ë".encode(), last) + 1, 4),
                             ("whole, only its line end missing: an entry", len(whole) - 1, 5)):
        with open(half, "wb") as fh:
            fh.write(whole[:cut])
        with open(chain_.head_path, "wb") as fh:
            fh.write(head_before)
        b = W.Bell()
        b.look(people_log, now=LATER)
        got_ = [f[3] for f in b.found], b.unread, b.failed, [x["title"] for x in shown(b) if x["key"].startswith(("signin-unread", "signin-damaged"))]
        ok(f"the last line half written, {name}: no 'could not be checked' and no damage told, {count} entries are judged",
           got_ == ([count], [], False, []), got_)
        with open(half, "wb") as fh:
            fh.write(whole)
        with open(chain_.head_path, "wb") as fh:
            fh.write(head_after)
        b.changed = LATER                                         # the entry's own mark (Audit.add)
        b.look(people_log, now=LATER + W.EVERY)
        got_ = b.tried == LATER + W.EVERY, [f[3] for f in b.found], b.unread, b.failed
        ok(f"... {name}: at the next look its line is whole, and it is counted once", got_ == (True, [5], [], False), got_)

    # findings are there, then a file of the log cannot be read: the current file (nothing new to judge by), or an archive
    b = W.Bell()
    b.look(people_log, now=LATER)
    before_ = list(b.found)
    os.chmod(half, 0)
    try:
        b.changed = LATER
        b.look(people_log, now=LATER + W.EVERY)
    finally:
        os.chmod(half, 0o600)
    got_ = b.tried == LATER + W.EVERY, b.unread, b.found, [x["key"].split(":")[0] for x in shown(b)]
    end_ = T0 + 160 + W.RECENT                                     # 7 days after their last try
    aged = [any(x["key"].startswith(W.KEY) for x in shown(b, t)) for t in (end_ - 1, end_)]
    ok("the current file cannot be read: the findings from before stay in the bell, beside the notice, for their 7 days", len(before_) == 1
       and got_ == (True, ["audit.log"], before_, ["signin-unread", "signin-first"]) and aged == [True, False], (got_, aged))
    os.makedirs(chain_.dir, exist_ok=True)
    with open(os.path.join(chain_.dir, "audit-20200101-000000.log.gz"), "wb") as fh:
        fh.write(b"not an archive")
    chain_.append(start(200, "r5", user=PERSON))
    b = W.Bell()
    b.found = before_
    b.look(people_log, now=LATER)
    got_ = b.unread, [f[3] for f in b.found], [x["key"].split(":")[0] for x in shown(b)]
    ok("only an archive cannot be read: judged anew from the rest, beside the notice",
       got_ == (["audit-20200101-000000.log.gz"], [6], ["signin-unread", "signin-first"]), got_)

    # the queue's thread: a look that hangs or fails never holds it
    import audit_checkpoint as CK  # noqa: E402
    import audit_queue  # noqa: E402
    drained, nap = [], time.sleep
    quick = types.SimpleNamespace(time=time.time, sleep=lambda s: nap(0.02 if s <= 60 else 30))
    keep = CK.time, W.time, W.BELL, audit_queue.drain
    CK.time = W.time = quick
    audit_queue.drain = lambda *a, **k: drained.append(time.time())
    slow = Log(five)
    slow.hold = 1.5
    try:
        W.BELL = W.Bell()
        W.judge = lambda *a: 1 / 0
        threading.Thread(target=CK.loop, args=(types.SimpleNamespace(data=BASE), slow), daemon=True).start()
        end = time.time() + 10
        while not slow.reads and time.time() < end:
            nap(0.01)
        n0 = len(drained)
        nap(1)
        ok("a read of 1.5 s: the update queue is drained meanwhile, every turn", slow.reads == 1 and len(drained) - n0 >= 10, (slow.reads, len(drained) - n0))
        nap(1.2)
        n1 = len(drained)
        nap(0.5)
        ok("... and after the judge failed: the queue goes on, the bell says it", len(drained) > n1 and W.BELL.failed, (len(drained), n1, W.BELL.failed))
    finally:
        CK.time, W.time, W.BELL, audit_queue.drain = keep
        W.judge = real
finally:
    shutil.rmtree(BASE, ignore_errors=True)
ok("Audit.add marks an accepted password and a sign-in for the bell, nothing else", (lambda b_: (b_.note("data_viewed"), b_.changed)[1] == 0
   and (b_.note("password_ok"), b_.changed)[1] > 0)(W.Bell()) and "signin_watch.BELL.note(event, decoy)" in src)
if H.NODE:
    m = re.search(r"^  const want = \(location\.hash.*?^  show\([^\n]*\n", H.page_src("audit.js"), re.M | re.S)
    go = re.search(r"^    (go\(url, label\) \{.*?^    \}),\n", H.page_src("loader.js"), re.M | re.S)
    JS = H.extract(H.page_src("audit.js"), ["$"]) + r"""
const out = {}, tabs = [{ dataset: { tab: "auth" } }, { dataset: { tab: "system" } }];
function start(location) {                                       // what the page does at its start
  $("logOdd").setAttribute("aria-pressed", "false"); $("logAlerts").checked = true;
  let to; const show = (t) => { to = t; };
  { """ + (m.group(0) if m else "") + r""" }
  return [to, $("logOdd").getAttribute("aria-pressed"), $("logAlerts").checked];
}
for (const h of ["#suspicious", "#auth", "#nothing"]) out[h] = start({ hash: h });
{ // the bell's link followed on the Audit portal itself, another tab open: loader.js opens the page again at that place
  let loads = 0;
  const location = { origin: "http://localhost", pathname: "/audit", search: "", hash: "#system", href: "http://localhost/audit#system", reload() { loads++; } };
  const loader = { """ + (go.group(1) if go else "go() {}") + r""" };
  loader.go("/audit#suspicious");
  out.here = [loads, ...start(location)];
}
console.log(JSON.stringify(out));
"""
    o, err = H.run(JS, {})
    ok("/audit#suspicious opens Authentication with Suspicious on; other places as before", o and o["#suspicious"] == ["auth", "true", False]
       and o["#auth"] == ["auth", "false", True] and o["#nothing"] == ["overview", "false", True], o or err)
    ok("... also when the bell's link is followed on the Audit portal itself: opened again, once, with the list", o
       and o["here"] == [1, "auth", "true", False], o or err)
else:
    H.no_node(ok, "the link to the Suspicious list (node)")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
