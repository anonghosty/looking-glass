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
   and said.get(8, "").endswith(f"from {B1}") and "do not exist" in said.get(8, "") and "/24" not in said.get(8, ""), said)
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
spray = [start(i * 60, f"s{i}", user=f"example-{i}", ip=B1) for i in range(3)]
ok("three accounts from one address: first, with the number", all(x["level"] == "first" and "3 accounts from the same address" in words(x)
   for x in judge(spray)) and len(judge(spray)) == 3)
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
console.log(JSON.stringify({ text: b.textContent, kids: b.children.length, cls: [b.className, c.className] }));
"""
    o, err = H.run(JS, {"level": "first", "reasons": ["<img src=x onerror=1>", "second"]})
    ok("T20 the page writes the reasons as plain text, one line each, with the level in words", bool(o) and o.get("kids") == 3
       and "<img src=x onerror=1>" in o.get("text", "") and "look at this first" in o.get("text", ""), o or err)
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
  answer = D.found; $("logOdd").click(); await wait(); out.found = see();
  const tr = $("logTable").children[0].children[0];
  out.cell = tr.children[1].textContent; out.row = tr.className;
  console.log(JSON.stringify(out));
})();
"""
    row = {"t": 1, "label": "Password accepted at sign-in", "user": WHO, "detail": "", "alert": False}
    base_ = {"rows": [], "total": 0, "counts": {"auth": 3}, "suspicious": 0, "wait_minutes": 20}
    o, err = H.run(JS, {"none": base_, "older": dict(base_, not_judged_before=True, judged_from="2026-01-02"), "hidden": dict(base_, suspicious=4), "broken": dict(base_, suspicious=None, rows=[row], total=1),
                        "found": dict(base_, suspicious=1, total=1, rows=[dict(row, suspicious={"level": "look", "reasons": ["made-up reason"]})])})
    o = o or {}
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
    ok("the older audit list's search does not look inside the flow id", get("auditor", "/api/admin/audit?q=secretflow").json["total"] == 0)
    ok("with a search the pairs are still judged first", get("auditor", f"/api/audit/events?tab=auth&suspicious=1&q=midnight&{P}").json["total"] == 0)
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
       cr[0][-4:] == ["suspicious", "suspicious_reasons", "Downloaded by", "Downloaded at"]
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
finally:
    shutil.rmtree(TMP, ignore_errors=True)

changed, notes = lg_inproc.data_changes(DATA_BEFORE, lg_inproc.data_snapshot())
for n in notes:
    print(n)
ok("the live data/ folder is untouched (the routes ran on a copy of it)", not changed, changed[:10])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
