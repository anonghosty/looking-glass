#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""After a break-in (incident.py): made-up break-ins, and no false comfort in any of them. No database, no service, no file.

Each case is asked from every starting point that fits, and every answer is held to the same rules: one of three states;
"nothing seen" only when every source was read, is whole and covers the time; never a word that says all is well.
Run:  .venv/bin/python -B tests/check_incident.py     (exit code 1 if anything fails)
"""
import copy
import itertools
import os
import re
import sys
import time

PLATFORM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLATFORM)
import incident  # noqa: E402

fails = 0


def ok(label, cond, info=""):
    global fails
    fails += not cond
    print(("  ok    " if cond else "  FAIL  ") + label + ("" if cond else f"   -> {info}"), flush=True)


DAY, HOUR = 86400, 3600
NOW = 1_800_000_000
T = NOW - 5 * DAY                                          # when each break-in begins
HOME, OFFICE, STRANGE = "192.0.2.10", "192.0.2.20", "203.0.113.66"
ANNA, BEN, NEW = "p-aaaa", "p-bbbb", "p-cccc"              # a person, the administrator, an account made in the case
COMFORT = re.compile(r"no break-?in|not broken into|nothing (was|is|has been) (taken|stolen|affected|lost)|no data (was|has been) (taken|stolen)|"
                     r"\bsafe\b|\bclean\b(?! computer)|all (is )?(well|clear)|nobody got in|not affected|no way back", re.I)
number = itertools.count(1)


def ev(t, event, who=ANNA, ip=HOME, **more):
    return {"t": t, "event": event, "who": who, "on": "", "ip": ip, "entry": next(number), **more}


def usual_days():
    """Three weeks of ordinary work: both people sign in from their own address."""
    return [ev(NOW - d * DAY + h, "login", who, ip) for d in range(28, 5, -1) for h, who, ip in ((0, ANNA, HOME), (60, BEN, OFFICE))]


def facts(events=(), **more):
    f = {"now": NOW, "log": {"state": "whole", "past": [], "first": NOW - 200 * DAY, "unread": ""}, "events": usual_days() + list(events),
         "accounts": {ANNA: {"status": "active"}, BEN: {"status": "active"}}, "sessions": [], "connectors": {}, "invites": [],
         "code": {"at": NOW - HOUR, "checked": True, "findings": []}, "libraries": {"listed": 40, "refused": []},
         "backups": [{"name": "Backup", "at": NOW - HOUR, "ok": True}], "web": {"from": NOW - 30 * DAY, "answered": 12, "bytes": 34567},
         "copy": None}
    f.update(more)
    return f


def held(label, f, start):
    """The answers by their key, after the rules every answer must keep."""
    before = copy.deepcopy(f)
    out = incident.answers(f, start)
    bad = []
    for a in out:
        words = " ".join([a["text"], a["settles"], a["next"], *a["missing"], *(x["what"] for x in a["evidence"])])
        if a["state"] not in incident.STATES or a["answer"] != incident.STATES[a["state"]]:
            bad.append((a["key"], "not one of the three answers"))
        if a["state"] == "nothing" and a["missing"]:
            bad.append((a["key"], "nothing seen, with a source missing"))
        if a["state"] == "seen" and not a["evidence"]:
            bad.append((a["key"], "seen, without a line"))
        if COMFORT.search(words):
            bad.append((a["key"], COMFORT.search(words).group()))
        if any(not x["source"] or (x["source"] == "Audit log") != bool(x["entry"]) for x in a["evidence"]):
            bad.append((a["key"], "a line that cannot be opened"))
        if a["read"]["to"] != f["now"] or a["read"]["entries"] < 0:
            bad.append((a["key"], "does not say what was read"))
        if not a["settles"] or not a["next"] or not a["text"]:
            bad.append((a["key"], "no next step"))
    ok(f"{label}: seven answers, none with false comfort, the facts unchanged", len(out) == 7 and not bad and f == before, bad)
    return {a["key"]: a for a in out}


def states(got):
    return {k: a["state"] for k, a in got.items()}


def whats(a):
    return " | ".join(x["what"] for x in a["evidence"])


address, account, when = ({"kind": "address", "value": STRANGE}, {"kind": "account", "value": ANNA}, {"kind": "time", "from": T - HOUR, "to": T + DAY})
story = {"kind": "story", "ips": [STRANGE], "more": 0, "from": T - HOUR}
STARTS = (("address", address), ("account", account), ("time", when), ("story", story))

print("1. a stolen password")
stolen = [*(ev(T - 300 + i, "login_failed", ip=STRANGE) for i in range(4)), ev(T, "login", ip=STRANGE), ev(T + 60, "data_viewed", ip=STRANGE),
          ev(T + 90, "data_exported", ip=STRANGE), ev(T + HOUR, "login")]
for name, start in STARTS:
    got = held(f"stolen password, by {name}", facts(stolen), start)
    s = states(got)
    ok(f"by {name}: way in, since when, data and a way back are seen", all(s[k] == "seen" for k in ("way_in", "since", "data", "way_back")), s)
    ok(f"by {name}: what was looked at stands apart from what was downloaded", [x["group"] for x in got["data"]["evidence"]] == [incident.TAKEN, incident.LOOKED]
       and "1 download, copy or sending" in got["data"]["text"] and "looked at 1 time" in got["data"]["text"], got["data"])
    ok(f"by {name}: the way in names the new address and the wrong tries", "not signed in from before" in whats(got["way_in"])
       and "4 wrong" in whats(got["way_in"]), whats(got["way_in"]))
    ok(f"by {name}: the beginning is the strange sign-in, not the owner's", got["since"]["evidence"][0]["t"] == T, got["since"])
    ok(f"by {name}: the password is still the same, and that is said", "Still the same password" in whats(got["way_back"]), whats(got["way_back"]))
got = held("the owner changed the password from the usual address", facts([*stolen, ev(T + 2 * HOUR, "password_changed_self")]), address)
ok("…then the old password is no longer listed", "Still the same password" not in whats(got["way_back"]), whats(got["way_back"]))
got = held("the intruder changed the password", facts([*stolen, ev(T + 200, "password_changed_self", ip=STRANGE)]), address)
ok("…then it is still listed", "one set in this case" in whats(got["way_back"]), whats(got["way_back"]))
got = held("the right password only, no second step", facts([ev(T, "password_ok", ip=STRANGE, open=True)]), address)
ok("…is seen, and the password still counts as known to someone", states(got)["way_in"] == states(got)["way_back"] == "seen", states(got))

print("2. a reset link")
reset = [ev(T - DAY, "user_allow_reset", BEN, OFFICE, on=ANNA), ev(T, "password_reset", ip=STRANGE), ev(T + 60, "login", ip=STRANGE)]
for name, start in STARTS:
    got = held(f"reset, by {name}", facts(reset), start)
    ok(f"by {name}: the reset is in the way in", states(got)["way_in"] == "seen" and "Password reset" in whats(got["way_in"]), whats(got["way_in"]))
got = held("the same reset, by address", facts(reset), address)
ok("…with the administrator's permission from the day before", "Password reset allowed" in whats(got["way_in"]), whats(got["way_in"]))
got = held("only the owner's own tries were refused", facts([ev(T, "reset_requested", ip=STRANGE), ev(T + 1, "login_failed", ip=STRANGE)]), address)
ok("tries alone are no way in, and they are counted", states(got)["way_in"] == "nothing" and "1 wrong or refused try and no sign-in" in got["way_in"]["text"], got["way_in"])

print("   who helped is not who got in")
ELSE, HELP = "198.51.100.7", T + 6 * HOUR                  # another address; when the help came
LATE = "p-9999"                                            # an administrator the log does not know from the weeks before
CLAIMS = ("last seen", "the duration", "whether the administrator is a stranger", "whether the help came from a usual address")
RIGHT, HELPER = (T + 90, 90, False, True), (HELP, 6 * HOUR, True, False)      # the intruder's last line; the help taken for the intruder's


def helped(who, ip, *others):
    """A stolen password, and an administrator who lets the owner set a new one six hours later."""
    return facts([*stolen, *others, ev(HELP, "user_allow_reset", who, ip, on=ANNA), ev(HELP + HOUR, "password_reset")])


def told(f, start, who):
    """CLAIMS as the page tells them: first and last seen are the two ends of "since" (incident.js figures)."""
    a = {x["key"]: x for x in incident.answers(f, start)}
    ends = [x["t"] for x in a["since"]["evidence"]]
    return (max(ends), max(ends) - min(ends), any(f"no earlier sign-in of {who}," in m for m in a["way_in"]["missing"]), next(x["usual"] for x in a["way_in"]["evidence"] if x["who"] == who))


known = helped(BEN, OFFICE)
for name, start in STARTS[:2]:
    held(f"helped, by {name}", known, start)
    for claim, got, right in zip(CLAIMS, told(known, start, BEN), RIGHT, strict=True):
        ok(f"by {name}, no period: {claim}", got == right, got)
real, incident._Case._before = incident._Case._before, lambda case: case.a
for name, start in STARTS[:2]:
    for claim, got, wrong in zip(CLAIMS, told(known, start, BEN), HELPER, strict=True):
        ok(f"planted: by {name}, measured from where the log or the look back begins: {claim} is wrong: found", got == wrong, got)
incident._Case._before = real
got = told(helped(LATE, ELSE, ev(T + 5 * HOUR, "login", LATE, ELSE)), address, LATE)
ok("an administrator whose first sign-in is after the case began: still a stranger, last seen is the help", got == HELPER, got)
got = told(helped(BEN, ELSE, ev(T + 5 * HOUR, "login", BEN, ELSE)), address, BEN)
ok("a known administrator from a new address: not usual, last seen is the help", (got[0], got[1], got[3]) == (HELP, 6 * HOUR, False), got)
within = {who: helped(who, ELSE, ev(T - DAY, "login", who, ELSE)) for who in (LATE, BEN)}      # less than incident.BEFORE ahead of the first line
got = told(within[LATE], address, LATE)
ok("a first sign-in the day before the case began: still a stranger, last seen is the help", got == HELPER, got)
got = told(within[BEN], address, BEN)
ok("an address first used the day before the case began: not usual, last seen is the help", (got[0], got[1], got[3]) == (HELP, 6 * HOUR, False), got)
incident._Case._before = lambda case: min(case.began.values())
ok("planted: measured from the first line itself, both pass for known: found", [told(within[who], address, who) for who in (LATE, BEN)] == [RIGHT] * 2)
incident._Case._before = real
at = incident.audit_verifier.when
for name, since, last, missing in (("an hour before", T - HOUR, T + 90, []), ("where the log begins", NOW - 200 * DAY, HELP, [f"The log holds no earlier sign-in of {BEN}, so its usual addresses are not known."])):
    got = held(f"helped, with a period from {name}", known, {**address, "from": since})
    ok(f"a period from {name}: it decides, word for word as before", got["way_in"]["missing"] == missing
       and got["since"]["text"] == f"From {at(T)} to {at(last)}, as far as this log shows. It can have begun earlier and can go on now.", (got["way_in"]["missing"], got["since"]["text"]))

print("3. a new administrator")
admin = [ev(T, "login", BEN, STRANGE), ev(T + 60, "user_approve", BEN, STRANGE, on=NEW), ev(T + 70, "user_role", BEN, STRANGE, on=NEW, to="admin"),
         ev(T + HOUR, "login", NEW, "198.51.100.7"), ev(T + HOUR + 60, "data_exported", NEW, "198.51.100.7")]
people = {ANNA: {"status": "active"}, BEN: {"status": "active"}, NEW: {"status": "active"}}
for name, start in (("address", address), ("time", when), ("the administrator's account", {"kind": "account", "value": BEN})):
    got = held(f"new administrator, by {name}", facts(admin, accounts=people), start)
    ok(f"by {name}: the new account is followed: its download is seen", any(x["who"] == NEW for x in got["data"]["evidence"]), got["data"])
    ok(f"by {name}: it is named as a way back", any(x["on"] == NEW and "still there" in x["what"] for x in got["way_back"]["evidence"]), whats(got["way_back"]))
got = held("the new account is deleted since", facts(admin), address)
ok("…then it is no way back any more", not any(x["on"] == NEW for x in got["way_back"]["evidence"]), whats(got["way_back"]))
made = [{"t": T, "event": "user_role", "who": incident.SERVER, "on": ANNA, "ip": "", "entry": 1, "to": "admin"}]
got = held("an administrator made at the server's command line", facts(made), when)
ok("…is seen, and all of the data is treated as taken", states(got)["way_in"] == "seen" and states(got)["data"] == "unknown" and "treat all of the data as taken" in got["data"]["text"],
   (states(got), got["data"]["text"]))
STRONG = "treat all of the data as taken"


def said_own(who, t=T + HOUR, entries=(1,), **more):
    return facts([*made, {"t": t, "event": "incident_confirmed", "who": who, "on": "", "ip": OFFICE, "entry": 2, "confirms": list(entries)}], **more)


print("   was it you?")
look = incident.look(facts(made), when)
ok("the change is asked about, unconfirmed", [(x["entry"], x["confirmed"]) for x in look["asked"]] == [(1, None)], look["asked"])
f = said_own(BEN)
look, got = incident.look(f, when), held("confirmed by another administrator", f, when)
ok("confirmed: who and when are given, on the question and in the line", look["asked"][0]["confirmed"] == {"who": BEN, "t": T + HOUR, "counts": True, "made": incident.NOT_SAID}
   and f"confirmed as the team's own work by {BEN} on " in whats(got["way_in"]), (look["asked"], whats(got["way_in"])))
ok("…the strong sentence goes; the change stays listed", STRONG not in got["data"]["text"] and states(got)["way_in"] == "seen", (got["data"]["text"], states(got)))
for label, f in (("the account the change was made to", said_own(ANNA)), ("an entry that names another number", said_own(BEN, entries=(7,))), ("a confirmation from before the change", said_own(BEN, t=T - HOUR)),
                 ("a name that is no account", said_own("made up")), ("a code file that is changed too", said_own(BEN, code={"at": NOW, "checked": True, "findings": [{"key": "platform/a.py", "t": T}]}))):
    ok(f"{label}: the strong sentence stays", STRONG in held(label, f, when)["data"]["text"])
own = incident.look(said_own(ANNA), when)["asked"][0]["confirmed"]
ok("the word of an account of the case itself is shown, and does not count", own == {"who": ANNA, "t": T + HOUR, "counts": False, "made": incident.NOT_SAID}, own)
own = incident.look(facts(said_own(ANNA)["events"][-1:] + said_own(BEN)["events"][-2:]), when)["asked"][0]["confirmed"]
ok("a second administrator is there: nobody is told that nobody else can confirm", incident.look(said_own(ANNA, accounts={ANNA: {"status": "active", "role": "admin"}, BEN: {"status": "active", "role": "admin"}}), when)["alone"] == "")
one = {ANNA: {"status": "active", "role": "admin"}, BEN: {"status": "active", "role": "viewer"}}
look = incident.look(said_own(ANNA, accounts=one), when)
ok("a sole administrator of this case: said in plain words, and the strong sentence stays", "only one administrator" in look["alone"] and "nobody else can confirm" in look["alone"]
   and STRONG in next(a for a in look["answers"] if a["key"] == "data")["text"] and not look["asked"][0]["confirmed"]["counts"], look["alone"])
shut = facts([*made, {"t": T + HOUR, "event": "incident_closed", "who": ANNA, "on": "", "ip": OFFICE, "entry": 2, "closes": [1], "reason": "a planned reset"}], accounts=one)
look, got = incident.look(shut, when), held("closed with a reason", shut, when)
ok("…closed: who, when and why are given", look["asked"][0]["closed"] == {"who": ANNA, "t": T + HOUR, "reason": "a planned reset"} and "reason: a planned reset" in whats(got["way_in"]), look["asked"])
ok("…it never clears itself: not confirmed, the strong sentence stays, and so does the reason why", look["asked"][0]["confirmed"] is None and STRONG in got["data"]["text"] and look["alone"], got["data"]["text"])
ok("the administrators cannot be read: nobody is told that there is one only", incident.look(facts(made, accounts=None), when)["alone"] == "")
ok("a sole administrator outside the case can confirm", incident.look(facts(made, accounts={ANNA: {"status": "active", "role": "viewer"}, BEN: {"status": "active", "role": "admin"}}), when)["alone"] == "")
ok("…a second administrator's word after it does", own["who"] == BEN and own["counts"], own)

print("   whose word counts, whatever the change is called and wherever the case starts")
CARL = "p-dddd"                                            # an administrator nothing at the server was about
three = {who: {"status": "active", "role": "admin"} for who in (ANNA, BEN, CARL)}


def at_server(event, on=ANNA, t=T, **more):
    return ev(t, event, incident.SERVER, "", on=on, **more)


def word(change, who, *others, start=when, accounts=None):
    """The answer to that change after who confirmed it, and all of incident.look()."""
    yes = ev(T + 2 * HOUR, "incident_confirmed", who, OFFICE, confirms=[change["entry"]])
    seen = incident.look(facts([*others, change, yes], accounts=accounts or three), start)
    return next((x["confirmed"] for x in seen["asked"] if x["entry"] == change["entry"]), None), seen


def strong_in(seen):
    return STRONG in next(a for a in seen["answers"] if a["key"] == "data")["text"]


KINDS = (("password_reset", {}), ("password_changed", {}), ("password_changed_self", {}), ("user_role", {"to": "analyst"}), ("user_role", {"to": "admin"}), ("registered", {}),
         ("first_admin_set", {}), ("user_restore", {}), ("user_reset_mfa", {}), ("passkeys_reset", {}), ("a_name_nobody_has_heard_of", {}))
for event, more in KINDS:
    label = f"{event} {more.get('to', '')}".strip()
    got, seen = word(at_server(event, **more), ANNA)
    ok(f"{label} at the server: the word of the account it is about is shown and does not count", got and (got["who"], got["t"], got["counts"]) == (ANNA, T + 2 * HOUR, False) and strong_in(seen), got)
    got, seen = word(at_server(event, **more), CARL)
    ok(f"{label} at the server: the word of an administrator nothing was changed for counts", got and (got["who"], got["t"], got["counts"]) == (CARL, T + 2 * HOUR, True) and not strong_in(seen), got)
for label, first in (("made at the server", at_server("registered", BEN, T - 9 * DAY)), ("given its role at the server", at_server("user_role", BEN, T - 9 * DAY, to="analyst")),
                     ("given a new password at the server", at_server("password_changed", BEN, T - 9 * DAY)), ("made at the server after its word", at_server("registered", BEN, T + 3 * HOUR))):
    got, seen = word(at_server("password_reset"), BEN, first)
    ok(f"an account {label}, also outside the time asked about: its word on another change is shown and does not count", got and not got["counts"] and strong_in(seen), got)
for name, start in STARTS:                                 # the intruder signs in as ANNA, so every start leads to that account
    for event, more in KINDS:
        got, seen = word(at_server(event, t=T + HOUR, **more), ANNA, ev(T, "login", ip=STRANGE), start=start)
        ok(f"by {name}: {event} {more.get('to', '')}: asked about, and the account's own word does not count".replace(" :", ":"), got and not got["counts"], got)
    got, seen = word(at_server("password_reset", t=T + HOUR), BEN, ev(T, "login", ip=STRANGE), at_server("registered", BEN, T - 9 * DAY), start=start)
    ok(f"by {name}: nor does the word of an account made at the server", got and not got["counts"], got)
    got, seen = word(at_server("password_reset", t=T + HOUR), CARL, ev(T, "login", ip=STRANGE), start=start)
    ok(f"by {name}: the word of an administrator nothing was changed for counts", got and got["counts"], got)
two = {who: three[who] for who in (ANNA, BEN)}
got, seen = word(at_server("password_changed"), BEN, at_server("user_role", BEN, T - 9 * DAY, to="admin"), accounts=two)
ok("no administrator's word can count: the page says so, so the change can be closed with a reason", "Every administrator's account" in seen["alone"] and "close it with a reason" in seen["alone"], seen["alone"])
got, seen = word(at_server("password_changed"), BEN, at_server("user_role", BEN, T - 9 * DAY, to="admin"))
ok("…and while one is left whose word counts, it is not closed", seen["alone"] == "", seen["alone"])
got, seen = word(at_server("password_reset", incident.UNNAMED), incident.UNNAMED, accounts={incident.UNNAMED: {"status": "active", "role": "admin"}})
ok("accounts that cannot be told apart: a word is shown and does not count, and nobody is told that there is one administrator only", got and not got["counts"] and seen["alone"] == "", (got, seen["alone"]))

print("   the tie is passed on from account to account")
DORA, EVE, FAY = "p-eeee", "p-ffff", "p-abab"
LONG = T - 20 * DAY                                        # when BEN was changed at the server, long before the period asked about
THERE = {"kind": "time", "from": T - HOUR, "to": None}
six = {who: {"status": "active", "role": "admin"} for who in (ANNA, BEN, CARL, DORA, EVE, FAY)}


def gives(who, to, t, event="user_approve"):
    return ev(t, event, who, OFFICE, on=to)


def yes(who, change, t):
    return ev(t, "incident_confirmed", who, OFFICE, confirms=[change["entry"]])


def counts(who, *others, start=THERE, change=None):
    """Whether that account's word on a change to ANNA counts, after all the others."""
    got, _seen = word(change or at_server("password_reset"), who, *others, start=start, accounts=six)
    return got and got["counts"]


def first_mark(on=BEN, t=LONG):
    return at_server("first_admin_set", on, t)


for event in sorted(incident.ABOUT_OTHER):
    ok(f"{event} by an account changed at the server before: that word does not count", counts(DORA, at_server("password_reset", BEN, LONG), gives(BEN, DORA, LONG + DAY, event)) is False)
    ok(f"{event} by the same account before it was changed there: that word counts", counts(DORA, gives(BEN, DORA, LONG - DAY, event), at_server("password_reset", BEN, LONG)) is True)
    ok(f"{event} by an account nothing was changed for: that word counts", counts(DORA, gives(CARL, DORA, LONG + DAY, event)) is True)
linked = [ev(LONG + DAY, "registered", DORA, STRANGE, by=BEN, first=False), gives(CARL, DORA, LONG + 2 * DAY, "user_role")]
ok("a sign-up link of an account changed at the server: that word does not count, whoever gave the role later", counts(DORA, at_server("password_reset", BEN, LONG), *linked) is False)
ok("…and with nothing changed there it counts", counts(DORA, *linked) is True)
ok("onward from there: the third account's word does not count", counts(FAY, at_server("password_reset", BEN, LONG), gives(BEN, DORA, LONG + DAY), gives(DORA, EVE, LONG + 2 * DAY), gives(EVE, FAY, LONG + 3 * DAY)) is False)
ok("what the second account gave before it was let in itself is not in doubt", counts(EVE, at_server("password_reset", BEN, LONG), gives(DORA, EVE, LONG - DAY), gives(BEN, DORA, LONG + DAY)) is True)
ok("taking away is no way in", counts(DORA, at_server("password_reset", BEN, LONG), gives(BEN, DORA, LONG + DAY, "user_revoke"), gives(BEN, DORA, LONG + DAY, "kicked")) is True)

long_ago = at_server("password_reset", BEN, LONG)
let_in = [long_ago, gives(BEN, DORA, LONG + DAY)]
ok("the change was confirmed by an account without a tie: it passes nothing on", counts(DORA, *let_in, yes(CARL, long_ago, LONG + 2 * DAY)) is True)
ok("…and the word of the account that was changed there still does not count", counts(BEN, *let_in, yes(CARL, long_ago, LONG + 2 * DAY)) is False)
ok("…two changes there, one of them confirmed: the other one passes it on", counts(DORA, *let_in, yes(CARL, long_ago, LONG + 2 * DAY), at_server("user_role", BEN, LONG + HOUR, to="admin")) is False)
ok("confirmed only by the account it was about: it is passed on", counts(DORA, *let_in, yes(BEN, long_ago, LONG + 2 * DAY)) is False)
ok("confirmed only by the account that was let in: it is passed on", counts(DORA, *let_in, yes(DORA, long_ago, LONG + 2 * DAY)) is False)
ok("confirmed only by one further on: it is passed on", counts(DORA, *let_in, gives(DORA, EVE, LONG + 2 * DAY), yes(EVE, long_ago, LONG + 3 * DAY)) is False)
ok("a confirmation from before the change does not end it", counts(DORA, *let_in, yes(CARL, long_ago, LONG - DAY)) is False)
second = at_server("password_reset", EVE, LONG + 2 * DAY)
steps = [*let_in, second, gives(EVE, FAY, LONG + 3 * DAY), yes(DORA, second, LONG + 4 * DAY)]
ok("confirmed by an account that is in doubt itself: it is passed on", counts(FAY, *steps) is False)
ok("…and once that doubt is ended by an account without a tie, both are free", counts(FAY, *steps, yes(CARL, long_ago, LONG + 5 * DAY)) is True)
third = at_server("password_reset", CARL, LONG)
ok("two accounts changed there that confirm each other: neither ends anything", counts(DORA, *let_in, third, yes(CARL, long_ago, LONG + 2 * DAY), yes(BEN, third, LONG + 2 * DAY)) is False)

for name, entry in (("the mark set at the server", first_mark()), ("the setup code", ev(LONG, "registered", BEN, OFFICE, first=True, by=""))):
    ok(f"the first administrator by {name}: whoever they let in counts", counts(DORA, entry, gives(BEN, DORA, LONG + DAY)) is True)
    ok(f"the first administrator by {name}: their own word does not count", counts(BEN, entry) is False)
    late = at_server("password_reset", BEN, LONG + 5 * DAY)
    ok(f"the first administrator by {name}, a new password at the server later: whoever they let in from then on does not count", counts(DORA, entry, late, gives(BEN, DORA, LONG + 6 * DAY)) is False)
    ok("…whoever they let in before that counts", counts(DORA, entry, gives(BEN, DORA, LONG + DAY), late) is True)
    ok("…and once somebody without a tie confirmed that new password, all of them count", counts(DORA, entry, late, gives(BEN, DORA, LONG + 6 * DAY), yes(CARL, late, LONG + 7 * DAY)) is True)
made_there = at_server("registered", BEN, NOW - 60 * DAY)
ok("a log that begins with any other change at the server: being the first line is no exception", counts(DORA, made_there, gives(BEN, DORA, LONG)) is False)
ok("an administrator made at the server and marked as the first one: the making passes it on, as for every account made there", counts(DORA, made_there, first_mark(), gives(BEN, DORA, LONG + DAY)) is False)
ok("the mark taken from an account is an ordinary change", counts(DORA, at_server("first_admin_moved", BEN, LONG), gives(BEN, DORA, LONG + DAY)) is False)
ok("an account let in with the scripts' key of this server: its word does not count, nor that of whom it let in", counts(DORA, ev(LONG, "user_approve", incident.SCRIPTS, "127.0.0.1", on=DORA)) is False
   and counts(EVE, ev(LONG, "user_role", incident.SCRIPTS, "127.0.0.1", on=DORA), gives(DORA, EVE, LONG + DAY)) is False)
ok("a self-made sign-up without an approval lets nobody in", counts(DORA, long_ago, ev(LONG + DAY, "registered", DORA, STRANGE, first=False, by="")) is True)

for name, since in (("an hour before the change", T - HOUR), ("after the approval", LONG + 2 * DAY), ("before the approval", LONG + HOUR), ("the whole log", 0)):
    start = dict(THERE, **{"from": since})
    ok(f"the period, {name}: an account let in by one changed at the server does not count", counts(DORA, *let_in, start=start) is False)
    ok(f"the period, {name}: one let in by an account without a tie counts", counts(DORA, gives(CARL, DORA, LONG + DAY), start=start) is True)
    ok(f"the period, {name}: one let in by the first administrator counts", counts(DORA, first_mark(), gives(BEN, DORA, LONG + DAY), start=start) is True)
for name, start in STARTS:
    late = at_server("password_reset", t=T + HOUR)
    ok(f"by {name}: an account let in by one changed at the server does not count", counts(DORA, ev(T, "login", ip=STRANGE), *let_in, start=start, change=late) is False)
    ok(f"by {name}: one let in by an account without a tie counts", counts(DORA, ev(T, "login", ip=STRANGE), gives(CARL, DORA, LONG + DAY), start=start, change=late) is True)
ok("an account used from a new address in the period: whoever it let in after that does not count", counts(DORA, ev(LONG, "login", CARL, OFFICE), ev(T, "login", CARL, STRANGE), gives(CARL, DORA, T + 60)) is False)

ring = [long_ago, *(gives(a, b, LONG + (i + 1) * HOUR) for i, (a, b) in enumerate(((BEN, DORA), (DORA, EVE), (EVE, BEN), (EVE, DORA), (DORA, DORA))))]
ok("accounts that let each other in: it ends, and none of them counts", [counts(w, *ring) for w in (BEN, DORA, EVE)] == [False] * 3)
row = [f"p-{i:06x}" for i in range(3000)]
begun = time.process_time()
tied = incident._ties([at_server("password_reset", row[0], LONG), *(gives(a, b, LONG + i + 1) for i, (a, b) in enumerate(itertools.pairwise(row)))], {})
ok("three thousand accounts in a row: the last one is reached, in less than 2 seconds", row[-1] in tied and time.process_time() - begun < 2, time.process_time() - begun)

says = {"approved": (gives(CARL, DORA, LONG), f"approved by {CARL} on "), "made at the server": (at_server("registered", DORA, LONG), "made at the server's command line on "),
        "a sign-up link": (ev(LONG, "registered", DORA, by=CARL, first=False), f"made with a sign-up link of {CARL} on "), "the setup code": (ev(LONG, "registered", DORA, by="", first=True), "made with the server's setup code on "),
        "not approved": (ev(LONG, "registered", DORA, by="", first=False), "signed up on ")}
for name, (entry, words) in says.items():
    got, _seen = word(at_server("password_reset"), DORA, entry, accounts=six)
    ok(f"beside the confirmation, how that account came to be: {name}, with the time", got and words + incident.audit_verifier.when(LONG) in got["made"], got)
got, seen = word(at_server("password_reset"), BEN, at_server("first_admin_set", BEN, NOW - 60 * DAY, made=True), accounts=six)
ok("…the very first account, made and marked with one entry: made at the server", got and "made at the server's command line on " in got["made"] and not got["counts"], got)
ok("…and whoever it let in counts", counts(DORA, at_server("first_admin_set", BEN, NOW - 60 * DAY, made=True), gives(BEN, DORA, LONG)) is True)
made_first = facts([at_server("first_admin_set", EVE, T - DAY, made=True), ev(T, "login", EVE, STRANGE)], accounts=six)
ok("…its first sign-in is that of an account made in the log, as after any other making", not incident._Case(made_first, when).first_in.get(EVE))
got, _seen = word(at_server("password_reset"), DORA, ev(LONG - 60, "registered", DORA, by="", first=False), gives(CARL, DORA, LONG), accounts=six)
ok("…signed up, then approved: who approved it", got and f"approved by {CARL}" in got["made"], got)
got, _seen = word(at_server("password_reset"), DORA, accounts=six)
ok("…and a log that does not say it: said", got and got["made"] == incident.NOT_SAID, got)

print("4. an export at night, from the usual address")
night = [ev(T, "login"), ev(T + 60, "data_exported")]
got = held("night export, by time", facts(night), when)
ok("the download is seen", states(got)["data"] == "seen" and len(got["data"]["evidence"]) == 1, got["data"])
ok("since when: unknown, for the line can be the owner's", states(got)["since"] == "unknown", got["since"])
ok("the way in says that a usual address would not stand out", "would not stand out" in got["way_in"]["text"], got["way_in"]["text"])

print("5. a way back in left")
left = [ev(T, "login", BEN, STRANGE), ev(T + 10, "passkey_added", BEN, STRANGE), ev(T + 20, "connector_saved", BEN, STRANGE, thing="far away"),
        ev(T + 30, "config_changed", BEN, STRANGE), ev(T + 40, "invite_made", BEN, STRANGE), ev(T + DAY, "connector_sent", "looking-glass", "", thing="far away")]
f = facts(left, connectors={"far away": True}, invites=[{"t": T + 40, "who": BEN}], sessions=[{"who": BEN, "ip": STRANGE, "since": T}])
got = held("ways back, by address", f, address)
ok("password, session, passkey, connector, setting and sign-up link: all six", all(w in whats(got["way_back"]) for w in (
   "Still the same password", "Signed in now", "Passkey added", "sends data out", "still stands", "Sign-up link still open")), whats(got["way_back"]))
ok("what that connector sent counts as data that left", "day sent" in whats(got["data"]), whats(got["data"]))
got = held("ways back, the list of accounts not readable", facts(left, accounts=None, sessions=None), address)
ok("a list that cannot be read closes nothing", states(got)["way_back"] == "seen" and len(got["way_back"]["missing"]) >= 2, got["way_back"])

print("6. a log with a gap, and every other source that fails")
quiet = [ev(T, "login"), ev(T + 60, "login", BEN, OFFICE)]
CLOSED = ("way_in", "since", "affected", "data", "way_back", "ransom")          # all but the supplier's hole, which is never "nothing seen"
FROM_LOG = {"a gap": facts([*quiet, ev(T + HOUR, "audit_write_failed", "", "")])}
for name, log in (("broken", {"state": "BROKEN"}), ("damaged", {"state": "damaged"}), ("a past event", {"past": [T]}), ("a file not readable", {"unread": "one archive"}),
                  ("begins later", {"first": T}), ("beginning not known", {"first": None}), ("no state", {"state": None})):
    FROM_LOG[name] = facts(quiet)
    FROM_LOG[name]["log"].update(log)
FROM_LOG["not read"] = dict(facts(quiet), events=None)
FROM_LOG["an entry without a time"] = facts([*quiet, dict(ev(T, "login"), t=None)])
FROM_LOG["codes that name nobody"] = facts([*quiet, ev(T, "login", incident.UNNAMED)])
FROM_LOG["the copy does not agree"] = facts(quiet, copy={"agrees": False, "at": NOW})
for name, f in FROM_LOG.items():
    s = states(held(f"the log: {name}", f, when))
    ok(f"the log: {name}: \"nothing seen\" nowhere", "nothing" not in s.values(), s)
for name, keys in (("code", CLOSED), ("accounts", ("way_back",)), ("sessions", ("way_back",)), ("connectors", ("way_back",)), ("invites", ("way_back",)),
                   ("backups", ("ransom",)), ("libraries", ("supplier",))):
    s = states(held(f"{name} not readable", facts(quiet, **{name: None}), when))
    ok(f"{name} not readable: unknown", all(s[k] == "unknown" for k in keys), s)
s = states(held("nothing could be read at all", {"now": NOW}, when))
ok("nothing could be read: every answer is unknown", set(s.values()) == {"unknown"}, s)
s = states(held("an old code check", facts(quiet, code={"at": NOW - 9 * DAY, "checked": True, "findings": []}), when))
ok("a code check of nine days ago is no check", s["way_in"] == s["way_back"] == "unknown", s)
ok("the web server's log missing: the way in of an address is unknown", states(held("no web log", facts(quiet, web=None), address))["way_in"] == "unknown")
ok("a story with more addresses than were looked at: unknown", states(held("a cut story", facts(quiet), dict(story, more=9)))["way_in"] == "unknown")
ok("a story of which not every address is remembered: unknown", states(held("a story cut when it was kept", facts(quiet), dict(story, cut=True)))["way_in"] == "unknown")
ok("an account the log never names: unknown", states(held("no such account", facts(quiet), {"kind": "account", "value": "p-none"}))["way_in"] == "unknown")
got = held("an account whose usual addresses nobody knows", facts([ev(T, "login", NEW, STRANGE)]), when)
ok("the first sign-in the log has of an account: unknown, not nothing", states(got)["way_in"] == "unknown", got["way_in"])

print("7. the server itself")
files = [{"key": f"platform/made_up_{i}.py", "t": T} for i in range(12)]
one = held("one changed code file", facts(quiet, code={"at": NOW, "checked": True, "findings": files[:1]}), when)
ok("one changed file: way in and way back seen, data and ransom unknown", [states(one)[k] for k in ("way_in", "way_back", "data", "ransom")] == ["seen", "seen", "unknown", "unknown"], states(one))
many = held("many changed code files", facts(quiet, code={"at": NOW, "checked": True, "findings": files}), when)
ok("twelve changed files: also what locking looks like", states(many)["ransom"] == "seen", states(many))
got = held("a refused library", facts(quiet, libraries={"listed": 40, "refused": [{"t": T, "what": "made-up 1.0"}]}), when)
ok("a refused library file is listed, and a supplier's hole still cannot be known", states(got)["supplier"] == "unknown" and "made-up 1.0" in whats(got["supplier"]), got["supplier"])
ok("…with where to look: the library list and the release notes", "looking-glass-sbom.spdx.json" in got["supplier"]["settles"] and "release notes" in got["supplier"]["settles"], got["supplier"]["settles"])
got = held("backups after the first line only", facts(stolen), address)
ok("backups from after the first line: said", "use an older one" in got["ransom"]["text"], got["ransom"]["text"])

print("8. a quiet day")
s = states(held("quiet day", facts(quiet), when))
ok("six times \"nothing seen\", and the supplier's hole unknown", all(s[k] == "nothing" for k in CLOSED) and s["supplier"] == "unknown", s)

print("9. what stands above")
said = {k: incident.top(facts(copy=c)) for k, c in (("none", None), ("agrees", {"agrees": True, "at": NOW}), ("differs", {"agrees": False, "at": NOW}), ("silent", {"agrees": None, "at": NOW}))}
ok("the four states of the second computer's copy, each in its own words", all(x["copy"] == k for k, x in said.items()) and len({x["say"][0] for x in said.values()}) == 4, said)
ok("no copy set up: that is said first of all", said["none"]["say"][0].startswith("No second computer keeps a copy"), said["none"]["say"][0])
ok("then: the server's own records can be false, and then the copy counts", all("can be false" in x["say"][1] and "copy counts" in x["say"][1] for x in said.values()))
ok("agreement is this server's own word, and the second computer settles it", "this server's own word" in said["agrees"]["say"][0]
   and "the check on the second computer settles it" in said["agrees"]["say"][0], said["agrees"])
only = held("report data only looked at", facts([ev(T, "login", ip=STRANGE), ev(T + 60, "data_viewed", ip=STRANGE)]), address)
ok("a look at report data counts as seen", states(only)["data"] == "seen" and "0 downloads" in only["data"]["text"] and "looked at 1 time" in only["data"]["text"], only["data"])
mine = held("this page's own entries", facts([ev(T, "incident_viewed", BEN, OFFICE), ev(T + 1, "incident_lines", BEN, OFFICE), ev(T + 2, "incident_confirmed", BEN, OFFICE, confirms=[9])]), when)
ok("this page's own entries are neither data nor a change", states(mine)["data"] == states(mine)["affected"] == "nothing", states(mine))
ok("no false comfort above either", not any(COMFORT.search(" ".join(x["say"])) for x in said.values()))
lots = held("more lines than are shown", facts([ev(T, "login", ip=STRANGE), *(ev(T + i, "data_exported", ip=STRANGE) for i in range(1, 80))]), address)
ok("a long list is cut and says so", len(lots["data"]["evidence"]) == incident.EVIDENCE and lots["data"]["more"] == 79 - incident.EVIDENCE, lots["data"]["more"])
six = held("an IPv6 address", facts([ev(T, "login", ip="2001:db8:0:7::5")]), {"kind": "address", "value": "2001:db8:0:7::9"})
ok("IPv6 counts by its /64", states(six)["way_in"] == "seen", states(six))
six = held("an IPv6 address of a story", facts([ev(T, "login", ip="2001:db8:0:7::5")]), dict(story, ips=["2001:db8:0:7::/64"]))
ok("a story names it as a /64: found too", states(six)["way_in"] == "seen", states(six))

rest = incident.answers(facts([ev(T, "login", ip=STRANGE), *(ev(T + i, "data_exported", ip=STRANGE) for i in range(1, 80))]), address, most=None)
ok("…and every one of them can be opened", [(len(a["evidence"]), a["more"]) for a in rest if a["key"] == "data"] == [(79, 0)])

print(f"\n{'all incident checks passed' if not fails else f'{fails} incident check(s) FAILED'}")
sys.exit(1 if fails else 0)
