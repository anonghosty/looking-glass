#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The second computer (deploy/lg_keep.py): what it takes from the server, what it never takes, and when it writes a mail. In a temporary
folder, with made-up rows; no server, no root, no mail sent.
1 a line is a stranger's: a wrong kind, field, type or length is refused, nothing after it is kept, and a mail says so
2 entries: kept with the time they came, both links kept where the log does not fit, a write that was cut is not asked for twice
3 budgets: a flood of web requests never keeps an entry or a heartbeat out, a flood of entries never a heartbeat
4 backups: cut and gone on with, damaged, a third one a day, no room, the name made here
5 the mails: silence, a break until somebody looked into it, old and small backups, once a day, Mondays; heard, but no new entry for 48 hours
6 how long things are kept
7 show, check and open: hostile text cannot steer the terminal; an entry removed or changed on the server is found
8 the setup's texts: one program, no shell, no forwarding, no password
9 the server's key is stolen: nothing that is kept gets changed, shortened, replaced or removed, now or by age, on a full disk neither
Run: .venv/bin/python -B tests/check_lg_keep.py"""
import argparse
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import sys
import tempfile
from unittest import mock

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("lg_keep", os.path.join(PLAT, "deploy", "lg_keep.py"))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
checks, fails = 0, []
NOW = 1_800_000_000.0                      # a Friday, 08:00 UTC
DAY = 86400


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"   -> {str(info)[:600]}" if info and not cond else ""))
    if not cond:
        fails.append(label)


def h(n):
    return hashlib.sha256(str(n).encode()).hexdigest()


def entry(n, before=None, **more):
    return {"k": "audit", "h": h(n), "p": h(n - 1 if before is None else before), "t": NOW + n, "e": "login", "u": "0a1b2c", "ip": "192.0.2.7", **more}


def beat(head, **more):
    return {"k": "beat", "t": NOW, "head": head, "rel": "made-up", "code": h("code"), "bk": "", **more}


def web(n, **more):
    return {"k": "web", "t": NOW + n, "ip": "198.51.100.9", "m": "GET", "u": "/made-up", "s": 404, **more}


def raw(*rows):
    return b"".join(json.dumps(r).encode() + b"\n" for r in rows)


def talk(base, *batches, now=NOW, asked="events", data=None):
    """What the program answers: [hello, one answer for each batch]."""
    out = io.BytesIO()
    sent = data if data is not None else b"".join(raw(*b, {"k": "end"}) for b in batches)
    with mock.patch.object(L.time, "time", lambda: now), mock.patch.object(L.Keeper.__init__, "__defaults__", (lambda: now,)):
        L.take(asked, io.BytesIO(sent), out, base)
    return [json.loads(x) for x in out.getvalue().splitlines()]


def kept(base, folder="events"):
    return [r for n in L.day_files(os.path.join(base, folder)) for r in L.rows_in(os.path.join(base, folder, n))]


def place():
    return tempfile.mkdtemp(dir=TOP)


with tempfile.TemporaryDirectory() as TOP:
    print("1. a line is a stranger's")
    good = {"audit": entry(1), "beat": beat(h(1)), "web": web(1), "sealed": {"k": "sealed", "a": h(1), "b": h(2), "i": 0, "n": 1, "d": "QUJD"}, "end": {"k": "end"}}
    ok("each kind as the server sends it is taken", all(L.parse(raw(r)) == r for r in good.values()))
    ok("an IPv6 address too, however it is written", L.parse(raw(entry(1, ip="2001:db8::7"))) and L.parse(raw(entry(1, ip="::ffff:192.0.2.7"))))
    bad = [{**good["audit"], "x": 1}, {k: v for k, v in good["audit"].items() if k != "u"}, {**good["audit"], "k": "other"}, {**good["audit"], "k": ["audit"]},
           entry(1, h="../../etc/passwd"), entry(1, h=h(1).upper()), entry(1, t=True), entry(1, t="1"), entry(1, t=-1), entry(1, e="a b"), entry(1, e="a\n"),
           entry(1, ip="192.0.2.7\x1b[2J"), entry(1, ip="fe80::1%eth0"), entry(1, u="a made-up name"), web(1, u="/\x1b]0;x\x07"), web(1, u="/\u202e"),
           web(1, u="/" * 601), web(1, s=1.5), web(1, ip=""), {**good["sealed"], "d": "../x"}, {**good["sealed"], "i": 10 ** 9}, [1], "x", None]
    taken = [r for r in bad if L.parse(raw(r))]
    ok(f"{len(bad)} wrong ones: none is taken", not taken, taken)
    ok("no number that is none, no deep nesting, no line over 64 KB, none without its end",
       not any(map(L.parse, (raw(entry(1)).replace(str(NOW + 1).encode(), b"NaN"), b"[" * 60000 + b"\n", raw(web(1, u="/" * 70000)), raw(entry(1))[:-1]))))
    b = place()
    said = talk(b, data=raw(entry(1), {"k": "end"}, entry(2), {"k": "audit", "path": "/etc/passwd"}, {"k": "end"}))
    ok("the batch before it is kept, the one with it is not, and the connection ends", [r["h"] for r in kept(b)] == [h(1)] and "no" in said[-1] and len(said) == 3, said)
    ok("a mail says so", any("does not take" in t for _s, t, _k in L.due({}, b, NOW)))
    ok("nothing but the two words starts anything", all(talk(b, asked=a, data=b"") == [{"no": "events or backup only"}] for a in (
        "", "sh", "events; id", "backup platform 5 ../../x", f"backup other 5 {h(1)}", f"backup db -5 {h(1)}", f"backup db 5 {h(1)}\nx", "show", "settled")))

    print("\n2. entries")
    b = place()
    said = talk(b, [entry(1, before=0), entry(2), beat(h(2))], [entry(3)])
    ok("the first answer says what is held: nothing", said[0] == {"v": 1, "head": "", "web": 0, "broken": False, "backups": []}, said[0])
    ok("each batch is answered with the entry held last", [x["head"] for x in said[1:]] == [h(2), h(3)] and [x["ok"] for x in said[1:]] == [3, 1], said)
    ok("kept in their order with the time they came", [r["h"] for r in kept(b) if r["k"] == "audit"] == [h(1), h(2), h(3)] and all(r["at"] == NOW for r in kept(b)))
    ok("files for its own account alone", all(os.stat(os.path.join(d, f)).st_mode & 0o077 == 0 for d, _x, fs in os.walk(b) for f in fs if not f.endswith(".lock")))
    ok("the next connection hears it", talk(b)[0]["head"] == h(3))
    talk(b, [entry(5, before="another")], now=NOW + 60)
    last = kept(b)[-1]
    ok("an entry that does not fit is kept with both links, and it is said", last["p"] == h("another") and last["after"] == h(3) and talk(b)[0]["broken"] is True, last)
    b = place()
    talk(b, [entry(1, before=0)], [entry(2), beat(h(9))])
    ok("a heartbeat with another last entry is a break as well", talk(b)[0]["broken"] is True)
    b = place()
    talk(b, [entry(1, before=0)])
    before = open(os.path.join(b, "state.json"), "rb").read()
    talk(b, [entry(2)])
    open(os.path.join(b, "state.json"), "wb").write(before)           # stopped between the entry and the note of it
    with open(os.path.join(b, "events", L.day(NOW) + ".jsonl"), "ab") as f:
        f.write(b'{"at": 1, "k": "au')                               # and in the middle of the next one
    said = talk(b, [entry(3)])
    ok("stopped in the middle: what was written is not asked for again, half a line spoils nothing", said[0]["head"] == h(2)
       and [r["h"] for r in kept(b)] == [h(1), h(2), h(3)] and not talk(b)[0]["broken"], said)

    print("\n3. budgets")
    b = place()
    with mock.patch.object(L, "DAY_MAX", 6000), mock.patch.object(L, "BEAT_ROOM", 3000):
        said = talk(b, *[[web(i) for i in range(n, n + 20)] for n in range(0, 200, 20)], [entry(1, before=0), beat(h(1))])
        ok("a flood of web requests: the file stays below its limit, the connection stays open, the rest is counted", len(said) == 12
           and L.size(os.path.join(b, "web", L.day(NOW) + ".jsonl")) <= 6000 and json.load(open(os.path.join(b, "state.json")))["left_out"] > 100, said[-1])
        ok("the entry and the heartbeat behind it are there", [r["k"] for r in kept(b)] == ["audit", "beat"])
        said = talk(b, [entry(i) for i in range(2, 60)], [beat(h(59))])
        ok("a flood of entries: the batch is not kept, the server hears that, the heartbeat is", said[1]["full"] is True and said[1]["head"] == h(1)
           and kept(b)[-1]["k"] == "beat" and L.size(os.path.join(b, "events", L.day(NOW) + ".jsonl")) < 9000, said)
        ok("that is no break", not talk(b)[0]["broken"])
        said = talk(b, [entry(i) for i in range(2, 20)], now=NOW + DAY)
        ok("the next day it goes on where it stopped", said[1]["head"] == h(19) and not talk(b)[0]["broken"], said[1])
        texts = " ".join(t for _s, t, _k in L.due({}, b, NOW + DAY))
        ok("a mail for each of the two", "limit for audit entries" in texts and "limit for web requests" in texts, texts)
    b = place()
    talk(b, [web(1, t=NOW + 10 * DAY)])
    ok("a request from a time to come does not keep the others out", talk(b)[0]["web"] == NOW)

    print("\n4. backups")
    b, data = place(), b"age-encryption.org/v1\n" + b"made-up " * 5000
    sha = hashlib.sha256(data).hexdigest()
    ask = f"backup platform {len(data)} {sha}"
    said = talk(b, asked=ask, data=data[:9000])
    ok("cut in the middle: said, and what came stays", said == [{"from": 0}, {"no": "cut"}], said)
    ok("the entries' connection says how far it is", talk(b)[0]["backups"] == [{"sha256": sha, "bytes": 9000}], talk(b)[0])
    said = talk(b, asked=ask, data=data[9000:])
    name = f"platform-{L.day(NOW)}-{sha}.tar.gz.age"
    ok("it goes on from there, and gets its name from the day it came and its checksum", said == [{"from": 9000}, {"ok": True}] and os.listdir(os.path.join(b, "backups")) == [name], said)
    ok("once more: it is there", talk(b, asked=ask, data=data) == [{"have": True}])
    wrong = f"backup platform {len(data)} {h('other')}"
    ok("another checksum than said: removed, a mail", talk(b, asked=wrong, data=data)[-1] == {"no": "sum"} and os.listdir(os.path.join(b, "backups")) == [name]
       and any("damaged" in t for _s, t, _k in L.due({}, b, NOW)))
    two = b"\x85\x01made-up OpenPGP" * 9
    talk(b, asked=f"backup platform {len(two)} {hashlib.sha256(two).hexdigest()}", data=two)
    ok("a GnuPG one is named so", any(n.endswith(".tar.gz.gpg") for n in os.listdir(os.path.join(b, "backups"))))
    ok("a third one of the kind on a day is not taken, one of the other kind is", talk(b, asked=wrong, data=data) == [{"no": "day"}]
       and talk(b, asked=f"backup db {len(data)} {sha}", data=data) == [{"have": True}] and talk(b, asked=f"backup db 5 {h(5)}", data=b"")[0] == {"from": 0})
    with mock.patch.object(L.shutil, "disk_usage", lambda p: argparse.Namespace(free=L.FREE + 10)):
        ok("no room: 1 GB stays free for the entries", talk(place(), asked=ask, data=data) == [{"no": "room"}])

    print("\n5. the mails")
    b = place()
    ok("nothing came yet: no mail", L.due({}, b, NOW) == [])
    talk(b, [entry(1, before=0), beat(h(1))])
    known = {}
    ok("14 minutes of silence: none", L.due(known, b, NOW + 840) == [])
    first = L.due(known, b, NOW + 960)
    ok("16 minutes: one, without a sign-in name or address", len(first) == 1 and "Nothing was heard" in first[0][1] and "192.0.2" not in first[0][1], first)
    sent = []
    with mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": b}):
        for minute in (16, 17, 18, 60 * 24 + 17):
            L.watch(b, NOW + minute * 60, lambda conf, pw, subject, text, when=minute: sent.append(when))
        ok("the mail once, then again a day later while it lasts", sent == [16, 60 * 24 + 17], sent)
        sent.clear()
        talk(b, [beat(h(1))], now=NOW + 2 * DAY)
        for late in (60, 1000):
            L.watch(b, NOW + 2 * DAY + late, lambda conf, pw, subject, text, when=late: sent.append((when, "Nothing was heard" in text)))
        ok("heard again: no more of it; silent once more: told at once", [w for w, silent in sent if silent] == [1000], sent)

        def broken(*a):
            raise OSError("made-up mail server")
        b2 = place()
        talk(b2, [entry(1, before=0)])
        with contextlib.redirect_stdout(io.StringIO()):
            ok("a mail that could not be sent: the unit fails, and it is tried again", L.watch(b2, NOW + 960, broken) == 1 and L.due(L.read_json(os.path.join(b2, "watch.json"), {}), b2, NOW + 1020))
    b = place()
    talk(b, [entry(1, before=0)], [entry(3, before=2)])
    ok("a break is told", "did not fit" in str(L.troubles(b, NOW)))
    L.write_json(os.path.join(b, "settled.json"), {"at": NOW + 1})
    ok("...until somebody looked into it; a new one counts again", "broken" not in L.troubles(b, NOW + 2) and talk(b, [entry(9, before=8)], now=NOW + 5)
       and "broken" in L.troubles(b, NOW + 6))
    for n, much in ((2, 9000), (1, 8000), (0, 100)):
        p = os.path.join(b, "backups", f"db-{L.day(NOW - n * DAY)}-{h(n)}.archive.gz.age")
        open(p, "wb").write(b"x" * much)
        os.utime(p, (NOW - n * DAY,) * 2)
    ok("a backup much smaller than the one before", "much smaller" in L.troubles(b, NOW)["small_db"])
    ok("none for 26 hours", "old_db" in L.troubles(b, NOW + 27 * 3600))
    monday = NOW + 3 * DAY
    b = place()
    talk(b, [entry(1, before=0)], now=monday - 60)
    known = {}
    mails = L.due(known, b, monday)
    ok("Monday: one mail that all is well, with the last time it heard from the server", len(mails) == 1 and "All is well" in mails[0][1], mails)
    ok("not on another day", "All is well" not in str(L.due({}, b, monday + DAY)))
    b = place()
    at = 1
    for back, much in ((9, 3), (8, 1), (7, 2), (1, 4), (0, 5)):      # before today: 4 + 2 in the 7 days, 1 + 3 in the 7 before
        talk(b, [entry(n, before=0 if n == 1 else None) for n in range(at, at + much)], now=monday - back * DAY)
        at += much
    said = next(t for s, t, _k in L.due({}, b, monday) if "this week" in s)
    ok("Monday's mail: when the newest entry came, how many in the 7 days before today and in the 7 before those",
       f"The newest entry came at {L.clock(monday)} UTC; in the 7 days before today 6 came, in the 7 before those 4." in said, said)
    out = io.StringIO()
    with mock.patch.object(L.time, "time", lambda: monday), contextlib.redirect_stdout(out):
        L.show(b, argparse.Namespace(web=False, since=0, until=math.inf, ip="", account="", event=""))
    ok("...and `show` says the same", "in the 7 days before today 6 came, in the 7 before those 4." in out.getvalue(), out.getvalue()[:400])
    os.remove(os.path.join(b, "state.json"))
    talk(b, [beat(h(15))], now=monday)
    st = L.read_json(os.path.join(b, "state.json"), {})
    ok("...counted again from the files when the program was stopped before it noted them", sum(st["came"].values()) == 15 and st["entry"] == monday, st)

    def quiet(b, known, now):
        return [t for _s, t, _k in L.due(known, b, now) if "no new entry has arrived since" in t]
    b, known = place(), {}
    talk(b, [entry(1, before=0)])
    talk(b, [beat(h(1)), web(1)], now=NOW + 48 * 3600 - 60)
    ok("heartbeats and requests, but no entry, for almost 48 hours: no mail of it", quiet(b, known, NOW + 48 * 3600 - 60) == [])
    late = NOW + 48 * 3600 + 60
    talk(b, [beat(h(1))], now=late)
    with mock.patch.object(L, "ETC", b):
        got, week = [], "{}-{}".format(*L.datetime.datetime.fromtimestamp(monday, L.datetime.timezone.utc).isocalendar()[:2])
        L.write_json(os.path.join(b, "watch.json"), {"week": week})      # without Monday's own mail
        for n in range(3):
            talk(b, [beat(h(1))], now=late + n * DAY / 2)
            L.watch(b, late + n * DAY / 2, lambda conf, pw, subject, text: got.append(text))
    ok("after 48 hours: one mail, not one each day, with the time and what to do", len([t for t in got if f"since {L.clock(NOW)} UTC. Compare with its audit log." in t]) == 1, got)
    talk(b, [beat(h(1))], now=monday)
    said = next(t for s, t, _k in L.due({"sent": {"quiet": late}}, b, monday) if "this week" in s)
    ok("...on Monday then not \"all is well\": the line instead", "The server answers, but no new entry" in said and "All is well" not in said, said)
    ok("...silence is told as silence", "quiet" not in L.troubles(b, monday + 1000) and "silent" in L.troubles(b, monday + 1000))
    talk(b, [entry(2)], now=monday + 60)
    ok("...and an entry ends it", "quiet" not in L.troubles(b, monday + 60))
    b = place()
    talk(b, [beat("")])
    talk(b, [beat("")], now=late)
    ok("never one entry: told too", len(quiet(b, {}, late)) == 1)

    print("\n6. how long things are kept")
    import datetime
    today = datetime.date(2026, 12, 30)
    days = [(today - datetime.timedelta(days=n)).isoformat() for n in range(500)]
    stay = sorted(set(days) - L.outlived(days, today), reverse=True)
    ok("the last 7 days, one of each week for 4 weeks, one of each month for a year", stay[:7] == days[:7] and 17 <= len(stay) <= 24 and stay[-1] == "2026-01-01" and "2026-06-01" in stay, stay)

    def left(days, today):
        return set(days) - L.outlived(days, today)
    old = [(today - datetime.timedelta(days=n)).isoformat() for n in range(400, 501)]
    idle = left(old, today)
    ok("all older than a year: the newest stays, and the first of each month", max(old) in idle and {min(d for d in old if d[:7] == m) for m in {d[:7] for d in old}} == idle - {max(old)}, sorted(idle))
    ok("a single one stays, however old", left(["2020-01-01"], today) == {"2020-01-01"} and left([], today) == set())
    there, last_first = set(idle), sorted(idle)[-2]
    there = left(there | {today.isoformat()}, today)
    ok("a false one on top: every first stays, the false one too", there == (idle - {max(old)}) | {today.isoformat()}, sorted(there))
    for n in range(1, 301):
        now = today + datetime.timedelta(days=n)
        there = left(there | {now.isoformat()}, now)
    ok("a false one each day for 300 days: the newest true first is still there", last_first in there and len(there) <= 24, sorted(there))
    b = place()
    talk(b)
    for d in ("2020-01-01", "2020-01-09", "2020-01-20"):
        open(os.path.join(b, "backups", f"platform-{d}-{h(d)}.tar.gz.age"), "w").close()
    L.clean(b, NOW)
    ok("the same with files: the first and the newest are left", [x["day"] for x in L.kept_backups(b)] == ["2020-01-01", "2020-01-20"], L.kept_backups(b))
    b = place()
    talk(b)
    for n in (1, 399, 402):
        open(os.path.join(b, "events", L.day(NOW - n * DAY) + ".jsonl"), "w").close()
    open(os.path.join(b, "events", "mine.txt"), "w").close()
    L.clean(b, NOW)
    ok("entries for 400 days; a file that is not its own is left alone", len(L.day_files(os.path.join(b, "events"))) == 2 and "mine.txt" in os.listdir(os.path.join(b, "events")))

    print("\n7. show, check, open")
    ok("a text cannot steer the terminal", L.plain("a\x1b[2J\r\n\u202eb") == "a<U+001B>[2J<U+000D><U+000A><U+202E>b")
    b, log = place(), place()
    lines, before = [], "0" * 64
    for n in range(6):
        lines.append(json.dumps({"t": NOW + n, "event": "login", "user": "made-up", "detail": "é\x1b", "prev": before}, ensure_ascii=False).encode())
        before = hashlib.sha256(lines[-1]).hexdigest()
    rows = [entry(n, h=hashlib.sha256(x).hexdigest(), p=json.loads(x)["prev"], t=NOW + n) for n, x in enumerate(lines)]
    talk(b, rows)
    os.makedirs(os.path.join(log, "audit_archive"))

    def look(files, *found):
        with gzip.open(os.path.join(log, "audit_archive", "audit-20270115-080000.log.gz"), "wb") as f:
            f.write(b"\n".join(files[0]) + b"\n")
        with open(os.path.join(log, "audit.log"), "wb") as f:
            f.write(b"\n".join(files[1]) + b"\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = L.check(b, L.log_files(log))
        return rc, out.getvalue()
    rc, out = look((lines[:3], lines[3:]))
    ok("the same log: every entry is in it", rc == 0 and "unchanged" in out, out)
    rc, out = look((lines[:3], lines[3:4] + lines[5:]))
    ok("one removed: found, with its time", rc == 1 and out.count("NOT IN THAT LOG") == 1 and L.clock(NOW + 4) in out, out)
    rc, out = look((lines[:1] + [lines[1].replace(b"made-up", b"another")] + lines[2:3], lines[3:]))
    ok("one changed: found", rc == 1 and out.count("NOT IN THAT LOG") == 1, out)
    rc, out = look((lines[2:3], lines[3:]))
    ok("an archive that is gone is said apart", rc == 0 and "2 entries kept here are older" in out, out)
    with open(os.path.join(log, "audit_archive", "audit-20270115-080001.log.gz"), "wb") as f:
        f.write(b"\x1f\x8bmade-up")
    ok("a damaged archive is said, the rest is compared", "is damaged" in look((lines[:3], lines[3:]))[1])
    talk(b, [web(1, u="/%1b[31m")])
    out = io.StringIO()
    args = argparse.Namespace(since=0, until=math.inf, ip="", account="", event="", web=True)
    with contextlib.redirect_stdout(out):
        L.show(b, args)
        args.ip = "198.51.100.9"
        L.show(b, args)
    ok("show: entries and web requests, and only one address when asked", "7 lines" in out.getvalue() and "1 lines" in out.getvalue(), out.getvalue())
    talk(b, [beat(rows[-1]["h"])], [beat(rows[-1]["h"], t=NOW + 300)], [beat(rows[-1]["h"], t=NOW + 600, code=h("changed"))])
    args.ip, out = "", io.StringIO()
    with contextlib.redirect_stdout(out):
        L.show(b, args)
    ok("show: the time when the server's program files became others, once each", out.getvalue().count("program files are now") == 2 and h("changed")[:12] in out.getvalue(), out.getvalue())
    ok("a time as a person writes it, in UTC", L.moment("2027-01-15 08:00") == NOW)

    print("\n8. the setup's texts")
    ok("one program and nothing else for the server's key", all(x in L.MATCH for x in (f"ForceCommand {L.RUN} take", "DisableForwarding yes", "PermitTTY no", "PermitUserRC no",
       "PasswordAuthentication no", "KbdInteractiveAuthentication no", "AuthenticationMethods publickey", f"AuthorizedKeysFile {L.KEYS}/keys")) and L.KEYS.startswith("/etc/"))
    key = "ssh-ed25519 " + "A" * 68
    ok("the server's line: one key, nothing before or behind it", L.SENDER.fullmatch(f"lg-evidence v1 {key}") and not any(L.SENDER.fullmatch(x) for x in (
        key, f"lg-evidence v1 {key} x", f"lg-evidence v1 command=\"sh\" {key}", f"lg-evidence v1 {key}\n{key}", "lg-evidence v1 ssh-rsa " + "A" * 68)))
    me = open(os.path.join(PLAT, "deploy", "lg_keep.py"), encoding="utf-8").read()
    ours = {m for m in re.findall(r"^(?:import|from) (\w+)", me, re.M)} - set(sys.stdlib_module_names)
    ok("Python's own library only: one file to fetch and compare", not ours, ours)
    ok("the mail never goes without encryption", "server.starttls(context=safe)" in me and "SMTP_SSL(" in me)
    # a stand-in for /run: sshd's folder is missing until the SSH server has started once
    run = place()
    folder, own = os.path.join(run, "sshd"), os.path.join(run, "own")
    before = os.umask(0o077)
    try:
        ok("sshd's folder is missing: made, 0755 whatever the umask, and it stays", L.sshd_folder(folder) == "" and os.stat(folder).st_mode & 0o7777 == 0o755)
    finally:
        os.umask(before)
    os.chmod(folder, 0o700)
    ok("...there already: left as it is", L.sshd_folder(folder) == "" and os.stat(folder).st_mode & 0o7777 == 0o700)
    os.chmod(folder, 0o777)
    ok("...others may write in it: said, not mended", "not root's alone" in L.sshd_folder(folder) and os.stat(folder).st_mode & 0o7777 == 0o777)
    os.mkdir(own)
    for name, to in (("good", own), ("nowhere", os.path.join(run, "nothing"))):
        os.symlink(to, os.path.join(run, name))
    open(os.path.join(run, "file"), "w").close()
    ok("...a link, also one to a good folder or to nothing, or a file: said, and nothing made behind it",
       all("is a link" in L.sshd_folder(os.path.join(run, x)) for x in ("good", "nowhere", "file")) and not os.path.exists(os.path.join(run, "nothing")))
    with mock.patch.object(L.os, "geteuid", lambda: os.getuid() + 1):
        ok("...somebody else's: said", "not root's alone" in L.sshd_folder(own))
    steps = me[me.index("\ndef setup():"):]
    ok("setup looks at it before it changes anything or asks sshd, and starts nothing for it",
       steps.index("sshd_folder()") < min(steps.index(x) for x in ('"useradd"', "put(PROGRAM", '"systemctl"', '["sshd", "-t"]')) and "systemctl" not in me[me.index("def sshd_folder"):me.index("\ndef setup():")])

    print("\n9. the key is stolen")
    b = place()
    data = b"age-encryption.org/v1\ntrue " * 900
    sha = hashlib.sha256(data).hexdigest()
    talk(b, [entry(1, before=0), entry(2), {"k": "sealed", "a": h(1), "b": h(2), "i": 0, "n": 1, "d": "dHJ1ZQ=="}, web(1), beat(h(2))])
    talk(b, asked=f"backup platform {len(data)} {sha}", data=data)

    def files(top=b):
        """{file: its bytes}: what is kept, without the program's own notes."""
        return {os.path.join(d, f): open(os.path.join(d, f), "rb").read() for d, _x, fs in os.walk(top) for f in fs if os.path.basename(d) in ("events", "web", "backups")}
    held = files()

    def untouched(label, info=""):
        now = files()
        lost = [os.path.basename(p) for p, x in held.items() if not now.get(p, b"").startswith(x) or (p.endswith(".age") and now[p] != x)]
        ok(f"{label}: all that was kept is there, byte for byte", len(held) == 3 and not lost, (lost, info))
    talk(b, [entry(1, before=0, u="ffffff", ip="203.0.113.9"), entry(2, t=1)], [web(1, u="/other", t=1)], [beat("", t=0)])
    untouched("the same numbers again with other content, older times, an empty log")
    talk(b, [{"k": "sealed", "a": h(1), "b": h(2), "i": 0, "n": 1, "d": "ZmFsc2U="}], now=NOW + 1)
    untouched("another sealed part under the same hashes")
    out = io.StringIO()
    with mock.patch.object(L, "unseal", lambda x, key: x + b"\n"), contextlib.redirect_stdout(out):
        L.open_(os.path.join(b, "events"), "made-up")
    ok("...and open shows both, the true one first", re.findall(r"  (true|false)\n", out.getvalue()) == ["true", "false"], out.getvalue())
    out, one = io.StringIO(), h(1)
    with mock.patch.object(L, "unseal", lambda x, key: b"x\n"), mock.patch.object(L.hashlib, "sha256", lambda x: argparse.Namespace(hexdigest=lambda: one)), contextlib.redirect_stdout(out):
        L.open_(os.path.join(b, "events"), "made-up")
    ok("...with the account's code that came first", "0a1b2c" in out.getvalue() and "ffffff" not in out.getvalue(), out.getvalue())
    # gpg may refuse the right key in one folder and environment and not in another: tried again, counted, never called damaged. A stand-in gpg counts the openings
    stand, not_mine = place(), os.path.join(place(), "key")
    with open(not_mine, "w", encoding="utf-8") as f:
        f.write("a key for gpg's own import\n")

    def opening(refuse, words="public key decryption failed: Bad secret key"):
        """(exit code, stdout, stderr, how often gpg was asked) of `open` with the two sealed parts above."""
        seen_, out_, err_ = os.path.join(place(), "seen"), io.StringIO(), io.StringIO()
        for name, text in (("gpgconf", "exit 0"), ("gpg", f'case " $* " in *" --decrypt "*) echo "$*" >> "{seen_}"; [ "$(wc -l < "{seen_}")" -gt {refuse} ] || {{ echo "gpg: {words}" >&2; exit 2; }}; cat ;; esac')):
            with open(os.path.join(stand, name), "w", encoding="utf-8") as f:
                f.write(f"#!/bin/sh\n{text}\n")
            os.chmod(os.path.join(stand, name), 0o755)
        with mock.patch.dict(os.environ, {"PATH": stand + os.pathsep + os.environ.get("PATH", "")}), \
                contextlib.redirect_stdout(out_), contextlib.redirect_stderr(err_):
            code = L.open_(os.path.join(b, "events"), not_mine)
        with open(seen_, encoding="utf-8") as f:
            asked = f.read().splitlines()
        sizes.append([len(x.split()[1]) for x in asked])
        return code, out_.getvalue(), err_.getvalue(), len(asked)
    sizes = []
    code, shown_, said_, n = opening(0)
    ok("open: both parts at once, no word of tries", code == 0 and n == 2 and "true" in shown_ and "false" in shown_ and said_ == "", (code, shown_, said_, n))
    code, again_, said_, n = opening(1)
    ok("refused once: tried again, counted, all is shown", code == 0 and n == 3 and again_ == shown_ and f"opened at try 2 of {len(L.LENGTHS)}" in said_, (code, said_, n))
    code, again_, said_, n = opening(99)
    ok("refused each time: gpg's own words, that entries are missing, what to do next; not called damaged, no key blamed", code == 1 and n == 2 * len(L.LENGTHS) and again_ == "" and "Bad secret key" in said_
       and "2 of 2 sealed parts were not opened" in said_ and "does not say that they are damaged" in said_ and "wrong key" not in said_, (code, said_, n))
    ok("...each try in a keyring with a path of another length", len(set(sizes[-1])) == len(L.LENGTHS), sizes[-1])
    code, again_, said_, n = opening(99, "decryption failed: No secret key")
    ok("the key of another: refused at the first try", code == 1 and n == 2 and "No secret key" in said_ and f"at try 1 of {len(L.LENGTHS)}" in said_, (code, said_, n))
    for size, body in ((len(data), b"false" * 9999), (1, b"x"), (0, b""), (len(data) * 9, data), (10 ** 12, b"x")):
        said = talk(b, asked=f"backup platform {size} {sha}", data=body)
        ok(f"the kept backup's sum with a length of {size}: it is there, nothing is read", said == [{"have": True}], said)
    for size, body in ((5, b"false"), (len(data), data), (1, b"")):
        talk(b, asked=f"backup platform {size} {h('other')}", data=body)
        talk(b, asked=f"backup db {size} {h('other')}", data=body)
    untouched("wrong lengths, wrong sums, cut ones")
    path = next(p for p in held if p.endswith(".age"))
    with mock.patch.object(L, "kept_backups", lambda base: []):       # as if the program did not see that it is there
        try:
            talk(b, asked=f"backup platform {len(data)} {sha}", data=data)
            there = "written over"
        except FileExistsError:
            there = "refused"
    ok("a backup is never put over a file of the same name", there == "refused", there)
    c = place()                                                   # stopped between the second name and the removal of the first
    with mock.patch.object(L.os, "remove", mock.Mock(side_effect=OSError("stopped"))), contextlib.suppress(OSError):
        talk(c, asked=f"backup platform {len(data)} {sha}", data=data)
    both = [os.path.join(c, "backups", x) for x in sorted(os.listdir(os.path.join(c, "backups")))]
    same = len(both) == 2 and os.path.samefile(*both) and os.stat(both[0]).st_mode & 0o777 == 0o400
    said = [talk(c, asked=f"backup {kind} {size} {sha}", data=b"false" * 9999) for kind in ("platform", "db") for size in (1, len(data), len(data) * 2)]
    talk(c, asked=f"backup platform 5 {h('other')}", data=b"false")
    ok("a backup with two names after a stop: its sum counts as kept, nothing is written to it, and the next one takes the first name away",
       same and said == [[{"have": True}]] * 6 and [open(os.path.join(c, "backups", x), "rb").read() for x in os.listdir(os.path.join(c, "backups"))] == [data], (both, said))
    untouched("...")
    for n in range(6):
        false = b"false %d" % n
        talk(b, asked=f"backup platform {len(false)} {hashlib.sha256(false).hexdigest()}", data=false)
    ok("a flood of false backups: one more that day, no more", len([x for x in L.kept_backups(b) if x["kind"] == "platform"]) == 2, L.kept_backups(b))
    untouched("...")
    for asked in ("settled", "clean", "backup platform 5 ../../state.json", "events --from 0"):
        talk(b, asked=asked, data=b"")
    with mock.patch.object(L, "DAY_MAX", 4000):
        talk(b, *[[entry(i) for i in range(n, n + 9)] + [web(n)] * 30 for n in range(20)])
    untouched("a flood of entries and requests")
    before = open(os.path.join(b, "state.json"), "rb").read()
    with mock.patch.object(L.shutil, "disk_usage", lambda p: argparse.Namespace(free=1000)):
        said = talk(b, [entry(9), web(9), beat(h(9))])
        talk(b, asked=f"backup db {len(data)} {h(77)}", data=data)
        L.clean(b, NOW)
        full = L.troubles(b, NOW)
    ok("a full disk: the entry is not taken, the server hears it, a mail goes", said[1]["full"] is True and "nearly full" in full["disk"] and json.loads(before), said)
    untouched("...and nothing goes to make room")
    # by age: a year and more, day after day, with a true backup each day for 60 days; then the thief sends a false one each day
    first = datetime.date(2026, 1, 7)

    def later(false_from):
        there, log = set(), []
        for n in range(420):
            today = first + datetime.timedelta(days=n)
            if n < 60 or n >= false_from:
                there.add(today.isoformat())
            there -= L.outlived(there, today)
            log.append({d for d in there if d < (first + datetime.timedelta(days=60)).isoformat()})
        return log
    last = {(first + datetime.timedelta(days=59)).isoformat()}
    false, alone = later(60), later(1000)
    ok("by age, within the year: every true first stays exactly as long as without the false ones", all(a - f <= last and f <= a for f, a in zip(false[:366], alone, strict=False)) and len(false[80]) >= 3,
       [len(x) for x in false][55:120])
    ok("...without them the last true one stays for good", all(last <= a for a in alone[59:]))

print(f"\n{checks - len(fails)} of {checks} ok" + (": FAILED: " + "; ".join(fails) if fails else ""))
sys.exit(1 if fails else 0)
