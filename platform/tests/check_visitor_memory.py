#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What is remembered about visitors (visitor_memory.py): who gets on the list of locks, and above all who never does.
1 which line is which sign, and that ordinary visits are none
2 the rules: each at its number and not one below
3 never locked by a rule: signed in from, not public, an exception, a scanner of Shadowserver (its name must lead back)
4 rounds: no line counted twice, none lost that came during a reading; longer each time; forgotten after the keeping time
5 the file for the lock: addresses and times only, owner only, gone after Unlock
6 Unlock and exceptions: what was seen before no longer counts, a new sign does; bad ranges refused; a damaged file is never taken for empty
7 the routes by role, form token and demo mode; audit entries without an address
8 the pages: the Audit portal's script sends no change (it only reads) and keeps its list when the memory cannot be read; Admin's (admin-visitors.js, under node with a
  stand-in page) lists the locked alone, sends what was pressed and says a refusal. A maintainer's part: without node 77
  when the rest passed, red with LG_SUITE=all
In-process, on a temporary copy of the platform with made-up accounts and lines: no server, no database, no name service.
Run: .venv/bin/python -B tests/check_visitor_memory.py"""
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
import page_harness as PH  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-visitor-memory")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
import stepup  # noqa: E402
import visitor_memory as M  # noqa: E402
import visitors as V  # noqa: E402

checks, fails, NOT_HERE = 0, [], []
NOW = 1_800_000_000.0
ONE, TWO, SIX, SIX_TOO = "192.0.2.10", "192.0.2.11", "2001:db8:1:2::9", "2001:db8:1:2:ffff::1"
NET6 = "2001:db8:1:2::/64"
DEAD = 'client requested unsupported application protocols (["http/0.9" "http/1.0" "spdy/1" "spdy/2" "spdy/3" "h2c" "hq"])'
NUMBER = "no certificate available for '192.0.2.1'"
PLAIN = "redirected HTTP request on HTTPS port"
tmp = tempfile.mkdtemp(prefix="lg-visitor-memory-")
real_public = M.public
M.public = lambda ip: ip.startswith(("192.0.2.", "2001:db8:"))      # the addresses of examples stand for public ones here


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def old(versions="302 301"):
    return f"tls: client offered only unsupported versions: [{versions}]"


def tls(why, ip=ONE, t=NOW):
    return (t, ip, "", why, 0)


def asked(path, status=302, ip=ONE, t=NOW):
    return (t, ip, "GET", path, status)


def exists(path):
    return path in ("/", "/login") or V.no_page(path)


def memory(signed=(), scanner=lambda ip: False, works=lambda: True):
    return M.Memory(tempfile.mkdtemp(prefix="data-", dir=tmp), exists, lambda since: set(signed), scanner, works)


def state(m, k=ONE, now=NOW):
    r = m.read()["by"].get(k)
    return None if r is None else r["state"] if m.locked(r, now) else "watch"


def after(entries, now=NOW, **k):
    m = memory(**k)
    m.learn(entries, now + 10, now)
    return m


def rules():
    print("1. the signs")
    for what, e, want in (("the list of dead protocols", tls(DEAD), "dead"), ("old encryption", tls(old()), "old"), ("came by number", tls(NUMBER), "number"), ("by number, IPv6", tls("no certificate available for '2001:db8::1'"), "number"), ("plain HTTP", tls(PLAIN), "plain"),
                          ("a file of another system", asked("/.env"), "file"), ("a page that does not exist", asked("/made-up"), "missing"), ("refused", asked("/login", 429), "refused")):
        ok(f"{what}: {want}", (M.sign(e, exists) or ("none",))[0] == want, M.sign(e, exists))
    for what, e in (("a page that exists", asked("/login", 200)), ("a connection that just ended", tls("EOF")), ("came by another name", tls("no certificate available for 'old.example.org'")), ("a browser's own protocols refused", tls('client requested unsupported application protocols (["h2" "http/1.1"])')),
                    ("two dead protocols only", tls('client requested unsupported application protocols (["http/1.0" "h2c"])'))):
        ok(f"{what}: no sign", M.sign(e, exists) is None, M.sign(e, exists))

    print("2. the rules")
    pages = [asked(f"/none-{i}") for i in range(V.MISSING)]
    for what, es, want in (
            ("the dead protocols once", [tls(DEAD)], "good"),
            ("three different downgrade tries", [tls(old("302 301")), tls(old("302")), tls(old("301"))], "good"),
            ("two, and by number", [tls(old("302")), tls(old("301")), tls(NUMBER)], "good"),
            ("two alone", [tls(old("302")), tls(old("301"))], "time"),
            ("one old try, many times over", [tls(old())] * 50, "watch"),
            ("by number, many times over", [tls(NUMBER)] * M.MANY, "time"),
            ("…once less", [tls(NUMBER)] * (M.MANY - 1), "watch"),
            ("plain HTTP, many times over", [tls(PLAIN)] * M.MANY, "time"),
            ("the two together", [tls(NUMBER)] * 2 + [tls(PLAIN)] * (M.MANY - 2), "time"),
            ("…who opened a page", [asked("/")] + [tls(NUMBER)] * M.MANY, "watch"),
            ("…who asked for a page that does not exist", [asked("/made-up"), asked("/made-up", 404)] + [tls(NUMBER)] * M.MANY, "time"),
            ("…who asked only for what browsers ask by themselves", [asked(p) for p in ("/robots.txt", "/.well-known/x", "/api/host/x")] + [tls(NUMBER)] * M.MANY, "time"),
            ("…who was refused", [asked("/login", 429)] + [tls(NUMBER)] * M.MANY, "time"),
            ("…who left before the answer", [asked("/", V.LEFT)] + [tls(NUMBER)] * M.MANY, "time"),
            ("…of another who opened one", [asked("/", ip=TWO)] + [tls(NUMBER)] * M.MANY, "time"),
            ("connections that just ended, many times over", [tls("EOF")] * 500, None),
            ("one old try and by number", [tls(old()), tls(NUMBER)], "watch"),
            ("three files of other systems", [asked("/.env"), asked("/.git/config"), asked("/a.sql")], "time"),
            ("two files", [asked("/.env"), asked("/.git/config")], "watch"),
            ("one file many times over", [asked("/.env")] * 50, "watch"),
            ("one file and by number", [asked("/.env"), tls(NUMBER)], "time"),
            ("many missing pages alone", pages, "watch"),
            ("…and refused often", pages + [asked("/login", 429)] * V.REFUSED, "time"),
            ("…and refused once less", pages + [asked("/login", 429)] * (V.REFUSED - 1), "watch"),
            ("one missing page less", pages[1:] + [asked("/login", 429)] * V.REFUSED, "watch")):
        m = after(es)
        ok(f"{what}: {want}", state(m) == want, m.read()["by"])
    m = after([asked("/", t=NOW - 100)] + [tls(NUMBER, t=NOW - 50)] * 30)
    m.learn([asked("/", t=NOW - 100)] + [tls(NUMBER, t=NOW + 20)] * 30, NOW + 60, NOW + 60)
    ok("a page opened before the first sign counts, over several rounds", state(m, now=NOW + 60) == "watch" and m.read()["by"][ONE]["signs"]["number"]["n"] == 60, m.read()["by"])
    m.learn([tls(NUMBER, t=NOW + 70)], NOW + 120, NOW + 120)
    ok("…and still counts when its line has left the log", state(m, now=NOW + 120) == "watch", m.read()["by"])
    many = [tls(NUMBER)] * M.MANY
    m = after([asked("/")] + many[1:])
    m.learn([tls(NUMBER, t=NOW + 20)], NOW + 60, NOW + 60)
    r = m.read()["by"][ONE]
    ok("…also when that line left the log before the last connection", (state(m, now=NOW + 60), r["signs"]["number"]["n"]) == ("watch", M.MANY), r)
    m = after(many[1:])
    m.learn([asked("/", t=NOW + 20)], NOW + 60, NOW + 60)
    m.learn([tls(NUMBER, t=NOW + 70)], NOW + 120, NOW + 120)
    ok("…also when it was opened in a round of its own", state(m, now=NOW + 120) == "watch", m.read()["by"])
    m = after([asked("/", ip=SIX)] + [tls(NUMBER, SIX_TOO)] * M.MANY)
    ok("…IPv6: a page opened from the same /64 counts", state(m, NET6) == "watch", m.read()["by"])
    m = after(many + [asked("/login", 429)])
    m.learn([asked("/", t=NOW + 20), tls(NUMBER, t=NOW + 21)], NOW + 60, NOW + 60)
    ok("…opened during the lock: the lock runs on and keeps its own reason", (state(m, now=NOW + 60), m.read()["by"][ONE]["why"]) == ("time", ["number"]), m.read()["by"])
    m.unlock(ONE, NOW + 70)
    m.learn([tls(NUMBER, t=NOW + 80)] * M.MANY, NOW + 120, NOW + 120)
    ok("…and it outlasts Unlock", state(m, now=NOW + 120) == "watch", m.read()["by"])
    ok("…nobody signed in from there and no scanner of Shadowserver is locked by it", [state(after(many, signed=(ONE,))), state(after(many, scanner=lambda ip: True))] == ["watch", "watch"])
    ok("…the page says why", M.shown(after(many).read(), NOW)["rows"][0]["why"] == [f"{M.WORDS['number']} ({M.MANY})"], M.shown(after(many).read(), NOW))
    ok("ordinary visits are not remembered", after([asked("/login", 200), tls("EOF")] * 50).read()["by"] == {})


def spared():
    print("3. never locked by a rule")
    hit = [tls(DEAD)]
    for what, m, word in (("somebody signed in from there", after(hit, signed=(ONE,)), "signed in"), ("a scanner of Shadowserver", after(hit, scanner=lambda ip: True), "Shadowserver"),
                          ("not a public address", after([tls(DEAD, "10.0.0.5")]), "not a public")):
        k = "10.0.0.5" if "public" in what else ONE
        r = m.read()["by"][k]
        ok(f"{what}: watched, and the page says why", state(m, k) == "watch" and word in r["spared"], r)
    m = memory()
    m.add_exception("192.0.2.0/24", "our own test", NOW)
    m.learn(hit + [tls(DEAD, SIX)], NOW + 10, NOW)
    ok("inside an exception: watched, with its note; another address is locked", (state(m), state(m, NET6)) == ("watch", "good") and "our own test" in m.read()["by"][ONE]["spared"], m.read())
    m = after([tls(DEAD, SIX_TOO)], signed=(SIX,))
    ok("IPv6: a sign-in from the same /64 counts", state(m, NET6) == "watch", m.read()["by"])
    theirs = []
    m = after([tls(DEAD, SIX_TOO)], scanner=lambda ip: theirs.append(ip) or True)
    ok("IPv6: the name is asked for the address that came, and Shadowserver's is spared", theirs == [SIX_TOO] and state(m, NET6) == "watch" and "Shadowserver" in m.read()["by"][NET6]["spared"], (theirs, m.read()["by"]))

    def each_round(m, n):
        got = [state(m)]
        for i in range(1, n):
            m.learn([], NOW + 60 * i + 10, NOW + 60 * i)
            got.append(state(m))
        return got
    got = each_round(after(hit, scanner=lambda ip: None), M.SILENT)
    ok("a name kept silent by its holder does not spare for ever", got == ["watch"] * (M.SILENT - 1) + ["good"], got)
    got = each_round(after(hit, scanner=lambda ip: None, works=lambda: False), 3 * M.SILENT)
    ok("…but when the name service answers nobody, nobody is locked for its silence", set(got) == {"watch"}, got)
    m = after([tls(DEAD)], scanner=lambda ip: theirs.append(ip) or False)
    m.unlock(ONE, NOW)
    m.learn([tls(DEAD, t=NOW + 60)], NOW + 80, NOW + 70)
    ok("an answer serves a day: not asked again", theirs == [SIX_TOO, ONE] and state(m) == "good", theirs)
    was, M.WAIT = M.WAIT, 1
    go, asking = threading.Event(), threading.Event()
    try:
        m = memory(scanner=lambda ip: asking.set() or go.wait(20))
        t0 = time.monotonic()
        side = threading.Thread(target=m.learn, args=(hit, NOW + 10, NOW))
        side.start()
        asking.wait(10)
        m.add_exception(ONE, "", NOW)
        free = time.monotonic() - t0
        side.join(15)
        ok("while a name is asked for, an exception is saved at once, and it holds", free < 0.9 and state(m) == "watch" and "exception" in m.read()["by"][ONE]["spared"], (free, m.read()["by"]))
        ok("…and the round ends in its time, whatever the name service does", not side.is_alive() and time.monotonic() - t0 < 5, time.monotonic() - t0)
    finally:
        go.set()
        M.WAIT = was
    ok("the real rule for public: not for a home network, this computer, link-local or examples", real_public("8.8.8.8") and not any(map(real_public, ("10.0.0.1", "127.0.0.1", "169.254.1.1", "192.0.2.1", "::1", "fe80::1", "fd00::1"))))

    def named(name):
        return lambda ip: (name, [], [ip])

    def leads(*ips):
        return lambda name, port: [(0, 0, 0, "", (ip, 0)) for ip in ips]

    def fails_with(e):
        def f(*_a):
            raise e
        return f
    good = "scan-01.example.shadowserver.org"
    for what, a, b, want in (("its name leads back to it", named(good), leads(TWO, ONE), True), ("the name leads elsewhere", named(good), leads(TWO), False),
                             ("a name that only ends alike", named("evilshadowserver.org"), leads(ONE), False), ("theirs in front of another domain", named("shadowserver.org.example.net"), leads(ONE), False),
                             ("no name", fails_with(socket.herror(1, "")), leads(ONE), False), ("no answer", fails_with(socket.herror(2, "")), leads(ONE), None),
                             ("no answer on the way back", named(good), fails_with(socket.gaierror(socket.EAI_AGAIN, "")), None), ("the name does not exist", named(good), fails_with(socket.gaierror(socket.EAI_NONAME, "")), False),
                             ("it took too long", fails_with(TimeoutError()), leads(ONE), None)):
        got = M.shadowserver(ONE, a, b)
        ok(f"Shadowserver: {what}: {want}", got is want, got)


def rounds():
    print("4. rounds")
    m = memory()
    es = [asked("/.env", t=NOW - 60), asked("/.git/config", t=NOW - 50)]
    for _ in range(3):
        m.learn(es, NOW, NOW)
    ok("the same lines read three times count once", m.read()["by"][ONE]["signs"]["file"]["n"] == 2, m.read()["by"])
    m.learn(es + [asked("/a.sql", t=NOW - 1)], NOW, NOW + 50)
    ok("a line just before the reading is left for the next round", state(m) == "watch")
    m.learn(es + [asked("/a.sql", t=NOW - 1)], NOW + 60, NOW + 60)
    ok("…and is there then, though the round itself came later than the reading", state(m, now=NOW + 60) == "time", m.read()["by"])
    m, t, spans = memory(), NOW, []
    m.learn([asked(f"/{n}.sql", t=t) for n in "abc"], t + 10, t)
    for i in range(4):
        until = m.read()["by"][ONE]["until"]
        spans.append(round(until - t))
        t = until + 1
        m.learn([asked("/.env", t=t)], t + 10, t)
    ok("a lock for a time is longer each time, up to the longest", spans == [*M.STEPS, M.STEPS[-1]], spans)
    m = after([tls(DEAD), asked("/.env", ip=TWO)])
    m.learn([], NOW + M.KEEP + 20, NOW + M.KEEP + 10)
    ok("after the keeping time a watched one is forgotten, one locked for good is not", list(m.read()["by"]) == [ONE], list(m.read()["by"]))
    was, M.LOCKS_MOST, M.LOOKUPS = (M.LOCKS_MOST, M.LOOKUPS), 3, 2
    try:
        many = [tls(DEAD, f"192.0.2.{i}") for i in range(100, 105)]
        m = memory()
        got = [(len(m.learn(many, NOW + 10, NOW + 60 * i)), bool(m.read().get("full"))) for i in range(4)]
        ok("so many new locks in a round, so many in all; then it says so and drops none", got == [(2, False), (1, True), (0, True), (0, True)], got)
        locked = [k for k in m.read()["by"] if state(m, k) == "good"]
        m.unlock(locked[0], NOW + 300)
        ok("…with room again the next one is locked", len(m.learn(many, NOW + 10, NOW + 310)) == 1 and sum(state(m, k) == "good" for k in m.read()["by"]) == 3)
    finally:
        M.LOCKS_MOST, M.LOOKUPS = was
    m = after([asked("/.env")])
    before = os.stat(m.path).st_mtime_ns, os.stat(m.path).st_ino
    m.learn([asked("/.env")], NOW + 70, NOW + 60)
    ok("a round with nothing new writes nothing", (os.stat(m.path).st_mtime_ns, os.stat(m.path).st_ino) == before)
    was, M.MOST = M.MOST, 3
    try:
        m = after([tls(DEAD, t=NOW - 200)] + [asked("/.env", ip=f"192.0.2.{i}", t=NOW - 110 + i) for i in range(100, 110)])
        ok("too many: the oldest watched go, not one that waits for its lock", sorted(m.read()["by"]) == sorted([ONE, "192.0.2.108", "192.0.2.109"]), sorted(m.read()["by"]))
    finally:
        M.MOST = was
    m = after([asked(f"/{'x' * 150}{i}.sql") for i in range(100)])
    r = m.read()["by"][ONE]
    ok("what is kept of one address has an end", len(r["signs"]["file"]["what"]) == M.NAMES and r["signs"]["file"]["n"] == 100, r["signs"])


def changes():
    print("5. the file for the lock")
    m = after([tls(DEAD), tls(DEAD, SIX), *(asked(f"/{n}.sql", ip=TWO) for n in "abc"), asked("/.env", ip="192.0.2.12")])
    with open(m.locks, encoding="ascii") as f:
        text = f.read()
    ok("addresses and times only: 0 for good, else the end", text.split("\n") == [f"{ONE} 0", f"{TWO} {int(NOW + M.STEPS[0])}", f"{NET6} 0", ""], text)
    ok("both files are the owner's alone", all(os.stat(p).st_mode & 0o777 == 0o600 for p in (m.path, m.locks)))

    os.unlink(m.locks)
    m.learn([], NOW + 20, NOW + 10)
    ok("the file is written again when it is gone, though nothing new came", os.path.exists(m.locks) and open(m.locks, encoding="ascii").read() == text)
    with open(m.locks, "w", encoding="ascii") as f:
        f.write("")
    os.utime(m.locks, (1, 1))
    m.learn([], NOW + 20, NOW + 10)
    ok("…and when it is older than the memory: its writing had failed", open(m.locks, encoding="ascii").read() == text)
    many = after([tls(DEAD, f"192.0.2.{i}", NOW - i) for i in range(1, 6)] + [asked("/.env", ip=f"192.0.2.{i}") for i in range(50, 60)])
    was, V.ROWS_MAX = V.ROWS_MAX, 3
    try:
        got = M.shown(many.read(), NOW)
        ok("every locked one is on the page, however many are remembered, so each can be unlocked", (len(got["rows"]), {r["state"] for r in got["rows"]}, got["locked"], got["addresses"]) == (5, {"good"}, 5, 15), got)
        V.ROWS_MAX = 7
        got = M.shown(many.read(), NOW)
        ok("…then the newest of the others, as far as there is room", [r["state"] for r in got["rows"]] == ["good"] * 5 + ["watch"] * 2, got)
    finally:
        V.ROWS_MAX = was

    print("6. Unlock and exceptions")
    ok("Unlock: gone from the list at once", m.unlock(ONE, NOW) and ONE + " " not in open(m.locks, encoding="ascii").read() and state(m) == "watch")
    ok("…a second time, or an address that is not locked: said", not m.unlock(ONE, NOW) and not m.unlock("192.0.2.99", NOW))
    m.learn([], NOW + 70, NOW + 60)
    first = state(m, now=NOW + 60)
    m.learn([tls(DEAD, t=NOW + 90)], NOW + 130, NOW + 120)
    ok("…what was seen before no longer counts, a new sign does", (first, state(m, now=NOW + 120)) == ("watch", "good"), (first, state(m)))
    net, ended = m.add_exception(" 2001:db8:1:2::77 ", "a <b>Prüfer</b>\u202e\x00 Zürich", NOW)
    ok("an exception of one IPv6 address ends the lock of its /64", (net, ended, state(m, NET6)) == ("2001:db8:1:2::77/128", 1, "watch"), (net, ended))
    ok("…its note keeps its letters, and no control or direction sign", m.read()["exceptions"][0]["note"] == "a <b>Prüfer</b> Zürich", m.read()["exceptions"])
    ok("…no sign-in name is kept with it, nor sent to the page", set(M.shown(m.read(), NOW)["exceptions"][0]) == {"net", "note", "at"}, m.read()["exceptions"])
    for bad in ("", "made-up", "192.0.2.1; drop", "0.0.0.0/0", "::/0", "10.0.0.0/7", net):
        try:
            m.add_exception(bad, "", NOW)
            said = ""
        except ValueError as e:
            said = str(e)
        ok(f"refused with a reason of our own: {bad or 'nothing'}", said in M.NOT_ADDED, said)
    ok("removed once, not twice", m.remove_exception(net, NOW) and not m.remove_exception(net, NOW))
    ok("…and its reason is gone from who it covered", m.read()["by"][NET6]["spared"] == "", m.read()["by"][NET6])
    m.add_exception("192.0.2.0/24", "all", NOW)
    m.add_exception(TWO, "one", NOW)
    m.remove_exception("192.0.2.0/24", NOW)
    ok("…another exception that still covers it is named", (m.read()["by"][TWO]["spared"], m.read()["by"][ONE]["spared"]) == ("exception: one", ""), m.read()["by"])
    with open(m.path, "w", encoding="utf-8") as f:
        f.write('{"by": ')
    with open(m.locks, encoding="ascii") as f:
        before = f.read()
    try:
        m.learn([tls(DEAD)], NOW + 200, NOW + 200)
        said = False
    except M.Damaged:
        said = True
    ok("a damaged memory: an error, and neither file is written over", said and open(m.path, encoding="utf-8").read() == '{"by": ' and open(m.locks, encoding="ascii").read() == before)


def routes():
    print("7. the routes")
    roles = lg_inproc.builtin_roles(auth)
    cl = lg_inproc.accounts(A, auth, tmp, f"lg-test-{random.randint(100000, 999999)}", "lg-check-visitor-memory", roles)
    logged = []
    A.AUTH["audit"].add = lambda ev, **k: logged.append((ev, k))
    m = A.FEATURES["visitor_memory"]["memory"]
    m.path, m.locks = os.path.join(tmp, M.STORE), os.path.join(tmp, M.LOCKS)
    m.scanner, m.works, now = (lambda ip: False), (lambda: True), time.time()

    def call(who, url, body=None, token=True):
        c, csrf = cl[who]
        head = {"User-Agent": "lg-check-visitor-memory", **({"X-CSRF-Token": csrf} if token and csrf else {})}
        r = c.open(f"/api/{'audit' if body is None else 'admin'}/visitors/{url}", method="GET" if body is None else "POST", json=body, base_url="https://localhost", headers=head)
        return r.status_code, r.get_json(silent=True) or {}, r.get_data(as_text=True)

    def fill():
        m.learn([tls(DEAD, t=now + fill.n)], now + fill.n + 10, now + fill.n)
        fill.n += 20
    fill.n = 0
    fill()
    for role in [*roles, "signed out"]:
        perms = A.AUTH["roles"].perms(role) if role != "signed out" else ()
        s, j, text = call(role, "memory")
        ok(f"{role}: the memory is {'shown' if 'audit' in perms else 'refused'}", (s == 200 and j["rows"][0]["key"] == ONE) if "audit" in perms else (s in (302, 401, 403) and ONE not in text), (s, text[:200]))
        if role != "admin":
            got = [call(role, "unlock", {"key": ONE})[0], call(role, "exceptions", {"add": TWO})[0], call(role, "exceptions", {"remove": TWO})[0]]
            ok(f"{role}: changes nothing", all(x in (302, 400, 401, 403) for x in got) and state(m, now=now) == "good" and not m.read()["exceptions"], got)
    logged.clear()
    s, j, _t = call("admin", "unlock", {"key": ONE})
    ok("the administrator is asked first to confirm it is them", s == 403 and j.get("kind") == "settings" and state(m, now=now) == "good", (s, j))
    stepup.harness_off()                                         # the gate itself: check_stepup.py
    ok("the administrator without the form's token: refused", call("admin", "unlock", {"key": ONE}, token=False)[0] in (400, 403) and state(m, now=now) == "good")
    logged.clear()
    ok("the administrator unlocks", call("admin", "unlock", {"key": ONE})[0] == 200 and state(m, now=now) == "watch")
    ok("…not locked any more: 404", call("admin", "unlock", {"key": ONE})[0] == 404)
    ok("adds an exception", call("admin", "exceptions", {"add": TWO, "note": "our test"})[0] == 200 and m.read()["exceptions"][0]["net"] == TWO + "/32", m.read()["exceptions"])
    ok("…a bad one: 400 with the reason", (r := call("admin", "exceptions", {"add": "0.0.0.0/0"}))[0] == 400 and "wide" in r[1].get("error", ""), r)
    with mock.patch.object(M.Memory, "add_exception", side_effect=ValueError("made-up inner words")):
        r = call("admin", "exceptions", {"add": TWO})
    ok("…another error's own words never reach the page", (r[0], r[1].get("error")) == (400, M.NOT_ADDED[0]), r)
    ok("…no object, or none at all: 400", call("admin", "exceptions", [1])[0] == 400)
    ok("removes it", call("admin", "exceptions", {"remove": TWO + "/32"})[0] == 200 and not m.read()["exceptions"])
    ok("each change is one audit entry, with no address in it", [x[0] for x in logged] == ["visitor_unlocked", "visitor_exception_added", "visitor_exception_removed"]
       and not re.search(r"\d+\.\d+\.\d+\.\d+", json.dumps([x[1] for x in logged])), logged)
    ok("the Demo button's address: refused", call("admin", "memory?demo=1")[0] == 403)
    seen = A.FEATURES["visitors"]["visitors"]
    seen.read = lambda: {"state": "ok", "by": {TWO: [tls(DEAD, TWO, now + 500)]}, "t": now + 600}
    logged.clear()
    A.FEATURES["visitor_memory"]["round"]()
    A.FEATURES["visitor_memory"]["round"]()
    ok("a round locks by the log's reading and says so once, as a number", state(m, TWO, now) == "good" and [(e, k["detail"]) for e, k in logged] == [("visitor_locked", "1 by rule")], logged)
    seen.read = lambda: {"state": "ok", "by": {SIX: [tls(DEAD, SIX, now + 700)]}, "t": now + 800}
    A.FEATURES["visitor_memory"]["round"]()
    ok("…the next lock within the hour waits for the hour's entry", state(m, NET6, now) == "good" and len(logged) == 1, logged)
    with open(m.path, "w", encoding="utf-8") as f:
        f.write("[]")
    s, j, _t = call("admin", "memory")
    ok("a damaged file: said on the page, never an empty list", s == 500 and "damaged" in j.get("error", ""), (s, j))
    with open(m.path, "w", encoding="utf-8") as f:
        f.write('{"by": ')
    got = [call("admin", *x)[:2] for x in (("memory",), ("unlock", {"key": ONE}), ("exceptions", {"add": TWO}), ("exceptions", {"remove": TWO}))]
    ok("…the same words for Unlock, Add and Remove, and the file stays as it is", all(s == 500 and "damaged" in j.get("error", "") for s, j in got) and open(m.path, encoding="utf-8").read() == '{"by": ', got)


STUB = r"""
const made = {}, sent = []; let refuse = "", unread = "";
const mk = (tag) => ({ tag, children: [], textContent: "", value: "", hidden: false, disabled: false, press: null, body: null,
  append(...x) { this.children.push(...x); }, replaceChildren(...x) { this.children = x; }, setAttribute() {}, contains: () => false, matches: () => false,
  querySelector() { return this.body ||= mk("tbody"); }, get tBodies() { return [this.querySelector()]; }, addEventListener(_kind, f) { this.press = f; } });
const at = (id) => made[id] ||= mk("div");
globalThis.window = globalThis;
globalThis.document = { hidden: false, getElementById: at, createElement: mk, querySelector: () => ({ content: "made-up-token" }) };
window.lgWhole = (e) => e; window.lgBreak = (e) => e; window.LGLoader = { errorText: (e) => e.message };
globalThis.fetch = async (url, o) => {
  if (unread && url.endsWith("/memory")) return { ok: false, status: 500, json: async () => ({ error: unread }) };
  if (o.method !== "POST") return { ok: true, status: 200, json: async () => (url.endsWith("/visitors") ? LIST : ANSWER) };
  sent.push([url, JSON.parse(o.body), o.headers["X-CSRF-Token"]]);
  return { ok: !refuse, status: refuse ? 400 : 200, json: async () => (refuse ? { error: refuse } : { ok: true }) };
};
const soon = () => new Promise((r) => setTimeout(r, 5));
"""
DRIVE = r"""
(async () => {
  const text = (id) => at(id).querySelector().children.map((tr) => tr.children.slice(0, 3).map((td) => td.textContent));
  const button = (id, n) => at(id).querySelector().children[n].children.at(-1).children[0], out = {};
  await window.LGVisitorLocks.load();
  out.locks = text("visLockTable"); out.exceptions = text("excTable");
  button("visLockTable", 0).press(); await soon(); out.unlocked = at("visLockNote").textContent;
  button("excTable", 0).press(); await soon();
  at("newException").value = " 192.0.2.0/24 "; at("newExceptionNote").value = "a partner"; at("addException").press(); await soon(); out.emptied = at("newException").value;
  refuse = "made-up refusal"; at("newException").value = "x"; at("addException").press(); await soon();
  out.refused = [at("visLockNote").textContent, at("newException").value, at("addException").disabled];
  at("newException").value = " "; at("addException").press(); await soon();
  console.log(JSON.stringify({ ...out, sent }));
})();
"""

DRIVE_AUDIT = r"""
(async () => {
  const rows = (id) => at(id).tBodies[0].children.map((tr) => tr.children.map((td) => td.textContent)), out = {};
  const now = () => ({ list: at("visTable").tBodies[0].children.length, figures: at("visTop").children.length, hidden: at("visMemory").hidden, said: at("visMemSaid").textContent, memory: rows("visMemTable"), exceptions: rows("visExcTable") });
  await window.LGVisitors.load(); out.good = now();
  unread = "made-up damage"; await window.LGVisitors.load(); out.bad = now();
  console.log(JSON.stringify(out));
})();
"""


def pages():
    print("8. the pages")

    def script(name):
        with open(os.path.join(PLAT, "static", "js", name), encoding="utf-8") as f:
            return f.read()
    with open(os.path.join(PLAT, "templates", "audit.html"), encoding="utf-8") as f:
        audit_page = f.read()
    ok("the Audit portal's page sends no change: its script has no POST and Admin's is not on it", not re.search(r"POST|/api/admin/", script("visitors-audit.js")) and "admin-visitors" not in audit_page)
    if not PH.NODE:
        PH.no_node(ok, "node is there to run the page")
        NOT_HERE.append("Admin's list of locked visitors")
        return
    row = {"key": ONE, "state": "good", "until": "", "why": ["made-up reason (1)"], "spared": "", "last": "made-up time"}
    answer = {"rows": [row, {**row, "key": NET6, "state": "time", "until": "made-up end"}, {**row, "key": TWO, "state": "watch"}], "addresses": 3, "locked": 2, "full": 0,
              "exceptions": [{"net": TWO + "/32", "note": "our test", "at": "made-up day"}]}
    listed = {"state": "ok", "addresses": 1, "with_signs": 0, "requests": 1, "unsaid": 0, "from": "", "read": "", "older": False, "passed_over": 0, "cut": False,
              "rows": [{"ip": ONE, "signs": [], "requests": 1, "refused": 0, "others": 0, "missing": 0, "unsaid": 0, "signed_in": False, "first": "", "last": ""}]}

    def run(name, drive):
        r = subprocess.run([PH.NODE, "-e", STUB + f"const ANSWER = {json.dumps(answer)}, LIST = {json.dumps(listed)};\n" + script(name) + drive], capture_output=True, text=True, timeout=30)
        try:
            return json.loads(r.stdout)
        except ValueError:
            ok(f"{name} runs", False, r.stdout + r.stderr)
            return {}
    seen = run("visitors-audit.js", DRIVE_AUDIT)
    good, bad = seen.get("good", {}), seen.get("bad", {})
    ok("the Audit portal lists everybody remembered, with the state, and the exceptions", [x[:2] for x in good.get("memory", [])] == [[ONE, "locked for good"], [NET6, "locked until made-up end"], [TWO, "watched"]]
       and good.get("exceptions") == [[TWO + "/32", "our test", "made-up day"]], good)
    ok("a memory that cannot be read is said in its own place; the list and its figures stay", (bad.get("said"), bad.get("hidden"), bad.get("memory"), bad.get("exceptions")) == ("made-up damage", False, [], [])
       and (bad.get("list"), bad.get("figures")) == (1, good.get("figures")) and bad.get("figures"), bad)
    got = run("admin-visitors.js", DRIVE)
    ok("Admin lists the locked alone, with why and until when", got.get("locks") == [[ONE, "made-up reason (1)", "for good"], [NET6, "made-up reason (1)", "made-up end"]], got.get("locks"))
    ok("…and the exceptions", got.get("exceptions") == [[TWO + "/32", "our test", "made-up day"]], got.get("exceptions"))
    want = [["unlock", {"key": ONE}], ["exceptions", {"remove": TWO + "/32"}], ["exceptions", {"add": "192.0.2.0/24", "note": "a partner"}], ["exceptions", {"add": "x", "note": ""}]]
    ok("Unlock, Remove and Add send what was pressed, with the form's token; an empty field sends nothing", got.get("sent") == [["/api/admin/visitors/" + w, b, "made-up-token"] for w, b in want], got.get("sent"))
    ok("what was done is said, and the field is empty again", ONE in str(got.get("unlocked")) and got.get("emptied") == "", got)
    ok("a refusal is said, what was typed stays, the button works again", got.get("refused") == ["made-up refusal", "x", False], got.get("refused"))


try:
    rules()
    spared()
    rounds()
    changes()
    routes()
    pages()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
