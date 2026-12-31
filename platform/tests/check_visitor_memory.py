#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What is remembered about visitors (visitor_memory.py): who gets on the list of locks, and above all who never does.
1 which line is which sign, and that ordinary visits are none
2 the rules: each at its number and not one below; 2b the signs that are counted and lock nobody yet, and reasons of a new kind;
  2c who an earlier release locked for good as an old browser is judged again, once; 2d who goes on after being slowed down;
  2e one request that is enough, three pages that do not exist, and that nobody is locked whom a mail or a website led here;
  2f what other numbers than three would have locked in the made-up log; 2g the full list, measured
3 never locked by a rule: signed in from, not public, an exception, a scanner of Shadowserver (its name must lead back)
4 rounds: no line counted twice, none lost that came during a reading; longer each time; forgotten after the keeping time
5 the file for the lock: addresses and times only, owner only, gone after Unlock
6 Unlock and exceptions: what was seen before no longer counts, a new sign does; bad ranges refused; a damaged or missing file is never taken for empty
  6b one page of the locked visitors out of the full list: search, reasons, how long, order, pages; measured
7 the routes by role, form token and demo mode; audit entries without an address; 7b the list's own question, and Unlock of a page
8 the scripts of Access locks: Visitors (visitors-audit.js) sends no change (it only reads) and keeps its list when the memory cannot be read; Locked visitors (admin-visitors.js, under node with a
  stand-in page) shows the page it was sent, asks for another, sends what was pressed and says a refusal; an auditor's page has nothing to tick or
  press. A maintainer's part: without node 77 when the rest passed, red with LG_SUITE=all
In-process, on a temporary copy of the platform with made-up accounts and lines: no server, no database, no name service.
Run: .venv/bin/python -B tests/check_visitor_memory.py"""
import collections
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
import activity_made_up as MADE  # noqa: E402
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
import page_harness as PH  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-visitor-memory")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import abuse_gate as G  # noqa: E402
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
                          ("a file of another system", asked("/.env"), "file"), ("a page that does not exist", asked("/made-up"), "missing"), ("refused", asked("/login", 403), "refused")):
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
            ("…who was refused", [asked("/login", 403)] + [tls(NUMBER)] * M.MANY, "time"),
            ("…who left before the answer", [asked("/", V.LEFT)] + [tls(NUMBER)] * M.MANY, "time"),
            ("…of another who opened one", [asked("/", ip=TWO)] + [tls(NUMBER)] * M.MANY, "time"),
            ("connections that just ended, many times over", [tls("EOF")] * 500, None),
            ("one old try and by number", [tls(old()), tls(NUMBER)], "watch"),
            ("three files of other systems", [asked("/.env"), asked("/.git/config"), asked("/a.sql")], "time"),
            ("two files", [asked("/.env"), asked("/.git/config")], "watch"),
            ("one file many times over", [asked("/.env")] * 50, "watch"),
            ("one file and by number", [asked("/.env"), tls(NUMBER)], "time"),
            ("many missing pages alone", pages, "watch"),
            ("…and refused often", pages + [asked("/login", 403)] * V.REFUSED, "time"),
            ("…and refused once less", pages + [asked("/login", 403)] * (V.REFUSED - 1), "watch"),
            ("one missing page less", pages[1:] + [asked("/login", 403)] * V.REFUSED, "watch"),
            ("a very old browser that tries again with less each time", [tls(old("302 301")), tls(old("301")), tls(old(""))], "time"),
            ("…and by number", [tls(old("302 301")), tls(old("301")), tls(NUMBER)], "time"),
            ("one list in another order, and with a browser's filler value", [tls(old("302 301")), tls(old("301 302")), tls(old("a0a 302 301"))], "watch"),
            ("ten missing pages and 100 times 429", pages + [asked("/login", 429)] * 100, "watch"),
            ("files and missing pages answered with 429", [asked(p, 429) for p in ("/.env", "/.git/config", "/a.sql", "/made-up")], None),
            ("files asked for by a visitor who left before the answer", [asked(p, s) for p in ("/.env", "/.git/config", "/a.sql") for s in (499, V.LEFT)], None),
            ("missing pages, left before the answer", [asked(f"/none-{i}", 499) for i in range(V.MISSING)], None)):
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
    long = '["' + '" "'.join([f"made-up-{i}" for i in range(60)] + ["http/0.9", "spdy/1", "spdy/2", "spdy/3"]) + '"]'
    line = {"ts": NOW, "logger": "http.stdlib", "msg": f"http: TLS handshake error from {ONE}:4711: tls: client requested unsupported application protocols ({long})"}
    ok("a list longer than the page shows is judged whole", state(after([V.entry(json.dumps(line).encode())])) == "good", len(long))
    ok("ordinary visits are not remembered", after([asked("/login", 200), tls("EOF")] * 50).read()["by"] == {})


def not_yet():
    print("2b. signs that are shown and do not lock, and new kinds")
    broken, suite = "local error: tls: unexpected message", "tls: no cipher suite supported by both client and server; client offered: [{}]"
    signs = {"nottls": "tls: first record does not look like a TLS handshake", "broken": broken, "greeting": 'bogus greeting "GET / HTTP/1.1"', "badname": "idna: disallowed rune U+003A"}
    ok("the signs that do not lock yet are these and the ciphers", set(M.NOT_YET) == {*signs, "suites"}, M.NOT_YET)
    for kind, why in signs.items():
        d = after([tls(why)] * 50).read()
        got = M.shown(d, NOW)
        ok(f"{kind}: watched, said with its number, counted as one that would be locked", got["rows"][0]["state"] == "watch" and got["rows"][0]["why"] == [f"{M.WORDS[kind]} (50)"]
           and got["would"] == {"all": 1, kind: 1} and got["locked"] == 0, got)
    lists = [tls(suite.format(x)) for x in ("c02f c030", "c030 c02f", "5a5a c02f c030", "2f", "35")]
    ok("ciphers: one list in another order is one; three different ones would lock", [M.shown(after(lists[:n]).read(), NOW)["would"]["all"] for n in (4, 5)] == [0, 1], after(lists).read()["by"])
    ok("…what is kept of a list is a short mark", all(len(x) == 16 for x in after(lists).read()["by"][ONE]["signs"]["suites"]["what"]))
    hit = [tls(broken)]
    for what, m in (("who opened a page", after([asked("/")] + hit)), ("where somebody signed in from", after(hit, signed=(ONE,))), ("not a public address", after([tls(broken, "10.0.0.5")])),
                    ("who is locked already", after(hit + [tls(DEAD)]))):
        ok(f"not counted: {what}", M.shown(m.read(), NOW)["would"] == {"all": 0}, m.read()["by"])
    m = after(hit)
    m.add_exception(ONE, "", NOW)
    ok("not counted: an exception", M.shown(m.read(), NOW)["would"] == {"all": 0})
    m = after([asked(f"/{n}.sql") for n in "abc"])
    end = m.read()["by"][ONE]["until"]
    m.learn([tls(broken, t=NOW + 20)], NOW + 60, NOW + 60)
    ok("during a lock such a sign does not make it longer", m.read()["by"][ONE]["until"] == end, m.read()["by"])
    m.learn([tls(broken, t=end + 20)], end + 60, end + 60)
    ok("…and after it, it does not lock again", state(m, now=end + 60) == "watch", m.read()["by"])
    m = after([asked("/")] + hit)
    m.learn([tls(NUMBER, t=NOW + 20)] * M.MANY, NOW + 60, NOW + 60)
    ok("…a page noted for such a sign alone changes no rule", state(m, now=NOW + 60) == "time", m.read()["by"])

    odd = 'tls: client sent a made-up-word "secret-of-the-visitor" from 192.0.2.77:5 (private-part) for name visitor.example'
    m = after([tls(odd)] * 500 + [tls(odd, TWO)])
    got = M.shown(m.read(), NOW)
    ok("a new kind: nobody is remembered for it, let alone locked", m.read()["by"] == {} and got["would"] == {"all": 0} and not open(m.locks, encoding="ascii").read(), m.read())
    ok("…counted by its shape, with how many addresses", [(x["shape"], x["n"], x["addresses"]) for x in got["new_kinds"]] == [("tls client sent a … from N … for name …", 501, 2)], got["new_kinds"])
    ok("…and no word of the visitor is in the file", not any(w in open(m.path, encoding="utf-8").read() for w in ("made-up-word", "secret", "192.0.2.77", "private-part", "visitor.example")))
    ok("…beside signs it adds nothing", judged([tls(NUMBER)] * (M.MANY - 1) + [tls(odd)] * 500) == judged([tls(NUMBER)] * (M.MANY - 1)))
    words = sorted(V.SHAPE_WORDS)
    m = after([tls(words[i]) for i in range(10)])
    ok(f"one address brings {M.NEW_EACH} new kinds a day, the rest is a number", (len(m.read()["new"]), m.read()["new_rest"]) == (M.NEW_EACH, 10 - M.NEW_EACH), m.read())
    m = after([tls(words[i], f"192.0.2.{i}") for i in range(M.NEW_MOST + 5)])
    ok(f"at most {M.NEW_MOST} are kept in all", (len(m.read()["new"]), M.shown(m.read(), NOW)["new_rest"]) == (M.NEW_MOST, 5), len(m.read()["new"]))
    m.learn([], NOW + M.KEEP + 20, NOW + M.KEEP + 10)
    ok("…and forgotten after the keeping time, with their addresses", m.read()["new"] == {}, m.read()["new"])

    m = after([asked(f"/none-{i}") for i in range(V.MISSING)])
    d = m.read()
    d["by"][ONE]["signs"]["refused"] = {"n": 500, "what": ["429", "403"]}      # as a release before this one counted
    with open(m.path, "w", encoding="utf-8") as f:
        json.dump(d, f)
    m.learn([asked("/none-0", t=NOW + 20)], NOW + 60, NOW + 60)
    ok("answers 429 that an earlier release counted lock nobody either", state(m, now=NOW + 60) == "watch" and "refused" not in m.read()["by"][ONE]["signs"], m.read()["by"])
    twins = [V.Event(NOW, ONE, "GET", "/x", 302, ms, 1, "", "", "") for ms in (None, 2.5, None)]
    ok("lines of one second, with a duration and without: no fault", after(twins).read()["by"][ONE]["signs"]["missing"]["n"] == 3)


def judged_again():
    print("2c. locked for good by the old rule for old browsers")
    hit = {"192.0.2.20": ["[302 301]", "[301]", "[]"], "192.0.2.21": ["[302 301]", "[301]"], "192.0.2.22": ["[302 301]", "[301]", "[]"], "192.0.2.23": ["[302 301]", "[302]", "[301]"],
           "192.0.2.24": ["[302 301]", "[301]", "[]"], "192.0.2.25": ["[302 301]", "[301 302]", "[301]"]}

    def before(age=3600):
        """A memory as the release before this one left it."""
        m = memory(signed=("192.0.2.24",))
        by = {ip: {"last": NOW - age, "ip": ip, "signs": {"old": {"n": 3, "what": list(what)}}, "state": "good", "until": 0, "step": 0, "why": ["old"], "spared": ""} for ip, what in hit.items()}
        by["192.0.2.21"]["signs"]["number"], by["192.0.2.21"]["why"] = {"n": 1, "what": [""]}, ["old", "number"]
        by["192.0.2.22"]["signs"]["dead"] = {"n": 1, "what": [""]}
        by[ONE] = {**by["192.0.2.20"], "signs": {"dead": {"n": 1, "what": [""]}}, "why": ["dead"]}
        with open(m.path, "w", encoding="utf-8") as f:
            json.dump({"upto": NOW - 60, "by": by, "exceptions": [], "wrote": NOW - 60}, f)
        return m
    m = before()
    new = m.learn([], NOW + 10, NOW)
    d = m.read()["by"]
    ok("an old browser, also one that came by number, is locked for a time from its last sign", all((d[k]["state"], d[k]["until"]) == ("time", NOW - 3600 + M.STEPS[0]) for k in ("192.0.2.20", "192.0.2.21", "192.0.2.25")), d)
    ok("…and not at all where somebody signed in from there", state(m, "192.0.2.24") == "watch" and "signed in" in d["192.0.2.24"]["spared"], d["192.0.2.24"])
    ok("one with another clear sign, one whose lists no browser sends, and one locked for something else stay for good", [state(m, k) for k in ("192.0.2.22", "192.0.2.23", ONE)] == ["good"] * 3, d)
    ok("the number is told: judged again, still locked; none is a new lock", (m.again, new) == ((4, 3), []), (m.again, new))
    with open(m.locks, encoding="ascii") as f:
        ok("…and the list of locks says the same at once", sorted(x.split()[0] for x in f if x.endswith(" 0\n")) == [ONE, "192.0.2.22", "192.0.2.23"])
    kept = m.read()
    m.learn([], NOW + 70, NOW + 60)
    ok("a second round changes nothing", m.again == (0, 0) and m.read()["by"] == kept["by"] and m.read()["wrote"] == kept["wrote"], m.read())
    m = before(age=3 * M.DAY)
    m.learn([], NOW + 10, NOW)
    ok("whose last sign is older than such a lock is free", state(m, "192.0.2.20") == "watch" and m.again == (4, 0), (m.again, m.read()["by"]))


def floods():
    print("2d. who goes on after being slowed down")
    ok("1 hour, 1 day, 7 days", M.FLOOD_STEPS == (3600, 86400, 7 * 86400), M.FLOOD_STEPS)
    m, t, spans = memory(), NOW, []
    for _ in range(4):
        m.learn([], 0, t, floods=[(ONE, 3600)])
        until = m.read()["by"][ONE]["until"]
        m.learn([], 0, t + 60, floods=[(ONE, 3600)])
        spans.append((round(until - t), m.read()["by"][ONE]["until"] == until))
        t = until + 1
    ok("longer each time, never for good; what comes during a lock does not make it longer", spans == [(3600, True), (86400, True), (604800, True), (604800, True)], spans)
    m.learn([asked("/made-up", t=t)], t + 10, t + 10)
    ok("it counts once: a page that does not exist, after the lock, does not lock again", state(m, now=t + 10) == "watch", m.read()["by"])
    m.learn([], 0, t + 60, floods=[(ONE, 3600)])
    m.unlock(ONE, t + 70)
    m.learn([], 0, t + 80, floods=[(ONE, 3600)])
    ok("after Unlock the steps begin again", round(m.read()["by"][ONE]["until"] - t - 80) == 3600, m.read()["by"])
    m = memory()
    m.learn([asked(f"/{n}.sql") for n in "abc"], NOW + 10, NOW, floods=[(ONE, 3600)])
    ok("beside a sign that locks by itself: that one's time", m.read()["by"][ONE]["until"] == NOW + M.STEPS[0], m.read()["by"])
    for what, k in (("somebody signed in from there", {"signed": (ONE,)}), ("a scanner of Shadowserver", {"scanner": lambda ip: True})):
        m = memory(**k)
        m.learn([], 0, NOW, floods=[(ONE, 3600)])
        m.learn([asked("/made-up", t=NOW + 5)], NOW + 60, NOW + 60)
        ok(f"never locked: {what}", state(m) == "watch" and m.read()["by"][ONE]["spared"], m.read()["by"])
    m = memory()
    m.learn([], 0, NOW, floods=[("::ffff:" + ONE, 3600), (SIX, 3600), ("no address", 3600), ("", 3600)])
    ok("IPv4 written as IPv6 is that address, IPv6 its /64, and what is no address is nobody", sorted(m.read()["by"]) == sorted([ONE, NET6]) and state(m) == state(m, NET6) == "time", m.read()["by"])


OUTLOOK = "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0E; ms-office; MSOffice 16)"
APPLE_MAIL = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)"
OLD_SAFARI = "Mozilla/5.0 (iPhone; CPU iPhone OS 15_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Mobile/15E148 Safari/604.1"
NEW_SAFARI = OLD_SAFARI.replace("Version/15.6", "Version/18.1")
FOR_GOOD = ("/.env", "/.ENV", "/.env.local", "/.env.production", "/.env.bak", "/.env~", "/.env_old", "/.env1", "/app/config/.env", "/%2eenv", "/%252eenv", "/.env%3Fx", "/.env/")
FOR_A_TIME = ("/env.json", "/config.json", "/app/config.json", "/runtime-config.json", "/firebase-config.json", "/.git/config", "/.git-credentials", "/.aws/credentials", "/home/.ssh/id_rsa", "/.ssh/id_ed25519", "/.htpasswd", "/.npmrc", "/.pypirc", "/.netrc", "/wp-config.php",
              "/blog/wp-config.php.bak", "/.wp-config.php.swp", "/wp-login.php", "/WP-Login.php", "/wp-admin", "/wp-admin/setup.php", "/xmlrpc.php", "/phpMyAdmin/index.php", "/pma/",
              "/cgi-bin/luci", "/actuator/health", "/vendor/phpunit/x.php", "/boaform/admin/formLogin", "/goform/x", "/HNAP1/", "/manager/html", "/_ignition/x", "/SetupWizard.aspx/",
              "/WebInterface/login.html", "/tmui/login.jsp")
NEAR = ("/environment", "/environment.json", "/tsconfig.json", "/config.json.map", "/config.js", "/my-config.json", "/config", "/.envelope", "/docs/env", "/env", "/.env.example", "/.git", "/git/config", "/.ssh/id_rsa.pub", "/wp-config-sample.php", "/wp-configure", "/my-wp-login.php", "/cgi-binary",
        "/actuators", "/manager", "/npmrc", "/webinterfaces", "/tmuix", "/setupwizard")


def came(path, word="alone", ua="made-up-program/1", status=302, ip=ONE, t=NOW):
    """A request with Caddy's word on how it came."""
    return V.Event(t, ip, "GET", path, status, None, None, ua, "", "", word)


def listed(m):
    """The list of locks, as the door reads it."""
    with open(m.locks, encoding="ascii") as f:
        return f.read()


def restarted(m):
    return M.Memory(os.path.dirname(m.path), exists, lambda since: set(), lambda ip: False, lambda: True)


def one_is_enough():
    print("2e. one request, and three pages")
    for want, paths in (("good", FOR_GOOD), ("time", FOR_A_TIME), ("watch", NEAR)):
        for p in paths:
            m = after([came(p)])
            ok(f"{p}, once, by a program: {want}", state(m) == want, m.read()["by"])
    ok("…and no near miss is one of the names", not any(map(M.looked_for, NEAR)))
    m = after([came("/.env")])
    got = M.shown(m.read(), NOW)["rows"][0]
    ok("the page says why, and no end", (got["state"], got["why"], got["until"]) == ("good", [f"{M.WORDS['env']} (1)"], ""), got)
    for day in (31, 400):
        t, m = NOW + day * M.DAY, restarted(m)
        m.learn([], t, t)
        ok(f"…still locked after {day} days and a restart, and on the list for the door", state(m, now=t) == "good" and listed(m) == f"{ONE} 0\n")
    with open(m.path, encoding="utf-8") as f:
        backup = f.read()
    ok("…Unlock lifts it", m.unlock(ONE, t) and state(m, now=t) == "watch" and not listed(m))
    m = restarted(m)
    m.learn([came("/.env"), came("/made-up", "led", t=t + 20)], t + 60, t + 60)
    ok("…also over a restart: the old request does not lock it again, nor beside a new page that does not exist", state(m, now=t + 60) == "watch" and not listed(m), m.read()["by"])
    m.learn([came("/.env", t=t + 80)], t + 120, t + 120)
    ok("…only a new request does", state(m, now=t + 120) == "good", m.read()["by"])
    m.unlock(ONE, t + 130)
    with open(m.path, "w", encoding="utf-8") as f:
        f.write(backup)
    m.learn([], t + 180, t + 180)
    ok("a restored backup has the lock again", listed(m) == f"{ONE} 0\n")
    m.learn([], NOW - 5 * M.DAY, NOW - 5 * M.DAY)
    ok("…the clock set back does not end it", state(m, now=NOW - 5 * M.DAY) == "good")
    m = after([came("/.git/config")])
    m.learn([came("/.env", t=NOW + 20)], NOW + 60, NOW + 60)
    ok("locked for a time, then /.env: for good", state(m, now=NOW + 60) == "good", m.read()["by"])
    m.learn([came(p, t=NOW + 80) for p in ("/wp-login.php", "/x.sql", "/y.sql", "/z.sql")], NOW + 120, NOW + 120, floods=[(ONE, 3600)])
    r = m.read()["by"][ONE]
    ok("…and stays so whatever comes later, with its reason", (r["state"], r["why"]) == ("good", ["env"]), r)
    m = after([came("/.env"), *(came(f"/{n}") for n in "abc"), came("/wp-login.php")])
    ok("…or in the same minute", state(m) == "good", m.read()["by"])
    m = memory()
    m.learn([], NOW, NOW, floods=[(ONE, 3600)])
    m.learn([came("/wp-login.php", t=NOW + 20)], NOW + 60, NOW + 60)
    ok("slowed down and locked for a short time, then a page that attackers look for: the first step, a day", m.read()["by"][ONE]["until"] == NOW + 60 + M.STEPS[0], m.read()["by"])
    answers = (400, 401, 403, 404, 429, 499, V.LEFT)
    got = [state(after([came("/.env", status=s)])) for s in answers]
    ok("whatever the answer was: refused, slowed down, gone before it, no such page", got == ["good"] * len(answers), got)
    ok("IPv6: its /64", state(after([came("/.env", ip=SIX)]), NET6) == "good")
    with mock.patch.object(sys.modules[__name__], "exists", lambda p: True):
        got = [state(after([came("/wp-admin", status=s)])) for s in (200, 302, 404)]
    ok("a page that exists here locks nobody at one request, unless the answer was that it does not exist", got == [None, "watch", "time"], got)

    print("   …who was led here, or may have been")
    for what, e in (("a picture in a mail or on another website, a link, or typed into a browser of today (it says something)", {"word": "led", "ua": MADE.CHROME}),
                    ("no word: settings of an earlier release", {"word": ""}), ("another word", {"word": "made-up"}), ("Outlook, which says nothing", {"ua": OUTLOOK}), ("Apple Mail", {"ua": APPLE_MAIL}),
                    ("a browser from before the makers said it", {"ua": OLD_SAFARI}), ("an app on a phone", {"ua": "Dalvik/2.1.0 (Linux; U; Android 14)"})):
        got = [state(after([came(p, **e)])) for p in ("/.env", "/.git/config", "/wp-login.php")]
        ok(f"{what}: at one request nobody is locked", got == ["watch"] * 3, got)
        got = after([came(p, **e) for p in ("/.env", "/.env.bak", "/.git/config")])
        ok("…at three files as before: for a time, never for good", state(got) == "time" and got.read()["by"][ONE]["why"] == ["file"], got.read()["by"])
        ok("…and three pages that do not exist are not enough", state(after([came(f"/none-{i}", **e) for i in range(5)])) == "watch")
    got = [state(after([came("/.env", ua=ua)])) for ua in (MADE.CHROME, NEW_SAFARI, "", "Mozilla/5.0")]
    ok("a program that takes the name of a browser of today, and says nothing, is none", got == ["good"] * 4, got)
    m = after([asked("/.env", ip=TWO)])                          # a round that wrote: one with nothing new keeps no time
    m.learn([came("/.env", t=NOW - 3600)], NOW + 60, NOW - 3500)
    ok("the clock was set back: such a line is one from before, and locks nobody", state(m) is None and state(m, TWO) == "watch", m.read())
    es = [came("/.env")]
    m = after(es)
    m.learn(es, NOW + 70, NOW + 60)
    m.unlock(ONE, NOW + 80)
    m.learn(es, NOW + 130, NOW + 120)
    m = restarted(m)
    m.learn(es, NOW + 190, NOW + 180)
    ok("unlocked by a person: the line it was locked for is still in the log and does not lock it again, also after a restart", state(m) == "watch" and not listed(m), m.read())
    three = [came(f"/none-{i}") for i in range(3)]
    for what, k, word in (("somebody signed in from there", {"signed": (ONE,)}, "signed in"), ("a scanner of Shadowserver", {"scanner": lambda ip: True}, "Shadowserver")):
        for es in ([came("/.env")], [came("/wp-login.php")], three):
            m = after(es, **k)
            ok(f"never locked: {what} ({es[0].path})", state(m) == "watch" and word in m.read()["by"][ONE]["spared"] and not listed(m), m.read()["by"])
    m = memory()
    m.add_exception("192.0.2.0/24", "our tester", NOW)
    m.learn([came("/.env"), came("/.env", ip="10.0.0.5")], NOW + 10, NOW)
    ok("never locked: an exception, and an address of a home network", (state(m), state(m, "10.0.0.5")) == ("watch", "watch") and not listed(m), m.read()["by"])
    before = []
    m = memory(scanner=lambda ip: before.append(listed(m)) or False)
    m.learn([came("/.env")], NOW + 10, NOW)
    ok("the name is asked for before the lock is written", before == [""] and state(m) == "good", before)

    print("   …three pages that do not exist")
    pages = [came(f"/none-{i}", t=NOW - 60 + i) for i in range(4)]
    got = [state(after(es)) for es in (pages[:3], pages[:2], [pages[0]] * 50)]
    ok("three different ones: for good; two, or one many times: not", got == ["good", "watch", "watch"], got)
    m = after(pages[:3])
    ok("…a year later and after a restart too, and on the list for the door, until Unlock", (restarted(m).learn([], NOW + 365 * M.DAY, NOW + 365 * M.DAY), state(m, now=NOW + 365 * M.DAY), listed(m))[1:] == ("good", f"{ONE} 0\n") and m.unlock(ONE, NOW) and not listed(m), m.read()["by"])
    got = [(r["state"], r["why"]) for r in (after(es).read()["by"][ONE] for es in ([*pages[:3], came("/wp-login.php")], [came("/wp-login.php", t=NOW - 90), *pages[:3]], [*pages[:3], came("/.env")]))]
    ok("…beside a page that attackers look for, after or before it: for good, and its kind stands beside the pages when it came first; .env is the stronger reason", got == [("good", ["missing"]), ("good", ["file", "missing"]), ("good", ["env"])], got)
    ok("…a file of another system counts among them", state(after([*pages[:2], came("/x.sql")])) == "good")
    for hours, want in ((13, "watch"), (1, "good")):
        m = memory()
        for i in range(3):
            t = NOW + i * hours * 3600
            m.learn([came(f"/none-{i}", t=t)], t + 10, t + 5)
        ok(f"…one every {hours} hours, over three rounds: {want}", state(m, now=t + 5) == want, m.read()["by"])

    print("   …three pages that exist, without signing in (the user, 2026-12-31): the lock must not tell which pages are real")
    real = ("/findings", "/management", "/api/findings", "/audit")
    with mock.patch.object(sys.modules[__name__], "exists", lambda p: p in (*real, *M.OPEN) or V.no_page(p) or p.startswith("/static/")):
        closed = [came(p, t=NOW - 60 + i) for i, p in enumerate(real)]
        got = [state(after(es)) for es in (closed[:3], closed[:2], [closed[0]] * 50)]
        ok("three different ones: for good; two, or one many times: not. As for pages that do not exist", got == ["good", "watch", "watch"], got)
        m = after(closed[:3])
        ok("…with its reason, on the list for the door, until Unlock", m.read()["by"][ONE]["why"] == ["closed"] and listed(m) == f"{ONE} 0\n" and m.unlock(ONE, NOW) and not listed(m), m.read()["by"])
        got = [(r["state"], r["why"]) for r in (after(es).read()["by"][ONE] for es in ([closed[0], *pages[:2]], [*closed[:2], pages[0]], [*closed[:2], came("/x.sql")]))]
        ok("…counted together with those that do not exist, and files of other systems", got == [("good", ["missing", "closed"])] * 2 + [("good", ["file", "closed"])], got)
        got = [after([came(p, **e) for p in real]).read()["by"] for e in ({"status": 200}, {"status": 401}, {"status": 304})]
        ok("…an answer that is not the way to the sign-in: no \"closed\" sign",
           not any("closed" in r["signs"] for by in got for r in by.values()), got)
        browsers = ({"word": "led", "ua": MADE.CHROME}, {"word": ""}, {"ua": OUTLOOK}, {"ua": OLD_SAFARI})
        got = [state(after([came(p, **e) for p in real])) for e in browsers]
        ok("…a browser with old tabs or bookmarks after signing out, an earlier release's line, a mail program: watched, not locked", got == ["watch"] * len(browsers), got)
    print("   …who says it is a browser: many real pages count as many that do not exist, with many refusals (the user, 2026-12-31)")
    tabs = [f"/page-{i}" for i in range(V.MISSING)]
    with mock.patch.object(sys.modules[__name__], "exists", lambda p: p in (*tabs, *M.OPEN)):
        def seen(real, refused, *more, **k):
            """The first of the tabs, the rest of as many pages made up, and refusals; all from a browser."""
            es = [came(p if i < real else f"/none-{i}", "led", MADE.CHROME) for i, p in enumerate(tabs)] + [came("/login", "led", MADE.CHROME, 403)] * refused
            m = after([*es, *more], **k)
            x = m.read()["by"][ONE]
            return x["state"], x["until"], x["spared"]
        gone = seen(0, V.REFUSED)
        got = [seen(n, V.REFUSED) for n in (1, 5, len(tabs))]
        ok("ten pages, however many of them are real: the same lock, for a time, its first step", got == [gone] * 3 and gone[:2] == ("time", NOW + M.STEPS[0]), (gone, got))
        file = came("/x.sql", "led", MADE.CHROME)
        ok("…and with one file of another system", seen(len(tabs), 0, file) == seen(0, 0, file) and seen(0, 0, file)[0] == "time", seen(len(tabs), 0, file))
        got = [seen(n, V.REFUSED - 1)[0] for n in (0, len(tabs))]
        ok("…one refusal less: watched, both", got == ["watch"] * 2, got)
        few = [came(p, "led", MADE.CHROME) for p in tabs[1:]] * 9 + [came("/login", "led", MADE.CHROME, 403)] * V.REFUSED
        ok("…nine real pages again and again: watched", state(after(few)) == "watch")
        got = seen(len(tabs), 200, file, signed=(ONE,))
        ok("…never where somebody signed in", got[0] == "watch" and got[2] == "somebody signed in from it", got)
    with mock.patch.object(sys.modules[__name__], "exists", lambda p: p in (*real, *M.OPEN) or V.no_page(p) or p.startswith("/static/")):
        closed = [came(p, t=NOW - 60 + i) for i, p in enumerate(real)]
        got = after([came(p) for p in (*M.OPEN, "/static/js/a.js", "/static/js/b.js", "/static/js/c.js")]).read()["by"]
        ok("…nor what everybody may ask for, and the pages' own files: a monitor may ask for all of them", got == {}, got)
        got = [(state(m), m.read()["by"][ONE]["spared"]) for m in (after(closed, signed=(ONE,)), after(closed, scanner=lambda ip: True))]
        ok("…nor an address somebody signed in from, or a scanner of Shadowserver", [s for s, _w in got] == ["watch"] * 2 and all(w for _s, w in got), got)
    m, t, spans = memory(), NOW, []
    for i in range(4):
        m.learn([came("/wp-login.php" if i % 2 else "/.git/config", t=t)], t + 10, t)
        until = m.read()["by"][ONE]["until"]
        spans.append(round(until - t))
        t = until + 1
    ok("1, 7 and 30 days, for these too", spans == [*M.STEPS, M.STEPS[-1]], spans)
    m.learn([came("/made-up", "led", t=t)], t + 10, t + 10)
    ok("it counts once: a page that does not exist, after the lock, does not lock again", state(m, now=t + 10) == "watch", m.read()["by"])
    phone = ["/", "/login", "/favicon.ico", "/favicon.svg", "/favicon-32x32.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/apple-touch-icon-120x120.png", "/apple-touch-icon-120x120-precomposed.png",
             "/site.webmanifest", "/manifest.json", "/browserconfig.xml", "/robots.txt", "/sitemap.xml", "/apple-app-site-association", "/.well-known/apple-app-site-association", "/.well-known/assetlinks.json",
             "/.well-known/security.txt", "/.well-known/traffic-advice", "/sw.js", "/service-worker.js", "/static/js/x.js.map", "/static/css/x.css.map"]
    got = [after([came(p, w, ua=ua) for p in phone]).read()["by"] for w in ("led", "alone", "") for ua in (NEW_SAFARI, "")]
    ok("a phone's first visit to the sign-in page: nothing counted, whatever it says of itself", got == [{}] * 6, got)
    got = after([came(p) for p in ("/login", "/.well-known/change-password", "/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200", "/favicon.ico")]).read()["by"]
    ok("…nor a password manager's", got == {}, got)
    ok("programs that look for their own mail server or calendar are no such three", state(after([came(p) for p in ("/Autodiscover/x", "/Microsoft-Server-ActiveSync", "/principals/", "/caldav/x")])) == "watch")
    ok("a monitor from elsewhere that asks /healthz all day, which sends it to the sign-in (404 before 2026-12-29): one page, never locked", [state(after([came("/healthz", status=s, t=NOW - 60 + i) for i in range(50)])) for s in (302, 404)] == ["watch"] * 2)
    ok("a tab left open over an update, signed out: its script asks for addresses that are gone, and says where from",
       state(after([came(f"/api/gone/{i}", "led", ua=MADE.CHROME, status=s) for i in range(9) for s in (302, 401, 404)])) == "watch")


def numbers():
    print("2f. the number three, on the made-up log")
    log = MADE.make(300, 7, 1)
    known = {ip for _t, ip, good, _who in log.facts["signins"] if good}
    office = {who for _t, ip, good, who in log.facts["signins"] if good and ip == MADE.OFFICE}
    where = collections.defaultdict(list)
    for e, label in zip(log.events, log.labels):
        if e.status and not MADE.exists(e.path):
            where[label, e.ip].append((e.t, e.path))

    def most(found):
        """The most different pages within a day."""
        return max(len({p for t, p in found if t0 <= t < t0 + M.PAGES_WITHIN}) for t0, _p in found)
    reach = [(label, ip, most(found)) for (label, ip), found in where.items() if label != "scanners"]
    for n in (1, 3, 5, 10):
        print(f"NOTE: {n} different pages that do not exist within a day, if Caddy's word told nobody apart: {sum(bool(w) and x >= n for w, _ip, x in reach)} attackers' addresses, "
              f"{sum(not w and ip not in known and x >= n for w, ip, x in reach)} of honest visitors without a sign-in")
    print(f"NOTE: the office of the made-up log: {len(office)} accounts signed in from its one address")
    m = memory(signed=known)
    m.exists = MADE.exists
    entries = [came(e.path, "alone" if label else "led", e.ua, e.status, e.ip, e.t) if e.status else e for e, label in zip(log.events, log.labels)]
    with mock.patch.object(M, "public", lambda ip: True), mock.patch.object(M, "LOOKUPS", 5000):
        m.learn(entries, log.now + 10, log.now)
    hit = {k for k, r in m.read()["by"].items() if m.locked(r, log.now) and {"env", "secret", "breakin", *M.PAGES} & set(r["why"])}
    honest = {M.key(e.ip) for e, label in zip(log.events, log.labels) if not label}
    ok("with the word no honest visitor is locked for a page, and attackers are", not hit & honest and len(hit) > 30, (sorted(hit & honest)[:5], len(hit)))
    ok("…the office with all its accounts neither", len(office) > 5 and M.key(MADE.OFFICE) not in hit, office)


def full_list():
    print("2g. the full list, measured")
    m = memory()
    one = after([came("/.env")]).read()["by"][ONE]
    by = {f"2001:db8:{i // 65536:x}:{i % 65536:x}::/64": {**one, "last": NOW - M.LOCKS_MOST + i, "ip": f"2001:db8:{i // 65536:x}:{i % 65536:x}::1"} for i in range(M.LOCKS_MOST)}
    m._write({"upto": 0, "by": by, "exceptions": []}, NOW)
    t = time.monotonic()
    new = m.learn([came("/.env")], NOW + 10, NOW)
    took = time.monotonic() - t
    d = m.read()
    print(f"NOTE: {M.LOCKS_MOST} locks: a round with a new one {took:.2f} s; the memory {os.path.getsize(m.path) / 1e6:.1f} MB, the list for the door {os.path.getsize(m.locks) / 1e6:.2f} MB, "
          f"what the page is sent {len(json.dumps(M.shown(d, NOW))) / 1e6:.1f} MB")
    ok("a new one is locked though the list is full; the one that was quiet longest made room, no other", new == [ONE] and set(by) - set(k for k, r in d["by"].items() if m.locked(r, NOW)) == {next(iter(by))}, new)
    ok("…within a sixth of the time between two rounds", took < M.EVERY / 6, took)


def judged(entries):
    r = after(entries).read()["by"][ONE]
    return r["state"], r["why"], r["signs"]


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
    with mock.patch.object(M, "SCANNERS_FROM", [M.ipaddress.ip_network("192.0.2.0/24")]):
        got = each_round(after(hit, scanner=lambda ip: None), 3 * M.SILENT)
    ok("…nor where Shadowserver scans from: asked until it answers", set(got) == {"watch"}, got)
    asked = []
    with mock.patch.object(M, "SCANNERS_FROM", [M.ipaddress.ip_network("192.0.2.128/25")]), mock.patch.object(M, "LOOKUPS", 3):
        after([tls(DEAD, f"192.0.2.{i}") for i in range(130, 140)] + [tls(DEAD)], scanner=lambda ip: asked.append(ip))
    ok("…and those do not take the others' places", ONE in asked and len(asked) == 3, asked)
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
        many = [(NOW - 50 + n, *e[1:]) for n, e in enumerate(many)]
        got = [(len(m.learn(many, NOW + 10, NOW + 60 * i)), bool(m.read().get("full")), m.full) for i in range(4)]
        locked = sorted(k for k in m.read()["by"] if state(m, k) == "good")
        ok("so many new locks in a round, so many in all; then each new one takes the place of the one that was quiet longest",
           got == [(2, False, False), (2, True, True), (1, True, True), (0, True, True)] and locked == ["192.0.2.102", "192.0.2.103", "192.0.2.104"], (got, locked))
        said = M.shown(m.read(), NOW + 200)
        ok("…the page says the number, how many ended early and when", (said["full"], said["early"], m.early) == (3, {"n": 2, "at": V.when(NOW + 120)}, 2), said["early"])
        ok("…the list for the door is as long", len(listed(m).splitlines()) == 3)
        m.unlock(locked[0], NOW + 300)
        m.learn([], NOW + 310, NOW + 310)
        ok("…with room again it is no longer full; what ended early stays said", not m.read().get("full") and not m.full and m.read()["early"]["n"] == 2, m.read())
    finally:
        M.LOCKS_MOST, M.LOOKUPS = was
    m = after([asked("/.env")])
    before = os.stat(m.path).st_mtime_ns, os.stat(m.path).st_ino
    m.learn([asked("/.env")], NOW + 70, NOW + 60)
    ok("a round with nothing new writes nothing", (os.stat(m.path).st_mtime_ns, os.stat(m.path).st_ino) == before)
    was, M.MOST = M.MOST, 3
    try:
        m = after([tls(DEAD, t=NOW - 200)] + [asked("/.env", ip=f"192.0.2.{i}", t=NOW - 110 + i) for i in range(100, 110)])
        ok("too many: the oldest watched go, not one that waits for its lock: until then it is one of them", sorted(m.read()["by"]) == sorted([ONE, "192.0.2.108", "192.0.2.109"]), sorted(m.read()["by"]))
        m.learn([asked("/.env", ip="192.0.2.110", t=NOW + 20)], NOW + 70, NOW + 60)
        ok("…once locked it takes no room of theirs: another one is watched, and nobody goes for it", sorted(m.read()["by"]) == sorted([ONE, "192.0.2.110", "192.0.2.108", "192.0.2.109"]) and state(m) == "good", sorted(m.read()["by"]))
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
    ok("addresses and times only: 0 for good, else the end; a /64 with the address seen of it", text.split("\n") == [f"{ONE} 0", f"{TWO} {int(NOW + M.STEPS[0])}", f"{NET6} 0 {SIX}", ""], text)
    ok("both files are the owner's alone", all(os.stat(p).st_mode & 0o777 == 0o600 for p in (m.path, m.locks)))

    os.unlink(m.locks)
    m.learn([], NOW + 20, NOW + 10)
    ok("the file is written again when it is gone, though nothing new came", os.path.exists(m.locks) and open(m.locks, encoding="ascii").read() == text)
    with open(m.locks, "w", encoding="ascii") as f:
        f.write("")
    os.utime(m.locks, (1, 1))
    m.learn([], NOW + 20, NOW + 10)
    ok("…and when it is older than the memory: its writing had failed", open(m.locks, encoding="ascii").read() == text)
    with open(m.path, encoding="utf-8") as f:
        kept = f.read()
    m.unlock(ONE, NOW + 30)
    with open(m.path, "w", encoding="utf-8") as f:
        f.write(kept)
    os.utime(m.path, (1, 1))
    m.learn([], NOW + 50, NOW + 40)
    ok("…and when the memory was put back from a backup, with its old time", open(m.locks, encoding="ascii").read() == text)
    many = after([tls(DEAD, f"192.0.2.{i}", NOW - i) for i in range(1, 6)] + [asked("/.env", ip=f"192.0.2.{i}") for i in range(50, 60)])
    was, V.ROWS_MAX = V.ROWS_MAX, 3
    try:
        got = M.shown(many.read(), NOW)
        ok("Visitors gets no more rows than it lists, the locked ones first, and how many there are", (len(got["rows"]), {r["state"] for r in got["rows"]}, got["locked"], got["addresses"]) == (3, {"good"}, 5, 15), got)
        ok("…every locked one is in the list of the locked, so each can be unlocked", len(M.locks(many.read(), NOW)["rows"]) == 5)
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
    m = after([tls(DEAD)])
    os.unlink(m.path)
    with open(m.locks, encoding="ascii") as f:
        before = f.read()
    try:
        m.learn([asked("/.env", ip=TWO)], NOW + 200, NOW + 200)
        said = False
    except M.Damaged:
        said = True
    with open(m.locks, encoding="ascii") as f:
        ok("a memory that is gone while there are locks: the same, and no lock ends", said and before and f.read() == before and not os.path.exists(m.path), before)


def by_hand(k, last, kind="env", state="good", **more):
    what = ["[301]", "[302]", "[302 301]"] if kind == "old" else []      # as many as today's rule locks for good for: with fewer it is judged again (2c)
    return {"last": last, "ip": k.split("/", 1)[0], "signs": {kind: {"n": 1, "what": what}}, "state": state, "until": NOW + 90 * M.DAY if state == "time" else 0,
            "step": 1, "why": [kind], "spared": "", "since": last - 60, **more}


def a_page():
    print("6b. one page of the locked visitors")
    kinds = [k for k, _w in M.REASONS]
    keys = [f"192.0.2.{i}" for i in range(1, 251)] + [M.key(f"2001:db8:1:{i:x}::1") for i in range(M.LOCKS_MOST - 250)]
    d = {"upto": 0, "exceptions": [], "by": {k: by_hand(k, NOW - i, kinds[i % len(kinds)], ("good", "time")[i % 2]) for i, k in enumerate(keys)}}
    d["by"]["198.51.100.1"] = {**by_hand("198.51.100.1", NOW), "state": "watch"}
    d["by"]["198.51.100.2"] = {**by_hand("198.51.100.2", NOW, state="time"), "until": NOW - 1}
    m = memory()
    m._write(d, NOW)

    def one(**k):
        return M.locks(m.read(), NOW, **k)

    def found(**k):
        return one(**k)["found"]
    took = {}
    for what, q in (("nothing", ""), ("a range", "2001:db8:1::/48"), ("a reason", "probing"), ("a part of an address", "2001:db8:1:f")):
        t = time.monotonic()
        got = one(find=q)
        took[what] = time.monotonic() - t
        size = len(json.dumps(got))
        ok(f"{len(keys)} locks, {what} searched for: at most a page of them is sent", got["found"] >= M.PAGE == len(got["rows"]) and size < 20_000, (got["found"], len(got["rows"]), size))
    print(f"NOTE: {len(keys)} locks: " + ", ".join(f"{w} searched for {s:.2f} s" for w, s in took.items()) + f"; one page is sent as {size / 1e3:.1f} kB")
    ok("…each in under two seconds", max(took.values()) < 2, took)
    all_of = one()
    ok("the newest first, how many in all, and neither who is watched nor whose time is over", (all_of["locked"], all_of["found"], [r["key"] for r in all_of["rows"]]) == (len(keys), len(keys), keys[:M.PAGE]), all_of["rows"][:2])
    ok("…the oldest first when asked", one(oldest=True)["rows"][0]["key"] == keys[-1])
    ok("a row is the address, the reason in the page's words and three times, no more", all_of["rows"][0] == {"key": keys[0], "why": M.LOCK_WORDS[kinds[0]], "since": NOW - 60, "until": 0, "last": NOW}
       and all_of["rows"][1]["until"] == NOW + 90 * M.DAY, all_of["rows"][:2])
    last = (len(keys) - 1) // M.PAGE
    ok("pages: the second goes on where the first ends, a page after the last is the last", [r["key"] for r in one(page=1)["rows"]] == keys[M.PAGE:2 * M.PAGE]
       and (one(page=10 ** 9)["page"], one(page=10 ** 9)["rows"][-1]["key"]) == (last, keys[-1]))
    for what, q, want in (("one address", "192.0.2.7", 1), ("…with spaces around it", " 192.0.2.7 ", 1), ("an address that is not locked", "198.51.100.1", 0), ("a range", "192.0.2.0/28", 15), ("…written from an address in it", "192.0.2.9/28", 15),
                          ("…of all IPv4", "0.0.0.0/0", 250), ("the first signs of an address", "192.0.2.", 250), ("an IPv6 address in a locked /64", "2001:db8:1:7::1234", 1), ("…its /64", "2001:db8:1:7::/64", 1), ("…a part of its /64", "2001:DB8:1:7::/96", 1),
                          ("an IPv6 range", "2001:db8:1:10::/60", 16), ("the first signs of an IPv6 address", "2001:db8:1:7:", 1), ("a reason, in small letters", M.LOCK_WORDS["env"].lower(), len([k for i, k in enumerate(keys) if kinds[i % len(kinds)] == "env"])),
                          ("what is nowhere", "made-up", 0), ("a pattern is only text", ".*", 0), ("markup", "<img src=x onerror=alert(1)>", 0)):
        got = one(find=q)
        ok(f"search for {what}: {want}", (got["found"], got["wrong"]) == (want, ""), (q, got["found"], got["wrong"]))
    for q in ("192.0.2.0/33", "192.0.2/24", "2001:db8::/129", "192.0.2.0/x", "192.0.2.0/"):
        got = one(find=q)
        ok(f"…a range that is none finds nothing and says so: {q}", (got["found"], got["wrong"]) == (0, M.NO_RANGE), got["wrong"])
    ok("the choices: a reason, how long, and both with a search", (found(why="env"), found(term="good"), found(term="time")) == (found(find=M.LOCK_WORDS["env"]), len(keys) // 2, len(keys) // 2)
       and found(why=kinds[0], term="good", find="192.0.2.0/24") == len([i for i in range(250) if i % len(kinds) == 0 and i % 2 == 0]))
    ok("every reason that can lock can be chosen, in the page's words, and no other", {k for k, _w in all_of["reasons"]} == set(M.WORDS) - set(M.NOT_YET) and all(w == M.LOCK_WORDS[k] for k, w in all_of["reasons"]), all_of["reasons"])
    wrote = []
    with mock.patch.object(m, "_write", side_effect=lambda *a: wrote.append(a) or M.Memory._write(m, *a)):
        t = time.monotonic()
        done = m.unlock_all([*keys[:M.PAGE], keys[0], "198.51.100.1", "203.0.113.9"], NOW)
        t = time.monotonic() - t
    left = [line.split()[0] for line in listed(m).splitlines()]
    ok("Unlock of a page: those that were locked, each once, in one write; off the list for the door at once", done == keys[:M.PAGE] and len(wrote) == 1 and set(left) == set(keys) - set(done), (len(done), len(wrote), len(left)))
    print(f"NOTE: {M.PAGE} of {len(keys)} unlocked in {t:.2f} s")
    again = restarted(m)
    again.learn([], NOW + 70, NOW + 60)
    ok("…they stay unlocked after a restart and a round", not any(again.locked(again.read()["by"][k], NOW + 60) for k in done if k in again.read()["by"]) and M.locks(again.read(), NOW + 60)["locked"] == len(keys) - M.PAGE,
       ([k for k in done if k in again.read()["by"] and again.locked(again.read()["by"][k], NOW + 60)][:3], M.locks(again.read(), NOW + 60)["locked"], len(keys) - M.PAGE))
    with mock.patch.object(m, "_write") as none:
        ok("…nothing to unlock writes nothing", m.unlock_all(done, NOW) == [] and not none.called)
    m = after([came("/.env")])
    first = m.read()["by"][ONE].get("since")
    m.learn([came("/.env", t=NOW + 90)], NOW + 130, NOW + 120)
    ok("a lock keeps since when it is, also when it goes on", (first, m.read()["by"][ONE].get("since")) == (NOW, NOW), (first, m.read()["by"][ONE]))
    m.unlock(ONE, NOW + 130)
    gone = m.read()["by"][ONE].get("since")
    m.learn([came("/.env", t=NOW + 190)], NOW + 230, NOW + 220)
    ok("…not after Unlock; a new one begins anew", (gone, m.read()["by"][ONE].get("since")) == (None, NOW + 220), m.read()["by"][ONE])
    old_one = {k: v for k, v in by_hand(ONE, NOW).items() if k != "since"}
    ok("a lock of an earlier release: since when is not said, never made up", M.locks({"by": {ONE: old_one}, "exceptions": []}, NOW)["rows"][0]["since"] == 0)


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
        r = c.open(f"/api/{'audit' if body is None or url == 'locks' else 'admin'}/visitors/{url}", method="GET" if body is None else "POST", json=body, base_url="https://localhost", headers=head)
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
        s, j, text = call(role, "locks", {})
        ok(f"{role}: the list of the locked is {'shown' if 'audit' in perms else 'refused'}", (s == 200 and [r["key"] for r in j["rows"]] == [ONE] and "door" in j) if "audit" in perms else (s in (302, 400, 401, 403) and ONE not in text), (s, text[:200]))
        if role != "admin":
            got = [call(role, "unlock", {"key": ONE})[0], call(role, "unlock", {"keys": [ONE]})[0], call(role, "exceptions", {"add": TWO})[0], call(role, "exceptions", {"remove": TWO})[0]]
            ok(f"{role}: changes nothing", all(x in (302, 400, 401, 403) for x in got) and state(m, now=now) == "good" and not m.read()["exceptions"], got)
    here = A.FEATURES["visitors"]["visitors"].exists
    ok("no name that is enough at one request is a page of this Looking Glass", not [p for p in FOR_GOOD + FOR_A_TIME if here(p)], [p for p in FOR_GOOD + FOR_A_TIME if here(p)])
    ok("what everybody may ask for is what auth.py leaves open, and the start", M.OPEN == {"/", *auth.PUBLIC_PATHS}, sorted(M.OPEN ^ {"/", *auth.PUBLIC_PATHS}))
    kept = ("/", "/login", "/admin", "/audit", "/activity", "/api/audit/visitors/requests", "/network-communications", "/static/js/of-an-earlier-release.js")
    ok("moved pages, old bookmarks and an address that is asked in another way now: all there, so never counted", all(map(here, kept)), [p for p in kept if not here(p)])
    keyed = []
    for name in sorted(n for n in os.listdir(PLAT) if n.endswith(".py")):
        with open(os.path.join(PLAT, name), encoding="utf-8") as f:
            text = f.read()
        keyed += [(name, w) for w in re.findall(r"request\.authorization|request\.headers(?:\.get\(|\[)\"(?:Authorization|X-[\w-]*(?:Key|Token|Automation))\"", text) if "CSRF" not in w and "Automation" not in w]
    ok("no program from elsewhere gets in with a key (the automation key is for this computer): when one does, who used it well must count as signed in here", not keyed, keyed)
    with open(os.path.join(PLAT, "templates", "_locked_visitors.html"), encoding="utf-8") as f:
        ok("the page says that a lock can be lifted from another address", "An administrator can lift a lock here from any other address" in f.read())
    with mock.patch.object(A.AUTH["sessions"], "list", lambda: [{"ip": TWO}]):
        ok("who holds a session counts as signed in, though the sign-in was elsewhere", TWO in m.signed_in(now) and ONE not in m.signed_in(now))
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
    a_press(m, call, logged, now)
    seen = A.FEATURES["visitors"]["visitors"]
    seen.read = lambda: {"state": "ok", "by": {TWO: [tls(DEAD, TWO, now + 500)]}, "t": now + 600}
    logged.clear()
    A.FEATURES["visitor_memory"]["round"]()
    A.FEATURES["visitor_memory"]["round"]()
    ok("a round locks by the log's reading and says so once, as a number", state(m, TWO, now) == "good" and [(e, k["detail"]) for e, k in logged] == [("visitor_locked", "1 by rule")], logged)
    seen.read = lambda: {"state": "ok", "by": {SIX: [tls(DEAD, SIX, now + 700)]}, "t": now + 800}
    A.FEATURES["visitor_memory"]["round"]()
    ok("…the next lock within the hour waits for the hour's entry", state(m, NET6, now) == "good" and len(logged) == 1, logged)
    three = "192.0.2.13"
    for lock in (False, True):
        os.environ["ABUSE_LOCK"] = str(int(lock))
        gate = A.app.extensions["abuse_gate"] = G.Gate(None, {"per_second": 1, "burst": 1, "lock_over": 2})
        for minute in range(3):
            for _ in range(3):
                gate.counter.ask(three, 6000 + 60 * minute)
        seen.read = lambda: {"state": "none"}
        A.FEATURES["visitor_memory"]["round"]()
        ok(f"ABUSE_LOCK={int(lock)}: who went on after being slowed down is " + ("locked for an hour, also without Caddy's log" if lock else "only counted by the gate"),
           len(gate.counter.floods) == 1 and state(m, three, time.time()) == ("time" if lock else None) and (not lock or 3500 < m.read()["by"][three]["until"] - time.time() <= 3600), m.read()["by"].get(three))
    del os.environ["ABUSE_LOCK"]
    d = m.read()
    d["by"][three] = {"last": time.time(), "ip": three, "signs": {"old": {"n": 3, "what": ["[302 301]", "[301]", "[]"]}}, "state": "good", "until": 0, "step": 0, "why": ["old"], "spared": ""}
    with open(m.path, "w", encoding="utf-8") as f:
        json.dump(d, f)
    logged.clear()
    for _ in range(2):
        A.FEATURES["visitor_memory"]["round"]()
    ok("old browsers judged again: one entry, numbers and no address", [k["detail"] for e, k in logged if e == "visitor_judged_again"] == ["1 locked for good as an old browser, judged again: 1 still locked, for a time"]
       and "192.0.2" not in json.dumps([k for _e, k in logged]), logged)
    with open(m.path, "w", encoding="utf-8") as f:
        f.write("[]")
    s, j, _t = call("admin", "memory")
    ok("a damaged file: said on the page, never an empty list", s == 500 and "damaged" in j.get("error", ""), (s, j))
    with open(m.path, "w", encoding="utf-8") as f:
        f.write('{"by": ')
    got = [call("admin", *x)[:2] for x in (("memory",), ("unlock", {"key": ONE}), ("exceptions", {"add": TWO}), ("exceptions", {"remove": TWO}))]
    ok("…the same words for Unlock, Add and Remove, and the file stays as it is", all(s == 500 and "damaged" in j.get("error", "") for s, j in got) and open(m.path, encoding="utf-8").read() == '{"by": ', got)


def a_press(m, call, logged, now):
    """7b, with the made-up list in place of the memory, which is put back at the end."""
    with open(m.path, encoding="utf-8") as f:
        kept = f.read()
    keys = [M.key(f"2001:db8:7:{i:x}::1") for i in range(M.PAGE + 1)]
    m._write({"upto": 0, "exceptions": [], "by": {k: by_hand(k, now - i, "<b>made-up</b>" if i == 0 else "env") for i, k in enumerate([*keys, ONE])}}, now)
    s, j, _t = call("auditor", "locks", {"find": "2001:db8:7::/48", "why": "", "term": "good", "order": "oldest", "page": 1})
    ok("the list's question: search, choice, order and page are the server's work", s == 200 and (j["locked"], j["found"], j["page"], [r["key"] for r in j["rows"]]) == (len(keys) + 1, len(keys), 1, [keys[0]]), (s, j))
    ok("…a reason that is markup goes out as the text it is, in JSON", j["rows"][0]["why"] == "<b>made-up</b>", j["rows"])
    ok("…without the form's token: refused", call("auditor", "locks", {}, token=False)[0] in (400, 403))
    bad = ({"page": -1}, {"page": "1"}, {"page": True}, {"page": 1.5}, {"find": 7}, {"find": ["x"]}, {"find": "x" * (M.FIND_MOST + 1)}, {"why": "made-up"}, {"why": "nottls"}, {"term": "watch"}, {"order": "random"})
    got = [call("auditor", "locks", b)[0] for b in bad]
    ok("…what it cannot be asked: 400, no error of the server", got == [400] * len(bad), list(zip(bad, got)))
    ok("…hostile words are searched for as text", all(call("auditor", "locks", {"find": w})[0] == 200 for w in ("<script>", "((((", "' or 1=1", "../../etc", "\u202e", "fe80::1%eth0", "::ffff:192.0.2.1")))
    logged.clear()
    for what, b in (("more than a page", {"keys": keys}), ("none", {"keys": []}), ("no list", {"keys": keys[0]}), ("no text", {"keys": [7]}), ("no address", {"keys": [ONE, "made-up"]}), ("a range", {"keys": ["192.0.2.0/24"]}), ("an IPv6 address, not its /64", {"keys": [SIX]}),
                    ("another range of IPv6", {"keys": ["2001:db8:7::/48"]}), ("nothing at all", {})):
        ok(f"Unlock of {what}: 400, and nothing is unlocked", call("admin", "unlock", b)[0] == 400 and M.locks(m.read(), now)["locked"] == len(keys) + 1)
    ok("…without the form's token: refused", call("admin", "unlock", {"keys": keys[:2]}, token=False)[0] in (400, 403) and M.locks(m.read(), now)["locked"] == len(keys) + 1)
    ok("…none of it was written to the audit log", not logged, logged)
    m.unlock(keys[2], now)                                       # a second administrator, in between
    s, j, _t = call("admin", "unlock", {"keys": [*keys[:M.PAGE - 1], keys[0]]})
    want = [k for i, k in enumerate(keys[:M.PAGE - 1]) if i != 2]
    ok("a page unlocked: exactly those sent, each once; one that somebody unlocked meanwhile is said, and stops nothing", s == 200 and j == {"ok": True, "unlocked": want, "gone": [keys[2]]}, (s, j))
    ok("…the others stay locked", [r["key"] for r in M.locks(m.read(), now)["rows"]] == [*keys[M.PAGE - 1:], ONE])
    ok("…one audit entry for each address, none with an address in it", [e for e, _k in logged] == ["visitor_unlocked"] * len(want) and len({k["detail"] for _e, k in logged}) == len(want)
       and not re.search(r"2001:db8|\d+\.\d+\.\d+\.\d+", json.dumps([k for _e, k in logged])), logged[:3])
    s, j, _t = call("admin", "unlock", {"keys": want[:3]})
    ok("…the same press again: 404 in words, nothing written to the audit log", s == 404 and "None of these" in j.get("error", "") and len(logged) == len(want), (s, j))
    logged.clear()
    with open(m.path, "w", encoding="utf-8") as f:
        f.write(kept)


STUB = r"""
const made = {}; let unread = "";
const mk = (tag) => ({ tag, children: [], textContent: "", value: "", hidden: false, disabled: false, press: null, body: null,
  append(...x) { this.children.push(...x); }, replaceChildren(...x) { this.children = x; }, setAttribute() {}, contains: () => false, matches: () => false,
  querySelector() { return this.body ||= mk("tbody"); }, get tBodies() { return [this.querySelector()]; }, addEventListener(_kind, f) { this.press = f; } });
const at = (id) => made[id] ||= mk("div");
globalThis.window = globalThis;
globalThis.document = { hidden: false, getElementById: at, createElement: mk, querySelector: () => ({ content: "made-up-token" }) };
window.lgWhole = (e) => e; window.lgBreak = (e) => e; window.LGLoader = { errorText: (e) => e.message };
globalThis.fetch = async (url) => {
  if (unread && url.endsWith("/memory")) return { ok: false, status: 500, json: async () => ({ error: unread }) };
  return { ok: true, status: 200, json: async () => (url.endsWith("/visitors") ? LIST : ANSWER) };
};
"""
# the page of _locked_visitors.html, its question answered from DATA: pages holds the rows of each page
LOCKS_PAGE = r"""
const DATA = JSON.parse(process.argv[1]), gone = new Set(DATA.gone), made = document.getElementById, at = (id) => made(id), sent = [], asked = [], opened = [], slow = [];
let answer = DATA.answer, refuse = "", deaf = "", yes = true, taken = [];
document.getElementById = (id) => (gone.has(id) ? null : made(id));
document.querySelector = (s) => (s.startsWith("meta") ? { content: "made-up-token" } : document.body.querySelector(s));
N.prototype.getClientRects = () => [1]; window.getSelection = () => ""; window.lgWhole = (e) => e; window.lgBreak = (e) => e; window.LGLoader.errorText = (e) => e.message;
window.LGMotion = { keep: (draw) => draw() }; window.LGActivity = { openHost: (ip) => opened.push(ip) };
window.LGConfirmList = { ask: async (q) => { asked.push(q); return yes; } };
const tag = (t, ...inside) => { const n = new N(t); n.append(...inside); return n; };
at("visLockTable").append(tag("thead", tag("tr", ...Array.from({ length: DATA.columns }, () => tag("th")))), tag("tbody")); at("excTable").append(tag("tbody"));
at("lkSeen").append(tag("button")); at("lkWhy").append(tag("option", "Every reason"));
for (const where of ["top", "end"]) { const line = tag("div"); line.dataset.pager = where; at("visLocks").append(line); }
window.fetch = async (url, o) => {
  const b = JSON.parse(o.body); sent.push([url.split("/visitors/")[1], b, o.headers["X-CSRF-Token"]]);
  const now = answer; if (slow.length) await slow.shift();
  const no = refuse || (url.endsWith("/locks") ? deaf : ""); if (no) return { ok: false, status: 400, json: async () => ({ error: no }) };
  if (!url.endsWith("/locks")) return { ok: true, status: 200, json: async () => ({ ok: true, unlocked: (b.keys || []).filter((k) => !taken.includes(k)), gone: (b.keys || []).filter((k) => taken.includes(k)) }) };
  return { ok: true, status: 200, json: async () => ({ ...now, page: b.page, rows: now.pages[b.page] || [] }) };
};
const soon = (ms = 5) => new Promise((r) => setTimeout(r, ms)), rows = () => at("visLockTable").querySelector("tbody").children, words = () => rows().map((tr) => tr.children.map((td) => td.textContent));
const line = (n) => at("visLocks").querySelectorAll("[data-pager]")[n], range = () => line(0).querySelector(".avl-range").textContent, press = async (b) => { b.click(); await soon(); };
const boxes = () => at("visLockTable").querySelectorAll(".avl-tick input"), tick = (b, on = true) => { b.checked = on; b.fire("change"); };
const bar = () => (at("lkBar").hidden ? "hidden" : `${at("lkCount").textContent}, ${at("lkGo").textContent}`), toast = () => document.body.querySelector(".lgp-say")?.textContent || "", last = () => sent.at(-1);
"""
LOCKS_DRIVE = r"""
(async () => {
  const out = {}, exc = (n) => at("excTable").querySelector("tbody").children[n].children.at(-1).children[0], one = (n) => rows()[n].children.at(-1).children[0];
  await window.LGVisitorLocks.load();
  out.first = [last(), words(), range(), at("visDoor").textContent, at("lkFull").textContent]; out.reasons = at("lkWhy").children.map((o) => [o.value, o.textContent]);
  out.exceptions = at("excTable").querySelector("tbody").children.map((tr) => tr.children.slice(0, 3).map((td) => td.textContent));
  out.ends = [line(0).querySelector("[data-back]").disabled, line(0).querySelector("[data-next]").disabled]; out.markup = at("visLockTable").querySelectorAll("img, b").length;
  rows()[0].fire("click"); out.opened = [...opened];
  tick(boxes()[0]); out.ticked = [bar(), at("lkAll").indeterminate, at("lkAll").checked]; tick(boxes()[1]); out.both = [bar(), at("lkAll").checked];
  tick(at("lkNone"), false); out.none = [bar(), boxes().map((b) => b.checked)];
  tick(at("lkAll")); out.all = bar(); let had = sent.length; await press(at("lkGo")); out.unlockAll = [sent.slice(had), asked.at(-1), toast(), bar()];
  taken = [DATA.keys[0]]; tick(at("lkAll")); await press(at("lkGo")); out.meanwhile = toast(); taken = [];
  had = sent.length; await press(one(0)); out.unlockOne = [sent.slice(had), asked.at(-1).title, toast()];
  tick(boxes()[0]); await press(line(0).querySelector("[data-next]")); out.next = [last(), bar(), words().length, range()];
  await press(line(1).querySelector("[data-back]"));
  tick(boxes()[0]); at("lkFind").value = "x"; at("lkFind").fire("input"); out.typed = [bar(), sent.length]; at("lkFind").fire("input"); await soon(300); out.search = [last(), sent.length - out.typed[1]];
  tick(boxes()[0]); at("lkWhy").value = "env"; at("lkWhy").fire("change"); out.why = bar(); await soon(); at("lkTerm").value = "good"; at("lkTerm").fire("change"); await soon();
  tick(boxes()[0]); at("lkSeen").querySelector("button").click(); out.order = bar(); await soon(); out.filters = [last(), at("lkSeen").getAttribute("aria-sort"), at("lkOrder").value];
  yes = false; had = sent.length; const before = asked.length; at("newException").value = "192.0.2.0/24";
  await press(one(0)); await press(exc(0)); await press(at("addException")); out.no = [sent.length - had, at("newException").value, asked.slice(before).map((q) => [q.yes, Boolean(q.danger), q.change.name, q.change.from, q.change.to])]; yes = true;
  had = sent.length; await press(exc(0)); at("newException").value = " 192.0.2.0/24 "; at("newExceptionNote").value = "a partner"; await press(at("addException"));
  out.changes = [sent.slice(had).filter((x) => x[0] !== "locks"), at("newException").value, at("visLockNote").textContent]; at("newException").value = " "; await press(at("addException")); out.empty = sent.slice(had).length;
  refuse = "made-up refusal"; at("newException").value = "x"; await press(at("addException")); out.refused = [at("visLockNote").textContent, at("newException").value, at("addException").disabled];
  tick(boxes()[0]); await press(at("lkGo")); out.refusedUnlock = [toast(), bar()]; await window.LGVisitorLocks.load(); out.unread = [at("lkNote").textContent, words().length]; refuse = "";
  await window.LGVisitorLocks.load(); deaf = "made-up silence"; await press(at("lkGo")); out.deafUnlock = [toast(), at("lkNote").textContent, bar(), words().length];      // done, but the list does not come again
  at("newException").value = "192.0.2.0/24"; await press(at("addException")); out.deafChange = [at("visLockNote").textContent, at("newException").value]; deaf = ""; await window.LGVisitorLocks.load(); out.heard = [at("lkNote").textContent, at("visLockNote").textContent];
  let go; slow.push(new Promise((r) => { go = r; })); const late = window.LGVisitorLocks.load(); answer = { ...answer, pages: [[DATA.answer.pages[1][0]]], found: 1 }; await window.LGVisitorLocks.load(); go(); await late; out.late = words().map((r) => r[1]);
  answer = { ...answer, pages: [], found: 0, wrong: "made-up: no range" }; await window.LGVisitorLocks.load(); out.nothing = [words(), range()]; await press(rows()[0].querySelector("button")); out.showAll = last();
  answer = { ...answer, locked: 0, wrong: "" }; await window.LGVisitorLocks.load(); out.nobody = [words(), at("lkTools").hidden, line(0).hidden];
  console.log(JSON.stringify(out)); process.exit(0);
})();
"""
LOCKS_AUDITOR = r"""
(async () => {
  await window.LGVisitorLocks.load(); const box = at("visLocks"), table = at("visLockTable");
  console.log(JSON.stringify({ words: words(), inputs: [...table.querySelectorAll("input"), ...box.querySelectorAll("input")].length, buttons: table.querySelectorAll("tbody button").map((b) => b.textContent), ways: box.querySelectorAll("button").map((b) => b.textContent), errors: ERRS }));
  process.exit(0);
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
    ok("Visitors sends no change: its script's one POST is the question about an address", re.findall(r'ask\("([^"]+)", \{', script("visitors-audit.js")) == ["/api/audit/visitors/requests"]
       and script("visitors-audit.js").count("POST") == 1 and "/api/admin/" not in script("visitors-audit.js"))
    kit = script("activity-profile-kit.js").replace("await fetch(", "await window.fetch(")
    if not PH.NODE:
        PH.no_node(ok, "node is there to run the page")
        NOT_HERE.append("the list of locked visitors")
        return
    row = {"key": ONE, "state": "good", "until": "", "why": ["made-up reason (1)"], "spared": "", "last": "made-up time"}
    answer = {"door": {"out": 2, "at": "made-up look", "said": "made-up words", "newer": True}, "rows": [row, {**row, "key": NET6, "state": "time", "until": "made-up end"}, {**row, "key": TWO, "state": "watch"}], "addresses": 3, "locked": 2, "full": 0,
              "exceptions": [{"net": TWO + "/32", "note": "our test", "at": "made-up day"}]}
    listed = {"state": "ok", "addresses": 1, "with_signs": 0, "requests": 1, "unsaid": 0, "from": "", "read": "", "older": False, "passed_over": 0, "cut": False,
              "rows": [{"ip": ONE, "signs": [], "requests": 1, "refused": 0, "others": 0, "missing": 0, "unsaid": 0, "signed_in": False, "first": "", "last": ""}]}

    r = subprocess.run([PH.NODE, "-e", STUB + f"const ANSWER = {json.dumps(answer)}, LIST = {json.dumps(listed)};\n" + script("visitors-audit.js") + DRIVE_AUDIT], capture_output=True, text=True, timeout=30)
    try:
        seen = json.loads(r.stdout)
    except ValueError:
        seen = {}
        ok("visitors-audit.js runs", False, r.stdout + r.stderr)
    good, bad = seen.get("good", {}), seen.get("bad", {})
    ok("Visitors lists everybody remembered, with the state, and the exceptions", [x[:2] for x in good.get("memory", [])] == [[ONE, "locked for good"], [NET6, "locked until made-up end"], [TWO, "watched"]]
       and good.get("exceptions") == [[TWO + "/32", "our test", "made-up day"]], good)
    ok("a memory that cannot be read is said in its own place; the list and its figures stay", (bad.get("said"), bad.get("hidden"), bad.get("memory"), bad.get("exceptions")) == ("made-up damage", False, [], [])
       and (bad.get("list"), bad.get("figures")) == (1, good.get("figures")) and bad.get("figures"), bad)
    evil, token = "<img src=x onerror=alert(1)><b>x</b>", "made-up-token"
    lock = {"key": ONE, "why": evil, "since": NOW, "until": 0, "last": NOW + 60}
    data = {"gone": [], "columns": 7, "keys": [ONE, NET6], "answer": {"door": answer["door"], "exceptions": answer["exceptions"], "locked": 1234, "found": 52, "each": M.PAGE, "wrong": "", "reasons": [["env", "made-up words"]], "full": 20000,
            "early": {"n": 3, "at": "made-up time"}, "pages": [[lock, {**lock, "key": NET6, "since": 0, "until": NOW + 3600, "why": "made-up reason"}], [{**lock, "key": TWO}]]}}

    def locks(drive=LOCKS_DRIVE, js="", **more):
        got, raw = PH.run(LOCKS_PAGE + kit + (js or script("admin-visitors.js")) + drive, {**data, **more})
        if not isinstance(got, dict):
            ok("admin-visitors.js runs", False, raw[-1500:])
        return got
    got, aud = locks(), locks(LOCKS_AUDITOR, gone=["lkBar", "lkAll", "lkNone", "lkGo", "excTable", "addException"], columns=5)
    if not got or not aud:
        return
    asks = {"find": "", "why": "", "term": "", "order": "", "page": 0}
    first = got["first"]
    ok("Locked visitors asks for the first page, in the body and with the form's token, and shows what it is sent", first[0] == ["locks", asks, token]
       and first[1] == [["", ONE, evil, "2027-01-15 08:00", "for good", "2027-01-15 08:01", "Unlock"], ["", NET6, "made-up reason", "–", "2027-01-15 09:00", "2027-01-15 08:01", "Unlock"]], first)
    ok("…a hostile reason stands there as text", got["markup"] == 0)
    ok("…which of how many, the page before the first is not to be had, the next is", (first[2], got["ends"]) == ("1 to 2 of 52", [True, False]), (first[2], got["ends"]))
    ok("…the reasons to choose from", got["reasons"] == [["", "Every reason"], ["env", "made-up words"]], got["reasons"])
    ok("…whether the door is on, what it says, and that this release has a newer one", all(w in str(first[3]) for w in ("is on: 2 shut out", "made-up look", "made-up words", "newer door")), first[3])
    ok("…that the list is full, and what made room", all(w in str(first[4]) for w in ("full (20,000)", "3 locks ended early", "made-up time")), first[4])
    for door, want in (({"late": True, "at": "made-up look"}, "has not looked since made-up look"), ({}, "The door is not on.")):
        ok(f"…or: {want}", want in str(locks(answer={**data["answer"], "door": door})["first"][3]))
    ok("…and the exceptions", got["exceptions"] == [[TWO + "/32", "our test", "made-up day"]], got["exceptions"])
    ok("a press on a row opens the host", got["opened"] == [ONE], got["opened"])
    ok("a tick shows the bar with its count; both ticked is the whole page; the bar's own box clears it", (got["ticked"], got["both"], got["none"]) == (["1 chosen, Unlock 1 address", True, False], ["2 chosen, Unlock 2 addresses", True], ["hidden", [False, False]]),
       (got["ticked"], got["both"], got["none"]))
    sent, asked_, said, left = got["unlockAll"]
    ok("the whole page: asked once, sent as one press, the list read again, the bar gone", got["all"] == "2 chosen, Unlock 2 addresses" and sent == [["unlock", {"keys": [ONE, NET6]}, token], ["locks", asks, token]] and left == "hidden"
       and (asked_["title"], asked_["change"], asked_["text"]) == ("Unlock 2 addresses?", {"name": "2 addresses", "from": "Locked", "to": "Unlocked"}, f"{ONE}, {NET6}.") and "Each one is written to the audit log" in asked_["points"][-1], got["unlockAll"])
    ok("…what was done is said, and who was not locked any more", said.startswith("Unlocked: 2 addresses.") and got["meanwhile"].startswith(f"Unlocked: {NET6}. Not locked any more before that: {ONE}."), (said, got["meanwhile"]))
    ok("one Unlock sends that address alone", got["unlockOne"][0][0] == ["unlock", {"keys": [ONE]}, token] and got["unlockOne"][1] == "Unlock this visitor?" and ONE in got["unlockOne"][2], got["unlockOne"])
    ok("another page is asked for and forgets the chosen", got["next"] == [["locks", {**asks, "page": 1}, token], "hidden", 1, "51 to 51 of 52"], got["next"])
    ok("…so does a search, at once, asked for when the typing stops, once", got["typed"][0] == "hidden" and got["search"] == [["locks", {**asks, "find": "x"}, token], 1], (got["typed"], got["search"]))
    ok("…and a choice and the order", (got["why"], got["order"], got["filters"]) == ("hidden", "hidden", [["locks", {**asks, "find": "x", "why": "env", "term": "good", "order": "oldest"}, token], "ascending", "oldest"]), got["filters"])
    ok("each asks first and names what it changes, red where a host may scan from then on; No sends nothing", got["no"] == [0, "192.0.2.0/24", [["Unlock", False, ONE, "Locked", "Unlocked"],
       ["Remove", False, TWO + "/32", "Exception", "No exception"], ["Add exception", True, "192.0.2.0/24", "No exception", "Exception"]]], got["no"])
    ok("Remove and Add send what was pressed; what was done is said, the field is empty again, and an empty one sends nothing", got["changes"] == [[["exceptions", {"remove": TWO + "/32"}, token], ["exceptions", {"add": "192.0.2.0/24", "note": "a partner"}, token]], "",
       "Added: 192.0.2.0/24 may scan."] and got["empty"] == 4, (got["changes"], got["empty"]))
    ok("a refusal is said, what was typed stays, the button works again", got["refused"] == ["made-up refusal", "x", False], got["refused"])
    ok("…a refused Unlock keeps the choice; a list that cannot be read keeps the rows", got["refusedUnlock"] == ["made-up refusal", "1 chosen, Unlock 1 address"] and got["unread"] == ["Could not load the locked visitors: made-up refusal", 2], (got["refusedUnlock"], got["unread"]))
    kept = "The list could not be read again and still shows what was before. Press Refresh. made-up silence"
    ok("an Unlock is done, but the list does not come again: both are said, the old rows stay, the bar goes", got["deafUnlock"][0].startswith(f"Unlocked: {ONE}.") and got["deafUnlock"][1:] == [f"Unlocked. {kept}", "hidden", 2], got["deafUnlock"])
    ok("…so after an exception, in its own place; both words go when the list comes again", got["deafChange"] == [f"Added: 192.0.2.0/24 may scan. {kept}", ""] and got["heard"] == ["", ""], (got["deafChange"], got["heard"]))
    said_so = "if (why) note(id, "
    mute = locks(js=script("admin-visitors.js").replace(said_so, "if (!why) note(id, ")) or {}
    ok("…planted: a page that keeps silent about it is found", said_so in script("admin-visitors.js") and mute.get("deafUnlock", [0, 0])[1] == "" and mute.get("deafChange", [0])[0] == "Added: 192.0.2.0/24 may scan.", mute.get("deafUnlock"))
    ok("an answer that comes late never stands over a newer one", got["late"] == [TWO], got["late"])
    ok("nothing found: said, with the server's words, and one press shows all", got["nothing"] == [[["made-up: no range Show all"]], "Nothing found"] and got["showAll"] == ["locks", asks | {"order": "oldest"}, token], (got["nothing"], got["showAll"]))
    ok("nobody locked: said, and nothing to search", got["nobody"] == [[["No visitor is locked."]], True, True], got["nobody"])
    ok("an auditor's page: the same rows, no tick box, nothing to press but the host and the pages", aud["words"] == [r[1:6] for r in first[1]] and (aud["inputs"], aud["buttons"], aud["ways"], aud["errors"]) == (0, [ONE, NET6], ["Previous", "Next"] * 2, []), aud)


try:
    rules()
    not_yet()
    judged_again()
    floods()
    one_is_enough()
    numbers()
    full_list()
    spared()
    rounds()
    changes()
    a_page()
    routes()
    pages()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
