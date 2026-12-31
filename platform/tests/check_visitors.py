#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, Access locks -> Visitors (visitors.py): Caddy's log read as what it is, strangers' text in a folder of the account that
faces the internet.
1 which files: Caddy's own names only, plain files; a link, a second name of another file and another name are not read
2 which lines: a request and a failed TLS start; anything else is counted and passed over, and stops nothing; 2b why a connection ended before a request: each
  reason has its class and plain words, matched as a whole, and none keeps a pattern busy
3 texts: cut, every character but plain ASCII as its number
4 the signs, each at its number and not one below; a page left open by somebody who signed in is none
5 the newest part only, one reading for everybody within a minute; 5c the times that could not be read, never an hour in which nobody came
6 why there is nothing to show, in words: no Caddy, no log yet, not ours to read, empty
7 the two routes by role, in demo mode, and the audit entries: counts and a reference, never an address; one address is asked for in the
  body of a POST with the form's token, and the old web address with it answers "not allowed" without repeating it
8 the page (static/js/visitors-audit.js, under node with a stand-in page): two addresses pressed one after the other show
  the requests of the second alone, whichever answer comes first; no script of the Audit portal or of LG Activity puts an address or
  the text of a search into a web address. A maintainer's part: without node 77 when the rest passed, red with LG_SUITE=all
In-process, on a temporary copy of the platform with made-up accounts and a made-up log: no server, no database.
Run: .venv/bin/python -B tests/check_visitors.py"""
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
import page_harness as PH  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-visitors")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import audit_portal  # noqa: E402
import auth  # noqa: E402
import visitors as V  # noqa: E402

checks, fails, NOT_HERE = 0, [], []
NOW = time.time()
FRONT, ONE, TWO, SIX = "198.51.100.7", "192.0.2.10", "192.0.2.11", "2001:db8::9"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def asked(ip=ONE, uri="/login", status=200, t=NOW, method="GET", **over):
    return json.dumps({"level": "info", "ts": t, "logger": "http.log.access.log0", "msg": "handled request",
                       "request": {"remote_ip": ip, "remote_port": "5", "method": method, "host": "lg.example", "uri": uri}, "status": status, **over}).encode()


def unsaid(ip=ONE, why="EOF", t=NOW):
    at = f"[{ip}]" if ":" in ip else ip
    return json.dumps({"level": "debug", "ts": t, "logger": "http.stdlib", "msg": f"http: TLS handshake error from {at}:4711: {why}"}).encode()


tmp = tempfile.mkdtemp(prefix="lg-visitors-")


def folder(*files):
    d = tempfile.mkdtemp(prefix="log-", dir=tmp)
    for name, rows in files:
        with open(os.path.join(d, name), "wb") as f:
            f.write(b"".join(r + b"\n" for r in rows))
    return d


def reader(d, exists=lambda p: p in ("/login", "/"), conf="/nonexistent"):
    return V.Visitors(exists, folder=d, conf=conf)


def row(d, ip=ONE, known=()):
    return next((r for r in reader(d).view(lambda _t: set(known)).get("rows", ()) if r["ip"] == ip), {})


def gaps():
    print("5c. the times that could not be read")

    def unread(*files, **at):
        d = folder(*files)
        for name, t in at.items():
            os.utime(os.path.join(d, name.replace("_", "-") + ".log"), (t, t))
        got = reader(d).read()
        return [(round(a - T), round(b - T)) for a, b in got["unread"]], got["unread_more"]

    def aside(t, log="requests"):
        return log + time.strftime("-%Y-%m-%dT%H-%M-%S.000.log", time.gmtime(t))
    T = int(NOW) - 90000
    hour = [asked(t=T + i) for i in range(5)]
    late = [asked(t=T + 80000 + i) for i in range(5)]
    ok("hours in which nobody came: none", unread(("requests.log", hour + late)) == ([], 0), unread(("requests.log", hour + late)))
    ok("…also across a file that was full: the next begins with the line that did not fit", unread((aside(T + 80000), hour), ("requests.log", late)) == ([], 0), unread((aside(T + 80000), hour), ("requests.log", late)))
    ok("a file is missing between two: from the one's end to the other's beginning", unread((aside(T + 10), hour), ("requests.log", late)) == ([(10, 80000)], 0), unread((aside(T + 10), hour), ("requests.log", late)))
    ok("…each log for itself: the other one's file does not fill it", unread((aside(T + 10), hour), ("requests.log", late), ("tls-refused.log", [unsaid(t=T + 40000)])) == ([(10, 80000)], 0))
    got = reader(folder((aside(T + 10), hour))).read()
    ok("the running file is missing: until now", len(got["unread"]) == 1 and got["unread"][0][0] == T + 10 and abs(got["unread"][0][1] - time.time()) < 60, got["unread"])
    ok("…emptied by hand: until then", unread((aside(T + 10), hour), ("requests.log", []), requests=T + 7000) == ([(10, 7000)], 0), unread((aside(T + 10), hour), ("requests.log", []), requests=T + 7000))
    long = asked(t=T + 3000, uri="/" + "a" * V.LINE_MAX)
    ok("a line over the size cap: its own moment, not the quiet hours around it", unread(("requests.log", [*hour, long, *late])) == ([(3000, 3000)], 0), unread(("requests.log", [*hour, long, *late])))
    ok("…a line cut in its middle: the same", unread(("requests.log", [*hour, asked(t=T + 3000)[:90], *late])) == ([(3000, 3000)], 0), unread(("requests.log", [*hour, asked(t=T + 3000)[:90], *late])))
    ok("…a line without its time: from the line before it to the one after", unread(("requests.log", [*hour, b"\0" * 50, b"cut", *late])) == ([(4, 80000)], 0), unread(("requests.log", [*hour, b"\0" * 50, b"cut", *late])))
    other = json.dumps({"level": "debug", "ts": T + 3000, "logger": "http.stdlib", "msg": "http: something else"}).encode()
    ok("a whole line of Caddy's about something else: none", unread(("tls-refused.log", [other]), ("requests.log", hour)) == ([], 0), unread(("tls-refused.log", [other]), ("requests.log", hour)))
    n = V.UNREAD_MAX + 7
    many = [asked(t=T + i * 1000, uri="/" + "a" * V.LINE_MAX) for i in range(n)]
    ok(f"at most {V.UNREAD_MAX} and how many more; those within a minute are one", (lambda x: (len(x[0]), x[1]))(unread(("requests.log", many))) == (V.UNREAD_MAX, 7)
       and unread(("requests.log", [asked(t=T + i, uri="/" + "a" * V.LINE_MAX) for i in range(50)])) == ([(0, 49)], 0))
    got = unread(("requests.log", [asked(t=T - 90000), b"cut", asked(t=T - 5000)]), ("tls-refused.log", many))
    ok("…the longest stay", got[0][0] == (-90000, -5000) and got[1] == 8, got)
    d = folder((aside(T + 80000), hour), ("requests.log", late))
    os.utime(os.path.join(d, aside(T + 80000)), (T + 5, T + 5))
    _, older, left = V.lines(d, most=len(late[0]) * 3)
    ok("more than is read at once: from the first line there is to the first one read; a file left out whole, to its end", older is True
       and V.joined(left) == ([(T, T + 80003)], 0), (older, [(a - T, b - T) for a, b in left]))


def longest():
    """5b: the most that is read, all of it reasons as long as a line may be."""
    whys = ("tls: no cipher suite supported by both client and server; client offered: [" + " ".join(f"{4096 + i:x}" for i in range(3200)) + "]",
            "tls: client requested unsupported application protocols ([" + " ".join(f'"made-up-{i}"' for i in range(900)) + "])", "made up " * 2000)
    rows = [unsaid(why=w) for w in whys]
    ok("the made-up lines are nearly as long as a line may be", all(V.LINE_MAX * .8 < len(r) <= V.LINE_MAX for r in rows), [len(r) for r in rows])
    r = reader(folder(("tls-refused.log", rows * (V.READ_MAX // sum(len(x) + 1 for x in rows) + 1))))
    t0 = time.monotonic()
    n = len(r.read()["by"][ONE])
    took = time.monotonic() - t0
    ok(f"{V.READ_MAX >> 20} MB of the longest reasons are read within 10 seconds", n > 1000 and took < 10, (n, took))
    print(f"       {n} lines in {took:.2f} s")
    r.got = r.at = None
    tracemalloc.start()
    try:
        r.read()
        kept, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    ok("…what is kept of them is below 4 MB, and at no moment more than three times what is read", kept < 4_000_000 and peak < 3 * V.READ_MAX, (kept, peak))
    print(f"       kept {kept / 1e6:.1f} MB, at most {peak / 1e6:.1f} MB")


def main():
    print("1. which files")
    d = folder(("requests.log", [asked()]), ("requests-2026-12-24T10-00-00.000.log", [asked(TWO)]), ("tls-refused.log", [unsaid(SIX)]),
               ("other.log", [asked("192.0.2.99")]), ("requests.log.txt", [asked("192.0.2.98")]))
    ok("the running files and a rolled one are read, other names are not", set(reader(d).read()["by"]) == {ONE, TWO, SIX}, reader(d).read())
    elsewhere = folder(("secret", [asked("192.0.2.97")]))
    d = folder(("requests.log", [asked()]))
    os.symlink(os.path.join(elsewhere, "secret"), os.path.join(d, "requests-1.log"))
    os.link(os.path.join(elsewhere, "secret"), os.path.join(d, "requests-2.log"))
    os.mkfifo(os.path.join(d, "requests-3.log"))
    os.mkdir(os.path.join(d, "requests-4.log"))
    ok("a link, a second name of another file, a pipe and a folder under Caddy's names: not read, the rest is", set(reader(d).read()["by"]) == {ONE}, reader(d).read())
    link = os.path.join(tmp, "folder-link")
    os.symlink(d, link)
    ok("a link in the folder's place: not followed", reader(link).read()["state"] == "none", reader(link).read())

    print("2. which lines")
    good = json.loads(asked())
    odd = [b"not json", b"\xff\xfe\x00", b"[" * 15000, b'{"ts":1', asked(uri="/" + "a" * V.LINE_MAX), b"[]", b"null", b"17",
           asked(t="now"), asked(t=True), asked(t=-5), asked(t=1e300), asked(status="200"), asked(status=True), asked(status=10**6), asked(ip="made up"), asked(ip=None),
           json.dumps({**good, "request": "x"}).encode(), json.dumps({**good, "request": {**good["request"], "uri": ["/x"]}}).encode(),
           json.dumps({**good, "request": {**good["request"], "method": 5}}).encode(), json.dumps(good).replace(str(good["ts"]), "NaN").encode(),
           json.dumps(good).replace(str(good["ts"]), "9" * 5000).encode(), json.dumps(good).replace(str(good["ts"]), "9" * 400).encode(), json.dumps({"ts": NOW, "logger": "http.stdlib", "msg": 5}).encode(),
           json.dumps({"ts": NOW, "logger": "http.stdlib", "msg": "http: something else"}).encode()]
    for x in odd:
        ok(f"passed over: {x[:44]!r}… ({len(x)} bytes)", V.entry(x) is None, V.entry(x))
    got = reader(folder(("requests.log", [asked(), *odd, asked(TWO)]))).view(lambda _t: set())
    ok("…all of them in one log: counted, the lines before and after are read", got.get("passed_over") == len(odd) and got.get("addresses") == 2, got)
    ok("an address's zone is no text for the page", V.entry(asked(ip="fe80::1%<b>"))[1] == "fe80::1", V.entry(asked(ip="fe80::1%<b>")))
    ok("a visitor who left before the answer (Caddy's status 0) is a request, not a failed connection", V.entry(asked(status=0))[4] == V.LEFT)
    ok("a request under another host name (Caddy's NOP, status 0): an empty page is what the visitor got, and it is said so",
       V.entry(asked(status=0, msg="NOP"))[4] == V.OTHER_NAME and V.RESULT[V.OTHER_NAME] == "an empty page: asked under another host name")

    e = V.event(asked(duration=0.0123, size=4567))
    ok("an event: the answer's time in milliseconds and its size; what Caddy leaves out is empty", (e.ms, e.size, e.ua, e.tls, e.query) == (12.3, 4567, "", "", "") and V.entry(asked(duration=1, size=2)) == e[:5], e)
    for over in ({}, {"duration": "1", "size": None}, {"duration": True, "size": -1}, {"duration": -1, "size": [5]}):
        e = V.event(asked(**over))
        ok(f"…none where the line has no proper number: {over}", e is not None and (e.ms, e.size) == (None, None), e)
    e = V.event(asked(ua="Made-up/1 \u202e" + "a" * 300, tls_version="tls1.3", tls_cipher="TLS_AES_128_GCM_SHA256", tls_proto="h2"))
    ok("the browser's name for itself and its TLS, where Caddy adds them: plain and cut", e.ua.startswith("Made-up/1 <U+202E>aaa") and len(e.ua) == V.TEXT_MAX + 1
       and e.tls == "tls1.3 TLS_AES_128_GCM_SHA256 h2", e)
    e = V.event(asked(ua=None, tls_version=["x"], tls_cipher=5, tls_proto=""))
    ok("…nothing there, or no text: empty", e is not None and (e.ua, e.tls) == ("", ""), e)
    ok("how it came: one of Caddy's two words; anything else, or nothing, is not said", [V.event(asked(**x)).came for x in ({"came": "led"}, {"came": "alone"}, {}, {"came": "Alone"}, {"came": "https://example.org/"}, {"came": None}, {"came": ["alone"]})]
       == ["led", "alone", "", "", "", "", ""])
    e = V.event(unsaid(SIX))
    ok("…a connection without a request has neither", (e.ip, e.status, e.path, e.ms, e.size) == (SIX, 0, "EOF", None, None), e)
    raw = json.dumps({"ts": NOW, "logger": "http.stdlib", "msg": f'http2: server: error reading preface from client {ONE}:4711: bogus greeting "GET / HTTP/1.1\\r\\nHost: x"'}).encode()
    ok("agreed on HTTP/2 and then spoke something else: read, with its address and reason", (V.entry(raw) or ("",) * 5)[1:4:2] == (ONE, 'bogus greeting "GET / HTTP/1.1\\r\\nHost: x"'), V.entry(raw))

    def exists(p):
        return p == "/login"
    for e, want in ((asked(), "page"), (asked(uri="/.env", status=302), "file"), (asked(uri="/made-up", status=302), "missing"), (asked(status=403), "refused"), (asked(status=429), "refused"),
                    (asked(uri="/.env", status=499), "left"), (asked(uri="/.env", status=0), "left"), (unsaid(), "tls")):
        ok(f"one word for each event: {want}", V.kind(V.event(e), exists) == want, V.kind(V.event(e), exists))
    ok("…without the list of pages: by the answer alone", [V.kind(V.event(asked(uri="/made-up", status=s))) for s in (200, 404)] == ["page", "missing"])

    print("2b. why a connection ended before a request")
    at, dead = "192.0.2.5:443->192.0.2.10:4711", '"http/0.9" "http/1.0" "spdy/1" "spdy/2"'
    for want, reasons in (
            ("harmless", ("EOF", "unexpected EOF", f"read tcp {at}: read: connection reset by peer", f"write tcp {at}: write: broken pipe", f"read tcp {at}: i/o timeout", f"read tcp {at}: use of closed network connection",
                          "read tcp [2001:db8::1]:443->[2001:db8::9]:4711: read: connection timed out", "remote error: tls: unknown certificate", "remote error: tls: user canceled", "context canceled",
                          'tls: client requested unsupported application protocols (["h2" "http/1.1"])')),
            ("clear", ("tls: first record does not look like a TLS handshake", "tls: unsupported SSLv2 handshake received", "local error: tls: unexpected message", "tls: too many ignored records",
                       "tls: received unexpected handshake message of type *tls.clientHelloMsg when waiting for *tls.finishedMsg", "tls: handshake message of length 9999999 bytes exceeds maximum of 65536 bytes",
                       'bogus greeting "SSH-2.0-made-up"', "idna: disallowed rune U+003A", f"tls: client requested unsupported application protocols ([{dead}])")),
            ("weak", ("tls: client offered only unsupported versions: [302 301]", "tls: client offered only unsupported versions: []", "no certificate available for '192.0.2.5'", "no certificate available for 'old.example.org'",
                      "tls: no cipher suite supported by both client and server", "tls: no cipher suite supported by both client and server; client offered: [c02f c030]", "redirected HTTP request on HTTPS port", "couldn't read HTTP request",
                      'tls: client requested unsupported application protocols (["imap"])', "idna: disallowed rune U+005F", 'idna: invalid label "ab--cd"', "tls: invalid PSK binder", "local error: tls: bad record MAC", "remote error: tls: handshake failure",
                      "tls: received record with version 301 when expecting version 303")),
            ("new", ("", "made up", "EOF EOF", "x EOF", "no certificate available for ''", f"no certificate available for '{'a' * 301}'", "remote error: tls: alert(77)", "tls: client offered only unsupported versions: [302 301] and more",
                     "x tls: client offered only unsupported versions: [302]", "no certificate available for '192.0.2.5' or so", f"tls: client requested unsupported application protocols ([{dead}]) and more"))):
        for r in reasons:
            got = V.tls_class(r)
            ok(f"{want}: {r[:90]!r}", got[0] == want and bool(got[1]), got)
    ok("a name only counts as a whole name", V.tls_kind(r'tls: client requested unsupported application protocols (["a\"http/0.9\"http/1.0\"spdy/1\"spdy/2\""])')[0] == "protocols")
    many = " ".join(f"{i:x}" for i in range(4096, 7000))
    for what, why, want in (("ciphers", f"tls: no cipher suite supported by both client and server; client offered: [{many}]", "suites"), ("protocols", f'tls: client requested unsupported application protocols (["{"x" * 900}" {dead}])', "dead"),
                            ("versions", f"tls: client offered only unsupported versions: [{many}]", "old"), ("a new kind", "made up " * 900, "new")):
        e = V.event(unsaid(why=why))
        ok(f"a long reason is judged whole, then cut: {what}", (V.tls_kind(e.path)[0], V.tls_class(e.path)) == (want, V.TLS_KINDS[want]) and len(e.path) == V.KEPT + 1 and len(V.tls_kind(e.path)[1]) <= 60, (V.tls_kind(e.path), len(e.path)))
        ok("…its last number tells one list from another", V.tls_kind(V.event(unsaid(why=why.replace("1b57]", "1b58]"))).path) != V.tls_kind(e.path) if "1b57]" in why else True)
    ok("a list has one order, each number once, no filler value", V.tls_kind("tls: client offered only unsupported versions: [301 a0a 302 fafa 301]") == ("old", "302 301"))
    ok("every kind has a class and words", {c for c, _w in V.TLS_KINDS.values()} == {"clear", "weak", "harmless", "new"} and set(V.TLS_TEXTS.values()) <= set(V.TLS_KINDS))
    n = V.LINE_MAX
    alpn, versions = "tls: client requested unsupported application protocols ([", "tls: client offered only unsupported versions: ["
    hostile = [x[:n] for x in ('"' * n, "\\" * n, '"\\' * n, "[(" * n, "'a " * n, "a:1" * n, "1 a " * n, alpn + '"' + "\\" * n, alpn + '"a" ' * n, alpn + '"\\"' * n, alpn + '"" "' * n, versions + "302 " * n, versions + "3" * n,
                               "read tcp " + "1-" * n, "read tcp " + "1->" * n, "no certificate available for '" + "a" * n, 'idna: invalid label "' + '\\"' * n, "tls: received unexpected handshake message of type *tls." + "a" * n)]

    def late(*_a):
        raise TimeoutError("a pattern took too long")
    was = signal.signal(signal.SIGALRM, late)
    signal.alarm(20)
    try:
        t0 = time.monotonic()
        for x in hostile:
            V.tls_class(x)
            V.tls_shape(x)
            V.event(unsaid(why=x[:n // 3]))
        took = time.monotonic() - t0
    except TimeoutError as e:
        took = str(e)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, was)
    ok("reasons made to keep a pattern busy: all of them within two seconds", isinstance(took, float) and took < 2, took)
    ok("a shape is short, and holds none of the visitor's words", all(len(V.tls_shape(x)) <= V.SHAPE_MAX for x in hostile) and V.tls_shape("tls: pay-me 'x y' &{visitor.example} \"client") == "tls …", V.tls_shape("tls: pay-me 'x y' &{visitor.example} \"client"))
    got = reader(folder(("tls-refused.log", [unsaid(why="no certificate available for '192.0.2.5'"), unsaid(why="tls: made up " + "x" * 900, t=NOW + 1)]), ("requests.log", [asked(uri="/" + "a" * 900, t=NOW + 2)]))).of(ONE)["rows"]
    ok("one address: the reason in plain words, a new kind with Caddy's own, cut", got[2]["result"] == "no request: came by number, not by name"
       and got[1]["result"].startswith("no request: a new kind: tls: made up xxx") and len(got[1]["result"]) < V.TEXT_MAX + 40, got)
    ok("…a long page address cut, and the time without UTC, which the column's title says", len(got[0]["path"]) == V.TEXT_MAX + 1 and all(re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", r["when"]) for r in got), got[0])

    print("3. texts")
    e = V.entry(asked(uri="/<img src=x>\u202egpj\u200b\x1b[31m\n\u00e9?token=made-up", method="GE\u0000T"))
    ok("plain ASCII stays as sent, every other character is its number, what follows ? is gone",
       e[3] == "/<img src=x><U+202E>gpj<U+200B><U+001B>[31m<U+000A><U+00E9>" and e[2] == "GE<U+0000>T", e)
    ok("…also in a failed connection's reason", V.entry(unsaid(why="x\u202ey"))[3] == "x<U+202E>y", V.entry(unsaid(why="x\u202ey")))
    ok("cut at the most a text may have", len(V.plain("a" * 5000)) == V.TEXT_MAX + 1 and V.plain("a" * V.TEXT_MAX) == "a" * V.TEXT_MAX)

    print("4. the signs")

    def signs(rows, known=()):
        return row(folder(("requests.log", rows)), known=known).get("signs")
    ok("an ordinary visit: none", signs([asked(), asked(uri="/")]) == [])
    ok("one file of another system: said", signs([asked(uri="/wp-login.php", status=302)]) == ["asked for 1 file of other systems"], signs([asked(uri="/wp-login.php", status=302)]))
    for uri in ("/.env", "/.git/config", "/phpmyadmin/", "/backup.sql", "/a/b.php", "/cgi-bin/x"):
        ok(f"…{uri}", bool(signs([asked(uri=uri)])))
    gone = [asked(uri=f"/nothing-{i}", status=302) for i in range(V.MISSING)]
    ok(f"{V.MISSING} different pages that do not exist: said; one fewer, or one page many times: not", signs(gone) == [f"asked for {V.MISSING} pages that do not exist"]
       and signs(gone[1:]) == [] and signs(gone[:1] * 50) == [], [signs(gone), signs(gone[1:])])
    ok(f"refused {V.REFUSED} times: said; one fewer: not", signs([asked(status=400)] * V.REFUSED) == [f"refused {V.REFUSED} times"] and signs([asked(status=403)] * (V.REFUSED - 1)) == [])
    ok("answered 429 (wait a moment), however often and for whatever page: none", signs([asked(status=429)] * 100 + [asked(uri=f"/nothing-{i}.php", status=429) for i in range(V.MISSING)]) == [])
    for status in (0, 499):
        ok(f"left before the answer (Caddy's {status}): none, and not among the pages that do not exist", signs([asked(uri=f"/nothing-{i}.php", status=status) for i in range(V.MISSING)]) == [])
    ok("a page left open after its session ended (401), where somebody signed in from: none; from elsewhere: said",
       signs([asked(status=401)] * 200, known=(ONE,)) == [] and signs([asked(status=401)] * 200) == ["refused 200 times"])
    ok(f"{V.UNSAID} connections without a request: said; one fewer: not", signs([unsaid()] * V.UNSAID) == [f"connected {V.UNSAID} times without a request"] and signs([unsaid()] * (V.UNSAID - 1)) == [])
    got = reader(folder(("requests.log", [asked(TWO, t=NOW + 5), asked(uri="/x.php")]))).view(lambda _t: {TWO})
    ok("those with a sign first; signed in from: yes or no, no name", [(r["ip"], r["signed_in"]) for r in got["rows"]] == [(ONE, False), (TWO, True)], got["rows"])

    print("5. the newest part, one reading")
    d = folder(("requests-1.log", [asked(TWO)] * 50), ("requests.log", [asked()] * 50))
    os.utime(os.path.join(d, "requests-1.log"), (NOW - 9000, NOW - 9000))
    parts, older, _ = V.lines(d, most=len(asked()) * 20)
    raw = [r for rows, _, _ in parts for r in rows]
    ok("no more than asked for, from the newest file's end, the line cut in the middle left out, older ones said", 18 <= len(raw) <= 20
       and {V.entry(r)[1] for r in raw} == {ONE} and older is True, (len(raw), older))
    ok("a log within that: whole, nothing older", (lambda x: sum(len(p[0]) for p in x[0]) == 100 and x[1] is False)(V.lines(d)))
    r = reader(d); made = []; make = r._make

    def slow():
        made.append(1); time.sleep(.3)
        return make()
    r._make = slow
    ts = [threading.Thread(target=r.read) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok("six at once: read once", len(made) == 1, made)
    r.read(time.monotonic() + V.KEEP_READ + 1)
    ok("after a minute: read again", len(made) == 2, made)
    r, worked = reader(d), []
    for _ in range(3):
        r.view(lambda _t: worked.append(1) or set())
    ok("the list too is worked out once for a reading", len(worked) == 1, worked)
    longest()
    gaps()

    print("6. why there is nothing")
    conf = os.path.join(tmp, "Caddyfile")
    with open(conf, "w") as f:
        f.write("# Managed by Looking Glass (deploy/caddy_front.sh): made up\n")
    nowhere = os.path.join(tmp, "not-there")
    closed = folder(("requests.log", [asked()]))
    os.chmod(closed, 0)
    shut = folder(("requests.log", [asked()]))
    os.chmod(os.path.join(shut, "requests.log"), 0)
    root = os.geteuid() == 0
    for what, r, want in (("no Caddy of ours", reader(nowhere), "none"), ("our Caddy without its log yet", reader(nowhere, conf=conf), "update"),
                          ("a folder closed to us", reader(closed, conf=conf), "closed"), ("a file closed to us", reader(shut), "closed"), ("no request yet", reader(folder(("requests.log", []))), "empty")):
        got = r.view(lambda _t: set())
        ok(f"{what}: said, no row and no error", got.get("state") == ("ok" if root and want == "closed" else want) and (got.get("why") == V.WHY.get(want) or root), got)
    os.chmod(closed, 0o700)
    late = os.path.join(tmp, "log-comes-later")
    r = reader(late, conf=conf)
    before = r.read(1000.0)["state"]
    os.rename(folder(("requests.log", [asked()])), late)
    ok("the log appears within the minute: shown at once", (before, r.read(1001.0)["state"]) == ("update", "ok"), (before, r.got["state"]))
    r = reader(folder(("requests.log", [])))
    first = r.read(1000.0)
    ok("…a log without a request is kept for the minute like any reading", first["state"] == "empty" and r.read(1001.0) is first, r.got)

    print("7. the routes")
    prefix = f"lg-test-{random.randint(100000, 999999)}"
    roles = lg_inproc.builtin_roles(auth)
    cl = lg_inproc.accounts(A, auth, os.path.join(tmp), prefix, "lg-check-visitors", roles)
    logged = []
    A.AUTH["audit"].add = lambda ev, **k: logged.append((ev, k))
    A.AUTH["audit"].records = lambda *a, **k: [{"t": NOW + 1, "event": "login", "user": "made-up", "ip": TWO}, {"t": NOW + 1, "event": "login_failed", "user": "made-up", "ip": ONE}]
    A.FEATURES["visitors"]["visitors"].folder = folder(("requests.log", [asked(ip, "/x.php", 302) for ip in (ONE, TWO)] + [asked(FRONT, "/api/audit/visitors", 200), asked(FRONT, "/no/such", 302)]))
    asks = (("/api/audit/visitors", None), ("/api/audit/visitors/requests", {"ip": ONE}))
    one = asks[1][0]

    def get(who, url, body=None, method=None, **sent):
        """A question with a body goes as the page sends it: a POST with the form's token. sent: what is sent otherwise."""
        how = {"json": body, "headers": {"X-CSRF-Token": cl[who][1] or ""}} if body is not None else {}
        how.update(sent)
        r = cl[who][0].open(url, method=method or ("GET" if body is None else "POST"), base_url="https://localhost",
                            **{**how, "headers": {"User-Agent": "lg-check-visitors", **how.get("headers", {})}})
        return r.status_code, r.get_json(silent=True) or {}, r.get_data(as_text=True) + str(r.headers)
    for role in [*roles, "signed out"]:
        may = role != "signed out" and "audit" in A.AUTH["roles"].perms(role)
        for url, body in asks:
            logged.clear()
            s, j, text = get(role, url, body)
            if may:
                ok(f"{role}: {url}: shown, one audit entry, no address in it", s == 200 and bool(j.get("rows")) and [x[0] for x in logged] == [V.VIEW_EVENT]
                   and not re.search(r"\d+\.\d+\.\d+\.\d+", json.dumps(logged[0][1])), (s, text[:200], logged))
            else:
                ok(f"{role}: {url}: refused, no address, no entry", s in (302, 401, 403) and ONE not in text and TWO not in text and not logged, (s, text[:200], logged))
        logged.clear()
        s, j, text = get(role, f"{one}?ip={ONE}")
        ok(f"{role}: the old web address with an address in it: not allowed, the address is not repeated, no entry",
           (s == 405 if may else s in (302, 401, 403, 405)) and ONE not in text and not logged, (s, text[:300], logged))
    ok("the roles that may are the auditor and the administrator alone", {r for r in roles if "audit" in A.AUTH["roles"].perms(r)} == {"auditor", "admin"})
    s, j, _t = get("auditor", asks[0][0])
    by = {r["ip"]: r for r in j.get("rows", ())}
    ok("signed in from: by a finished sign-in only", by.get(TWO, {}).get("signed_in") is True and by.get(ONE, {}).get("signed_in") is False, by)
    ok("a page exists or not by the platform's own list of pages", by.get(FRONT, {}).get("missing") == 1, by.get(FRONT))
    s, j, _t = get("auditor", *asks[1])
    ok("one address: its requests, the newest first", s == 200 and [(r["path"], r["result"]) for r in j["rows"]] == [("/x.php", "HTTP 302")], j)
    ok("…no address, no text at all, or something else than a text: 400", [get("auditor", one, b)[0] for b in ({"ip": "made-up"}, {}, {"ip": [ONE]}, {"ip": 7}, [ONE])] == [400] * 5)
    logged.clear()
    for what, sent in (("without the form's token", {"headers": {}}), ("with a wrong token", {"headers": {"X-CSRF-Token": "made-up"}}), ("as a form", {"json": None, "data": {"ip": ONE}})):
        s, _j, text = get("auditor", *asks[1], **sent)
        ok(f"…{what}: refused, no address, no entry", s in ((400, 403, 415) if "data" in sent else (403,)) and ONE not in text and not logged, (s, text[:300], logged))
    ok("the Demo button's address (demo=1): refused, though the role sees the tab", all(get("auditor", u + "?demo=1", b)[0] == 403 for u, b in asks))
    A.PUBLIC_DEMO, was = True, A.PUBLIC_DEMO
    try:
        ok("a public demo installation: refused for everybody", all(get(who, *a)[0] == 403 for who in ("auditor", "admin") for a in asks))
    finally:
        A.PUBLIC_DEMO = was
    ok("nothing to write to", all(get("auditor", u, {"ip": ONE}, method)[0] in (403, 405) for u, _b in asks for method in ("PUT", "PATCH", "DELETE")) and get("auditor", asks[0][0], {})[0] in (403, 405))
    ok("the entry stands under Data access and exports and is no export", audit_portal.TAB_OF.get(V.VIEW_EVENT) == "data" and V.VIEW_EVENT in audit_portal.DATA_VIEWS)
    with open(os.path.join(PLAT, "deploy", "caddy_front.sh"), encoding="utf-8") as f:
        ok("the folder is the one Caddy's settings name", f'LOGS="{V.FOLDER}"' in f.read())


STUB = r"""
const made = {}, waiting = {}, asked = [];
const mk = (tag) => ({ tag, children: [], textContent: "", hidden: false, tBodies: [], press: null,
  append(...x) { this.children.push(...x); }, replaceChildren(...x) { this.children = x; }, scrollIntoView() {}, setAttribute() {},
  addEventListener(_kind, f) { this.press = f; } });
const at = (id) => { if (!made[id]) { made[id] = mk("div"); made[id].tBodies = [mk("tbody")]; } return made[id]; };
globalThis.window = globalThis;
globalThis.document = { getElementById: at, createElement: mk, querySelector: () => ({ content: "made-up-token" }) };
window.lgWhole = (e) => e; window.lgBreak = (e) => e; window.LGLoader = { errorText: (e) => e.message };
globalThis.fetch = (u, o = {}) => new Promise((done) => { asked.push([u, o.method || "GET", o.headers?.["X-CSRF-Token"] || ""]); waiting[o.body ? JSON.parse(o.body).ip : "list"] = (status, j) => done({ ok: status === 200, status, json: async () => j }); });
const soon = () => new Promise((r) => setTimeout(r, 5));
"""
DRIVE = r"""
(async () => {
  const [ONE, TWO] = IPS, row = (ip) => ({ ip, signs: [], requests: 0, refused: 0, missing: 0, unsaid: 1, signed_in: false, first: "", last: "" });
  const answer = (ip) => ({ ip, total: 1, rows: [{ when: ip, method: "", path: "", result: "" }] }), out = {};
  window.LGVisitors.load(); await soon(); waiting.list(200, { state: "ok", rows: [ONE, TWO].map(row) }); await soon();
  const press = (n) => at("visTable").tBodies[0].children[n].children[0].children[0].press();
  const shown = () => ({ title: at("visAskedTitle").textContent, said: at("visAskedSaid").textContent, of: at("visAskedTable").tBodies[0].children.map((tr) => tr.children[0].textContent) });
  for (const [name, order, bad] of [["first", [ONE, TWO]], ["late", [TWO, ONE]], ["refused", [TWO, ONE], ONE]]) {
    press(0); press(1); await soon();
    for (const ip of order) { ip === bad ? waiting[ip](503, { error: "made-up fault" }) : waiting[ip](200, answer(ip)); await soon(); }
    out[name] = shown();
  }
  out.asked = asked;
  console.log(JSON.stringify(out));
})();
"""


# a value put behind one of these names in a web address, in a template text or with a "+"
IN_AN_ADDRESS = re.compile(r"""[?&](?:ip|q|host|address|addr|key|net)=(?:\$\{|["']\s*\+)[^`"'&]{0,40}""")


def page():
    """Part 8, under node."""
    print("8. the page")
    js = os.path.join(PLAT, "static", "js")
    names, held = {"visitors-audit.js", *(n for n in os.listdir(js) if re.fullmatch(r"activity(-[a-z0-9-]+)?\.js", n))}, []
    for t in ("audit.html", "activity.html"):
        if os.path.isfile(os.path.join(PLAT, "templates", t)):
            with open(os.path.join(PLAT, "templates", t), encoding="utf-8") as f:
                names |= set(re.findall(r"filename='js/([a-z0-9-]+\.js)'", f.read()))
    for n in sorted(names):
        with open(os.path.join(js, n), encoding="utf-8") as f:
            held += [(n, m) for m in IN_AN_ADDRESS.findall(f.read())]
    ok("no script of the Audit portal or of LG Activity puts an address or a search into a web address", "audit.js" in names and not held, held)
    ok("…the row sees both ways it was once written", all(IN_AN_ADDRESS.search(x) for x in ("`/api/x?ip=${encodeURIComponent(ip)}`", "`&q=${q}&limit=200`", '"/api/x?ip=" + ip')))
    if not PH.NODE:
        PH.no_node(ok, "node is there to run the page")
        NOT_HERE.append("two addresses pressed one after the other")
        return
    with open(os.path.join(PLAT, "static", "js", "visitors-audit.js"), encoding="utf-8") as f:
        prog = STUB + f.read() + f"\nconst IPS = {json.dumps([ONE, TWO])};\n" + DRIVE
    r = subprocess.run([PH.NODE, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        got = json.loads(r.stdout)
    except ValueError:
        got = {}
        ok("the page's script runs", False, r.stdout + r.stderr)
    want = {"title": f"What {TWO} asked for", "said": "1 in all.", "of": [TWO]}
    posts = [x for x in got.get("asked", ()) if x[1] == "POST"]
    ok("an address is asked for in the body, with the form's token; no web address holds one", len(posts) == 6 and all(x == ["/api/audit/visitors/requests", "POST", "made-up-token"] for x in posts)
       and not any(ip in x[0] for x in got.get("asked", ()) for ip in (ONE, TWO)), got.get("asked"))
    for name, words in (("first", "the first one's answer comes first"), ("late", "it comes last"), ("refused", "it comes last and is an error")):
        ok(f"only the second one's requests, also when {words}", got.get(name) == want, got.get(name))


try:
    main()
    page()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
