#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Too many requests from one address (abuse_gate.py), with a clock of the check's own.
1 the allowance: exactly so many at once, then so many a second; a second of waiting is always enough
2 who is who: each address its own, IPv6 by its /64; only the server itself is not counted
3 fixed memory: a table filled by strangers stays at its size and the loudest stays in it; the other books too
4 clocks and threads: the wall clock changes nothing, eight threads get not one more, nobody waits in here
5 requests another website started: a small allowance apart; what is refused counts for the address
6 who would be locked: three minutes running, 1 hour, 1 day, 7 days; handed over only while the automatic lock is on
7 the preview over a log: the same answers as the gate
8 in the app (security.install, TRUST_PROXY=1): its place, the visitor's address, no path and nobody excepted, the answer
9 settings, the log's one line, the audit log (an address and hour one entry at most, every refusal counted), the service's journal; what a page of ours costs at most
No server, no database, made-up addresses. Run: .venv/bin/python -B tests/check_abuse_gate.py"""
import collections
import io
import json
import logging
import os
import random
import re
import runpy
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
for k in [k for k in os.environ if k.startswith("ABUSE_")]:
    del os.environ[k]
import abuse_gate as G  # noqa: E402

checks, fails = 0, []
ONE, TWO, THREE = "192.0.2.10", "192.0.2.11", "198.51.100.7"
T = 6_000_000.0                                                  # a full minute


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def passed(c, ip, now, n, **kw):
    """How many of n requests at this moment pass."""
    return sum(not c.ask(ip, now, **kw) for _ in range(n))


print("1. The allowance")
c = G.Counter(50, 1500, 600)
ok("1,500 at once pass, the next 100 do not", passed(c, ONE, T + 0.123, 1600) == 1500)
ok("a fiftieth of a second later exactly one more: what was refused took nothing", passed(c, ONE, T + 0.143, 5) == 1)
ok("a second after that 50", passed(c, ONE, T + 1.143, 80) == 50)
ok("after a pause all of it again, and no more", passed(c, ONE, T + 5000, 2000) == 1500)
rnd, c, left, last, other = random.Random(7), G.Counter(5, 20, 600), 20.0, T, 0
now = T
for _ in range(10000):
    now += rnd.expovariate(8)
    left, last = min(20.0, left + (now - last) * 5), now
    goes = left >= 0.5
    left -= goes
    other += goes == c.ask(ONE, now)
ok("10,000 requests at random times: as a bucket that is filled steadily", other == 0, other)
for rate in (1, 3, 50):
    c = G.Counter(rate, 100, 600)
    for cross in (False, True):
        passed(c, ONE, T, 200, cross=cross)
        ok(f"{rate} a second{', from another website' if cross else ''}: refused, and a second later served (Retry-After: 1)",
           c.ask(ONE, T, cross) and not c.ask(ONE, T + 1, cross))

print("2. Who is who")
c = G.Counter(50, 100, 600)
passed(c, ONE, T, 150)
ok("one address used up: another is untouched", c.ask(ONE, T) and passed(c, TWO, T, 100) == 100)
passed(c, "2001:db8:1:2::1", T, 150)
ok("IPv6: the same /64 is the same visitor, the next one is not", c.ask("2001:db8:1:2:ffff::9", T) and not c.ask("2001:db8:1:3::1", T))
ok("an IPv4 address written as IPv6 is that address", c.ask("::ffff:" + ONE, T))
ok("the server itself, however it is written, is not counted", [G.visitor(x) for x in ("127.0.0.1", "127.8.8.8", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "::ffff:7f00:1")] == [""] * 6
   and passed(c, "::1", T, 500) == 500   and passed(c, "::ffff:127.0.0.1", T, 500) == 500)
ok("...and nobody else is taken for it", all(G.visitor(x) for x in ("0.0.0.0", "10.0.0.1", "::", "::ffff:10.0.0.1", "2001:db8::1", "", "127.0.0.1, 192.0.2.1", "localhost")))
ok("what is no address is counted too, cut", len(G.visitor("x" * 5000)) == 64)

print("3. Fixed memory")
c, most = G.Counter(50, 1500, 600), 0
passed(c, ONE, T, 1600)
for i in range(300_000):
    c.ask(f"2001:db8:{i >> 16:x}:{i & 65535:x}::1", T)
    most = max(most, len(c.table))
ok("300,000 strangers at the same moment: never more than 10,000 in the table", most == G.MOST == 10000, most)
ok("...and the loudest is still refused", c.ask(ONE, T))
size = sys.getsizeof(c.table) + sum(sys.getsizeof(k) + sys.getsizeof(v) for k, v in c.table.items())
ok("...the table is below 2.5 MB", size < 2_500_000, size)
c.ask(TWO, T + 40)
for i in range(G.MOST // 2):
    c.ask(f"2001:db8:f:{i:x}::1", T + 40)
ok("whoever's allowance is whole again leaves it first", len(c.table) <= G.MOST and ONE not in c.table and TWO in c.table, len(c.table))
c = G.Counter(1, 1, 2)
passed(c, ONE, T, 500)
for i in range(5000):
    passed(c, f"2001:db8:a:{i:x}::1", T, 2)
ok("the book of refused addresses: at most 1,000, the loudest among them", len(c.over) <= G.BOOK == 1000 and c.over.get(ONE, {}).get("n") == 499, len(c.over))
for i in range(3000):
    for m in range(3):
        passed(c, f"2001:db8:b:{i:x}::1", T + 600 + 60 * m, 3)
ok("the book of those who would be locked, and the list to hand over: at most 1,000", 0 < len(c.floods) <= G.BOOK and len(c.new) == G.BOOK, (len(c.floods), len(c.new)))
ok("the memory of address forms is limited too", G.visitor.cache_info().maxsize == 4096)

print("4. Clocks and threads")
CONF = {"per_second": 10, "burst": 1500, "lock_over": 600}


def inner(_environ, start_response):
    start_response("200 OK", [])
    return [b"served"]


def call(app, ip=ONE, path="/x", method="GET", https=False, **more):
    got = {}
    env = {"REMOTE_ADDR": ip, "PATH_INFO": path, "REQUEST_METHOD": method, "wsgi.url_scheme": "https" if https else "http",
           "SERVER_NAME": "lg.example", "SERVER_PORT": "443" if https else "80", "HTTP_HOST": "lg.example", "wsgi.input": io.BytesIO(), "wsgi.errors": sys.stderr, **more}
    body = b"".join(app(env, lambda status, headers, *_a: got.update(status=int(status[:3]), headers=dict(headers))))
    return got["status"], got["headers"], body


ok("the gate takes the clock that nobody can set", G.Gate(inner, CONF).clock is time.monotonic)
true_time, true_sleep = time.time, time.sleep
g = G.Gate(inner, {**CONF, "burst": 100}, clock=lambda: T)
g.telling = True                                                 # no line in the log from here
try:
    time.time = lambda: random.choice((0, 9e9))
    seen = collections.Counter(call(g)[0] for _ in range(150))
finally:
    time.time = true_time
ok("the wall clock jumping back and forward: the same 100", seen == {200: 100, 429: 50}, seen)


def no_sleep(_s):
    raise AssertionError("somebody waits in here")


time.sleep = no_sleep
try:
    slept = call(g)[0]
finally:
    time.sleep = true_sleep
ok("a refusal waits for nothing", slept == 429)
g, got = G.Gate(inner, CONF, clock=lambda: T), []
g.telling = True
threads = [threading.Thread(target=lambda: got.extend(call(g)[0] for _ in range(400))) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
ok("eight threads at once: 1,500 of 3,200 pass, not one more", collections.Counter(got) == {200: 1500, 429: 1700}, collections.Counter(got))
held, free = threading.Event(), threading.Event()


def slow(environ, start_response):
    held.set()
    free.wait(20)
    return inner(environ, start_response)


g = G.Gate(slow, {**CONF, "burst": 1}, clock=lambda: T)
g.telling = True
one = threading.Thread(target=call, args=(g,))
one.start()
held.wait(20)
quick = []
two = threading.Thread(target=lambda: quick.append(call(g)[0]))
two.start()
two.join(10)
ok("while one request is worked on, the next is refused at once", quick == [429], quick)
free.set()
one.join()

print("5. Requests that another website started")
c = G.Counter(50, 1500, 600)
ok("a tenth of the allowance", passed(c, ONE, T, 400, cross=True) == 150)
ok("...apart from the visitor's own, which is whole", passed(c, ONE, T, 1500) == 1500)
ok("...and what was refused stands against the address", c.over[ONE]["n"] == 250, c.over)
g = G.Gate(inner, {**CONF, "burst": 10}, clock=lambda: T)
g.telling = True
codes = [call(g, HTTP_SEC_FETCH_SITE="cross-site", HTTP_COOKIE="lg_session=made-up")[0] for _ in range(2)]
ok("...whatever cookie it brings", codes == [200, 429] and g.counter.over[ONE]["n"] == 1, (codes, g.counter.over))
g = G.Gate(inner, {**CONF, "burst": 10}, clock=lambda: T)
ok("any other word of that header is an ordinary request", [call(g, HTTP_SEC_FETCH_SITE=w)[0] for w in ("same-origin", "none", "same-site", "Cross-Site", "x")] == [200] * 5)

print("6. Who would be locked")


def minutes(c, ip, *refused):
    """So many refused requests in each minute that follows."""
    for m, n in enumerate(refused):
        if n:
            passed(c, ip, T + 60 * m + 1, n + 1)                 # one passes, as the allowance is 1


for label, rows, want in (("600 in each of three minutes", (600, 600, 600), 1), ("599 in the last", (600, 600, 599), 0), ("599 in the middle", (600, 599, 600, 600), 0),
                          ("two minutes", (600, 600), 0), ("a quiet minute between", (600, 600, 0, 600), 0), ("very many in one minute", (5000,), 0)):
    c = G.Counter(1, 1, 600)
    minutes(c, ONE, *rows)
    ok(f"{label}: {'yes' if want else 'no'}", len(c.new) == len(c.floods) == want, c.floods)
c = G.Counter(1, 1, 2)
minutes(c, ONE, *[2] * 11600)
ok("going on for eight days: 1 hour, 1 day, 7 days, 7 days, each said once", [s for _ip, s in c.new] == [3600, 86400, 604800, 604800], c.new)
for lock in (False, True):
    os.environ["ABUSE_LOCK"] = str(int(lock))
    g = G.Gate(inner, {"per_second": 1, "burst": 1, "lock_over": 2}, clock=lambda: T + 200)
    minutes(g.counter, "2001:db8:1:2::9", 2, 2, 2)
    took, again = g.take(), g.take()
    ok(f"ABUSE_LOCK={int(lock)}: " + ("handed over once, with the address as it came" if lock else "nobody is handed over"),
       took == ([("2001:db8:1:2::9", 3600)] if lock else []) and again == [], took)
    st = g.state()
    ok("...the pages are told who it is, and for how long", [(f["ip"], f["step"], f["ago"], f["left"]) for f in st["floods"]] == [("2001:db8:1:2::9", 1, 79, 3521)]
       and st["lock"] is lock and st["refused"] == 6 and st["slowed"] == 1, st)

os.environ["ABUSE_LOCK"] = "0"
g = G.Gate(inner, {"per_second": 1, "burst": 1, "lock_over": 2}, clock=lambda: T + 200)
minutes(g.counter, ONE, 2, 2, 2)
minutes(g.counter, TWO, 2, 2, 2)
ok("switched off: counted alone", len(g.state()["floods"]) == 2 and g.take() == [])
os.environ["ABUSE_LOCK"] = "1"
ok("switched on while the gate runs: it holds at once, and nobody is locked for what is over", g.state()["lock"] is True and g.take() == [] and g.state()["floods"] == [])
minutes(g.counter, ONE, 0, 0, 0, 2)
ok("...who still goes on is handed over in the next minute, not when the hour counted before is over", g.take() == [(ONE, 3600)], g.state())
del os.environ["ABUSE_LOCK"]
ok("...and off again the same way", g.state()["lock"] is False)

print("7. The preview")
import visitors  # noqa: E402
Event = collections.namedtuple("Event", "t ip method path status ms size ua tls query")


def event(t, ip, status=200):
    return Event(t, ip, "GET", "/made-up", status, None, None, "", "", "")


log = [event(T + rnd.random() * 400, rnd.choice((ONE, ONE, ONE, TWO, "2001:db8:1:2::1", "2001:db8:1:2::2"))) for _ in range(9000)]
c = G.Counter(5, 100, 600)
want = sum(c.ask(e.ip, e.t) for e in sorted(log, key=lambda e: e.t))
p = G.replay(log, 5, 100, 600)
ok("in any order it gives the gate's own answers", p["refused"] == want > 0 and p["asked"] == 9000 and sum(r["refused"] for r in p["rows"]) == want, (p["refused"], want))
ok("...one row for each visitor, the most refused first", [r["ip"] for r in p["rows"]][:1] == [ONE] and len(p["rows"]) == p["slowed"] == len({G.visitor(r["ip"]) for r in p["rows"]}), p["rows"])
flood = [event(T + m * 60 + i / 100, ip) for ip in (ONE, TWO) for m in range(3) for i in range(700)]
p = G.replay(flood, 1, 1, 600, lambda ip: "somebody signed in from it" if ip == TWO else "")
ok("three minutes of flood: one would be locked, the one somebody signed in from only slowed", p["locked"] == 1 and p["slowed"] == 2
   and {r["ip"]: (r["locks"], r["step"], r["spared"]) for r in p["rows"]} == {ONE: (1, 1, ""), TWO: (1, 1, "somebody signed in from it")}, p["rows"])
p = G.replay([event(T, ONE, 0)] * 50 + [event(T, ONE, visitors.OTHER_NAME)] * 50 + [event(T, ONE, visitors.LEFT)] * 3 + [event(T, "127.0.0.1")] * 50, 1, 1, 600)
ok("what never reached Looking Glass, and the server itself, slow nobody", p["refused"] == 2, p)
p = G.replay([])
ok("an empty log: the settings that would run, nobody", (p["per_second"], p["burst"], p["lock_over"], p["refused"], p["rows"], p["from"]) == (50, 1500, 600, 0, [], None), p)

print("8. In the app")
os.environ.update(TRUST_PROXY="1", ACCESS_MODE="public", ALLOWED_HOSTS="*", ABUSE_PER_SECOND="1", ABUSE_BURST="100")
from flask import Flask  # noqa: E402
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

import head_as_get  # noqa: E402
import proxy_guard  # noqa: E402
import security  # noqa: E402


def app_of():
    app = Flask("lg-test-abuse")
    security.install(app)
    for path in ("/x", "/healthz", "/api/x"):
        app.add_url_rule(path, path, lambda: "served", methods=["GET", "POST"])
    if gate := app.extensions.get("abuse_gate"):
        gate.clock, gate.telling = (lambda: T), True
    return app


def through(app, visitor_ip, n=1, path="/x", method="GET", said="", **more):
    """The last answer of n requests that Caddy hands on for this visitor; said: what the visitor wrote into the header."""
    for _ in range(n):
        last = call(app, "127.0.0.1", path, method, HTTP_X_FORWARDED_FOR=(said + ", " if said else "") + visitor_ip, HTTP_X_FORWARDED_PROTO="https", **more)
    return last


app = app_of()
w = app.wsgi_app
ok("its place: proxy guard, ProxyFix, the gate, HEAD as GET, the app", isinstance(w, proxy_guard.ForwardedGuard) and isinstance(w.inner, ProxyFix)
   and isinstance(w.inner.app, G.Gate) and isinstance(w.inner.app.inner, head_as_get.HeadAsGet))
ok("100 requests are served, the next is not", through(app, ONE, 100)[0] == 200 and through(app, ONE)[0] == 429)
ok("another address in the visitor's own header changes nothing", through(app, ONE, said=TWO)[0] == 429 and through(app, ONE, said="127.0.0.1")[0] == 429)
ok("...and harms nobody", through(app, TWO)[0] == 200)
ok("no path is an exception: /healthz from outside", through(app, ONE, path="/healthz")[0] == 429)
ok("nobody is an exception: a sign-in cookie, a token, a program", [through(app, ONE, **h)[0] for h in (
    {"HTTP_COOKIE": "__Host-lg_session=x"}, {"HTTP_AUTHORIZATION": "Bearer made-up"}, {"HTTP_USER_AGENT": "made-up/1.0"}, {"HTTP_X_REAL_IP": TWO},
    {"HTTP_FORWARDED": f"for={TWO}"})] == [429] * 5)
ok("the server itself: 450 calls to /healthz, and 300 pages, all served", {call(app, ip, "/healthz")[0] for ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1") for _ in range(150)} == {200}
   and through(app, "127.0.0.1", 300)[0] == 200)
ok("straight to the port from elsewhere: counted by that address, its headers not believed",
   {call(app, THREE, HTTP_X_FORWARDED_FOR="127.0.0.1")[0] for _ in range(100)} == {200} and call(app, THREE, HTTP_X_FORWARDED_FOR="127.0.0.1")[0] == 429)
ok("a request without the proxy's header still gets its plain 400", {call(app, "127.0.0.1")[0] for _ in range(150)} == {400})

status, head, page = through(app, ONE, path="/x<b>made-up")
ok("the answer: a second, never kept, no frame, no script, HTTPS only", (status, head["Retry-After"], head["Cache-Control"], head["X-Frame-Options"], head["X-Content-Type-Options"])
   == (429, "1", "no-store", "DENY", "nosniff") and head["Content-Security-Policy"].startswith("default-src 'none'") and head["Strict-Transport-Security"] == security.hsts_value(), head)
ok("...a page that opens again by itself, naming neither the product nor what was asked", b'http-equiv="refresh"' in page and b"Too many requests from your network" in page
   and not re.search(rb"looking|glass|made-up|<script", page, re.I) and int(head["Content-Length"]) == len(page), page)
status, head, api = through(app, ONE, path="/api/x")
ok("...under /api/ as JSON", head["Content-Type"] == "application/json" and "Too many requests" in json.loads(api)["error"] and int(head["Content-Length"]) == len(api), api)
status, head, sent = through(app, ONE, method="POST")
ok("...to a form: nothing was done, and it is not sent again by itself", status == 429 and b"Nothing was done" in sent and b"refresh" not in sent, sent)
for method, length in (("HEAD", len(page)), ("OPTIONS", 0)):
    status, head, none = through(app, ONE, method=method)
    ok(f"...to {method}: no body, and a length after which nobody waits for one", (status, none, head["Content-Length"]) == (429, b"", str(length)), (status, none, head))
ok("...over plain HTTP no word about HTTPS", "Strict-Transport-Security" not in call(app, THREE)[1])
ok("...nor when no value is handed in", "Strict-Transport-Security" not in dict(G._answer("/x", "GET", True, "")[0]))
print("9. Settings, log, journal, pages")
os.environ["ABUSE_PER_SECOND"] = "0"
app = app_of()
ok("ABUSE_PER_SECOND=0: no gate at all", "abuse_gate" not in app.extensions and isinstance(app.wsgi_app.inner.app, head_as_get.HeadAsGet) and through(app, ONE, 300)[0] == 200)
G.record(app, None, None)                                        # and nothing breaks
ok("...the Task monitor is told so", G.numbers(app) is None)
for name, bad, want in (("ABUSE_PER_SECOND", "fifty", 50), ("ABUSE_PER_SECOND", "-3", 0), ("ABUSE_BURST", "", 1500), ("ABUSE_BURST", "1", 100), ("ABUSE_LOCK_OVER", "5", 60),
                        ("ABUSE_LOCK", "maybe", False), ("ABUSE_LOCK", "", False), ("ABUSE_LOCK", "1", True)):
    os.environ[name] = bad
    ok(f"{name}={bad!r} counts as {want}", (G.locks() if name == "ABUSE_LOCK" else G.settings()[{"ABUSE_PER_SECOND": "per_second", "ABUSE_BURST": "burst", "ABUSE_LOCK_OVER": "lock_over"}[name]]) == want)
    del os.environ[name]
with open(os.path.join(ROOT, ".env.example"), encoding="utf-8") as f:
    text = f.read()
written = dict(re.findall(r"^(ABUSE_\w+)=(\S+)$", text, re.M))
import config_page  # noqa: E402
shown = {k: d for k, _g, _l, d, _h in config_page.READ_ONLY if k.startswith("ABUSE_")}
ok(".env.example and the Configuration page say the defaults that run, the lock off and its line not set", {**written, "ABUSE_LOCK": "0"} == shown == {
    "ABUSE_PER_SECOND": str(G.PER_SECOND), "ABUSE_BURST": str(G.BURST), "ABUSE_LOCK": "0", "ABUSE_LOCK_OVER": str(G.LOCK_OVER)} and "ABUSE_LOCK" not in written and "\n# ABUSE_LOCK=0\n" in text, (written, shown))


class Heard(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


heard = Heard()
G._log.addHandler(heard)
G._log.propagate = False
started, true_timer = [], threading.Timer


class Timer:
    """Stands for threading.Timer: started by hand."""
    def __init__(self, after, what):
        self.after, self.what = after, what

    def start(self):
        started.append(self)


class Audit:
    def __init__(self):
        self.rows = []

    def add(self, event, user="", target="", detail=""):
        self.rows.append((event, detail))

    def take(self):
        """The entries since the last look, and how many requests they count together."""
        rows, self.rows = self.rows, []
        return rows, sum(int(re.search(r": (\d+) refused", d)[1]) for _e, d in rows)


def gate_of():
    app, audit = Flask("lg-test-abuse-log"), Audit()
    g = app.extensions["abuse_gate"] = G.Gate(inner, {**CONF, "burst": 1}, clock=lambda: AT[0])
    G.record(app, audit, lambda who: f"ref-of-{len(who)}")
    return app, g, audit


def refuse(g, ip, n):
    """One request that may pass, then refused ones until n are."""
    while n:
        n -= call(g, ip)[0] == 429


def minute():
    AT[0] += 60
    started.pop().what()


AT = [T]
threading.Timer = Timer
try:
    app, g, audit = gate_of()
    refuse(g, ONE, 300)
    refuse(g, TWO, 300)
    ok("600 refusals: one line is on its way, a minute later", len(started) == 1 and started[0].after == 60 and not heard.lines and not audit.rows, len(started))
    minute()
    ok("...with their number and from how many addresses, and no address", len(heard.lines) == 1 and " 600 answered 429" in heard.lines[0]
       and heard.lines[0].endswith("addresses: 2") and "192.0.2" not in heard.lines[0], heard.lines)
    rows, n = audit.take()
    ok("the audit log: one entry for each address, with its number and reference, no address", n == 600 and [e for e, _d in rows] == ["visitor_slowed"] * 2
       and all(d.startswith("host ref-of-") and "192.0.2" not in d for _e, d in rows), rows)
    ok("...then nobody waits to write", not started and not g.telling)
    for _ in range(59):
        refuse(g, ONE, 10)
        minute()
    ok("59 minutes more: a line each, no second entry within the hour", len(heard.lines) == 60 and heard.lines[-1].endswith("addresses: 1") and not audit.rows, (len(heard.lines), audit.rows))
    minute()
    rows, n = audit.take()
    ok("...after the hour one entry with all 590, though the address is quiet by now", len(rows) == 1 and n == 590, rows)
    ok("...a quiet minute has no line", len(heard.lines) == 60 and not started, len(heard.lines))
    for i in range(1200):
        refuse(g, f"2001:db8:c:{i:x}::1", 1)
    ok("the book of slowed addresses has its fixed size", len(g.slowed) == G.BOOK, len(g.slowed))
    AT[0] += 3600
    minute()
    rows, n = audit.take()
    ok("1,200 addresses at once: 50 entries of their own and one for all others, every refusal in one of them", len(rows) == G.NAMED + 1 == 51 and n == 1200
       and rows[-1][1].startswith("other addresses: "), (len(rows), n))
    ok("...the line says there were more than it keeps apart", heard.lines[-1].endswith("addresses: 1000 or more"), heard.lines[-1])
    for i in range(300):
        refuse(g, f"2001:db8:d:{i:x}::1", 1)
    minute()
    ok("...more within the hour: no entry", not audit.rows and len(started) == 1, audit.rows)
    AT[0] += 3600
    minute()
    rows, n = audit.take()
    ok("...they come an hour later", n == 300 and len(rows) == 1, (len(rows), n))
    AT[0] += 3600
    g._due(AT[0])
    ok("...and the book is empty again", not g.slowed, len(g.slowed))
    got = G.numbers(app)
    ok("the Task monitor's numbers: no address among them", set(got) == {"per_second", "burst", "lock", "refused", "slowed", "went_on"} and got["refused"] == 2690, got)
finally:
    threading.Timer = true_timer
import audit_portal  # noqa: E402
ok("the Audit portal has words for that entry", "too many requests" in audit_portal.LABEL.get("visitor_slowed", "") and "visitor_slowed" in audit_portal.TAB_OF)
with open(os.path.join(ROOT, "app.py"), encoding="utf-8") as f:
    ok("the app hands its audit log over", 'abuse_gate.record(app, AUTH["audit"], host_refs.mark)' in f.read())
from gunicorn.config import Config  # noqa: E402
from gunicorn.glogging import Logger  # noqa: E402
kept_env = dict(os.environ)
quiet = runpy.run_path(os.path.join(ROOT, "gunicorn.conf.py")).get("logger_class")
os.environ.clear()
os.environ.update(kept_env)
cfg = Config()
cfg.set("logger_class", quiet)
ok("the service starts with the logger of gunicorn.conf.py", quiet is not None and issubclass(quiet, Logger) and cfg.logger_class is quiet, quiet)
written_lines, true_access = [], Logger.access
Logger.access = lambda _self, _resp, _req, environ, _time: written_lines.append(environ["PATH_INFO"])
try:
    log_ = quiet(cfg)
    for path, mark in (("/before", {}), ("/refused", {G.MARK: True}), ("/after", {})):
        log_.access(None, None, {"PATH_INFO": path, **mark}, None)
finally:
    Logger.access = true_access
ok("a refused request has no line in the journal, every other one has", written_lines == ["/before", "/after"], written_lines)
env = {"REMOTE_ADDR": ONE, "PATH_INFO": "/x", "REQUEST_METHOD": "GET", "HTTP_COOKIE": G.MARK + "=1", "HTTP_LG_ABUSE_GATE_REFUSED": "1"}
G.Gate(inner, CONF, clock=lambda: T)(env, lambda *_a: None)
ok("...and no visitor can ask for that", G.MARK not in env)
own = {}
for name in sorted(os.listdir(os.path.join(ROOT, "templates"))):
    if name.endswith(".html"):
        with open(os.path.join(ROOT, "templates", name), encoding="utf-8") as f:
            own[name] = len(re.findall(r"<script[^>]*\ssrc=|<link[^>]*rel=\"?stylesheet", f.read()))
ok("no page of ours names more than 45 files: with its data and flags below 100 requests, so 15 people may open one at once", own and max(own.values()) <= 45,
   sorted(own.items(), key=lambda x: -x[1])[:3])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
