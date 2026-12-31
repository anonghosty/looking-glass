#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The page asked for before the sign-in (page_asked.py): never in a web address, and opened after it.
1. signed out, a page that exists and one that does not get the same answer, byte for byte but for the sealed value, whose length is
   the same; where an answer differs is named
2. after the sign-in the page opens; anything that is no page of ours opens the start page; an old ?next= is not read
3. the cookie: altered, too old, of another installation, of a page too long; ended by signing in and out; two tabs
4. what may open: every address that answers a GET is placed, and opening each page that may open changes nothing
5. POST /welcome (the note of an ended session): the same judgement, with the form token
6. the rules that lock scanners count these visitors as before: they read the path and the status in Caddy's log and ask the list
   of our pages, never where the answer led
In-process on a temporary copy of the platform with made-up accounts; no database, no network.
Run: ./tests/check_page_asked.py"""
import collections
import json
import os
import re
import secrets
import sys
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-page-asked")
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", SIGNIN_CHECK="code", SLOW_REQUEST_S="0", ACCESS_MODE="private", VIEWER_NETWORKS="203.0.113.0/24")
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(PLAT)     # no database: decided before app is imported
import app as A  # noqa: E402
import auth  # noqa: E402
import page_asked as P  # noqa: E402
import visitor_memory as M  # noqa: E402
import visitors as V  # noqa: E402
from flask import request  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-page-asked-", dir=os.path.dirname(PLAT))
users, sessions, throttle, audit = (A.AUTH[k] for k in ("users", "sessions", "throttle", "audit"))
asked = A.AUTH["page_asked"]
for thing, filename in ((sessions, "sessions.json"), (throttle, "login_counters.json"), (A.AUTH["roles"], "roles.json"), (A.AUTH["setup"], "setup_code")):
    thing.path = os.path.join(tmp, filename)
users.path = os.path.join(tmp, "users.json")
audited = []
audit.add = lambda ev, **k: audited.append((ev, k))
_greet = A.app.jinja_env.globals.get("lg_greeting")          # who was greeted is noted: in the temporary folder
for _cell in getattr(_greet, "__closure__", None) or ():
    if type(_cell.cell_contents).__name__ == "Welcomed":
        _cell.cell_contents.path = os.path.join(tmp, "greetings.json")
WHO, PW = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "Steady-Harbour-Lantern-63!"
HASH, SECRET, UA = auth.generate_password_hash(PW), auth.totp_new_secret(), {"User-Agent": "lg-check-page-asked"}
MISSING = ("/no-such-page", "/.env", "/wp-login.php", "/findings/none/such", "/reports?id=1", "/static", "/api", "/a%20b")
TOO_LONG = "/findings?q=" + "a" * P.LONGEST


def browser():
    return A.app.test_client()


def fresh():
    """The made-up administrator with an unused code, and nobody locked."""
    with open(users.path, "w", encoding="utf-8") as fh:
        json.dump({"users": {WHO: {"hash": HASH, "role": "admin", "status": "active", "totp": SECRET, "changed": 0, "created": 1,
                                   "pw_set_at": int(time.time()), "profile": {"full_name": "Made Up"}}}}, fh)
    users.mtime = None
    users.all()
    throttle.fail.clear()


def value(r):
    """What the answer's cookie holds for the page, None without one."""
    found = [c.split(";", 1)[0].split("=", 1)[1] for c in r.headers.getlist("Set-Cookie") if c.split("=", 1)[0] in ("page", "__Host-page")]
    return found[0] if found else None


def sign_in(c, form="", **more):
    """(the last step's answer, the page that opens next as /welcome says it)."""
    fresh()
    c.post("/login" + form, data={"username": WHO, "password": PW, **more}, headers=UA)
    while not 1 <= time.time() % 30 <= 27:
        time.sleep(0.5)
    r = c.post("/login", data={"step": "mfa", "code": auth.totp_at(SECRET, int(time.time() // 30)), **more}, headers=UA)
    w = c.get("/welcome", headers=UA).get_data(as_text=True)
    m = re.search(r'data-place="([^"]*)"', w)
    return r, m.group(1).replace("&amp;", "&") if m else None


def after(*paths):
    c = browser()
    for p in paths:
        c.get(p, headers=UA)
    return sign_in(c)[1]


def whole(r):
    """An answer with everything in it, the sealed value as its length; the page policy's own random text and the time the cookie ends,
    which is another one a second later, left out."""
    v = value(r)
    plain = lambda x: re.sub(r"'nonce-[\w-]+'", "nonce", re.sub(r"Expires=\w{3}, \d\d \w{3} \d{4} [\d:]{8} GMT", "Expires", x))  # noqa: E731
    return r.status, [(k, plain(x.replace(v, f"({len(v)})") if v else x)) for k, x in r.headers], r.get_data()


def session_of(c):
    return auth._h(c.get_cookie("lg_session").value)


rules = sorted({r.rule for r in A.app.url_map.iter_rules() if "GET" in (r.methods or ()) and not r.rule.startswith(("/api/", "/static/"))})
sample = lambda rule: re.sub(r"<[^>]+>", "1", rule)  # noqa: E731

print("1. The same answer")
OURS = [sample(r) for r in rules if r not in auth.PUBLIC_PATHS] + ["/management?embed=1", "/findings?all=1", "/review/1", "/review/no-such"]


def groups(method, paths, **kw):
    """The different answers, each with the addresses that got it."""
    out = collections.defaultdict(list)
    for p in paths:
        out[repr(whole(browser().open(p, method=method, headers=UA, **kw)))].append(p)
    return dict(out)


def apart(got):
    """The groups in few words: how many addresses, one of them, and where its answer leaves the first one's."""
    first = next(iter(got))
    at = lambda k: next((i for i, (a, b) in enumerate(zip(first, k)) if a != b), 0)  # noqa: E731
    return [(len(v), v[0], k[max(0, at(k) - 30):at(k) + 60]) for k, v in got.items()]


for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
    got = groups(method, [*OURS, *MISSING, TOO_LONG])
    ok(f"{method}: {len(OURS)} pages of ours and {len(MISSING) + 1} others, one answer", len(got) == 1, apart(got))
got = groups("GET", [*OURS, *MISSING], base_url="https://localhost")
ok("…over HTTPS too", len(got) == 1, apart(got))
one = browser().get("/findings?x=1", headers=UA)
ok("it is a redirect to /login that names no page and is not kept", (one.status_code, one.headers["Location"], one.headers["Cache-Control"]) == (302, "/login", "no-store")
   and "findings" not in str(one.headers) + one.get_data(as_text=True), one.headers)
for url, name, secure in (("http://localhost", "page", False), ("https://localhost", "__Host-page", True)):
    r = browser().get("/findings", headers=UA, base_url=url)
    c = r.headers.getlist("Set-Cookie")
    ok(f"{name}: one cookie, HttpOnly, SameSite=Strict, for this site alone, {P.KEEP_S} seconds", len(c) == 1 and c[0].startswith(name + "=") and "HttpOnly" in c[0]
       and "SameSite=Strict" in c[0] and "Path=/" in c[0] and "Domain" not in c[0] and f"Max-Age={P.KEEP_S}" in c[0] and ("Secure" in c[0]) == secure, c)
for what, paths, status in (("/static/", ("/static/js/app.js", "/static/none.js"), 404), ("/api/", ("/api/findings", "/api/none", "/api/stats?all=1"), 401)):
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        got = groups(method, paths)
        ok(f"{method} under {what}: its own answer ({status}) without the cookie, the same for what exists and what does not", len(got) == 1 and f"'{status} " in next(iter(got))
           and "Set-Cookie" not in next(iter(got)), got)
FAR = {"environ_base": {"REMOTE_ADDR": "203.0.113.9"}}
TAKES = {r.rule: r.methods for r in A.app.url_map.iter_rules() if r.rule in auth.PUBLIC_PATHS}
for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):      # OPTIONS and HEAD are asked as GET (head_as_get.py)
    closed = [p for p in TAKES if method not in TAKES[p] or p in ("/healthz", "/logout", "/login/passkey-options")]
    got = groups(method, ["/none", *closed], **FAR)
    ok(f"{method} to an open address that does not take it, and to health, log-out and the passkey step without one: as a page that does not exist ({len(closed)})",
       len(closed) > 2 and len(got) == 1, apart(got))
c = browser()
for name in ("lg_step", "lg_session"):
    c.set_cookie(name, "made-up")
got = {repr(whole(c.post(p, headers=UA, **FAR))) for p in ("/none", "/login/passkey-options", "/logout")}
ok("…with a made-up step and session cookie too", len(got) == 1, got)
with mock.patch.object(auth, "MethodNotAllowed", ()):
    ok("planted: with the framework's own answer to a wrong method the passkey step is found", len(groups("GET", ["/none", "/login/passkey-options"], **FAR)) == 2)
everywhere = [*OURS, *auth.PUBLIC_PATHS, *MISSING, TOO_LONG]
for what, method, more in (("from an address that may not connect", "GET", {"environ_base": {"REMOTE_ADDR": "198.51.100.9"}}),
                           ("sent by a form of another site", "POST", {"environ_base": {"REMOTE_ADDR": "203.0.113.10"}, "headers": {**UA, "Origin": "https://evil.example"}})):
    seen = collections.defaultdict(list)
    for p in everywhere:
        seen[repr(whole(browser().open(p, method=method, **{"headers": UA, **more})))].append(p)
    ok(f"refused, {what}: one answer for {len(everywhere)} addresses, ours, open to everybody or none", len(seen) == 1 and "'403 " in next(iter(seen)), apart(seen))
open_here = [p for p in auth.PUBLIC_PATHS if p not in ("/logout", "/login/passkey-options")]
own = {p: browser().get(p, headers=UA, environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code for p in open_here}
ok("the only addresses with an answer of their own are the pages of the sign-in, the tab's icon, and health for this computer", all(value(browser().get(p, headers=UA, environ_base={"REMOTE_ADDR": "127.0.0.1"})) is None for p in own), own)


def telling(resp):
    if request.path == "/findings":
        resp.headers["X-Made-Up"] = "1"
    return resp


later = A.app.after_request_funcs.setdefault(None, [])
later.append(telling)
ok("planted: one header more on one page of ours is found", len(groups("GET", ["/findings", "/none"])) == 2)
later.remove(telling)

print("2. After the sign-in")
c = browser()
c.get("/findings?q=two%20words&x=1", headers=UA)
r, place = sign_in(c)
ok("the page asked for opens, its query with it; the address names none", r.status_code == 302 and r.headers["Location"] == "/welcome" and place == "/findings?q=two%20words&x=1", (r.status_code, r.headers.get("Location"), place))
for p in ("/no-such-page", "/.env", "/logout", "/login", "/healthz", "/static/js/app.js", "/api/findings", "/welcome", "/organisation/logo", "/intel/1", "/login/passkey-options", "/advisory/1/file/a/1", "/review/1/report", "/findings/", TOO_LONG):
    got = after(p)
    ok(f"{p[:40]}: the start page", got in ("", "/"), got)
ok("nothing asked for: the start page", after() == "")
c = browser()
_r, place = sign_in(c, "?next=//evil.example/x", next="/findings")
ok("an old next=, in the address or the form: not read", place == "", place)
for bad in ("//evil.example/x", "/\\evil.example", "https://evil.example/", "javascript:alert(1)", "/\t/evil.example", " /findings", "/findings\n", "", None, 7, ["/findings"]):
    ok(f"judged {bad!r}: the start page", asked.judge(bad) == "/", asked.judge(bad))
    if isinstance(bad, str) and bad:
        ok("…sealed by ourselves too", asked.unseal(asked.seal(bad)) == "/")
page = browser().get("/login?next=/findings&form=signin", headers=UA).get_data(as_text=True)
ok("the sign-in page has no field for it and repeats nothing", 'name="next"' not in page and "/findings" not in page)
ok("an icon the browser asks for by itself does not take its place", after("/findings", "/apple-touch-icon.png") == "/findings")

print("3. The cookie")
two = [asked.seal("/findings") for _ in range(2)]
ok("encrypted: the page cannot be read in it, and the same page never looks the same", two[0] != two[1] and not any(b"findings" in P.base64.urlsafe_b64decode(v) for v in two))
ok("one length for every page, the longest and one too long", len({len(asked.seal(p)) for p in ("", "/", "/findings", "/" + "é" * 300, "/" + "a" * (P.LONGEST - 1), TOO_LONG)}) == 1)
ok("…and it fits a browser's limit", len(two[0]) < 4000, len(two[0]))
ok("ours is read", asked.unseal(two[0]) == "/findings")
bent = [two[0][:i] + ("A" if two[0][i] != "A" else "B") + two[0][i + 1:] for i in range(0, len(two[0]) - 4, 41)]
ok("altered anywhere: not read", [asked.unseal(v) for v in bent] == [None] * len(bent))
ok("cut, empty, no text of ours: not read", [asked.unseal(v) for v in (two[0][:-4], two[0][:20], "", None, "made-up", "é", "/findings")] == [None] * 7)
other = P.Asked(A.app.url_map, auth.PUBLIC_PATHS, time.time)
ok("of another installation: not read", asked.unseal(other.seal("/findings")) is None and other.unseal(other.seal("/findings")) == "/findings")
two, real, at = [asked.seal("/findings")], asked.now, time.time()
for seconds, want in ((P.KEEP_S - 5, "/findings"), (P.KEEP_S + 2, None), (-60, None)):
    asked.now = lambda s=seconds: at + s
    got = asked.unseal(two[0])
    asked.now = real
    ok(f"{seconds} seconds later: {want or 'not read'}", got == want, got)
c = browser()
c.get("/findings", headers=UA)
c.set_cookie("page", bent[0])
ok("an altered one at the sign-in: the start page", sign_in(c)[1] == "")
c = browser()
c.get("/findings", headers=UA)
r, _place = sign_in(c)
ended = lambda r: [x for x in r.headers.getlist("Set-Cookie") if x.startswith("page=") and "Max-Age=0" in x]  # noqa: E731
ok("signing in ends it", len(ended(r)) == 1, r.headers.getlist("Set-Cookie"))
key = session_of(c)
r = c.post("/logout", data={"csrf_token": sessions.s[key]["csrf"]}, headers=UA)
ok("signing out ends it", len(ended(r)) == 1 and not sessions.s.get(key), r.headers.getlist("Set-Cookie"))
ok("two tabs: the page asked for last opens", after("/findings", "/unusual") == "/unusual")
ok("…and the next sign-in does not open it again", sign_in(c)[1] == "")

print("4. What may open")
MAY = """/ /account /activity /admin /advisory /advisory/<fid> /audit /combinations /definitions /findings /incident /intelligence
    /management /network-communications /publicly-accessible-services /review/<fid> /security /services /settings /unusual""".split()
reports = sorted(r for r in rules if "activity" in r and r not in MAY and r not in P.NOT_PAGES)      # the pages of an activity report (visitor_reports.PAGES)
opens = lambda judge: sorted(r for r in rules if r == "/" or judge(sample(r)) != "/")  # noqa: E731
ok("every address of ours that answers a GET is placed: a page that may open, or named as none", opens(asked.judge) == sorted([*MAY, *reports]), set(opens(asked.judge)) ^ {*MAY, *reports})
ok("…and what is named exists", set(rules) >= P.NOT_PAGES, P.NOT_PAGES - set(rules))
kept, P.NOT_PAGES = P.NOT_PAGES, frozenset()
bare = P.Asked(A.app.url_map, (), time.time)
ok("planted: without the two lists log-out and the downloads would open, and are found", {"/logout", "/review/<fid>/report", "/advisory/<fid>/file/<ref>/<n>"} <= set(opens(bare.judge)) - {*MAY, *reports})
P.NOT_PAGES = kept
c = browser()
sign_in(c)
guard = lg_inproc.guard(tmp, "check_page_asked")             # from here on every write outside the temporary folder is refused and counted
with open(users.path, "rb") as fh:
    accounts = fh.read()
may, acts = opens(asked.judge), {}
for rule in [r for r in rules if r not in auth.PUBLIC_PATHS]:
    audited.clear()
    guard.refused.clear()
    held = set(sessions.s)
    try:
        status = c.get(sample(rule), headers=UA).status_code
    except Exception as e:                                       # noqa: BLE001  a refused write reaches here
        status = type(e).__name__
    with open(users.path, "rb") as fh:
        same = fh.read() == accounts
    wrote = [x for x in guard.refused if x != "a network connection"]      # reading: there is no database here
    if audited or wrote or not same or set(sessions.s) != held:
        acts[rule] = (status, list(audited), wrote)
    if rule in may:
        ok(f"{rule}: opened ({status}), and nothing is changed or written down", rule not in acts, acts.get(rule))
print("  pages that write something when they are opened: " + ", ".join(f"{r} ({', '.join(ev for ev, _ in a[1]) or a[2]})" for r, a in acts.items()))
ok("…every page of ours that does is named as none to open; the walk sees one that does (/intel/<code>)", "/intel/<code>" in acts and set(acts) <= P.NOT_PAGES, acts)

print("5. The note of an ended session")
csrf = sessions.s[session_of(c)]["csrf"]
judged = lambda place, tok=csrf, who=c: who.post("/welcome", json={"place": place}, headers={**UA, "X-CSRF-Token": tok})  # noqa: E731
ok("a page of ours comes back with its \"#\" part", judged("/findings?x=1#f7").json == {"place": "/findings?x=1#f7"})
for bad in ("/none", "//evil.example", "/\\evil.example", "/logout", "/api/me", "/review/1/report#x", None, ["/findings"]):
    ok(f"{bad!r}: the start page", judged(bad).json == {"place": "/"})
ok("without the form token, or with a wrong one: refused", [judged("/findings", t).status_code for t in ("", "made-up")] == [403, 403])
r = judged("/findings", who=browser())
ok("signed out: the redirect everybody gets", whole(r) == whole(browser().post("/none", json={}, headers=UA)), whole(r))

print("6. The locks for scanners")
ONE, NOW = "192.0.2.10", 1_800_000_000.0
M.public = lambda ip: ip.startswith("192.0.2.")              # the addresses of examples stand for public ones here
ours = A.FEATURES["visitor_memory"]["memory"].exists


def judged_by_the_rules(paths, exists=ours, led=False):
    """The state of the visitor after these requests, from the lines Caddy would write of the answers given now."""
    m = M.Memory(tempfile.mkdtemp(prefix="data-", dir=tmp), exists, lambda since: set(), lambda ip: False, lambda: True)
    lines = []
    for i, p in enumerate(paths):
        r = browser().get(p, headers=UA)
        lines.append(V.Event(NOW + i, ONE, "GET", r.headers["Location"] if led else p.split("?")[0], r.status_code, None, None, "made-up-program/1", "", "", "alone"))
    m.learn(lines, NOW + 60, NOW + 50)
    r = m.read()["by"].get(ONE)
    return None if r is None else r["state"] if m.locked(r, NOW + 50) else "watch"


THREE, OURS = ["/none-1", "/none-2?x=1", "/none-3"], ["/findings", "/unusual", "/admin"]
for what, paths, want in (("three pages that do not exist", THREE, "good"), ("two", THREE[:2], "watch"), ("three pages of ours: the lock must not tell them apart", OURS, "good"), ("two of ours", OURS[:2], "watch"), ("two and one", [*OURS[:2], THREE[0]], "good"),
                          ("the pages before the sign-in", ["/login", "/register", "/forgot"], None),
                          ("/.env, once", ["/.env"], "good"), ("/wp-login.php, once", ["/wp-login.php"], "time"), ("three files of other systems", ["/a.sql", "/b.php", "/c.bak"], "good")):
    got = judged_by_the_rules(paths)
    ok(f"signed out, {what}: {want or 'nothing noted'}", got == want, got)
pages, M.PAGES = M.PAGES, ("file", "missing")
ok("planted: a rule that counts only pages that do not exist would tell them apart", (judged_by_the_rules(THREE), judged_by_the_rules(OURS)) == ("good", "watch"))
M.PAGES = pages
ok("planted: reading where the answer led, not what was asked, would count none", judged_by_the_rules(THREE, led=True) is None)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
