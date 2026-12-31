#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""What someone not signed in can learn about the server (neutral.py, anti-fingerprinting, the user 2026-11-18/19).
1. every answer a signed-out visitor can get (sign-in, reset and account pages, a missing page, a page that needs
   sign-in, the platform's files, the API) names no product, framework or library version: no "Looking Glass",
   "Shadowserver", "Flask", "Werkzeug", "gunicorn", "deck.gl", "mapbox", "unpkg", no "Redirecting..." page, no HTML
   comment; the sign-in pages' JavaScript and CSS read whole, and without a comment (comment_strip.py); standard
   status lines ("302 Found"); the short policy before sign-in;
2. no file is served signed out, services.css and the ten files the sign-in pages loaded before included (the sign-in
   pages carry their styles, scripts and globe in the page: signin_assets.py, anti-fingerprinting A, 2026-12-08), and
   the sign-in pages name no "lg-" class, animation or global; signed in, every file is (any role); file tags are
   neutral and answered 304 as before; /welcome's globe fetches its land file with the session (2b);
3. /healthz answers this computer only; behind a proxy, the app port asked without X-Forwarded-For answers the plain
   400 page (proxy_guard.py, n22);
4. the sign-in pages: no logo and no image at all; no name by default, not even the organisation's; only the sign-in
   page name an administrator sets (signin_name.py; its route is checked in tests/check_signin_name.py);
5. the certificate script names no product.
The real app is only read from (GET); the setting and /healthz are checked on a throwaway app with a scratch folder.
Usage: tests/check_fingerprint.py"""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-fingerprint")   # every write lands in a temporary copy of the platform
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.setdefault("LG_QUIET", "1")

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:220]}]" if info else ""), flush=True)


GIVEAWAY = re.compile(r"looking ?glass|shadowserver|werkzeug|flask|gunicorn|deck\.gl|mapbox|unpkg|redirecting\.\.\.|<!--", re.I)

print("1. What a signed-out visitor gets")
import app as A  # noqa: E402
import auth  # noqa: E402
c = A.app.test_client()
ENV = {"REMOTE_ADDR": "127.0.0.1"}
if os.environ.get("TRUST_PROXY") == "1":     # behind Caddy: say who the visitor is, as a check script must (proxy_guard.py)
    ENV["HTTP_X_FORWARDED_FOR"] = "127.0.0.1"
paths = ["/login", "/login?form=signin", "/forgot", "/nope", "/settings", "/definitions", "/api/stats", "/favicon.ico",
         "/static/js/app.js", "/static/js/loader.js", "/static/css/services.css", "/static/img/logo-mark.svg", "/static/../.env"]
# the files the sign-in pages loaded until anti-fingerprinting A (2026-12-08), served to anyone then
FORMER = ["/static/" + f for f in ("css/app.css", "css/auth.css", "css/pw-meter.css", "js/auth-bg.js", "js/lg-select.js",
                                   "js/auth-card.js", "js/enrol.js", "js/auth-turn.js", "js/auth-passkey.js", "data/land-110m.json")]
paths += FORMER + sorted(auth.PUBLIC_STATIC)
seen = {}
for p in paths:
    r = c.get(p, environ_base=ENV)
    head = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
    body = r.get_data(as_text=True) if (r.mimetype or "").startswith(("text/", "application/json", "image/svg")) else ""
    # the sign-in pages' own files are read whole: served without their comments (comment_strip.py, 2026-12-08)
    if p.endswith(".json"):
        body = ""                                           # the world map's outline: numbers only
    seen[p] = (r.status, r.status_code, head, body)
bad = {p: GIVEAWAY.search(h + "\n" + b).group(0) for p, (_, _, h, b) in seen.items() if GIVEAWAY.search(h + "\n" + b)}
ok("no answer names the product, its framework or a library (headers and pages)", not bad, bad)
import comment_strip  # noqa: E402
_lb = seen["/login"][3]
_js = re.findall(r'<script nonce="[^"]*">(.*?)</script>', _lb, re.S)
_css = re.findall(r'<style nonce="[^"]*">(.*?)</style>', _lb, re.S)
cm = [x[:60] for x in _js if comment_strip.strip_js(x) != x] + [x[:60] for x in _css if "/*" in x]
ok("the sign-in page's JavaScript and CSS (in the page since A) come without a comment (the maintainer, 2026-12-08: "
   "developer tools showed them)", bool(_js) and bool(_css) and not cm and "SPDX" not in _lb, cm)
from http import HTTPStatus  # noqa: E402
reasons = {p: s for p, (s, code, _, _) in seen.items() if s != f"{code} {HTTPStatus(code).phrase}"}
ok("standard status lines (\"302 Found\", not the framework's \"302 FOUND\")", not reasons and seen["/settings"][0] == "302 Found", reasons or seen["/settings"][0])
ok("a redirect has no page of its own (no \"Redirecting...\")", seen["/settings"][1] == 302 and not seen["/settings"][3].strip())
ok("a missing page is a plain \"Not Found\"", seen["/nope"][1] in (302, 404) and seen["/favicon.ico"][1] == 404
   and "Not Found" in seen["/favicon.ico"][3] and "requested URL" not in seen["/favicon.ico"][3])
csp = dict(c.get("/login", environ_base=ENV).headers).get("Content-Security-Policy", "")
ok("before sign-in, a short policy naming no outside library", "script-src 'self' 'nonce-" in csp and "mapbox" not in csp and "deck.gl" not in csp
   and "qrcode" not in csp and "cdnjs" not in csp, csp)
print("1a. The page policy only on pages (anti-fingerprinting D, 2026-12-08)")
import security  # noqa: E402
pol = {}
for p in paths:
    r = c.get(p, environ_base=ENV)
    doc = (r.mimetype or "") in security.DOCUMENT_TYPES and not 300 <= r.status_code < 400
    has = ("Content-Security-Policy" in r.headers, "Permissions-Policy" in r.headers)
    if has != (doc, doc):
        pol[p] = (r.status_code, r.mimetype, has)
ok("signed out: CSP and Permissions-Policy on every page answer and on nothing else (redirects, JSON, files, plain "
   "errors)", not pol, pol)
ok("…the sign-in page has both", "Content-Security-Policy" in c.get("/login", environ_base=ENV).headers
   and "Permissions-Policy" in c.get("/login", environ_base=ENV).headers)
_r = c.get("/settings", environ_base=ENV)
ok("…a redirect (/settings, signed out) has neither, and keeps nosniff and framing refused", _r.status_code == 302
   and "Content-Security-Policy" not in _r.headers and "Permissions-Policy" not in _r.headers
   and _r.headers.get("X-Content-Type-Options") == "nosniff" and _r.headers.get("X-Frame-Options") == "DENY", dict(_r.headers))
print("1b. HEAD is answered as GET (anti-fingerprinting B, 2026-12-08: HEAD /login answered 401 where GET answers 200)")
import head_as_get  # noqa: E402
_w, _found = A.app.wsgi_app, False
for _ in range(6):                                      # the proxy guard and ProxyFix may wrap it (TRUST_PROXY=1)
    if isinstance(_w, head_as_get.HeadAsGet):
        _found = True
        break
    _w = getattr(_w, "inner", None) or getattr(_w, "app", None)
ok("the app is wrapped by the HEAD-as-GET guard", _found)
diff = {}
for p in paths:
    g_, h_ = c.get(p, environ_base=ENV), c.head(p, environ_base=ENV)
    skip = {"Date", "Set-Cookie", "Content-Security-Policy", "Content-Length", "ETag", "Last-Modified"}
    gh = {k: v for k, v in g_.headers.items() if k not in skip}
    hh = {k: v for k, v in h_.headers.items() if k not in skip}
    if g_.status != h_.status or gh != hh or h_.get_data():
        diff[p] = (g_.status, h_.status, sorted(set(gh.items()) ^ set(hh.items()))[:3], len(h_.get_data()))
ok("every signed-out path: HEAD has the GET's status and headers, and no body", not diff, diff)
g_, h_ = c.get("/login", environ_base=ENV), c.head("/login", environ_base=ENV)
ok("HEAD /login is 200 like GET (was 401)", g_.status_code == 200 and h_.status_code == 200, (g_.status_code, h_.status_code))
ok("…with the GET's Content-Length", h_.headers.get("Content-Length") == g_.headers.get("Content-Length")
   or not g_.headers.get("Content-Length"), (g_.headers.get("Content-Length"), h_.headers.get("Content-Length")))
probe = {"n": 0}


def _probe(environ, start_response):
    def body():
        probe["n"] += 1
        yield b"x"
    probe["method"] = environ["REQUEST_METHOD"]
    start_response("200 OK", [("Content-Type", "text/plain")])
    return body()


hg = head_as_get.HeadAsGet(_probe)
out = hg({"REQUEST_METHOD": "HEAD"}, lambda s, h: None)
ok("a HEAD body is closed, never produced (a download is not built for HEAD)", list(out) == [] and probe["n"] == 0, probe)
ok("…and the view saw a GET", probe.get("method") == "GET", probe)
probe.clear(); probe["n"] = 0
ok("other methods pass untouched", list(hg({"REQUEST_METHOD": "POST"}, lambda s, h: None)) == [b"x"] and probe.get("method") == "POST", probe)

def _long(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain"), ("content-length", "5")], None)
    return [b"12345"]


told = {}
for m in ("HEAD", "OPTIONS"):
    came = b"".join(head_as_get.HeadAsGet(_long)({"REQUEST_METHOD": m}, lambda s, h, *_x, m=m: told.update({m: dict(h)["content-length"]})))
    told[m] = (told[m], len(came))
ok("the length announced without a body: HEAD the GET's, OPTIONS 0 (a client waits for what is announced)", told == {"HEAD": ("5", 0), "OPTIONS": ("0", 0)}, told)
wrong = {}
for p in paths:
    g_, h_, o_ = (c.open(p, method=m, environ_base=ENV) for m in ("GET", "HEAD", "OPTIONS"))
    said = [x.headers.get("Content-Length") for x in (g_, h_, o_)]
    came = [len(x.get_data()) for x in (g_, h_, o_)]
    if came[1:] != [0, 0] or said[1] not in (None, str(came[0])) or said[2] not in (None, "0"):
        wrong[p] = (said, came)
ok("every signed-out path: HEAD announces the bytes the GET brings, OPTIONS those it brings itself, none", len(paths) > 5 and not wrong, wrong)
opt = {}
for p in ("/login", "/api/stats", "/nope", "/static/js/app.js") + tuple(sorted(auth.PUBLIC_STATIC))[:1]:
    o_, h_ = c.open(p, method="OPTIONS", environ_base=ENV), c.head(p, environ_base=ENV)
    skip = {"Date", "Set-Cookie", "Content-Security-Policy", "Content-Length", "ETag", "Last-Modified"}      # the length: the row above
    if o_.status != h_.status or "Allow" in o_.headers or o_.get_data() or \
            {k: v for k, v in o_.headers.items() if k not in skip} != {k: v for k, v in h_.headers.items() if k not in skip}:
        opt[p] = (o_.status, h_.status, o_.headers.get("Allow"))
ok("OPTIONS is answered as HEAD (the GET's status and headers, no body) and lists no methods (no Allow)", not opt, opt)


def _snap(root):
    """Every data file's size and modification time (what a request could have changed)."""
    out = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            q = os.path.join(dp, fn)
            try:
                st = os.stat(q)
                out[q] = (st.st_size, st.st_mtime_ns)
            except OSError:
                pass
    return out


def _changed(a, b):
    return {k for k in set(a) | set(b) if a.get(k) != b.get(k)}


# RULE (private review 2026-12-08): a HEAD (or OPTIONS) never takes a route's change path. Before head_as_get.py,
# 15 views that branch on request.method == "GET" sent HEAD down their POST path, where the CSRF check counts HEAD as
# safe. Signed in as an administrator, a HEAD to every page that takes both GET and POST changes no more than the GET
# does, and answers as the GET.
akey = open(os.path.join(PLAT, "data", "automation.key")).read().strip() if os.path.exists(os.path.join(PLAT, "data", "automation.key")) else ""
if akey:
    AH = {"X-LG-Automation": akey}
    both = sorted(r.rule for r in A.app.url_map.iter_rules() if {"GET", "POST"} <= (r.methods or set()) and "<" not in r.rule)
    data_dir = os.path.join(PLAT, "data")
    worse, waits = {}, {}
    for p in both:
        s0 = _snap(data_dir); g_ = c.get(p, environ_base=ENV, headers=AH); s1 = _snap(data_dir)
        h_ = c.head(p, environ_base=ENV, headers=AH); s2 = _snap(data_dir)
        extra = _changed(s1, s2) - _changed(s0, s1)
        if g_.status_code != h_.status_code or h_.get_data() or extra:
            worse[p] = (g_.status_code, h_.status_code, sorted(os.path.relpath(x, data_dir) for x in extra)[:3])
        o_ = c.open(p, method="OPTIONS", environ_base=ENV, headers=AH)
        if o_.get_data() or o_.headers.get("Content-Length") not in (None, "0"):
            waits[p] = o_.headers.get("Content-Length")
    ok(f"signed in as an administrator, HEAD to each of the {len(both)} GET+POST pages changes nothing a GET does not, "
       "and answers as the GET", len(both) >= 15 and not worse, worse or len(both))
    ok("...OPTIONS to each of them announces no byte it does not bring", not waits, waits)
else:
    ok("HEAD changes nothing on GET+POST pages: needs data/automation.key in the platform copy (none here)", False)

print("2. The platform's files")
not_public = [p for p in ["/static/js/app.js", "/static/js/loader.js", "/static/css/services.css", "/static/img/logo-mark.svg"]
              + FORMER if seen[p][1] != 404]
ok("signed out, no file under /static/ answers (404): the platform's files, services.css, and the ten the sign-in "
   "pages loaded before A", not not_public, not_public)
ok("…auth.PUBLIC_STATIC is empty (anti-fingerprinting A)", not auth.PUBLIC_STATIC, sorted(auth.PUBLIC_STATIC))
LGNAME = re.compile(r"(?<![\w$-])(?:lgs?-|lgs(?![\w-])|lg[A-Z]|LG[A-Z]|lg\.[a-z])")
_views = {}
for p in ("/login", "/login?form=signin", "/register", "/forgot"):
    _b = c.get(p, environ_base=ENV).get_data(as_text=True)
    _views[p] = ("/static/" in _b, sorted(set(LGNAME.findall(_b)))[:5], "<style nonce=" in _b)
ok("the sign-in pages load nothing from /static/, name no \"lg-\" class, animation or global, and carry their style",
   all(not a and not b and st for a, b, st in _views.values()), _views)
ok("path traversal still refused", seen["/static/../.env"][1] in (400, 404))
key = open(os.path.join(PLAT, "data", "automation.key")).read().strip() if os.path.exists(os.path.join(PLAT, "data", "automation.key")) else ""
if key:
    r = c.get("/static/js/app.js", environ_base=ENV, headers={"X-LG-Automation": key})
    tag = r.headers.get("ETag", "")
    ok("signed in, every file is served", r.status_code == 200 and len(r.get_data()) > 1000, r.status_code)
    ok("…with a neutral file tag (not the framework's mtime-size-checksum)", re.fullmatch(r'"[0-9a-f]{24}"', tag or "") is not None, tag)
    r2 = c.get("/static/js/app.js", environ_base=ENV, headers={"X-LG-Automation": key, "If-None-Match": tag})
    ok("…and a browser that has it gets 304 as before", r2.status_code == 304 and not r2.get_data(), r2.status_code)
    ok("…a script, signed in: no page policy", "Content-Security-Policy" not in r.headers and "Permissions-Policy" not in r.headers)
    rs = c.get("/static/img/logo-mark.svg", environ_base=ENV, headers={"X-LG-Automation": key})
    ok("…an SVG, signed in: the full policy (an SVG opened on its own can run script)", rs.status_code == 200 and
       "script-src" in rs.headers.get("Content-Security-Policy", "") and "Permissions-Policy" in rs.headers, rs.status_code)
else:
    # auth.install makes the key in the copy's data/ when there is none, so this is never a skip (as part 1's HEAD row)
    ok("signed in, every file is served: needs data/automation.key in the platform copy (none here)", False)
ok("the restricted roles reach files before their path lists are checked", "if p.startswith(\"/static/\"):\n                    return None" in open(os.path.join(HERE, "auth.py"), encoding="utf-8").read())

print("2b. The globe on /welcome (signed in, no land data block) fetches its land file with the session (2026-12-15)")
# auth-bg.js fetched it with credentials "omit": no cookie went, so the signed-in page got the signed-out 404 and the
# dive showed no continents
import base64  # noqa: E402
import hashlib  # noqa: E402
import page_harness as PH  # noqa: E402   (the page file that ships: the held copy in $LG_HELD_DIR when there is one)
_bg = PH.page_src("auth-bg.js")
_fetch = re.search(r"fetch\(LAND_URL,\s*\{([^}]*)\}", _bg)
_cred = re.search(r'credentials:\s*"([^"]+)"', _fetch.group(1)) if _fetch else None
_cred = _cred.group(1) if _cred else None
_sri = re.search(r'LAND_SRI\s*=\s*"sha384-([^"]+)"', _bg)
_integ = bool(_fetch) and re.search(r"(?<![\w$])integrity:\s*LAND_SRI\s*(?:,|$)", _fetch.group(1).strip()) is not None
ok("auth-bg.js fetches the land file with credentials \"same-origin\" (the session cookie goes with it) and "
   "integrity: LAND_SRI (the browser checks the file against the pinned hash)",
   _cred == "same-origin" and _integ, (_cred, "integrity: LAND_SRI" if _integ else "no integrity: LAND_SRI"))
LAND = "/static/data/land-110m.json"
_UA = "lg-check-fingerprint-welcome"
_WENV = dict(ENV, HTTP_USER_AGENT=_UA)
_wtmp = tempfile.mkdtemp(prefix="lg-fingerprint-welcome-", dir=os.path.dirname(PLAT))   # inside the copy, as below
_sc = lg_inproc.accounts(A, auth, _wtmp, auth.CHECK_PREFIX + "fpwelcome", _UA, ["admin"])["admin"][0]
_w = _sc.get("/welcome", environ_base=_WENV)
_wb = _w.get_data(as_text=True)
ok("signed in, /welcome loads auth-bg.js and carries no land data block (so the page fetches the file)",
   _w.status_code == 200 and "js/auth-bg.js" in _wb and 'type="application/json"' not in _wb, _w.status_code)
# the fetch as the page makes it: same origin, mode cors; a browser sends the session cookie for "same-origin" and
# "include", never for "omit"
_FH = {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
_r = (_sc if _cred in ("same-origin", "include") else A.app.test_client()).get(LAND, environ_base=_WENV, headers=_FH)
_got = base64.b64encode(hashlib.sha384(_r.get_data()).digest()).decode() if _r.status_code == 200 else None
ok("…that fetch answers 200 with the file the integrity hash pins (LAND_SRI)",
   _r.status_code == 200 and bool(_sri) and _got == _sri.group(1), _r.status_code)
_n = A.app.test_client().get(LAND, environ_base=_WENV, headers=_FH)
ok("…the same request without a credential still answers 404", _n.status_code == 404, _n.status_code)

print("3-4. /healthz and the sign-in pages' logo (a throwaway app)")
from flask import Flask, g, render_template_string  # noqa: E402
import neutral as N  # noqa: E402
import signin_name as SN  # noqa: E402
from organisation import Organisation  # noqa: E402
tmp = tempfile.mkdtemp(prefix="lg-fingerprint-", dir=os.path.dirname(PLAT))   # inside the copy: its watcher removes it
fa = Flask("fp-check")
who = {"user": "", "perms": set(), "csrf": True, "fresh": True}
audit = []


class Audit:
    def add(self, kind, **kw):
        audit.append((kind, kw))


@fa.before_request
def _u():
    g.user = {"user": who["user"]} if who["user"] else None


@fa.route("/healthz")
def _hz():
    return {"ok": True}


@fa.route("/register/enrol")
def _enrol():
    return '<script nonce="x">var qrcode=function(){}</script>'


org = Organisation(os.path.join(tmp, "data", "organisation.json"))
api = N.install(fa, {"base_dir": tmp, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: who["csrf"],
                     "fresh": lambda: who["fresh"], "audit": Audit(), "org": org})
sn = SN.install(fa, {"base_dir": tmp, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: who["csrf"],
                     "fresh": lambda: who["fresh"], "audit": Audit()})["store"]
fc = fa.test_client()
ok("/healthz answers this computer", fc.get("/healthz", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 200)
r = fc.get("/healthz", environ_base={"REMOTE_ADDR": "192.0.2.9"})
ok("…and nobody else (a plain \"Not Found\")", r.status_code == 404 and "ok" not in r.get_data(as_text=True))
ok("the authenticator set-up page (its QR library in the page) names no outside script either (2026-12-11)",
   "qrcode" not in fc.get("/register/enrol").headers.get("Content-Security-Policy", "")
   and "cdnjs" not in fc.get("/register/enrol").headers.get("Content-Security-Policy", "x cdnjs"))
# the app port asked on this computer without X-Forwarded-For behind a proxy (proxy_guard.py, n22 2026-12-08: the
# refusal named the product, the setting, the header and the docs page)
import proxy_guard  # noqa: E402
pg = Flask("fp-proxy")
pg.add_url_rule("/x", "x", lambda: "x")
N.install(pg, {"base_dir": tmp, "has_perm": lambda p: False, "csrf_ok": lambda: True, "fresh": lambda: True,
               "audit": Audit(), "org": org})
proxy_guard.install(pg, True)
r = pg.test_client().get("/x", environ_base={"REMOTE_ADDR": "127.0.0.1"})
_all = "\n".join(f"{k}: {v}" for k, v in r.headers.items()) + "\n" + r.get_data(as_text=True)
_words = [w for w in ("Looking Glass", "TRUST_PROXY", "Forwarded", "docs/", "INSTALLATION") if w.lower() in _all.lower()]
ok("the app port without X-Forwarded-For (behind a proxy): the plain 400 page, naming no product, setting, header or "
   "docs page", r.status_code == 400 and r.get_data(as_text=True) == N.plain_page(400) and not _words
   and not GIVEAWAY.search(_all), (r.status_code, _words))
TPL ="{{ signin_logo | default('') }}|{{ signin_org | default('') }}|{{ signin_name }}"


def look():
    with fa.test_request_context("/login"):
        fa.preprocess_request()
        return render_template_string(TPL)


# no logo before sign-in at all (the user, 2026-11-19: "it eradicates the image fingerprint"): the name only
ok("nothing set: no name and no logo", look() == "||", look())
png = b"\x89PNG\r\n\x1a\n" + b"0" * 64
org.save("Made-up CSIRT", (png, "image/png"))
# the sign-in page name is its own setting (the user, 2026-12-08): the organisation's name and logo stay off the page
ok("an organisation with a name and a logo: neither is on the sign-in pages", look() == "||", look())
sn.save("Front door")
ok("the sign-in page name an administrator set: that name only", look() == "||Front door", look())
sn.save("")
ok("…and none again once it is cleared", look() == "||", look())
os.makedirs(os.path.join(tmp, "static", "img")); open(os.path.join(tmp, "static", "img", "logo-mark.svg"), "w").write("<svg/>")
for path in ("/login/logo", "/login/mark.svg"):
    r = fc.get(path)
    ok(f"no image served before sign-in at {path}", r.status_code == 404 and not r.mimetype.startswith("image/"), r.status_code)
ok("the old logo setting is gone", fc.get("/api/settings/signin-look").status_code == 404
   and fc.post("/api/settings/signin-look", json={"logo": "looking-glass"}).status_code in (404, 405))
S_ = os.environ.get("LG_HELD_DIR", "")
pick = lambda n, live: open(os.path.join(S_, n + ".new"), encoding="utf-8").read() if S_ and os.path.exists(os.path.join(S_, n + ".new")) \
    else open(live, encoding="utf-8").read()  # noqa: E731
pages = {n: pick(n, os.path.join(HERE, "templates", n)) for n in ("auth_base.html", "login.html", "_login_card.html", "forgot.html")}
for n, src in pages.items():
    ok(f"{n}: no logo, no image of the product or the organisation", "<img" not in src and "logo-mark" not in src
       and "/login/logo" not in src and "/login/mark.svg" not in src and "signin_logo" not in src)
ok("…and no tab icon to fetch (an empty one)", '<link rel="icon" href="data:,">' in pages["auth_base.html"])
# the Security Architect's R4 (ISSUES row 27, 2026-12-09): the passkey script is on every sign-in page, never only when
# an account has passkeys, so the signed-out page is the same whatever the account: the script list names no view.
# Since row 27d the list is auth_base.html's, one for every signed-out page (the Architect's D4): checked there, and
# login.html may not replace it (the same property, from its new place)
blk = re.search(r"\{% block page_js %\}(.*?)\{% endblock %\}", pages["auth_base.html"], re.S)
ok("login.html: the passkey and the card-in-place scripts on every view (auth_base.html's one list, no condition; "
   "login.html does not replace it)",
   bool(blk) and '"auth-passkey"' in blk.group(1) and '"auth-step"' in blk.group(1) and "{% if" not in blk.group(1)
   and "{% block page_js" not in pages["login.html"] and "{% if" not in pages["auth_base.html"].split("{% block page_js %}")[0][-200:],
   blk.group(1) if blk else "no page_js block")

print("5. The certificate")
sh = open(os.path.join(HERE, "deploy", "make_tls_cert.sh"), encoding="utf-8").read()
ok("new certificates are named after the machine (or the name given), never the product", "/CN=Looking Glass" not in sh and '-subj "/CN=$cn"' in sh)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
