#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The fresh check before high-value actions, and passkeys (stepup.py, passkeys.py; the user 2026-11-24), in-process.

- every high-value rule matches a real route, and the high-value routes the user named are all covered
- internal installation: a high-value request without a check is refused with {"stepup": "code"}; a wrong code, a
  reused code and a request without the form token are refused; a right code opens a 10-minute window; after it, asked
  again
- the most dangerous actions ask every time: a one-time grant for that request only (not twice, not another path,
  not another session)
- public installation: {"stepup": "passkey"}, codes refused; a person with fewer than 2 passkeys is held on the passkey
  page after signing in; registering real passkeys (a software authenticator: ES256, attestation "none") opens the
  account; a passkey check opens the window; a wrong origin, a replayed challenge, another person's passkey are refused
- signing in on a public installation: name and password, then the passkey (no authenticator code)
- removing a passkey never goes below 2 on a public installation; an administrator's reset needs a fresh check every
  time, ends the person's sessions, and cannot be done on oneself
- lifting a sign-in lock works from an address that is itself locked, with a code or a passkey, for a signed-in
  administrator and that one asked request only; the account's own locks still refuse; audited, and the bell rings
- the whole way from there: a browser the account knows signs in, LG Activity opens with its scripts and lists while the log cannot
  be read, and both locks of the address are lifted, the sign-in's first and then the visitor's; so too with the location data
  switched off, or on and its files missing
- a request the page says a script's click started (X-LG-Scripted): refused, uses nothing up, one audit entry a minute;
  without the word every rule as before; no press of a button by our own pages starts a high-value request
- external accounts reach their own passkey page and nothing more
- the bell: sign-ins from public addresses on an internal installation
Nothing is written outside a temporary folder; no database, no network.
Run: .venv/bin/python tests/check_stepup.py"""
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-stepup")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ.pop("LG_STEPUP_TESTS_OFF", None)            # this check tests the gate itself
os.environ["ACCESS_MODE"] = "local"
os.environ.pop("VIEWER_NETWORKS", None)
os.environ["SLOW_REQUEST_S"] = "0"     # the slow-request log (data/slow_requests.jsonl) off: a check's requests stay out of it
# the sign-in check starts at its default (code for an internal installation): an administrator's choice copied with
# the platform's data (data/signin_check.json, "passkey" on a site that chose passkeys) made the internal-installation
# checks below meet passkeys instead (2026-12-08: 10 of them failed on such a site); SIGNIN_CHECK in the environment
# would win over the default, so it goes too
os.environ.pop("SIGNIN_CHECK", None)
try:
    os.remove(os.path.join(PLAT, "data", "signin_check.json"))
except FileNotFoundError:
    pass

import cbor2  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

import address_jail  # noqa: E402
import app as A  # noqa: E402
import auth  # noqa: E402
import location_switch  # noqa: E402
import lock_lift_watch  # noqa: E402
import offline_networks  # noqa: E402
import offline_regions  # noqa: E402
import passkeys  # noqa: E402
import stepup  # noqa: E402
import system_alerts  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


# the check's scratch folders lie inside the platform copy's own folder: removed with it when this process ends
tmp = tempfile.mkdtemp(prefix="lg-stepup-", dir=os.path.dirname(PLAT))
# the pages that ship next: the held templates (<name>.html.new in LG_HELD_DIR) over the installed ones
HELD = os.environ.get("LG_HELD_DIR", "")
if HELD and os.path.isdir(HELD):
    import glob
    import shutil

    import jinja2
    tdir = os.path.join(tmp, "templates")
    shutil.copytree(os.path.join(os.path.dirname(A.__file__), "templates"), tdir)
    for f in glob.glob(os.path.join(HELD, "*.html.new")):
        shutil.copy(f, os.path.join(tdir, os.path.basename(f)[:-4]))
    A.app.jinja_env.loader = jinja2.FileSystemLoader(tdir)
AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
AUDIT = []
audit.add = lambda ev, **k: AUDIT.append((ev, k))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
AU["setup"].path = os.path.join(tmp, "setup_code")
# Trace a leak's record of copies and downloads (insider.py): this check's downloads are sealed in the temporary folder,
# never in data/copy_seals.jsonl (a check's copy would show up when someone traces a leak)
A.FEATURES["insider"]["sealer"].path = os.path.join(tmp, "copy_seals.jsonl")
sessions.s.clear()
throttle.fail.clear()
ST = A.FEATURES["stepup"]
store = ST["store"]
store.path = os.path.join(tmp, "passkeys.json")
# made-up accounts, lg-test-<random number> (auth.CHECK_PREFIX, reserved), made once per run
# ADMIN2: a second made-up administrator, for "a grant is never usable from another person's session" (Ponytail
# batch 6 M6: an analyst's session was refused by the permission check whatever the grant did)
ADMIN, ANALYST, EXT, OTHER, ADMIN2 = ("lg-test-" + str(secrets.randbelow(10**9)) for _ in range(5))
assert len({ADMIN, ANALYST, EXT, OTHER, ADMIN2}) == 5
PW = "Steady-Harbour-Lantern-63!"
H = generate_password_hash(PW)
SECRET = {n: base64.b32encode(os.urandom(20)).decode().rstrip("=") for n in (ADMIN, ANALYST, EXT, OTHER, ADMIN2)}
ROLE = {ADMIN: "admin", ANALYST: "analyst", EXT: "external", OTHER: "analyst", ADMIN2: "admin"}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {n: {"hash": H, "role": ROLE[n], "status": "active", "totp": SECRET[n], "changed": 0, "created": 1,
                             "pw_set_at": int(time.time()), "profile": {"full_name": n}} for n in SECRET}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-stepup"
STEP = {n: int(time.time() // 30) - 1 for n in SECRET}   # the next authenticator step each person may use (c-1, c, c+1)


def code(name):
    """A fresh authenticator code. Only the steps around now are accepted, each once and none before the last one used: when they
    are used up, or a later one was used, the account's 'last used' is cleared in the temporary store (this check runs many
    confirmations within 30 seconds)."""
    now_c = int(time.time() // 30)
    oldest = int((time.time() + 3) // 30) - 1             # not one that stops being accepted before it is sent
    s = oldest if STEP[name] > now_c + 1 else max(STEP[name], oldest)
    with users.lock:
        users._load()
        last = users.data["users"][name].get("totp_last")
        if last is not None and last >= s:
            users.data["users"][name]["totp_last"] = None
            users.save()
    STEP[name] = s + 1
    return auth.totp_at(SECRET[name], s)


def client(name):
    tok = sessions.create(name, "127.0.0.1", UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    return c, sessions.s[auth._h(tok)]["csrf"], auth._h(tok)


def call(c, csrf, method, path, body=None, headers=None):
    h = {"User-Agent": UA, "X-CSRF-Token": csrf, **(headers or {})}
    return c.open(path, method=method, json=body if method != "GET" else None, headers=h)


def asked(r):
    j = r.get_json(silent=True) or {}
    return r.status_code == 403 and bool(j.get("stepup")), j


# ---------------- 1. the rules
print("== the rules cover the high-value routes")
routes = {(m, r.rule) for r in A.app.url_map.iter_rules() for m in r.methods - {"HEAD", "OPTIONS"}}


def sample(rule):
    """A path the route answers: every <part> replaced by x."""
    import re
    return re.sub(r"<[^>]+>", "x", rule)


for methods, rx, test, kind, every in stepup._RULES:
    if kind == "connector" or test is not None:
        continue                       # the connectors arrive later in this release; the conditional rules are below
    hit = [rule for m, rule in routes if m in methods and rx.match(sample(rule))]
    ok(f"rule {kind} {rx.pattern} matches a real route", bool(hit), rx.pattern)
NAMED = [("GET", "/api/svc/hosts.csv", "export"), ("GET", "/api/combos/search/x/download", "export"),
         ("GET", "/api/intelligence/export.csv", "export"), ("GET", "/api/advisory/x/export", "export"),
         ("POST", "/api/audit/trace", "trace"), ("POST", "/api/admin/users/change", "accounts"), ("POST", "/api/admin/roles", "accounts"),
         ("POST", "/api/admin/invites", "accounts"), ("POST", "/api/admin/invites/x/revoke", "accounts"),
         ("POST", "/api/settings", "settings"), ("POST", "/api/admin/config", "settings"), ("POST", "/api/admin/quarterly/purge", "purge"),
         ("POST", "/api/advisory/x/generate", "advisory"), ("POST", "/api/advisory/x/send", "advisory"),
         ("POST", "/api/admin/users/passkeys/reset", "accounts"), ("POST", "/api/passkeys/x/remove", "passkeys"),
         ("POST", "/api/passkeys", "passkeys"), ("POST", "/api/admin/keys/save", "sourcekey"), ("POST", "/api/admin/keys/remove", "sourcekey")]
for m, p, kind in NAMED:
    with A.app.test_request_context(p, method=m):
        ok(f"{m} {p} is high-value ({kind})", (stepup.rule_for(m, p) or ("",))[0] == kind, stepup.rule_for(m, p))
with A.app.test_request_context("/api/intelligence?reveal=1"):
    ok("showing leaked accounts unmasked (reveal=1) is high-value", stepup.rule_for("GET", "/api/intelligence") == ("reveal", False))
with A.app.test_request_context("/api/intelligence"):
    ok("…the masked view is not", stepup.rule_for("GET", "/api/intelligence") is None)
with A.app.test_request_context("/api/svc/events?all=1"):
    ok("a complete list (all=1) is high-value", stepup.rule_for("GET", "/api/svc/events") == ("export", False))
with A.app.test_request_context("/api/svc/stats"):
    ok("ordinary viewing never asks", stepup.rule_for("GET", "/api/svc/stats") is None)
every = {k for _, _, _, k, e in stepup.RULES if e}
ok("every time: accounts, roles, sign-up links, connectors, passkeys, one's own password, the sign-in check, updating Looking Glass, "
   "the mail server's expired certificate, the decoy names, the pipeline's API key, the outside sources' keys, the password policy, the quarterly purge, a change made at the server, a damaged line of the audit log",
   every == {"accounts", "apikey", "auditknown", "connector", "decoys", "incident", "mailcert", "names", "passkeys", "password", "policy", "purge", "signin", "sourcekey", "update"}, every)
# a query string never turns an every-time action into a window action (review 2026-12-15, B15-1: POST ...?all=1 was
# taken by the complete-list rule above the every-time rules): every every-time rule, on every real route it covers,
# with all=1, reveal=1 and as=pdf added, still gives its own kind, every time
walked = 0
for methods, rx, test, kind, every_t in stepup._RULES:
    if not every_t:
        continue
    hit = sorted({sample(rule) for m, rule in routes if m in methods and rx.match(sample(rule))})
    ok(f"every-time rule {rx.pattern}: real routes to walk", bool(hit), rx.pattern)
    for p in hit:
        for m in sorted(methods):
            for qs in ("", "?all=1", "?reveal=1", "?as=pdf", "?all=1&reveal=1&as=pdf"):
                body = {"kind": "update"} if kind == "update" else {}
                with A.app.test_request_context(p + qs, method=m, json=body):
                    got = stepup.rule_for(m, p)
                walked += 1
                if got != (kind, True):
                    ok(f"{m} {p}{qs} stays every time ({kind})", False, got)
ok(f"…{walked} requests walked, each still every time with its own kind", walked > 0 and not any("stays every time" in f for f in fails), walked)
with A.app.test_request_context("/api/svc/events?all=1", method="POST", json={}):
    ok("all=1 on a POST is not the complete-list rule (only GET routes read it)", stepup.rule_for("POST", "/api/svc/events") is None,
       stepup.rule_for("POST", "/api/svc/events"))
# HEAD: Flask answers it with the GET view (its audit entries and side effects too), so it follows the GET rules
with A.app.test_request_context("/api/svc/hosts.csv", method="HEAD"):
    ok("HEAD on a complete-list download is asked like GET", stepup.rule_for("HEAD", "/api/svc/hosts.csv") == ("export", False),
       stepup.rule_for("HEAD", "/api/svc/hosts.csv"))
with A.app.test_request_context("/api/svc/drill?all=1", method="HEAD"):
    ok("HEAD on a ?all=1 list is asked like GET", stepup.rule_for("HEAD", "/api/svc/drill") == ("export", False),
       stepup.rule_for("HEAD", "/api/svc/drill"))
for p in ("/api/admin/roles", "/api/admin/users/change", "/api/connectors/x/tlp"):
    with A.app.test_request_context(p, method="HEAD"):
        ok(f"HEAD on the every-time POST path {p} changes nothing (no rule, as GET)",
           stepup.rule_for("HEAD", p) == stepup.rule_for("GET", p), (stepup.rule_for("HEAD", p), stepup.rule_for("GET", p)))

# ---------------- 2. internal installation: authenticator codes
print("== internal installation (ACCESS_MODE=local): authenticator codes")
an, an_csrf, an_key = client(ANALYST)
r = call(an, an_csrf, "GET", "/api/svc/hosts.csv")
a, j = asked(r)
ok("a complete list without a check: refused, asking for a code", a and j.get("stepup") == "code" and not j.get("every_time"), (r.status_code, j))
ok("…in plain words, naming the action", "download a complete or unmasked list" in (j.get("error") or ""), j.get("error"))
ok("…and audited", any(e == "stepup_asked" for e, _ in AUDIT))
r = call(an, "", "POST", "/api/stepup/code", {"code": code(ANALYST)})
ok("a code without the form token: refused", r.status_code == 403, r.status_code)
# a code that is surely wrong (none of the steps around now, nor the next: a fixed "000000" is right about once in a
# million runs), and this refusal's own audit entry (not one from earlier in the run)
near = {auth.totp_at(SECRET[ANALYST], s) for s in range(int(time.time() // 30) - 2, int(time.time() // 30) + 3)}
wrong = next(w for w in ("000000", "111111", "222222", "333333", "444444", "555555") if w not in near)
n_failed = sum(1 for e, _ in AUDIT if e == "stepup_failed")
r = call(an, an_csrf, "POST", "/api/stepup/code", {"code": wrong})
ok("a wrong code: refused and audited", r.status_code == 401 and sum(1 for e, _ in AUDIT if e == "stepup_failed") == n_failed + 1,
   r.status_code)
good = code(ANALYST)
r = call(an, an_csrf, "POST", "/api/stepup/code", {"code": good, "method": "GET", "path": "/api/svc/hosts.csv"})
ok("the right code: accepted (10 minutes)", r.status_code == 200 and (r.get_json() or {}).get("window") == stepup.WINDOW, r.get_json())
r = call(an, an_csrf, "POST", "/api/stepup/code", {"code": good})
ok("…the same code a second time: refused (each code works once)", r.status_code == 401, r.status_code)
r = call(an, an_csrf, "GET", "/api/svc/hosts.csv")
ok("within the window: the list is no longer refused for the check", not asked(r)[0], (r.status_code, (r.get_json(silent=True) or {}).get("error")))
with sessions.lock:
    sessions.s[an_key]["stepup_at"] = time.time() - stepup.WINDOW - 5
r = call(an, an_csrf, "GET", "/api/svc/hosts.csv")
ok("after 10 minutes: asked again", asked(r)[0], r.status_code)
st = call(an, an_csrf, "GET", "/api/stepup/status").get_json() or {}
ok("the status: a code, no window left", st.get("how") == "code" and st.get("window_left") == 0, st)

# ---------------- 3. every time
print("== the most dangerous actions ask every time")
ad, ad_csrf, ad_key = client(ADMIN)
r = call(ad, ad_csrf, "POST", "/api/admin/roles", {})
a, j = asked(r)
ok("changing roles: asked, every time", a and j.get("every_time") is True and j.get("kind") == "accounts", j)
g = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/roles"}).get_json() or {}
ok("the check gives a one-time grant for that request", bool(g.get("grant")), g)
r = call(ad, ad_csrf, "POST", "/api/admin/roles", {}, {"X-LG-Stepup": g.get("grant", "")})
ok("…the request with the grant passes the check", not asked(r)[0], (r.status_code, r.get_json(silent=True)))
r = call(ad, ad_csrf, "POST", "/api/admin/roles", {}, {"X-LG-Stepup": g.get("grant", "")})
ok("…the same grant again: asked again (used once)", asked(r)[0], r.status_code)
r = call(ad, ad_csrf, "POST", "/api/admin/roles", {})
ok("…the 10-minute window does not cover an every-time action", asked(r)[0], r.status_code)
for path, kind in (("/api/admin/quarterly/purge", "purge"), ("/api/pipeline/apikey", "apikey"), ("/api/password-policy", "policy")):
    a, j = asked(call(ad, ad_csrf, "POST", path, {}))
    ok(f"…nor {stepup.WORDS[kind]}: asked, every time", a and j.get("every_time") is True and j.get("kind") == kind, j)
g2 = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/roles"}).get_json() or {}
r = call(ad, ad_csrf, "POST", "/api/admin/invites", {}, {"X-LG-Stepup": g2.get("grant", "")})
ok("a grant for one path does not open another", asked(r)[0], r.status_code)
# another person's session: a second administrator (who may change roles, so only the grant decides), with a FRESH
# grant (g2 was used up by the request above: a grant is taken whether it fits or not)
ad2, ad2_csrf, _ad2_key = client(ADMIN2)
call(ad, ad_csrf, "POST", "/api/admin/roles", {})
g2b = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/roles"}).get_json() or {}
r = call(ad2, ad2_csrf, "POST", "/api/admin/roles", {}, {"X-LG-Stepup": g2b.get("grant", "")})
ok("…nor another person's session (a second administrator, a fresh grant: asked)", bool(g2b.get("grant")) and asked(r)[0],
   (bool(g2b.get("grant")), r.status_code, r.get_json(silent=True)))
with sessions.lock:
    sessions.s[ad_key]["stepup_at"] = time.time()          # an open 10-minute window
for qs in ("?all=1", "?reveal=1", "?as=pdf"):
    r = call(ad, ad_csrf, "POST", "/api/admin/roles" + qs, {})
    a, j = asked(r)
    ok(f"changing roles with {qs} added, inside an open window: still asked, every time",
       a and j.get("every_time") is True and j.get("kind") == "accounts", (r.status_code, j))
# Settings -> Update: asked every time, confirmed, then sent again with the grant (review 2026-12-15: the grant was made
# from the rules read again during the check's own request, whose body is the check's, so Update's rule, which tests
# the body, never matched there: no grant, and the update was asked again for ever). A tag that is not a release's:
# the route refuses it with its own words (400), so nothing is ever installed here.
UPD = {"kind": "update", "tag": "not-a-release"}
r = call(ad, ad_csrf, "POST", "/api/admin/update", UPD)
a, j = asked(r)
ok("updating Looking Glass: asked, every time", a and j.get("every_time") is True and j.get("kind") == "update", (r.status_code, j))
g3 = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/update"}).get_json() or {}
ok("…the check gives a one-time grant for the update", bool(g3.get("grant")), g3)
r = call(ad, ad_csrf, "POST", "/api/admin/update", UPD, {"X-LG-Stepup": g3.get("grant", "")})
ok("…the update sent again with the grant passes the check (the route answers it: no release by that name)",
   not asked(r)[0] and r.status_code == 400 and "Check for an update first" in ((r.get_json(silent=True) or {}).get("error") or ""),
   (r.status_code, r.get_json(silent=True)))
r = call(ad, ad_csrf, "POST", "/api/admin/update", dict(UPD, tag="another"), {"X-LG-Stepup": g3.get("grant", "")})
ok("…the grant used once is not used again", asked(r)[0], r.status_code)
# that request (tag "another") was asked just now: a grant for it does not let the first body through
g5 = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/update"}).get_json() or {}
r = call(ad, ad_csrf, "POST", "/api/admin/update", UPD, {"X-LG-Stepup": g5.get("grant", "")})
ok("…a grant for one update request does not let another body through", bool(g5.get("grant")) and asked(r)[0], (r.status_code, g5))
g4 = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/config"}).get_json() or {}
ok("a check for a window action gives no grant (the window only)", g4.get("ok") and not g4.get("grant"), g4)
g6 = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/lockouts/unlock"}).get_json() or {}
ok("a check for an every-time action that was never asked gives no grant", g6.get("ok") and not g6.get("grant"), g6)
n_asked = sum(1 for e, _ in AUDIT if e == "stepup_asked")
r = an.open("/api/svc/hosts.csv", method="HEAD", headers={"User-Agent": UA, "X-CSRF-Token": an_csrf})
ok("HEAD on a complete-list download without a check: refused by the step-up like GET (asked, and audited)",
   r.status_code == 403 and sum(1 for e, _ in AUDIT if e == "stepup_asked") == n_asked + 1, r.status_code)

# ---------------- 3a. a script's click (static/js/hand-click.js; the user, 2026-12-25)
print("== a request a script's click started")
SCRIPT, WORDS_SCRIPT = {"X-LG-Scripted": "1"}, "This was not started by a person. Click it yourself."


def said(r):
    return r.status_code == 403 and (r.get_json(silent=True) or {}).get("error") == WORDS_SCRIPT


def entries():
    return [k for e, k in AUDIT if e == "scripted_click"]


sc, sc_csrf, sc_key = client(ADMIN)
r = call(sc, sc_csrf, "GET", "/api/svc/hosts.csv", headers=SCRIPT)
ok("a script's click on a complete list: refused in plain words, no code asked", said(r) and not asked(r)[0], (r.status_code, r.get_json(silent=True)))
ok("…one audit entry: who, which action, no value", len(entries()) == 1 and entries()[0]["user"] == ADMIN
   and entries()[0]["target"] == "/api/svc/hosts.csv" and entries()[0]["detail"] == "export: refused; reported by the page", entries())
many = [call(sc, sc_csrf, "GET", "/api/svc/hosts.csv", headers=SCRIPT) for _ in range(20)]
ok("…20 more: each refused, no further entry within the minute", all(said(r) for r in many) and len(entries()) == 1, len(entries()))
call(sc, sc_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "GET", "path": "/api/svc/hosts.csv"})
ok("…refused inside the 10 minutes of a given code too", said(call(sc, sc_csrf, "GET", "/api/svc/hosts.csv", headers=SCRIPT)))
r = call(sc, sc_csrf, "GET", "/api/svc/hosts.csv")
ok("…and the 10 minutes are not used up: the person's own click passes", not asked(r)[0] and not said(r), (r.status_code, r.get_json(silent=True)))
ROLE = {"role": "made-up", "perms": []}
a, j = asked(call(sc, sc_csrf, "POST", "/api/admin/roles", ROLE))
g7 = call(sc, sc_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST", "path": "/api/admin/roles"}).get_json() or {}
grant = {"X-LG-Stepup": g7.get("grant", "")}
ok("an every-time action with its grant, started by a script: refused", bool(g7.get("grant")) and said(call(sc, sc_csrf, "POST", "/api/admin/roles", ROLE, {**grant, **SCRIPT})), g7)
r = call(sc, sc_csrf, "POST", "/api/admin/roles", ROLE, grant)
ok("…its grant is not used up: the person's own click passes with it", not asked(r)[0] and not said(r), (r.status_code, r.get_json(silent=True)))
for word in ("0", "", "true", "11"):
    ok(f"the word {word!r} says nothing: the request passes as before", not said(call(sc, sc_csrf, "GET", "/api/svc/hosts.csv", headers={"X-LG-Scripted": word})))
r = call(sc, sc_csrf, "GET", "/api/clock", headers=SCRIPT)
ok("an ordinary request with the word: answered as before", r.status_code == 200, r.status_code)
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
readers = sorted(os.path.relpath(os.path.join(d, f), SRC) for d, _, fs in os.walk(SRC) if not os.path.relpath(d, SRC).startswith(("tests", ".venv", "data"))
                 for f in fs if f.endswith((".py", ".js", ".html")) and "X-LG-Scripted" in open(os.path.join(d, f), encoding="utf-8").read())
ok("the word is read in one place (stepup.py) and sent from one (loader.js), and by the security self-check that tries it",
   readers == ["security_testing/security_retest.py", "static/js/loader.js", "stepup.py"], readers)
# every place a page of ours presses a button or link by itself: (file, what it presses) -> what that does. A new one is
# red here until it is seen that it starts no high-value request (stepup.py RULES): call the function instead
PRESSES = {("activity-profile-kit.js", "main"): "a row of a table does what its own first button does: it opens a view",
           ("advisory.js", "b"): "a saved draft's choice", ("app.js", '$("btnReset")'): "clears the filters", ("app.js", "li"): "a list's choice, by key",
           ("app.js", "tile"): "opens a figure's list", ("app.js", """document.querySelector('[data-tab="filters"]')"""): "opens a tab",
           ("config-page.js", "a"): "follows a link", ("config-page.js", "back"): "goes back (page-back.js)",
           ("dialog-focus.js", "btn"): "closes a window", ("dialog-focus.js", "closeButton(top)?"): "closes a window",
           ("kb-services.js", "(/^CVE-/i.test(name) ? all : def || need)?"): "opens a list", ("kb-services.js", """document.querySelector(".ig-modal .ig-close")?"""): "closes a window",
           ("loader.js", "a"): "saves a file already fetched", ("net-editor.js", "idb"): "Identify networks", ("net-editor.js", "save"): "saves a network, by Enter",
           ("net-editor.js", '$("netTypeAdd")'): "adds a type, by Enter", ("org-patterns.js", "b"): "opens a code's window",
           ("reports-not-loaded.js", "tab"): "opens a tab", ("services.js", "li"): "a list's choice, by key", ("services.js", "tile"): "opens a figure's list"}
PRESS = re.compile(r"""(\$\("\w+"\)|document\.querySelector\((?:'[^']*'|"[^"]*")\)\??|closeButton\(top\)\?|\(/\^CVE.*?\)\?|\w+)\.click\(\)""")
found, n_press = [], 0
for folder in ("static/js", "templates"):
    for f in sorted(os.listdir(os.path.join(SRC, folder))):
        if f.endswith((".js", ".html")):
            text = open(os.path.join(SRC, folder, f), encoding="utf-8").read()
            found += [(f, m[1]) for m in PRESS.finditer(text)]
            n_press += text.count(".click()")
ok("no page of ours starts a high-value request by pressing its own button", set(found) == set(PRESSES) and len(found) == n_press,
   (sorted(set(found) ^ set(PRESSES)), len(found), n_press))

# ---------------- 3b. lifting a sign-in lock from an address that is itself locked (the user, 2026-12-21)
print("== lifting a sign-in lock where the address itself is locked")
UNLOCK, CONFIRM = "/api/admin/lockouts/unlock", "/api/admin/lockouts/confirm"
HERE, AWAY, THIRD = "127.0.0.1", "127.0.0.2", "127.0.0.3"      # ACCESS_MODE=local: this computer only


def post_at(ip, name=ADMIN2, tok=None):
    """This person, signed in at ip (tok: in that session): a function that posts as them there."""
    tok = tok or sessions.create(name, ip, UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    csrf = sessions.s[auth._h(tok)]["csrf"]

    def post(path, body, grant=""):
        return c.post(path, json=body, environ_base={"REMOTE_ADDR": ip},
                      headers={"User-Agent": UA, "X-CSRF-Token": csrf, "X-LG-Stepup": grant})
    post.tok = tok
    return post


def lock_address(ip):
    for i in range(throttle.address_fails):
        throttle.failed(ip, f"typo{i}")


def says_locked(r, ip):
    """The refusal says the ADDRESS is locked, its real time, and who can lift that."""
    said = (r.get_json(silent=True) or {}).get("error", "")
    return ("this address" in said and f"in {address_jail.words(throttle.wait_minutes(ip))}." in said and "administrator" in said
            and "LG Activity > Access locks" in said and "wrong code" not in said)


def confirm(post, value, **more):
    r = post(CONFIRM + "/code", {"code": value, **more})
    return r.status_code, (r.get_json(silent=True) or {}).get("grant", "")


throttle.fail.clear()
half = A.app.test_client()
r = half.post("/login", data={"username": ADMIN2, "password": PW}, headers={"User-Agent": UA})
begun = r.status_code
lock_address(HERE)
r = half.post(CONFIRM + "/code", json={"code": code(ADMIN2)}, headers={"User-Agent": UA})
ok("a sign-in that is only half done (password right, no code yet) at the locked address: nothing", begun == 200
   and r.status_code in (302, 401, 403) and b"grant" not in r.data and throttle.address_locked(HERE), (begun, r.status_code))
r = post_at(HERE, ANALYST)(CONFIRM + "/code", {"code": code(ANALYST)})
ok("an analyst: refused (403)", r.status_code == 403, r.status_code)
here = post_at(HERE)
n = len(throttle.fail[(HERE, None)])
ok("nothing chosen to lift yet: 409, and no try is counted", confirm(here, "000000") == (409, "")
   and len(throttle.fail[(HERE, None)]) == n)
a, j = asked(here(UNLOCK, {"ip": HERE}))
ok("the unlock asks for a fresh check, at its own place", a and j.get("every_time") and j.get("confirm") == CONFIRM, j)
r = here("/api/stepup/code", {"code": code(ADMIN2), "method": "POST", "path": UNLOCK})
ok("the ordinary check stays locked there, also when the request names the unlock", r.status_code == 429, r.status_code)
ok("...and says so: the address, the minutes left, and where an administrator lifts it", says_locked(r, HERE), r.get_json(silent=True))
kept = {k: list(v) for k, v in throttle.fail.items()}
throttle.fail.clear()
for _ in range(throttle.code_fails):
    throttle.code_failed(ADMIN2, ip=AWAY)
r = here("/api/stepup/code", {"code": "000000"})
said = (r.get_json(silent=True) or {}).get("error", "")
ok("only the account's codes locked: the minutes of that lock, not of the shorter one, and no word about the address",
   r.status_code == 429 and f"Too many wrong codes. Try again in {address_jail.words(throttle.code_wait_minutes(ADMIN2))}." == said
   and throttle.code_wait_minutes(ADMIN2) > throttle.account_window // 60, said)
throttle.fail.clear()
throttle.fail.update(kept)
throttle.tally.pop(ADMIN2, None)
AUDIT.clear()
st = confirm(here, "000000")
ok("a wrong code is counted for the account, for its codes and for the address, and audited", st == (401, "")
   and len(throttle.fail[(HERE, ADMIN2)]) == 1 and throttle.code_count(ADMIN2) == 1
   and len(throttle.fail[(HERE, None)]) == n + 1 and [e for e, _ in AUDIT] == ["stepup_failed"], (st, AUDIT))
st, grant = confirm(here, code(ADMIN2), method="POST", path="/api/admin/roles")
a = asked(here("/api/admin/roles", {}, grant))[0]
ok("a right code with another action named in the request: a grant for the unlock only, the other action is refused",
   st == 200 and grant and a, (st, a))
ok("...and no 10-minute window is opened", asked(here("/api/admin/config", {}))[0])
here(UNLOCK, {"ip": HERE})
st, grant = confirm(here, code(ADMIN2))
ok("a grant for one lock does not lift another", st == 200 and asked(here(UNLOCK, {"ip": AWAY}, grant))[0]
   and throttle.address_locked(HERE), st)
here(UNLOCK, {"ip": HERE})
st, grant = confirm(here, code(ADMIN2))
AUDIT.clear()
r = here(UNLOCK, {"ip": HERE}, grant)
ok("the lock that was asked about is lifted", r.status_code == 200 and not throttle.address_locked(HERE), r.get_json(silent=True))
told = [k for e, k in AUDIT if e == "login_unlocked"]
ok("the audit entry: who, which lock, and that it came from a locked address of which kind", len(told) == 1
   and told[0]["user"] == ADMIN2 and f"address {HERE}" in told[0]["detail"] and "from a locked address (This computer)" in told[0]["detail"], told)
bell = system_alerts.Alerts(tmp)
bell.data, bell.seen_path = tmp, os.path.join(tmp, "system_alerts_seen.json")
rung = bell._lock_lifts(time.time())
ok("the administrators' bell rings, with no address in it", len(rung) == 1 and rung[0]["perms"] == ("users",)
   and "whole address" in rung[0]["text"] and "This computer" in rung[0]["text"] and HERE not in rung[0]["text"], rung)
ok("...for 7 days", not bell._lock_lifts(time.time() + 7 * 86400 + 5))
for i in range(throttle.account_fails):
    throttle.failed(THIRD, "typo")
away = post_at(AWAY)
away(UNLOCK, {"ip": THIRD, "name": "typo"})
st, grant = confirm(away, code(ADMIN2))
AUDIT.clear()
r = away(UNLOCK, {"ip": THIRD, "name": "typo"}, grant)
ok("lifted from an address that is not locked: as before, no bell and no such words", r.status_code == 200
   and len(bell._lock_lifts(time.time())) == 1 and "locked address" not in str(AUDIT), (r.status_code, AUDIT))
throttle.fail.clear()
lock_address(HERE)
for where, place in ((HERE, "a locked"), (AWAY, "an unlocked")):
    post = post_at(where)
    post(UNLOCK, {"ip": HERE})
    got = [confirm(post, "000000")[0] for _ in range(throttle.account_fails)]
    st = confirm(post, code(ADMIN2))
    ok(f"guessing from {place} address: the account's own limit, then even the right code is refused",
       got == [401] * throttle.account_fails and st == (429, "") and throttle.account_locked(where, ADMIN2), (got, st))
while not throttle.code_locked(ADMIN2):
    throttle.code_failed(ADMIN2)
post = post_at(THIRD)
post(UNLOCK, {"ip": HERE})
ok("...and the account's code lock refuses it from every address", confirm(post, code(ADMIN2)) == (429, "")
   and throttle.address_locked(HERE))

print("== a confirmation never outlives what it was given for")


def relock():
    """The address locked afresh, and an administrator's new session there."""
    throttle.fail.clear()
    throttle.tally.clear()
    lock_address(HERE)
    return post_at(HERE)


def granted(post):
    post(UNLOCK, {"ip": HERE})
    return confirm(post, code(ADMIN2))[1]


def stays(r):
    """The unlock was refused: the lock is there and nothing says it was lifted."""
    return r.status_code in (302, 401, 403) and throttle.address_locked(HERE) and "login_unlocked" not in [e for e, _ in AUDIT]


def set_person(**kw):
    with users.lock:
        users._load()
        users.data["users"][ADMIN2].update(kw)
        users.save()


def used():
    return users.get(ADMIN2).get("totp_last")


for where, words in ((HERE, "signing in again does not work from here"), (AWAY, "sign out and sign in again")):
    relock()
    post = post_at(where)
    post(UNLOCK, {"ip": HERE})
    s = sessions.s[auth._h(post.tok)]
    s["persist"], s["created"] = True, s["created"] - 13 * 3600
    value = code(ADMIN2)
    was, n = used(), len(throttle.fail[(HERE, None)])
    AUDIT.clear()
    got = [post(CONFIRM + way, {"code": value}) for way in ("/code", "/passkey")]
    ok(f"a session older than 12 hours at {where}: refused before the code is used, and told what works", all(
        r.status_code == 403 and r.get_json().get("reauth") and words in r.get_json()["error"] for r in got)
       and used() == was and not AUDIT and len(throttle.fail[(HERE, None)]) == n, [r.get_json(silent=True) for r in got])
post = relock()
post(UNLOCK, {"ip": HERE})
for _ in range(throttle.account_fails):
    confirm(post, "000000")
said = (post(CONFIRM + "/code", {"code": code(ADMIN2)}).get_json() or {}).get("error", "")
own = throttle.own_wait_minutes(HERE, ADMIN2)
ok("the account's own lock: its real minutes are told, not the address's", f"in {own} minute" in said
   and own <= throttle.account_window // 60 < throttle.wait_minutes(HERE, ADMIN2), (said, own))
post = relock()
for _ in range(throttle.code_fails):
    throttle.code_failed(ADMIN2)
said = (post(CONFIRM + "/code", {"code": code(ADMIN2)}).get_json() or {}).get("error", "")
ok("...and those of its code lock", f"in {throttle.code_window // 60} minutes" in said, said)

shift = [0.0]                                      # seconds gone by; the server's own clock set back an hour meanwhile
stepup.time = types.SimpleNamespace(time=lambda: time.time() - 3600, monotonic=lambda: time.monotonic() + shift[0])
try:
    post = relock()
    post(UNLOCK, {"ip": HERE})
    value = code(ADMIN2)
    was = used()
    AUDIT.clear()
    shift[0] = stepup.ASK_SECONDS + 1
    got = confirm(post, value)
    ok("a code typed too long after the lock was chosen: 409, the code is not used up", got == (409, "") and used() == was
       and not AUDIT, (got, AUDIT))
    post = relock()
    grant = granted(post)
    shift[0] += stepup.GRANT_SECONDS + 1
    r = post(UNLOCK, {"ip": HERE}, grant)
    ok("a confirmation older than 2 minutes: asked again, also with the server's clock set back", grant and asked(r)[0] and stays(r),
       r.status_code)
finally:
    stepup.time = time
post = relock()
grant = granted(post)
first = post(UNLOCK, {"ip": HERE}, grant).status_code
lock_address(HERE)
AUDIT.clear()
r = post(UNLOCK, {"ip": HERE}, grant)
ok("the same confirmation a second time: asked again, the new lock stays", first == 200 and asked(r)[0] and stays(r), (first, r.status_code))
for what, change in (("made an analyst", lambda p: set_person(role="analyst")), ("disabled", lambda p: set_person(status="disabled")),
                     ("signed out", lambda p: sessions.end(token=p.tok))):
    post = relock()
    grant = granted(post)
    AUDIT.clear()
    change(post)
    r = post(UNLOCK, {"ip": HERE}, grant)
    ok(f"{what} between confirming and unlocking: refused, the lock stays", grant and stays(r), (bool(grant), r.status_code, AUDIT))
    set_person(role="admin", status="active")
for what, same in (("one code", True), ("two codes", False)):
    post = relock()
    post(UNLOCK, {"ip": HERE})
    first = code(ADMIN2)
    values = (first, first if same else code(ADMIN2))
    both, got = threading.Barrier(2), []

    def at_once(value, there):
        both.wait(30)
        got.append(confirm(there, value))
    pair = [threading.Thread(target=at_once, args=(v, post_at(HERE, tok=post.tok))) for v in values]
    for th in pair:
        th.start()
    for th in pair:
        th.join(60)
    ok(f"two confirmations at once with {what}: one grant, and no yes without one", len(got) == 2
       and sum(bool(g) for _, g in got) == 1 and all((st == 200) == bool(g) for st, g in got), [st for st, _ in got])

path = os.path.join(tmp, lock_lift_watch.FILE)
lock_lift_watch.note(tmp, ADMIN2, "an old lock", "This computer", now=time.time() - 8 * 86400)
with open(path, encoding="utf-8") as fh:
    before = json.load(fh)["lifts"]
lock_lift_watch.prune(tmp)
with open(path, encoding="utf-8") as fh:
    after = json.load(fh)["lifts"]
ok("a lift older than 7 days leaves the disk, the newer ones stay", len(after) == len(before) - 1 > 0
   and "an old lock" not in [r["what"] for r in after], (len(before), len(after)))
kept = os.stat(path)
lock_lift_watch.prune(tmp)
ok("...nothing old: the file is not written", os.stat(path).st_mtime_ns == kept.st_mtime_ns and os.stat(path).st_ino == kept.st_ino)
with open(auth.__file__, encoding="utf-8") as fh:
    ok("...and the sessions' clean-up does it", "lock_lift_watch.prune(data_dir)" in fh.read().split("def prune_loop", 1)[1][:400])
throttle.fail.clear()
throttle.tally.clear()

# ---------------- 3c. the whole way, from the sign-in to the lifted locks, at an address locked both ways
print("== from a locked address to the lifted lock, through the pages")
memory, log = A.FEATURES["visitor_memory"]["memory"], A.FEATURES["visitors"]["visitors"]
memory.path, memory.locks = os.path.join(tmp, "visitor_memory.json"), os.path.join(tmp, "visitor_locks.txt")


def here_as(c):
    """This browser at the locked address: a function that asks as it does."""
    def go(path, body=None, form=None, **head):
        return c.open(path, method="GET" if body is None and form is None else "POST", json=body, data=form, environ_base={"REMOTE_ADDR": HERE},
                      headers={"User-Agent": UA, **head})
    return go


def signs_in(go):
    """Name and password, then the code: the last answer's status."""
    r = go("/login", form={"username": ADMIN2, "password": PW})
    return go("/login", form={"step": "mfa", "code": code(ADMIN2)}).status_code if r.status_code == 200 else r.status_code


def visitor_locked():
    return memory.locked(memory.read()["by"][HERE], time.time())


def lock_visitor():
    """By hand: the rules lock no address of this computer, nor one somebody signed in from (tests/check_visitor_memory.py)."""
    memory._write({"upto": 0, "exceptions": [], "by": {HERE: {"last": time.time(), "ip": HERE, "signs": {"dead": {"n": 1, "what": []}}, "state": "good", "until": 0,
                                                           "step": 1, "why": ["dead"], "spared": ""}}}, time.time())


def log_unread(*_a):
    raise OSError("made up: the log cannot be read")


# of two codes sent at once the later one may be the one that was used: the next code of this check is taken all the same
STEP[ADMIN2] = int(time.time() // 30)
set_person(totp_last=STEP[ADMIN2] + 1)
ok("this check's own codes: one is taken after a later one was used", auth.totp_check(SECRET[ADMIN2], code(ADMIN2), used()) is not None, used())

mine = A.app.test_client()
first = signs_in(here_as(mine))
ok("before any lock: signed in, so this browser is known to the account", first in (302, 303) and mine.get_cookie("lg_session") is not None, first)
mine.delete_cookie("lg_session")
lock_address(HERE)
lock_visitor()
new = A.app.test_client()
st = here_as(new)("/login").status_code, signs_in(here_as(new))
ok("locked as a sign-in and as a visitor: a browser the account does not know gets no form and is not signed in", st[0] == 429 and st[1] == 429
   and new.get_cookie("lg_session") is None, st)
go = here_as(mine)
st = go("/login").status_code, signs_in(go)
ok("...the known browser signs in there", st[0] == 200 and st[1] in (302, 303) and mine.get_cookie("lg_session") is not None and throttle.address_locked(HERE), st)
read, log.read = log.read, log_unread
try:
    r = go("/activity")
    page = r.get_data(as_text=True)
    ok("LG Activity opens there, with the locks", r.status_code == 200 and all(f'id="{t}"' in page for t in ("locksTable", "visLockTable")), r.status_code)
    files = sorted({f.split("?")[0] for f in re.findall(r'(?:src|href)="(/static/[^"]+)"', page)} | {f"/static/js/{f}" for f in ("dialog-focus.js", "lg-stepup.js", "hand-click.js")})
    bad = [f for f in files if go(f).status_code != 200]
    ok(f"...with all its {len(files)} files, and those loader.js adds for the fresh check", len(files) > 30 and not bad, bad)
    lists = {p: go(p) for p in ("/api/me", "/api/admin/lockouts", "/api/admin/tried-names", "/api/admin/decoys", "/api/audit/visitors/memory")}
    ok("...and every list before Unlock, while the log cannot be read", all(r.status_code == 200 for r in lists.values()), {p: r.status_code for p, r in lists.items()})
    ok("...both locks stand in them", HERE in [r["ip"] for r in lists["/api/admin/lockouts"].get_json()["locked"]]
       and [r["key"] for r in lists["/api/audit/visitors/memory"].get_json()["rows"] if r["state"] == "good"] == [HERE])
    token = {"X-CSRF-Token": re.search(r'name="csrf-token" content="([^"]+)"', page)[1]}
    r = go("/api/audit/visitors/locks", {"page": 0}, **token)
    ok("...and the list of the locked visitors, read without a fresh check, has this one", r.status_code == 200 and [x["key"] for x in r.get_json()["rows"]] == [HERE], r.status_code)
    VISITOR = "/api/admin/visitors/unlock"
    a, j = asked(go(VISITOR, {"keys": [HERE]}, **token))
    ok("a page's Unlock is asked for the same fresh check", a and j.get("kind") == "settings" and visitor_locked(), j)
    a, j = asked(go(VISITOR, {"key": HERE}, **token))
    r = go("/api/stepup/code", {"code": code(ADMIN2), "method": "POST", "path": VISITOR}, **token)
    ok("the visitor's lock first: its fresh check waits for the sign-in lock, and says where that is lifted", a and j.get("kind") == "settings" and says_locked(r, HERE)
       and visitor_locked(), (j, r.status_code))
    a, j = asked(go(UNLOCK, {"ip": HERE}, **token))
    grant = (go(f"{j.get('confirm')}/code", {"code": code(ADMIN2)}, **token).get_json(silent=True) or {}).get("grant", "")
    r = go(UNLOCK, {"ip": HERE}, **token, **{"X-LG-Stepup": grant})
    ok("the sign-in lock: asked, confirmed at its own place, lifted; the visitor's stays", a and grant and r.status_code == 200 and not throttle.address_locked(HERE)
       and visitor_locked(), (j, r.status_code))
    r = go("/api/stepup/code", {"code": code(ADMIN2), "method": "POST", "path": VISITOR}, **token)
    done = go(VISITOR, {"keys": [HERE]}, **token)
    ok("...then the visitor's: confirmed and lifted, and off the list the door reads", r.status_code == 200 and done.status_code == 200 and not visitor_locked()
       and HERE not in open(memory.locks, encoding="ascii").read(), (r.status_code, done.status_code))
finally:
    log.read = read
ok("anybody gets the sign-in form there again", here_as(A.app.test_client())("/login").status_code == 200)


def way_back():
    """Locked both ways again, then from the sign-in to both locks lifted: the step that did not work, "" when all did."""
    throttle.fail.clear()
    throttle.tally.clear()
    mine.delete_cookie("lg_session")
    lock_address(HERE)
    lock_visitor()
    if signs_in(go) not in (302, 303):
        return "the sign-in"
    r = go("/activity")
    if r.status_code != 200 or any(go(p).status_code != 200 for p in lists):
        return "the page or one of its lists"
    token = {"X-CSRF-Token": re.search(r'name="csrf-token" content="([^"]+)"', r.get_data(as_text=True))[1]}
    go(UNLOCK, {"ip": HERE}, **token)
    grant = (go(CONFIRM + "/code", {"code": code(ADMIN2)}, **token).get_json(silent=True) or {}).get("grant", "")
    if go(UNLOCK, {"ip": HERE}, **token, **{"X-LG-Stepup": grant}).status_code != 200 or throttle.address_locked(HERE):
        return "the sign-in lock"
    go("/api/stepup/code", {"code": code(ADMIN2), "method": "POST", "path": VISITOR}, **token)
    return "the visitor's lock" if go(VISITOR, {"key": HERE}, **token).status_code != 200 or visitor_locked() else ""


for setting in (*location_switch.NAMES, "LG_OFFLINE_NAMES_DIR"):
    os.environ.pop(setting, None)
DATA = os.path.join(PLAT, "data")                          # the copy's own (lg_inproc.platform_copy), never this installation's
for name in (offline_networks.FILE, *(s.file for s in offline_regions.FILES)):
    if os.path.exists(os.path.join(DATA, name)):
        os.remove(os.path.join(DATA, name))
for what, on, state in (("switched off", False, "off"), ("switched on, its files missing", True, "missing")):
    with open(os.path.join(DATA, location_switch.FILE), "w", encoding="utf-8") as fh:
        json.dump({"on": on}, fh)
    location_switch.forget()
    offline_networks._OURS._next = 0.0                     # the files are looked at again now, not in a minute
    offline_regions._ours.cache_clear()
    now, stuck = offline_networks.status()["state"], way_back()
    ok(f"the location data {what}: the same way back, to both locks lifted", now == state and not stuck, (now, stuck))
throttle.fail.clear()
throttle.tally.clear()

# ---------------- 4. public installation: passkeys
print("== public installation (ACCESS_MODE=public): passkeys")
os.environ["ACCESS_MODE"] = "public"
# passkeys in force: by default only with Caddy in front for a domain (signin_check.py, 2026-11-25), so said outright
os.environ["SIGNIN_CHECK"] = "passkey"
ORIGIN, RP = "http://localhost", "localhost"


class Authenticator:
    """A software passkey: an ES256 key, attestation "none", user present and verified."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid = os.urandom(16)
        self.count = 0

    @staticmethod
    def b64(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    def _client(self, typ, challenge, origin):
        return json.dumps({"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def create(self, opts, origin=ORIGIN):
        nums = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        ad = hashlib.sha256(opts["rp"]["id"].encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big") \
            + bytes(16) + len(self.cid).to_bytes(2, "big") + self.cid + cose
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": ad})
        return {"id": self.b64(self.cid), "rawId": self.b64(self.cid), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64(self._client("webauthn.create", opts["challenge"], origin)),
                             "attestationObject": self.b64(att), "transports": ["internal"]}}

    def get(self, opts, origin=ORIGIN):
        self.count += 1
        ad = hashlib.sha256(opts["rpId"].encode()).digest() + bytes([0x05]) + self.count.to_bytes(4, "big")
        cd = self._client("webauthn.get", opts["challenge"], origin)
        sig = self.key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": self.b64(self.cid), "rawId": self.b64(self.cid), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64(cd), "authenticatorData": self.b64(ad), "signature": self.b64(sig),
                             "userHandle": None}}


assert serialization  # the module is used for the key type above only
# a person with no passkey, signing in on a public installation: held on the passkey page
ps, ps_csrf, ps_key = client(OTHER)
with sessions.lock:
    sessions.s[ps_key]["needs_passkeys"] = True
r = ps.get("/overview", headers={"User-Agent": UA})
ok("fewer than 2 passkeys: every page leads to the passkey page", r.status_code in (302, 303) and "/account?enrol=1" in r.headers.get("Location", ""),
   (r.status_code, r.headers.get("Location")))
r = call(ps, ps_csrf, "GET", "/api/svc/stats")
ok("…and every other call is refused, saying why", r.status_code == 403 and (r.get_json() or {}).get("passkeys_needed"), r.status_code)
r = ps.get("/account", headers={"User-Agent": UA})
ok("…the passkey page itself opens", r.status_code == 200 and b"Passkeys" in r.data, r.status_code)
for what, content in (("damaged", b'{"users": {"someone": [{"id": "x"'), ("no passkeys file", b'["someone"]')):
    with open(store.path, "wb") as fh:
        fh.write(content)
    o = call(ps, ps_csrf, "POST", "/api/passkeys/options", {}).get_json() or {}
    r = call(ps, ps_csrf, "POST", "/api/passkeys", {"credential": Authenticator().create(o), "name": "Early"})
    with open(store.path, "rb") as fh:
        left = fh.read()
    ok(f"the passkeys file {what}: registering answers 400 in plain words, and the file is as it was", r.status_code == 400
       and "passkeys file cannot be read" in (r.get_json(silent=True) or {}).get("error", "") and left == content,
       (r.status_code, r.get_json(silent=True), left))
    os.remove(store.path)
keys = [Authenticator(), Authenticator()]
for i, k in enumerate(keys):
    o = call(ps, ps_csrf, "POST", "/api/passkeys/options", {}).get_json() or {}
    r = call(ps, ps_csrf, "POST", "/api/passkeys", {"credential": k.create(o), "name": f"Device {i + 1}"})
    ok(f"registering passkey {i + 1} (no fresh check while enrolling)", r.status_code == 200, (r.status_code, r.get_json(silent=True)))
ok("two passkeys kept: only their public keys", store.count(OTHER) == 2 and all("pk" in c and len(c["pk"]) > 40 for c in store.of(OTHER)))
r = ps.get("/overview", headers={"User-Agent": UA})
ok("…the account is open now (the Overview, not the passkey page)", r.status_code in (200, 302, 303) and "/account" not in r.headers.get("Location", ""),
   (r.status_code, r.headers.get("Location")))
r = call(ps, ps_csrf, "GET", "/api/svc/hosts.csv")
a, j = asked(r)
ok("a high-value request asks for the passkey", a and j.get("stepup") == "passkey", j)
r = call(ps, ps_csrf, "POST", "/api/stepup/code", {"code": code(OTHER)})
ok("…an authenticator code is refused on a public installation", r.status_code == 400, r.status_code)
o = call(ps, ps_csrf, "POST", "/api/stepup/passkey/options", {}).get_json() or {}
r = call(ps, ps_csrf, "POST", "/api/stepup/passkey", {"credential": keys[0].get(o, origin="https://look-alike.example"),
                                                       "method": "GET", "path": "/api/svc/hosts.csv"})
ok("a passkey answer for another site (a look-alike's origin): refused", r.status_code == 401, (r.status_code, r.get_json(silent=True)))
o = call(ps, ps_csrf, "POST", "/api/stepup/passkey/options", {}).get_json() or {}
answer = keys[0].get(o)
r = call(ps, ps_csrf, "POST", "/api/stepup/passkey", {"credential": answer, "method": "GET", "path": "/api/svc/hosts.csv"})
ok("the person's own passkey: accepted", r.status_code == 200, (r.status_code, r.get_json(silent=True)))
r = call(ps, ps_csrf, "POST", "/api/stepup/passkey", {"credential": answer})
ok("…the same answer again (a replayed challenge): refused", r.status_code == 401, r.status_code)
r = call(ps, ps_csrf, "GET", "/api/svc/hosts.csv")
ok("…and the window is open", not asked(r)[0], r.status_code)
# another person's passkey
o2 = call(an, an_csrf, "POST", "/api/stepup/passkey/options", {})
ok("someone with no passkey cannot ask for a passkey check", o2.status_code == 400, o2.status_code)
# removing: never below two; every time
lst = (call(ps, ps_csrf, "GET", "/api/passkeys").get_json() or {}).get("passkeys") or []
r = call(ps, ps_csrf, "POST", f"/api/passkeys/{lst[0]['id']}/remove", {})
a, j = asked(r)
ok("removing a passkey asks every time", a and j.get("every_time"), j)
o = call(ps, ps_csrf, "POST", "/api/stepup/passkey/options", {}).get_json() or {}
g = call(ps, ps_csrf, "POST", "/api/stepup/passkey", {"credential": keys[1].get(o), "method": "POST",
                                                       "path": f"/api/passkeys/{lst[0]['id']}/remove"}).get_json() or {}
r = call(ps, ps_csrf, "POST", f"/api/passkeys/{lst[0]['id']}/remove", {}, {"X-LG-Stepup": g.get("grant", "")})
ok("…and never leaves fewer than 2 on a public installation", r.status_code == 400 and store.count(OTHER) == 2, (r.status_code, r.get_json(silent=True)))
# adding one more after enrolment: every time (a session left signed in cannot add someone else's passkey; review 2026-11-25)
k3 = Authenticator()
o = call(ps, ps_csrf, "POST", "/api/passkeys/options", {}).get_json() or {}
add_body = {"credential": k3.create(o), "name": "Device 3"}
r = call(ps, ps_csrf, "POST", "/api/passkeys", add_body)
a, j = asked(r)
ok("adding a passkey after enrolment asks every time, and adds nothing until confirmed", a and j.get("every_time") and store.count(OTHER) == 2, (r.status_code, j))
o = call(ps, ps_csrf, "POST", "/api/stepup/passkey/options", {}).get_json() or {}
g = call(ps, ps_csrf, "POST", "/api/stepup/passkey", {"credential": keys[1].get(o), "method": "POST", "path": "/api/passkeys"}).get_json() or {}
# the same request is sent once more with the grant (as loader.js does): the grant is for that request's body
r = call(ps, ps_csrf, "POST", "/api/passkeys", add_body, {"X-LG-Stepup": g.get("grant", "")})
ok("…confirmed with one of the person's own passkeys: added", r.status_code == 200 and store.count(OTHER) == 3, (r.status_code, r.get_json(silent=True)))
# the person's own bell (review 2026-11-25): a passkey added or removed outside the first registration says so
bell = system_alerts.Alerts(tmp)
bell.data, bell.seen_path = tmp, os.path.join(tmp, "system_alerts_seen.json")
ev = (json.load(open(os.path.join(tmp, system_alerts.PASSKEY_EVENTS))) or {}).get("events") or []
ok("the record is beside the passkey store (a test never writes the real data folder)", ev and all(e["user"] == OTHER for e in ev), ev)
ok("…the first two, registered right after signing in, rang nothing; the third did", [e["what"] for e in ev] == ["added"], ev)
mine = [n for n in bell.for_user(OTHER, has_perm=lambda p: False) if n["id"].startswith("sys:passkey-added")]
ok("their bell: \"A passkey was added to your account\", naming it, leading to Your account, whatever their role",
   len(mine) == 1 and "Device 3" in mine[0]["text"] and mine[0]["link"] == "/account" and mine[0]["waiting"], mine)
ok("…nobody else's bell, administrators included, and not in the shared list the monitor shows",
   not [n for n in bell.for_user(ADMIN, has_perm=lambda p: True) if n["id"].startswith("sys:passkey-")]
   and not [a for a in bell.current() if a["key"].startswith("passkey-")])
lst = (call(ps, ps_csrf, "GET", "/api/passkeys").get_json() or {}).get("passkeys") or []
third = next(x for x in lst if x["name"] == "Device 3")
call(ps, ps_csrf, "POST", f"/api/passkeys/{third['id']}/remove", {})       # asked first, as in the page
o = call(ps, ps_csrf, "POST", "/api/stepup/passkey/options", {}).get_json() or {}
g = call(ps, ps_csrf, "POST", "/api/stepup/passkey", {"credential": keys[0].get(o), "method": "POST",
                                                       "path": f"/api/passkeys/{third['id']}/remove"}).get_json() or {}
r = call(ps, ps_csrf, "POST", f"/api/passkeys/{third['id']}/remove", {}, {"X-LG-Stepup": g.get("grant", "")})
gone = [n for n in bell.for_user(OTHER) if n["id"].startswith("sys:passkey-removed")]
ok("removing one (confirmed): \"A passkey was removed from your account\"", r.status_code == 200 and len(gone) == 1
   and "Device 3" in gone[0]["text"], (r.status_code, gone))
bell.clear(OTHER, [n["id"] for n in bell.for_user(OTHER) if n["id"].startswith("sys:passkey-")])
ok("…cleared from the bell like any other notification", not [n for n in bell.for_user(OTHER) if n["id"].startswith("sys:passkey-")])
# lifting a sign-in lock with a passkey, from an address that is itself locked
def passkey_answer(post, key, **kw):
    return {"credential": key.get(post("/api/stepup/passkey/options", {}).get_json() or {}, **kw)}


here = post_at(HERE)
with sessions.lock:
    for s in sessions.s.values():
        if s["user"] == ADMIN2:
            s["needs_passkeys"] = True
lock_address(HERE)
r = here(CONFIRM + "/passkey", {"credential": {"id": "x"}})
ok("an administrator who still has to register passkeys cannot confirm a lift", r.status_code == 403
   and (r.get_json() or {}).get("passkeys_needed"), (r.status_code, r.get_json(silent=True)))
boss = [Authenticator(), Authenticator()]
for i, k in enumerate(boss):
    r = here("/api/passkeys", {"credential": k.create(here("/api/passkeys/options", {}).get_json() or {}), "name": f"Boss {i}"})
a, j = asked(here(UNLOCK, {"ip": HERE}))
ok("with passkeys in force the unlock asks for the passkey, at its own place", a and j.get("stepup") == "passkey"
   and j.get("confirm") == CONFIRM, j)
ok("...a code is refused there", confirm(here, code(ADMIN2)) == (400, ""))
answer = passkey_answer(here, boss[0])
r = here("/api/stepup/passkey", {**answer, "method": "POST", "path": UNLOCK})
ok("the ordinary passkey check stays locked there, also when the request names the unlock", r.status_code == 429, r.status_code)
ok("...and says so: the address, the minutes left, and where an administrator lifts it", says_locked(r, HERE), r.get_json(silent=True))
r = here(CONFIRM + "/passkey", passkey_answer(here, boss[0], origin="https://look-alike.example"))
ok("a wrong passkey answer is counted for the account", r.status_code == 401 and len(throttle.fail[(HERE, ADMIN2)]) == 1, r.status_code)
r = here(CONFIRM + "/passkey", {**passkey_answer(here, boss[0]), "method": "POST", "path": "/api/admin/roles"})
grant = (r.get_json(silent=True) or {}).get("grant", "")
ok("the right one, with another action named in the request: that action is still refused", r.status_code == 200 and grant
   and asked(here("/api/admin/roles", {}, grant))[0], r.status_code)
here(UNLOCK, {"ip": HERE})
grant = (here(CONFIRM + "/passkey", passkey_answer(here, boss[0])).get_json(silent=True) or {}).get("grant", "")
r = here(UNLOCK, {"ip": HERE}, grant)
ok("...and the lock that was asked about is lifted", r.status_code == 200 and not throttle.address_locked(HERE), r.get_json(silent=True))
lock_address(HERE)
here(UNLOCK, {"ip": HERE})
got = [here(CONFIRM + "/passkey", passkey_answer(here, boss[0], origin="https://look-alike.example")).status_code
       for _ in range(throttle.account_fails)]
r = here(CONFIRM + "/passkey", passkey_answer(here, boss[0]))
ok("wrong answers up to the account's limit: then the right one is refused too", got == [401] * throttle.account_fails
   and r.status_code == 429 and throttle.address_locked(HERE), (got, r.status_code))
throttle.fail.clear()
throttle.tally.clear()
# signing in with a passkey
print("== signing in on a public installation: password, then passkey")
def step_of(data):
    """The sign-in page's step: the card's data-view (as check_fix_b13.py) and the step forms rendered. Never a plain
    search for 'data-v="mfa"': the page carries auth.css whole (signin_assets.py, since 2026-12-08), whose selectors
    name every step, so that text is on every sign-in page."""
    import re
    card = re.search(rb'<div class="auth-card" id="authCard" data-view="([a-z]+)"', data)
    forms = {m.decode() for m in re.findall(rb'<form class="auth-view" data-v="([a-z]+)"', data)}
    return (card.group(1).decode() if card else None), forms


c = A.app.test_client()
r = c.post("/login", data={"username": OTHER, "password": PW}, headers={"User-Agent": UA})
pk_page = r.data
ok("name and password: the passkey step (no authenticator code)", r.status_code == 200
   and step_of(r.data)[0] == "passkey" and "passkey" in step_of(r.data)[1] and "mfa" not in step_of(r.data)[1],
   (r.status_code, step_of(r.data)))
o = c.post("/login/passkey-options", headers={"User-Agent": UA}).get_json() or {}
ok("…the step's challenge", bool(o.get("challenge")) and o.get("rpId") == RP, o)
r = c.post("/login", data={"step": "passkey", "credential": json.dumps(keys[1].get(o))}, headers={"User-Agent": UA})
ok("…the passkey signs the person in", r.status_code in (302, 303) and "/welcome" in r.headers.get("Location", ""), (r.status_code, r.headers.get("Location")))
c2 = A.app.test_client()
c2.post("/login", data={"username": OTHER, "password": PW}, headers={"User-Agent": UA})
o = c2.post("/login/passkey-options", headers={"User-Agent": UA}).get_json() or {}
evil = Authenticator()
cred = evil.get(o)
r = c2.post("/login", data={"step": "passkey", "credential": json.dumps(cred)}, headers={"User-Agent": UA})
ok("…a passkey that is not this person's: refused", r.status_code == 401, r.status_code)
c3 = A.app.test_client()
r = c3.post("/login", data={"username": ADMIN, "password": PW}, headers={"User-Agent": UA})
ok("a person without passkeys signs in with the authenticator code (then registers them)",
   r.status_code == 200 and step_of(r.data)[0] == "mfa" and "mfa" in step_of(r.data)[1]
   and "passkey" not in step_of(r.data)[1], (r.status_code, step_of(r.data)))
ok("…the step test tells the two apart: the passkey page above is not the code step, though its inlined style "
   "names data-v=\"mfa\" (the old plain search took it for the code step)",
   step_of(pk_page)[0] != "mfa" and "mfa" not in step_of(pk_page)[1] and b'data-v="mfa"' in pk_page, step_of(pk_page))

# ---------------- 5. the administrator's reset
print("== an administrator's passkey reset")
os.environ["ACCESS_MODE"] = "local"
os.environ.pop("SIGNIN_CHECK", None)
r = call(ad, ad_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": OTHER})
a, j = asked(r)
ok("resetting someone's passkeys asks every time", a and j.get("every_time"), j)
g = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST",
                                                   "path": "/api/admin/users/passkeys/reset"}).get_json() or {}
n_sessions = sum(1 for v in sessions.s.values() if v["user"] == OTHER)
r = call(ad, ad_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": OTHER}, {"X-LG-Stepup": g.get("grant", "")})
ok("…done: every passkey removed, the person's sessions ended, audited",
   r.status_code == 200 and store.count(OTHER) == 0 and n_sessions > 0
   and not any(v["user"] == OTHER for v in sessions.s.values()) and any(e == "passkeys_reset" for e, _ in AUDIT), (r.status_code, r.get_json(silent=True)))
call(ad, ad_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": ADMIN})      # asked first, as in the page
g = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST",
                                                   "path": "/api/admin/users/passkeys/reset"}).get_json() or {}
r = call(ad, ad_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": ADMIN}, {"X-LG-Stepup": g.get("grant", "")})
ok("…never on oneself", r.status_code == 400, r.status_code)
r = call(an, an_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": OTHER})
ok("…and only by an administrator", r.status_code == 403, r.status_code)
# a passkeys file that cannot be read is never saved over: everybody's passkeys would be gone
for what, content in (("damaged", b'{"users": {"someone": [{"id": "x"'), ("no passkeys file", b'{"users": []}')):
    with open(store.path, "wb") as fh:
        fh.write(content)
    call(ad, ad_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": OTHER})      # asked first, as in the page
    g = call(ad, ad_csrf, "POST", "/api/stepup/code", {"code": code(ADMIN), "method": "POST",
                                                       "path": "/api/admin/users/passkeys/reset"}).get_json() or {}
    AUDIT.clear()
    r = call(ad, ad_csrf, "POST", "/api/admin/users/passkeys/reset", {"name": OTHER}, {"X-LG-Stepup": g.get("grant", "")})
    with open(store.path, "rb") as fh:
        left = fh.read()
    ok(f"the passkeys file {what}: the reset answers 400 in plain words, the file is as it was, no entry says it was done",
       r.status_code == 400 and "passkeys file cannot be read" in (r.get_json(silent=True) or {}).get("error", "")
       and left == content and not [e for e, _ in AUDIT if e == "passkeys_reset"], (r.status_code, left, AUDIT))
os.remove(store.path)

# ---------------- 6. external accounts
print("== external accounts reach their own passkeys and nothing more")
ex, ex_csrf, _ = client(EXT)
ok("the passkey page", ex.get("/account", headers={"User-Agent": UA}).status_code == 200)
ok("their passkeys", call(ex, ex_csrf, "GET", "/api/passkeys").status_code == 200)
ok("…but still not the Findings", ex.get("/api/findings", headers={"User-Agent": UA}).status_code == 403)

# ---------------- 7. the bell
print("== the bell: sign-ins from the internet on an internal installation")
bd = tempfile.mkdtemp(prefix="lg-stepup-bell-", dir=os.path.dirname(PLAT))
ok("the check's scratch folders lie inside the platform copy's folder (removed with it)",
   os.path.dirname(tmp) == os.path.dirname(bd) == os.path.dirname(PLAT), (tmp, bd))
os.makedirs(os.path.join(bd, "data"))
with open(os.path.join(bd, "data", "users.json"), "w") as fh:
    json.dump({"users": {ANALYST: {"last_login": {"at": time.time() - 3600, "ip": "8.8.8.8"}},
                         OTHER: {"last_login": {"at": time.time() - 3600, "ip": "192.168.1.20"}}}}, fh)
al = system_alerts.Alerts(bd, env={"ACCESS_MODE": "private"})._public_signins(time.time())
ok("a private installation, a sign-in from a public address: an alert naming it", len(al) == 1 and "8.8.8.8" in al[0]["text"], al)
ok("…a public installation: no alert", system_alerts.Alerts(bd, env={"ACCESS_MODE": "public"})._public_signins(time.time()) == [])
with open(os.path.join(bd, "data", "users.json"), "w") as fh:
    json.dump({"users": {OTHER: {"last_login": {"at": time.time() - 3600, "ip": "10.1.2.3"}}}}, fh)
ok("…only private addresses: no alert", system_alerts.Alerts(bd, env={"ACCESS_MODE": "private"})._public_signins(time.time()) == [])

# ---------------- 8. the passkey rules on their own
print("== passkeys need a host name over HTTPS")
ok("an IP address: refused", passkeys.rp_of("192.0.2.10:5000", True)[0] is None)
ok("plain HTTP on another computer: refused", passkeys.rp_of("lg.example.org", False)[0] is None)
ok("a host name over HTTPS: its name, and the origin with the port", passkeys.rp_of("lg.example.org:8443", True) == ("lg.example.org", "https://lg.example.org:8443"))
ok("the test switch is off unless set", stepup.tests_off() is False)

print(f"\n{checks - len(fails)} of {checks} step-up and passkey checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
