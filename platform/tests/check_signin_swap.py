#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The sign-in card in place (ISSUES row 27, 2026-12-09; the Security Architect's R1-R5). The name-and-password step
sent by the page's script (header X-Step: card) is answered with the next card as JSON; the server's steps and checks
are the same as for the form.
 1 a passkey account: 200 JSON, the passkey card; the step cookie (HttpOnly, SameSite=Strict); NO session (no session
   cookie, no session made, / still leads to the sign-in); one audit line, password_ok (R1), no "login"
 2 an account with an authenticator code: the code card; no session
 3 the set-up account and an installation without a second factor: {full: true}; no step cookie, no pending step, no
   session, no throttle change, exactly one audit line (password_ok, R1); then the form's usual answer
 4 no answer holds the step token, a challenge, the authenticator secret or the password's hash
 5 a wrong password: 401 with the card's error, the same words as the page; five lock (429) as five through the form
 6 the header on a later step (step=passkey) is ignored: the usual page
 7 CSRF (R2): another site's Origin, Sec-Fetch-Site cross-site, Origin null: 403, and no throttle change, no pending
   step, no audit line, with the header too
 8 after 1: the passkey options and the passkey step with the cookie open the session (302 /welcome); without the
   cookie 401
 9 R3: the JSON's card is the page's card, byte for byte, for each view; R4: the passkey page carries the same scripts
   as /login (the passkey script on every sign-in page)
10 Back (ISSUES row 27b): on every card (the pages and the JSON cards in place) each Back is a <button type="button">
   with the card's button class, turning to a view already in that card (data-show); no Back link; the script that
   handles data-show makes no request and loads no page (the card turns from the markup already loaded)
11 every control on every sign-in card (ISSUES row 27c): Sign in, Create an account, Forgot password?, Back, the reset
   page's Use my authenticator / Ask an administrator, Back to sign in (and enrol_done's) are buttons that turn the
   card in place (data-show, or data-go: the other page's card fetched and swapped inside the turn); no link or GET
   form in any card or sign-in template; each data-go target answers a sign-in card; /forgot carries /login's
   scripts; the name typed comes back in the next card's sign-in form
12 the steps that send a form (ISSUES row 27d; the Architect's D1-D11; the lead's decision A, DBSC-safe): authenticator
   Confirm, Set new password and Notify administrators answer, errors included, with a card at a sign-in address, and
   go in place (send()); sign-up Continue and every step whose success opens the session (Verify, the passkey, the
   expired password) stay the usual submit; the sign-in as row 27 landed it; one script list on every signed-out page
   (D4); the QR library only on the set-up page, in the page itself (the pinned file; nothing fetched); no resubmit after an answer, the same words on no answer; one list
   of what may go in place; the old card's fields emptied, the key and the codes out on pagehide; the browser's save
   offer only on success; one feature test (canStore). Run in a browser: the walk.
In-process on a temporary copy of the platform (tests/lg_inproc.py), made-up accounts with the checks' prefix, no
database (MONGO port 1). Against another auth.py (a planted negative): LG_CHECK_AUTH=/path/to/auth.py"""
import base64
import atexit
import copy
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.abspath(os.environ.get("LG_PLATFORM") or os.path.dirname(HERE))
WANT = os.path.realpath(os.environ.get("LG_CHECK_AUTH") or os.path.join(PLATFORM, "auth.py"))
sys.path.insert(0, os.path.join(PLATFORM, "tests"))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-signin-swap")
if WANT != os.path.realpath(os.path.join(PLATFORM, "auth.py")):
    os.remove(os.path.join(PLAT, "auth.py"))
    os.symlink(WANT, os.path.join(PLAT, "auth.py"))
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ["ACCESS_MODE"] = "public"
os.environ["SIGNIN_CHECK"] = "passkey"
os.environ.pop("VIEWER_NETWORKS", None)
os.environ.pop("LG_STEPUP_TESTS_OFF", None)
try:
    os.remove(os.path.join(PLAT, "data", "signin_check.json"))
except FileNotFoundError:
    pass

import cbor2  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

import app as A  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


ok("0 the auth.py under test is the one asked for", os.path.realpath(auth.__file__) == WANT, (auth.__file__, WANT))

_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-signin-swap-"))
AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
AUDIT = []
audit.add = lambda ev, **k: AUDIT.append((ev, k))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
AU["setup"].path = os.path.join(tmp, "setup_code")
A.FEATURES["insider"]["sealer"].path = os.path.join(tmp, "copy_seals.jsonl")
sessions.s.clear()
throttle.fail.clear()
store = A.FEATURES["stepup"]["store"]
store.path = os.path.join(tmp, "passkeys.json")


def free(fn, name):
    fn = getattr(fn, "__wrapped__", fn)
    return fn.__closure__[fn.__code__.co_freevars.index(name)]


LOGIN = A.app.view_functions["login"]
PENDING = free(free(LOGIN, "new_step").cell_contents, "pending").cell_contents
MFA_CELL = free(LOGIN, "mfa_required")

PK, MF, EN, NF, WP = ("lg-test-" + str(secrets.randbelow(10**9)) for _ in range(5))
PW = "Steady-Harbour-Lantern-63!"
H = generate_password_hash(PW)
SECRET = {n: base64.b32encode(os.urandom(20)).decode().rstrip("=") for n in (PK, MF, WP)}
acc = {n: {"hash": H, "role": "analyst", "status": "active", "totp": SECRET.get(n), "changed": 0, "created": 1,
           "pw_set_at": int(time.time()), "profile": {"full_name": n}} for n in (PK, MF, EN, NF, WP)}
for n in (EN, NF):
    acc[n].pop("totp")
# an active administrator (made-up, a hash of a random password): with none the card is the first-administrator set-up,
# which draws no sign-in form and no Back (row 27b, section 10)
ADM = "lg-test-" + str(secrets.randbelow(10**9))
acc[ADM] = {"hash": generate_password_hash(secrets.token_urlsafe(24)), "role": "admin", "status": "active", "changed": 0,
            "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": ADM}}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": acc}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-signin-swap"
SWAP = {"User-Agent": UA, "X-Step": "card"}
FORM = {"User-Agent": UA}
ORIGIN = "http://localhost"


class Authenticator:
    """A software passkey (as tests/check_stepup.py): ES256, attestation "none", user present and verified."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid = os.urandom(16)
        self.count = 0

    @staticmethod
    def b64(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    def _client(self, typ, challenge):
        return json.dumps({"type": typ, "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}).encode()

    def create(self, opts):
        nums = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        ad = hashlib.sha256(opts["rp"]["id"].encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big") \
            + bytes(16) + len(self.cid).to_bytes(2, "big") + self.cid + cose
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": ad})
        return {"id": self.b64(self.cid), "rawId": self.b64(self.cid), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64(self._client("webauthn.create", opts["challenge"])),
                             "attestationObject": self.b64(att), "transports": ["internal"]}}

    def get(self, opts):
        self.count += 1
        ad = hashlib.sha256(opts["rpId"].encode()).digest() + bytes([0x05]) + self.count.to_bytes(4, "big")
        cd = self._client("webauthn.get", opts["challenge"])
        sig = self.key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": self.b64(self.cid), "rawId": self.b64(self.cid), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": self.b64(cd), "authenticatorData": self.b64(ad), "signature": self.b64(sig),
                             "userHandle": None}}


# two passkeys for PK, registered as a new account does (the passkey page right after signing in)
tok = sessions.create(PK, "127.0.0.1", UA)
reg = A.app.test_client()
reg.set_cookie("lg_session", tok)
with sessions.lock:
    sessions.s[auth._h(tok)]["needs_passkeys"] = True
csrf = sessions.s[auth._h(tok)]["csrf"]
KEYS = [Authenticator(), Authenticator()]
for i, k in enumerate(KEYS):
    o = reg.post("/api/passkeys/options", json={}, headers={"User-Agent": UA, "X-CSRF-Token": csrf}).get_json() or {}
    reg.post("/api/passkeys", json={"credential": k.create(o), "name": f"Device {i + 1}"},
             headers={"User-Agent": UA, "X-CSRF-Token": csrf})
ok("set-up: two passkeys for the passkey account", store.count(PK) == 2, store.count(PK))
sessions.s.clear()
AUDIT.clear()


def cookies(r):
    return r.headers.getlist("Set-Cookie")


def has_cookie(r, name):
    return any(h.startswith(name + "=") and not re.search(r"Expires=Thu, 01 Jan 1970|Max-Age=0", h) for h in cookies(r))


def card_of(page):
    """The card in the page, from its first line to its own closing </div> (div depth back to 0: the password field
    draws a </div> at the start of a line too, so the first such line is not the card's end)."""
    s = page.find('<div class="auth-card"')                # the sign-in card (id authCard) or the reset page's card
    if s < 0:
        return None
    depth = 0
    for m in re.finditer(r"<div\b|</div>", page[s:]):
        depth += 1 if m.group(0) == "<div" else -1
        if depth == 0:
            return page[s:s + m.end()]
    return None


def scripts_of(page):
    return re.findall(r'<script nonce="[^"]*">(.*?)</script>', page, re.S)


def snap():
    return copy.deepcopy(throttle.fail), len(PENDING), len(sessions.s), len(AUDIT)


# ---------------- 1. passkey account
print("1. a passkey account, the password step in place")
c = A.app.test_client()
n_sess, n_pend = len(sessions.s), len(PENDING)
r = c.post("/login", data={"username": PK, "password": PW, "next": "/"}, headers=SWAP)
j = r.get_json(silent=True) or {}
step = next((h for h in cookies(r) if h.startswith("lg_step=")), "")
ok("1 200 JSON, the passkey card", r.status_code == 200 and r.is_json and j.get("view") == "passkey"
   and 'id="pkGo"' in (j.get("card") or ""), (r.status_code, r.content_type, j.get("view")))
ok("1 the step cookie: HttpOnly, SameSite=Strict, 10 minutes", "HttpOnly" in step and "SameSite=Strict" in step
   and "Max-Age=600" in step, step[:20] + "...")
ok("1 NO session: no session cookie, no session made", not has_cookie(r, "lg_session") and len(sessions.s) == n_sess,
   (cookies(r)[:3], len(sessions.s)))
ok("1 one pending step (the passkey step)", len(PENDING) == n_pend + 1, len(PENDING) - n_pend)
g = c.get("/", headers=FORM)
ok("1 / still leads to the sign-in", g.status_code in (302, 303) and "/login" in g.headers.get("Location", ""),
   (g.status_code, g.headers.get("Location")))
evs = [e for e, _ in AUDIT]
ok("1 audit (R1): password_ok once, no login", evs.count("password_ok") == 1 and "login" not in evs, evs)
ok("1 no-store, Vary: X-Step", r.headers.get("Cache-Control", "").find("no-store") >= 0 and "X-Step" in r.headers.get("Vary", ""),
   (r.headers.get("Cache-Control"), r.headers.get("Vary")))
STEP_TOK = step.split(";")[0].split("=", 1)[1] if step else "missing"
BODIES = [r.get_data(as_text=True)]
JSON_PK = j.get("card") or ""

# ---------------- 8. the passkey after the swap
print("8. the passkey step after it")
o = c.post("/login/passkey-options", headers=FORM).get_json() or {}
ok("8 the step's challenge (only now, after the click)", bool(o.get("challenge")), o)
r8 = c.post("/login", data={"step": "passkey", "next": "/", "credential": json.dumps(KEYS[0].get(o) if o.get("rpId") else {})},
            headers=FORM)
ok("8 the passkey opens the session: 302 /welcome with the session cookie",
   r8.status_code in (302, 303) and "/welcome" in r8.headers.get("Location", "") and has_cookie(r8, "lg_session"),
   (r8.status_code, r8.headers.get("Location")))
ok("8 audit: login after password_ok", [e for e, _ in AUDIT][-1:] == ["login"] or "login" in [e for e, _ in AUDIT],
   [e for e, _ in AUDIT])
P_OK, L_IN = (next((k for e, k in AUDIT if e == want), {}) for want in ("password_ok", "login"))
FLOW = P_OK.get("flow") or "missing"
ok("8 the entries: the step the server opened, one flow id on the start and the finish", P_OK.get("step") == "passkey"
   and len(FLOW) == 16 and L_IN.get("flow") == FLOW, (P_OK, L_IN))
ok("8 ... the flow id is in no answer and no cookie", not any(FLOW in t for t in [*BODIES, r8.get_data(as_text=True), *cookies(r8), step,
                                                                                   json.dumps(o)]))
n_ok = [e for e, _ in AUDIT].count("password_ok")
r9 = c.post("/login", data={"step": "passkey", "next": "/", "credential": "{}"}, headers=FORM)
o9 = A.app.test_client().post("/login/passkey-options", headers=FORM)
ok("8 the finished step used again, and the options without a step: 401, no new password_ok", r9.status_code == 401
   and o9.status_code == 401 and [e for e, _ in AUDIT].count("password_ok") == n_ok, (r9.status_code, o9.status_code))
AUDIT.clear()
cf = A.app.test_client()
cf.set_cookie("flow", "forgedforgedforg")
cf.post("/login?flow=forgedforgedforg&step=none", data={"username": PK, "password": PW, "flow": "forgedforgedforg"},
        headers=dict(FORM, **{"X-Flow": "forgedforgedforg"}))
k = next((k for e, k in AUDIT if e == "password_ok"), {})
ok("8 the form without the page's script: the passkey step is recorded all the same; a flow id sent in is ignored",
   k.get("step") == "passkey" and k.get("detail") == "" and len(k.get("flow", "")) == 16 and "forged" not in json.dumps(AUDIT), AUDIT)
c8 = A.app.test_client()
r = c8.post("/login", data={"step": "passkey", "credential": "{}"}, headers=FORM)
ok("8 the passkey step without the step cookie: 401, no session", r.status_code == 401 and not has_cookie(r, "lg_session"),
   r.status_code)

# ---------------- 2. code account
print("2. an account with an authenticator code")
AUDIT.clear()
n_sess = len(sessions.s)
c2 = A.app.test_client()
r = c2.post("/login", data={"username": MF, "password": PW, "next": "/"}, headers=SWAP)
j = r.get_json(silent=True) or {}
ok("2 200 JSON, the code card, the step cookie", r.status_code == 200 and j.get("view") == "mfa"
   and 'data-v="mfa"' in (j.get("card") or "") and has_cookie(r, "lg_step"), (r.status_code, j.get("view")))
ok("2 no session", not has_cookie(r, "lg_session") and len(sessions.s) == n_sess)
ok("2 audit (R1): password_ok once", [e for e, _ in AUDIT] == ["password_ok"], [e for e, _ in AUDIT])
ok("2 ... with the code step on it, not a passkey", AUDIT[0][1].get("step") == "code", AUDIT)
BODIES.append(r.get_data(as_text=True))
JSON_MF = j.get("card") or ""

# ---------------- 3. {full: true}
print("3. the set-up account and an installation without a second factor")
for who, mfa, label in ((EN, True, "the set-up account"), (NF, False, "no second factor")):
    MFA_CELL.cell_contents = mfa
    AUDIT.clear()
    fail0, pend0, sess0 = copy.deepcopy(throttle.fail), len(PENDING), len(sessions.s)
    c3 = A.app.test_client()
    r = c3.post("/login", data={"username": who, "password": PW, "next": "/"}, headers=SWAP)
    j = r.get_json(silent=True) or {}
    ok(f"3 {label}: 200 {{full: true}}", r.status_code == 200 and j == {"full": True}, (r.status_code, j))
    ok(f"3 {label}: no step cookie, no pending step, no session, no throttle change",
       not has_cookie(r, "lg_step") and not has_cookie(r, "lg_session") and len(PENDING) == pend0
       and len(sessions.s) == sess0 and throttle.fail == fail0, (cookies(r)[:2], len(PENDING) - pend0, len(sessions.s) - sess0))
    ok(f"3 {label}: audit (R1) exactly one line, password_ok", [e for e, _ in AUDIT] == ["password_ok"], [e for e, _ in AUDIT])
    BODIES.append(r.get_data(as_text=True))
    r = c3.post("/login", data={"username": who, "password": PW, "next": "/"}, headers=FORM)
    ok(f"3 {label}: the entries say the form comes again, then what opened", [k.get("step") for e, k in AUDIT if e == "password_ok"]
       == ["again", "setup" if mfa else "none"], AUDIT)
    if mfa:
        ok(f"3 {label}: then the form's usual answer, the set-up page with its step", r.status_code == 200
           and has_cookie(r, "lg_step") and not has_cookie(r, "lg_session"), r.status_code)
    else:
        ok(f"3 {label}: then the form's usual answer, the session", r.status_code in (302, 303) and has_cookie(r, "lg_session"),
           r.status_code)
MFA_CELL.cell_contents = True

# ---------------- 5. wrong password
print("5. a wrong password")
AUDIT.clear()
c5 = A.app.test_client()
r = c5.post("/login", data={"username": WP, "password": "wrong-" + PW}, headers=SWAP)
j = r.get_json(silent=True) or {}
rp = A.app.test_client().post("/login", data={"username": WP, "password": "wrong-" + PW}, headers=FORM)
ep = re.search(r'<div class="auth-alert err" role="alert">([^<]*)</div>', rp.get_data(as_text=True))
ej = re.search(r'<div class="auth-alert err" role="alert">([^<]*)</div>', j.get("card") or "")
ok("5 401 JSON, the sign-in card with the error", r.status_code == 401 and j.get("view") == "signin" and bool(ej),
   (r.status_code, j.get("view")))
ok("5 the same words as the page (the count of tries aside)", bool(ep and ej)
   and re.sub(r"\d+", "N", ep.group(1)) == re.sub(r"\d+", "N", ej.group(1)), (ep and ep.group(1), ej and ej.group(1)))
for _ in range(3):
    c5.post("/login", data={"username": WP, "password": "wrong-" + PW}, headers=SWAP)
r = c5.post("/login", data={"username": WP, "password": PW}, headers=SWAP)
ok("5 five wrong (four in place, one by the form) lock: the right password then gets 429",
   r.status_code == 429 and (r.get_json(silent=True) or {}).get("view") == "signin", r.status_code)
ok("5 each wrong try audited once", [e for e, _ in AUDIT].count("login_failed") == 5, [e for e, _ in AUDIT])
kept_ = copy.deepcopy(throttle.fail)
for i_ in range(throttle.address_fails):                    # the whole address locked: the script gets the card that says so
    throttle.failed("127.0.0.1", f"made-up-{i_}")
r = c5.post("/login", data={"username": WP, "password": PW}, headers=SWAP)
j = r.get_json(silent=True) or {}
ok("5 a locked address: 429 JSON, the card with the minutes and no form", r.status_code == 429 and "Sign-in is locked" in (j.get("card") or "")
   and 'class="auth-card"' in j["card"] and "<form" not in j["card"], (r.status_code, sorted(j)))
throttle.fail.clear()
throttle.fail.update(kept_)

# ---------------- 6. header on a later step
print("6. the header on a later step")
c6 = A.app.test_client()
a = c6.post("/login", data={"step": "passkey", "credential": "{}"}, headers=SWAP)
b = c6.post("/login", data={"step": "passkey", "credential": "{}"}, headers=FORM)
ok("6 step=passkey with the header: the usual page (HTML, same status)", not a.is_json and a.status_code == b.status_code == 401
   and "text/html" in a.content_type, (a.status_code, a.content_type))

# ---------------- 7. CSRF (R2)
print("7. another site (R2)")
for hdr, label in (({"Origin": "https://other.example"}, "another site's Origin"),
                   ({"Sec-Fetch-Site": "cross-site"}, "Sec-Fetch-Site cross-site"),
                   ({"Origin": "null"}, "Origin null without same-origin")):
    for h0, how in ((SWAP, "in place"), (FORM, "form")):
        before = snap()
        r = A.app.test_client().post("/login", data={"username": MF, "password": PW}, headers={**h0, **hdr})
        ok(f"7 {label} ({how}): 403, no throttle change, no step, no session, no audit line",
           r.status_code == 403 and snap() == before and not has_cookie(r, "lg_step"), (r.status_code,))

# ---------------- 4. nothing exposed
print("4. nothing exposed in the answers")
bad = [w for b_ in BODIES for w in (STEP_TOK, "challenge", SECRET[PK], SECRET[MF], H, "allowCredentials") if w and w in b_]
ok("4 no step token, challenge, authenticator secret or password hash in any answer in place", not bad and STEP_TOK != "missing",
   [x[:6] for x in bad])

# ---------------- 9. R3 and R4
print("9. one card markup (R3); the same scripts on every sign-in page (R4)")
cp = A.app.test_client()
pg = cp.post("/login", data={"username": PK, "password": PW, "next": "/"}, headers=FORM).get_data(as_text=True)
ok("9 R3 passkey: the JSON's card is the page's card, byte for byte", bool(JSON_PK) and card_of(pg) == JSON_PK,
   (len(JSON_PK), len(card_of(pg) or "")))
pm = A.app.test_client().post("/login", data={"username": MF, "password": PW, "next": "/"}, headers=FORM).get_data(as_text=True)
ok("9 R3 code: the JSON's card is the page's card, byte for byte", bool(JSON_MF) and card_of(pm) == JSON_MF,
   (len(JSON_MF), len(card_of(pm) or "")))
ps = A.app.test_client().post("/login", data={"username": WP + "x", "password": "wrong"}, headers=FORM).get_data(as_text=True)
rs = A.app.test_client().post("/login", data={"username": WP + "x", "password": "wrong"}, headers=SWAP).get_json(silent=True) or {}
ok("9 R3 sign-in with an error: the same card (the count of tries aside)",
   card_of(ps) is not None and re.sub(r"\d+ (?:attempt|tr)", "N", card_of(ps)) == re.sub(r"\d+ (?:attempt|tr)", "N", rs.get("card") or ""),
   (len(card_of(ps) or ""), len(rs.get("card") or "")))
lg = A.app.test_client().get("/login", headers=FORM).get_data(as_text=True)
ok("9 R4 the passkey page and /login carry the same scripts (the passkey script on both)",
   scripts_of(pg) == scripts_of(lg) and any("/login/passkey-options" in s for s in scripts_of(lg)),
   (len(scripts_of(pg)), len(scripts_of(lg))))

# ---------------- 10. Back in place (ISSUES row 27b)
print("10. Back: a card button, turning the card in place")
BACK_BTN = re.compile(r'<button type="button" class="auth-btn ghost" data-show="([a-z]+)"><span>Back</span></button>')
rg = A.app.test_client().get("/register", headers=FORM)
CARDS = {"passkey page": (card_of(pg), "passkey", "signin"), "passkey card in place": (JSON_PK, "passkey", "signin"),
         "code page": (card_of(pm), "mfa", "signin"), "code card in place": (JSON_MF, "mfa", "signin"),
         "/login sign-in": (card_of(lg), "signin", "choice")}
if rg.status_code == 200:
    CARDS["/register"] = (card_of(rg.get_data(as_text=True)), "register", "choice")
ok("10 /register drawn (sign-up open)", rg.status_code == 200, rg.status_code)
for label, (cd, view, to) in CARDS.items():
    cd = cd or ""
    m = re.search(r'<(?:form|section) class="auth-view" data-v="%s".*?</(?:form|section)>' % view, cd, re.S)
    part = m.group(0) if m else ""
    ok(f"10 {label}: the {view} view's Back is a card button to {to}", BACK_BTN.findall(part) == [to], BACK_BTN.findall(part))
    ok(f"10 {label}: the {to} view it turns to is already in the card", f'data-v="{to}"' in cd)
    ok(f"10 {label}: no Back link, no link-styled Back", not re.search(r"<a [^>]*>\s*Back\s*</a>", cd) and "auth-back" not in cd)
handler = [s for s in scripts_of(lg) if 'closest("[data-show]")' in s]
ok("10 one script turns the card on data-show", len(handler) == 1, len(handler))
h = handler[0] if handler else ""
# the data-show listener alone (since row 27c the same script also holds go(), the data-go swap, which fetches)
i0 = h.find('closest("[data-show]")')
i1 = h.find("show(card.dataset.view", i0)
hs = h[i0:i1] if i0 >= 0 and i1 > i0 else ""
ok("10 the data-show listener makes no request and loads no page (no fetch, XMLHttpRequest, sendBeacon, location change, submit)",
   bool(hs) and not re.search(r"\bfetch\(|XMLHttpRequest|sendBeacon|location\.(?:href\s*=|assign|replace|reload)|\.submit\(", hs), len(hs))
ok("10 the choice's address is /login (Back on /register: a reload shows the same card)", 'v === "choice" ? "/login"' in h)

# ---------------- 11. every control on every sign-in card in place (ISSUES row 27c)
print("11. every control on the sign-in cards turns the card in place; no link, no page load")
GO = re.compile(r'<button type="button"[^>]*\bdata-go="([^"]+)"[^>]*>')
SIGNED_OUT = re.compile(r"^/(?:login|register|forgot)(?:\?|$)")
pages = {p: A.app.test_client().get(p, headers=FORM) for p in ("/login", "/login?form=signin", "/register", "/forgot", "/forgot?mode=ask")}
for p, r in pages.items():
    ok(f"11 {p}: drawn (200)", r.status_code == 200, r.status_code)
cards = {p: card_of(r.get_data(as_text=True)) or "" for p, r in pages.items()}
cards["passkey card in place"], cards["code card in place"] = JSON_PK, JSON_MF
BACK_SI = '<button type="button" class="auth-btn ghost" data-go="/login?form=signin"><span>Back to sign in</span></button>'
FORGOT = '<button type="button" class="auth-link" data-go="/forgot">Forgot password?</button>'
CONTROLS = [
    ("/login", "Sign in", '<button type="button" class="auth-btn" data-show="signin"><span>Sign in</span></button>'),
    ("/login", "Create an account", '<button type="button" class="auth-btn ghost" data-go="/register"><span>Create an account</span></button>'),
    ("/login", "Forgot password? (choice)", FORGOT),
    ("/login?form=signin", "Forgot password? (sign-in)", FORGOT),
    ("/login?form=signin", "Back (sign-in)", '<button type="button" class="auth-btn ghost" data-show="choice"><span>Back</span></button>'),
    ("/register", "Back (register)", '<button type="button" class="auth-btn ghost" data-show="choice"><span>Back</span></button>'),
    ("/forgot", "Use my authenticator", '<button type="button" data-go="/forgot?mode=self" role="tab" aria-selected="true">Use my authenticator</button>'),
    ("/forgot", "Ask an administrator", '<button type="button" data-go="/forgot?mode=ask" role="tab" aria-selected="false">Ask an administrator</button>'),
    ("/forgot", "Back to sign in", BACK_SI),
    ("/forgot?mode=ask", "Use my authenticator (ask)", '<button type="button" data-go="/forgot?mode=self" role="tab" aria-selected="false">Use my authenticator</button>'),
    ("/forgot?mode=ask", "Back to sign in (ask)", BACK_SI),
]
for p, label, html in CONTROLS:
    ok(f"11 {p}: {label} is a card button turning the card in place", html in cards[p])
for p, cd in cards.items():
    ok(f"11 {p}: no link and no GET form in the card (each one was a page load)", bool(cd) and "<a " not in cd
       and 'method="get"' not in cd, re.findall(r"<a [^>]*>", cd)[:3])
targets = sorted({t for cd in cards.values() for t in GO.findall(cd)})
ok("11 the data-go targets are the sign-in pages", bool(targets) and all(SIGNED_OUT.match(t) for t in targets), targets)
for t in targets:
    r = A.app.test_client().get(t, headers=FORM, follow_redirects=True)
    ok(f"11 data-go {t}: answers a sign-in card to put in place (200, an auth-card, signed out)",
       r.status_code == 200 and card_of(r.get_data(as_text=True)) is not None and SIGNED_OUT.match(r.request.path), (r.status_code, r.request.path))
# the templates themselves (enrol_done.html is reached only after a sign-up: read from the file)
TPL = {tn: open(os.path.join(PLATFORM, "templates", tn), encoding="utf-8").read()
       for tn in ("_login_card.html", "login.html", "forgot.html", "enrol.html", "enrol_done.html")}
ok("11 no sign-in template has a link or a GET form (enrol_done's Sign in and Back to sign in were links)",
   not any(re.search(r"<a\s", t) or 'method="get"' in t for t in TPL.values()), [n for n, t in TPL.items() if re.search(r"<a\s", t)])
ok("11 every \"Back to sign in\" is the full-width card button", all(t.count("Back to sign in") == t.count("><span>Back to sign in</span></button>")
   for t in TPL.values()) and BACK_SI in TPL["forgot.html"] and 'class="auth-btn ghost" data-go="/login?form=signin"><span>Back to sign in' in TPL["enrol_done.html"])
ok("11 enrol_done: Sign in turns the sign-in card in place", '<button type="button" class="auth-btn" data-go="/login?form=signin"><span>Sign in</span></button>' in TPL["enrol_done.html"])
# the scripts: the data-go swap, on every page that has such a control, with the sign-in page's scripts
ok("11 the card script swaps a data-go card in place inside the turn (fetch, LGTurn.out, swapIn; a failure loads the page)",
   all(k in h for k in ('closest(".auth-card [data-go]")', "T.out(card)", "T.swapIn(card, next, started, ready)", "load(url)")))
fs = scripts_of(pages["/forgot"].get_data(as_text=True))
ok("11 /forgot carries /login's scripts (the sign-in card turned in there works the same)", fs == scripts_of(lg), (len(fs), len(scripts_of(lg))))
ok("11 enrol_done has no script list of its own (auth_base.html's one list, row 27d)",
   "signin_js(" not in TPL["enrol_done.html"] and "block scripts" not in TPL["enrol_done.html"])
step = [s for s in scripts_of(lg) if '"X-Step"' in s or "X-Step" in s]
ok("11 the name typed is put back in the next card's sign-in form (Back from the passkey or code card)",
   len(step) == 1 and "u.value = typed" in step[0], len(step))

# ---------------- 12. the steps that send a form (ISSUES row 27d; the Architect's D1-D11, the lead's decision A)
print("12. Confirm, Set new password and Notify administrators in place; the session-opening steps and sign-up the usual way")
auth.email_domain_problem = lambda email: None             # made-up sign-ups: no DNS look-up (the rule is checked elsewhere)
while not (1 <= time.time() % 30 <= 25):                    # the codes below stay in one 30-second window
    time.sleep(0.5)
TOTP = lambda s: auth.totp_at(s, int(time.time() // 30))    # noqa: E731


def answer(r):
    """(status, final path, the card or None) of an answer as the page's fetch sees it (redirects followed)."""
    return r.status_code, r.request.path + (("?" + r.request.query_string.decode()) if r.request.query_string else ""), \
        (card_of(r.get_data(as_text=True)) or (re.search(r'<form class="auth-card".*?</form>', r.get_data(as_text=True), re.S) or [None])[0])


def in_place(label, r, status):
    st, path, cd = answer(r)
    ok(f"12 {label}: {status}, the answer's final address is a sign-in page and it carries a card to put in place",
       st == status and bool(SIGNED_OUT.match(path)) and cd is not None and not r.is_json, (st, path, cd is not None))
    return cd or ""


# sign-up Continue: the usual way; the set-up page is a page of its own, whose policy alone names the QR library
NEW = "swapchk" + str(secrets.randbelow(10**9))
REG = {"username": NEW, "full_name": "Swap Check", "organisation": "Swap Check Org", "email": "swap@walk.test",
       "country": "KE", "password": PW, "password2": PW}
cr = A.app.test_client()
r = cr.post("/register", data=REG, headers=FORM)
en = r.get_data(as_text=True)
lg_csp = pages["/login"].headers.get("Content-Security-Policy", "")
ok("12 sign-up Continue (the usual way): the set-up page, its policy naming no outside script (the QR library is in the page); /login's names none",
   r.status_code == 200 and 'name="step" value="enrol"' in en and "qrcode" not in r.headers.get("Content-Security-Policy", "qrcode")
   and "cdnjs" not in r.headers.get("Content-Security-Policy", "")
   and "qrcode" not in lg_csp and "cdnjs" not in lg_csp, lg_csp[:120])
sec = (re.search(r"<code>([A-Z2-7]+)</code>", en) or [None, ""])[1]
# authenticator Confirm: a wrong code (the set-up card again), then the recovery codes
in_place("authenticator Confirm, a wrong code", cr.post("/register", data={"step": "enrol", "code": "000000", "next": "/"},
                                                        headers=FORM, follow_redirects=True), 401)
r = cr.post("/register", data={"step": "enrol", "code": TOTP(sec), "next": "/"}, headers=FORM, follow_redirects=True)
done, done_page = in_place("authenticator Confirm", r, 200), r.get_data(as_text=True)
ok("12 authenticator Confirm: the recovery codes card, kept by no cache (no-store), no session opened",
   'class="auth-codes"' in done and "no-store" in r.headers.get("Cache-Control", "") and not has_cookie(r, "lg_session"))
# Set new password: a wrong code, then the right code and a recovery code (302 to the sign-in page, followed)
FR, FRC = "lg-test-" + str(secrets.randbelow(10**9)), "a1b2-c3d4-e5f6"
FRS = base64.b32encode(os.urandom(20)).decode().rstrip("=")
with users.lock:
    users._load()
    users.data["users"][FR] = {"hash": H, "role": "analyst", "status": "active", "totp": FRS, "changed": 0, "created": 1,
                               "pw_set_at": int(time.time()), "profile": {"full_name": FR},
                               "recovery": [generate_password_hash(FRC)]}
    users.save()
NEWPW = "Quiet-Meadow-Compass-47?"
in_place("Set new password, a wrong code", A.app.test_client().post(
    "/forgot", data={"mode": "self", "username": FR, "code": "000000", "recovery": FRC, "password": NEWPW, "password2": NEWPW},
    headers=FORM, follow_redirects=True), 401)
r = A.app.test_client().post("/forgot", data={"mode": "self", "username": FR, "code": TOTP(FRS), "recovery": FRC,
                                              "password": NEWPW, "password2": NEWPW}, headers=FORM, follow_redirects=True)
cd = in_place("Set new password", r, 200)
ok("12 Set new password: the server's redirect ends on /login with its notice, no session opened (the fetch follows it)",
   len(r.history) == 1 and r.request.path == "/login" and auth.PASSWORD_CHANGED in r.get_data(as_text=True)
   and not any(has_cookie(h, "lg_session") for h in r.history))
# Notify administrators (the user, r27c: "when i submit password request by administrator it breaks for about a second")
r = A.app.test_client().post("/forgot", data={"mode": "ask", "username": FR}, headers=FORM, follow_redirects=True)
cd = in_place("Notify administrators", r, 200)
ok("12 Notify administrators: the reset card in its done state", "the administrators have been notified" in cd)
# D4: every signed-out page the same scripts, from one list (the set-up and recovery code pages included)
# the set-up page also carries the QR library, in the page (signin_assets.VENDOR): the one script the others do not have
SETUP_ALL = scripts_of(en)
QRLIB = [s for s in SETUP_ALL if s.startswith("var qrcode=function(){")]
SC = {"/login": scripts_of(lg), "/register": scripts_of(pages["/register"].get_data(as_text=True)),
      "/forgot": scripts_of(pages["/forgot"].get_data(as_text=True)),
      "the set-up page": [s for s in SETUP_ALL if s not in QRLIB],
      "the recovery codes page": scripts_of(done_page)}
ok("12 D4 one script list: /login, /register, /forgot, the set-up and the recovery codes pages carry the same scripts (enrol.js among them)",
   len({tuple(v) for v in SC.values()}) == 1 and any("createDataURL" in s for s in SC["/login"]), {k: len(v) for k, v in SC.items()})
BASE = open(os.path.join(PLATFORM, "templates", "auth_base.html"), encoding="utf-8").read()
ok("12 D4 the list is auth_base.html's (seven scripts, no condition), no sign-in template has its own but the set-up page's QR library; denied.html keeps the first three",
   'signin_js("lg-select", "auth-bg", "auth-turn", "auth-card", "enrol", "auth-passkey", "auth-step")' in BASE
   and not any("signin_js(" in t for n, t in TPL.items() if n != "enrol.html")
   and TPL["enrol.html"].count("signin_js(") == 1 and TPL["enrol.html"].count('signin_js("qrcode")') == 1
   and 'signin_js("lg-select", "auth-bg", "auth-turn")' in open(os.path.join(PLATFORM, "templates", "denied.html"), encoding="utf-8").read())
VENDOR_JS = open(os.path.join(PLATFORM, "static", "js", "vendor", "qrcode-generator-1.4.4.min.js"), encoding="utf-8").read()
ok("12 the QR library: in the set-up page itself, once, after the page's own scripts, the pinned file as published "
   "(only \"</\" written \"<\\/\"); no other page carries it; no sign-in template or page names cdnjs",
   len(QRLIB) == 1 and SETUP_ALL[-1] == QRLIB[0]
   and QRLIB[0] == VENDOR_JS.replace("</", "<\\/").replace("<!--", "<\\!--")
   and not any(s.startswith("var qrcode=function(){") for k, v in SC.items() for s in v)
   and not any("qrcode" in t for n, t in TPL.items() if n != "enrol.html") and not any("cdnjs" in t for t in TPL.values())
   and "cdnjs" not in en and not any("cdnjs" in s for s in SC["/login"]), (len(QRLIB), len(SETUP_ALL)))
# the scripts (the page's own words for what the browser does)
JS = "\n".join(SC["/login"])
st = next((s for s in SC["/login"] if "X-Step" in s), "")  # "" on files without it (the negative)
card_js = next((s for s in SC["/login"] if 'closest(".auth-card [data-go]")' in s), "")  # "" on files without it (the negative)
pk_js = next((s for s in SC["/login"] if "/login/passkey-options" in s), "")  # "" on files without it (the negative)
en_js = next((s for s in SC["/login"] if "createDataURL" in s), "")  # "" on files without it (the negative)
ok("12 the sign-in (row 27) kept: X-Step, redirect error, {full: true} sent the usual way, the same failure words; only the save offer added (the password cleared at every end)",
   'headers: { "X-Step": "card" }, redirect: "error" })' in st and 'if (o && o.full === true) { pw = ""; form.submit(); return; }' in st
   and 'alertIn(card, "The connection failed. Try again.")' in st and "T.swapIn(card, next, T.out(card), ready)" in st)
ok("12 in place: only Confirm, Notify administrators, and Set new password where the browser can be offered the password",
   "if (!(confirmForm(form) || askForm(form) || (resetForm(form) && canStore()))) return;" in st
   and 'const confirmForm = (f) => f.matches("form.auth-card") && field(f, "step", "enrol");' in st)
ok("12 DBSC: no step whose success opens the session is sent by a script (Verify, the passkey, the expired password, "
   "sign-up Continue: the usual way); the passkey script still submits its form", 'data-v="mfa"' not in st and 'data-v="passkey"' not in st
   and 'data-v="expired"' not in st and 'data-v="register"' not in st.split("const going = new WeakSet();")[0] and "form.submit();" in pk_js and ".send(" not in pk_js)
ok("12 send(): a fetch POST to the form's own address with its own fields, no-store, redirects followed",
   'fetch(form.action, { method: "POST", body: new FormData(form), credentials: "same-origin", cache: "no-store",' in st
   and 'redirect: "follow" })' in st)
ok("12 D1 one list of what may go in place (signedOut: this site AND a sign-in page), used by the GET and the send alike",
   card_js.count("const SIGNED_OUT =") == 1 and "at.origin === location.origin && SIGNED_OUT.test" in card_js
   and "if (!C.signedOut(at) || !type.includes(\"text/html\")) {" in st and 'for (const s of next.querySelectorAll("script")) s.remove();' in card_js)
ok("12 D1 an answer off the list is not read (its body cancelled) and not shown", "r.body.cancel()" in st and "location.replace" not in st)
ok("12 (b) an answer that cannot be shown is NEVER sent again: fixed plain words, one button that opens the form by GET",
   "Nothing was sent again." in st and 's.textContent = "Reload the form"' in st and "b.dataset.go = again(form)" in st
   and st.count("form.submit()") == 1)
# Row 27e (the user: "saying 500 is a bad idea it should just say what it is than giving 500 thatll give the hacker
# motivation"): the card for an answer that cannot be shown carries no status number and no server detail. Driven by
# planted 500 / 502 / 403 answers: the card's words are built by unusable() alone (it is given no answer at all), so its
# text is the same for every one of them; the check reads that text out of the script and fails on a 1xx-5xx number,
# "HTTP", "status" or an answer's own text, and on any path from the answer (r.status, statusText, r.text) into it.
def _unusable_src(src):
    i = src.find("function unusable(")
    j = src.find("function send(", i)
    return src[i:j] if i >= 0 and j > i else ""
def _no_status(src):
    u = _unusable_src(src)
    words = re.findall(r'textContent = ("[^"]*"|`[^`]*`)', u)
    text = " ".join(words)
    calls = re.findall(r"unusable\(([^)]*)\)", src)
    return (bool(u) and bool(words) and not re.search(r"\b[1-5]\d\d\b", text) and "HTTP" not in text
            and "status" not in text.lower() and "${" not in text
            and not re.search(r"status|statusText|\.text\(|\.message", u)
            and all(c.strip() == "card, form" for c in calls if not c.startswith("card, form, status) {")))
PLANTED = {}
for code in (500, 502, 403):
    PLANTED[code] = (code, "text/plain", "x")                # what the walk plants; the card is the same for each
ok("13 no status number on any signed-out card: the cannot-be-shown card's words carry no 1xx-5xx number, no HTTP, no "
   "status and no answer text, for planted 500 / 502 / 403 answers (all reach unusable(card, form), given nothing of "
   "the answer)", _no_status(st) and len(PLANTED) == 3)
ok("13 nothing from an answer goes to the console from the sign-in scripts (no console.* at all)",
   all("console." not in s for s in (st, card_js, en_js, next((s for s in SC["/login"] if "function swapIn(" in s), ""),
                                     next((s for s in SC["/login"] if "fib(14000)" in s), ""))))
# the negative: on live's r27d files (r27e_neg.sh) the row above FAILS, as their card carries "(status ${...})"
ok("12 (c) no answer: the card turns back with the same words as the sign-in", st.count('alertIn(card, "The connection failed. Try again.")') == 2)
ok("12 D3 the old card's fields are emptied as it leaves; the key and the codes leave the page on pagehide",
   'for (const i of card.querySelectorAll("input")) i.value = "";' in card_js
   and 'addEventListener("pagehide"' in en_js and '".auth-codes, .auth-key, #qr"' in en_js)
ok("12 D3/D8 nothing kept: no storage, no history state, no dataset in the send script",
   not re.search(r"sessionStorage|localStorage|pushState|dataset\.(?!go\b)", st))
ok("12 D5 one send at a time, from the click to the answer (a second submit is held, not sent the usual way)",
   re.search(r"e\.preventDefault\(\);[^\n]*\n\s*if \(busy\) return;", st) is not None)
ok("12 N1/D7 the save offer only on the server's success answer, judged by what the answer is (the next card's view, the redirect)",
   'if (r.ok && ["mfa", "passkey", "expired"].includes(o.view)) offer(typed, pw);' in st
   and 'if (r.ok && pw && r.redirected && at.pathname === "/login" && action.pathname === "/forgot") offer(typed, pw);' in st
   and st.count("new PasswordCredential(") == 1)
ok("12 D9/D11 the credential is the typed name and the password only; the page never reads credentials",
   "PasswordCredential({ id, password })" in st and "navigator.credentials.get" not in JS.replace("navigator.credentials.get({ publicKey", ""))
# the forms sent the usual way (the user: "yeah theres a small brief break"): a cross-document view transition
WEL = open(os.path.join(PLATFORM, "templates", "welcome.html"), encoding="utf-8").read()
CSS = open(os.path.join(PLATFORM, "static", "css", "auth.css"), encoding="utf-8").read()
turn_js = next((s for s in SC["/login"] if "function swapIn(" in s), "")  # "" on files without it (the negative)
ok("12 view transition: every page built on auth_base.html opts in (no reduced motion), the card named; /welcome and "
   "auth.css (which /welcome loads) do not, so the dive is as it was",
   "@media (prefers-reduced-motion: no-preference) { @view-transition { navigation: auto; } }" in BASE
   and ".auth-card { view-transition-name: auth-card; }" in BASE and "view-transition" not in WEL and "view-transition" not in CSS
   and all("@view-transition" in pages[p].get_data(as_text=True) for p in ("/login", "/register", "/forgot"))
   and "@view-transition" in en and "@view-transition" in done_page)
ok("12 view transition: the inline style is allowed by its nonce in the signed-out policy, never by 'unsafe-inline'",
   all("style-src 'self' 'nonce-" in x and "unsafe-inline" not in x for x in (lg_csp, r.headers.get("Content-Security-Policy", ""))))
ok("12 view transition: the arriving card does not turn or rise as well (pagereveal with a transition, or one active)",
   ':active-view-transition' in turn_js and 'addEventListener("pagereveal", (e) => { if (e.viewTransition) arrived(); }, { once: true })' in turn_js
   and 'document.body.classList.add("auth-arrived")' in turn_js and ".auth-arrived .auth-hero { animation: none; }" in BASE)
bg_js = next((s for s in SC["/login"] if "fib(14000)" in s), "")  # "" on files without it (the negative)
ok("12 view transition: the globe's land is there from the first frame (no fade-in again) when the page came by one",
   "const arrived = () => { landAlpha = 1; };" in bg_js
   and "for (const p of [v.ready, v.finished, v.updateCallbackDone]) p?.catch(() => {});" in bg_js
   and 'if (!document.body.classList.contains("lg-welcome")) arrived();' in open(os.path.join(PLATFORM, "static", "js", "auth-bg.js"), encoding="utf-8").read())
ok("12 the one feature test (canStore), in one place", JS.count("const canStore =") == 1
   and "window.PasswordCredential && navigator.credentials && navigator.credentials.store" in st)

# ---------------- 13. row 27e: the sign-in wait, the set-up card's QR in place, again() per form, no aborted-transition error
print("13. the sign-in waits in view; a set-up card put in place draws its QR; again() opens each form's own route")
si = st.split("const turn = (card) =>")[0]
ok("13 the sign-in (the user: \"okay hope you dont create further issues\"): no turn at the click; the card turns only "
   "when a new step's answer is in (T.out at the swap), a wrong password replaces the card at once",
   "T.out(" not in si.split("fetch(form.action")[0] and "if (T && o.view !== \"signin\") T.swapIn(card, next, T.out(card), ready);" in si
   and "card.replaceWith(next); ready(next);" in si and "T.back(" not in si)
ok("13 the sign-in's busy button: disabled and aria-busy while it waits, its label kept; both undone when no answer came",
   'btn.setAttribute("aria-busy", "true")' in si and 'btn.removeAttribute("aria-busy")' in si and "btn.disabled = true" in si
   and "btn.textContent" not in si)
ok("13 D7 kept: the offer only for a next step's view (a wrong password answers view signin: no store())",
   'if (r.ok && ["mfa", "passkey", "expired"].includes(o.view)) offer(typed, pw);' in si)
ok("13 E1 every card put in place passes one hook that draws a set-up card's QR code before it turns in (enrol.js draw(), the same function)",
   re.search(r"if \(window\.(\w+)\) window\.\1\(next\);", card_js) is not None
   and re.search(r"if \(window\.(\w+)\) window\.\1\(next\);", card_js).group(1) in en_js
   and re.search(r"window\.(\w+) = draw;", en_js) is not None and 'const img = (root || document).querySelector("#qr");' in en_js
   and 'addEventListener("load", () => draw());' in en_js)
c401 = A.app.test_client()
c401.post("/register", data=dict(REG, username=NEW + "e", email="swape@walk.test"), headers=FORM)
w = c401.post("/register", data={"step": "enrol", "code": "000000", "next": "/"}, headers=FORM)
ok("13 E1 a wrong Confirm code answers with the set-up card again (401, its QR image to draw, the library on that page)",
   w.status_code == 401 and 'id="qr"' in w.get_data(as_text=True) and "data-uri=" in w.get_data(as_text=True)
   and "var qrcode=function(){" in w.get_data(as_text=True))
AG = {"/register": "/register", "/login": "/login?form=signin"}
ok("13 E2 again(): the set-up at sign-up -> /register; the set-up at sign-in (enrol.html posts to /login) -> the sign-in "
   "form; the reset -> /forgot?mode=self; the ask -> /forgot?mode=ask",
   'if (at === "/register") return "/register";' in st and 'if (at === "/login") return "/login?form=signin";' in st
   and 'return `/forgot?mode=${askForm(form) ? "ask" : "self"}`;' in st
   and 'action="{{ \'/register\' if request.path == \'/register\' else \'/login\' }}"' in TPL["enrol.html"])
for tgt, want in (("/register", 'data-v="register"'), ("/login?form=signin", 'data-v="signin"'),
                  ("/forgot?mode=self", 'name="mode" value="self"'), ("/forgot?mode=ask", 'name="mode" value="ask"')):
    g = A.app.test_client().get(tgt)
    ok(f"13 E2 again() target {tgt}: 200 by GET, the form it names", g.status_code == 200 and want in g.get_data(as_text=True),
       (g.status_code, want))
ok("13 sign-up Continue (the user: \"why did it hang for brief second when i was going to the qr code\"): still the usual "
   "submit; after the form's own checks the button is busy at once (aria-busy, a label), a second press sends nothing",
   'form.matches(\'.auth-card form[data-v="register"]\')' in st and 'btn.setAttribute("aria-busy", "true")' in st
   and 'label.textContent = "Setting up your account…";' in st and "if (going.has(form)) { e.preventDefault(); return; }" in st)
ok("13 the set-up page fetches nothing for the QR library (no preload, no outside script: it is in the page, 2026-12-11); "
   "the undrawn image is hidden",
   "cdnjs" not in TPL["enrol.html"] and 'rel="preload"' not in TPL["enrol.html"] and "<script src=" not in TPL["enrol.html"]
   and ".auth-qr:not([src]) { visibility: hidden; }" in BASE and "{% block head_extra %}{% endblock %}" in BASE)
ok("13 the QR box does not play its entrance again on a set-up card put in place or reached by a cross-fade (auth.css:58 "
   "fades it in from nothing over 0.75 s: the walk's frames showed the card without its QR box for that time)",
   '.auth-card.{{ sn("lg-settled") }} .auth-qr-wrap, .auth-arrived .auth-qr-wrap { animation: none; }' in BASE
   and re.search(r"\.auth-card\.[\w-]+ \.auth-qr-wrap, \.auth-arrived \.auth-qr-wrap \{ animation: none; \}", lg) is not None)
ok("13 no other page carries the library (the set-up page's alone); no policy before sign-in names it",
   not any("qrcode" in t for n, t in TPL.items() if n != "enrol.html") and "qrcode" not in lg_csp
   and "var qrcode=function(){" not in pages["/login"].get_data(as_text=True) and "var qrcode=function(){" in en and "qrcode" not in
   A.app.test_client().post("/register", data=dict(REG, username=NEW + "f", email="swapf@walk.test"), headers=FORM).headers.get("Content-Security-Policy", "qrcode"))
ok("13 the dropped transition on the way to /welcome is not an error: caught where the page is handed it (pagereveal, auth-bg.js) "
   "and where it is offered (pageswap, auth-turn.js)",
   "p?.catch(() => {})" in bg_js and "p?.catch(() => {})" in turn_js
   and "if (to && !/^\\/(?:login|register|forgot)$/.test(to)) v.skipTransition();" in turn_js)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
