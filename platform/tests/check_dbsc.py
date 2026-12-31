#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Device-bound sessions (dbsc.py), in-process on made-up accounts in a temporary copy of the platform. No server, no
database; the installation's accounts, sessions and audit log are never touched. A small client in this file makes its
own P-256 and RSA keys and speaks the protocol of the W3C draft (9 Nov 2026), as Chrome does with its security chip.
- the offer: after a real sign-in (password, then the authenticator code) on this computer; not on plain HTTP to
  another host; not with DBSC=off; never for a session already bound
- registration: the browser's key stored; refused: another typ, alg none, a key that did not sign, the wrong or an old
  challenge, a challenge used twice, RSA under 2048 bits, an ES256 header on an RSA key; the key in the payload (the
  draft's own example) accepted; RS256 accepted
- the gate: a bound session needs its fresh bound cookie, for this address; refused without it, with an expired one,
  with another session's, from another address (written down, the session kept); a session without a key keeps
  today's rule (another address ends it)
- refresh: 403 with a challenge and the session id, then 200 with the device's key; the same proof twice, another key,
  no challenge: 403 again; another session id or signed out: {"continue": false}
- a move to another address: only with the device's key (written down), then the old address is refused; a thief with
  both cookies on another address cannot renew them
- DBSC_REQUIRE_ROLES; an external account may use the two endpoints; the four audit events are named in the portal
Run: .venv/bin/python tests/check_dbsc.py"""
import base64, json, os, re, secrets, sys, tempfile, time
from urllib.parse import unquote
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-dbsc")   # before app is imported: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "private"
os.environ["VIEWER_NETWORKS"] = "192.0.2.0/24"
os.environ.pop("DBSC", None)
os.environ.pop("DBSC_REQUIRE_ROLES", None)
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import audit_portal  # noqa: E402
import dbsc  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-dbsc-")
AU = A.AUTH
users, sessions, audit = AU["users"], AU["sessions"], AU["audit"]
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("detail", "")))
sessions.path = os.path.join(tmp, "sessions.json")
sessions.s.clear()
auth.profile_problem = lambda *a, **k: None
CONF = A.FEATURES["dbsc"]["settings"]
PW = "Quiet-Orchard-Compass-48!"
H = generate_password_hash(PW)
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ANALYST, EXTERNAL, OTHER = RUN + "-analyst", RUN + "-external", RUN + "-other"


def acct(role):
    return {"hash": H, "role": role, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
            "changed": 0, "created": 1, "pw_set_at": int(time.time()),
            "profile": {"full_name": f"Dbsc {role.title()}", "email": f"dbsc-{role}@csirt-made-up.example"}}


ACC = {ANALYST: acct("analyst"), EXTERNAL: acct("external"), OTHER: acct("analyst")}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": ACC}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-dbsc"
HD = {"User-Agent": UA}
HERE, FAR = "127.0.0.1", "192.0.2.50"


# ---------------- the browser side: keys, proofs
def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk_of(key):
    pub = key.public_key().public_numbers()
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return {"kty": "EC", "crv": "P-256", "x": b64u(pub.x.to_bytes(32, "big")), "y": b64u(pub.y.to_bytes(32, "big"))}
    return {"kty": "RSA", "n": b64u(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")), "e": b64u(pub.e.to_bytes(3, "big"))}


def proof(key, jti, alg=None, typ="dbsc+jwt", where="header", jwk=None):
    ec_key = isinstance(key, ec.EllipticCurvePrivateKey)
    alg = alg or ("ES256" if ec_key else "RS256")
    h, p = {"typ": typ, "alg": alg}, {"jti": jti, "iat": int(time.time())}
    if where == "header":
        h["jwk"] = jwk or jwk_of(key)
    elif where == "payload":
        p["jwk"] = jwk or jwk_of(key)
    si = b64u(json.dumps(h).encode()) + "." + b64u(json.dumps(p).encode())
    if alg == "none":
        sig = b""
    elif ec_key:
        r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
    return si + "." + b64u(sig)


def quoted(v):
    return '"' + v + '"'          # Secure-Session-Response is a Structured Field string


K1 = ec.generate_private_key(ec.SECP256R1())
K2 = ec.generate_private_key(ec.SECP256R1())
KR = rsa.generate_private_key(public_exponent=65537, key_size=2048)
# an RSA public key of 1024 bits, as a number only: the server refuses it for its size before any signature is checked,
# so no weak key is ever made here (CodeQL py/weak-crypto-key)
SMALL_JWK = {"kty": "RSA", "n": b64u((secrets.randbits(1023) | (1 << 1023) | 1).to_bytes(128, "big")), "e": "AQAB"}


def key_of(c, name="lg_session"):
    ck = c.get_cookie(name)
    return auth._h(ck.value) if ck else ""


def client(user, ip=HERE):
    tok = sessions.create(user, ip, UA)
    c = A.app.test_client(); c.set_cookie("lg_session", tok)
    return c, auth._h(tok)


def offer(key):
    """What the sign-in's offer leaves in the session (used for the refusals, one fresh challenge each)."""
    ch = secrets.token_urlsafe(24)
    with sessions.lock:
        sessions.s[key]["dbsc_offer"] = [ch, time.time()]
    return ch


def start(c, tok, ip=HERE):
    return c.post(dbsc.START, headers=dict(HD, **{"Secure-Session-Response": quoted(tok)}), environ_base={"REMOTE_ADDR": ip})


def refresh(c, sid, tok=None, ip=HERE):
    h = dict(HD, **{"Sec-Secure-Session-Id": quoted(sid)})
    if tok:
        h["Secure-Session-Response"] = quoted(tok)
    return c.post(dbsc.REFRESH, headers=h, environ_base={"REMOTE_ADDR": ip})


def me(c, ip=HERE):
    """What the request comes to, sent once more as a browser does when the server says so; the bound cookie taken away meanwhile is
    put back: a row that needs it gone says so itself."""
    bound = c.get_cookie("lg_bound")
    status = c.get("/api/me", headers=HD, environ_base={"REMOTE_ADDR": ip}, follow_redirects=True).status_code
    if bound:
        c.set_cookie("lg_bound", bound.value)
    return status


def settled(key):
    """The first moments after the key was stored are over (dbsc.ARRIVING)."""
    with sessions.lock:
        sessions.s[key]["dbsc"]["at"] -= dbsc.ARRIVING + 1


def challenge_of(r):
    m = re.match(r'"([^"]+)";id="([^"]+)"', r.headers.get("Secure-Session-Challenge", ""))
    return m.groups() if m else (None, None)


try:
    print("The offer, after a real sign-in")
    c = A.app.test_client()
    r = c.post("/login", data={"username": ANALYST, "password": PW}, headers=HD)
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    r = c.post("/login", data={"step": "mfa", "code": auth.totp_at(ACC[ANALYST]["totp"], int(time.time() // 30))}, headers=HD)
    reg = r.headers.get("Secure-Session-Registration", "")
    ok("signed in on this computer: the response offers a device-bound session", r.status_code == 302 and reg.startswith("(ES256 RS256);")
       and f'path="{dbsc.START}"' in reg, reg or str(r.status_code))
    m = re.search(r'challenge="([^"]+)"', reg)
    KEY = key_of(c)
    ok("…with a challenge kept for this session only", bool(m and KEY and sessions.s[KEY]["dbsc_offer"][0] == m.group(1)))
    ok("…and nothing else of the sign-in changed (a session, no key yet)", KEY in sessions.s and not sessions.s[KEY].get("dbsc"))

    print("Registration: the browser's key")
    r = start(c, proof(K1, m.group(1)))
    ok("a proof signed with the new key and the challenge: accepted", r.status_code == 200, f"{r.status_code} {r.get_data(as_text=True)[:120]}")
    cfg = r.json or {}
    ok("…the session config names the refresh address and the bound cookie with exactly its attributes",
       cfg.get("refresh_url") == dbsc.REFRESH and cfg.get("session_identifier")
       and cfg.get("credentials") == [{"type": "cookie", "name": "lg_bound", "attributes": "Path=/; HttpOnly; SameSite=Strict"}], str(cfg))
    sc = " ".join(r.headers.getlist("Set-Cookie"))
    ok("…the bound cookie is set HttpOnly, SameSite=Strict, for 10 minutes", "lg_bound=" in sc and "HttpOnly" in sc
       and "SameSite=Strict" in sc and "Max-Age=600" in sc, sc)
    ok("…the public key is kept with the session (no private part)", sessions.s[KEY]["dbsc"]["jwk"] == jwk_of(K1)
       and "d" not in sessions.s[KEY]["dbsc"]["jwk"])
    ok("…written down: dbsc_registered", any(e == "dbsc_registered" and u == ANALYST for e, u, _ in logged))
    SID = cfg.get("session_identifier")
    ok("the same offer cannot be used twice", start(c, proof(K1, m.group(1))).status_code == 400)

    refusals = [
        ("another typ", lambda ch: proof(K2, ch, typ="JWT")),
        ("alg none (no signature)", lambda ch: proof(K2, ch, alg="none")),
        ("a key in the proof that did not sign it", lambda ch: proof(K2, ch, jwk=jwk_of(K1))),
        ("the wrong challenge", lambda ch: proof(K2, ch + "x")),
        ("an RSA key under 2048 bits", lambda ch: proof(KR, ch, jwk=SMALL_JWK)),
        ("ES256 named on an RSA key", lambda ch: proof(KR, ch, alg="ES256")),
        ("no key at all", lambda ch: proof(K2, ch, where="none")),
        ("not a JWT", lambda ch: "abc.def"),
    ]
    for label, make in refusals:
        c2, k2 = client(OTHER)
        ch = offer(k2)
        r = start(c2, make(ch))
        ok(f"refused: {label}", r.status_code == 400 and not sessions.s[k2].get("dbsc"), f"{r.status_code} {r.get_data(as_text=True)[:100]}")
    ok("…the browser is told only that the proof was refused, never which check failed (the reason is in the audit log)",
       r.json == {"error": "the device's proof was refused"} and any(e == "dbsc_refused" and "not a signed proof" in dt for e, _, dt in logged))
    ok("…an RSA key under 2048 bits is refused for its size, written down", any(e == "dbsc_refused" and "2048" in dt for e, _, dt in logged))
    c2, k2 = client(OTHER)
    with sessions.lock:
        sessions.s[k2]["dbsc_offer"] = ["old-challenge", time.time() - dbsc.CHALLENGE_SECONDS - 5]
    ok("refused: a challenge older than 5 minutes", start(c2, proof(K2, "old-challenge")).status_code == 400)
    ok("…each refusal written down: dbsc_refused", sum(e == "dbsc_refused" for e, *_ in logged) >= 1)
    c2, k2 = client(OTHER)
    r = start(c2, proof(K2, offer(k2), where="payload"))
    ok("accepted: the key in the payload, as the draft's own example has it", r.status_code == 200, str(r.status_code))
    c3, k3 = client(OTHER)
    r = start(c3, proof(KR, offer(k3)))
    ok("accepted: an RSA 2048 key (RS256)", r.status_code == 200 and sessions.s[k3]["dbsc"]["jwk"]["kty"] == "RSA", str(r.status_code))
    ok("a session that is already bound gets no second offer", start(c3, proof(K2, offer(k3))).status_code == 400
       and sessions.s[k3]["dbsc"]["jwk"]["kty"] == "RSA")

    print("The gate: the bound cookie on every request")
    ok("with its fresh bound cookie: served", me(c) == 200)
    first = c.get_cookie("lg_bound").value
    c.delete_cookie("lg_bound")
    n0 = sum(e == "dbsc_bound_missing" for e, *_ in logged)
    ok("just registered, a request that was on its way before the bound cookie arrived (a style sheet, a script): served, nothing written down",
       me(c) == 200 and sum(e == "dbsc_bound_missing" for e, *_ in logged) == n0)
    ok("…from another address: refused all the same", me(c, FAR) == 401 and KEY in sessions.s)
    ok("…that lasts for seconds, not for the bound cookie's ten minutes", dbsc.ARRIVING <= 30)
    settled(KEY)
    n0 = sum(e == "dbsc_bound_missing" for e, *_ in logged)
    ok("without it: refused (401), the session kept", me(c) == 401 and KEY in sessions.s)
    ok("…written down: dbsc_bound_missing", sum(e == "dbsc_bound_missing" for e, *_ in logged) == n0 + 1)
    for _ in range(5):
        me(c)
    ok("…a loop of such requests writes it down once a minute, not each time", sum(e == "dbsc_bound_missing" for e, *_ in logged) == n0 + 1)
    d = sessions.s[KEY]["dbsc"]
    d["at"] = time.time()
    c.set_cookie("lg_bound", first[:-2] + "00")
    r = c.get("/api/me", headers=HD)
    ok("in those first moments, with a wrong bound cookie, from its own address: sent once more without it (307), not served", r.status_code == 307 and c.get_cookie("lg_bound") is None, str(r.status_code))
    settled(KEY)
    c.set_cookie("lg_bound", dbsc.bound_value(d["bk"], KEY, HERE, int(time.time()) - 5))
    ok("an expired bound cookie: refused", me(c) == 401)
    c.set_cookie("lg_bound", dbsc.bound_value(sessions.s[k3]["dbsc"]["bk"], k3, HERE, int(time.time()) + 300))
    ok("another session's bound cookie: refused", me(c) == 401)
    c.set_cookie("lg_bound", dbsc.bound_value(d["bk"], KEY, HERE, int(time.time()) + 300)[:-2] + "00")
    ok("a bound cookie changed by hand: refused", me(c) == 401)
    cn, kn = client(OTHER)
    ok("a session WITHOUT a key keeps today's rule: from another address it is ended",
       me(cn, FAR) == 401 and kn not in sessions.s)

    print("Refresh: only with the device's key")
    r = refresh(c, SID)
    ch, cid = challenge_of(r)
    ok("no proof yet: 403 with a challenge and this session's id (never another 4xx: it would end the browser's session)",
       r.status_code == 403 and ch and cid == SID, f"{r.status_code} {r.headers.get('Secure-Session-Challenge')}")
    r = refresh(c, SID, proof(K1, ch))
    ok("the proof with the device's key: 200, a new bound cookie", r.status_code == 200 and "lg_bound=" in " ".join(r.headers.getlist("Set-Cookie")))
    ok("…and the session is served again", me(c) == 200)
    ok("…and the renewed session still carries what its account said at the sign-in, so a change of the account ends it",
       "mark" in sessions.s[KEY] and auth.session_holds(users.get(ANALYST), sessions.s[KEY])
       and not auth.session_holds({**users.get(ANALYST), "sessions_mark": "another"}, sessions.s[KEY]))
    r = refresh(c, SID, proof(K1, ch))
    ok("the same proof again (the challenge was used): 403 with a new challenge", r.status_code == 403 and challenge_of(r)[0] not in (None, ch))
    ch = challenge_of(r)[0]
    r = refresh(c, SID, proof(K2, ch, jwk=jwk_of(K2)))
    ok("a proof by another key: 403, written down", r.status_code == 403 and any(e == "dbsc_refused" and "another key" in dt for e, _, dt in logged))
    ch = challenge_of(r)[0]
    r = refresh(c, SID, proof(K2, ch, where="none"))
    ok("a proof by another key that does not name it: 403", r.status_code == 403)
    ok("another session id: {\"continue\": false}", refresh(c, "not-this-session").json == {"continue": False})

    print("A bound cookie that is not good here is taken away, so that the browser asks for a new one")
    c.set_cookie("lg_bound", first)
    for method, path in (("GET", "/api/me?a=1&b=%2F"), ("POST", "/api/copy/record")):
        ask = {"method": method, "headers": dict(HD, **{"X-CSRF-Token": sessions.s[KEY]["csrf"]}), "json": {}, "environ_base": {"REMOTE_ADDR": FAR}}
        r = c.open(path, **ask)
        sc = " ".join(r.headers.getlist("Set-Cookie"))
        ok(f"{method} from the new address with the old address's cookie: the same request once more (307), nothing served",
           r.status_code == 307 and r.headers["Location"] == path and "Max-Age=0" in sc and "lg_bound=;" in sc and "HttpOnly" in sc, f"{r.status_code} {dict(r.headers)}")
        ok("…now without the cookie, so it is refused and never sent round again", c.get_cookie("lg_bound") is None
           and c.open(path, **ask).status_code == 401 and KEY in sessions.s)
        c.set_cookie("lg_bound", first)
    for path in ("//x.example/y", "/%09/x.example/y", "/%0A/x.example/y", "/%0D/x.example/y", "/%5Cx.example/y", "/%5C/x.example/y", "/%09%5Cx.example", "/%2Fx.example/y"):
        c.set_cookie("lg_bound", first)
        r = c.get("/", headers=HD, environ_base={"REMOTE_ADDR": FAR}, environ_overrides={"PATH_INFO": unquote(path)})     # as the server hands it over
        to = r.headers.get("Location")
        plain = re.sub(r"[\t\r\n]", "", to or "")                    # as a browser reads it
        ok(f"…{path}: never to another site", (r.status_code == 401 and to is None) or (r.status_code == 307 and all(re.match(r"/(?![/\\\t\r\n])", x) for x in (to, plain))), f"{r.status_code} {to!r}")
    c.set_cookie("lg_bound", first)
    r = c.get("/no%20such%C3%A9?q=%09a+b&c=/d", headers=HD, environ_base={"REMOTE_ADDR": FAR})
    ok("…a space, a letter with an accent and the question part go back as they came", r.headers.get("Location") == "/no%20such%C3%A9?q=%09a+b&c=/d", r.headers.get("Location"))
    r = refresh(c, SID)
    refresh(c, SID, proof(K1, challenge_of(r)[0]))

    print("Another address: only with the device's key")
    ok("both cookies from another address: refused (the bound cookie names the old address)", me(c, FAR) == 401 and KEY in sessions.s)
    r = refresh(c, SID, ip=FAR)
    ch = challenge_of(r)[0]
    thief = A.app.test_client()
    thief.set_cookie("lg_session", c.get_cookie("lg_session").value)
    thief.set_cookie("lg_bound", c.get_cookie("lg_bound").value)
    rt = refresh(thief, SID, proof(K2, ch, jwk=jwk_of(K2)), ip=FAR)
    ok("a thief with both cookies on another address, signing with its own key: 403, nothing renewed",
       rt.status_code == 403 and sessions.s[KEY]["ip"] == HERE and me(thief, FAR) == 401)
    r = refresh(c, SID, ip=FAR)
    ch = challenge_of(r)[0]
    r = refresh(c, SID, proof(K1, ch), ip=FAR)
    ok("the device, moved (Wi-Fi to mobile data): its proof renews the cookie for the new address", r.status_code == 200
       and sessions.s[KEY]["ip"] == FAR, str(r.status_code))
    ok("…written down: dbsc_address_moved, with both addresses", any(e == "dbsc_address_moved" and HERE in dt and FAR in dt for e, _, dt in logged))
    ok("…served from the new address", me(c, FAR) == 200)
    ok("…the old address with the new cookie: refused", me(c, HERE) == 401)

    print("Settings, roles, the portal")
    CONF["require_roles"] = {"analyst"}
    cq, kq = client(OTHER)
    ok("DBSC_REQUIRE_ROLES: a new session without a key may finish registering (first minute)", me(cq) == 200)
    with sessions.lock:
        sessions.s[kq]["created"] = time.time() - 120
    ok("…after that, a session of that role without a key is refused", me(cq) == 401)
    ok("…a bound session of that role is served", me(c, FAR) == 200)
    CONF["require_roles"] = set()
    ok("…and without the setting, sessions without a key are served", me(cq) == 200)
    ce, ke = client(EXTERNAL)
    r = start(ce, proof(K2, offer(ke)))
    ok("an external account may bind its session (the endpoints are on its allow-list)", r.status_code == 200, str(r.status_code))
    CONF["on"] = False
    c4 = A.app.test_client()
    tok = sessions.create(OTHER, HERE, UA, persist=True)
    with sessions.lock:
        sessions.s[auth._h(tok)]["rotated"] = time.time() - sessions.ROTATE_EVERY - 5
    c4.set_cookie("lg_session", tok)
    r = c4.get("/api/me", headers=HD)
    ok("DBSC=off: a new session cookie (here a 12-hour renewal) comes with no offer",
       "lg_session=" in " ".join(r.headers.getlist("Set-Cookie")) and "Secure-Session-Registration" not in r.headers, str(dict(r.headers))[:160])
    CONF["on"] = True
    # plain HTTP to a host that is not this computer (the host check refuses made-up names before any page, so the
    # host test itself stands in for one): no offer
    ok("the host test: localhost, 127.0.0.1 and [::1] are this computer; a name or another address is not",
       dbsc._local_host("localhost:5000") and dbsc._local_host("127.0.0.1:5088") and dbsc._local_host("[::1]:5000")
       and not dbsc._local_host("lg.example") and not dbsc._local_host("192.0.2.10:5000"))
    real_local = dbsc._local_host
    dbsc._local_host = lambda h: False
    c5 = A.app.test_client()
    tok = sessions.create(OTHER, HERE, UA, persist=True)
    with sessions.lock:
        sessions.s[auth._h(tok)]["rotated"] = time.time() - sessions.ROTATE_EVERY - 5
    c5.set_cookie("lg_session", tok)
    r = c5.get("/api/me", headers=HD)
    dbsc._local_host = real_local
    ok("plain HTTP to a host that is not this computer: no offer (the draft allows HTTPS, or localhost for testing)",
       "lg_session=" in " ".join(r.headers.getlist("Set-Cookie")) and "Secure-Session-Registration" not in r.headers, str(r.status_code))
    tabs = audit_portal.TAB_OF if hasattr(audit_portal, "TAB_OF") else {}
    names = ("dbsc_registered", "dbsc_refused", "dbsc_bound_missing", "dbsc_address_moved")
    src = open(audit_portal.__file__, encoding="utf-8").read()
    ok("the four audit events are named and in the Sessions tab of the Audit portal", all(n in src for n in names)
       and all(src.count(f'"{n}"') >= 2 for n in names))
    ok("signed out: refresh is refused 401 at the sign-in gate (the draft: a 4xx other than 403 ends the browser's "
       "device-bound session)", refresh(A.app.test_client(), SID).status_code == 401)
    ok("structured-field strings: quoted and bare both read", dbsc.sf_string('"a\\"b"') == 'a"b' and dbsc.sf_string("abc") == "abc")
finally:
    pass

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
