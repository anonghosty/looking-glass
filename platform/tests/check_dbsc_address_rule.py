#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Device-bound sessions (dbsc.py) change the address rule for exactly one kind of session: one that holds a device
key. Every other session is ended when it is used from another address, as before. In-process, on made-up accounts in
a temporary copy of the platform; a real sign-in (password, then the authenticator code).

1. The address rule, unchanged for every session that holds no key:
   - a plain session (no DBSC record): ended from another address;
   - a session offered DBSC by the sign-in that never answered (Firefox, Safari): ended;
   - a session with a DBSC record that holds no key: ended, and served normally from its own address;
   - DBSC=off in the environment (a second run of this file, DBSC=off before the platform starts): no offer; a plain
     session ended; a session that held a key before the restart is an ordinary session again and is ended;
   - DBSC switched off while a session holds a key: from its own address it is an ordinary session again (no key, no
     bound cookie needed, refresh says stop); from another address it is ended.
2. What the device-bound session rests on:
   - auth.py skips the address rule only for a session whose DBSC record holds a key, and dbsc.py's gate uses the
     same test (a record without a key is never half-bound);
   - the two DBSC POST routes take no form token: a request from another site is refused before them even with a
     valid proof, and the same proof is accepted from the site itself; a proof for another session's challenge is
     refused; nothing changes without a valid proof;
   - "/api/dbsc/" in auth.OWN_PATHS and security.FORM_ROUTES covers the two DBSC routes and no other route;
   - the external accounts' allow-list holds exactly the two DBSC routes;
   - DBSC is on by default (.env.example too), and with it on, a session without a key is unchanged (above);
   - a refusal page that cannot be drawn is still a refusal (401).
Run: .venv/bin/python tests/check_dbsc_address_rule.py"""
import base64, hashlib, json, os, re, secrets, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
OFF = "--dbsc-off" in sys.argv[1:]
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-dbsc-addr")   # before app is imported: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "private"
os.environ["VIEWER_NETWORKS"] = "192.0.2.0/24"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ.pop("DBSC_REQUIRE_ROLES", None)
if OFF:
    os.environ["DBSC"] = "off"
else:
    os.environ.pop("DBSC", None)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


try:
    import dbsc  # noqa: E402
except ImportError as e:
    ok("dbsc.py is part of the platform (device-bound sessions)", False, str(e))
    done()

UA = "lg-check-dbsc-addr"
HD = {"User-Agent": UA}
HERE, FAR = "127.0.0.1", "192.0.2.50"
RUN = "lg-test-" + str(secrets.randbelow(10**9))
ANALYST, OTHER = RUN + "-analyst", RUN + "-other"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# DBSC=off run: a session that held a key before the restart, as data/sessions.json keeps it
KEPT_TOKEN = secrets.token_urlsafe(32)
KEPT_KEY = hashlib.sha256(KEPT_TOKEN.encode()).hexdigest()
if OFF:
    now = time.time()
    rec = {"user": OTHER, "ip": HERE, "ua": hashlib.sha256(UA.encode()).hexdigest(), "ua_text": UA, "location": "",
           "created": now, "seen": now, "rotated": now, "persist": False, "csrf": secrets.token_urlsafe(24),
           "dbsc": {"jwk": {"kty": "EC", "crv": "P-256", "x": b64u(os.urandom(32)), "y": b64u(os.urandom(32))},
                    "sid": secrets.token_urlsafe(16), "bk": secrets.token_hex(32), "at": now, "challenge": None}}
    with open(os.path.join(PLAT, "data", "sessions.json"), "w", encoding="utf-8") as fh:
        json.dump({KEPT_KEY: rec}, fh)

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import external_access  # noqa: E402
import security  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

tmp = tempfile.mkdtemp(prefix="lg-dbsc-addr-")
AU = A.AUTH
users, sessions, audit = AU["users"], AU["sessions"], AU["audit"]
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("detail", "")))
kept_at_start = sessions.s.get(KEPT_KEY)
sessions.path = os.path.join(tmp, "sessions.json")
auth.profile_problem = lambda *a, **k: None
CONF = A.FEATURES["dbsc"]["settings"]
PW = "Quiet-Orchard-Compass-48!"
TOTP = {}


def acct(role, name):
    TOTP[name] = base64.b32encode(os.urandom(20)).decode().rstrip("=")
    return {"hash": generate_password_hash(PW), "role": role, "status": "active", "totp": TOTP[name], "changed": 0,
            "created": 1, "pw_set_at": int(time.time()),
            "profile": {"full_name": f"Address {role.title()}", "email": f"addr-{role}@csirt-made-up.example"}}


with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {ANALYST: acct("analyst", ANALYST), OTHER: acct("analyst", OTHER)}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None


def sign_in(name):
    """A real sign-in: password, then the authenticator code. (client, session key, the offer header)"""
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    c = A.app.test_client()
    c.post("/login", data={"username": name, "password": PW}, headers=HD)
    r = c.post("/login", data={"step": "mfa", "code": auth.totp_at(TOTP[name], int(time.time() // 30))}, headers=HD)
    ck = c.get_cookie("lg_session")
    return c, (auth._h(ck.value) if ck else ""), r.headers.get("Secure-Session-Registration", "")


def client(user, ip=HERE):
    tok = sessions.create(user, ip, UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    return c, auth._h(tok)


def me(c, ip=HERE):
    return c.get("/api/me", headers=HD, environ_base={"REMOTE_ADDR": ip}).status_code


def ended_from_far(c, key):
    st = me(c, FAR)
    return st in (401, 302) and key not in sessions.s, st


def proof(key, jti):
    pub = key.public_key().public_numbers()
    h = {"typ": "dbsc+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": b64u(pub.x.to_bytes(32, "big")),
                                                   "y": b64u(pub.y.to_bytes(32, "big"))}}
    si = b64u(json.dumps(h).encode()) + "." + b64u(json.dumps({"jti": jti, "iat": int(time.time())}).encode())
    r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
    return si + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def offer(key):
    ch = secrets.token_urlsafe(24)
    with sessions.lock:
        sessions.s[key]["dbsc_offer"] = [ch, time.time()]
    return ch


def bind(c, key, dev_key=None):
    dev_key = dev_key or ec.generate_private_key(ec.SECP256R1())
    r = c.post(dbsc.START, headers=dict(HD, **{"Secure-Session-Response": '"' + proof(dev_key, offer(key)) + '"'}))
    return r.status_code == 200 and bool((sessions.s.get(key, {}).get("dbsc") or {}).get("jwk")), dev_key


if OFF:
    print("DBSC=off in the environment (this platform started with it)")
    ok("the setting is read: off", CONF["on"] is False)
    c, k, reg = sign_in(ANALYST)
    ok("a real sign-in: a session, and no offer of a device-bound session", k in sessions.s and not reg, reg)
    ended, st = ended_from_far(c, k)
    ok("…that session, used from another address: ended", ended, str(st))
    ok("a session that held a device key before the restart: an ordinary session again (its key dropped at start)",
       kept_at_start is not None and not (kept_at_start or {}).get("dbsc"), str(sorted((kept_at_start or {}).keys())))
    kc = A.app.test_client()
    kc.set_cookie("lg_session", KEPT_TOKEN)
    ended, st = ended_from_far(kc, KEPT_KEY)
    ok("…used from another address: ended (the address rule applies again)", ended, str(st))
    ok("…written down as a session used from another address", any(e == "session_misuse" and u == OTHER for e, u, _ in logged))
    c2, k2 = client(OTHER)
    ok("POST /api/dbsc/start: refused, nothing stored", c2.post(dbsc.START, headers=HD).status_code == 401
       and not sessions.s[k2].get("dbsc"))
    done()

try:
    print("1. The address rule for every session that holds no key (DBSC on, the default)")
    ok("DBSC is on by default (nothing in the environment)", CONF["on"] is True and dbsc.settings({})["on"] is True
       and dbsc.settings({"DBSC": "off"})["on"] is False)
    c, k, reg = sign_in(ANALYST)
    ok("a real sign-in on this computer: a session, offered DBSC", k in sessions.s and reg.startswith("(ES256 RS256);"), reg)
    ok("…the browser does not answer the offer (Firefox, Safari): no key, the offer left in the session",
       me(c) == 200 and sessions.s[k].get("dbsc_offer") and not sessions.s[k].get("dbsc"))
    ended, st = ended_from_far(c, k)
    ok("…used from another address: ended", ended, str(st))
    ok("…written down: session_misuse, used from another address", any(e == "session_misuse" and u == ANALYST
       and "another address" in dt for e, u, dt in logged))
    c, k = client(OTHER)
    ok("a plain session (no DBSC record): served from its address", me(c) == 200 and not sessions.s[k].get("dbsc"))
    ended, st = ended_from_far(c, k)
    ok("…used from another address: ended", ended, str(st))
    c, k = client(OTHER)
    with sessions.lock:
        sessions.s[k]["dbsc"] = {"sid": "made-up", "challenge": None}
    st = me(c)
    ok("a DBSC record that holds no key: an ordinary session, served from its own address", st == 200, str(st))
    ended, st = ended_from_far(c, k)
    ok("…used from another address: ended", ended, str(st))
    c, k = client(OTHER)
    with sessions.lock:
        sessions.s[k]["dbsc"] = {"jwk": {"kty": "EC"}, "sid": "made-up", "challenge": None}
    ok("a key with no bound-cookie secret: refused (401), never served without the device's proof",
       me(c) == 401 and me(c, FAR) == 401)
    sessions.end(key=k)

    print("DBSC switched off while sessions hold a key")
    cb, kb = client(OTHER)
    bound, _ = bind(cb, kb)
    ok("a device-bound session (the device's key registered)", bound)
    cf, kf = client(OTHER)
    bound2, _ = bind(cf, kf)
    CONF["on"] = False
    try:
        cb.delete_cookie("lg_bound")
        st = me(cb)
        ok("from its own address, without the bound cookie: served as an ordinary session, the key dropped",
           st == 200 and kb in sessions.s and not sessions.s[kb].get("dbsc"), str(st))
        r = cb.post(dbsc.REFRESH, headers=dict(HD, **{"Sec-Secure-Session-Id": '"x"'}))
        ok("…and the browser is told to stop refreshing ({\"continue\": false})", r.get_json(silent=True) == {"continue": False},
           str(r.status_code))
        ended, st = ended_from_far(cb, kb)
        ok("…then used from another address: ended", ended, str(st))
        ended, st = ended_from_far(cf, kf)
        ok("another key-bound session used from another address, with both cookies: ended", bound2 and ended, str(st))
    finally:
        CONF["on"] = True

    print("DBSC=off in the environment: the same file, run again with DBSC=off")
    env = dict(os.environ, DBSC="off")
    p = subprocess.run([sys.executable, os.path.abspath(__file__), "--dbsc-off"], capture_output=True, text=True,
                       timeout=600, env=env, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for line in p.stdout.splitlines():
        if line.startswith("  ") or line.startswith("DBSC"):
            print("  " + line)
    ok("…every check of that run passed", p.returncode == 0, (p.stdout + p.stderr)[-600:])

    print("2. What the device-bound session rests on")
    src_auth = open(auth.__file__, encoding="utf-8").read()
    rule = [ln for ln in src_auth.splitlines() if '"used from another address"' in ln]
    ok("auth.py skips the address rule only when the session's DBSC record holds a key",
       len(rule) == 1 and 'not (s.get("dbsc") or {}).get("jwk")' in rule[0], "; ".join(x.strip() for x in rule))
    src_dbsc = open(dbsc.__file__, encoding="utf-8").read()
    ok("dbsc.py's gate asks the same question (the record's key), so no session is half-bound",
       'if not d.get("jwk"):' in src_dbsc and 'd.get("bk") and bound_ok(' in src_dbsc)

    cx, kx = client(OTHER)
    ch = offer(kx)
    dev_key = ec.generate_private_key(ec.SECP256R1())
    good = '"' + proof(dev_key, ch) + '"'
    xs = {"Origin": "https://other-site.example", "Sec-Fetch-Site": "cross-site"}
    r = cx.post(dbsc.START, headers=dict(HD, **xs, **{"Secure-Session-Response": good}))
    ok("POST /api/dbsc/start from another site, even with a valid proof: refused (403), nothing stored, no bound cookie",
       r.status_code == 403 and not sessions.s[kx].get("dbsc") and "lg_bound" not in " ".join(r.headers.getlist("Set-Cookie")),
       str(r.status_code))
    r = cx.post(dbsc.START, headers=dict(HD, **{"Sec-Fetch-Site": "cross-site", "Secure-Session-Response": good}))
    ok("…Sec-Fetch-Site: cross-site alone: refused (403)", r.status_code == 403 and not sessions.s[kx].get("dbsc"), str(r.status_code))
    r = cx.post(dbsc.START, headers=dict(HD, **{"Secure-Session-Response": good}))
    ok("…the same proof from the site itself: accepted (the proof was valid; the cross-site rule refused it)",
       r.status_code == 200 and sessions.s[kx]["dbsc"]["jwk"]["kty"] == "EC", str(r.status_code))
    sid = sessions.s[kx]["dbsc"]["sid"]
    r = cx.post(dbsc.REFRESH, headers=dict(HD, **xs, **{"Sec-Secure-Session-Id": f'"{sid}"'}))
    ok("POST /api/dbsc/refresh from another site: refused (403), no challenge, no bound cookie",
       r.status_code == 403 and "Secure-Session-Challenge" not in r.headers and "lg_bound" not in " ".join(r.headers.getlist("Set-Cookie")),
       str(r.status_code))
    ca, ka = client(OTHER)
    cbb, kbb = client(OTHER)
    ch_a = offer(ka)
    offer(kbb)
    r = cbb.post(dbsc.START, headers=dict(HD, **{"Secure-Session-Response": '"' + proof(dev_key, ch_a) + '"'}))
    ok("a proof made for another session's challenge: refused (400), nothing stored", r.status_code == 400
       and not sessions.s[kbb].get("dbsc"), str(r.status_code))
    snap = json.dumps({k: sessions.s[kbb].get(k) for k in ("dbsc", "ip", "ua", "csrf", "user")}, sort_keys=True, default=str)
    for path in dbsc.PATHS:
        cbb.post(path, headers=HD)
        cbb.post(path, headers=dict(HD, **{"Secure-Session-Response": '"not.a.proof"', "Sec-Secure-Session-Id": '"x"'}))
    ok("without a valid proof neither route changes the session", snap == json.dumps(
        {k: sessions.s[kbb].get(k) for k in ("dbsc", "ip", "ua", "csrf", "user")}, sort_keys=True, default=str))

    rules = sorted({r.rule for r in A.app.url_map.iter_rules()})
    under = [r for r in rules if r.startswith("/api/dbsc")]
    ok("the routes under /api/dbsc are exactly the two DBSC routes", under == sorted(dbsc.PATHS), str(under))
    own = [r for r in rules if auth.path_in(r, ("/api/dbsc/",))]
    ok("auth.OWN_PATHS' \"/api/dbsc/\" (path_in: an entry ending in \"/\" covers the paths under it) covers those two only",
       "/api/dbsc/" in auth.OWN_PATHS and own == sorted(dbsc.PATHS) and not auth.path_in("/api/dbscx", auth.OWN_PATHS), str(own))
    form = [r for r in rules if r.startswith("/api/") and security.form_route(r)]
    ok("security.FORM_ROUTES (bodies other than JSON): the two DBSC routes and the Trace upload, nothing else",
       sorted(form) == sorted(set(dbsc.PATHS) | {"/api/audit/trace"}), str(form))
    ok("the external accounts' allow-list holds the two DBSC routes and nothing else under /api/dbsc",
       {p for p in external_access.ALLOWED if p.startswith("/api/dbsc")} == set(dbsc.PATHS)
       and not external_access.refused(dbsc.START) and not external_access.refused(dbsc.REFRESH)
       and external_access.refused("/api/dbsc/other"))
    envx = os.path.join(os.path.dirname(os.path.abspath(dbsc.__file__)), ".env.example")
    ok(".env.example says DBSC=on (the default), with the two other settings", os.path.isfile(envx) and
       re.search(r"(?m)^DBSC=on$", open(envx, encoding="utf-8").read()) is not None, envx)

    cn, kn = client(OTHER)
    bound3, _ = bind(cn, kn)
    with sessions.lock:
        sessions.s[kn]["dbsc"]["at"] -= dbsc.ARRIVING + 1        # the first moments after the key was stored are over
    cn.delete_cookie("lg_bound")
    real_render = dbsc.render_template

    def cannot_draw(*_a, **_k):
        raise RuntimeError("made-up template failure")
    dbsc.render_template = cannot_draw
    try:
        r = cn.get("/", headers=HD)
    finally:
        dbsc.render_template = real_render
    ok("a refusal page that cannot be drawn is still a refusal: 401 with the reason in plain text",
       bound3 and r.status_code == 401 and "tied to the device" in r.get_data(as_text=True), str(r.status_code))
    ok("dbsc.py's one broad except is that fallback, and only that",
       len(re.findall(r"except Exception", src_dbsc)) == 1
       and re.search(r"except Exception:  # noqa: BLE001  \([^)]+\)\n\s+return why, 401", src_dbsc) is not None)
finally:
    CONF["on"] = True

done()
