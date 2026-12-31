#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A device-bound session (dbsc.py) is served only with its device's fresh bound cookie, from the address that cookie
was made for, on EVERY route of the app. In-process, on a made-up account in a temporary copy of the platform.

auth.py does not end a session that holds a device key when it is used from another address (the bound cookie does
that job). So this walks the whole route table: a real sign-in (password, then the authenticator code), the device's
key registered through POST /api/dbsc/start, and then the session cookie used from another address, once alone and
once together with the bound cookie, on every GET and POST (and every other method a route takes), with the route's
parameters filled with made-up values and the page's form token sent along. Every answer must be 401 (or, on the few
pages anyone may open, the same page a signed-out visitor gets), and no route's own code may run for the session.
With the bound cookie the first answer is the same request once more (307) without that cookie, which is then the walk before it.
The only exceptions are the two DBSC routes themselves and /logout.
Each route's own code is replaced by a stand-in that records that it ran (and for whom) before any request is sent,
so nothing is changed and nothing is looked up. The same walk from the device itself (both cookies, its own address)
reaches the stand-ins: the gates, not a missing route, are what refuse the other address.
Run: .venv/bin/python tests/check_dbsc_every_route.py"""
import base64, json, os, re, secrets, sys, tempfile, time
from urllib.parse import unquote
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-dbsc-routes")   # before app is imported: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "private"
os.environ["VIEWER_NETWORKS"] = "192.0.2.0/24"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ["HEAVY_PER_MINUTE"] = "0"
os.environ.pop("DBSC", None)
os.environ.pop("DBSC_REQUIRE_ROLES", None)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


try:
    import dbsc  # noqa: E402
except ImportError as e:
    ok("dbsc.py is part of the platform (device-bound sessions)", False, str(e))
    print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
    sys.exit(1)
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from flask import g  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

tmp = tempfile.mkdtemp(prefix="lg-dbsc-routes-")
AU = A.AUTH
users, sessions, audit = AU["users"], AU["sessions"], AU["audit"]
audit.add = lambda ev, **k: None
sessions.path = os.path.join(tmp, "sessions.json")
sessions.s.clear()
auth.profile_problem = lambda *a, **k: None
PW = "Quiet-Orchard-Compass-48!"
NAME = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-admin"
TOTP = base64.b32encode(os.urandom(20)).decode().rstrip("=")
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {NAME: {"hash": generate_password_hash(PW), "role": "admin", "status": "active", "totp": TOTP,
                                "changed": 0, "created": 1, "pw_set_at": int(time.time()),
                                "profile": {"full_name": "Routes Admin", "email": "routes-admin@csirt-made-up.example"}}}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-dbsc-routes"
HERE, FAR = "127.0.0.1", "192.0.2.50"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def proof(key, jti):
    pub = key.public_key().public_numbers()
    h = {"typ": "dbsc+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": b64u(pub.x.to_bytes(32, "big")),
                                                   "y": b64u(pub.y.to_bytes(32, "big"))}}
    si = b64u(json.dumps(h).encode()) + "." + b64u(json.dumps({"jti": jti, "iat": int(time.time())}).encode())
    r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
    return si + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


# ---------------- the route table, each route's own code replaced by a recorder
RAN = []


def recorder(endpoint):
    def stand_in(*_a, **_k):
        RAN.append((endpoint, getattr(g, "user", None) is not None))
        return "stand-in", 200
    return stand_in


EXEMPT = {dbsc.START, dbsc.REFRESH, "/logout"}
SAMPLES = ("1", "made-up", "00000000-0000-4000-8000-000000000001", "192.0.2.1", "a1")
adapter = A.app.url_map.bind("localhost")


def fill(rule):
    vals = {}
    for arg in rule.arguments:
        conv = rule._converters.get(arg)
        rx = getattr(conv, "regex", "[^/]+")
        cands = list(SAMPLES) + re.findall(r"[A-Za-z0-9_.-]+", rx)
        vals[arg] = next((c for c in cands if re.fullmatch(rx, c)), "1")
    return re.sub(r"<(?:[^>]*:)?(\w+)>", lambda m: vals[m.group(1)], rule.rule)


targets, unfilled = [], []
for rule in A.app.url_map.iter_rules():
    path = fill(rule)
    for m in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
        try:
            ep, _ = adapter.match(path, method=m)
        except Exception as e:  # noqa: BLE001  (a route the made-up values do not reach is listed and fails)
            unfilled.append(f"{m} {rule.rule} ({type(e).__name__})")
            continue
        if ep != rule.endpoint:
            unfilled.append(f"{m} {rule.rule} (reached {ep})")
            continue
        targets.append((m, rule.rule, path, rule.endpoint))
real_views = dict(A.app.view_functions)

try:
    print("A real sign-in, then the device's key")
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    dev = A.app.test_client()
    r = dev.post("/login", data={"username": NAME, "password": PW}, headers={"User-Agent": UA})
    r = dev.post("/login", data={"step": "mfa", "code": auth.totp_at(TOTP, int(time.time() // 30))}, headers={"User-Agent": UA})
    reg = r.headers.get("Secure-Session-Registration", "")
    m = re.search(r'challenge="([^"]+)"', reg)
    ck = dev.get_cookie("lg_session")
    KEY = auth._h(ck.value) if ck else ""
    ok("signed in (password and authenticator code) and offered a device-bound session", bool(m and KEY in sessions.s),
       f"{r.status_code} {reg!r}")
    DEV_KEY = ec.generate_private_key(ec.SECP256R1())
    r = dev.post(dbsc.START, headers={"User-Agent": UA, "Secure-Session-Response": '"' + proof(DEV_KEY, m.group(1) if m else "") + '"'})
    ok("the device's key registered: the session is device-bound", r.status_code == 200 and bool((sessions.s.get(KEY, {}).get("dbsc") or {}).get("jwk")),
       f"{r.status_code} {r.get_data(as_text=True)[:120]}")
    if not (sessions.s.get(KEY, {}).get("dbsc") or {}).get("jwk"):
        print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
        sys.exit(1)
    # from here on every route's own code is a recorder (nothing changes, nothing is looked up)
    for ep in real_views:
        A.app.view_functions[ep] = recorder(ep)
    CSRF = sessions.s[KEY]["csrf"]
    SESSION = dev.get_cookie("lg_session").value
    BOUND = dev.get_cookie("lg_bound").value if dev.get_cookie("lg_bound") else ""
    ok("…and its bound cookie handed to the device", bool(BOUND))
    with sessions.lock:
        sessions.s[KEY]["dbsc"]["at"] -= dbsc.ARRIVING + 1       # the first moments after the key was stored are over

    print(f"The route table: {len(targets)} route and method pairs")
    ok("every route reached with made-up values for its parameters", not unfilled, "; ".join(unfilled[:8]))

    def walk(client, ip):
        """{(method, rule): (status, the route's own code ran for a signed-in person, it ran at all)}"""
        out = {}
        for meth, rule, path, ep in targets:
            if rule in EXEMPT:
                continue
            RAN.clear()
            kw = {"headers": {"User-Agent": UA, "X-CSRF-Token": CSRF}, "environ_base": {"REMOTE_ADDR": ip}}
            if meth != "GET":
                kw["json"] = {}
            resp = client.open(path, method=meth, **kw)
            again = (resp.status_code == 307 and unquote(resp.headers["Location"]) == path and client.get_cookie("lg_bound") is None)
            if again:
                client.set_cookie("lg_bound", BOUND)
            out[(meth, rule)] = ("once more, without the cookie" if again else resp.status_code, any(signed for e, signed in RAN), bool(RAN))
        return out

    print("A signed-out visitor from the other address (what anyone gets)")
    anon = walk(A.app.test_client(), FAR)
    PUBLIC = {k for k, (st, signed, ran) in anon.items() if ran}
    print(f"    open to a signed-out visitor ({len(PUBLIC)}): {', '.join(sorted(f'{m} {r}' for m, r in PUBLIC))}")
    ok("a signed-out visitor reaches no route's code as a signed-in person, and only the sign-in pages' code at all",
       not any(signed for _, signed, _ in anon.values()) and {r for _, r in PUBLIC} <= set(auth.PUBLIC_PATHS) | {"/login/passkey-options"},
       ", ".join(sorted(r for _, r in PUBLIC)))

    def thief(with_bound):
        c = A.app.test_client()
        c.set_cookie("lg_session", SESSION)
        if with_bound:
            c.set_cookie("lg_bound", BOUND)
        return c

    def judge(label, answers, refused=401):
        wrong, by_status = [], {}
        for (meth, rule), (status, signed, _ran) in sorted(answers.items(), key=lambda x: (x[0][1], x[0][0])):
            by_status.setdefault(status, []).append(f"{meth} {rule}")
            if signed:
                wrong.append(f"{meth} {rule}: its code ran for the session")
            elif status != refused and status != anon[(meth, rule)][0]:
                wrong.append(f"{meth} {rule}: {status} (a signed-out visitor: {anon[(meth, rule)][0]})")
        for status in sorted(by_status, key=str):
            print(f"    {label}, answer {status} ({len(by_status[status])}): {', '.join(by_status[status])}")
        return wrong

    print("The session cookie alone, from another address")
    a1 = walk(thief(False), FAR)
    w1 = judge("cookie alone", a1)
    ok(f"every route ({len(a1)}): 401, or exactly what a signed-out visitor gets; no route's code ran for the session",
       not w1 and len(a1) >= 50, "; ".join(w1[:10]) or str(len(a1)))
    print("The session cookie with the bound cookie, from another address")
    a2 = walk(thief(True), FAR)
    w2 = judge("both cookies", a2, "once more, without the cookie")
    ok(f"every route ({len(a2)}): the cookie taken away and the request sent once more, which is the walk above; no route's code ran", not w2 and len(a2) >= 50, "; ".join(w2[:10]))
    ok("…the session itself is kept for its device (refused, not ended: the device may still confirm)", KEY in sessions.s)

    print("Control: the device itself, both cookies, its own address")
    dev2 = A.app.test_client()
    dev2.set_cookie("lg_session", SESSION)
    dev2.set_cookie("lg_bound", BOUND)
    a3 = walk(dev2, HERE)
    reached = [k for k, (st, signed, ran) in a3.items() if signed]
    not_reached = sorted(f"{m} {r} {a3[(m, r)][0]}" for (m, r) in a3 if (m, r) not in PUBLIC and r not in auth.PUBLIC_PATHS
                         and not a3[(m, r)][1])
    ok(f"the device reaches the routes' own code ({len(reached)} of {len(a3)}): the refusals above come from the gates",
       len(reached) >= 0.9 * (len(a3) - len(PUBLIC)), "; ".join(not_reached[:10]))
    if not_reached:
        print(f"    not reached from the device (another gate answered first): {', '.join(not_reached)}")
    ok("the exceptions are exactly the two DBSC routes and /logout, and they are routes",
       EXEMPT <= {r.rule for r in A.app.url_map.iter_rules()} and dbsc.PATHS == (dbsc.START, dbsc.REFRESH))
finally:
    A.app.view_functions.update(real_views)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
