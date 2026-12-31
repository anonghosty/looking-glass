#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Behind the reverse proxy as shipped (Caddy on this computer, TRUST_PROXY=1, proxy_guard.py), the whole platform
in-process: the client address every session check uses is the one the proxy saw, whatever the visitor writes in
X-Forwarded-For. The address rule and the device-bound session (dbsc.py) both rest on it.
- Caddy's configuration (deploy/caddy_front.sh render): Looking Glass behind it on 127.0.0.1, no trusted proxies, no
  forwarded header passed on from the visitor;
- the app is wrapped by the guard exactly when TRUST_PROXY=1;
- a real sign-in through the proxy, the visitor having written another address in front: the session holds the
  address the proxy added (the right-most one), never the visitor's own words and never loopback;
- the same session through the proxy with other made-up addresses in front: served; from another visitor address
  through the proxy, that visitor writing the session's address: ended; straight to the app port from another
  computer with the session's address in X-Forwarded-For: the header ignored, ended;
- a device-bound session through the proxy: both cookies from another visitor address, writing the device's address:
  refused (401), the session kept;
- a request from this computer without X-Forwarded-For (the proxy's header) is refused (400) on every route of the
  app, signed in or not; only /healthz answers; the same for 127.0.0.1 written as ::ffff:127.0.0.1;
- the service's request log (gunicorn's own line, in gunicorn.conf.py's form) names the visitor the proxy saw, not the
  proxy and not an address the visitor wrote, and holds no query string;
- that refusal is the plain 400 any visitor gets (n22): status, body and headers equal an unknown host name's 400,
  not cached, naming no product, setting, header or docs page; with X-Forwarded-For the app answers.
Run: .venv/bin/python tests/check_proxy_client_address.py"""
import ast, atexit, base64, datetime, json, os, re, secrets, shutil, subprocess, sys, tempfile, time
from types import SimpleNamespace
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-proxy-addr")   # before app is imported: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "1"
os.environ["ACCESS_MODE"] = "private"
os.environ["VIEWER_NETWORKS"] = "203.0.113.0/24,198.51.100.0/24"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ.pop("DBSC", None)
os.environ.pop("DBSC_REQUIRE_ROLES", None)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


print("Caddy as shipped (deploy/caddy_front.sh)")
r = subprocess.run(["bash", os.path.join(ROOT, "deploy", "caddy_front.sh"), "render", "--domain", "lg.example.org",
                    "--public-port", "443", "--backend-port", "5001"], capture_output=True, text=True, timeout=30)
conf = r.stdout
ok("it renders", r.returncode == 0 and "reverse_proxy" in conf, r.stderr[-300:])
ok("Looking Glass behind it on 127.0.0.1 only (the guard believes forwarded headers from loopback only)",
   re.search(r"reverse_proxy https://127\.0\.0\.1:5001 \{", conf) is not None)
ok("no trusted proxies and no client-address headers: Caddy sets X-Forwarded-For from the connection itself",
   not re.search(r"(?i)trusted_proxies|client_ip_headers", conf))
ok("no forwarded header copied from the visitor (header_up X-Forwarded-* / Forwarded)",
   not re.search(r"(?i)header_up\s+[+-]?(x-forwarded|forwarded|x-real-ip)", conf))

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import proxy_guard  # noqa: E402
import neutral  # noqa: E402
PLAIN400 = neutral.plain_page(400)
from gunicorn.config import Config  # noqa: E402
from gunicorn.glogging import Logger  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402
from werkzeug.test import EnvironBuilder  # noqa: E402

print("The platform with TRUST_PROXY=1")
ok("the app is wrapped by the guard (ProxyFix inside it)", isinstance(A.app.wsgi_app, proxy_guard.ForwardedGuard))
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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-proxy-addr-"))
AU = A.AUTH
users, sessions, audit = AU["users"], AU["sessions"], AU["audit"]
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("detail", "")))
sessions.path = os.path.join(tmp, "sessions.json")
sessions.s.clear()
auth.profile_problem = lambda *a, **k: None
PW = "Quiet-Orchard-Compass-48!"
NAME = "lg-test-" + str(secrets.randbelow(10**9)) + "-analyst"
TOTP = base64.b32encode(os.urandom(20)).decode().rstrip("=")
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": {NAME: {"hash": generate_password_hash(PW), "role": "analyst", "status": "active", "totp": TOTP,
                                "changed": 0, "created": 1, "pw_set_at": int(time.time()),
                                "profile": {"full_name": "Proxy Analyst", "email": "proxy-analyst@csirt-made-up.example"}}}}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-proxy-addr"
VISITOR, OTHER, WRITTEN = "203.0.113.9", "203.0.113.66", "198.51.100.7"
PROXY = "127.0.0.1"
SECURE = "__Host-lg_session"


def via_proxy(c, method, path, visitor, written=None, **kw):
    """Through Caddy: it appends the address it saw to whatever the visitor sent (the worst case for a forger)."""
    xff = ", ".join(x for x in (written, visitor) if x)
    h = dict(kw.pop("headers", {}), **{"User-Agent": UA, "X-Forwarded-For": xff, "X-Forwarded-Proto": "https"})
    return c.open(path, method=method, headers=h, environ_base={"REMOTE_ADDR": PROXY}, base_url="https://localhost", **kw)


def session_client(token):
    c = A.app.test_client()
    c.set_cookie(SECURE, token, secure=True)
    return c


def new_session():
    tok = sessions.create(NAME, VISITOR, UA)
    return session_client(tok), auth._h(tok)


def log_line(environ):
    """The line gunicorn writes for a request once it is answered, from the environ it handed to the app."""
    with open(os.path.join(ROOT, "gunicorn.conf.py"), encoding="utf-8") as fh:
        form = next(ast.literal_eval(n.value) for n in ast.parse(fh.read()).body
                    if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "access_log_format")
    answer = SimpleNamespace(status="200 OK", headers=[], sent=0)
    return form % Logger(Config()).atoms(answer, SimpleNamespace(headers=[]), environ, datetime.timedelta(0))


try:
    print("The service's request log behind the proxy")
    asked = "/login?made-up=" + OTHER
    environ = EnvironBuilder(path=asked, base_url="https://localhost", environ_base={"REMOTE_ADDR": PROXY, "RAW_URI": asked}, headers={
        "User-Agent": UA, "X-Forwarded-For": f"{WRITTEN}, {VISITOR}", "X-Forwarded-Proto": "https"}).get_environ()
    before = log_line(environ)
    list(A.app(environ, lambda *_a, **_k: None))
    after = log_line(environ)
    ok("the proxy's address stands in the environ until the app has read the proxy's header", before.startswith(PROXY + " "), before)
    ok("the line names the visitor the proxy saw", after.startswith(VISITOR + " ") and '"GET /login ' in after, after)
    ok("…not the proxy, not the address the visitor wrote, no query string", not any(x in after for x in (PROXY, WRITTEN, OTHER, "?")), after)

    print("A real sign-in through the proxy, the visitor writing another address in front")
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    c = A.app.test_client()
    via_proxy(c, "POST", "/login", VISITOR, WRITTEN, data={"username": NAME, "password": PW})
    r = via_proxy(c, "POST", "/login", VISITOR, WRITTEN, data={"step": "mfa", "code": auth.totp_at(TOTP, int(time.time() // 30))})
    ck = c.get_cookie(SECURE)
    key = auth._h(ck.value) if ck else ""
    s = sessions.s.get(key) or {}
    ok("signed in over HTTPS (the proxy's scheme), the Secure session cookie set", bool(key) and key in sessions.s,
       f"{r.status_code} {r.headers.get('Location')}")
    ok("the session holds the address the proxy added, not the one the visitor wrote, not loopback",
       s.get("ip") == VISITOR, str(s.get("ip")))
    st = via_proxy(c, "GET", "/api/me", VISITOR, "127.0.0.1").status_code
    ok("the same visitor writing 127.0.0.1 in front: served as the same address (the session kept)", st == 200 and key in sessions.s, str(st))
    st = via_proxy(c, "GET", "/api/me", VISITOR, f"{OTHER}, {WRITTEN}").status_code
    ok("…writing two other addresses: still served", st == 200 and key in sessions.s, str(st))

    print("Another visitor with the session cookie")
    t, k = new_session()
    st = via_proxy(t, "GET", "/api/me", OTHER, VISITOR).status_code
    ok("through the proxy from another address, writing the session's address: ended", st in (401, 302) and k not in sessions.s, str(st))
    ok("…written down as used from another address, with the proxy's address for it",
       any(e == "session_misuse" and "another address" in dt for e, _, dt in logged))
    t, k = new_session()
    r = t.get("/api/me", headers={"User-Agent": UA, "X-Forwarded-For": VISITOR, "X-Forwarded-Proto": "https"},
              environ_base={"REMOTE_ADDR": OTHER}, base_url="https://localhost")
    ok("straight to the app port from another computer, X-Forwarded-For naming the session's address: ignored, ended",
       r.status_code in (401, 302) and k not in sessions.s, str(r.status_code))

    print("A device-bound session behind the proxy")
    try:
        import dbsc  # noqa: E402
        from cryptography.hazmat.primitives import hashes  # noqa: E402
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
    except ImportError as e:
        ok("dbsc.py is part of the platform (device-bound sessions)", False, str(e))
        dbsc = None
    if dbsc is not None:
        def b64u(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        dk = ec.generate_private_key(ec.SECP256R1())
        pub = dk.public_key().public_numbers()
        t, k = new_session()
        ch = secrets.token_urlsafe(24)
        with sessions.lock:
            sessions.s[k]["dbsc_offer"] = [ch, time.time()]
        h = {"typ": "dbsc+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": b64u(pub.x.to_bytes(32, "big")),
                                                       "y": b64u(pub.y.to_bytes(32, "big"))}}
        si = b64u(json.dumps(h).encode()) + "." + b64u(json.dumps({"jti": ch}).encode())
        rr, ss = decode_dss_signature(dk.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        r = via_proxy(t, "POST", dbsc.START, VISITOR, headers={"Secure-Session-Response": '"' + si + "." + b64u(rr.to_bytes(32, "big") + ss.to_bytes(32, "big")) + '"'})
        bound = t.get_cookie("__Host-lg_bound")
        ok("bound through the proxy: the bound cookie (__Host-lg_bound) for the visitor's address", r.status_code == 200 and bound is not None
           and dbsc.bound_ok(sessions.s[k]["dbsc"]["bk"], k, VISITOR, bound.value if bound else ""), str(r.status_code))
        ok("…served to the device", via_proxy(t, "GET", "/api/me", VISITOR).status_code == 200)
        thief = A.app.test_client()
        thief.set_cookie(SECURE, t.get_cookie(SECURE).value, secure=True)
        if bound is not None:
            thief.set_cookie("__Host-lg_bound", bound.value, secure=True)
        st = [via_proxy(thief, "GET", "/api/me", OTHER, VISITOR).status_code for _ in range(2)]
        ok("both cookies through the proxy from another address, writing the device's address: once more without the bound one, then refused (401), the session kept",
           st == [307, 401] and k in sessions.s, str(st))

    print("From this computer without the proxy's X-Forwarded-For")
    paths = set()
    for rule in A.app.url_map.iter_rules():
        paths.add(re.sub(r"<(?:[^>]*:)?(\w+)>", "1", rule.rule))
    tok = sessions.create(NAME, PROXY, UA)
    answered = []
    for peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        for signed in (False, True):
            cl = A.app.test_client()
            if signed:
                cl.set_cookie("lg_session", tok)
            for p in sorted(paths):
                for meth in ("GET", "POST"):
                    resp = cl.open(p, method=meth, headers={"User-Agent": UA}, environ_base={"REMOTE_ADDR": peer})
                    if p == "/healthz":
                        continue
                    if resp.status_code != 400 or resp.get_data(as_text=True) != PLAIN400:
                        answered.append(f"{peer} {meth} {p} {resp.status_code}")
    ok(f"every route ({len(paths)} paths, GET and POST, signed in or not, from 127.0.0.1, ::1 and ::ffff:127.0.0.1): "
       "the plain 400 page", not answered and len(paths) >= 50, "; ".join(answered[:8]))

    print("The refusal is the plain 400 any visitor gets (n22, 2026-12-08)")

    def shape(resp):
        """Status, body and headers, the per-request nonce and the length aside."""
        hs = {k: re.sub(r"'nonce-[^']*'", "'nonce-N'", v) for k, v in resp.headers.items() if k != "Content-Length"}
        return resp.status_code, resp.get_data(as_text=True), hs

    guard = A.app.test_client().get("/login", headers={"User-Agent": UA}, environ_base={"REMOTE_ADDR": "127.0.0.1"})
    other = A.app.test_client().get("/login", headers={"User-Agent": UA, "X-Forwarded-For": VISITOR},
                                    environ_base={"REMOTE_ADDR": "127.0.0.1"}, base_url="http://unknown-host.example")
    g_, o_ = shape(guard), shape(other)
    ok("its status, body and headers equal another neutral 400's (an unknown host name)", g_ == o_,
       [g_[0], o_[0], sorted(set(g_[2].items()) ^ set(o_[2].items()))])
    ok("…and it is not cached (no-store)", "no-store" in guard.headers.get("Cache-Control", ""), guard.headers.get("Cache-Control"))
    txt = "\n".join(f"{k}: {v}" for k, v in guard.headers.items()) + "\n" + guard.get_data(as_text=True)
    words = [w for w in ("Looking Glass", "TRUST_PROXY", "Forwarded", "docs/", "INSTALLATION") if w.lower() in txt.lower()]
    ok("no product, setting, header name or docs page in its body or headers", not words, words)
    st = A.app.test_client().get("/login", headers={"User-Agent": UA, "X-Forwarded-For": "127.0.0.1"},
                                 environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code
    ok("with X-Forwarded-For (a program on this computer, as tools/local_service.py sends it): answered", st == 200, str(st))
    st = A.app.test_client().get("/healthz", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code
    ok("/healthz still answers (the service checks call it directly)", st == 200, str(st))
    ok("127.0.0.1 written as ::ffff:127.0.0.1 is this computer for the guard, as for auth.py",
       proxy_guard._loopback("::ffff:127.0.0.1") and auth._is_loopback("::ffff:127.0.0.1")
       and not proxy_guard._loopback("::ffff:203.0.113.9") and not proxy_guard._loopback("203.0.113.9"))
finally:
    sessions.s.clear()

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
