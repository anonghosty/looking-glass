#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Checks the protections in docs/SECURITY.md, the login, MFA and session protections, against the running
service. It creates two temporary accounts (lg-selftest-admin, lg-selftest-viewer) with random passwords and
authenticator secrets that are never printed, and removes them at the end. The only setting it saves is the current
one, unchanged.

Usage: LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py   (from the project folder, on the server)
   or: .venv/bin/python security_testing/security_retest.py --live
"""
# The switch comes first, before any port, key or file is read and before any request: without it, nothing else runs.
import os as _gate_os  # noqa: E402
import sys as _gate_sys  # noqa: E402
if _gate_os.environ.get("LG_LIVE_RETEST") != "1" and "--live" not in _gate_sys.argv[1:]:
    print("REFUSED: the security self-test writes to the service it tests (self-test accounts, sign-ins, audit "
          "entries). Set LG_LIVE_RETEST=1 (or pass --live) to run it on purpose. See docs/OPERATIONS.md.", flush=True)
    _gate_sys.exit(3)
import html as html_mod                # "html" is the pages' text further down
import http.cookiejar
import json
import re
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from auth import Users, new_recovery_codes, totp_at, totp_new_secret  # noqa: E402
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import local_service  # noqa: E402  (which certificate is this installation's own)

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CERT = os.path.join(ROOT, "data", "tls", "cert.pem")
TLS = os.path.exists(CERT)


def _service_port():
    """The port of the installation this runs on, as the service takes it: LG_PORT from the environment, then from
    <platform>/.env, else the platform's own default (app.py: 5000). This checks the installation it runs on (a
    live-server check, outside the test suite and its port rule: tests/db_target.py is never used here)."""
    if (os.environ.get("LG_PORT") or "").strip():
        return os.environ["LG_PORT"].strip()
    try:
        with open(os.path.join(ROOT, ".env"), encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s.startswith("LG_PORT="):
                    return s.split("=", 1)[1].strip().strip("'\"") or "5000"
    except OSError:
        pass
    return "5000"


def _install_local_opener():
    """Every urllib request of this script to 127.0.0.1 carries this installation's automation key (data/automation.key; the
    service accepts it from this computer only), says it comes from this computer (X-Forwarded-For, for a service
    behind a reverse proxy) and accepts the installation's own HTTPS certificate only (local_service.own_https)."""
    try:
        with open(os.path.join(ROOT, "data", "automation.key")) as fh:
            key = fh.read().strip()
    except OSError:
        key = ""
    op = local_service.own_opener(*([local_service.own_https(CERT)] if TLS else []), key=key)
    op.addheaders = [("User-Agent", "LookingGlass-checks"), ("X-Forwarded-For", "127.0.0.1")]
    urllib.request.install_opener(op)


PORT = _service_port()
_install_local_opener()
B = ("https" if TLS else "http") + f"://127.0.0.1:{PORT}"
users = Users(os.path.join(ROOT, "data", "users.json"))


def _access_mode():
    """This installation's ACCESS_MODE, as security.py reads it (.env, then the environment)."""
    try:
        from dotenv import dotenv_values
        env = dotenv_values(os.path.join(ROOT, ".env"))
    except Exception:  # noqa: BLE001  (no python-dotenv: the environment only)
        env = {}
    for k in ("ACCESS_MODE", "VIEWER_NETWORKS", "SIGNIN_CHECK"):
        if env.get(k) is not None:
            os.environ.setdefault(k, env[k])
    sys.path.insert(0, ROOT)
    import security as _s
    return _s.access_mode()


def _passkeys_in_force():
    """Whether this installation asks for passkeys, as the service decides it (signin_check.py, 2026-11-25: .env's
    SIGNIN_CHECK, then Settings' choice, then the default for ACCESS_MODE and Caddy), not ACCESS_MODE alone."""
    _access_mode()
    import signin_check as _sc
    _sc.configure(ROOT)
    return _sc.passkeys_required()


# With passkeys in force (Settings' sign-in check, signin_check.py; by default a public installation with Caddy in front
# for a domain) every account has two passkeys, used at sign-in and before high-value actions (passkeys.py, stepup.py). The temporary accounts then register two passkeys made by this test (SoftKey below: a key
# pair kept in memory and thrown away at the end), through the same pages a browser uses. Passkeys need the site's name,
# never a bare address, so every request to this installation presents itself as localhost (allowed by security.py's
# host check, and by browsers for passkeys); it still connects to 127.0.0.1.
PUBLIC = _passkeys_in_force()
NAME_HOST = f"localhost:{PORT}"
ORIGIN = ("https" if TLS else "http") + "://" + NAME_HOST
PK = {}     # account -> [SoftKey, ...] registered by this run


def _b64(b):
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class SoftKey:
    """A passkey made by this test: an ES256 key pair in memory, answering as an authenticator does (no attestation,
    the person present and verified). Registered only for the temporary accounts; nothing of it is written anywhere."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        self._ec = ec
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cid = secrets.token_bytes(32)
        self.count = 0

    def _auth_data(self, rp_id, attested):
        import hashlib
        self.count += 1
        flags = 0x01 | 0x04 | (0x40 if attested else 0)            # user present, user verified, (credential data)
        ad = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big")
        if attested:
            import cbor2
            n = self.key.public_key().public_numbers()
            cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
            ad += bytes(16) + len(self.cid).to_bytes(2, "big") + self.cid + cose
        return ad

    def _client_data(self, kind, challenge):
        return json.dumps({"type": kind, "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}).encode()

    def create(self, opts):
        """The answer to /api/passkeys/options (a new passkey)."""
        import cbor2
        cd = self._client_data("webauthn.create", opts["challenge"])
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._auth_data(opts["rp"]["id"], True)})
        return {"id": _b64(self.cid), "rawId": _b64(self.cid), "type": "public-key", "authenticatorAttachment": "platform",
                "response": {"clientDataJSON": _b64(cd), "attestationObject": _b64(att), "transports": ["internal"]},
                "clientExtensionResults": {}}

    def get(self, opts):
        """The answer to a sign-in's or a confirmation's challenge."""
        import hashlib
        from cryptography.hazmat.primitives import hashes
        cd = self._client_data("webauthn.get", opts["challenge"])
        ad = self._auth_data(opts["rpId"], False)
        sig = self.key.sign(ad + hashlib.sha256(cd).digest(), self._ec.ECDSA(hashes.SHA256()))
        return {"id": _b64(self.cid), "rawId": _b64(self.cid), "type": "public-key",
                "response": {"clientDataJSON": _b64(cd), "authenticatorData": _b64(ad), "signature": _b64(sig)},
                "clientExtensionResults": {}}


def _passkey_store():
    import passkeys as _pk
    return _pk.Store(os.path.join(ROOT, "data", "passkeys.json"))


def _restart_service():
    """Only for an older service without the reset request below: restart it (a few seconds unreachable)."""
    import subprocess
    try:
        r = subprocess.run([os.path.join(ROOT, "deploy", "reload.sh")], capture_output=True, text=True, timeout=300)
        print("Restarted the service first, to start with clean login counters." if r.returncode == 0 else
              "Note: could not restart the service (another user runs it, or it did not stop or answer in time); if logins are refused with 429, restart it and run again.")
    except (OSError, subprocess.SubprocessError):
        pass


def _clear_login_counters():
    """The login limits count per address for an hour, in the service's memory; this test fails logins on purpose,
    so a second run within the hour would be refused. The service clears this computer's own counters on request
    (retest_reset.py, automation key, this computer only), so the platform stays up for everyone while it runs.
    Before 2026-11-11 the test restarted the service instead."""
    import json
    import urllib.error
    import urllib.request
    try:                                   # the automation key: on every request (_install_local_opener)
        req = urllib.request.Request(f"{B}/api/selftest/reset-login-counters", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
        d = json.load(urllib.request.urlopen(req, timeout=30))  # nosec B310  # this installation's own address (B)
        print(f"Cleared this computer's login counters first ({d.get('cleared', 0)}); the service keeps running.")
        return True
    except urllib.error.HTTPError as e:
        if e.code == 404 and os.environ.get("LG_RETEST_RESTART") == "1":
            _restart_service()                # an older service: only when asked, since it interrupts the users
            return True
        print(f"Note: could not clear the login counters (HTTP {e.code}); if logins are refused with 429, "
              "run again after an hour or with LG_RETEST_RESTART=1 (restarts the service).")
    except (OSError, ValueError) as e:
        print(f"Note: could not reach the service to clear the login counters: {e}")
    return False


if os.environ.get("LG_RETEST_NO_RESTART") != "1":
    _clear_login_counters()
fails = 0
UA = "LookingGlass-retest/1.0"
# the "other browser" of the stolen-cookie tests: a client name that differs from UA (so the session's browser check
# still sees another browser) but is still marked as the retest's own, so its session_misuse entries count as the
# self-test's and the no-trace guard does not take them for a check's in-process writes (2026-11-29)
THIEF_UA = "LookingGlass-retest/1.0 (another browser)"


SKIPS = []
WAITING = []     # of them, those that only need reports to be loaded (skip(..., needs_reports=True))


def no_reports():
    """True when the database answers and not one report is in it, False when there is one of any day, None when the
    database could not be asked."""
    try:
        import db_connect
        from dotenv import dotenv_values
        from pymongo import MongoClient
        env = {**dotenv_values(os.path.join(ROOT, ".env")), **os.environ}
        with MongoClient(**db_connect.kwargs(env.get), username=env.get("MONGO_USER") or None, password=env.get("MONGO_PASSWORD") or None,
                         authSource=env.get("MONGO_AUTH_SOURCE") or "admin", serverSelectionTimeoutMS=8000) as client:
            db = client[env.get("MONGO_DB") or "shadowserver"]
            return not any(db[n].find_one({}, {"_id": 1}) for n in db.list_collection_names()
                           if not n.startswith(("lg_", "system.", "files_", "discovered_fields_")))
    except Exception as why:  # noqa: BLE001  whatever it is, "no reports" is then not known
        print(f"Note: could not ask the database whether reports are loaded ({type(why).__name__})")
        return None


def only_waiting(fails, skips, waiting, empty):
    """The line install.sh reads as its last one, "" when it must not stand there: nothing failed, and every check that was
    not done waits for records (shown_events found none). It says whether any report is loaded (empty() is asked last; not
    known = no line). The run is a failed one all the same (verdict)."""
    none = None if fails or not skips or skips != waiting else empty()
    if none is None:
        return ""
    return f"NOT COMPLETE: {len(waiting)} not checked, " + (
        "no reports are loaded yet" if none else "reports are loaded, but none about services for the two shown days")


def verdict(fails, skips):
    """(exit code, last line) of the run. A skipped check is a failed run (WE DO NOT SKIP; audit 2026-11-27: a run with
    skips said "ALL PASSED" and exited 0): it names what was not checked and what the installation needs for it."""
    if not fails and not skips:
        return 0, "ALL PASSED"
    bits = [f"{fails} FAILED"] if fails else []
    if skips:
        bits.append(f"{len(skips)} NOT CHECKED (a skipped check fails the run): " + "; ".join(skips)
                    + ". Load reports into this installation (records in the replay window on both platforms) and run it again")
    return 1, ", ".join(bits)


def skip(label, why, needs_reports=False):
    SKIPS.append(label)
    if needs_reports:
        WAITING.append(label)
    print(f"  skip {label}  [{why}]", flush=True)


CLOCKS = {}      # a temporary account -> [when it was made, when it last signed in], each by both clocks (both_clocks)
SIGNED_OUT = []  # the account whose session the last answer called signed out (401), until the next answer
SAID = set()     # the accounts whose clocks a failed row has already printed


def both_clocks():
    """(the computer's clock, which can be set; the one that only runs on)"""
    return time.time(), time.monotonic()


def clock_words(made, signed_in):
    """The two clocks from making an account to signing in with it, as measured, never as the reason for the 401. An account
    made here has a mark (auth.py set_password), and its session ends when the account's stamp is not the one the sign-in
    took (session_holds): the same or not, no clock is asked. Only a session kept from an older version goes by the time."""
    wall, steady = signed_in[0] - made[0], signed_in[1] - made[1]
    back = f" (the computer's clock was set back by {steady - wall:.2f} s in between)" if wall - steady < -0.1 else ""
    return (f"measured from making the account to its sign-in: {wall:.2f} s by the computer's clock, {steady:.2f} s by the clock "
            f"that only runs on{back}. A measurement only: since 2026-12-25 the server does not go by the clock here, but by the account's mark")


def ok(label, cond, info=""):
    global fails
    fails += not cond
    print(("  ok  " if cond else "  FAIL") + " " + label + (f"  [{info}]" if info else ""), flush=True)
    for name in SIGNED_OUT if not cond else ():
        if name not in SAID and len(CLOCKS.get(name) or ()) == 2:
            SAID.add(name)
            print(f"       {name} was signed out (401); {clock_words(*CLOCKS[name])}", flush=True)


def events(op, path, tries=5):
    """The "events" list of /api/svc/events. A run once crashed here with KeyError 'events' (2026-11-13): an answer
    that was not the list, most likely the data still loading after a reload. Wait and ask again; if it never comes,
    record a failure with the status instead of stopping the whole run (None: not an empty list)."""
    s, body = 0, ""
    for i in range(tries):
        s, _, body = req(op, path)
        try:
            d = json.loads(body)
        except ValueError:
            d = None
        if s == 200 and isinstance(d, dict) and isinstance(d.get("events"), list):
            return d["events"]
        time.sleep(2 * (i + 1))
    ok(f"events list answered ({path.split('?')[0]})", False, f"status {s}: {body[:120]!r}")
    return None


NO_RECORDS = "no records in the shown day or the day before: run it again once the next daily report is loaded"


def shown_events(op, path, tries=5):
    """(records, "&at=" with the time they were asked for, "" for now). As events(), up to the replay's clock. Only when
    that is an empty list (yesterday's report not in yet, or still settling, with older ones loaded; 2026-12-25) it asks
    for the rest of the shown day, then for the day before: the two days every role may ask for (app.py, parse_iso)."""
    got = events(op, path, tries)
    if got or got is None:
        return got or [], ""
    try:
        s, _, body = req(op, "/api/svc/clock")
        shown = datetime.fromisoformat(json.loads(body)["day_start"].replace("Z", "+00:00"))
        for day, which in ((shown, "the shown day, later than its clock"), (shown - timedelta(days=1), "the day before the shown one")):
            at = day.strftime("%Y-%m-%dT23:59:59.999Z")
            got = events(op, f"{path}&to={at}", tries)
            if got is None:
                break
            if got:
                print(f"       the next checks use records of {at[:10]}: {which}", flush=True)
                return got, f"&at={at}"
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as why:     # no answer in time, or not the clock's
        ok("the shown day and the day before are answered", False, type(why).__name__)
    return [], ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def client(**how):               # how: own_opener's key and own
    jar = http.cookiejar.CookieJar()
    handlers = [urllib.request.HTTPCookieProcessor(jar), NoRedirect()]
    if TLS:
        handlers.append(local_service.own_https(CERT))
    op = local_service.own_opener(*handlers, **how)
    op.addheaders = [("User-Agent", UA)]
    return op, jar


OPS = {}    # id(opener) -> (account, authenticator secret): the fresh check before high-value actions (stepup.py)


def req(op, path, data=None, headers=None, method=None, base=B, stepup=True, hold=None):
    """A request; a high-value one the server refuses until the person confirms (stepup.py) is confirmed with a fresh
    authenticator code, as a person would, and sent once more (stepup=False: the refusal itself, unanswered).
    hold (RunRecords.record_post): stops are held only while a request that may save is out, never over the step-up
    wait (up to 30 s): the refusal asking for it saved nothing, so a stop then is acted on at once (round 5, N1)."""
    if hold is not None:
        hold.on()
    out = _req(op, path, data, headers, method, base)
    SIGNED_OUT[:] = [OPS[id(op)][0]] if out[0] == 401 and id(op) in OPS else []
    if stepup and out[0] == 403 and id(op) in OPS and '"stepup"' in out[2]:
        if hold is not None:
            hold.off()
        m = (method or ("POST" if data is not None else "GET")).upper()
        grant = _stepup(op, m, urllib.parse.urlsplit(path).path)
        if grant is not None:
            h = dict(headers or {})
            if grant:
                h["X-LG-Stepup"] = grant
            if hold is not None:
                hold.on()
            return _req(op, path, data, h, method, base)
    return out


def _stepup(op, method, path):
    """Confirm with a fresh authenticator code (a passkey on a public installation): the grant for an every-time
    action, "" for the 10-minute window, None when it did not work."""
    name, secret = OPS[id(op)]
    if PUBLIC:
        if not PK.get(name):
            return None
        h = {"Content-Type": "application/json", "X-CSRF-Token": csrf(op)}
        s, _, b = _req(op, "/api/stepup/passkey/options", b"{}", h, "POST")
        if s != 200:
            return None
        s, _, b = _req(op, "/api/stepup/passkey", json.dumps({"credential": PK[name][0].get(json.loads(b)), "method": method,
                                                               "path": path}), h, "POST")
        return (json.loads(b).get("grant") or "") if s == 200 else None
    for _try in range(2):             # a code used by a sign-in this test did not count: the next step then
        step = int(time.time() // 30)
        while step <= LAST.get(name, -1):
            time.sleep(30 - time.time() % 30 + 0.5)
            step = int(time.time() // 30)
        s, _, b = _req(op, "/api/stepup/code", json.dumps({"code": totp_at(secret, step), "method": method, "path": path}),
                       {"Content-Type": "application/json", "X-CSRF-Token": csrf(op)}, "POST")
        LAST[name] = step
        if s == 200:
            return json.loads(b).get("grant") or ""
    return None


def _req(op, path, data=None, headers=None, method=None, base=B):
    body = None
    h = dict(headers or {})
    h.setdefault("X-Forwarded-For", "127.0.0.1")   # this computer; needed behind a reverse proxy (proxy_guard.py)
    if PUBLIC and base == B:
        h.setdefault("Host", NAME_HOST)             # the site's name for passkeys (see PUBLIC above); a check's own Host stays
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode(); h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif isinstance(data, (bytes, str)):
        body = data.encode() if isinstance(data, str) else data
    r = urllib.request.Request(base + path, data=body, headers=h, method=method)
    try:
        with op.open(r, timeout=120) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")
    except urllib.error.URLError as e:          # e.g. the server closed the connection on an oversized upload
        return -1, {}, str(e.reason)


def make_user(name, role):
    pw = secrets.token_urlsafe(18)
    PK.pop(name, None)
    try:
        _passkey_store().reset(name)    # a temporary account starts without passkeys (an interrupted run may have left some)
    except (OSError, ValueError) as e:
        raise Stop(f"the temporary account {name} could not be made. {e}") from e
    users.set_password(name, pw, role)
    secret = totp_new_secret()
    codes, hashes = new_recovery_codes()
    with users.lock:
        users._load()
        users.data["users"][name].update(totp=secret, totp_last=None, recovery=hashes)
        users.save()
    CLOCKS[name] = [both_clocks()]
    return pw, secret, codes


def signed_in(op, name, secret):
    """This client is signed in with a temporary account: its authenticator for the fresh checks, and when (both clocks)."""
    OPS[id(op)] = (name, secret)
    CLOCKS[name] = [*CLOCKS.get(name, [])[:1], both_clocks()]


LAST = {}   # name -> last 30-second step used (the server accepts each code once)


def _enrol_passkeys(op, name):
    """A public installation: right after the first sign-in the account opens only Your account until it has two
    passkeys; register them as a person would (/api/passkeys/options, then /api/passkeys). True when it has two."""
    keys = PK.setdefault(name, [])
    h = {"Content-Type": "application/json", "X-CSRF-Token": csrf(op)}
    while len(keys) < 2:
        s, _, b = _req(op, "/api/passkeys/options", b"{}", h, "POST")
        if s != 200:
            return False
        k = SoftKey()
        s, _, b = _req(op, "/api/passkeys", json.dumps({"credential": k.create(json.loads(b)), "name": f"Retest key {len(keys) + 1}"}),
                       h, "POST")
        if s != 200:
            return False
        keys.append(k)
    return True


def passkey_answer(op, key):
    """The sign-in's passkey step (after the password, on a public installation): its challenge signed by key."""
    s, _, b = _req(op, "/login/passkey-options", b"{}", {"Content-Type": "application/json"}, "POST")
    if s != 200:
        return None
    return key.get(json.loads(b))


NOTICES = []   # the wrong-codes notices the sign-ins showed (this run's own wrong codes, typed on purpose above)


def _past_notice(s, h, body):
    """auth.py start_session(): when wrong authenticator codes were typed for the account since its last sign-in, the
    sign-in answers 200 with the "Signed in" notice (NOTICE_PAGE: the session cookie set, a Continue link) instead of
    the redirect. That is a sign-in that worked: taken as the redirect to its Continue link, as a person goes on.
    (Base 96432aa had no notice; the retest's own deliberate wrong code then made every later sign-in "fail" with 200.)"""
    if s == 200 and "<h1>Signed in</h1>" in (body or ""):
        m = re.search(r'class="auth-btn" href="([^"]+)"', body)
        if m:
            NOTICES.append(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body.split('role="alert">', 1)[-1].split("</div>", 1)[0])).strip())
            return 302, dict(h, Location=html_mod.unescape(m.group(1)))
    return s, h


def login(name, pw, secret, op=None, code=None, nxt="/", remember=False):
    op, jar = (op, None) if op else client()
    s1, h1, b1 = req(op, "/login", dict({"username": name, "password": pw, "next": nxt}, **({"remember": "1"} if remember else {})))
    if PUBLIC and code is None and s1 == 200 and 'name="step" value="passkey"' in b1 and PK.get(name):
        cred = passkey_answer(op, PK[name][0])
        s2, h2, b2 = req(op, "/login", {"step": "passkey", "credential": json.dumps(cred or {}), "next": nxt})
        s2, h2 = _past_notice(s2, h2, b2)
        if s2 == 302:
            signed_in(op, name, secret)
        return op, (s2, h2.get("Location", "")), h2
    if s1 != 200 or 'name="step" value="mfa"' not in b1:
        return op, (s1, "no MFA step"), h1
    fresh = code is None
    if fresh:
        step = int(time.time() // 30)
        while step <= LAST.get(name, -1):                    # this step's code was used: wait for the next one
            time.sleep(30 - time.time() % 30 + 0.5)          # (rechecked: a clock synced by NTP / WSL can step back)
            step = int(time.time() // 30)
        code = totp_at(secret, step)
    s2, h2, b2 = req(op, "/login", {"step": "mfa", "code": code, "next": nxt})
    s2, h2 = _past_notice(s2, h2, b2)
    if fresh and s2 == 302:
        LAST[name] = step
    if s2 == 302:
        signed_in(op, name, secret)
        if PUBLIC and len(PK.get(name, [])) < 2 and not _enrol_passkeys(op, name):
            return op, (403, "the two passkeys could not be registered"), h2
    return op, (s2, h2.get("Location", "")), h2


class Stop(Exception):
    pass


def must(label, s):
    """A login the following checks depend on. 429 = the login limits are still counting an earlier run."""
    ok(label, s == 302, str(s))
    if s == 429:
        raise Stop("the login limits are still counting the failed logins of an earlier run (by design: 20 per address "
                   "per hour, kept across restarts). Clear this computer's counters (an administrator: Admin, Sign-in "
                   "locks, Unlock; or run the test again: it clears its own counters first) and run the test again.")
    if s != 302:
        raise Stop(f"'{label}' was refused ({s}), so the checks that depend on it cannot run. See the audit log for the reason.")


def csrf(op):
    return json.loads(req(op, "/api/me")[2]).get("csrf", "")


ADMIN, VIEWER = "lg-selftest-admin", "lg-selftest-viewer"


def masked(ip):
    """Masked: an opaque label with no part of the address, "Host 3f9a2c41b07e" (host_label.py)."""
    import re as _re
    return bool(_re.fullmatch(r"Host [0-9a-f]{12}", ip or ""))


def strong():
    """A password that meets the rules (12+, upper, lower, digit, symbol). Drawn again when the random middle has one
    character 4 times in a row or a common run of digits, which the policy refuses (about 1 run in 500, review 2026-11-28)."""
    while True:
        mid = secrets.token_hex(6)
        if not re.search(r"(.)\1\1\1", mid) and not any(s in mid for s in ("1234", "2345", "3456", "4567", "5678", "6789", "0123")):
            return "Rt" + mid + "!9q"

SELFTEST_PREFIX = "lg-selftest-"
LOCK_S = 30        # how long the clean-up waits for the accounts' lock: a service that hangs may never let go of it


def remove_selftest_accounts():
    """Every lg-selftest-* account removed, with its passkeys (this test's own names only). Run at the start, for what
    a run that was stopped part way left (a kill skips the end), and at the end. Returns the names removed; TimeoutError,
    with the names, when the accounts' lock is not free within LOCK_S (nothing is changed then; once held, no limit)."""
    if not users.lock.acquire(timeout=LOCK_S):
        names = ", ".join(sorted(n for n in users.all() if n.startswith(SELFTEST_PREFIX))) or "no account seen"
        raise TimeoutError(f"{names}: the service, or another program, held the accounts' lock (data/users.json.lock) for "
                           f"more than {LOCK_S} seconds. When the service answers again, run this test again: its start "
                           "removes them")
    try:
        users._load()
        gone = [n for n in list(users.data.get("users", {})) if n.startswith(SELFTEST_PREFIX)]
        for n in gone:
            users.data["users"].pop(n, None)
        if gone:
            users.save()
    finally:
        users.lock.release()
    try:
        pks = _passkey_store()
        for n in set(gone) | {ADMIN, VIEWER}:
            pks.reset(n)
    except Exception:  # noqa: BLE001, S110  (no passkey store here: nothing to remove)
        pass
    return gone


def _stopped(signum, _frame):
    """A stop (kill, the terminal closed): leave through the end below, which removes the temporary accounts."""
    raise SystemExit(128 + signum)


import signal  # noqa: E402
for _sig in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(_sig, _stopped)
try:
    _left = remove_selftest_accounts()
except TimeoutError as why:
    print(f"STOPPED: nothing was tested. NOT CLEANED UP from an earlier run: {why}.")
    sys.exit(1)
if _left:
    print(f"Removed {len(_left)} temporary account(s) an earlier run left: {', '.join(sorted(_left))}")

# What this run leaves in the installation's records, put back at its end (also when it is stopped):
# - the sign-up link it makes (data/invites.json), the welcome records (data/greetings.json) and the guided-tour records
#   (data/tour_seen.json) of its own temporary accounts: removed, exactly those this run made (an entry that was there
#   when it started, an earlier run's, is left as it is: its clean-up is the administrator's);
# - data/settings.json and data/roles.json: the run saves Settings with the same values (which still writes a new
#   updated_at) and roles with one change it takes back; both files are put back byte for byte as they were, but only
#   when they hold the run's own last save (kept_post, RunRecords.record_post): a save by someone else is left as it
#   is. The same for data/constituency_blocks.json, which every accepted Settings save rewrites
#   (address_blocks.remember).
# The service has no route that removes these records, so the files are written here as the service writes them (the
# whole file beside it, then renamed over it, owner-only), as remove_selftest_accounts() does for data/users.json.
RUN_NAMES = (ADMIN, VIEWER, "lg-selftest-new", "lg-selftest-inv", "lg-selftest-res", "lg-selftest-ext",
             "lg-selftest-lock", "lg-selftest-dup", "lg-selftest-intruder")
_DATA = os.path.join(ROOT, "data")


def _json_of(name, strict=False):
    """strict: a file that is there but cannot be read raises, instead of counting as empty."""
    try:
        with open(os.path.join(_DATA, name), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        if strict:
            raise
        return {}


def _bytes_of(name):
    try:
        with open(os.path.join(_DATA, name), "rb") as fh:
            return fh.read()
    except OSError:
        return None


def _write_whole(name, data, mode=0o600):
    """data (bytes) as data/<name>: a new file beside it (never through a link), then renamed over it."""
    path = os.path.join(_DATA, name)
    tmp = os.path.join(_DATA, f".{name}.retest.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        os.fchmod(fd, mode)      # the umask cuts the mode given to os.open
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


class RunRecords:
    """The records as they were when this run started; forget() removes what this run added."""
    KEPT = ("settings.json", "roles.json", "constituency_blocks.json")   # the last: written by every accepted Settings
    #                                                     save (address_blocks.remember, app.py api_settings_save)

    def __init__(self):
        self.greeted = set(_json_of("greetings.json"))
        self.toured = set(_json_of("tour_seen.json"))
        self.invites = set(_json_of("invites.json"))
        self.before = {}
        for n in self.KEPT:
            p = os.path.join(_DATA, n)
            self.before[n] = (_bytes_of(n), (os.stat(p).st_mode & 0o777) if os.path.exists(p) else 0o600)
        self.last = {n: raw for n, (raw, _) in self.before.items()}   # each file as this run last left it
        self.foreign = set()                                        # saved by someone else before one of the run's saves

    def before_save(self, n):
        """Right before one of the run's own saves of n: a file that is not as the run last left it was saved by someone
        else meanwhile (an administrator on Settings): forget() then leaves it as it is."""
        if _bytes_of(n) != self.last[n]:
            self.foreign.add(n)

    class _Hold:
        """Stops (SIGTERM, SIGHUP, Ctrl-C) held from on() to off(); off() acts on one that came meanwhile."""
        def __init__(self, stops):
            self.stops, self.prev = stops, None

        def on(self):
            if self.prev is None:
                import signal as _sg
                self.prev = _sg.pthread_sigmask(_sg.SIG_BLOCK, self.stops)

        def off(self):
            if self.prev is not None:
                import signal as _sg
                prev, self.prev = self.prev, None
                _sg.pthread_sigmask(_sg.SIG_SETMASK, prev)

    def record_post(self, names, do):
        """One of the run's own posts that may save the files `names`: do(hold) sends it and returns (status, headers,
        body). A stop (SIGTERM, SIGHUP, Ctrl-C) that comes while a request that may save is out (do() calls hold.on()
        right before it, req() does) waits until the post is recorded, so a stop right after a save never makes forget()
        take the run's own save for someone else's (B11-2 round 2). The step-up wait before such a request is not held
        (req() calls hold.off() first): a stop there is acted on at once, nothing saved (round 5, N1). Recorded by the
        answer (round 4, S1):
        - 200 (the service saved): the bytes the files hold now are the run's own last save;
        - anything else (refused, or no answer): the service saved nothing for the run, so a file that changed during
          the request was saved by someone else (an administrator's Apply during the run's refused upload): forget()
          leaves it as it is; the run's own last save stays what it was.
        What remains: a save by someone else during a request the service accepts (the whole request) is taken for the
        run's own."""
        import signal as _sg
        hold = self._Hold({_sg.SIGTERM, _sg.SIGHUP, _sg.SIGINT})
        pre, saved = {n: _bytes_of(n) for n in names}, False
        try:
            out = do(hold)
            saved = out[0] == 200
            return out
        finally:
            hold.on()                                           # recorded with stops held (also after a stop)
            for n in names:
                now = _bytes_of(n)
                if saved:
                    self.last[n] = now
                elif now != pre[n]:
                    self.foreign.add(n)
            hold.off()                                          # a stop that came meanwhile is acted on now

    def forget(self):
        """{what: how many entries removed}, and whether settings.json, roles.json and constituency_blocks.json are as
        they were (the key keeps its name: "settings and roles as before"). A file that cannot be read or written is named
        under "left" and the others are still done."""
        out, left = {}, []
        for name, before, mine in (("greetings.json", self.greeted, lambda k, v: k in RUN_NAMES),
                                   ("tour_seen.json", self.toured, lambda k, v: k in RUN_NAMES),
                                   ("invites.json", self.invites,
                                    lambda k, v: isinstance(v, dict) and v.get("by") in RUN_NAMES)):
            out[name] = 0
            try:
                d = _json_of(name, strict=True)
                gone = [k for k, v in d.items() if k not in before and mine(k, v)]
                if gone:
                    for k in gone:
                        d.pop(k, None)
                    _write_whole(name, json.dumps(d).encode("utf-8"))
                out[name] = len(gone)
            except (OSError, ValueError) as e:
                left.append(f"this run's entries in data/{name} ({type(e).__name__})")
        same, others = True, []
        for n, (raw, mode) in self.before.items():
            now = _bytes_of(n)
            if now == raw:
                continue
            # put back only what this run itself left: the file's bytes are those its own last save left (recorded
            # right after each accepted save, record_post()). Anything else, or a file someone else saved before or
            # during one of the run's posts (before_save(), record_post()), is a change made by someone else during the
            # run: left as it is, never overwritten. A comparison of values could not tell: the service's save fills
            # in what the run did not send (time zone, start of work) and sorts lists (review 2026-12-15, B11-2).
            # No lock is shared with the service (its lock is inside its own process): a save made between the read
            # above and the rename in _write_whole (microseconds) would still be overwritten.
            if n in self.foreign or now != self.last[n]:
                others.append(n)
                continue
            try:
                if raw is None:                        # the run made the file: it goes again
                    os.unlink(os.path.join(_DATA, n))
                else:
                    _write_whole(n, raw, mode)
            except OSError as e:
                left.append(f"this run's save of data/{n} ({type(e).__name__})")
            same = same and _bytes_of(n) == raw
        out["settings and roles as before"] = same and not others
        out["changed by someone else during the run, left as it is"] = others
        out["left"] = left
        return out


SETTINGS_KEYS = ("country", "timezone", "networks", "cidrs", "ops_start", "ops_missing")


def _settings_body(st):
    """What the run posts to Settings: every key a save writes, as the service has them (GET /api/settings). A key left
    out is filled in by the service's save with its default (the country's usual time zone, the start of work off)."""
    return {k: st[k] for k in SETTINGS_KEYS if k in st}


def _roles_back(before, now):
    """The roles that take the run's auditor role back: the roles as they are now, the auditor role as it was before."""
    back = {k: v for k, v in now.items() if k != "auditor"}
    if "auditor" in before:
        back["auditor"] = before["auditor"]
    return back


def kept_post(op, path, make, headers, reader):
    """A POST to Settings or to roles, whose files RunRecords puts back. make: the body, or a function that makes it
    from what the service has right now (read just before with `reader`, an administrator's session), so a save someone
    else made meanwhile is not overwritten with older values. RunRecords.before_save() notes such a save, record_post()
    records what this post leaves. What remains: the service has no "only if unchanged" save, so a save by someone else
    between that read and the end of an accepted post is overwritten and taken for the run's own (forget() then puts
    the run-start file back)."""
    names = ("settings.json", "constituency_blocks.json") if path == "/api/settings" else ("roles.json",)
    for n in names:
        _RUN.before_save(n)
    if callable(make):
        if path == "/api/settings":
            now = _settings_body(json.loads(req(reader, "/api/settings")[2])["settings"])
        else:
            now = json.loads(req(reader, "/api/admin/roles")[2])["roles"]
        make = make(now)
    return _RUN.record_post(names, lambda hold: req(op, path, make, headers, "POST", hold=hold))


LEFT = []                                           # what the clean-up could not do, named at the end


def _step(what, do):
    """One step of the clean-up: (done, its answer). A failure is noted in LEFT and the next steps still run."""
    try:
        return True, do()
    except Exception as e:  # noqa: BLE001  (whatever stopped it: said at the end, and the run fails)
        LEFT.append(f"{what} ({type(e).__name__}: {e})")
        return False, None


def end_selftest_sessions():
    """The sessions of the lg-selftest-* accounts ended by the service, which holds them (the administrators' own "kick",
    with the automation key), each by its account's name, so nobody else's. While the accounts exist: the service answers
    404 for one that is gone. Returns how many."""
    n = 0
    for name in [a for a in users.all() if a.startswith(SELFTEST_PREFIX)]:
        r = urllib.request.Request(f"{B}/api/admin/users/{name}", data=b'{"action": "kick"}', method="POST",
                                   headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=10) as answer:  # nosec B310  # this installation's own address (B)
            n += json.load(answer)["ended"]
    return n


def _forget_passkeys(names):
    pks = _passkey_store()
    for n in names:
        pks.reset(n)
    return not any(pks.count(n) for n in names)


_RUN = RunRecords()
_TAKEBACK = {"sent": False, "ok": False}            # the run's role change made, and taken back (said at the end)

try:
    apw, asec, acodes = make_user(ADMIN, "admin")
    vpw, vsec, vcodes = make_user(VIEWER, "external")
    anon, _ = client()
    real_admins = [n for n, u in users.all().items() if not n.startswith("lg-selftest-") and u.get("status") == "active" and u.get("role") == "admin"]
    if not real_admins:
        _, _, first = req(anon, "/login")
        ok("first-run page stays while the retest's temporary admin exists", "Let's get started" in first)

    print("Login required (report #1, and the new login page)")
    s, h, _ = req(anon, "/"); ok("page without login -> login page", s == 302 and "/login" in h.get("Location", ""), f"{s} {h.get('Location')}")
    s, _, _ = req(anon, "/publicly-accessible-services?service=Block+List"); ok("services page without login -> redirect", s == 302)
    s, _, _ = req(anon, "/services?service=Block+List"); ok("the old services address without login -> redirect", s == 302)
    for p in ("/api/clock", "/api/svc/hosts.csv", "/api/svc/drill?metric=hosts&all=1", "/api/events", "/api/settings", "/api/asns"):
        s, _, _ = req(anon, p); ok(f"{p} without login -> 401", s == 401, str(s))
    for p in ("/login", "/healthz"):
        s, _, _ = req(anon, p); ok(f"{p} stays reachable", s == 200, str(s))
    # anti-fingerprinting (neutral.py, 2026-11-19; auth.py PUBLIC_STATIC empty since 2026-12-08): no static file is
    # served signed out, the sign-in pages' style sheets included (they are inlined into the page)
    for p in ("/static/js/loader.js", "/static/js/app.js", "/static/css/app.css", "/static/css/auth.css"):
        s, _, _ = req(anon, p); ok(f"{p} is not served without signing in", s == 404, str(s))
    s, _, _ = req(anon, "/static/../.env"); ok("path traversal still blocked", s in (400, 404), str(s))

    print("\nPasswords, MFA, lockout")
    _, (s, _), _ = login(ADMIN, "wrong-password-123", asec); ok("wrong password refused", s == 401, str(s))
    _, (s, _), _ = login("nobody-here", "x" * 14, asec); ok("unknown name refused the same way", s == 401, str(s))
    op, (s, loc), h = login(ADMIN, apw, asec, code="000000"); ok("right password + wrong code refused", s == 401, str(s))
    op, (s, loc), h = login(ADMIN, apw, asec, nxt="//evil.example/x")
    used = totp_at(asec, LAST.get(ADMIN, 0))
    ok("password + authenticator code -> logged in", s == 302, f"{s} {loc}")
    # a hostile next= is dropped: the sign-in lands on this site's own start (every role's Overview since 2026-11-14)
    # since 2026-11-19 through /welcome (the dive after signing in), which then opens next= on this site only
    ok("redirect after login stays on this site (no open redirect)", loc in ("/", B + "/", "/overview", B + "/overview",
       "/welcome?next=/overview", B + "/welcome?next=/overview", "/welcome?next=/", B + "/welcome?next=/"), loc)
    for hostile in ("//evil.example/x", "https://evil.example/", "/\\evil.example"):
        sw, _, bw = req(op, "/welcome?next=" + urllib.parse.quote(hostile, safe=""))
        ok(f"/welcome refuses next={hostile} (opens the Overview)", sw == 200 and 'data-next="/"' in bw and "evil" not in bw, str(sw))   # "/" is the Overview (2026-12-02)
    cookie = h.get("Set-Cookie", "")
    ok("session cookie HttpOnly, SameSite=Strict, Path=/", "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie, cookie.split(";")[0][:20] + "…")
    if TLS:
        ok("over HTTPS: cookie is Secure and uses the __Host- prefix", "Secure" in cookie and cookie.startswith("__Host-"), cookie.split("=")[0])
    s, _, _ = req(op, "/api/clock"); ok("logged-in API access works", s == 200, str(s))
    if not PUBLIC:
        _, (s, _), _ = login(ADMIN, apw, asec, code=used); ok("the same code cannot be used twice (replay)", s == 401, str(s))
        _, (s, _), _ = login(ADMIN, apw, asec, code=acodes[0]); ok("recovery code works", s == 302, str(s))
        _, (s, _), _ = login(ADMIN, apw, asec, code=acodes[0]); ok("recovery code works only once", s == 401, str(s))
    else:
        # a public installation: after the first sign-in the account registered its two passkeys, and from then on the
        # passkey replaces the authenticator code (a look-alike site cannot relay it)
        ok("public installation: the first sign-in registered the account's two passkeys", len(PK.get(ADMIN, [])) == 2
           and _passkey_store().count(ADMIN) == 2, str(_passkey_store().count(ADMIN)))
        pop_, _ = client()
        s, _, b_ = req(pop_, "/login", {"username": ADMIN, "password": apw, "next": "/"})
        ok("public installation: after the password, the passkey step (no code is asked)",
           s == 200 and 'name="step" value="passkey"' in b_ and 'name="step" value="mfa"' not in b_, str(s))
        cred = passkey_answer(pop_, PK[ADMIN][0])
        s, _, _ = req(pop_, "/login", {"step": "passkey", "credential": json.dumps(cred or {}), "next": "/"})
        ok("password + passkey -> logged in", s == 302, str(s))
        rop_, _ = client()
        req(rop_, "/login", {"username": ADMIN, "password": apw, "next": "/"})
        passkey_answer(rop_, PK[ADMIN][1])                       # a new challenge for this sign-in
        s, _, _ = req(rop_, "/login", {"step": "passkey", "credential": json.dumps(cred or {}), "next": "/"})
        ok("a passkey answer cannot be used twice (replay)", s == 401, str(s))
        fop_, _ = client()
        req(fop_, "/login", {"username": ADMIN, "password": apw, "next": "/"})
        s, _, _ = req(fop_, "/login", {"step": "passkey", "credential": json.dumps(passkey_answer(fop_, SoftKey()) or {}), "next": "/"})
        ok("a passkey that is not this account's is refused", s == 401, str(s))
        s, _, b_ = req(fop_, "/login", {"step": "mfa", "code": totp_at(asec, int(time.time() // 30)), "next": "/"})
        ok("public installation: the authenticator code cannot stand in for the passkey", s != 302, str(s))
    lock_user = "lg-selftest-lock"
    for i in range(5):
        login(lock_user, "wrong-" + str(i) * 12, asec)
    _, (s, _), _ = login(lock_user, "wrong-again-0000", asec); ok("5 wrong passwords -> account locked for 15 min (429)", s == 429, str(s))

    print("\nSession hijacking protections")
    op2, (s, _), _ = login(ADMIN, apw, asec)
    must("fresh login for session tests", s)
    stolen = [c for c in op2.handlers if isinstance(c, urllib.request.HTTPCookieProcessor)][0].cookiejar
    th = [urllib.request.HTTPCookieProcessor(stolen), NoRedirect()]
    if TLS:                                   # the attacker's browser connects over HTTPS like everyone else
        th.append(local_service.own_https(CERT))
    thief = local_service.own_opener(*th)
    thief.addheaders = [("User-Agent", THIEF_UA)]
    s, _, _ = req(thief, "/api/clock"); ok("stolen cookie from another browser -> refused (401)", s == 401, str(s))
    s, _, _ = req(op2, "/api/clock"); ok("…and the session is ended for the owner too", s == 401, str(s))
    op3, (s, _), _ = login(ADMIN, apw, asec)
    must("login for the logout checks", s)
    s, _, _ = req(op3, "/logout"); s2, _, _ = req(op3, "/api/clock"); ok("GET /logout does not log out (no cross-site logout)", s2 == 200, str(s2))
    # sign-out needs the page's own CSRF token (another site cannot sign someone out): without it the session stays
    s, _, _ = req(op3, "/logout", data=b"", method="POST"); s2, _, _ = req(op3, "/api/clock")
    ok("POST /logout without the page's token keeps the session (no forced sign-out)", s2 == 200, str(s2))
    tok = csrf(op3)
    s, _, _ = req(op3, "/logout", data=("csrf_token=" + urllib.parse.quote(tok)).encode(),
                  headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    s2, _, _ = req(op3, "/api/clock"); ok("POST /logout with the page's token ends the session on the server", s2 == 401, str(s2))

    print("\nStay signed in")
    _, _, lp = req(anon, "/login?form=signin")
    if 'name="remember"' not in lp and not real_admins:     # first run: the page offers only "Let's get started"
        # the form itself is in _login_card.html (login.html only includes it)
        lp = open(os.path.join(ROOT, "templates", "_login_card.html"), encoding="utf-8").read()
    ok("sign-in form offers 'Stay signed in'", 'name="remember"' in lp and ">Stay signed in<" in lp)
    ok("the sign-in page does not reveal how long a session lasts", not re.search(r"(?i)\b\d+\s*days?\b|five days", lp))
    pop, (s, _), ph = login(ADMIN, apw, asec, remember=True)
    pc = ph.get("Set-Cookie", "")
    ok("stay signed in: cookie lasts 5 days (Max-Age=432000), still HttpOnly / SameSite=Strict", s == 302 and "Max-Age=432000" in pc and "HttpOnly" in pc and "SameSite=Strict" in pc, pc.split(";")[0][:18] + "…")
    sop, (s, _), sh = login(ADMIN, apw, asec)
    ok("without it: a browser-session cookie (no Max-Age)", s == 302 and "Max-Age" not in sh.get("Set-Cookie", ""))
    pj = [c for c in pop.handlers if isinstance(c, urllib.request.HTTPCookieProcessor)][0].cookiejar
    ph2 = [urllib.request.HTTPCookieProcessor(pj), NoRedirect()]
    if TLS:
        ph2.append(local_service.own_https(CERT))
    pthief = local_service.own_opener(*ph2); pthief.addheaders = [("User-Agent", THIEF_UA)]
    s, _, _ = req(pthief, "/api/clock"); ok("a stolen 5-day cookie from another browser is refused, and the session ends", s == 401 and req(pop, "/api/clock")[0] == 401, str(s))
    # rotation of long sessions (unit check of the session store; on the server it happens every 12 hours)
    from auth import Sessions as _S
    import tempfile
    with tempfile.TemporaryDirectory(prefix="lg-retest-sessions-") as _sd:     # removed again (B26-6/B26-5 class)
        st_ = _S(os.path.join(_sd, "s.json"), idle=3600, maximum=43200)
        t1 = st_.create("u", "127.0.0.1", "ua", persist=True)
        k1 = __import__("hashlib").sha256(t1.encode()).hexdigest()
        t2 = st_.rotate(k1)
        ok("rotation: the old id stops working, the new one works, same login", st_.check(t1, "127.0.0.1", "ua")[0] is None and st_.check(t2, "127.0.0.1", "ua")[0] is not None)
        ok("stay-signed-in sessions are capped at 5 days", st_.limits({"persist": True}) == (432000, 432000))

    print("\nRoles and Settings (report #2, #6, #7, #11)")
    vop, (s, _), _ = login(VIEWER, vpw, vsec)
    must("viewer logged in", s)
    vop_keep = vop
    s, _, _ = req(vop, "/settings"); ok("viewer: Settings page refused", s == 403, str(s))
    s, _, _ = req(vop, "/api/settings"); ok("viewer: settings data (network names) refused", s == 403, str(s))
    cur = None
    aop, (s, _), _ = login(ADMIN, apw, asec)
    must("admin logged in", s)
    # every key a save writes (the time zone and the start of work too: left out, the service's save would put its
    # defaults in their place), read again right before each post (kept_post) (review 2026-12-15, B11-2 round 2)
    cur = _settings_body(json.loads(req(aop, "/api/settings")[2])["settings"])
    as_now = json.dumps                                        # the body: the settings as the service has them now
    s, _, _ = kept_post(vop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": csrf(vop)}, aop); ok("viewer cannot change settings", s == 403, str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json"}, aop); ok("admin without CSRF token -> refused", s == 403, str(s))
    t = csrf(aop)
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "text/plain", "X-CSRF-Token": t}, aop); ok("text/plain body (cross-site simple request) -> 415", s == 415, str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": t, "Origin": "https://evil.example"}, aop); ok("foreign Origin -> 403", s == 403, str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": t, "Sec-Fetch-Site": "cross-site"}, aop); ok("Sec-Fetch-Site cross-site -> 403", s == 403, str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": t, "Origin": "null", "Sec-Fetch-Site": "cross-site"}, aop); ok("Origin: null from another site -> 403", s == 403, str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": t, "Origin": "null", "Sec-Fetch-Site": "same-origin"}, aop); ok("Origin: null on a same-site form (no-referrer pages) -> accepted", s == 200, str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": t, "Host": "rebind.evil.example"}, aop); ok("DNS rebinding (foreign Host) -> 400", s == 400, str(s))
    s, _, _ = kept_post(aop, "/api/settings", "[1,2]", {"Content-Type": "application/json", "X-CSRF-Token": t}, aop); ok("JSON array body -> 400 (was 500)", s == 400, str(s))
    s, _, _ = kept_post(aop, "/api/settings", lambda now: json.dumps(dict(now, country="ZZ")), {"Content-Type": "application/json", "X-CSRF-Token": t}, aop); ok("unknown country ZZ -> 400", s == 400, str(s))
    big = json.dumps({"country": cur["country"], "networks": [str(i) for i in range(1, 300001)], "cidrs": []})
    s, _, _ = kept_post(aop, "/api/settings", big, {"Content-Type": "application/json", "X-CSRF-Token": t}, aop); ok(f"{len(big) / 1e6:.1f} MB body -> refused (413, or connection closed mid-upload)", s in (413, -1), str(s))
    s, _, _ = kept_post(aop, "/api/settings", as_now, {"Content-Type": "application/json", "X-CSRF-Token": t}, aop); ok("admin + CSRF token + same values -> saved (200)", s == 200, str(s))

    print("\nPassword change ends sessions")
    with users.lock:
        users._load(); users.data["users"][VIEWER]["changed"] = int(time.time()) + 1; users.save()
    time.sleep(1.2)
    s, _, _ = req(vop, "/api/clock"); ok("viewer session ended after a password change", s == 401, str(s))

    print("\nDenial of service and input checks (report #4, #5)")
    c0 = json.loads(req(aop, "/api/svc/clock")[2])
    s, _, b = req(aop, "/api/svc/stats?at=2099-01-01T00:00:00Z"); d = json.loads(b).get("day")
    ok("at=2099 is clamped to the replay days (no other day loaded)", d in (c0["replay_day"],) or d < c0["replay_day"], f"day {d}")
    req(aop, "/api/svc/stats")                                 # (warm: the first one after a restart computes the figures)
    t0 = time.time(); req(aop, "/api/svc/stats"); dt = time.time() - t0
    ok("the replay day stays in memory (no reload)", dt < 3, f"{dt:.2f}s")
    s, _, _ = req(aop, "/api/malpedia?field=md5&value=../../x?y=1"); ok("Malpedia: bad hash refused before any outbound call (400)", s in (400, 503), str(s))
    s, _, _ = req(aop, "/api/malpedia?field=evil&value=x"); ok("Malpedia: unknown field refused", s in (400, 503), str(s))
    s, _, _ = req(aop, "/api/malpedia?field=family&value=win.emotet/../../x"); ok("Malpedia: bad family id refused", s in (400, 503), str(s))

    print("\nDemo mode (report #6)")
    ev, at = events(aop, "/api/svc/events?latest=1&limit=1&service=Accessible+HTTP"), ""
    if not ev:
        ev, at = shown_events(aop, "/api/svc/events?latest=1&limit=1")
    HAVE_DATA = bool(ev)
    if not HAVE_DATA:
        for lbl in ("demo mode: a raw IP no longer confirms membership", "demo mode: the opaque reference still works"):
            skip(lbl, NO_RECORDS, needs_reports=True)
    else:
        real_ip = ev[0]["ip"]
        a = json.loads(req(aop, f"/api/svc/insight?ip={real_ip}&demo=1{at}")[2]); b2 = json.loads(req(aop, f"/api/svc/insight?ip={real_ip}{at}")[2])
        ok("demo mode: a raw IP no longer confirms membership", a.get("total") == 0 and b2.get("total", 0) > 0, f"demo {a.get('total')}, normal {b2.get('total')}")
        ref = ev[0]["ip_ref"]
        a = json.loads(req(aop, f"/api/svc/insight?ip={ref}&demo=1{at}")[2]); ok("demo mode: the opaque reference still works", a.get("total", 0) > 0, str(a.get("total")))

    print("\nRegistration, approval, roles and permissions, admin, audit")
    import re as _re
    reg, _ = client(key=open(os.path.join(ROOT, "data", "automation.key")).read().strip())
    plain, _ = client()
    # each refusal below sends ONE password twice and checks its own message (review 2026-11-28: with two different
    # passwords a 400 could come from the mismatch, and the check would pass even with its own rule broken)
    _pw1 = strong()
    s, _, b_ = req(plain, "/register", {"username": "lg-selftest-intruder", "full_name": "Some One", "organisation": "Some Org",
                                        "email": "x@example.org", "country": "GH", "password": _pw1, "password2": _pw1})
    # sign-up open: refused by the name rule (400); sign-up closed (the installer's default): refused as closed (403)
    ok("the reserved test name prefix cannot be registered by people",
       (s == 400 and "User name:" in b_) or (s == 403 and "Registration is closed" in b_), str(s))
    PROFILE = {"full_name": "Self Test", "organisation": "Looking Glass retest", "email": f"retest-{secrets.token_hex(3)}@example.org", "country": "GH"}
    s, _, _ = req(reg, "/register", dict(PROFILE, username="lg-selftest-new", password="short", password2="short")); ok("weak password refused", s == 400, str(s))
    for bad, why in (("abcdefghijklmnop", "no upper case, number or symbol"), ("Abcdefghijklm1", "no symbol"), ("Welcome2026!!xyz", "common word"),
                     ("Aaaaa1!bcdefghij", "4 repeated characters"), ("Self-Test-2026!x", "contains the person's name")):
        s, _, b_ = req(reg, "/register", dict(PROFILE, username="lg-selftest-new", password=bad, password2=bad))
        ok(f"weak password refused ({why})", s == 400, str(s))
    # an existing name is not refused with a 409 (2026-11-28: it said the name was taken):
    # the same next step as a free name; no account is made at the end (tests/check_signup_names.py)
    _pw_taken = strong()                       # one password, typed twice (two calls gave two different ones)
    s, _, b_ = req(reg, "/register", dict(PROFILE, username=ADMIN, password=_pw_taken, password2=_pw_taken))
    ok("an existing name: the same next step as a free name (no 409, nothing says it is taken)",
       s == 200 and "secret=" in b_ and "taken" not in b_ and "already exists" not in b_, str(s))
    s, _, b_ = req(reg, "/register", dict(PROFILE, email="not-an-email", username="lg-selftest-new", password=_pw1, password2=_pw1))
    ok("invalid email refused", s == 400 and "valid email address" in b_, str(s))
    s, _, b_ = req(reg, "/register", dict(PROFILE, country="ZZ", username="lg-selftest-new", password=_pw1, password2=_pw1))
    ok("unknown country refused", s == 400 and "Choose your country" in b_, str(s))
    s, _, b_ = req(reg, "/register", dict(PROFILE, full_name="<script>x</script>", username="lg-selftest-new", password=_pw1, password2=_pw1))
    ok("markup in the full name refused", s == 400 and "Enter your full name" in b_, str(s))
    npw = strong()
    s, h, page_ = req(reg, "/register", dict(PROFILE, username="lg-selftest-new", password=npw, password2=npw))
    m = _re.search(r"secret=([A-Z2-7]+)", page_)
    ok("registration shows the QR enrolment (otpauth URI for the QR code)", s == 200 and bool(m) and 'id="qr"' in page_, str(s))
    nsec = m.group(1) if m else ""
    s, _, _ = req(reg, "/register", {"step": "enrol", "code": "000000"}); ok("wrong enrolment code refused", s == 401, str(s))
    _enrol_step = int(time.time() // 30)
    s, _, done = req(reg, "/register", {"step": "enrol", "code": totp_at(nsec, _enrol_step)})
    LAST["lg-selftest-new"] = _enrol_step      # that code is used: the sign-in below waits for the next one
    ok("enrolment confirmed: recovery codes shown once, account pending", s == 200 and done.count('<li>') >= 8 and "waiting for approval" in done, str(s))
    # 401 as a wrong password (2026-11-28): "waiting for approval" after the password just chosen told that a name was
    # free (sign-up makes no account for a taken one, with the same replies)
    _, (s, _), _ = login("lg-selftest-new", npw, nsec); ok("pending account cannot log in (the same 401 as a wrong password)", s == 401, str(s))
    u_new = users.get("lg-selftest-new") or {}
    ok("registration recorded address, location and browser", (u_new.get("registered") or {}).get("ip") == "127.0.0.1" and (u_new.get("registered") or {}).get("ua") == UA)
    ok("registration stored full name, organisation, email and country", (u_new.get("profile") or {}) == PROFILE, str(u_new.get("profile")))
    # the same e-mail address again: the same next step as a new one, and no account at the end (2026-11-28: the 409
    # told anyone which e-mail addresses have accounts)
    s, _, b_ = req(reg, "/register", dict(PROFILE, username="lg-selftest-dup", password=npw, password2=npw))
    m_dup = _re.search(r"secret=([A-Z2-7]+)", b_)
    ok("the same e-mail address again: the same next step as a new one (no 409, nothing says it is taken)",
       s == 200 and bool(m_dup) and "taken" not in b_ and "already exists" not in b_, str(s))
    if m_dup:
        s, _, done_dup = req(reg, "/register", {"step": "enrol", "code": totp_at(m_dup.group(1), int(time.time() // 30))})
        ok("…its last page is the usual one, and no account is made",
           s == 200 and "waiting for approval" in done_dup and not users.get("lg-selftest-dup"), str(s))
    aop2, (s, _), _ = login(ADMIN, apw, asec); at = csrf(aop2)
    s, _, _ = req(aop2, "/api/admin/users/lg-selftest-new", json.dumps({"action": "approve", "role": "external"}), {"Content-Type": "application/json"}, "POST")
    ok("admin action without CSRF token refused", s == 403, str(s))
    vop2, _, _ = login(VIEWER, vpw, vsec)
    s, _, _ = req(vop2, "/api/admin/users", None); ok("viewer cannot list users (403)", s == 403, str(s))
    s, _, _ = req(aop2, "/api/admin/users/lg-selftest-new", json.dumps({"action": "approve", "role": "external"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("admin approves the account as external", s == 200, str(s))
    time.sleep(0.5)
    nop, (s, _), _ = login("lg-selftest-new", npw, nsec); ok("approved account logs in", s == 302, str(s))
    ev2, _ = shown_events(nop, "/api/svc/events?latest=1&limit=50&demo=0")
    if ev2 or HAVE_DATA:
        ok("viewer gets masked data even with demo=0 (no 'unmasked' permission)", ev2 and all(masked(e["ip"]) for e in ev2), ev2[0]["ip"] if ev2 else "")
    else:
        skip("viewer gets masked data even with demo=0 (no 'unmasked' permission)", NO_RECORDS, needs_reports=True)
    s, _, _ = req(nop, "/api/svc/hosts.csv"); ok("external: CSV export refused (no 'export')", s == 403, str(s))
    s, _, _ = req(nop, "/api/svc/drill?metric=hosts&all=1"); ok("external: complete lists refused", s == 403, str(s))
    s, _, _ = req(nop, "/api/malpedia?field=infection&value=mirai"); ok("external: Malpedia refused", s == 403, str(s))
    s, _, _ = req(nop, "/admin"); ok("external: admin page refused", s == 403, str(s))
    _, _, home = req(nop, "/network-communications"); _, _, svc_page = req(nop, "/publicly-accessible-services")
    ok("external: pages carry no demo controls (data-masked)", 'data-masked="1"' in home and 'data-masked="1"' in svc_page)
    ok("external: the server tells the map that masking is enforced", json.loads(req(nop, "/api/clock")[2]).get("demo_forced") is True)
    s, _, _ = req(aop2, "/api/admin/users/lg-selftest-new", json.dumps({"action": "role", "role": "analyst"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("admin changes the role to analyst", s == 200, str(s))
    s, _, _ = req(nop, "/api/clock"); ok("role change ends the account's sessions", s == 401, str(s))
    nop, (s, _), _ = login("lg-selftest-new", npw, nsec)
    ev3, _ = shown_events(nop, "/api/svc/events?latest=1&limit=50")
    _, _, home2 = req(nop, "/network-communications")
    ok("analyst: no masking flag, Demo switch available", 'data-masked' not in home2 and 'id="btnDemo"' in home2 and json.loads(req(nop, "/api/clock")[2]).get("demo_forced") is False)
    s, _, b_ = req(nop, "/api/svc/hosts.csv", stepup=False)
    ok("a high-value action (a complete export) is refused until the person confirms it is them (stepup.py)",
       s == 403 and '"stepup"' in b_, f"{s} {b_[:120]}")
    s, _, b_ = req(nop, "/api/svc/hosts.csv", headers={"X-LG-Scripted": "1"}, stepup=False)
    ok("a high-value action the page says a script's click started is refused, and no confirmation is asked (stepup.py)",
       s == 403 and '"scripted"' in b_ and '"stepup"' not in b_, f"{s} {b_[:120]}")
    if ev3 or HAVE_DATA:
        ok("analyst sees unmasked data and may export", ev3 and not any(masked(e["ip"]) for e in ev3) and req(nop, "/api/svc/hosts.csv")[0] == 200)
    else:
        ok("analyst may export", req(nop, "/api/svc/hosts.csv")[0] == 200)
        skip("analyst sees real (unmasked) data", NO_RECORDS, needs_reports=True)
    s, _, _ = req(nop, "/api/settings"); ok("analyst cannot open Settings", s == 403, str(s))
    sl = json.loads(req(aop2, "/api/admin/sessions")[2])["sessions"]
    mine = [x for x in sl if x["user"] == "lg-selftest-new"]
    ok("sessions list shows user, address, location and browser", mine and mine[0]["ip"] == "127.0.0.1" and mine[0]["location"] == "This computer" and mine[0]["browser"] == UA)
    s, _, _ = req(aop2, f"/api/admin/sessions/{mine[0]['id']}/end" if mine else "/api/admin/sessions/0000000000000000/end", b"{}", {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("admin kicks the session", s == 200 and req(nop, "/api/clock")[0] == 401, str(s))
    s, _, b_ = req(aop2, f"/api/admin/users/{ADMIN}", json.dumps({"action": "revoke"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("an admin cannot revoke their own account", s == 400, str(s))
    rl = json.loads(req(aop2, "/api/admin/roles")[2])["roles"]
    s, _, _ = kept_post(aop2, "/api/admin/roles", lambda now: json.dumps({"roles": {k: v for k, v in now.items() if k != "analyst"}}), {"Content-Type": "application/json", "X-CSRF-Token": at}, aop2)
    ok("a role in use cannot be removed", s == 400, str(s))
    s, _, _ = kept_post(aop2, "/api/admin/roles", lambda now: json.dumps({"roles": dict(now, auditor=["view", "audit"])}), {"Content-Type": "application/json", "X-CSRF-Token": at}, aop2)
    ok("admin adds a custom role (auditor: view + audit)", s == 200, str(s))
    _TAKEBACK["sent"] = s == 200                    # the service now holds the run's role change
    # taken back from the roles as they are now (a change someone else made meanwhile stays), its answer checked: a
    # failed take-back is a FAIL row, and forget() still puts the file back (it holds the run's own last save)
    s, _, _ = kept_post(aop2, "/api/admin/roles", lambda now: json.dumps({"roles": _roles_back(rl, now)}), {"Content-Type": "application/json", "X-CSRF-Token": at}, aop2)
    _TAKEBACK["ok"] = s == 200
    ok("...and takes the role back (the roles as they were)", s == 200, str(s))
    s, _, _ = req(aop2, "/api/admin/users/lg-selftest-new", json.dumps({"action": "revoke"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    _, (s2, _), _ = login("lg-selftest-new", npw, nsec)
    ok("revoked account cannot log in", s == 200 and s2 == 403, f"{s} {s2}")
    au = json.loads(req(aop2, "/api/admin/audit?limit=300&q=lg-selftest-new&selftests=1")[2])["rows"]
    evs = {r["event"] for r in au}
    ok("audit log has registration, approval, logins, role change, kick, revocation", {"registered", "user_approve", "login", "user_role", "kicked", "user_revoke"} <= evs, ", ".join(sorted(evs)))
    ok("audit entries carry address, location and browser", au and au[0]["ip"] == "127.0.0.1" and au[0]["location"] == "This computer" and au[0]["ua"])
    s, _, _ = req(aop2, "/api/admin/users/lg-selftest-new", json.dumps({"action": "delete"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("admin deletes the account", s == 200 and not users.get("lg-selftest-new"), str(s))

    # Add a person (invites.py, the user 2026-11-19): a one-time sign-up link; the person sets their own password and
    # authenticator, and the account is active at once with the link's role
    print("\nAdd a person: a one-time sign-up link")
    s, _, b_ = req(aop2, "/api/admin/invites", json.dumps({"role": "analyst", "name": "Self Test Invite"}),
                   {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    link_ = (json.loads(b_) if s == 200 else {}).get("link", "")
    tokv = urllib.parse.unquote(link_.split("invite=", 1)[1]) if "invite=" in link_ else ""
    ok("an administrator makes a sign-up link", s == 200 and bool(tokv), str(s))
    ireg, _ = client(key=open(os.path.join(ROOT, "data", "automation.key")).read().strip())
    s, _, pg_ = req(ireg, "/register?invite=" + urllib.parse.quote(tokv, safe=""))
    ok("the link opens the sign-up form, saying the person was invited", s == 200 and 'name="invite"' in pg_ and "invited you" in pg_, str(s))
    ipw = strong()
    iprof = dict(PROFILE, email=f"retest-inv-{secrets.token_hex(3)}@example.org")
    s, _, pg_ = req(ireg, "/register", dict(iprof, username="lg-selftest-inv", password=ipw, password2=ipw, invite=tokv))
    mi = _re.search(r"secret=([A-Z2-7]+)", pg_)
    isec = mi.group(1) if mi else ""
    s, _, done_ = req(ireg, "/register", {"step": "enrol", "code": totp_at(isec, int(time.time() // 30))})
    u_inv = users.get("lg-selftest-inv") or {}
    ok("the account is active at once, with the link's role, approved by the administrator who made it",
       u_inv.get("status") == "active" and u_inv.get("role") == "analyst" and u_inv.get("approved_by") == ADMIN,
       f"{u_inv.get('status')} {u_inv.get('role')} {u_inv.get('approved_by')}")
    plain2, _ = client()
    s, _, pg_ = req(plain2, "/register?invite=" + urllib.parse.quote(tokv, safe=""))
    ok("the link works once: opened again, it says it no longer works", s == 403 and "no longer works" in pg_, str(s))
    au = json.loads(req(aop2, "/api/admin/audit?limit=300&q=lg-selftest-inv&selftests=1")[2])["rows"]
    ok("the link's use is in the audit log, never the link", "invite_used" in {r["event"] for r in au}
       and tokv not in json.dumps(au), ", ".join(sorted({r["event"] for r in au})))
    req(aop2, "/api/admin/users/lg-selftest-inv", json.dumps({"action": "delete"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("the invited test account is removed again", not users.get("lg-selftest-inv"))

    print("\nAttempts left and forgotten password")
    def fresh_code(name, secret):
        step = int(time.time() // 30)
        while step <= LAST.get(name, -1):                    # rechecked: the clock can step back while we sleep
            time.sleep(30 - time.time() % 30 + 0.5); step = int(time.time() // 30)
        LAST[name] = step
        return totp_at(secret, step)
    fop, _ = client()
    s, _, b = req(fop, "/login", {"username": VIEWER, "password": "wrong-password-xyz"})
    # the status AND either wording (review 2026-11-13: without the brackets any page saying "attempt left" passed)
    ok("wrong password shows the attempts left", s == 401 and ("attempts left" in b or "attempt left" in b), str(s))
    s, _, b = req(fop, "/forgot", {"mode": "ask", "username": VIEWER}); s2, _, b2 = req(fop, "/forgot", {"mode": "ask", "username": "no-such-user-xyz"})
    ok("'ask an administrator': same answer for real and unknown names", s == s2 == 200 and "administrators have been notified" in b and "administrators have been notified" in b2)
    al = {u["name"]: u for u in json.loads(req(aop2, "/api/admin/users")[2])["users"]}
    ok("the request shows in Admin", bool(al.get(VIEWER, {}).get("reset_requested")))
    vsess, (s, _), _ = login(VIEWER, vpw, vsec)
    newpw = strong()
    s, _, b = req(fop, "/forgot", {"mode": "self", "username": VIEWER, "code": fresh_code(VIEWER, vsec), "recovery": "0000-0000-0000", "password": newpw, "password2": newpw})
    ok("reset with a wrong recovery code refused (attempts left shown)", s == 401 and "left" in b, str(s))
    s, h, _ = req(fop, "/forgot", {"mode": "self", "username": VIEWER, "code": fresh_code(VIEWER, vsec), "recovery": vcodes[1], "password": newpw, "password2": newpw})
    ok("reset with authenticator code + recovery code works", s == 302 and "notice=" in h.get("Location", ""), str(s))
    ok("…and ends the account's existing sessions", req(vsess, "/api/clock")[0] == 401)
    _, (s, _), _ = login(VIEWER, newpw, vsec); ok("the new password works", s == 302, str(s))
    s, _, _ = req(aop2, f"/api/admin/users/{VIEWER}", json.dumps({"action": "allow_reset"}), {"Content-Type": "application/json", "X-CSRF-Token": at}, "POST")
    ok("admin allows a reset for 24 hours", s == 200, str(s))
    newpw2 = strong()
    s, _, _ = req(fop, "/forgot", {"mode": "self", "username": VIEWER, "code": fresh_code(VIEWER, vsec), "password": newpw2, "password2": newpw2})
    ok("admin-allowed reset needs only the authenticator code", s == 302, str(s))
    s, _, b = req(fop, "/forgot", {"mode": "self", "username": "no-such-user-xyz", "code": "123456", "recovery": "", "password": newpw2, "password2": newpw2})
    ok("reset for an unknown name: the same generic answer", s == 401 and "not right" in b, str(s))

    print("\nHeaders (report #8) and scripts (report #9)")
    s, h, html = req(aop, "/")
    csp = h.get("Content-Security-Policy", "")
    ok("Content-Security-Policy with nonce, no unsafe-eval, frame-ancestors none", "nonce-" in csp and "unsafe-eval" not in csp and "frame-ancestors 'none'" in csp)
    ok("X-Frame-Options DENY, nosniff, Referrer-Policy", h.get("X-Frame-Options") == "DENY" and h.get("X-Content-Type-Options") == "nosniff" and h.get("Referrer-Policy"))
    _, hm, _ = req(aop, "/management")
    ok("the Executive portal is never framed", "frame-ancestors 'none'" in hm.get("Content-Security-Policy", "") and hm.get("X-Frame-Options") == "DENY")
    _, he, _ = req(aop, "/management?embed=1")
    ok("…its embedded copy (the review page) only by this same site", "frame-ancestors 'self'" in he.get("Content-Security-Policy", "")
       and "frame-ancestors 'none'" not in he.get("Content-Security-Policy", "") and he.get("X-Frame-Options") == "SAMEORIGIN")
    ok("API responses not cached (Cache-Control: no-store)", "no-store" in req(aop, "/api/clock")[1].get("Cache-Control", ""))
    # "/" is the Overview for every role, with no map and no CDN script under it (overview.py:34); the CDN scripts are on
    # the map page, /network-communications (index.html). Each page is checked for what it carries (2026-12-10, stage 10)
    ok("the Overview carries no inline script without the nonce", s == 200 and "<title>" in html and "<script>" not in html,
       f"{s} {re.sub(chr(92) + 's+', ' ', html[:200])}")
    ms, mh, mhtml = req(aop, "/network-communications")
    ok("the map page answers", ms == 200 and "<title>" in mhtml, str(ms))
    ok("CDN scripts carry integrity hashes", mhtml.count('integrity="sha384-') >= 3, str(mhtml.count('integrity="sha384-')))
    ok("inline scripts carry the nonce", "<script>" not in mhtml and 'nonce="' in mhtml)

    # the probes of the 2026-11-17 security tests (Nuclei, ZAP signed out and in, an AI pentest with the claude-red
    # skills), kept so every release meets them again (the user, 2026-11-17)
    print("\nProbes from the 2026-11-17 security tests")
    # a new installation has no administrator yet: its sign-in page then offers only "Let's get started", and the set-up
    # form (with the one-time setup code) is on /register alone (anti-fingerprinting C, 2026-12-08; _login_card.html)
    first_run = 'name="setup_code"' in req(anon, "/register")[2]
    for trick in ("/\t/evil.example", "/\n/evil.example", "/\\evil.example", "/\\/evil.example", " //evil.example",
                  "https://evil.example", "javascript:alert(1)", "\\\\evil.example"):
        _, _, lp_ = req(anon, "/login?next=" + urllib.parse.quote(trick, safe=""))
        nv = re.search(r'name="next" value="([^"]*)"', lp_)
        if not nv and first_run:
            # no administrator yet (a new installation): the page offers the first administrator's set-up, not a sign-in
            # form. What is checked there, never skipped (2026-11-26): the foreign target is nowhere on the page, in no
            # spelling (raw, quoted, HTML-escaped), so nothing on it can send anyone there
            forms = {trick, urllib.parse.quote(trick, safe=""), html_mod.escape(trick), "evil.example"}
            leak = sorted(f for f in forms if f.strip() and f.strip() in lp_)
            ok(f"first run: the set-up page carries no foreign next= ({trick!r})", not leak, ", ".join(leak))
            continue
        ok(f"sign-in keeps no foreign next= ({trick!r})", bool(nv) and not re.match(r"^\s*(/[\\/\t\r\n]|[\\/]{2}|\w+:)", nv.group(1) if nv else "x"),
           nv.group(1) if nv else "no next field")
    s, _, _ = req(anon, "/login", {"username": "x", "password": "y"}, {"Origin": "https://evil.example"})
    ok("sign-in posted from another site -> 403", s == 403, str(s))
    s, _, _ = req(anon, "/logout", b"", {"Origin": "https://evil.example"}, "POST")
    ok("sign-out posted from another site -> 403", s == 403, str(s))
    for path in ('/login?form="><script>alert(1)</script>', "/login?form=%22%20onmouseover%3D%22alert(1)",
                 "/forgot?mode=%22%3E%3Cscript%3Ealert(1)%3C/script%3E"):
        _, _, page__ = req(anon, path)
        ok(f"no reflection of {path.split('?')[1][:24]}…", "<script>alert(1)" not in page__ and 'onmouseover="alert' not in page__)
    RES, EXT = "lg-selftest-res", "lg-selftest-ext"
    rpw, rsec, _ = make_user(RES, "researcher")
    epw, esec, _ = make_user(EXT, "external")
    rop, (s, _), _ = login(RES, rpw, rsec)
    must("researcher logged in", s)
    for p in ("/api/events", "/api/svc/events?latest=1&limit=1", "/api/intelligence", "/api/svc/hosts.csv", "/api/geo",
              "/api/svc/drill?metric=hosts", "/api/insight"):
        # a refusal is the role check's 403 only: a 404 or 405 means the route was missed (review 2026-12-15, B11-1)
        s, _, _ = req(rop, p); ok(f"researcher: host-level {p.split('?')[0]} refused", s == 403, str(s))
    s, _, _ = req(rop, "/api/combos/search", json.dumps({"q": "x"}), {"Content-Type": "application/json", "X-CSRF-Token": csrf(rop)}, "POST")
    ok("researcher: host-level /api/combos/search (POST, its method) refused", s == 403, str(s))
    try:
        names = list(json.load(open(os.path.join(ROOT, "reference", "service_reports.json"))).get("reports") or {})
    except (OSError, ValueError):
        names = []
    probed = False
    for nm in ["scan_http", "scan_ssl", "scan_ftp", "device_id"] + names:
        s, _, b_ = req(rop, f"/api/kb/service/intel?name={urllib.parse.quote(nm)}&min_hosts=1&min=1&show_hidden=1&all=1&name=x")
        if s == 200:
            d_ = json.loads(b_)
            ok(f"researcher: the 5-host value threshold cannot be lowered through the address ({nm})", d_.get("min_hosts") == 5, str(d_.get("min_hosts")))
            probed = True
            break
    if not probed:
        skip("researcher: the 5-host value threshold cannot be lowered through the address", "no services report loaded yet")
    eop, (s, _), _ = login(EXT, epw, esec)
    must("external logged in", s)
    for p in ("/api/intelligence/export.csv", "/api/svc/report.pdf", "/api/insight/report.pdf", "/api/networks", "/api/combo-codes/LG-C-00000000"):
        s, _, _ = req(eop, p); ok(f"external: {p.split('?')[0]} refused", s == 403, str(s))
    evx = json.loads(req(eop, "/api/events?mask=0&raw=1&unmask=1&reveal=1&unmasked=1&unmasked=1&demo=0")[2] or "{}").get("events") or []
    svx, at = shown_events(eop, "/api/svc/events?latest=1&limit=20&demo=0&unmask=1&mask=0", tries=2)
    if evx or svx:
        ok("external: unmasking through the address changes nothing (map and services)",
           all(masked(e.get("src_ip")) or not e.get("src_ip") for e in evx) and all(masked(e.get("ip")) for e in svx))
        ok("external: record ids are masked ids, never the database record", all(str(e.get("id", "")).startswith("ev-") for e in evx + svx),
           str([e.get("id") for e in (evx + svx)[:2]]))
        ok("external: a report file name is its date and type only",
           all(re.fullmatch(r"(\d{4}-\d{2}-\d{2}-[^-]+)?", str(e.get("filename") or "")) for e in evx), str([e.get("filename") for e in evx[:2]]))
        if svx:
            s, _, _ = req(eop, f"/api/svc/detail?id={urllib.parse.quote(svx[0]['id'])}{at}")
            ok("external: a record's details open with its masked id", s == 200, str(s))
    else:
        skip("external: unmasking through the address changes nothing", NO_RECORDS, needs_reports=True)
    aop3, (s, _), _ = login(ADMIN, apw, asec)
    must("admin logged in (logo checks)", s)
    t3 = csrf(aop3)
    svg = "data:image/png;base64," + __import__("base64").b64encode(b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>").decode()
    for what, logo in (("an SVG", "data:image/svg+xml;base64,PHN2Zy8+"), ("an SVG labelled as a PNG", svg)):
        s, _, _ = req(aop3, "/api/organisation", json.dumps({"name": "Retest", "logo": logo}),
                      {"Content-Type": "application/json", "X-CSRF-Token": t3}, "POST")
        ok(f"organisation logo: {what} refused (nothing saved)", s == 400, str(s))

    print("\nNetwork access (report #1)")
    import socket
    lan = [a for a in socket.gethostbyname_ex(socket.gethostname())[2] if not a.startswith("127.")] or []
    try:
        import subprocess
        lan = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()[:1] or lan
    except Exception:
        pass
    if lan:
        # the sign-in page, not /healthz: /healthz answers this computer only (neutral.py, 2026-11-19)
        near, _ = client(own=lan[:1])              # through a proxy it would not be this network's answer
        s, _, _ = req(near, "/login", base=f"{'https' if TLS else 'http'}://{lan[0]}:{PORT}")
        from dotenv import dotenv_values
        sys.path.insert(0, ROOT)
        os.environ.update({k: v or "" for k, v in dotenv_values(os.path.join(ROOT, ".env")).items() if k in ("ACCESS_MODE", "VIEWER_NETWORKS")})
        import security as _sec
        mode = _sec.access_mode()
        if mode == "local":
            ok(f"ACCESS_MODE=local: the network address {lan[0]} is refused", s in (403, -1),
               "403" if s == 403 else "not even listening on the network" if s == -1 else str(s))
        elif s == -1:
            # nothing answers there: the service listens on this computer only (its bind address, set at installation),
            # so the network reaches no page at all; said, not counted (2026-11-24: a test system switched to public)
            print(f"  info ACCESS_MODE={mode}, but Looking Glass does not listen on the network address {lan[0]} "
                  "(its service is bound to this computer): nothing to check there")
        else:
            ok(f"ACCESS_MODE={mode}: the network address {lan[0]} reaches the public pages only", s == 200 and req(near, "/api/clock", base=f"{'https' if TLS else 'http'}://{lan[0]}:{PORT}")[0] in (401, 403), str(s))
except Stop as why:
    fails += 1
    print(f"\nSTOPPED: {why}")
finally:
    for _sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(_sig, signal.SIG_IGN)         # the clean-up itself is never cut short
    # the sessions of every lg-selftest-* account, the accounts, their passkeys, then the records: each step runs whatever
    # the one before did
    _done, _ended = _step("the temporary accounts' sessions (Admin, signed in now)", end_selftest_sessions)
    if _done:
        print(f"\ntemporary accounts' sessions ended: {_ended}")
    _done, _gone = _step("the temporary accounts in data/users.json", remove_selftest_accounts)
    _names = set(_gone or ()) | {ADMIN, VIEWER, "lg-selftest-new", "lg-selftest-res", "lg-selftest-ext", "lg-selftest-inv"}
    _, _pks_gone = _step("the temporary accounts' passkeys in data/passkeys.json", lambda: _forget_passkeys(_names))
    if PUBLIC:
        print(f"temporary passkeys removed: {bool(_pks_gone)}")
    print(f"\ntemporary accounts removed: {_done and not any(n.startswith(SELFTEST_PREFIX) for n in users.all())}")
    # this run's invite, welcome and tour records; settings and roles
    _done, _f = _step("this run's records in data/ (invites.json, greetings.json, tour_seen.json, settings.json, roles.json, "
                      "constituency_blocks.json)", lambda: _RUN.forget())
    if _done:
        LEFT.extend(_f["left"])
        print(f"this run's records removed: sign-up links {_f['invites.json']}, welcome records {_f['greetings.json']}, "
              f"tour records {_f['tour_seen.json']}; settings.json, roles.json and constituency_blocks.json as before: "
              f"{_f['settings and roles as before']}")
        if _f["changed by someone else during the run, left as it is"]:
            print("  saved by someone else during the run, left as it is (not put back): "
                  + ", ".join(_f["changed by someone else during the run, left as it is"]))
        if _TAKEBACK["sent"] and not _TAKEBACK["ok"]:   # the file is put back on disk, the service's memory is not
            print("  NOTE: the take-back of the run's auditor role failed: data/roles.json is put back on disk, but the "
                  "running service still holds the run's roles until it is restarted")
    if LEFT:
        fails += 1
        print("NOT CLEANED UP, may still be there: " + "; ".join(LEFT) + ". The rest of the clean-up was done.")
_code, _line = verdict(fails, SKIPS)
print("\n" + _line)
_waits = only_waiting(fails, SKIPS, WAITING, no_reports)
if _waits:
    print(_waits)
sys.exit(_code)
