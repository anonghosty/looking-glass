# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Device Bound Session Credentials (DBSC): a session tied to a key the browser keeps in the computer's security chip.

The owner, 2026-11-30: "kindly do it it looks promising". W3C webappsec-dbsc, Editor's Draft of 9 Nov 2026 (an early
draft). Everything a session already has stays as it is (auth.py: server side, hashed token, HttpOnly, Secure,
SameSite=Strict, CSRF, timeouts, rotation, the address and browser binding). This module ADDS, per session and only
when the browser proves it holds a key:

1. After a sign-in over HTTPS (or on this computer's own address), the response offers a device-bound session:
   Secure-Session-Registration: (ES256 RS256);path="/api/dbsc/start";challenge="..."  Browsers without DBSC ignore it.
2. POST /api/dbsc/start: the browser's proof (a JWT signed with its new key, carrying the challenge). The public key is
   stored with the session; the answer sets the bound cookie and says which cookie the browser keeps fresh.
3. The bound cookie (lg_bound, 10 minutes): an HMAC over the session, the address it was issued to and its expiry.
   A device-bound session needs it on every request (the gate below), from that address. What the browser had sent before
   the answer of 2 reached it carries none yet: for ARRIVING seconds such a request is served, from the session's address.
   The browser asks for a new one only when it holds none. One that is no longer good (made for the address before a move)
   is therefore taken away, and the request sent once more: before that the browser proves its key at 4.
4. POST /api/dbsc/refresh: 403 with a fresh challenge, then the browser's proof signed with the SAME key: a new bound
   cookie for the address the request comes from. A move to another address (Wi-Fi to mobile data) is allowed only
   with that proof, and written to the audit log. auth.py no longer compares the address for a session that holds a
   key: the bound cookie does it, and only the device can renew it.

No e-mail, no certificates: one key pair per session, made by the browser, thrown away with the session.
"""
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import threading
import time
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from flask import g, jsonify, make_response, redirect, render_template, request

import switches

START = "/api/dbsc/start"
REFRESH = "/api/dbsc/refresh"
PATHS = (START, REFRESH)
CHALLENGE_SECONDS = 300            # a challenge is good for 5 minutes, once
ALGS = ("ES256", "RS256")          # the draft's "none" (no key) is never accepted: it would bind nothing
RSA_MIN_BITS = 2048
MAX_PROOF = 8192                   # bytes of a proof JWT; a P-256 proof is about 600, RSA-4096 about 1,500
ARRIVING = 30                      # seconds after the key is stored: a request without the bound cookie may have been on its way
AUDIT_EVERY = 60                   # seconds between two audit entries of the same refusal for the same session


def _now():
    return time.time()


def settings(env=None):
    """DBSC (on|off, default on), DBSC_REQUIRE_ROLES (comma list, default none), DBSC_BOUND_MINUTES (5 to 30, 10)."""
    env = os.environ if env is None else env
    on = switches.on("DBSC", env)
    roles = {r.strip() for r in (env.get("DBSC_REQUIRE_ROLES") or "").split(",") if r.strip()}
    try:
        minutes = int((env.get("DBSC_BOUND_MINUTES") or "10").strip())
    except ValueError:
        minutes = 10
    return {"on": on, "require_roles": roles, "bound_seconds": 60 * min(30, max(5, minutes))}


# ---------------- the proof: a JWT (RFC 7515 compact form) signed with the browser's key

def _b64d(s):
    if not isinstance(s, str) or not s or len(s) > MAX_PROOF:
        raise ValueError("not base64url")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError) as e:
        raise ValueError("not base64url") from e


def _uint(b64):
    return int.from_bytes(_b64d(b64), "big")


def public_key(jwk):
    """(key, alg it may sign with, the jwk kept: only the public members). ValueError when it is not one we accept."""
    if not isinstance(jwk, dict):
        raise ValueError("no public key")
    kty = jwk.get("kty")
    if kty == "EC":
        if jwk.get("crv") != "P-256":
            raise ValueError("only P-256 elliptic-curve keys")
        x, y = _b64d(jwk.get("x")), _b64d(jwk.get("y"))
        if len(x) != 32 or len(y) != 32:
            raise ValueError("a P-256 point has 32-byte coordinates")
        try:
            key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        except ValueError as e:
            raise ValueError("not a point on P-256") from e
        return key, "ES256", {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}
    if kty == "RSA":
        n, e = _uint(jwk.get("n")), _uint(jwk.get("e"))
        if n.bit_length() < RSA_MIN_BITS:
            raise ValueError(f"RSA keys of at least {RSA_MIN_BITS} bits")
        if e < 3 or e % 2 == 0:
            raise ValueError("not a usable RSA exponent")
        return rsa.RSAPublicNumbers(e, n).public_key(), "RS256", {"kty": "RSA", "n": jwk["n"], "e": jwk["e"]}
    raise ValueError("only EC (P-256) or RSA keys")


def verify(token, challenge, stored_jwk=None):
    """Check a DBSC proof. Registration (stored_jwk None): the key comes with the proof (the JWT header's "jwk", or, as
    the draft's own example has it, the payload's). Refresh: the session's stored key, and a key sent along must be the
    same one. Returns the public jwk; raises ValueError with the reason in words."""
    if not isinstance(token, str) or len(token) > MAX_PROOF or token.count(".") != 2:
        raise ValueError("not a signed proof")
    h64, p64, s64 = token.split(".")
    try:
        header, payload = json.loads(_b64d(h64)), json.loads(_b64d(p64))
    except (ValueError, UnicodeDecodeError) as e:
        raise ValueError("the proof is not readable") from e
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("the proof is not readable")
    if header.get("typ") != "dbsc+jwt":
        raise ValueError("not a DBSC proof (typ)")
    alg = header.get("alg")
    if alg not in ALGS:
        raise ValueError(f"signature type {str(alg)[:12]!r} not accepted")
    sent = header.get("jwk") if header.get("jwk") is not None else payload.get("jwk")
    if stored_jwk is None:
        key, key_alg, jwk = public_key(sent)
    else:
        key, key_alg, jwk = public_key(stored_jwk)
        if sent is not None and public_key(sent)[2] != jwk:
            raise ValueError("signed with another key")
    if key_alg != alg:
        raise ValueError("the signature type does not match the key")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not challenge or not hmac.compare_digest(jti.encode(), str(challenge).encode()):
        raise ValueError("not the challenge this server gave")
    sig, data = _b64d(s64), f"{h64}.{p64}".encode()
    try:
        if alg == "ES256":
            if len(sig) != 64:
                raise ValueError("an ES256 signature has 64 bytes")
            key.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                       data, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as e:
        raise ValueError("the signature does not match") from e
    return jwk


def sf_string(v):
    """A Structured Field string ("abc", RFC 9651) or, as the explainer writes it, the bare value."""
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        out, i = [], 1
        while i < len(v) - 1:
            c = v[i]
            if c == "\\" and i + 1 < len(v) - 1:
                i += 1
                c = v[i]
            out.append(c)
            i += 1
        return "".join(out)
    return v


# ---------------- the bound cookie

def bound_name(secure):
    return "__Host-lg_bound" if secure else "lg_bound"


def bound_attrs(secure):
    """Exactly the attributes the cookie is set with: the session config repeats them and the browser compares."""
    return "Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if secure else "")


def _norm_ip(ip):
    try:
        a = ipaddress.ip_address(ip or "")
        return str(getattr(a, "ipv4_mapped", None) or a)
    except ValueError:
        return str(ip or "")


def bound_value(secret, key, ip, exp):
    mac = hmac.new(bytes.fromhex(secret), f"{key}|{_norm_ip(ip)}|{int(exp)}".encode(), hashlib.sha256).hexdigest()
    return f"{int(exp)}.{mac}"


def bound_ok(secret, key, ip, value, now=None):
    """The bound cookie is this session's, for this address, and not expired."""
    try:
        exp_s, mac = (value or "").split(".", 1)
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < (now if now is not None else _now()):
        return False
    return hmac.compare_digest(bound_value(secret, key, ip, exp), f"{exp}.{mac}")


def _local_host(host):
    """The request is for this computer (DBSC needs HTTPS, or localhost for testing, as the draft says)."""
    h = (host or "").rsplit(":", 1)[0] if not (host or "").startswith("[") else (host or "").split("]")[0][1:]
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def install(app, ctx):
    """ctx: sessions (auth.Sessions), audit (auth's log), role_of(user) -> role name, settings (optional dict)."""
    sessions, audit = ctx["sessions"], ctx["audit"]
    conf = ctx.get("settings") or settings()
    last_audit, last_lock = {}, threading.Lock()
    if not conf["on"]:
        # DBSC=off: the sessions kept from before are ordinary sessions again, so auth.py's address rule applies to
        # them (it is skipped only for a session that holds a key)
        with sessions.lock:
            held = [s for s in sessions.s.values() if isinstance(s, dict) and (s.get("dbsc") or s.get("dbsc_offer"))]
            for s in held:
                s.pop("dbsc", None)
                s.pop("dbsc_offer", None)
            if held:
                sessions._persist(force=True)

    def note(event, user, key, detail, kind=""):
        """One audit entry a minute per session, event and kind of refusal: a thief's loop of the same request cannot
        flood the log, and a different refusal in the same minute is still written down."""
        with last_lock:
            k = (event, key, kind)
            if _now() - last_audit.get(k, 0) < AUDIT_EVERY:
                return
            last_audit[k] = _now()
            for old in [x for x, t in last_audit.items() if _now() - t > 3600]:
                last_audit.pop(old, None)
        audit.add(event, user=user, detail=detail[:300])

    def usable():
        return conf["on"] and (request.is_secure or _local_host(request.host))

    def session_cookie():
        return "__Host-lg_session" if request.is_secure else "lg_session"

    def config(sid):
        return {"session_identifier": sid, "refresh_url": REFRESH,
                "scope": {"include_site": False},
                "credentials": [{"type": "cookie", "name": bound_name(request.is_secure),
                                 "attributes": bound_attrs(request.is_secure)}]}

    def set_bound(resp, key, d, ip):
        exp = int(_now()) + conf["bound_seconds"]
        resp.set_cookie(bound_name(request.is_secure), bound_value(d["bk"], key, ip, exp), max_age=conf["bound_seconds"],
                        path="/", httponly=True, samesite="Strict", secure=request.is_secure)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def new_challenge(key):
        c = secrets.token_urlsafe(24)
        with sessions.lock:
            s = sessions.s.get(key)
            if s is not None and s.get("dbsc"):
                s["dbsc"]["challenge"] = [c, _now()]
                sessions._persist(force=True)
        return c

    def challenge_reply(key, sid):
        resp = make_response(jsonify(error="sign the challenge with this session's key"), 403)
        resp.headers["Secure-Session-Challenge"] = f'"{new_challenge(key)}";id="{sid}"'
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---- 1. the offer, on the response that hands out a new session cookie (sign-in, by password or passkey)
    @app.after_request
    def _offer(resp):
        if not usable() or resp.status_code >= 400:
            return resp
        name = session_cookie() + "="
        token = next((c.split(";", 1)[0][len(name):] for c in resp.headers.getlist("Set-Cookie") if c.startswith(name)), "")
        if not token:
            return resp
        key = hashlib.sha256(token.encode()).hexdigest()
        c = secrets.token_urlsafe(24)
        with sessions.lock:
            s = sessions.s.get(key)
            if s is None or s.get("dbsc"):           # a renewed id of a session that is already bound: nothing to offer
                return resp
            s["dbsc_offer"] = [c, _now()]
            sessions._persist(force=True)
        resp.headers["Secure-Session-Registration"] = f'(ES256 RS256);path="{START}";challenge="{c}"'
        return resp

    # ---- 2. the browser's key
    @app.post(START)
    def dbsc_start():
        u = getattr(g, "user", None)
        if not u or u.get("automation") or not usable():
            return jsonify(error="sign in first"), 401
        key = u["key"]
        with sessions.lock:
            s = sessions.s.get(key)
            offer = (s or {}).pop("dbsc_offer", None)
            if s is not None:
                sessions._persist(force=True)
        if not s or s.get("dbsc"):
            return jsonify(error="this session is not waiting for a key"), 400
        if not offer or _now() - offer[1] > CHALLENGE_SECONDS:
            note("dbsc_refused", u["user"], key, "registration: the challenge was missing or older than 5 minutes", "stale")
            return jsonify(error="the offer has expired"), 400
        try:
            jwk = verify(sf_string(request.headers.get("Secure-Session-Response")), offer[0])
        except ValueError as e:
            note("dbsc_refused", u["user"], key, f"registration: {e}", str(e))
            # the reason is in the audit log only: a forger learns nothing about which check failed (CodeQL, 2026-11-30)
            return jsonify(error="the device's proof was refused"), 400
        d = {"jwk": jwk, "sid": secrets.token_urlsafe(16), "bk": secrets.token_hex(32), "at": _now(), "challenge": None}
        with sessions.lock:
            s = sessions.s.get(key)
            if s is None:
                return jsonify(error="the session ended"), 400
            s["dbsc"] = d
            sessions._persist(force=True)
        audit.add("dbsc_registered", user=u["user"], detail=f"{'ES256' if jwk['kty'] == 'EC' else 'RS256'} key; this "
                  f"session now needs the device's key to stay open")
        return set_bound(make_response(jsonify(config(d["sid"]))), key, d, request.remote_addr or "")

    # ---- 4. keeping the bound cookie fresh, and an address change, only with the device's key
    @app.post(REFRESH)
    def dbsc_refresh():
        u = getattr(g, "user", None)
        d = (u or {}).get("dbsc")
        if not u or not d or not d.get("jwk"):
            resp = make_response(jsonify({"continue": False}))       # signed out or never bound: the browser lets go
            resp.headers["Cache-Control"] = "no-store"
            return resp
        key, ip = u["key"], request.remote_addr or ""
        if not hmac.compare_digest(sf_string(request.headers.get("Sec-Secure-Session-Id")).encode(), d["sid"].encode()):
            resp = make_response(jsonify({"continue": False}))       # another (older) bound session of this browser
            resp.headers["Cache-Control"] = "no-store"
            return resp
        proof = request.headers.get("Secure-Session-Response")
        if not proof:
            return challenge_reply(key, d["sid"])
        with sessions.lock:
            s = sessions.s.get(key) or {}
            ch = (s.get("dbsc") or {}).get("challenge")
            if ch:
                s["dbsc"]["challenge"] = None                         # once only, whatever the result
                sessions._persist(force=True)
        try:
            if not ch or _now() - ch[1] > CHALLENGE_SECONDS:
                raise ValueError("the challenge was missing or older than 5 minutes")
            verify(sf_string(proof), ch[0], stored_jwk=d["jwk"])
        except ValueError as e:
            note("dbsc_refused", u["user"], key, f"refresh from {ip}: {e}", f"{ip}|{e}")
            return challenge_reply(key, d["sid"])
        moved = _norm_ip(u.get("ip")) != _norm_ip(ip)
        if moved:
            with sessions.lock:
                s = sessions.s.get(key)
                if s is not None:
                    s["ip"] = ip
                    sessions._persist(force=True)
            audit.add("dbsc_address_moved", user=u["user"], detail=f"from {u.get('ip')} to {ip}, proven with the device's key")
        return set_bound(make_response(jsonify(config(d["sid"]))), key, d, ip)

    def unbind(u):
        """DBSC switched off while this session holds a key: it becomes an ordinary session, and auth.py's rule for
        those applies here, now: used from another address, it ends."""
        ip = request.remote_addr or ""
        with sessions.lock:
            s = sessions.s.get(u["key"])
            if s is not None:
                s.pop("dbsc", None)
                s.pop("dbsc_offer", None)
                sessions._persist(force=True)
        u["dbsc"] = None
        if u.get("ip") == ip:
            return None
        sessions.end(key=u["key"])
        audit.add("session_misuse", user=u["user"], detail=f"used from another address (session of {u.get('ip')})")
        g.user = None
        return refuse("This session has ended. Sign in again.")

    # ---- 3. the gate: after auth.py's own (registered later, so it runs after it). A session is device-bound exactly
    # when it holds a key (the same test as auth.py's address rule): then the bound cookie, for this address, is needed
    @app.before_request
    def _bound_gate():
        u = getattr(g, "user", None)
        if not u or u.get("automation"):
            return None
        d = u.get("dbsc") or {}
        if d.get("jwk") and not conf["on"]:
            ended = unbind(u)
            if ended is not None:
                return ended
            d = {}
        if request.path in PATHS or request.path == "/logout":
            return None
        if not d.get("jwk"):
            role = ctx["role_of"](u) if ctx.get("role_of") else u.get("role")
            if conf["on"] and role in conf["require_roles"] and _now() - u.get("created", 0) > 60:
                note("dbsc_bound_missing", u["user"], u["key"], f"role {role} needs a device-bound session; this browser did not make one")
                return refuse("This account may only be used from a browser that keeps its session on this device (a "
                              "device-bound session). Sign in with Chrome on a computer with a security chip, or ask an "
                              "administrator.")
            return None
        ip = request.remote_addr or ""
        held = request.cookies.get(bound_name(request.is_secure))
        # a key without its cookie secret cannot be confirmed: refused (an empty secret would be no secret)
        if d.get("bk") and bound_ok(d["bk"], u["key"], ip, held):
            return None
        if not held and 0 <= _now() - d.get("at", 0) < ARRIVING and _norm_ip(u.get("ip")) == _norm_ip(ip):
            return None
        note("dbsc_bound_missing", u["user"], u["key"], f"request from {ip} without this device's fresh proof ({request.path[:80]})", ip)
        path = request.environ["PATH_INFO"].encode("latin-1")
        if held and not path.startswith(b"//"):              # "//name" would be read as another site
            return once_more(path)
        return refuse("This session is tied to the device it was opened on, and that device did not confirm this "
                      "request. If this is your computer, reload the page; otherwise sign in again.")

    def once_more(path):
        """The same request again, without the bound cookie that is not good here. Only with one: never twice in a row. path: as it
        came, in bytes; every one but letters, digits, "-._~" and "/" goes back as %XX: a tab or a backslash could name another site.
        It begins with our own single "/", so it stays on this site whatever the path."""
        query = quote(request.query_string, safe="%&=+/:;,?@!$'()*")
        resp = redirect("/" + quote(path.lstrip(b"/"), safe="/") + ("?" + query if query else ""), 307)
        resp.delete_cookie(bound_name(request.is_secure), path="/", httponly=True, samesite="Strict", secure=request.is_secure)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def refuse(why):
        if request.path.startswith("/api/"):
            return jsonify(error=why), 401
        try:
            return render_template("denied.html", message=why), 401
        except Exception:  # noqa: BLE001  (a page we cannot draw is still a refusal)
            return why, 401

    return {"settings": conf, "verify": verify, "bound_ok": bound_ok, "bound_value": bound_value}
