# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A fresh check before high-value actions (the user, 2026-11-24), against malware riding a signed-in browser.

Malware on a staff member's computer can use their open session from the same address and browser. Before a
high-value action Looking Glass therefore asks for something malware does not have:
- with passkeys in force (Settings' sign-in check, signin_check.py; by default on ACCESS_MODE=public): a passkey
  (passkeys.py), which a look-alike site cannot relay either;
- otherwise (by default internal installations): a fresh authenticator code (a passkey too, where the person added one).
A confirmation covers 10 minutes of high-value actions, except the most dangerous ones, which ask every time: changes
to accounts, roles and sign-up links, and turning on or changing a connector target. The list is RULES below, one
place, checked before every request on the server: no page can forget it. Every confirmation, failure and refusal is
in the audit log; wrong codes count towards the sign-in lock like a wrong sign-in.
A sign-in lock stops the check too, with one exception: lifting a sign-in lock (UNLOCK) is confirmed at its own two
routes (UNLOCK_CONFIRM), which an ADDRESS lock does not stop, or it would keep an administrator there from lifting it. The
account's own lock and its code lock stop them as anywhere, and a success is good for that one asked request only.

A high-value request the page itself says a script's click started (X-LG-Scripted, static/js/hand-click.js) is refused
before anything is asked or used up. That is a hint only: the word can refuse a request, never let one through.

Also here: the passkey pages and their API (/account, /api/passkeys), the administrators' passkey reset, and the
sign-in rule on public installations that a person registers MIN_PUBLIC passkeys before anything else.
"""
import hashlib
import os
import re
import secrets
import threading
import time

from flask import g, jsonify, redirect, render_template, request

import address_jail
import first_administrator
import lockouts
import passkeys
import reqjson
import signin_check
import system_alerts
from user_words import words

WINDOW = 600                     # seconds one confirmation covers (the user, P5a)
GRANT_SECONDS = 120              # an every-time confirmation: used once, within this time, for that request only
ASK_SECONDS = 600                # how long an asked every-time request waits for its check
ASK_MAX = 5000                   # asked requests kept at most (the oldest go first)
SCRIPTED_LOG_SECONDS = 60        # refused scripted clicks: one audit entry per person in this time
# the changes that name an account in their body, never in the web address: how the audit log names them (its older
# entries read the same), and the word for a name that is no account's (no account can have it: auth.NAME_RE)
ACCOUNT_TARGETS = {"/api/admin/users/change": "/api/admin/users/{}",
                   "/api/admin/users/passkeys/reset": "/api/admin/users/{}/passkeys/reset"}
NO_ACCOUNT = "(no such account)"
# (methods, path pattern, extra test or None, kind, every time). The kinds' plain words are in WORDS.
RULES = [
    ({"GET"}, r"/api/svc/hosts\.csv", None, "export", False),
    # all=1 is read only by GET routes (the complete-list downloads); a POST is never a list, so never this rule
    ({"GET"}, r"/api/.*", lambda: request.args.get("all") == "1", "export", False),
    ({"GET"}, r"/api/combos/search/[^/]+/download", None, "export", False),
    ({"GET", "POST"}, r"/api/intelligence/export\.csv", None, "export", False),
    ({"GET"}, r"/api/advisory/[^/]+/export", None, "export", False),
    ({"GET", "POST"}, r"/api/intelligence(/report|/export\.csv)?", lambda: _arg("reveal") == "1", "reveal", False),
    ({"POST"}, r"/api/audit/trace", None, "trace", False),
    ({"POST"}, r"/api/admin/users/(change|passkeys/reset)", None, "accounts", True),
    ({"POST"}, r"/api/admin/roles", None, "accounts", True),
    ({"POST"}, r"/api/admin/invites(/[^/]+/revoke)?", None, "accounts", True),
    # ending one session (Admin, Sessions) and lifting a sign-in lock: account changes, every time like a kick
    ({"POST"}, r"/api/admin/sessions/[^/]+/end", None, "accounts", True),
    ({"POST"}, r"/api/admin/lockouts/unlock", None, "accounts", True),
    # the names an attack tried (tried_names.py): whoever got in must not erase them with the open session
    ({"POST"}, r"/api/admin/tried-names/remove", None, "names", True),
    ({"POST"}, r"/api/admin/decoys/(add|remove)", None, "decoys", True),
    ({"POST"}, r"/api/settings", None, "settings", False),
    ({"POST"}, r"/api/settings/region-matches", None, "settings", False),
    ({"POST"}, r"/api/settings/asn-ranges", None, "settings", False),
    ({"POST"}, r"/api/admin/config", None, "settings", False),
    ({"POST"}, r"/api/admin/visitors/(unlock|exceptions)", None, "settings", False),      # visitor_memory.py
    ({"POST"}, r"/api/admin/audit/known", None, "auditknown", True),                 # audit_known.py
    ({"POST"}, r"/api/admin/activity/protection", None, "settings", False),            # activity_switches.py
    ({"POST"}, r"/api/admin/activity/outside/switch", None, "settings", False),        # outside_sources.py
    ({"POST"}, r"/api/admin/location-data", None, "settings", False),            # location_data.py
    ({"POST"}, r"/api/(admin/activity/report|activity/report/(decide|release|summary|make|file|sent))", None, "report", False),      # visitor_reports.py
    # restarting the service (Configuration): it makes saved values apply, so it is a settings change like saving them
    ({"POST"}, r"/api/admin/config/restart", None, "settings", False),
    # the whole-codebase audit (2026-11-27, the user: "add to all"): the pipeline's API key, settings and held release,
    # the organisation printed on advisories, the password policy, and a decided
    # review's ZIP of unmasked addresses (its in-browser PDF preview opens in the browser's viewer and stays a view)
    ({"POST"}, r"/api/pipeline/(settings|release)", None, "settings", False),
    # the user, 2026-12-25: a new API key, the password policy and the quarterly purge's switch ask every time
    ({"POST"}, r"/api/pipeline/apikey", None, "apikey", True),
    # the mail server's expired certificate accepted for now: every time, so it covers that one certificate only
    ({"POST"}, r"/api/pipeline/mail-certificate", None, "mailcert", True),
    ({"POST"}, r"/api/organisation", None, "settings", False),
    ({"POST"}, r"/api/password-policy", None, "policy", True),
    ({"POST"}, r"/api/password-policy/force", None, "accounts", True),
    ({"GET"}, r"/review/[^/]+/report", lambda: request.args.get("as") != "pdf", "export", False),
    ({"POST"}, r"/api/admin/quarterly/purge", None, "purge", True),
    ({"POST"}, r"/api/advisory/[^/]+/(generate|send)", None, "advisory", False),
    # every change to a target (save, on, off, scope, TLP, key, delete); testing changes nothing and needs no check
    ({"POST"}, r"/api/connectors(?!/test\Z)(/.*)?", None, "connector", True),
    ({"POST"}, r"/api/admin/keys/(save|remove)", None, "sourcekey", True),      # key_box.py: before the key is tested
    ({"POST"}, r"/api/passkeys(/[^/]+/remove)?", None, "passkeys", True),
    # one's own password (own_password.py, 2026-12-02): the current password AND this fresh check, every time
    ({"POST"}, r"/api/account/password", None, "password", True),
    # how sign-in is checked (signin_check.py): with passkeys in force, going back to codes needs a passkey
    ({"POST"}, r"/api/admin/signin-check", None, "signin", True),
    # the name the sign-in pages show (signin_name.py): what every visitor sees before sign-in, like the organisation
    ({"POST"}, r"/api/admin/signin-name", None, "settings", False),
    # a change made at the server's command line, confirmed as the team's own or closed with a reason; the two files (incident_page.py)
    ({"POST"}, r"/api/incident/(confirm|close)", None, "incident", True),
    ({"POST"}, r"/api/incident/(export\.csv|report\.pdf)", None, "export", False),
    # Settings -> Update (platform_update.py): installing a release; looking for one changes nothing and needs no check
    ({"POST"}, r"/api/admin/update", lambda: _json().get("kind") == "update", "update", True),
]
# lifting a sign-in lock: its own check, for administrators signed in at an address that is itself locked (the user,
# 2026-12-21). Chosen by the route that is called: nothing in a request's body widens it.
UNLOCK = ("POST", "/api/admin/lockouts/unlock")
UNLOCK_CONFIRM = "/api/admin/lockouts/confirm"       # + /code or /passkey
WORDS = {"export": "download a complete or unmasked list", "reveal": "show leaked accounts unmasked",
         "trace": "trace a leak", "names": "remove a list of tried names", "decoys": "change the decoy names", "accounts": "change accounts, roles or sign-up links",
         "settings": "change the constituency or the configuration", "purge": "turn the quarterly purge on or off",
         "apikey": "change the pipeline's API key", "policy": "change the password policy",
         "advisory": "generate or send an advisory", "connector": "turn on or change a connector",
         "sourcekey": "add, replace or remove a key", "passkeys": "add or remove a passkey", "password": "change your password", "signin": "change how sign-in is checked",
         "update": "update Looking Glass", "mailcert": "accept the mail server's expired certificate",
         "report": "make, approve, download or send an activity report",
         "auditknown": "record a damaged line of the audit log as known",
         "incident": "confirm or close a change made at the server"}
_RULES = [(m, re.compile(p + r"\Z"), t, k, e) for m, p, t, k, e in RULES]
# the permission a path's change needs, where it is certain (the route refuses without it: app.py api_settings)
NEEDS_PERM = {"/api/settings": "settings", "/api/pipeline/apikey": "settings", "/api/pipeline/settings": "settings",
              "/api/pipeline/release": "settings", "/api/pipeline/mail-certificate": "settings", "/api/organisation": "settings", "/api/password-policy": "settings",
              "/api/password-policy/force": "settings", "/api/settings/region-matches": "settings",
              "/api/settings/asn-ranges": "settings"}
# ...and by pattern: (path pattern, the permissions that let the route through: "a+b" needs both, a tuple any one).
# Each is the route's own first check (read from the route); without one of them the route refuses with 403, so no
# step-up is asked first. tests/check_stepup_order.py proves it for every role: a role the route lets through is
# always asked, a role it refuses never is.
NEEDS_PERMS = [
    (r"/api/admin/users/(change|passkeys/reset)", ("users",)),
    (r"/api/admin/(roles|invites(/[^/]+/revoke)?|sessions/[^/]+/end|lockouts/unlock)", ("users",)),
    (r"/api/admin/(config(/restart)?|location-data|keys/(save|remove)|visitors/(unlock|exceptions)|activity/protection|audit/known|signin-check|signin-name|update|quarterly/purge)", ("settings",)),
    (r"/api/(pipeline/(apikey|settings|release|mail-certificate)|organisation|password-policy(/force)?)", ("settings",)),
    (r"/api/incident/(confirm|close|export\.csv|report\.pdf)", ("settings",)),
    (r"/api/admin/activity/outside/switch", ("audit+settings",)),
    (r"/api/admin/activity/report", ("settings+unmasked+export",)),      # an administrator who does an analyst's work now
    (r"/api/activity/report/(decide|release|summary)", ("management",)),
    (r"/api/activity/report/(make|file|sent)", ("advisory",)),
    (r"/api/connectors(/.*)?", ("settings",)),
    (r"/api/audit/trace", ("audit",)),
    (r"/api/admin/(tried-names/remove|decoys/(add|remove))", ("audit+users",)),
    (r"/api/advisory/[^/]+/(generate|send)", ("advisory",)),
    (r"/api/advisory/[^/]+/export", ("advisory", "settings")),
    (r"/review/[^/]+/report", ("advisory", "settings")),
    (r"/api/combos/search/[^/]+/download", ("unmasked+export",)),
    (r"/api/intelligence/export\.csv", ("unmasked+export",)),
    # reveal=1 (or all=1) on Abused or Compromised: only analysts and administrators (unmasked and export) see real
    # rows; for anyone else the answer stays masked, so nothing is revealed and nothing is asked
    (r"/api/intelligence(/report)?", ("unmasked+export",)),
]
_NEEDS = [(re.compile(p + r"\Z"), alts) for p, alts in NEEDS_PERMS]


def may_pass(path, has_perm):
    """False when the route at this path refuses this person anyway (they hold none of the permissions it needs); True
    when they may pass or the needed permission is not listed (then the step-up is asked, as before)."""
    if path in NEEDS_PERM:
        return bool(has_perm(NEEDS_PERM[path]))
    for rx, alts in _NEEDS:
        if rx.match(path):
            return any(all(has_perm(p) for p in alt.split("+")) for alt in alts)
    return True
# the pages and calls a person may use while they still have to register their passkeys (public installations)
ENROL_OPEN = ("/account", "/api/passkeys", "/api/me", "/logout", "/static/", "/welcome")


def _json():
    """The request's JSON body when it is an object, else {}: a list or a number as the body must not turn the gate or
    a route into an error 500 (audit 2026-11-27, 8-8). The one shared helper (reqjson.py), used by the other routes too."""
    return reqjson.body()


def _arg(name):
    v = request.args.get(name)
    if v is None and request.method == "POST":
        v = request.form.get(name)
        if v is None and request.is_json:
            v = _json().get(name)
    return None if v is None else str(v)


def rule_for(method, path):
    """(kind, every_time) of the rule this request matches, else None. An every-time rule that matches always wins,
    whatever its place in RULES: a broader window rule above it (a query string added to the request) can never turn
    an every-time action into a window action. Otherwise the first matching rule."""
    first = None
    if method == "HEAD":                 # Flask answers HEAD with the GET view: the same rules (review 2026-12-15)
        method = "GET"
    for methods, rx, test, kind, every in _RULES:
        if method in methods and rx.match(path) and (test is None or test()):
            if every:
                return kind, every
            first = first or (kind, every)
    return first


_HARNESS_OFF = False        # set only in the process by the checks' harness (harness_off); nothing else reaches it


def harness_off(off=True):
    """The in-process checks build the app themselves and switch the gate off for it with this call (they sign in with
    throwaway sessions and test other things); check_stepup.py tests the gate on. No environment variable, .env line,
    unit line or setting turns the gate off: a service started as the unit starts it always has it on."""
    global _HARNESS_OFF
    _HARNESS_OFF = bool(off)


def tests_off():
    return _HARNESS_OFF is True


def install(app, ctx):
    users, sessions, audit, throttle = ctx["users"], ctx["sessions"], ctx["audit"], ctx["throttle"]
    csrf_ok, totp_check = ctx["csrf_ok"], ctx["totp_check"]
    people_name = ctx.get("people_name") or (lambda n: n)
    has_perm = ctx.get("has_perm")
    forget_browsers = ctx.get("forget_browsers") or (lambda name: 0)       # known_browsers.py: what a removed passkey ends too
    store = passkeys.Store(os.path.join(ctx["base_dir"], "data", "passkeys.json"))
    challenges = passkeys.Challenges()
    grants, glock = {}, threading.Lock()
    # every-time actions: the request the gate last asked about, per session, method and path, as a fingerprint of its
    # query and body. A check that follows gives a grant for exactly that request: the grant is only accepted with the
    # same query and body, so it confirms the change the person was asked about and no other.
    asked = {}
    scripted_said = {}                       # person -> when a refused scripted click was last written down
    hook = ctx.get("hook")
    if hook is not None:                     # auth.py's sign-in reads the same store (auth.PASSKEYS)
        hook.update(store=store, challenges=challenges, min_public=passkeys.MIN_PUBLIC)

    def public():
        """Passkeys in force: Settings' sign-in check (signin_check.py), no longer ACCESS_MODE alone (2026-11-25)."""
        return signin_check.passkeys_required()

    def me():
        return (getattr(g, "user", None) or {}).get("user", "")

    def skey():
        return (getattr(g, "user", None) or {}).get("key", "")

    def client():
        return request.remote_addr or "", request.headers.get("User-Agent", "")

    def session_field(name, default=None):
        with sessions.lock:
            return (sessions.s.get(skey()) or {}).get(name, default)

    def mark(**kw):
        with sessions.lock:
            s = sessions.s.get(skey())
            if s is not None:
                s.update(kw)
                sessions._persist(force=True)

    def how():
        """"passkey" or "code", and whether this person may also use the other (internal installations with passkeys)."""
        if public():
            return "passkey", False
        rp, _ = passkeys.rp_of(request.host, request.is_secure)
        return "code", bool(rp and store.count(me()))

    def request_print():
        """sha-256 of this request's query string and raw body (read once and kept for the route)."""
        h = hashlib.sha256(request.query_string or b"")
        h.update(b"\0")
        h.update(request.get_data(cache=True) or b"")
        return h.hexdigest()

    def told(path):
        """What the audit log names for this request: its path, with the account it changes. A name that is no account's
        is never written down."""
        if path not in ACCOUNT_TARGETS:
            return path
        name = _json().get("name")
        return ACCOUNT_TARGETS[path].format(name if isinstance(name, str) and users.get(name) else NO_ACCOUNT)

    def told_when_asked(goal):
        """The same for a check's own request, from the request this session was asked about; "" when none was."""
        with glock:
            return asked.get((skey(), *goal), {}).get("told", "")

    def window_left():
        at = session_field("stepup_at") or 0
        return max(0, int(at + WINDOW - time.time()))

    def refuse_scripted(kind, path):
        """The refusal of a request a script's click started. A script in a loop cannot fill the audit log."""
        name, now = me(), time.monotonic()
        with glock:
            say = now - scripted_said.get(name, -SCRIPTED_LOG_SECONDS) >= SCRIPTED_LOG_SECONDS
            if say:
                scripted_said[name] = now
        if say:
            audit.add("scripted_click", user=name, target=path, detail=f"{kind}: refused; reported by the page")
        return jsonify(error="This was not started by a person. Click it yourself.", scripted=True), 403

    # ---------------- the gate, before every request (after auth.py's sign-in check)
    @app.before_request
    def _stepup_gate():
        u = getattr(g, "user", None)
        if not u or u.get("automation") or tests_off():
            return None
        p = request.path
        # public installations: a person without their passkeys registers them first (no grace, the user P4a)
        if public() and session_field("needs_passkeys") and store.count(u["user"]) < passkeys.MIN_PUBLIC:
            if not p.startswith(ENROL_OPEN):
                if p.startswith("/api/"):
                    return jsonify(error=f"Register your {passkeys.MIN_PUBLIC} passkeys first (Your account).",
                                   passkeys_needed=True), 403
                return redirect("/account?enrol=1")
        hit = rule_for(request.method, p)
        if not hit:
            return None
        kind, every = hit
        # a change the person may not make at all: no "confirm it is you" first, the route refuses it with its own words
        # (2026-11-26: an account without the Settings permission was asked to confirm, then refused). Only where the
        # permission is certain (NEEDS_PERM, NEEDS_PERMS): a wrong one would let a permitted change through without the
        # check. So the refusal comes first, at once, and only a person who may make the change is asked.
        if has_perm and not may_pass(p, has_perm):
            return None
        if kind == "passkeys" and public() and session_field("needs_passkeys") and store.count(u["user"]) < passkeys.MIN_PUBLIC:
            return None                      # registering the first passkeys right after signing in
        names = told(p)
        if request.headers.get("X-LG-Scripted") == "1":
            return refuse_scripted(kind, names)
        if every:
            tok = request.headers.get("X-LG-Stepup") or ""
            with glock:
                gr = grants.pop(hashlib.sha256(tok.encode()).hexdigest(), None) if tok else None
            body = request_print()
            if gr and gr["key"] == skey() and gr["kind"] == kind and gr["method"] == request.method and gr["path"] == p \
                    and gr.get("body") == body and time.monotonic() - gr["at"] < GRANT_SECONDS:
                audit.add("stepup_used", user=u["user"], target=names, detail=f"{kind}: confirmed for this action")
                return None
            with glock:
                now = time.monotonic()                 # never set back, as the server's clock can be
                for k in [k for k, v in asked.items() if now - v["at"] > ASK_SECONDS]:
                    asked.pop(k, None)
                if len(asked) >= ASK_MAX:
                    asked.pop(min(asked, key=lambda k: asked[k]["at"]), None)
                # the kind is kept with the asked request: the grant is made from this entry, never from the rules
                # read again during the check's own request (its body is the check's, so a rule that tests the body,
                # Update's, never matched there and no grant was made; review 2026-12-15)
                asked[(skey(), request.method, p)] = {"body": body, "at": now, "kind": kind, "told": names}
        elif window_left() > 0:
            return None
        h, also = how()
        audit.add("stepup_asked", user=u["user"], target=names, detail=f"{kind}: {h}" + (" (every time)" if every else ""))
        own = {"confirm": UNLOCK_CONFIRM} if (request.method, p) == UNLOCK else {}
        return jsonify(error=f"Confirm it is you to {WORDS[kind]}.", stepup=h, also_passkey=also, every_time=every,
                       kind=kind, action=WORDS[kind], **own), 403

    def grant_for(goal):
        """The one-time grant for the request with this (method, path) this session was asked about, None when none was."""
        method, path = goal
        with glock:
            now = time.monotonic()
            a = asked.pop((skey(), method, path), None)      # only every-time requests are kept as asked
            if not (a and now - a["at"] <= ASK_SECONDS and a.get("kind")):   # a grant only for the request asked about
                return None
            tok = secrets.token_urlsafe(24)
            for k in [k for k, v in grants.items() if now - v["at"] > GRANT_SECONDS]:
                grants.pop(k, None)
            grants[hashlib.sha256(tok.encode()).hexdigest()] = {"key": skey(), "kind": a["kind"], "method": method,
                                                                "path": path, "body": a["body"], "at": now}
            return tok

    def finish(goal):
        """After a passed check: the window (10 minutes), and for an every-time action a grant for that one request."""
        mark(stepup_at=time.time())
        out, tok = {"ok": True, "window": WINDOW}, grant_for(goal)
        if tok:
            out["grant"] = tok
        return out

    def target():
        b = _json()
        m, p = str(b.get("method") or "").upper()[:8], str(b.get("path") or "")[:300]
        return (m, p if p.startswith("/") else "")

    @app.route("/api/stepup/status")
    def api_stepup_status():
        if not me():
            return jsonify(error="Login required"), 401
        h, also = how()
        return jsonify(how=h, also_passkey=also, window_left=window_left(), passkeys=store.count(me()))

    def check_code(name, ip):
        """None when this request's authenticator code is right (and now used up), else the refusal, a wrong one counted."""
        if public():
            return jsonify(error="This site asks for your passkey."), 400
        code = re.sub(r"\s+", "", str(_json().get("code") or ""))[:12]
        if not code:                                   # nothing typed: not an attempt, nothing counted
            return jsonify(error="Type the code from your authenticator app."), 400
        with users.lock:
            users._load()
            uu = users.data["users"].get(name) or {}
            stp = totp_check(uu.get("totp"), code, uu.get("totp_last"))
            if stp is not None:
                uu["totp_last"] = stp               # each code works once, also across sign-in and step-up
                users.save()
        if stp is None:
            throttle.failed(ip, name)
            throttle.code_failed(name, ip=ip)          # counted for the account from every address, as at sign-in
            audit.add("stepup_failed", user=name, target=told_when_asked(target()), detail="wrong or reused authenticator code")
            return jsonify(error="Wrong or already used code."), 401
        throttle.ok(ip, name)                          # (the account-wide code count is not cleared: it slides)
        return None

    def locked_answer(ip, name, own, codes=0):
        """The 429 of a locked check, with the time left of the locks that run: own (words) when it is this account's
        lock, else that the address is locked and who can lift that. codes: the minutes of the account's own code lock."""
        m = max(1, codes, throttle.wait_minutes(ip, name) if throttle.locked(ip, name) else 0)
        wait = f"Try again in {address_jail.words(m)}"
        if throttle.address_locked(ip):
            return jsonify(error=f"Sign-ins from this address are locked after too many failed ones. {wait}. An administrator "
                           "can lift the lock on LG Activity > Access locks."), 429
        return jsonify(error=f"{own} {wait}."), 429

    @app.route("/api/stepup/code", methods=["POST"])
    def api_stepup_code():
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        ip, _ = client()
        if throttle.locked(ip, name) or throttle.code_locked(name):     # this address, or this account from any address
            return locked_answer(ip, name, "Too many wrong codes.", codes=throttle.code_wait_minutes(name))
        refused = check_code(name, ip)
        if refused:
            return refused
        t = target()
        audit.add("stepup_ok", user=name, target=told_when_asked(t) or t[1], detail="authenticator code")
        return jsonify(finish(t))

    @app.route("/api/stepup/passkey/options", methods=["POST"])
    def api_stepup_passkey_options():
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        rp, why = passkeys.rp_of(request.host, request.is_secure)
        if not rp:
            return jsonify(error=why), 400
        if not store.count(name):
            return jsonify(error="No passkey is registered for this account."), 400
        return jsonify(passkeys.authentication_options(store, challenges, "stepup:" + skey(), name, rp))

    def check_passkey(name, ip):
        """None when this request's passkey answer is right (its challenge now used up), else the refusal, a wrong one counted."""
        rp, origin = passkeys.rp_of(request.host, request.is_secure)
        if not rp:
            return jsonify(error=origin), 400
        b = _json()
        if not isinstance(b.get("credential"), dict) or not b["credential"].get("id"):
            return jsonify(error="No passkey answer was sent."), 400       # not an attempt, nothing counted
        try:
            passkeys.authenticate(store, challenges, "stepup:" + skey(), name, b.get("credential") or {}, rp, origin)
        except ValueError as e:
            throttle.failed(ip, name)
            audit.add("stepup_failed", user=name, target=told_when_asked(target()),
                      detail=f"passkey: {(getattr(e, 'detail', '') or str(e))[:120]}")
            return jsonify(error=words(e)), 401
        throttle.ok(ip, name)
        return None

    @app.route("/api/stepup/passkey", methods=["POST"])
    def api_stepup_passkey():
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        ip, _ = client()
        if throttle.locked(ip, name):
            return locked_answer(ip, name, "Too many failed checks.")
        refused = check_passkey(name, ip)
        if refused:
            return refused
        t = target()
        audit.add("stepup_ok", user=name, target=told_when_asked(t) or t[1], detail="passkey")
        return jsonify(finish(t))

    # ---------------- lifting a sign-in lock: the same two checks, not stopped by the lock of the ADDRESS (UNLOCK above)
    def confirm_unlock(check, detail):
        """The grant for the one unlock request this session was asked about; no 10-minute window. A session exists only
        after both sign-in steps, and 'users' is an administrators' permission only (auth.EXCLUSIVE_PERMS)."""
        name = me()
        if not (name and has_perm and has_perm("users")):
            return jsonify(error="Lifting a lock needs the 'users' permission."), 403
        if not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        ip, _ = client()
        if not ctx["fresh"]():                         # the unlock would refuse it: said before a code is used up
            return jsonify(error=lockouts.old_session(throttle, ip), reauth=True), 403
        if throttle.account_locked(ip, name) or throttle.code_locked(name):
            return jsonify(error=f"Too many wrong codes for your account. Try again in {address_jail.words(throttle.own_wait_minutes(ip, name))}, "
                           "or ask another administrator."), 429
        choose = jsonify(error="Choose the lock to lift first."), 409
        with glock:
            a = asked.get((skey(), *UNLOCK))
        if not a or time.monotonic() - a["at"] > ASK_SECONDS:      # none chosen, or too long ago: nothing checked or counted
            return choose
        refused = check(name, ip)
        if refused:
            return refused
        audit.add("stepup_ok", user=name, target=UNLOCK[1],
                  detail=detail + (", from a locked address" if throttle.address_locked(ip) else ""))
        grant = grant_for(UNLOCK)
        return jsonify(ok=True, grant=grant) if grant else choose      # none: another confirmation took it meanwhile

    @app.route(UNLOCK_CONFIRM + "/code", methods=["POST"])
    def api_admin_lockouts_confirm_code():
        return confirm_unlock(check_code, "authenticator code")

    @app.route(UNLOCK_CONFIRM + "/passkey", methods=["POST"])
    def api_admin_lockouts_confirm_passkey():
        return confirm_unlock(check_passkey, "passkey")

    # ---------------- the person's own passkeys
    @app.route("/account")
    def account_page():
        if not me():
            return redirect("/login")
        rp, why = passkeys.rp_of(request.host, request.is_secure)
        return render_template("account.html", is_public=public(), minimum=passkeys.MIN_PUBLIC, enrol=request.args.get("enrol") == "1",
                               can=bool(rp), why="" if rp else why)

    @app.route("/api/passkeys")
    def api_passkeys():
        if not me():
            return jsonify(error="Login required"), 401
        rp, why = passkeys.rp_of(request.host, request.is_secure)
        return jsonify(passkeys=store.public_list(me()), minimum=passkeys.MIN_PUBLIC if public() else 0, public=public(),
                       can=bool(rp), why="" if rp else why,
                       enrolling=bool(public() and session_field("needs_passkeys") and store.count(me()) < passkeys.MIN_PUBLIC))

    @app.route("/api/passkeys/options", methods=["POST"])
    def api_passkeys_options():
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        rp, why = passkeys.rp_of(request.host, request.is_secure)
        if not rp:
            return jsonify(error=why), 400
        return jsonify(passkeys.registration_options(store, challenges, "reg:" + skey(), name, people_name(name), rp))

    @app.route("/api/passkeys", methods=["POST"])
    def api_passkeys_add():
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        rp, origin = passkeys.rp_of(request.host, request.is_secure)
        if not rp:
            return jsonify(error=origin), 400
        b = _json()
        enrolling = bool(public() and session_field("needs_passkeys"))     # the first two, right after signing in
        try:
            passkeys.register(store, challenges, "reg:" + skey(), name, b.get("credential") or {}, b.get("name"), rp, origin)
        except ValueError as e:
            audit.add("passkey_add_failed", user=name, detail=(getattr(e, 'detail', '') or str(e))[:160])
            return jsonify(error=words(e)), 400
        n = store.count(name)
        audit.add("passkey_added", user=name, detail=f"{n} passkey(s) now")
        if not enrolling:                   # the person's own bell says so (review 2026-11-25)
            system_alerts.note_passkey_change(os.path.dirname(store.path), name, "added", passkeys.clean_name(b.get("name"), n))
        if n >= passkeys.MIN_PUBLIC and session_field("needs_passkeys"):
            mark(needs_passkeys=False)
            audit.add("passkeys_enrolled", user=name, detail=f"{n} passkeys registered: the account is open")
        return jsonify(ok=True, passkeys=store.public_list(name))

    @app.route("/api/passkeys/<pid>/rename", methods=["POST"])
    def api_passkeys_rename(pid):
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        try:
            found = store.rename(name, pid[:16], _json().get("name"))
        except passkeys.Unreadable as e:
            return jsonify(error=words(e)), 400
        if not found:
            return jsonify(error="No such passkey."), 404
        return jsonify(ok=True, passkeys=store.public_list(name))

    @app.route("/api/passkeys/<pid>/remove", methods=["POST"])
    def api_passkeys_remove(pid):
        name = me()
        if not name or not csrf_ok():
            return jsonify(error="Refused (sign in again)."), 403
        gone = next((c.get("name") or "Passkey" for c in store.of(name) if c["id"][:16] == pid[:16]), "Passkey")
        try:
            ok, why = store.remove(name, pid[:16], keep_at_least=passkeys.MIN_PUBLIC if public() else 0)
        except passkeys.Unreadable as e:
            ok, why = False, words(e)
        if not ok:
            return jsonify(error=why), 400
        audit.add("passkey_removed", user=name, detail=f"{store.count(name)} passkey(s) left")
        system_alerts.note_passkey_change(os.path.dirname(store.path), name, "removed", gone)   # beside the store
        forget_browsers(name)                              # last: a full disk stops it, never the person's notice
        return jsonify(ok=True, passkeys=store.public_list(name))

    # ---------------- an administrator's reset (a person who lost every passkey): every time, audited
    @app.route("/api/admin/users/passkeys/reset", methods=["POST"])
    def api_passkeys_reset():
        who = me()
        if not who or not csrf_ok() or "users" not in (getattr(g, "user", None) or {}).get("perms", ()):
            return jsonify(error="Refused."), 403
        if not ctx["fresh"]():
            return jsonify(error=lockouts.old_session(throttle, client()[0], "Sign in again first (sessions older than 12 hours can only view)."), reauth=True), 403
        name = _json().get("name")                         # in the body: a web address ends in logs
        if not isinstance(name, str) or not users.get(name):
            return jsonify(error="No such account."), 404
        if name == who:
            first = name == first_administrator.name_of(users.data)      # no other administrator can: the server command
            return jsonify(error=first_administrator.refused_text("passkeys") if first
                           else "Another administrator resets your passkeys."), 400
        refused = first_administrator.refusal(users, audit, g.user, name, "passkeys")
        if refused:
            return refused
        try:
            n = store.reset(name)
        except passkeys.Unreadable as e:                # nothing removed, so no session ended and no "0 removed" entry
            return jsonify(error=words(e)), 400
        sessions.end_user(name)
        audit.add("passkeys_reset", user=who, target=name, detail=f"{n} passkey(s) removed; the person registers new ones at their next sign-in")
        forget_browsers(name)
        return jsonify(ok=True, removed=n)

    return {"store": store, "challenges": challenges, "rule_for": rule_for, "grants": grants}
