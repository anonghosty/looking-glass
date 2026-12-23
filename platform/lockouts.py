# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Locked sign-ins, for admins (2026-11-14): one office or partner behind a single public address can lock itself out
(20 failures from one address in an hour lock the address), and the locks were invisible until they ran out.

  GET  /api/admin/lockouts          what is locked now: account (one name from one address) or address, failures, until;
                                    a typed name that is no account is "an unknown name", with its key ("?" + 12 hex)
  POST /api/admin/lockouts/unlock   {ip, name?}: lift one account's lock from that address (name: the account's name,
                                    or the key of an unknown name), or the whole address

Needs the 'users' permission; lifting also the CSRF token, a fresh sign-in and a fresh code or passkey (stepup.py, which
also takes it from an address that is locked itself), and is written to the audit log (login_unlocked: who lifted which
lock). From a locked address the entry says so and the administrators' bell rings (lock_lift_watch.py). The limits
themselves are in .env (auth.Throttle).
"""
import ipaddress
import os
import time

from flask import abort, g, jsonify, make_response, request

import auth
import lock_lift_watch
import reqjson


def audit_entry(throttle, ip, name, cleared, codes=False):
    """(target, detail) of a login_unlocked entry: which lock was lifted. codes: wrong authenticator codes were cleared
    with it. A typed name that is no account (often a password typed into the name box) never goes into the audit log,
    as typed or as its key: "an unknown name" (audit 2026-11-27)."""
    unknown = bool(name) and throttle.is_unknown(name)
    ip = auth.addr_key(ip)
    ip += "/64" if ":" in ip and ip != "::1" else ""           # an IPv6 address is locked with its whole /64
    if not name:
        what = f"address {ip} (every account tried from it)"
    elif ip == throttle.EVERY_ADDRESS:
        what = f"the authenticator codes of {throttle.UNKNOWN if unknown else name}, every address"
    else:
        what = (throttle.UNKNOWN if unknown else f"account {name}") + f" from {ip}"
        what += " and its wrong-code count" if codes else ""
    return (ip if (unknown or not name) else name), f"{what} · {cleared} counter(s) cleared"


def old_session(throttle, ip, plain=None):
    """What a session too old for changes is told (auth.py fresh). Where the address is locked, signing in again is stopped
    too: what works instead, the server's command only to who may unlock ('users'). plain: the text elsewhere (none: the
    one below). throttle: None where a page was not given it."""
    if throttle and throttle.address_locked(ip):
        unlocks = "users" in (getattr(g, "user", None) or {}).get("perms", ())
        return ("This sign-in is older than 12 hours, and this address is locked: signing in again does not work from here. Do "
                "not sign out: " + ("ask another administrator, or use manage/unlock_signin.py on the server." if unlocks
                                    else "ask an administrator."))
    return plain or ("For your security, sign out and sign in again to make changes (stay-signed-in sessions older than 12 hours can "
                     "only view).")


def lift(throttle, ip, name):
    """Lift one lock (Admin, and manage/unlock_signin.py): (how many counters it cleared, audit target, audit detail)."""
    codes = bool(name) and any(throttle.code_count(name, reset) for reset in (False, True))
    cleared = throttle.unlock(ip, name)
    return (cleared, *audit_entry(throttle, ip, name, cleared, codes))


def install(app, ctx):
    """ctx: throttle (auth.Throttle), audit, has_perm, csrf_ok, fresh."""
    throttle, audit, has_perm = ctx["throttle"], ctx["audit"], ctx["has_perm"]

    def _rows():
        now = time.time()
        return [dict(r, minutes_left=max(1, round((r["until"] - now) / 60))) for r in throttle.lockouts()]

    def _limits():
        return {"account_fails": throttle.account_fails, "account_minutes": throttle.account_window // 60,
                "address_fails": throttle.address_fails, "address_minutes": throttle.address_window // 60,
                # repeated locks of one address grow up to this (LOGIN_ADDRESS_LOCK_MAX_HOURS, address_jail.py); 0: they
                # do not grow, the cap is not above the window
                "address_max_hours": (throttle.address_lock_max // 3600
                                      if throttle.address_lock_max > throttle.address_window else 0),
                # wrong authenticator codes for one account from every address (LOGIN_CODE_FAILS / _WINDOW_MIN)
                "code_fails": getattr(throttle, "code_fails", None),
                "code_minutes": (throttle.code_window // 60) if getattr(throttle, "code_window", None) else None}

    @app.route("/api/admin/lockouts")
    def api_admin_lockouts():
        if not has_perm("users"):
            return jsonify(error="Locked sign-ins are for accounts with the 'users' permission."), 403
        return jsonify(locked=_rows(), limits=_limits())

    @app.route("/api/admin/lockouts/unlock", methods=["POST"])
    def api_admin_lockouts_unlock():
        if not has_perm("users"):
            return jsonify(error="Lifting a lock needs the 'users' permission."), 403
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            abort(403)
        if not ctx["fresh"]():
            abort(make_response(jsonify(error=old_session(throttle, request.remote_addr or ""), reauth=True), 403))
        d = reqjson.body()
        ip, name = d.get("ip"), d.get("name") or None
        try:
            ip = str(ipaddress.ip_address(ip if isinstance(ip, str) else ""))
        except ValueError:
            return jsonify(error="Not an address."), 400
        if name is not None and (not isinstance(name, str) or not 0 < len(name) <= 64):
            return jsonify(error="Not an account name."), 400
        # a name: only when one of its locks runs now (a few failures below the limit are no lock)
        places = (auth.addr_key(ip), throttle.EVERY_ADDRESS)
        held = not name or any(r["key"] == throttle._unlock_key(name) and r["ip"] in places for r in throttle.lockouts())
        here = request.remote_addr or ""
        from_locked = throttle.address_locked(here)          # asked before the lift: it may be this very address
        n, target, detail = lift(throttle, ip, name) if held else (0, "", "")
        still = bool(name) and throttle.locked(ip, name)     # the whole address is locked too: the person still waits
        if not n:                                            # nothing was lifted: never told, or logged, as a success
            return jsonify(error="Nothing was locked for that name: the whole address is locked. Unlock the address." if still
                           else "Nothing was locked for that name or address.", locked=_rows()), 409
        who = (getattr(g, "user", None) or {}).get("user", "")
        audit.add("login_unlocked", user=who, target=target,
                  detail=detail + (" · the address itself stays locked" if still else "")
                  + (f" · from a locked address ({auth.location(here)})" if from_locked else ""))
        if from_locked and throttle.path:
            lock_lift_watch.note(os.path.dirname(throttle.path), who, "an account's sign-in lock" if name
                                 else "the sign-in lock of a whole address", auth.location(here))
        return jsonify(ok=True, cleared=n, address_locked=still, locked=_rows())
