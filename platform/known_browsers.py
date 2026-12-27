# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A browser somebody finished a sign-in with may still sign in to that account while its address is locked.

After the password AND the second step (auth.start_session) the browser gets a random token in a cookie of its own. The
server keeps its SHA-256 and the accounts it stands for in data/known_browsers.json (owner only, in no backup).
* It signs nobody in and replaces neither the password nor the code. It is read only where a lock would refuse: the tries
  are then counted under seat(), one place for all known browsers of the account together, not under the address.
* It ends with whatever ends the account's sessions (auth.end_sessions: a new password, role, authenticator, a disabled or
  removed account), with end(), or KEEP_S after the last sign-in with it. A normal sign-out keeps it.
* Each sign-in gives a new token, so one planted or copied before it is worth nothing after it.
A file that is missing or damaged knows no browser: everybody waits, as without this module."""
import hashlib
import json
import os
import secrets
import threading

from flask import g, jsonify, request

import findings

FILE = "known_browsers.json"
ROUTE = "/api/account/browsers"
KEEP_S = 90 * 86400
PER_ACCOUNT = 10        # browsers one account is known to: the one longest unused goes first
PER_BROWSER = 10        # accounts one browser stands for
LONGEST = 100           # a cookie longer than this is none of ours


def cookie(secure):
    return "__Host-lg_known" if secure else "lg_known"


def seat(name):
    """The place the tries of an account's known browsers are counted under: no address, so no address shares it."""
    return "known-browser:" + name.lower()


def _h(token):
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


class Store:
    def __init__(self, data_dir):
        self.path, self.lock = os.path.join(data_dir, FILE), threading.Lock()

    def _load(self, now):
        try:
            with open(self.path, encoding="utf-8") as f:
                rows = json.load(f)["browsers"]
            live = {h: {n: a for n, a in accounts.items() if -86400 < now - a["used"] < KEEP_S and isinstance(a["stamp"], dict)}
                    for h, accounts in rows.items()}
            return {h: accounts for h, accounts in live.items() if accounts}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return {}

    def _save(self, rows):
        findings.write_json(self.path, {"browsers": rows})

    def _accounts(self, token, now):
        return self._load(now).get(_h(token), {}) if token and len(token) <= LONGEST else {}

    def names(self, token, now):
        """The accounts this browser stands for, with the stamp each was given."""
        with self.lock:
            return {n: a["stamp"] for n, a in self._accounts(token, now).items()}

    def give(self, old, name, stamp, now):
        """(a new token for this browser and account, whether the account knew it already). old: the token it came with."""
        token = secrets.token_urlsafe(32)
        with self.lock:
            rows = self._load(now)
            accounts = rows.pop(_h(old), {}) if old and len(old) <= LONGEST else {}
            known = accounts.pop(name, {}).get("stamp") == stamp
            accounts = dict(sorted(accounts.items(), key=lambda x: x[1]["used"])[1 - PER_BROWSER:])
            rows[_h(token)] = {**accounts, name: {"stamp": stamp, "used": int(now)}}
            for h in sorted((h for h in rows if name in rows[h]), key=lambda h: rows[h][name]["used"])[:-PER_ACCOUNT]:
                del rows[h][name]
            self._save({h: a for h, a in rows.items() if a})
        return token, known

    def count(self, name, stamp, now):
        with self.lock:
            return sum(a.get(name, {}).get("stamp") == stamp for a in self._load(now).values())

    def end(self, name, now):
        """No browser is known to this account any more. How many were."""
        with self.lock:
            rows = self._load(now)
            n = sum(a.pop(name, None) is not None for a in rows.values())
            if n:
                self._save({h: a for h, a in rows.items() if a})
            return n


def install(app, ctx):
    """Your account: how many browsers the account is known to, and forgetting them. ctx: known (Store), users, audit, csrf_ok,
    fresh, old_session, stamp (auth.session_stamp), now. Each person their own only, by the session."""
    known = ctx["known"]

    def me():
        u = getattr(g, "user", None) or {}
        return "" if u.get("automation") else u.get("user", "")

    @app.route(ROUTE)
    def api_account_browsers():
        name = me()
        if not name:
            return jsonify(error="Sign in to see this."), 401
        return jsonify(browsers=known.count(name, ctx["stamp"](ctx["users"].get(name) or {}), ctx["now"]()))

    @app.route(ROUTE, methods=["POST"])
    def api_account_browsers_forget():
        name = me()
        if not name or request.mimetype != "application/json" or not ctx["csrf_ok"]():
            return jsonify(error="Reload the page and try again."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        n = known.end(name, ctx["now"]())
        ctx["audit"].add("known_browsers_forgotten", user=name, detail=f"{n} browser(s)")
        return jsonify(ok=True, browsers=0)
