# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Your account -> Password: each signed-in person changes their own password (the maintainer, 2026-12-02; the
architect's design). POST /api/account/password, JSON {"password": current, "new": new, "new2": new again}.

- Who: the signed-in person only, by the session (never a name from the request), never the automation key, never an
  account without a password of its own. Every role reaches it (auth.OWN_PATHS).
- Proof, twice: the current password (password_policy.check_own_password: a wrong one counts towards the sign-in lock
  and is audited) AND the fresh check before high-value actions (stepup.py RULES "password", every time: the
  authenticator code, or a passkey where passkeys are in force).
- The new password: the sign-in rules (auth.password_problem: length, kinds of characters, no name, no common word),
  not the current one and not one of the last five (auth.password_reused; hashes only are kept).
- After it: every session of the account ends, this browser's too; the person signs in again with the new password.
  The audit log gets "password_changed_self" (or "password_change_failed" with the reason's kind; never a password,
  never its length), and the person's bell "Your password was changed". The expiry clock starts again (pw_set_at).
- Known gap: no offline list of breached passwords (none in the tree); never an online look-up.
"""
from flask import g, jsonify, request
from werkzeug.security import generate_password_hash

import auth
import password_policy
import reqjson
import system_alerts

ROUTE = "/api/account/password"


def install(app, ctx):
    """ctx: users, sessions, audit, throttle, csrf_ok, fresh, client (-> (ip, ua)), data_dir."""
    users, sessions, audit = ctx["users"], ctx["sessions"], ctx["audit"]

    def answer(body, code=200):
        r = jsonify(body)
        r.status_code = code
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.route(ROUTE, methods=["POST"])
    def api_account_password():
        me = getattr(g, "user", None) or {}
        name = me.get("user", "")
        if not name or me.get("automation"):
            return answer({"error": "Sign in to change your password."}, 401)
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            return answer({"error": "Refused (the request did not come from this page)."}, 403)
        if not ctx["fresh"]():
            return answer({"error": ctx.get("old_session", str)("Sign in again first (your session is older than 12 hours)."), "reauth": True}, 403)
        u = users.get(name)
        if not u or not u.get("hash"):
            return answer({"error": "This account has no password of its own to change."}, 403)
        if not str(reqjson.body().get("password") or ""):   # a request without it is malformed, not a wrong password
            return answer({"error": "Type your current password."}, 400)
        bad = password_policy.check_own_password(ctx, "password_change_failed", "wrong current password",
                                                 need="Sign in to change your password.")
        if bad:
            body, code = bad if isinstance(bad, tuple) else (bad, bad.status_code)
            body.headers["Cache-Control"] = "no-store"
            return body, code
        b = reqjson.body()
        new, new2 = str(b.get("new") or ""), str(b.get("new2") or "")
        prof = u.get("profile") or {}
        problem = auth.password_problem(name, new, new2, avoid=(prof.get("full_name", ""), (prof.get("email") or "").split("@")[0],
                                                                prof.get("organisation", "")))
        kind = "rule"
        if not problem and auth.password_reused(u, new):
            problem, kind = auth.REUSED, "reused"
        if problem:
            audit.add("password_change_failed", user=name, detail=f"the new password was refused ({kind})")
            return answer({"error": problem}, 400)
        with users.lock:
            users._load()
            uu = users.data["users"].get(name)
            if not uu:
                return answer({"error": "This account no longer exists."}, 403)
            if auth.password_reused(uu, new):           # again under the lock: two changes at once (the architect)
                audit.add("password_change_failed", user=name, detail="the new password was refused (reused)")
                return answer({"error": auth.REUSED}, 400)
            auth.keep_old_hash(uu)
            uu["hash"] = generate_password_hash(new)
            now = int(auth._now())
            uu["pw_set_at"] = now                       # the expiry clock starts again (password_policy.py)
            uu["changed"] = now
            users.save()
        ended = sessions.end_user(name)                 # every session, this browser's too: sign in with the new one
        audit.add("password_changed_self", user=name, detail=f"own password changed; {ended} session(s) ended")
        try:
            system_alerts.note_passkey_change(ctx["data_dir"], name, "password", "")
        except OSError:
            pass                                        # the bell notice is extra; the change and the audit stand
        return answer({"ok": True, "message": "Password changed. Every session of yours was signed out: sign in with your new password.",
                       "signin": "/login"})
    return {"route": ROUTE}
