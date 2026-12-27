# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Admin -> Users -> "Sign-ups that made no account" (the user's live test, 2026-11-29).

A sign-up that used a name or e-mail address that already has an account makes no account and is recorded in
data/signup_conflicts.json (signup_conflicts.py); the bell tells the administrators and links here
(/admin#signup-conflicts). This lists the entries of the last 7 days, newest first: the time (UTC), the full name and
e-mail address typed, the sign-in name typed (the Admin users table is the agreed place for sign-in names) and why no
account was made.
API: GET /api/admin/signup-conflicts, permission 'users' (the same as the Admin page's user list, auth.py
/api/admin/users); read only, so no CSRF token. Installed from features.py: install(app, ctx).
"""
import os

from flask import jsonify

import signup_conflicts

WHY = {"name": "The sign-in name already has an account", "email": "The e-mail address already has an account",
       "decoy": "The sign-in name is a decoy name"}
# the state of the account it matched (item 9), as the list shows it; entries before item 9 have none
STATE = {"active": "Active", "pending": "Waiting for approval", "disabled": "Disabled", "deleted": "Deleted"}


def install(app, ctx):
    """ctx: has_perm, users (auth's Users: the record sits beside its users.json)."""
    hp, users = ctx["has_perm"], ctx["users"]

    @app.route("/api/admin/signup-conflicts")
    def api_signup_conflicts():
        if not hp("users"):
            return jsonify(error="This list is for administrators (permission 'users')."), 403
        rows = signup_conflicts.recent(os.path.dirname(users.path), days=7)
        out = [{"at": int(r["at"]), "full_name": str(r.get("full_name") or ""),
                "email": str(r.get("email") or ""), "username": str(r.get("username") or ""),
                "why": WHY.get(r.get("reason"), WHY["name"]),
                "state": STATE.get(r.get("state"), "Not recorded")} for r in rows]
        out.sort(key=lambda r: r["at"], reverse=True)
        return jsonify(rows=out, days=7)

    return {}
