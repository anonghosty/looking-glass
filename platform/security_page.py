# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Security: a page of its own for the administrator's security settings (the lead's queue, item 8 phase 1,
2026-12-08: the header's grouped menus). It holds the cards that were on Settings → General, unchanged: the sign-in
page name (signin_name.py), the sign-in check (signin_check.py), the password policy (password_policy.py), the code
check (code_integrity.py) and the service files (unit_check.py). Their APIs and permissions do not change; only the
page they are drawn on does.

GET /security, permission 'settings' (administrators only, as Settings): anyone else gets the same refusal page as
Settings, 403. Signed out, auth.py sends the visitor to sign in first, as for every page. Installed from features.py:
install(app, ctx) with ctx = {"has_perm": auth's has_perm}.
"""
from flask import render_template

PERM = "settings"
REFUSED = "Security settings are for admin accounts. Ask an admin, or log in as one."


def install(app, ctx):
    has_perm = ctx["has_perm"]

    @app.route("/security")
    def security_page():
        if not has_perm(PERM):
            return render_template("denied.html", message=REFUSED), 403
        return render_template("security.html")

    return {"route": "/security", "perm": PERM}
