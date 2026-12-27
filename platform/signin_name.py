# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sign-in page name: the one name the sign-in pages show (in the tab title and above the card), chosen by an
administrator in Security -> Sign-in page name (the user, 2026-12-08). It is its own setting, apart from the
organisation's name on the advisories (organisation.py), so an installation can sign advisories with its full name and
still show a scanner nothing it can recognise before sign-in.

Empty by default: the sign-in pages then show no name at all, only "Sign in" (anti-fingerprinting, neutral.py: no
product name and no organisation name for internet scanners to match).

Stored in data/signin_name.json ({"name": ...}, owner-only, written whole and swapped in).

  GET  /api/admin/signin-name   {name, max}: administrators (the 'settings' permission)
  POST /api/admin/signin-name   {name}: "" for none. The 'settings' permission, CSRF, a recent sign-in (the fresh
                                check, stepup.py RULES, kind "settings"); at most 120 characters, without < > or
                                control characters. Every change is in the audit log (signin_name_set), old and new.
The sign-in templates read it as `signin_name` (auth_base.html). Installed from features.py."""
import json
import os
import re
import threading

import reqjson
import stored_text

MAX_NAME = 120
FILE = "signin_name.json"
_BAD = re.compile(r"[<>\x00-\x1f\x7f]")


class SigninName:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def get(self):
        """The name, or "" (none set, or the file unreadable: the neutral page)."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                d = stored_text.load(fh)
        except (OSError, ValueError):
            return ""
        name = d.get("name") if isinstance(d, dict) else ""
        name = name if isinstance(name, str) else ""
        return "" if len(name) > MAX_NAME or _BAD.search(name) else name

    def save(self, name):
        with self.lock:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = f"{self.path}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"name": name}, fh)
            os.replace(tmp, self.path)


def clean(raw):
    """(name, "") with spaces tidied, or (None, why) when it cannot be used."""
    if raw is not None and not isinstance(raw, str):
        return None, "The name must be text."
    name = re.sub(r"\s+", " ", raw or "").strip()
    if len(name) > MAX_NAME or _BAD.search(name):
        return None, f"The sign-in page name: at most {MAX_NAME} characters, without < or >."
    return name, ""


def install(app, ctx):
    """ctx: base_dir, has_perm, csrf_ok, fresh, audit."""
    from flask import g, jsonify, request
    store = SigninName(os.path.join(ctx["base_dir"], "data", FILE))
    has_perm, csrf_ok, fresh, audit = ctx["has_perm"], ctx["csrf_ok"], ctx["fresh"], ctx["audit"]

    def me():
        return (getattr(g, "user", None) or {}).get("user", "")

    @app.context_processor
    def _signin_name():
        """For the sign-in pages: the name an administrator chose, or nothing."""
        return {"signin_name": store.get()}

    @app.route("/api/admin/signin-name", methods=["GET", "POST"])
    def api_admin_signin_name():
        if not me():
            return jsonify(error="Sign in again."), 401
        if not has_perm("settings"):
            return jsonify(error="The sign-in page name is for administrators (the 'settings' permission)."), 403
        if request.method == "GET":
            return jsonify(name=store.get(), max=MAX_NAME)
        if request.mimetype != "application/json" or not csrf_ok():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not fresh():
            return jsonify(error=ctx.get("old_session", str)("Sign in again first (sessions older than 12 hours can only view)."), reauth=True), 403
        b = reqjson.parsed()
        if not isinstance(b, dict) or "name" not in b:
            return jsonify(error="Give the sign-in page name, or leave it empty for none."), 400
        name, why = clean(b.get("name"))
        if name is None:
            return jsonify(error=why), 400
        old = store.get()
        if name != old:
            store.save(name)
            audit.add("signin_name_set", user=me(), target=name or "(none)",
                      detail=f"{old or '(none)'} -> {name or '(none)'}")
        return jsonify(name=store.get(), max=MAX_NAME)

    return {"store": store}
