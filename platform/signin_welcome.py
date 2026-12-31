# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Right after signing in (the user, 2026-11-19): /welcome dives deep into the globe to pitch black, the Looking Glass
logo draws itself, and the loading screen opens the page the sign-in was for (templates/welcome.html, static/js/welcome.js).

auth.start_session sends a new session here. The page is behind the sign-in (it is not one of auth.PUBLIC_PATHS): someone
not signed in is sent to the sign-in page and never sees the product's logo (anti-fingerprinting). Which page opens next
stands in no web address: page_asked.py knows it from before the sign-in. When it knows none, welcome.js asks with a POST
whether the page this person's ended session was on may open; the answer is that page or the start page, and changes nothing.
Installed from features.py."""
from flask import abort, g, jsonify, redirect, render_template, request

import reqjson


def install(app, ctx):
    """ctx: asked (page_asked.Asked), csrf_ok."""
    asked = ctx["asked"]

    @app.route("/welcome", methods=["GET", "POST"])
    def signin_welcome():
        if not getattr(g, "user", None) or g.user.get("automation"):
            return redirect("/login")
        if request.method == "POST":
            if not ctx["csrf_ok"]() or request.mimetype != "application/json":
                abort(403)
            return jsonify(place=asked.judge(reqjson.body().get("place")))
        resp = app.make_response(render_template("welcome.html", place=asked.page_of(g.user.get("key"))))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return {"route": "/welcome"}
