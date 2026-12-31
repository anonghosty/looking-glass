# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The names the app gives every template, for a test's own server that draws them (give) or a plain drawing without one (fill): one place, so a new name is added once
(2026-12-29: one such server gave lg_external as a value, the templates call it, and every page of it answered 500).
A plain drawing has no Flask, so it lacks Flask's own names too: g, request (the same day: activity.html reads g).
check_signin_inline.py compares them with the app's own, by name and by kind (called or read). And why a page answered 500,
in a header, for sees_letters.answered. Not a check itself."""
import traceback

from sees_letters import SAID


def give(app, person):
    """person(): {"user", "role", "perms", "csrf"} of the request, "name" if another than the user."""
    import external_access
    import finding_rules
    import tlp
    external_access.install(app)
    tlp.install(app)
    app.jinja_env.globals.update({n: lambda *_a: "" for n in ("signin_js", "signin_css", "signin_land", "sn")},
                                 lg_findings_team=lambda perms: finding_rules.is_team(lambda p: p in (perms or ())),
                                 lg_beacon_unknown=lambda: "unmasked" in person()["perms"], lg_greeting=lambda: ("", "", "", False), lg_units=dict)

    @app.context_processor
    def names():
        p = person()
        return {"lg_user": p["user"], "lg_me": p["user"], "lg_name": p.get("name", p["user"]), "lg_role": p["role"], "lg_role_name": p["role"], "lg_csrf": p["csrf"],
                "lg_perms": sorted(p["perms"]), "lg_peace": False, "csp_nonce": "", "signin_name": ""}
    say_why(app)


def fill(env):
    """For a jinja2 Environment of a test's own, without a server: every name the app or Flask gives that it does not have yet. What the
    test set, and what it gives with a page, stays; the address of a file (url_for) needs a server, so the test sets its own."""
    from flask import Flask, g
    app = Flask("drawn-without-a-server")
    give(app, lambda: {"user": "", "role": "", "perms": set(), "csrf": ""})
    with app.test_request_context("/"):
        g.user = {"key": "0" * 64}
        names = dict(app.jinja_env.globals)
        for f in app.template_context_processors[None]:
            names.update(f())
    for name, value in names.items():
        env.globals.setdefault(name, value)


def say_why(app):
    """A page that breaks off says so: the error's last line, and where, in the header SAID."""
    @app.errorhandler(500)
    def broke(e):
        r, why = e.get_response(), e.original_exception
        if why is not None:
            at = traceback.extract_tb(why.__traceback__)[-1]
            words = f"{' '.join(traceback.format_exception_only(why)[-1].split())} ({at.filename}, line {at.lineno})"
            r.headers[SAID] = words[:400].encode("ascii", "replace").decode()
        return r
