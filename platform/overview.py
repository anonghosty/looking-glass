# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Overview of every role, and the map's own address (the maintainer, 2026-12-02: "localhost 5000 and overview
should be overview"; the pages named as their buttons are: "network-communications").

  /                         the Overview of every role: overview.html, its own page with no map under it (the user,
                            2026-12-09: "the layout of the researcher it is the correct layout and it was supposed to be
                            done same for admin and other roles"). Roles that see the platforms ('view') also get the
                            day's figures, the reports monitored and the Glossary on it (static/js/overview-platforms.js)
  /overview                 the same Overview ('view' roles: a 302 to "/", one address)
  /?intro=1                 the old Overview address: a 302 to "/" (links and bookmarks)
  /?<anything else>         an old map link (filters in the query, e.g. unusual.py's stored links): a 302 to
                            /network-communications with the query kept
  /network-communications   the map (index.html in map mode, no Overview inside it); 'view' roles only

index.html (the map's script and its Mapbox token) is only ever rendered for a role with 'view', and only at
/network-communications: auth.py's request guard checks "/" as /overview for the others, and these routes check 'view'
again themselves.
Peace of mind (auth.py): "/" is allowed, /network-communications is redirected to "/". Nothing but the pages: no data,
no address. Installed from app.py."""
from flask import abort, redirect, render_template, request


def install(app, ctx):
    """ctx: has_perm(p), platform_page(mode) (index.html in "overview" or "map" mode)."""
    hp, page = ctx["has_perm"], ctx["platform_page"]

    @app.route("/")
    def index():
        if request.args.get("intro") == "1":          # the old Overview address
            return redirect("/", 302)
        if request.query_string:                      # an old map link ("/?source=…", stored in findings): the map, query kept
            return redirect("/network-communications?" + request.query_string.decode("latin-1"), 302)
        return render_template("overview.html")      # every role: the map is not loaded under the Overview

    @app.route("/overview")
    def overview_page():
        if hp("view"):
            return redirect("/", 302)
        return render_template("overview.html")

    @app.route("/network-communications")
    def network_communications():
        if not hp("view"):                            # the guard refuses it first; never the map page without 'view'
            abort(403)
        return page("map")
