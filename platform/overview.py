# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Overview of every role, and the map's own address (the maintainer, 2026-12-02: "localhost 5000 and overview
should be overview"; the pages named as their buttons are: "network-communications").

  /                         the Overview: for roles that see the platforms ('view') the platforms' overview (index.html
                            in overview mode, with "Your pages"); for the others overview.html ("Your pages")
  /overview                 the same Overview ('view' roles: a 302 to "/", one address)
  /?intro=1                 the old Overview address: a 302 to "/" (links and bookmarks)
  /?<anything else>         an old map link (filters in the query, e.g. unusual.py's stored links): a 302 to
                            /network-communications with the query kept
  /network-communications   the map (index.html in map mode); 'view' roles only

One page, two modes: the server decides the mode from the path and passes it to the page (page_mode); the page never
decides it alone. index.html (the map's script and its Mapbox token) is only ever rendered for a role with 'view':
auth.py's request guard checks "/" as /overview for the others, and these routes check 'view' again themselves.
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
        if not hp("view"):
            return render_template("overview.html")
        return page("overview")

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
