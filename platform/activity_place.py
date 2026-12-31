# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where this Looking Glass stands on the map of LG Activity (the user, 2026-12-29): a name and two numbers that an administrator
types. It is never looked up, here or outside, and no page or answer has it but LG Activity's, for administrators and the auditor,
never in demo mode.

Kept in data/activity_place.json (run-time data, owner-only file).
API, administrators only (permission 'settings'): GET /api/admin/activity/place, and POST {name, lon, lat} or {remove: true} with the
page's token and a recent sign-in. A change is one entry in the audit log, without the place.
Installed by activity.py: install(app, ctx, place)."""
import json
import math
import os
import threading

from flask import g, jsonify

import reqjson
from findings import write_json

FILE = "activity_place.json"
NAME_MAX = 80
WRONG = ("Enter a place name.", "Enter a longitude between -180 and 180 and a latitude between -90 and 90.")


def _degrees(v, most):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or abs(v) > most:
        raise ValueError(WRONG[1])
    return round(float(v), 4)


def checked(d):
    """{"name", "at": [longitude, latitude]} of what was typed; ValueError with one of WRONG otherwise."""
    name = d.get("name")
    name = " ".join("".join(c if c.isprintable() else " " for c in name).split())[:NAME_MAX].strip() if isinstance(name, str) else ""
    if not name:
        raise ValueError(WRONG[0])
    return {"name": name, "at": [_degrees(d.get("lon"), 180), _degrees(d.get("lat"), 90)]}


class Place:
    def __init__(self, data_dir):
        self.path, self.lock = os.path.join(data_dir, FILE), threading.Lock()

    def get(self):
        """The place, or None: not set, or a file that cannot be used."""
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return checked({"name": d["name"], "lon": d["at"][0], "lat": d["at"][1]})
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            return None

    def set(self, place):
        with self.lock:
            if place is not None:
                write_json(self.path, place)
            elif os.path.exists(self.path):
                os.remove(self.path)


def install(app, ctx, place):
    """ctx: has_perm, csrf_ok, fresh, old_session, audit, public_demo."""
    def refused():
        if not ctx["has_perm"]("settings"):
            return jsonify(error="For administrators."), 403
        if ctx["public_demo"]():
            return jsonify(error="Not available in demo mode."), 403
        return None

    @app.route("/api/admin/activity/place", methods=["GET"])
    def api_activity_place():
        return refused() or jsonify(place=place.get())

    @app.route("/api/admin/activity/place", methods=["POST"])
    def api_activity_place_set():
        if (no := refused()) is not None:
            return no
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        body = reqjson.obj()
        try:
            new = None if body.get("remove") is True else checked(body)
        except ValueError as e:
            return jsonify(error=next((w for w in WRONG if w == str(e)), WRONG[0])), 400      # our own words, never an error's
        place.set(new)
        ctx["audit"].add("activity_place", user=(getattr(g, "user", None) or {}).get("user", ""), target="LG Activity", detail="set" if new else "removed")
        return jsonify(ok=True, place=new)
