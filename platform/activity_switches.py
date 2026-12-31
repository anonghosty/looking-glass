# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The two switches of LG Activity, Abuse protection (the user, 2026-12-29): the automatic lock (abuse_gate.py) and the alerts of the
administrators' bell (activity_bell.py). An administrator may switch the lock on from the page, off only on the server; the alerts both
ways, and while they are off after having been on, every administrator's bell says so (system_alerts.py).

Kept in data/activity_switches.json (owner-only, in the backup): for each the state, since when, and who, by sign-in name; pages show
the display name. Everybody asks STORE, which reads the file again when it changed, so a switch holds at once, for every worker and
after a restart.

A value in .env (ABUSE_LOCK, ACTIVITY_BELL) wins, and the page then has no button. The process that serves writes it into the file at
its start (take_over): when the line goes again, the state stays as it was. So ABUSE_LOCK=0 and a restart is the one step that turns the
lock off.

A file that cannot be read: the last known state stays. After a start with such a file nothing is known, and both count as on (the user, 2026-12-29): the file
is there only because somebody switched something, and a protection never goes off by damage. The bell says so every day until it can be read.

API, administrators only (permission 'settings'): POST /api/admin/activity/protection {what: "lock" or "bell", to: true or false} with the
page's token and a recent sign-in. Installed by activity.py."""
import json
import logging
import math
import os
import threading
import time

from flask import g, jsonify

import filesig
import reqjson
import switches
from findings import write_json

FILE = "activity_switches.json"
SETTING = {"lock": "ABUSE_LOCK", "bell": "ACTIVITY_BELL"}
NAME = {"lock": "Automatic lock", "bell": "Alerts"}
PAGE = "LG Activity, Abuse protection"
ON_SERVER = "Can be switched off on the server only: ABUSE_LOCK=0 in its settings file (.env), then a restart."
FIXED = "Set in the server's settings file (.env): {}. Without that line it is switched here."
NO_LIMIT = "No limit is set (ABUSE_PER_SECOND=0), so there is nobody to lock."
LATEST = 1e11                                # no time in the file is later: what comes after it no date can show
_log = logging.getLogger("looking-glass")


def fixed(what, env=None):
    """Whether the settings file has a value for it. Empty is none."""
    return bool(str((os.environ if env is None else env).get(SETTING[what]) or "").strip())


def _row(d):
    """One switch as the file has it; ValueError for anything else."""
    on, at, by = d["on"], d["at"], d["by"]
    if not isinstance(on, bool) or isinstance(at, bool) or not isinstance(at, (int, float)) or not math.isfinite(at) or not 0 <= at < LATEST or not isinstance(by, str):
        raise ValueError("no switch")
    return {"on": on, "at": at, "by": by}


class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.open("")

    def open(self, data_dir):
        with self.lock:
            self.path = os.path.join(data_dir, FILE) if data_dir else ""
            self.seen, self.rows, self.damaged = None, {}, False

    def _read(self):
        with open(self.path, encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            raise ValueError("no switches")
        return {w: _row(d[w]) for w in SETTING if w in d}

    def _look(self):
        """The file as it is now, read when it changed, and each time while it cannot be read. One that is gone after it was read counts
        as one that cannot be read."""
        if not self.path:
            return
        seen = ()                            # no sign of a file
        try:
            seen = filesig.sig(self.path)
        except FileNotFoundError:
            if self.seen is None:            # never there: nobody switched anything
                return
        except OSError:
            pass
        if seen == self.seen and not self.damaged:
            return
        try:
            self.rows, damaged = self._read(), False
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            damaged = True
            if self.seen is None:            # the first look: nothing is known
                self.rows = {w: {"on": True, "at": 0, "by": ""} for w in SETTING}
            if not self.damaged:
                _log.error("LG Activity: data/%s cannot be read, so the last known state stays", FILE)
        self.seen, self.damaged = seen, damaged

    def _write(self, rows):
        write_json(self.path, rows)
        self._look()

    def on(self, what, env=None):
        if fixed(what, env):
            return switches.on(SETTING[what], env)
        with self.lock:
            self._look()
            return self.rows.get(what, {}).get("on", False)

    def kept(self, what):
        """What the file says of it: {on, at, by}, or None when nobody ever switched it."""
        with self.lock:
            self._look()
            return self.rows.get(what)

    def broken(self):
        with self.lock:
            self._look()
            return self.damaged

    def set(self, what, to, by):
        """False when it is so already. OSError: it could not be written, and nothing changed."""
        with self.lock:
            self._look()
            if self.rows.get(what, {}).get("on", False) is to and not self.damaged:
                return False
            self._write({**self.rows, what: {"on": to, "at": int(time.time()), "by": by}})
            return True

    def take_over(self, env=None):
        """What the settings file says, into the file, by the process that serves, at its start: the settings file is read only then."""
        said = {w: switches.on(SETTING[w], env) for w in SETTING if fixed(w, env)}
        with self.lock:
            self._look()
            new = {w: {"on": on, "at": int(time.time()), "by": ""} for w, on in said.items() if on is not self.rows.get(w, {}).get("on", False)}
            if self.path and (new or (said and self.damaged)):
                try:
                    self._write({**self.rows, **new})
                except OSError:
                    _log.warning("LG Activity: data/%s cannot be written: without its line in .env a switch goes back to what it was", FILE)

    def allowed(self, limited, env=None):
        """({switch: the states the page may switch it to}, {switch: why it may not}). limited: whether requests are counted at all."""
        may, why = {}, {}
        for w, name in SETTING.items():
            no = NO_LIMIT if w == "lock" and not limited else FIXED.format(name) if fixed(w, env) else ""
            may[w] = [] if no else [True] if w == "lock" else [True, False]
            why[w] = no or (ON_SERVER if w == "lock" else "")
        return may, why

    def off_since(self, env=None):
        """The alerts are off after having been on: {at, by}, at 0 when no file could be written, by "" for the settings file. Else None."""
        row = self.kept("bell")
        if not row or self.on("bell", env):
            return None
        return {"at": 0, "by": ""} if row["on"] else row


STORE = Store()


def offered(ctx):
    """STORE.allowed for the page (activity.py) and for the route: one answer for both, so neither offers what the other would not do.
    ctx["gate"]: abuse_gate.Gate.state; without it nobody can say whether a limit is set, and the lock is offered."""
    state = ctx["gate"]() if "gate" in ctx else {"per_second": 1}
    return STORE.allowed(bool(state and state["per_second"]))


def install(app, ctx):
    """ctx: has_perm, csrf_ok, fresh, old_session, audit, public_demo, data_dir, serving, gate (abuse_gate.Gate.state)."""
    STORE.open(ctx["data_dir"])
    if ctx.get("serving"):
        STORE.take_over()

    @app.route("/api/admin/activity/protection", methods=["POST"])
    def api_activity_protection():
        if not ctx["has_perm"]("settings"):
            return jsonify(error="For administrators."), 403
        if ctx["public_demo"]():
            return jsonify(error="Not available in demo mode."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        body = reqjson.obj()
        what, to = body.get("what"), body.get("to")
        if not isinstance(what, str) or what not in SETTING or not isinstance(to, bool):
            return jsonify(error="Name the switch, and on or off."), 400

        def note(event, detail):
            ctx["audit"].add(event, user=(getattr(g, "user", None) or {}).get("user", ""), target="LG Activity", detail=detail)
        word = {True: "on", False: "off"}
        may, why = offered(ctx)
        if to not in may[what]:
            note("activity_switch_refused", f"{NAME[what]}: asked for {word[to]}, stays {word[STORE.on(what)]}")
            return jsonify(error=why[what]), 403
        was = STORE.on(what)
        try:
            changed = STORE.set(what, to, (getattr(g, "user", None) or {}).get("user", ""))
        except OSError:
            _log.exception("LG Activity: data/%s could not be written", FILE)
            return jsonify(error="It could not be written on the server. Nothing was changed."), 500
        if changed:
            note("activity_switched", f"{NAME[what]}: {word[was]} to {word[to]}")
        return jsonify(ok=True, what=what, on=to)
