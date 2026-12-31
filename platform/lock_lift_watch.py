# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The administrators' bell when a sign-in lock was lifted from an address that was itself locked (2026-12-21).

LG Activity > Access locks may be used from a locked address, with a fresh code or passkey (stepup.py). Whoever holds an
administrator's open session there would do the same, so every such lift rings for 7 days. Kept that long in
data/lock_lifts.json (owner only; auth.py prunes it with the sessions): who, what kind of lock, what kind of address,
when. No address and no other account's name: the audit log has the lock itself."""
import json
import os
import threading
import time

import kept_aside

FILE = "lock_lifts.json"
SHOW_S = 7 * 86400
KEEP = 200
_LOCK = threading.Lock()


def _lifts(data):
    return [{**r, "at": float(r["at"])} for r in data["lifts"]]


def _rows(data_dir, file=FILE):
    try:
        with open(os.path.join(data_dir, file), encoding="utf-8") as f:
            return _lifts(json.load(f))
    except (OSError, ValueError, KeyError, TypeError):
        return []


def kept(data_dir, file, now):
    """The rows of this file from the last 7 days (much_viewed.py keeps its own the same way)."""
    return [r for r in _rows(data_dir, file) if now - r["at"] < SHOW_S]


def _write(data_dir, rows, file=FILE):
    path = os.path.join(data_dir, file)
    try:
        kept_aside.before_write(path, _lifts)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"lifts": rows}, f)
        os.replace(path + ".tmp", path)
    except OSError:
        pass


def prune(data_dir, now=None, file=FILE):
    """Take the rows older than 7 days off the disk; nothing old: nothing written."""
    now = now or time.time()
    with _LOCK:
        rows = kept(data_dir, file, now)
        if len(rows) < len(_rows(data_dir, file)):
            _write(data_dir, rows, file)


def keep(data_dir, file, row, now):
    """One more row. A disk that cannot be written loses the bell only: the audit entry is made before this."""
    with _LOCK:
        _write(data_dir, [*kept(data_dir, file, now), row][-KEEP:], file)


def note(data_dir, user, what, place, now=None):
    """One lift."""
    now = now or time.time()
    keep(data_dir, FILE, {"user": user, "what": what, "place": place, "at": now}, now)


def _way_out(user, first, command):
    """How the other administrators end that session. On Admin nobody can for the first administrator: a server command."""
    if not first or user != first:
        return "end it on the Admin page (Kick) and have the password changed. The audit log says which lock."
    return ("only a command on the server ends it, as they are the first administrator. The audit log says which lock. Run "
            "this with their sign-in name in place of NAME: it asks for a new password and ends their sessions. " + command)


def bell(data_dir, who, when, now, first, command):
    """The bell items. who(sign-in name) and when(time) give the words shown; first: the first administrator's sign-in name
    ("" when none is marked); command: the server command that ends their sessions (system_alerts.py)."""
    return [{"key": f"lock-lift:{round(r['at'] * 1000)}", "problem": True,
             "title": "A sign-in lock was lifted from a locked address",
             "text": (f"{who(r.get('user'))} lifted {r.get('what')} at {when(r['at'])}, from an address that was locked itself "
                      f"({r.get('place')}). If this was not them, someone else is using their open session: "
                      + _way_out(r.get("user"), first, command)),
             "at": r["at"], "link": "/activity#locked", "perms": ("users",)} for r in kept(data_dir, FILE, now)]
