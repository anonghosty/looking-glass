# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The data folder's own mode, checked when the service starts (tracking row 34v): deploy/install.sh makes data/ 0700
(the installation's account only), but a data/ made by code without a mode, or changed by hand, can be 0755, so every
account on the computer may read users, sessions and the audit log.

at_start(data_dir) is called once by system_alerts.note_start (the service starting, app.py): it looks at data/ without
following a link and writes one warning line in the service log when it is more open than 0700. bell(base_dir, now)
gives the administrators' bell item while data/ is still more open than 0700 (looked at again on each call, so it goes
as soon as someone runs chmod 700 data; no restart needed). It never changes the mode itself and never raises.
"""
import logging
import os
import stat
import threading
import time

WANT = 0o700
_STATE = {"at": None, "mode": None}           # the check at start: when, and the mode it found (None: not looked)
_LOCK = threading.Lock()


def look(data_dir):
    """(mode, why): data/'s permission bits and '' when it is 0700 or tighter; why says what is wrong otherwise.
    (None, why) when it is not there, not a folder, or a link."""
    try:
        st = os.lstat(data_dir)
    except FileNotFoundError:
        return None, "not there"
    except (OSError, ValueError) as e:
        return None, f"not looked at: {type(e).__name__}"
    if stat.S_ISLNK(st.st_mode):
        return None, "a link, not a folder"
    if not stat.S_ISDIR(st.st_mode):
        return None, "not a folder"
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        return mode, f"mode {mode:04o}, more open than {WANT:04o}"
    return mode, ""


def at_start(data_dir, now=None, log=None):
    """The check at start: kept for the bell, one log line when data/ is more open than 0700. Never raises."""
    try:
        mode, why = look(data_dir)
        with _LOCK:
            _STATE["at"], _STATE["mode"] = float(now or time.time()), mode
        if why and mode is not None:
            (log or logging.getLogger("looking-glass.system_alerts")).warning(
                "data folder %s: %s; every account on this computer may read it. Fix: chmod 700 %s",
                data_dir, why, data_dir)
        return mode, why
    except Exception:                                 # noqa: BLE001  a start never fails over this check
        return None, "not checked"


def bell(base_dir, now=None):
    """The administrators' bell: one item while data/ is more open than 0700. Its key carries the mode and the time of
    the start check, so a cleared item comes back at the next start or when the mode changes."""
    now = float(now or time.time())
    mode, why = look(os.path.join(base_dir, "data"))
    if not why or mode is None:
        return []
    with _LOCK:
        started = _STATE["at"]
    since = round(started) if started else int(now - now % 86400)
    return [{"key": f"data-mode-open:{mode:04o}:{since}", "problem": True,
             "title": "The data folder is open to other accounts",
             "text": (f"data/ in the platform folder has {why}, so every account on this computer may read the "
                      "accounts, the sessions and the audit log. In the platform folder, as the installation's account, "
                      "run: chmod 700 data. This goes once it is done; nothing needs a restart."),
             "at": float(started or now - now % 86400), "link": "/settings#monitor", "perms": ("settings",)}]
