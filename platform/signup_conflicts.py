# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sign-ups that used a name or e-mail address that already has an account (security review, 2026-11-28).

The sign-up page gives such a sign-up the same steps and the same last page as any other ("waiting for an
administrator"), so it never tells a visitor which names or e-mail addresses have accounts; no account is made. The
administrators are told instead: here (data/signup_conflicts.json, the last 200, readable by the service only), in the
bell (system_alerts.py) and in the audit log. A real person can then be given a sign-up link (Admin page, Add a person);
many of them in a short time means someone is testing names.
"""
import fcntl
import json
import math
import os
import threading
import time

# the newest entries kept: at least the sign-up limit of 100 waiting (auth.py), so that these alone can fill it and a
# full limit refuses every sign-up alike (security review, 2026-11-28: with 50, a full file let a taken name drop an
# entry while a free one added a waiting account, and the limit told them apart)
KEEP = 200
_lock = threading.Lock()


def _path(data_dir):
    return os.path.join(data_dir, "signup_conflicts.json")


def _at(r):
    """An entry's time as a number, else None (a row whose "at" is not a number is skipped, never an exception: one
    bad row made every /register a 500, 2026-11-29)."""
    v = r.get("at")
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except OverflowError:                              # an int too large for a float
        return None
    # NaN, and +/-Infinity too (review 2026-11-29: json reads "Infinity", and int() of it made the Admin list a 500)
    return f if math.isfinite(f) else None


def recent(data_dir, days=7, now=None):
    """The entries of the last `days` days, oldest first: [{"at", "reason", "full_name", "email", "username"}]
    ("username": the sign-in name typed; missing in entries recorded before 2026-11-29)."""
    now = now or time.time()
    try:
        with open(_path(data_dir), encoding="utf-8") as f:
            rows = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    return [r for r in rows if isinstance(r, dict) and _at(r) is not None and now - _at(r) <= days * 86400]


def record(data_dir, reason, full_name, email, now=None, username=""):
    """One sign-up that used a taken name ("name") or e-mail address ("email"), with the sign-in name typed
    (`username`: shown only in the Admin page's list, the agreed place for sign-in names). Never raises: a failure here
    must not change what the visitor sees (the reply would then differ from a free name's)."""
    try:
        # one writer at a time across the service's processes too (WORKERS > 1; review 2026-11-30: the thread lock alone
        # let two processes lose an entry, and their one shared temp name could put a garbled file in place): a file
        # lock beside the list around the read-modify-write, and a temp file of this process's own
        with _lock, open(os.path.join(data_dir, "signup_conflicts.lock"), "a",
                         opener=lambda p, fl: os.open(p, fl, 0o600)) as lk:
            fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
            try:
                with open(_path(data_dir), encoding="utf-8") as f:
                    rows = json.load(f)
                if not isinstance(rows, list):
                    rows = []
            except (OSError, ValueError):
                rows = []
            rows.append({"at": int(now or time.time()), "reason": "email" if reason == "email" else "name",
                         "full_name": str(full_name or "")[:120], "email": str(email or "")[:254], "username": str(username or "")[:64]})
            rows = rows[-KEEP:]
            tmp = f"{_path(data_dir)}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(rows, f, indent=1)
            os.replace(tmp, _path(data_dir))
        return True
    except OSError:
        return False
