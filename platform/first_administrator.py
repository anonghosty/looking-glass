# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The first administrator: one account no other administrator can remove (the user, 2026-12-21), so a new, malicious
administrator cannot shut out the person who set Looking Glass up.

The mark is data/users.json's "first_admin", the account's sign-in name, beside "users". It is set in two places only:
at the registration with the one-time setup code (auth.py), and by manage/manage_users.py on the server: first NAME, or
add NAME --admin when neither the accounts' file nor the audit log names an account. It is never worked out from dates, approvals or the audit log: an installation that has no mark says so, on Admin and in
the bell, until someone runs that command. An older version keeps the entry when it saves the file, and ignores it.

refusal() is the one rule. Every route that can end or change another account's access asks it (auth.py: the account
actions and ending a session; stepup.py: the passkey reset). It refuses whatever is not listed in ALLOWED, so an action
added later is refused until someone decides otherwise. Each refused try is an audit entry and rings the bell.
"""
import json
import os
import threading
import time

from flask import jsonify

KEY = "first_admin"
ALLOWED = ("restore",)          # Enable: gives access back, never takes it
OWN = ("kick", "session")       # on their own account they may also end their own sessions
WORDS = {"role": "change the role of", "revoke": "disable", "delete": "delete", "approve": "approve again",
         "reset_mfa": "reset the authenticator of", "allow_reset": "allow a password reset for",
         "kick": "end the sessions of", "session": "end a session of", "passkeys": "remove the passkeys of"}
REFUSED = "This is the first administrator. Only a command on the server can remove or change this account. "
WAY = {"allow_reset": "passwd NAME", "reset_mfa": "mfa NAME", "passkeys": "passkeys NAME",       # else: first
       "kick": "passwd NAME", "session": "passwd NAME"}             # a new password ends every session
TRIES, TRIES_KEEP_S, TRIES_MAX = "first_admin_refused.json", 7 * 86400, 100


def command(what):
    """The server command as it is typed, with the account it must run as, for both kinds of installation."""
    script = f"platform/manage/manage_users.py {what}"
    return (f"Guided installation: ~/looking-glass/{script} - manual installation: sudo -u lookingglass "
            f"/opt/looking-glass/src/{script}")


NOBODY = ("No first administrator is marked yet, so nobody is protected: an administrator can remove any other (only the "
          "last one always stays). Run this once on the server, with the sign-in name in place of NAME. "
          + command("first NAME"))
STUCK = ("The first administrator's account is disabled or waiting for approval, so they cannot sign in. Run this on the server, "
         "with their sign-in name in place of NAME: it makes the account active again. " + command("first NAME"))
# what to do about a refused try that nobody expected: a person's account, or the automation key (auth.py makes a new one at
# the start when the file is not there, and reads it only then)
PERSON_NEXT = "that account may be in the wrong hands: disable it and read its entries in the audit log."
KEY_NEXT = ("someone on the server has the automation key: remove data/automation.key and restart Looking Glass, which makes "
            "a new one, and read the audit log for what else was done with it.")
_lock = threading.Lock()


def admins(data):
    """The active administrators in the accounts file's data, without the security retest's own accounts."""
    from auth import TEST_PREFIX
    return sorted(n for n, u in (data.get("users") or {}).items() if isinstance(u, dict) and u.get("role") == "admin"
                  and u.get("status") == "active" and not n.startswith(TEST_PREFIX))


def name_of(data):
    """The first administrator's sign-in name, or "" when none is marked (or the marked account is gone or no longer an
    administrator, which only an older version or a hand edit can do)."""
    name = data.get(KEY)
    u = (data.get("users") or {}).get(name) if isinstance(name, str) else None
    return name if isinstance(u, dict) and u.get("role") == "admin" else ""


def nobody(data):
    """What to say while there are administrators and none is marked, else ""."""
    return NOBODY if admins(data) and not name_of(data) else ""


def stuck(data):
    """What to say while the marked account is not active, else "": an older version, which does not know the mark, can
    disable it, or send it back to waiting. Nobody may approve it here (that sets a role): the server command frees it."""
    name = name_of(data)
    return STUCK if name and data["users"][name].get("status") != "active" else ""


def refused_text(action):
    """The refusal in words, with the server command that does what was asked."""
    return REFUSED + command(WAY.get(action, "first"))


def refusal(users, audit, who, name, action):
    """None when `who` (the request's g.user) may do this to the account, else the 403 answer, written down and told."""
    users.all()                                 # reads the file again when it changed
    if not name or name != name_of(users.data) or action in ALLOWED:
        return None
    if action in OWN and who.get("user") == name and not who.get("automation"):
        return None
    action = action if isinstance(action, str) else ""
    what = WORDS.get(action, "change")
    audit.add("first_admin_refused", user=who.get("user"), target=name, detail=f"tried to {what} the first administrator"
              + (" (with the automation key)" if who.get("automation") else ""))
    _note(os.path.dirname(users.path), "" if who.get("automation") else who.get("user", ""), what)
    return jsonify(error=refused_text(action)), 403


def _tries(data_dir, now):
    """The refused tries of the last 7 days, oldest first."""
    try:
        with open(os.path.join(data_dir, TRIES), encoding="utf-8") as f:
            events = json.load(f)["events"]
        return [e for e in events if now - float(e["at"]) < TRIES_KEEP_S]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def _note(data_dir, by, what):
    """One refused try (by: the person's sign-in name, "" for the automation key), kept 7 days for the bell. Best effort:
    the audit log holds the same."""
    from auth import _secure_write
    now = time.time()
    with _lock:
        events = [*_tries(data_dir, now), {"by": by, "what": what, "at": round(now, 3)}]
        try:
            _secure_write(os.path.join(data_dir, TRIES), {"events": events[-TRIES_MAX:]})
        except OSError:
            pass


def bell(data_dir, data, now, named, day_start):
    """The administrators' bell items: refused tries of the last 7 days (one alert, back with each new try), and that no
    first administrator is marked. named(name, account) is how an alert names a person (system_alerts._who)."""
    out = []
    tries = _tries(data_dir, now)
    if tries:
        last = tries[-1]
        by, at = str(last.get("by") or ""), float(last["at"])
        who = named(by, (data.get("users") or {}).get(by)) if by else "The automation key"
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(at))
        more = f" {len(tries)} tries in the last 7 days." if len(tries) > 1 else ""
        out.append({"key": f"first-admin-refused:{round(at * 1000)}", "problem": True,
                    "title": "Someone tried to act against the first administrator",
                    "text": (f"{who} tried to {last.get('what') or 'change'} the first administrator at {when}. It was "
                             f"refused.{more} If nobody expected this, {PERSON_NEXT if by else KEY_NEXT}"),
                    "at": at, "link": "/admin", "perms": ("users",)})
    text = nobody(data) or stuck(data)
    if text:
        kind, title = (("stuck", "The first administrator cannot sign in") if text == STUCK
                       else ("nobody", "No first administrator is marked"))
        out.append({"key": f"first-admin-{kind}:{round(day_start(now))}", "problem": True, "title": title,
                    "text": text + " This reminder comes every day until then.", "at": day_start(now), "link": "/admin", "perms": ("users",)})
    return out
