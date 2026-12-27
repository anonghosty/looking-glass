#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The notification bell never says "up to date" without a good answer (n18; the user, 2026-12-08: "its back now thats
a bug"; the architect's A1-A6). No database, no service: a made-up findings store and a made-up system_alerts.

A1 the system's state (system_ok) and its fixed words only for people who get system items; for anyone else the
   system's alerts are not even read (for_user(..., current=False)).
A2 a failed read: fixed words only, never the exception's text; one log line per reason per 10 minutes, without the
   sign-in name; the remembered reasons are bounded.
A3 the page marks the bell when system_ok is false (sys-fail, "!").
A4 POST /api/notifications/clear with a failed read clears nothing, findings' part included, and says so (503).
A5 the page sends no request while hidden and never two at once.
A6 the bell's page script builds everything as elements: no innerHTML, no HTML parsing.
Run: .venv/bin/python tests/check_bell_answers.py"""
import atexit
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import time

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
os.environ.setdefault("LG_QUIET", "1")
import flask  # noqa: E402
from flask import Flask  # noqa: E402

import notifications as N  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


ME, OTHER = "lg-test-ada", "lg-test-bob"
SECRET_TEXT = "made-up-internal-path /srv/x/status.json"


class _F:
    lock = threading.Lock()
    data = {"items": {"1": {"id": "1", "participants": [ME], "status": "open", "title": "A finding",
                            "history": [{"user": OTHER, "at": time.time(), "kind": "reply", "comment": "made up"}]}}}

    def _load(self):
        pass


class FakeSystem:
    def __init__(self):
        self.fail, self.fail_personal, self.calls, self.cleared = None, False, [], []

    def for_user(self, user, now=None, has_perm=None, current=True):
        self.calls.append(current)
        if self.fail and (current or self.fail_personal):       # the system's state fails; their own alerts only if asked
            raise self.fail(SECRET_TEXT)
        return [{"id": "sys:disk", "number": "System", "case": False, "network": "", "title": "Disk", "status": "system",
                 "status_label": "Needs a look", "by": "Looking Glass", "text": "t", "updates": 1, "at": time.time(),
                 "when": "", "waiting": True, "link": "/settings"}] if current else []

    def clear(self, user, ids):
        self.cleared.append(list(ids))
        return len(ids)


SYS = FakeSystem()
PERMS = {"perms": set()}
app = Flask("bell")
_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

base = _tmp(tempfile.mkdtemp(prefix="lg-test-bell-"))
seen = N.install(app, {"base_dir": base, "findings": _F(), "has_perm": lambda p: p in PERMS["perms"],
                       "csrf_ok": lambda: True, "people_name": lambda u: "Bob", "labels": lambda s: s, "system": SYS})


def get(perms):
    PERMS["perms"] = set(perms)
    with app.test_request_context("/api/notifications"):
        flask.g.user = {"user": ME}
        r = app.view_functions["api_notifications"]()
    return (r[0].get_json(), r[1]) if isinstance(r, tuple) else (r.get_json(), 200)


def post_clear(perms, body):
    PERMS["perms"] = set(perms)
    with app.test_request_context("/api/notifications/clear", method="POST", json=body):
        flask.g.user = {"user": ME}
        r = app.view_functions["api_notifications_clear"]()
    return (r[0].get_json(), r[1]) if isinstance(r, tuple) else (r.get_json(), 200)


records = []


class Catch(logging.Handler):
    def emit(self, rec):
        records.append(rec.getMessage())


logging.getLogger("looking-glass.notifications").addHandler(Catch())

print("A1 the system's state only for people who get system items")
d, _ = get(("settings",))
ok("an administrator: system_ok true, the system's alert listed", d.get("system_ok") is True and any(i["id"] == "sys:disk" for i in d["items"]), d)
for p in ("users", "management", "advisory", "audit"):
    d, _ = get((p,))
    ok(f"'{p}' gets the system's state too", d.get("system_ok") is True and SYS.calls[-1] is True)
SYS.calls.clear()
d, _ = get(("findings",))
ok("an analyst: no system_ok, no system note, the system's alerts not read (current=False)",
   "system_ok" not in d and "system_note" not in d and SYS.calls == [False], (d.keys(), SYS.calls))
ok("...their finding is still there", any(i["id"] == "1" for i in d["items"]))
ok("SYSTEM_PERMS names every permission a system alert names (settings, users, management, advisory, audit)",
   set(N.SYSTEM_PERMS) == {"settings", "users", "management", "advisory", "audit"})


def named_perms():
    """Every permission named in a written "perms": (...) tuple in the platform's code (tests and folders that are
    not the platform's own left out): a new alert for another role must be added to SYSTEM_PERMS, or its readers
    would never get it (the architect's note 2, n18b)."""
    import ast
    out = {}
    skip = {"tests", "backups", ".venv", ".venvs", "node_modules", "__pycache__", "data", "live_edits"}
    for root, dirs, files in os.walk(PLAT):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            if not f.endswith(".py"):
                continue
            p = os.path.join(root, f)
            try:
                tree = ast.parse(open(p, encoding="utf-8").read())
            except (SyntaxError, UnicodeDecodeError, OSError):
                continue
            for n in ast.walk(tree):
                if isinstance(n, ast.Dict):
                    for k, v in zip(n.keys, n.values):
                        if isinstance(k, ast.Constant) and k.value == "perms" and isinstance(v, (ast.Tuple, ast.List)):
                            for e in v.elts:
                                if isinstance(e, ast.Constant) and isinstance(e.value, str):
                                    out.setdefault(e.value, set()).add(os.path.relpath(p, PLAT))
    return out


named = named_perms()
ok("every permission a written \"perms\" tuple names is in SYSTEM_PERMS (else its alerts would never be read)",
   named and set(named) <= set(N.SYSTEM_PERMS), {k: sorted(v) for k, v in named.items() if k not in N.SYSTEM_PERMS})

print("\nA2 a failed read: fixed words, no exception text, a bounded log")
SYS.fail = OSError
records.clear()
N._log_last.clear()
d, st = get(("settings",))
ok("an administrator: system_ok false and the fixed words", st == 200 and d.get("system_ok") is False
   and d.get("system_note") == N.SYSTEM_FAIL_WORDS, d)
ok("...the finding is still listed, never an empty 'up to date' answer", any(i["id"] == "1" for i in d["items"]))
ok("...no exception text anywhere in the answer", SECRET_TEXT not in json.dumps(d) and "OSError" not in json.dumps(d))
ok("one log line, the class name only, no sign-in name, no exception text",
   len(records) == 1 and "OSError" in records[0] and ME not in records[0] and SECRET_TEXT not in records[0], records)
get(("settings",))
get(("settings",))
ok("...not again within 10 minutes for the same reason", len(records) == 1, records)
ok("...again after 10 minutes", N.log_once("OSError", now=time.time() + N.LOG_EVERY_S + 1) and len(records) == 2)
SYS.fail = ValueError
get(("settings",))
ok("...a new reason logs at once", len(records) == 3 and "ValueError" in records[-1], records)
for k in range(N.LOG_REASONS_MAX + 20):
    N.log_once(f"Reason{k}")
ok("the remembered reasons stay bounded", len(N._log_last) <= N.LOG_REASONS_MAX, len(N._log_last))
SYS.fail = OSError
d, _ = get(("findings",))
ok("an analyst during the same failure: nothing about the system (their read never touched it)",
   "system_ok" not in d and "system_note" not in d, d)
SYS.fail_personal = True
d, _ = get(("findings",))
ok("...but when their OWN alerts (passkey, password) could not be read, they are told so, in the same fixed words",
   d.get("system_ok") is False and d.get("system_note") == N.SYSTEM_FAIL_WORDS and SECRET_TEXT not in json.dumps(d), d)
SYS.fail_personal = False

print("\nA4 clearing with a failed read clears nothing and says so")
before = json.dumps(seen.of(ME))
SYS.cleared.clear()
d, st = post_clear(("settings",), {"all": True})
ok("503 with the fixed words; nothing cleared", st == 503 and d.get("cleared") == 0 and d.get("error") == N.CLEAR_FAIL_WORDS
   and SECRET_TEXT not in json.dumps(d), (st, d))
ok("...not even the findings' part, nor the system's", json.dumps(seen.of(ME)) == before and SYS.cleared == [], seen.of(ME))
SYS.fail = None
d, st = post_clear(("settings",), {"all": True})
ok("read again: the clear works, findings and system", st == 200 and d["cleared"] >= 1 and "1" in seen.of(ME)
   and SYS.cleared and "sys:disk" in SYS.cleared[-1], (st, d))

print("\nA3, A5, A6 the page script")
js = open(os.path.join(PLAT, "static", "js", "notifications.js"), encoding="utf-8").read()
css = open(os.path.join(PLAT, "static", "css", "notifications.css"), encoding="utf-8").read()
ok("A6: no innerHTML, outerHTML, insertAdjacentHTML or DOMParser in the bell",
   not any(x in js for x in ("innerHTML", "outerHTML", "insertAdjacentHTML", "DOMParser", "document.write")))
ok("A6: the icon is built with createElementNS", "document.createElementNS(SVG, \"svg\")" in js)
ok("A3: the bell is marked when system_ok is false", 'b.classList.toggle("sys-fail", sysDown())' in js
   and 'data.system_ok === false' in js and ".lg-bell.sys-fail" in css)
ok("A5: no request while hidden, never two at once", "if (document.hidden) return;" in js
   and "if (inFlight) { again = true; return; }" in js and "inFlight = false;" in js)
ok("A5: the minute timer skips a hidden page", "setInterval(() => { if (!document.hidden) void refresh(); }, 60000)" in js)
ok("no list before a good answer: 'Checking' (data starts empty, never a made-up zero)",
   "let data = null" in js and "Checking for notifications…" in js)
ok("'up to date' only after a good answer with the system's alerts read",
   "else if (!items.length && !failed && !sysDown()) list.append(el(\"p\", \"lg-notif-empty\", \"You are up to date" in js)
ok("a failed refresh is said in the panel", "Could not refresh just now: this is the last list received." in js)
ok("A4: the server's fixed words shown when a clear did nothing", "clearNote = typeof d.error === \"string\" ? d.error" in js)
ok("the CSS file has no unterminated comment", css.count("/*") == css.count("*/"))

print(f"\n{checks - len(fails)}/{checks} bell-answer checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
