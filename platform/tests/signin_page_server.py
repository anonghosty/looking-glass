# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform's server for check_signin_page_browser.py, a program of its own: the test itself can run on a Python that has the browser
and not the platform's libraries. Started by that test with the made-up password and e-mail domain; not a check.
Prints a line with its port and the three sign-in names; then a JSON list a line from the test, each answered with one line; ends with the test."""
import json
import logging
import os
import secrets
import sys
import tempfile
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402
plat = lg_inproc.platform_copy("lg-test-signin-page")
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", SIGNIN_CHECK="code", SLOW_REQUEST_S="0", ACCESS_MODE="local", REGISTRATION="1", CSP_REPORT_ONLY="0")
os.environ.pop("VIEWER_NETWORKS", None)
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(plat)     # no database: decided before app is imported
import app as A  # noqa: E402
import auth  # noqa: E402
import dns.resolver  # noqa: E402
from flask import request  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

PW, DOMAIN = sys.argv[1:3]
tmp = tempfile.mkdtemp(prefix="lg-signin-page-", dir=os.path.dirname(plat))
users, sessions, asked = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["page_asked"]
for thing, filename in ((sessions, "sessions.json"), (A.AUTH["throttle"], "login_counters.json"), (A.AUTH["roles"], "roles.json"), (A.AUTH["setup"], "setup_code")):
    thing.path = os.path.join(tmp, filename)
A.AUTH["audit"].add = lambda ev, **k: None
run = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
hashed = auth.generate_password_hash(PW)
# two administrators, no page is closed to one of them alone; and management
roles = {run + "-one": "admin", run + "-two": "admin", run + "-manager": "management"}
users.path, users.mtime = os.path.join(tmp, "users.json"), None
with open(users.path, "w", encoding="utf-8") as fh:
    json.dump({"users": {n: {"hash": hashed, "role": role, "status": "active", "totp": auth.totp_new_secret(), "changed": 0, "created": 1,
                             "pw_set_at": int(time.time()), "profile": {"full_name": "Made Up"}} for n, role in roles.items()}}, fh)
keep, judge, planted = asked.keep, asked.judge, [""]


def code(name):
    """A code that was not used: the account forgets the last one."""
    with users.lock:
        users._load()
        users.data["users"][name]["totp_last"] = None
        users.save()
    return code_of(users.get(name)["totp"])


def code_of(secret):
    return auth.totp_at(secret, int(time.time() // 30))


def end(name):
    for key in [k for k, s in sessions.s.items() if s["user"] == name]:
        sessions.end(key=key)


def plant(what):
    planted[0] = what
    asked.keep = (lambda _session: None) if what == "forgets" else keep
    asked.judge = (lambda place: place) if what == "judges nothing" else judge


def framed_by_nobody(resp):
    """Planted: the Executive's answer as security.py made it, but for who may frame it."""
    if planted[0] == "framed by nobody" and request.path == "/management":
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = resp.headers["Content-Security-Policy"].replace("frame-ancestors 'self'", "frame-ancestors 'none'")
    return resp


A.app.after_request_funcs.setdefault(None, []).insert(0, framed_by_nobody)      # the first in the list runs last: after security.py's own step


def status(name):
    return (users.get(name) or {}).get("status")


looked = []


class NameService:
    """In the place of dns.resolver.Resolver: one domain takes mail, no other exists."""

    def resolve(self, name, kind="A", *_a, **_k):
        looked.append([str(name), str(kind)])
        if (str(name), str(kind)) != (DOMAIN, "MX"):
            raise dns.resolver.NXDOMAIN
        return [types.SimpleNamespace(exchange=f"mail.{DOMAIN}.", preference=10)]


dns.resolver.Resolver = NameService
does = {"looked_up": lambda _none: looked, "code": code, "code_of": code_of, "end": end, "plant": plant, "status": status}
logging.getLogger("werkzeug").setLevel(logging.ERROR)       # not a line a request
srv = make_server("127.0.0.1", 0, A.app, threaded=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
out = sys.stdout
sys.stdout = sys.stderr                            # what the platform prints is no answer
print(json.dumps([srv.server_port, *roles]), file=out, flush=True)
for line in sys.stdin:
    what, value = json.loads(line)
    print(json.dumps(does[what](value)), file=out, flush=True)