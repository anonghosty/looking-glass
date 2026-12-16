#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A password reset request ("Ask an administrator" on /forgot) is shown on Admin -> Users for RESET_REQUEST_DAYS (7)
days, as long as the bell shows a cancelled reset (system_alerts.py); an older one is not shown (n23 item 2: an expired
request stayed on the list, emphasised, without end). Nothing is written when the list is read.

Rows. NEW = new behaviour, must FAIL on auth.py from before n23b; SAME = no regression, passes on both:
 0 SAME  the auth.py under test is the one asked for (LG_CHECK_AUTH), not another copy
 1 SAME  a request 1 day old is shown, with its time, address, place and browser
 2 NEW   a request 8 days old is not shown (reset_requested null)
 3 SAME  a request 7 days less one minute old is still shown
 4 NEW   a request 7 days and one second old is not shown
 5 NEW   a stored request without a readable time is not shown
 6 SAME  reading the list writes nothing: the old request stays stored (it ends when allowed, reset or replaced)
 7 SAME  the person asks again (/forgot, mode ask): the request is shown again, with the new time
 8 SAME  the live data/ folder is unchanged by the run

In-process on a temporary copy of the platform (tests/lg_inproc.py: the copy's own data/, made-up accounts with the
checks' prefix, documentation addresses); no database (MONGO port 1, the no-database address). Nothing real touched.
Run: .venv/bin/python tests/check_reset_request_expiry.py
Against another auth.py (a stage, or the file from before): LG_CHECK_AUTH=/path/to/auth.py LG_PLATFORM=/path/to/platform"""
import atexit
import json
import os
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.abspath(os.environ.get("LG_PLATFORM") or os.path.dirname(HERE))
WANT = os.path.realpath(os.environ.get("LG_CHECK_AUTH") or os.path.join(PLATFORM, "auth.py"))
sys.path.insert(0, os.path.join(PLATFORM, "tests"))
import lg_inproc  # noqa: E402

BEFORE = lg_inproc.data_snapshot(PLATFORM)
PLAT = lg_inproc.platform_copy("lg-test-reset-expiry")
if WANT != os.path.realpath(os.path.join(PLATFORM, "auth.py")):
    os.remove(os.path.join(PLAT, "auth.py"))              # the copy's link to the platform's auth.py, not the file
    os.symlink(WANT, os.path.join(PLAT, "auth.py"))
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ALLOW_INSECURE_REMOTE_LOGIN"] = "1"           # the test client speaks plain HTTP
os.environ["SLOW_REQUEST_S"] = "0"

import app as A  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


ok("0 the auth.py under test is the one asked for", os.path.realpath(auth.__file__) == WANT, (auth.__file__, WANT))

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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-test-reset-expiry-"))
UA = {"User-Agent": "lg-check-reset-expiry"}
clients = lg_inproc.accounts(A, auth, tmp, "lg-test-rx", UA["User-Agent"], ["admin"])
admin, _csrf = clients["admin"]
users = A.AUTH["users"]
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
DAY = 86400
now = time.time()
AGES = {"fresh": DAY, "old": 8 * DAY, "edge_in": 7 * DAY - 60, "edge_out": 7 * DAY + 1}
PEOPLE = {k: f"{RUN}-{k}" for k in [*AGES, "notime"]}
with users.lock:
    users._load()
    for k, name in PEOPLE.items():
        rq = {"ip": "192.0.2.10", "location": "Documentation range", "ua": "lg-check-reset-expiry"}
        if k in AGES:
            rq["at"] = int(now - AGES[k])
        else:
            rq["at"] = "not a time"
        users.data["users"][name] = {"hash": "x", "role": "analyst", "status": "active", "totp": "JBSWY3DPEHPK3PXP",
                                     "changed": 0, "created": 1, "pw_set_at": int(now), "reset_requested": rq,
                                     "profile": {"full_name": "Check Person"}}
    users.save()


def listed():
    r = admin.get("/api/admin/users", headers=UA)
    d = r.get_json(silent=True) or {}
    return r.status_code, {u["name"]: u for u in d.get("users", []) if u.get("name") in PEOPLE.values()}


code, got = listed()
ok("the list answers (200) with every made-up account", code == 200 and len(got) == len(PEOPLE), (code, sorted(got)))
f = (got.get(PEOPLE["fresh"]) or {}).get("reset_requested") or {}
ok("1 a request 1 day old is shown, with its time, address, place and browser",
   f.get("at") == int(now - DAY) and f.get("ip") == "192.0.2.10" and f.get("location") and f.get("ua"), f)
ok("2 a request 8 days old is not shown", (got.get(PEOPLE["old"]) or {}).get("reset_requested", "missing") is None,
   (got.get(PEOPLE["old"]) or {}).get("reset_requested", "missing"))
ok("3 a request 7 days less one minute old is still shown", bool((got.get(PEOPLE["edge_in"]) or {}).get("reset_requested")),
   (got.get(PEOPLE["edge_in"]) or {}).get("reset_requested"))
ok("4 a request 7 days and one second old is not shown", (got.get(PEOPLE["edge_out"]) or {}).get("reset_requested", "missing") is None,
   (got.get(PEOPLE["edge_out"]) or {}).get("reset_requested", "missing"))
ok("5 a stored request without a readable time is not shown",
   (got.get(PEOPLE["notime"]) or {}).get("reset_requested", "missing") is None,
   (got.get(PEOPLE["notime"]) or {}).get("reset_requested", "missing"))
users.mtime = None
with open(users.path, encoding="utf-8") as fh:
    stored = json.load(fh)["users"]
ok("6 reading the list writes nothing: the old request stays stored",
   (stored.get(PEOPLE["old"]) or {}).get("reset_requested", {}).get("at") == int(now - 8 * DAY),
   (stored.get(PEOPLE["old"]) or {}).get("reset_requested"))

r = A.app.test_client().post("/forgot", data={"mode": "ask", "username": PEOPLE["old"]}, headers=UA,
                             environ_base={"REMOTE_ADDR": "127.0.0.1"})
code, got = listed()
again = (got.get(PEOPLE["old"]) or {}).get("reset_requested") or {}
ok("7 the person asks again: the request is shown again, with the new time",
   r.status_code == 200 and code == 200 and again.get("at", 0) >= int(now) - 5, (r.status_code, code, again))

changed, notes = lg_inproc.data_changes(BEFORE, lg_inproc.data_snapshot(PLATFORM), PLATFORM)
for n in notes:
    print("  " + n)
ok("8 the live data/ folder is unchanged by the run", not changed, changed)

print(f"\n{checks - len(fails)} of {checks} reset request expiry checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
