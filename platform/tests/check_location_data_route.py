#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings -> Location data through the real app (location_data.py as features.py installs it): every role but the administrator
is refused, to look and to switch; so are someone signed out, a stale session, a request without the page's token and demo mode;
the fresh check asks first; who switched is in the audit log, and not in the started program's words. The app is a copy with
made-up accounts, the download a stand-in: nothing is started or asked. The rules themselves: check_location_data.py.
Run from the platform's folder: .venv/bin/python tests/check_location_data_route.py"""
import atexit
import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
lg_inproc.platform_copy("lg-test-location")
TMP = tempfile.mkdtemp(prefix="lg-location-route-")
atexit.register(shutil.rmtree, TMP, True)
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.update(TRUST_PROXY="0", LG_OFFLINE_NAMES_DIR=TMP, NETWORK_LISTS="", REGION_FILE="", LOCATION_DATA_SET_BY="")      # empty: nobody chose in .env
os.environ.pop("ALLOWED_HOSTS", None)
import app as A  # noqa: E402
import audit_portal  # noqa: E402
import auth  # noqa: E402
import location_data as LD  # noqa: E402
import location_switch as LS  # noqa: E402
import stepup  # noqa: E402

checks, fails = 0, []
URL, AGENT, YES = "/api/admin/location-data", "lg-check-location", {"on": True, "agreed": True}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


class Child:
    """The download: only its words are kept."""
    made = []

    def __init__(self, argv, **_more):
        Child.made.append(argv)

    def poll(self):
        return None


ok("features.py installs it", "location_data" in A.FEATURES)
if "location_data" not in A.FEATURES:                             # not joined yet (the row above is red): the rest is checked all the same
    A.FEATURES["location_data"] = LD.install(A.app, {**{k: A.AUTH[k] for k in ("has_perm", "audit", "csrf_ok", "fresh")}, "throttle": A.AUTH.get("throttle"),
                                                     "public_demo": lambda: A.PUBLIC_DEMO, "base_dir": A.BASE_DIR, "serving": False, "logger": A.app.logger})
place = A.FEATURES["location_data"]
ok("it reads and writes this check's folder", place.data == TMP and LS.folder() == TMP, place.data)
roles = lg_inproc.builtin_roles(auth)
PREFIX = f"lg-test-{random.randint(100000, 999999)}"
cl = lg_inproc.accounts(A, auth, TMP, PREFIX, AGENT, roles)
logged = []
A.AUTH["audit"].add = lambda event, **k: logged.append((event, k))
REAL, LD.subprocess.Popen = LD.subprocess.Popen, Child


def call(who, body=None, token=True, query=""):
    logged.clear()
    Child.made.clear()
    client, csrf = cl[who]
    r = client.open(URL + query, method="GET" if body is None else "POST", json=body, base_url="https://localhost",
                    headers={"User-Agent": AGENT, **({"X-CSRF-Token": csrf} if token and csrf else {})})
    return r.status_code, r.get_json(silent=True) or {}


def untouched():
    return not Child.made and not os.path.exists(os.path.join(TMP, LS.FILE)) and "location_data_changed" not in [e for e, _k in logged]


try:
    stepup.harness_off(False)                                     # the fresh check on, as in the service
    s, d = call("admin", YES)
    ok("the administrator is asked first to confirm it is them", s == 403 and d.get("kind") == "settings" and untouched(), (s, d))
    stepup.harness_off()                                          # the gate itself: check_stepup.py
    for role in [*roles, "signed out"]:
        if role == "admin":
            continue
        no = (302, 401, 403) if role == "signed out" else (403,)
        s, d = call(role)
        ok(f"{role}: the state is refused", s in no and "rows" not in d, (s, d))
        for body in (YES, {"on": False}):
            s, d = call(role, body)
            ok(f"{role}: {'enabling' if body['on'] else 'disabling'} is refused, nothing kept or started", s in no and "rows" not in d and untouched(), (s, d))
    ok("every built-in role was asked", {"analyst", "researcher", "management", "advisor", "auditor", "external"} <= set(roles), roles)
    ok("the administrator without the page's token: refused", call("admin", YES, token=False)[0] == 403 and untouched())
    ok("the administrator in demo mode: refused", call("admin", YES, query="?demo=1")[0] == 403 and untouched())
    session = next(v for v in A.AUTH["sessions"].s.values() if v["csrf"] == cl["admin"][1])
    before = dict(session)
    session.update(persist=True, created=before["created"] - 13 * 3600)
    s, d = call("admin", YES)
    ok("a session of 13 hours: refused, asked to sign in again", s == 403 and d.get("reauth") is True and untouched(), (s, d))
    s, d = call("admin", {"on": False})
    ok("...to disable too", s == 403 and d.get("reauth") is True and untouched(), (s, d))
    session.update(before)
    s, d = call("admin")
    ok("the administrator sees the state", s == 200 and d["state"] == "off" and not d["locked"], (s, d))
    s, d = call("admin", YES)
    said = [k for e, k in logged if e == "location_data_changed"]
    ok("the administrator enables it: one download, audited with who", s == 200 and d["state"] == "downloading" and len(Child.made) == 1 and [k["user"] for k in said] == [f"{PREFIX}-admin"], (s, d, logged))
    ok("...the name is not in the program's words", len(Child.made) == 1 and PREFIX not in " ".join(Child.made[0]) and Child.made[0][-2:] == ["--by", "Settings"], Child.made)
    ok("each of its audit entries has a name on the Audit portal", all(e in audit_portal.LABEL for e in ("location_data_changed", "location_data_refreshed", "location_data_refresh_failed")))
finally:
    LD.subprocess.Popen = REAL
    stepup.harness_off(False)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
