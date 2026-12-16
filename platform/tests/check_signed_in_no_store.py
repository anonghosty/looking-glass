#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What the browser may keep (auth.py, the after-request rule), through the app's own test client:
1. signed in, every page a role opens (the overview, the account, the two platforms, the portals) and every API answer
   with the person's data (/api/me, /api/clock) is Cache-Control: no-store, for each role, so nothing a person saw
   stays in the browser's or a shared cache after they leave;
2. signed in, a file of the platform's own under /static/ keeps its own rule (not no-store: the same for everyone);
3. signed out, the sign-in page is no-store; a page that sends to the sign-in carries no data.
Made-up accounts in a temporary copy of the platform; no database, nothing real touched.
Run: .venv/bin/python tests/check_signed_in_no_store.py"""
import atexit
import os
import secrets
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-no-store")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SLOW_REQUEST_S"] = "0"
# no database: the app is pointed at a port of this computer where nothing answers (never the configured server), every
# database call fails at once and is counted (the last check: none was made), and the two things /api/clock reads from
# the database (the report list, the replay day's row count) are stood in for with made-up values
os.environ["MONGO_HOST"], os.environ["MONGO_PORT"] = "127.0.0.1", "1"

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(PLATFORM)
try:
    import pymongo.synchronous.topology as _topology
except ImportError:                                  # older pymongo
    import pymongo.topology as _topology
DB_CALLS = []
_fail = _topology.Topology._select_servers_loop


def _counted(*a, **k):
    DB_CALLS.append(1)
    return _fail(*a, **k)


_topology.Topology._select_servers_loop = _counted
A.registry.get = lambda *a, **k: [{"name": "event4_made_up_report", "label": "Made-up report"}]
A.schedule.has_data = lambda day: 0
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


_TMPS, _RMTREE = [], shutil.rmtree             # this check's temporary folders: removed on every exit path
_OS = {n: getattr(os, n) for n in ("open", "unlink", "rmdir", "remove")}   # the real ones: the write guard replaces them


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit; the guard's stand-ins put back
    for n, f in _OS.items():
        setattr(os, n, f)
    for p in _TMPS:
        _RMTREE(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-no-store-"))
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
UA = "lg-check-no-store"
ROLES = ["admin", "analyst", "researcher", "management", "advisor"]
CL = lg_inproc.accounts(A, auth, tmp, RUN, UA, [r for r in ROLES if r in lg_inproc.builtin_roles(auth)])
# the Overview's welcome record (greetings.py, data/greetings.json) in the temporary folder too, so the page answers
_greet = A.app.jinja_env.globals.get("lg_greeting")
for _cell in getattr(_greet, "__closure__", None) or ():
    if type(_cell.cell_contents).__name__ == "Welcomed":
        _cell.cell_contents.path = os.path.join(tmp, "greetings.json")
GUARD = lg_inproc.guard(tmp, "check_signed_in_no_store")
H = {"User-Agent": UA}
PAGES = ("/overview", "/account", "/", "/services", "/definitions", "/management", "/advisory", "/findings")
APIS = ("/api/me", "/api/clock")

print("1. Signed in: pages and answers with the person's data are no-store, for every role")
for role in ROLES:
    if role not in CL:
        ok(f"{role}: a built-in role", False, sorted(CL))
        continue
    c, _ = CL[role]
    seen = 0
    for p in PAGES + APIS:
        r = c.get(p, headers=H)
        if r.status_code in (403, 404):
            continue                     # a page this role does not open: refused, no page in the answer
        # (a page that sends this role on, 30x, is held to the same rule: it is a signed-in person's answer)
        seen += 1
        ok(f"{role}: GET {p} ({r.status_code}): answered, Cache-Control no-store",
           r.status_code < 500 and "no-store" in (r.headers.get("Cache-Control") or ""), r.headers.get("Cache-Control"))
    ok(f"{role}: at least one page and the API answers looked at", seen >= len(APIS) + 1, seen)

print("2. The platform's own files keep their rule")
c, _ = CL.get("analyst") or next(iter(CL.values()))
r = c.get("/static/css/app.css", headers=H)
ok("signed in, /static/css/app.css: not no-store (the same file for everyone)",
   r.status_code in (200, 304) and "no-store" not in (r.headers.get("Cache-Control") or ""), (r.status_code, r.headers.get("Cache-Control")))

print("3. Signed out")
out = A.app.test_client()
r = out.get("/login", headers=H)
ok("the sign-in page: no-store", r.status_code == 200 and "no-store" in (r.headers.get("Cache-Control") or ""), r.headers.get("Cache-Control"))
r = out.get("/overview", headers=H)
ok("a page signed out: sent to the sign-in, no page in the answer", r.status_code == 302 and "/login" in r.headers.get("Location", ""),
   r.status_code)
print(f"   (writes refused by the guard: {len(GUARD.refused)})")

print("4. No database")
ok("no page or answer above asked a database (every check ran on the stand-ins)", not DB_CALLS, f"{len(DB_CALLS)} database calls")

print(f"\n{checks - len(fails)} of {checks} no-store checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
