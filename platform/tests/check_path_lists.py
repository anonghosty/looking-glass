#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sign-in's path lists (auth.py) are exact: every entry is one path, or a folder ending in "/" for the paths under
it, so "/api/intel" is never also "/api/intelligence" and "/healthz" never "/healthz-anything".

- the rule over every list (public paths, the person's own pages, and the portals of the auditor, advisor, researcher
  and management roles): each entry is an exact path or ends with "/"
- for each list, the routes of the app's route table it opens are exactly the reviewed set below (a new route under a
  portal's folder shows up here for review)
- signed out, only the public paths answer; a path that merely starts like one goes to the sign-in page
- researchers never reach Unusual activity, nor Abused or Compromised
In-process on a temporary copy of the platform, no database, made-up accounts only.
Run: .venv/bin/python tests/check_path_lists.py"""
import atexit
import os
import re
import secrets
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-path-lists")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["SLOW_REQUEST_S"] = "0"

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:3000]}]" if info != "" and not cond else ""), flush=True)


LISTS = ("PUBLIC_PATHS", "OWN_PATHS", "AUDIT_PATHS", "ADVISORY_PATHS", "DEFINITIONS_PATHS", "MANAGEMENT_PATHS")
# the match the sign-in uses (auth.path_in); a version without it matched every entry as a prefix
match = getattr(auth, "path_in", lambda p, lst: p.startswith(tuple(lst)))

print("== every entry is an exact path or a folder ending in /")
for name in LISTS:
    lst = getattr(auth, name)
    # an exact entry: a path the route table has (a folder's own page or call), never a bare prefix of other routes
    rules = {r.rule for r in A.app.url_map.iter_rules()}
    loose = [e for e in lst if not e.endswith("/") and e not in rules and e != "/favicon.ico"]
    ok(f"{name}: each entry is a route of its own or ends with /", not loose, loose)
    ok(f"{name}: matched exactly (an entry without / is that one path)",
       match(lst[0] + "-x", lst) is False if not lst[0].endswith("/") else match(lst[0] + "x", lst) is True)

print("== the routes each list opens (the reviewed sets)")
RULES = sorted({r.rule for r in A.app.url_map.iter_rules() if not r.rule.startswith("/static/")})


def sample(rule):
    return re.sub(r"<[^>]+>", "x", rule)


def opened(lst):
    return sorted(r for r in RULES if match(sample(r), lst))


# lgolink3 (hostpat_more.py): a finding's pattern code and its counts panel, under /api/findings/ (open to every list
# that opens the findings); each route answers the team only (me() and team(), else 403; hostpat_more.py:723-724,
# :739-740 as of lgolink3d),
# counts and codes only.
# Reviewed into the sets by suitefix2 (2026-12-10): the routes landed without this list being updated.
FINDING_PATTERN = ["/api/findings/<fid>/pattern", "/api/findings/patterns"]
EXPECTED = {
    "PUBLIC_PATHS": ["/forgot", "/healthz", "/login", "/login/passkey-options", "/logout", "/register"],
    "OWN_PATHS": ["/account", "/api/dbsc/refresh", "/api/dbsc/start", "/api/me", "/api/passkeys", "/api/passkeys/<pid>/remove",
                  "/api/passkeys/<pid>/rename", "/api/passkeys/options", "/api/stepup/code", "/api/stepup/passkey",
                  "/api/stepup/passkey/options", "/api/stepup/status", "/api/tour",
                  "/api/account/browsers",    # the browsers known to each person's own account (known_browsers.py)
                  "/api/account/password"],   # each person's own password change (own_password.py, the maintainer 2026-12-02)
    # /welcome (the page right after signing in) is in every portal list (the lead, 1 Dec: a 403 between the sign-in and
    # the portal, found by the preview smoke)
    "AUDIT_PATHS": ["/api/admin/audit", "/api/admin/sessions", "/api/admin/sessions/<sid>/end", "/api/audit/access",
                    "/api/audit/connectors", "/api/audit/continuity", "/api/audit/events", "/api/audit/export.csv",
                    "/api/audit/overview", "/api/audit/proof.zip", "/api/audit/report.pdf", "/api/audit/sender",
                    "/api/audit/sender/quarantine.csv", "/api/audit/sender/quarantine.pdf", "/api/audit/signup-conflicts",
                    "/api/audit/trace",
                    "/api/audit/verify", "/api/audit/visitors", "/api/audit/visitors/memory", "/api/audit/visitors/requests",
                    "/api/copy/record", "/api/notifications", "/api/notifications/clear", "/audit",
                    "/overview", "/welcome"],
    "ADVISORY_PATHS": ["/advisory", "/advisory/<fid>", "/advisory/<fid>/file/<ref>/<n>", "/advisory/<fid>/preview",
                       "/api/advisory/<fid>", "/api/advisory/<fid>/attack", "/api/advisory/<fid>/drafted",
                       "/api/advisory/<fid>/export", "/api/advisory/<fid>/generate", "/api/advisory/<fid>/net",
                       "/api/advisory/<fid>/send", "/api/advisory/dashboard", "/api/advisory/quarterly",
                       "/api/advisory/quarterly/<quarter>/<kind>", "/api/attack/technique/<tid>", "/api/beacon/finding/<fid>",
                       "/api/copy/record", "/api/findings", "/api/findings/<fid>/again", "/api/findings/<fid>/decision",
                       "/api/findings/<fid>/reply", "/api/findings/<fid>/review-decision", "/api/findings/<fid>/status",
                       "/api/findings/people", "/api/findings/stamp", "/api/findings/watch", "/api/notifications",
                       "/api/notifications/clear", "/api/organisation", "/findings", "/organisation/logo", "/overview",
                       "/welcome"] + FINDING_PATTERN,
    "DEFINITIONS_PATHS": ["/api/attack", "/api/attack/ctid-trust", "/api/attack/mapping", "/api/attack/mapping/bulk",
                          "/api/attack/search", "/api/attack/shortlist", "/api/attack/technique/<tid>", "/api/beacon/code",
                          "/api/beacon/finding", "/api/beacon/finding/<fid>", "/api/combo-codes/<code>", "/api/combo-codes/new",
                          "/api/copy/record", "/api/findings", "/api/findings/<fid>/again", "/api/findings/<fid>/decision",
                          "/api/findings/<fid>/reply", "/api/findings/<fid>/review-decision", "/api/findings/<fid>/status",
                          "/api/findings/people", "/api/findings/stamp", "/api/findings/watch", "/api/intel",
                          "/api/intel/acode/<code>", "/api/intel/acode/<code>/devices", "/api/intel/acode/<code>/issue",
                          "/api/intel/leads", "/api/intel/match", "/api/intel/summary", "/api/kb/check", "/api/kb/entry",
                          # organisational patterns (hostpat.py): researchers get counts only, at the floor of 5
                          "/api/intel/patterns", "/api/intel/patterns/<pid>",
                          # lgolink3 (the Architect confirmed, 2026-12-10), each with its own role check in the route:
                          # analysts only: hosts, pair hosts (hostpat_more.py:304-305, :410-411); analysts or
                          # researchers: asks, counts (hostpat_more.py:660-661, :676-677), across, intel
                          # (hostpat_intel.py:460-465, :507-510); line numbers as of lgolink3d
                          "/api/intel/patterns/<pid>/across", "/api/intel/patterns/<pid>/intel",
                          "/api/intel/patterns/asks", "/api/intel/patterns/counts",
                          "/api/intel/patterns/<pid>/hosts", "/api/intel/pattern-pairs/hosts",
                          # lgolink3d's tables and lists (hostpat_table.py): every one calls guard() first, the unmasked
                          # permission only, refused in the demo (hostpat_table.py:395-400)
                          "/api/intel/patterns/<code>/table", "/api/intel/pattern-pairs/table",
                          # a Known pattern opened by a researcher: counts at the floor, never an address (hostpat_more.py
                          # api_pair_counts; read by the Architect 2026-12-11)
                          "/api/intel/pattern-pairs/counts",
                          "/api/intel/pattern-lists/<tab>", "/api/intel/pattern-lists/counts",
                          "/api/intel/pattern-lists/<tab>/report", "/api/intel/patterns/<code>/table/report",
                          "/api/intel/pattern-pairs/table/report",
                          "/api/kb/malpedia-search", "/api/kb/product-rules", "/api/kb/service", "/api/kb/service/fields",
                          "/api/kb/service/intel", "/api/kb/services", "/api/kb/severity-map", "/api/kb/severity-map/rate",
                          "/api/kb/unresolved", "/api/lookups", "/api/lookups/<jid>", "/api/lookups/<jid>/stop",
                          "/api/name-sources", "/api/name-sources/refresh", "/api/networks", "/api/networks/entry",
                          "/api/networks/lookup", "/api/networks/types", "/api/notes", "/api/notes/delete",
                          "/api/notifications", "/api/notifications/clear", "/api/overview/spikes", "/definitions",
                          "/findings", "/intel/<code>", "/overview", "/welcome"] + FINDING_PATTERN,
    "MANAGEMENT_PATHS": ["/api/attack/technique/<tid>", "/api/beacon/finding/<fid>", "/api/combo-codes/<code>",
                         "/api/day/updates",   # the Executive's late-report notices (names and times; the Architect's PASS 2026-12-11)
                         "/api/combo-codes/new", "/api/copy/record", "/api/findings", "/api/findings/<fid>/again",
                         "/api/findings/<fid>/decision", "/api/findings/<fid>/reply", "/api/findings/<fid>/review-decision",
                         "/api/findings/<fid>/status", "/api/findings/people", "/api/findings/stamp", "/api/findings/watch",
                         "/api/intel/acode/<code>", "/api/intel/acode/<code>/devices", "/api/intel/acode/<code>/issue",
                         "/api/intelligence/totals", "/api/lookups", "/api/lookups/<jid>", "/api/lookups/<jid>/stop",
                         "/api/mgmt/<platform>", "/api/mgmt/explain", "/api/mgmt/quarterly",
                         "/api/mgmt/quarterly/<quarter>/<kind>", "/api/mgmt/report", "/api/mgmt/unusual-week",
                         "/api/notifications", "/api/notifications/clear", "/api/overview/spikes", "/api/review/<fid>",
                         "/findings", "/intel/<code>", "/management", "/overview", "/review/<fid>", "/review/<fid>/report",
                         "/welcome"] + FINDING_PATTERN,
}
for name in LISTS:
    got = opened(getattr(auth, name))
    want = sorted(EXPECTED[name])
    ok(f"{name} opens exactly its reviewed routes ({len(want)})", got == want,
       f"more: {sorted(set(got) - set(want))}; fewer: {sorted(set(want) - set(got))}")

print("== what answers before sign-in, route by route")
# Every route a prefix match of the earlier public list let through before sign-in, and what it is now. A new route that
# answers before sign-in (by either rule) fails here until it is reviewed and added.
EARLIER_PUBLIC = ("/login", "/register", "/forgot", "/logout", "/healthz", "/favicon.ico")
BEFORE_SIGNIN = {
    "/login": "listed exactly",
    "/login/passkey-options": "listed exactly (the passkey step of a sign-in, before any session)",
    "/register": "listed exactly",
    "/forgot": "listed exactly",
    "/logout": "listed exactly",
    "/healthz": "listed exactly",
}
earlier = sorted(r for r in RULES if sample(r).startswith(EARLIER_PUBLIC))
ok("the routes the earlier prefix match let through before sign-in are exactly the reviewed ones",
   earlier == sorted(BEFORE_SIGNIN), f"route table: {earlier}")
now = sorted(r for r in RULES if sample(r) in auth.PUBLIC_PATHS)
ok("…each of them is still public, listed exactly (none dropped)", now == sorted(BEFORE_SIGNIN), now)
static_rule = [r for r in A.app.url_map.iter_rules() if r.rule.startswith("/static/")]
ok("…and the files before sign-in are PUBLIC_STATIC, each a file that exists",
   all(os.path.isfile(os.path.join(PLAT, p.lstrip("/"))) for p in auth.PUBLIC_STATIC) and len(static_rule) == 1,
   sorted(p for p in auth.PUBLIC_STATIC if not os.path.isfile(os.path.join(PLAT, p.lstrip("/")))))

print("== signed out: the public paths only, exactly")
c = A.app.test_client()
UA = {"User-Agent": "lg-check-path-lists"}
for p in ("/login", "/forgot", "/register"):
    r = c.get(p, headers=UA)
    ok(f"GET {p} answers signed out", r.status_code == 200, r.status_code)
for p in ("/healthz-x", "/loginx", "/forgot-x", "/register/x", "/logout-x", "/favicon.ico/x"):
    r = c.get(p, headers=UA)
    ok(f"GET {p} (starts like a public path): to the sign-in page, not served", r.status_code in (302, 303)
       and "/login" in r.headers.get("Location", ""), (r.status_code, r.headers.get("Location")))
r = c.get("/api/intelligence-x", headers=UA)
ok("…an API path: 401", r.status_code == 401, r.status_code)

print("== researchers: no Unusual activity, no Abused or Compromised")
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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-path-lists-"))
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
CL = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-path-lists",
                        ["researcher", "management", "advisor", "auditor"])
GUARD = lg_inproc.guard(tmp, "check_path_lists")
rc, csrf = CL["researcher"]
for m, p in (("GET", "/api/unusual"), ("GET", "/api/unusual/x/devices"), ("POST", "/api/unusual/x/confirm"),
             ("POST", "/api/unusual/x/dismiss"), ("POST", "/api/unusual/x/untrack"), ("GET", "/unusual"),
             ("GET", "/api/intelligence"), ("GET", "/api/intelligence/totals")):
    r = rc.open(p, method=m, json={} if m == "POST" else None, headers=dict(UA, **{"X-CSRF-Token": csrf}))
    ok(f"researcher {m} {p}: refused", r.status_code in (403, 302, 303) and "/login" not in r.headers.get("Location", ""),
       r.status_code)
ok("…'/api/unusual' is in no researcher list", not any(match(p, auth.DEFINITIONS_PATHS) for p in ("/api/unusual", "/unusual")))
r = rc.get("/api/intel/summary", headers=UA)
ok("…their own Intel gathered still opens past the sign-in check", r.status_code not in (401, 403), r.status_code)
for role, p in (("management", "/api/mgmt/explain"), ("advisor", "/api/advisory/dashboard"), ("auditor", "/api/audit/overview")):
    r = CL[role][0].get(p, headers=UA)
    ok(f"{role}: {p} still opens past the sign-in check", r.status_code not in (401, 403), r.status_code)

print(f"\n{checks - len(fails)} of {checks} path list checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
