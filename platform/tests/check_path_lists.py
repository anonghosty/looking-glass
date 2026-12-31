#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sign-in's path lists (auth.py) are exact: every entry is one path, or a folder ending in "/" for the paths under
it, so "/api/intel" is never also "/api/intelligence" and "/healthz" never "/healthz-anything".

- the rule over every list (public paths, the person's own pages, and the portals of the auditor, advisor, researcher
  and management roles): each entry is an exact path or ends with "/"
- for each list, the routes of the app's route table it opens are exactly the reviewed set below (a new route under a
  portal's folder shows up here for review)
- what a page asks by itself (a timer, a return to the page, a list that follows others' changes) is read from the scripts, and
  each such path is in auth.BY_ITSELF, so that a page left open reaches the idle end
- signed out, only the public paths answer; a path that merely starts like one goes to the sign-in page
- the running app has the routes that the source declares, the 15 of an activity report among them
- researchers never reach Unusual activity, nor Abused or Compromised
- LG Activity, Access locks: whoever manages accounts ('users') opens the page in every mode; the auditor gets it without the
  administrators' parts, and every other role nothing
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

import _address_views  # noqa: E402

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

# what a page asks by itself is no use of the session (auth.BY_ITSELF): each entry a route, or a folder with routes in it
rules = {r.rule for r in A.app.url_map.iter_rules()}
loose = sorted(p for p in auth.BY_ITSELF if not (any(r.startswith(p + "<") for r in rules) if p.endswith("/") else p in rules))
ok("BY_ITSELF: each entry is one route, or a folder whose routes end in a name", not loose, loose)
ok("BY_ITSELF: what loader.js asks at a press is not among them", not match("/api/me", auth.BY_ITSELF))

print("== what the pages ask by themselves, read from the scripts")
COMMENT = re.compile(r"(?<!\S)/\*.*?\*/|(?<!\S)//(?=\s)[^\n]*", re.S)
# what a person's press, key or choice starts is not asked by the page itself
BY_HAND = re.compile(r'\.addEventListener\((?="(?:click|input|change|submit|dblclick|key\w+|pointer\w+|mouse\w+|touch\w+|wheel|focus\w*|blur)")')
FUNCTION = re.compile(r"\bfunction\s+(\w+)\s*\(")
# a function with an arrow, or a value that holds a path
VALUE = re.compile(r"\b(?:const|let)\s+(\w+)\s*=\s*((?:async\s*)?(?:\([^;{]*?\)|\w+)\s*=>|[{\"`](?=[^;]*/api/))")
ITSELF = re.compile(r'\b(?:setTimeout|setInterval|LGFindingsLive\??\.watch|addEventListener(?=\("(?:visibilitychange|pageshow|online)"))\(')
WAIT = re.compile(r"new Promise\(\(?\w+\)? => (?:\{ )?$")      # a pause inside a function that goes on: the function asks
PATH = re.compile(r"[\"'`](/api/[^\"'`?$]*)(\$)?")
WORD = re.compile(r"(?<![.\w])([A-Za-z_]\w*)(\s*\()?")


def end_of(text, at, statement=False):
    """Where the bracket at this place closes, or, for a statement, where it ends."""
    deep = 0
    for m in re.compile(r"[()\[\]{};]").finditer(text, at):
        if m[0] in "([{":
            deep += 1
        elif m[0] == ";":
            if statement and not deep:
                return m.start()
        else:
            deep -= 1
            if deep < (0 if statement else 1):
                return m.start() if statement else m.end()
    return len(text)


def without(text):
    """A script without its comments and without what a press starts; its lines stay where they are."""
    text = COMMENT.sub(lambda m: "\n" * m[0].count("\n"), text)
    out, last = [], 0
    for m in BY_HAND.finditer(text):
        if m.start() < last:
            continue
        end = end_of(text, m.end() - 1)
        out += [text[last:m.end() - 1], "(", "\n" * text.count("\n", m.end() - 1, end), ")"]
        last = end
    return "".join(out) + text[last:]


def by_itself(text):
    """{path: the lines} of what a script asks without a press; a path that goes on with a value ends in "x". Follows the calls inside the
    script only: what is asked at a press in something that is drawn is among them (AT_A_PRESS), what another script asks is not."""
    text = without(text)
    does, calls, spans = {}, set(), []
    for m in FUNCTION.finditer(text):
        start = text.find("{", end_of(text, m.end() - 1))
        end = end_of(text, start)
        does[m[1]] = does.get(m[1], "") + text[start:end]
        calls.add(m[1])
        spans.append((m.start(), end, m[1]))
    for m in VALUE.finditer(text):
        end = end_of(text, m.start(2), True)
        does[m[1]] = does.get(m[1], "") + " " + text[m.start(2):end]
        if m[2].endswith("=>"):
            calls.add(m[1])
            spans.append((m.start(), end, m[1]))
    found = {}
    for m in ITSELF.finditer(text):
        first = re.sub(r'^\(("\w+", )?(\w+)(?=[,)])', r"(\1\2()", text[m.end() - 1:end_of(text, m.end() - 1)])
        if WAIT.search(text[max(0, m.start() - 40):m.start()]):
            around = min((s for s in spans if s[0] < m.start() < s[1]), key=lambda s: s[1] - s[0], default=None)
            first = f"{around[2]}()" if around else ""
        todo, seen = [first], set()
        while todo:
            part = todo.pop()
            for p in PATH.finditer(part):
                found.setdefault(p[1] + ("x" if p[2] else ""), set()).add(text.count("\n", 0, m.start()) + 1)
            for name, call in WORD.findall(part):
                if name in does and name not in seen and (call or name not in calls):
                    seen.add(name)
                    todo.append(does[name])
    return found


# asked at a press in what such an answer draws, or once for the page: read and found so, script by script
AT_A_PRESS = {
    "admin.js": {"/api/admin/users/change", "/api/admin/users/passkeys/reset"}, "app.js": {"/api/insight", "/api/insight/drill", "/api/insight/report", "/api/intel/patterns/counts"},
    "combos.js": {"/api/combos/search", "/api/findings/x"}, "findings.js": {"/api/findings/x"}, "intel.js": {"/api/beacon/code"},
    "management.js": {"/api/combo-codes/x", "/api/intelligence/totals"}, "org-patterns.js": {"/api/intel/pattern-pairs/hosts", "/api/intel/patterns/x"},
    "services.js": {"/api/svc/drill", "/api/svc/insight"},
}


def missing(scripts, known):
    """What the scripts ask by themselves and the list does not have, with file and lines."""
    return [f"{name}:{','.join(map(str, sorted(lines)))} {path}" for name, text in sorted(scripts.items()) for path, lines in sorted(by_itself(text).items())
            if not match(path, known) and path not in AT_A_PRESS.get(name, ())]


JS_DIR, JS = os.path.join(PLAT, "static", "js"), {}
for name in sorted(n for n in os.listdir(JS_DIR) if n.endswith(".js")):
    with open(os.path.join(JS_DIR, name), encoding="utf-8") as f:
        JS[name] = f.read()
asks = {name: set(found) for name, text in JS.items() if (found := by_itself(text))}
print("  " + "\n  ".join(f"{name}: {' '.join(sorted(paths))}" for name, paths in asks.items()))
SEEN = {"location-data.js": "/api/admin/location-data", "settings.js": "/api/asns/identify", "pdf.js": "/api/lookups/x", "combos.js": "/api/combos/search/x", "review.js": "/api/review/x",
        "management.js": "/api/mgmt/x", "quarterly.js": "/api/admin/quarterly", "findings.js": "/api/findings", "activity-shell.js": "/api/activity/live", "notifications.js": "/api/notifications",
        "app.js": "/api/events", "services.js": "/api/svc/events", "task-monitor.js": "/api/admin/monitor", "findings-live.js": "/api/findings/stamp"}
ok(f"the reader finds what {len(asks)} scripts ask by themselves, the known ones among them", len(asks) >= 24 and all(p in asks.get(n, ()) for n, p in SEEN.items()), {n: sorted(asks.get(n, ())) for n, p in SEEN.items() if p not in asks.get(n, ())})
lost = missing(JS, auth.BY_ITSELF)
ok("everything a page asks by itself is in BY_ITSELF: a page left open reaches the idle end", not lost, lost)
old = {n: sorted(p for p in ps if p not in asks.get(n, ()) or match(p, auth.BY_ITSELF)) for n, ps in AT_A_PRESS.items()}
ok("...what is asked at a press is still there, and in no list twice", not any(old.values()), old)
PLANTED = 'async function load() { await fetch("/api/made-up"); again(); }\nconst again = () => setTimeout(load, 3000);\n'
ok("...planted: a script that asks a path the list lacks is found, with its line", missing({"planted.js": PLANTED}, auth.BY_ITSELF) == ["planted.js:2 /api/made-up"], missing({"planted.js": PLANTED}, auth.BY_ITSELF))
ok("...and a path taken out of the list", [x.split()[-1] for x in missing(JS, auth.BY_ITSELF - {"/api/admin/location-data"})] == ["/api/admin/location-data"])
ok("...and what only a press starts is not", not by_itself('b.addEventListener("click", () => { setTimeout(load, 5); });\nfunction load() { fetch("/api/made-up"); }'))

print("== the routes each list opens (the reviewed sets)")
RULES = sorted({r.rule for r in A.app.url_map.iter_rules() if not r.rule.startswith("/static/")})

# what the checks read in the source is what the service has: a route a reader misses is one that no check asks about
unread = _address_views.unread(_address_views.in_source(PLAT), A.app)
ok(f"every route of the running service ({len(RULES)}) is one the source's reader finds (tests/_address_views.py)", len(RULES) > 250 and not unread, unread)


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
# the steps of an activity report (visitor_reports.py, @step): each refuses whoever does not do that step
ACTIVITY_REPORT = ["/api/activity/report"] + ["/api/activity/report/" + x for x in (
    "apart", "charts", "confirm", "copy", "decide", "drafted", "file", "held", "look", "make", "release", "save", "sent", "summary")]
# features.py installs the reports only where there are findings, and says nothing when there are none
lost = sorted({f"POST {p}" for p in ACTIVITY_REPORT} - {f"{m} {r.rule}" for r in A.app.url_map.iter_rules() for m in r.methods})
ok(f"the {len(ACTIVITY_REPORT)} routes of an activity report are in the running service, and in the source's list", len(ACTIVITY_REPORT) == 15 and not lost
   and {f"POST {p}" for p in ACTIVITY_REPORT} <= set(_address_views.no_address()), lost)
EXPECTED = {
    "PUBLIC_PATHS": ["/forgot", "/healthz", "/login", "/login/passkey-options", "/logout", "/register"],
    "OWN_PATHS": ["/account", "/api/dbsc/refresh", "/api/dbsc/start", "/api/me", "/api/passkeys", "/api/passkeys/<pid>/remove",
                  "/api/passkeys/<pid>/rename", "/api/passkeys/options", "/api/stepup/code", "/api/stepup/passkey",
                  "/api/stepup/passkey/options", "/api/stepup/status", "/api/tour",
                  "/api/account/browsers",    # the browsers known to each person's own account (known_browsers.py)
                  "/api/account/password"],   # each person's own password change (own_password.py, the maintainer 2026-12-02)
    # /welcome (the page right after signing in) is in every portal list (the lead, 1 Dec: a 403 between the sign-in and
    # the portal, found by the preview smoke)
    # LG Activity (activity.py, outside_sources.py): each route asks for the 'audit' permission itself; the steps of a report
    # (visitor_reports.py) ask for the permission of their step, which an auditor does not hold
    "AUDIT_PATHS": ["/activity", "/api/activity", "/api/activity/export.csv", "/api/activity/live", "/api/activity/outside", "/api/activity/patterns.csv",
                    "/api/activity/payload", "/api/activity/profile", "/api/activity/reported"] + ACTIVITY_REPORT + ["/api/admin/audit", "/api/admin/sessions", "/api/admin/sessions/<sid>/end", "/api/audit/access",
                    "/api/audit/connectors", "/api/audit/continuity", "/api/audit/events", "/api/audit/export.csv",
                    "/api/audit/overview", "/api/audit/proof.zip", "/api/audit/report.pdf", "/api/audit/sender",
                    "/api/audit/sender/quarantine.csv", "/api/audit/sender/quarantine.pdf", "/api/audit/signup-conflicts",
                    "/api/audit/trace",
                    "/api/audit/verify", "/api/audit/visitors", "/api/audit/visitors/locks", "/api/audit/visitors/memory", "/api/audit/visitors/requests",
                    "/api/copy/record", "/api/notifications", "/api/notifications/clear", "/audit",
                    "/overview", "/welcome"],
    "ADVISORY_PATHS": ["/advisory", "/advisory/activity/<code>", "/advisory/activity/<code>/preview/<ident>", "/advisory/<fid>", "/advisory/<fid>/file/<ref>/<n>", "/advisory/<fid>/preview",
                       "/api/advisory/<fid>", "/api/advisory/<fid>/attack", "/api/advisory/<fid>/drafted",
                       "/api/advisory/<fid>/export", "/api/advisory/<fid>/generate", "/api/advisory/<fid>/net",
                       "/api/advisory/<fid>/send", "/api/advisory/dashboard", "/api/advisory/quarterly",
                       "/api/advisory/quarterly/<quarter>/<kind>", "/api/attack/technique/<tid>", "/api/beacon/finding/<fid>",
                       "/api/copy/record", "/api/findings", "/api/findings/<fid>/again", "/api/findings/<fid>/decision",
                       "/api/findings/<fid>/reply", "/api/findings/<fid>/review-decision", "/api/findings/<fid>/status",
                       "/api/findings/people", "/api/findings/stamp", "/api/findings/watch", "/api/notifications",
                       "/api/notifications/clear", "/api/organisation", "/findings", "/organisation/logo", "/overview",
                       "/welcome"] + FINDING_PATTERN + ACTIVITY_REPORT,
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
                         "/findings", "/intel/<code>", "/management", "/overview", "/review/activity/<code>", "/review/<fid>", "/review/<fid>/report",
                         "/welcome"] + FINDING_PATTERN + ACTIVITY_REPORT,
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
                        lg_inproc.builtin_roles(auth))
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

print("== LG Activity, Access locks: who opens what")
ROLES, PARTS = A.AUTH["roles"], ("locksTable", "triedTable", "decoyTable", "visLockTable", "excTable")
SCRIPTS = ("admin-locks.js", "admin-decoys.js", "admin-visitors.js")
ROLES.save({**ROLES.roles, "made-up": ["view", "users", "audit"]})
cut = {f"{r}{mode}": ps for r in ROLES.roles for mode, ps in (("", ROLES.perms(r)), (", peace mode", ROLES.perms(r) & auth.PEACE_PERMS))}
ok("every role with 'users' holds 'audit' and 'settings' too, in peace mode as well: nobody can manage accounts and not lift a lock",
   [r for r, ps in cut.items() if "users" in ps] == ["admin", "admin, peace mode"] and all({"audit", "settings"} <= ps for ps in cut.values() if "users" in ps), cut)
ok("...a role made freely cannot get 'users' or 'audit'", ROLES.perms("made-up") == {"view"}, ROLES.perms("made-up"))


def page_of(role):
    """(status, which of the administrators' parts and scripts the page has)."""
    r = CL[role][0].get("/activity", headers=UA)
    text = r.get_data(as_text=True)
    return r.status_code, [x for x in (*(f'id="{t}"' for t in PARTS), *SCRIPTS) if x in text], 'id="visTable"' in text


whole = [*(f'id="{t}"' for t in PARTS), *SCRIPTS]
ok("admin: the page, with every part", page_of("admin") == (200, whole, True), page_of("admin"))
peace, auth.PEACE["of"] = auth.PEACE["of"], lambda _name: True
ok("admin, peace mode: the same", page_of("admin") == (200, whole, True), page_of("admin"))
auth.PEACE["of"] = peace
ok("auditor: the page with Visitors and the locked visitors to read, and none of the administrators' parts or scripts", page_of("auditor") == (200, ['id="visLockTable"', "admin-visitors.js"], True), page_of("auditor"))
READ = ("/api/admin/lockouts", "/api/admin/tried-names", "/api/admin/decoys")
CHANGE = (("lockouts/unlock", {"ip": "192.0.2.7"}), ("tried-names/remove", {"id": "x"}), ("decoys/add", {"name": "made-up"}), ("decoys/remove", {"name": "made-up"}),
          ("visitors/unlock", {"key": "192.0.2.7"}), ("visitors/exceptions", {"add": "192.0.2.7"}), ("audit/known", {"entry": 4, "sha256": "1" * 64}))
for role, (c, csrf) in CL.items():
    if role in ("admin", "signed out"):
        continue
    if role != "auditor":
        got = page_of(role)
        ok(f"{role}: no page", got[0] != 200 and got[1:] == ([], False), got)
    got = {p: c.get(p, headers=UA).status_code for p in READ}
    got.update({f"{p} {b}": c.post(f"/api/admin/{p}", json=b, headers=dict(UA, **{"X-CSRF-Token": csrf})).status_code for p, b in (*CHANGE, ("visitors/unlock", {"keys": ["192.0.2.7"]}))})
    ok(f"{role}: reads none of the administrators' lists and changes none", set(got.values()) == {403}, got)
got = {p: CL["admin"][0].get(p, headers=UA).status_code for p in READ}
ok("admin: reads them", set(got.values()) == {200}, got)
got = {r: CL[r][0].get("/api/audit/visitors/memory", headers=UA).status_code for r in CL}
ok("who is on the list of locked visitors: the auditor and administrators alone", {r for r, s in got.items() if s == 200} == {"admin", "auditor"}, got)
got = {r: c.post("/api/audit/visitors/locks", json={}, headers=dict(UA, **({"X-CSRF-Token": csrf} if csrf else {}))).status_code for r, (c, csrf) in CL.items()}
ok("...the same for its pages and its search", {r for r, s in got.items() if s == 200} == {"admin", "auditor"} and not {400, 404, 500} & set(got[r] for r in got if r != "signed out"), got)

print(f"\n{checks - len(fails)} of {checks} path list checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
