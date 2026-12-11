#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pages' addresses (the maintainer, 2026-12-02: "localhost 5000 and overview should be overview"; the platforms
named as their buttons are: /network-communications, /publicly-accessible-services). For every built-in role, and for
an account with Peace of mind on, through the real sign-in check and request guard:

- "/" is the Overview for everyone: overview.html, its own page with no map under it (2026-12-09; it was index.html in
  overview mode for roles that see the platforms); /overview is the same Overview; /?intro=1 (the old address) goes to "/".
- /network-communications is the map (index.html in map mode) for 'view' roles only; the others are sent to their
  portal (as "/" sent them before); a Peace account is sent to "/".
- /publicly-accessible-services is the services platform for 'view' roles only; /services (the old address) is a 302
  to it with its query kept; Peace: closed.
- index.html is never sent to an account without 'view'; an old map link "/?source=…" opens the map, query kept.
In-process on a temporary copy of the platform; no database (tests/lg_inproc.py).
Run: .venv/bin/python tests/check_page_routes.py"""
import os
import re
import secrets
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
lg_inproc.platform_copy("lg-test-page-routes")
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", ACCESS_MODE="local", SIGNIN_CHECK="code")
os.environ.pop("VIEWER_NETWORKS", None)
import app as A  # noqa: E402
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402
import stepup  # noqa: E402

lg_no_db_fast.apply(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-page-routes-")
A.PEACE.path = os.path.join(tmp, "peace_of_mind.json"); A.PEACE._c = (None, {})
ROLES = lg_inproc.builtin_roles(auth)
CL = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-page-routes", ROLES)
UA = {"User-Agent": "lg-check-page-routes"}
PORTAL = {"advisor": "/advisory", "auditor": "/audit", "management": "/management", "researcher": "/definitions"}


def get(role, path):
    r = CL[role][0].get(path, headers=UA)
    body = r.get_data(as_text=True) if r.status_code == 200 else ""
    m = re.search(r'<body data-mode="([a-z]+)"', body)
    page = (f"index:{m.group(1)}" if m else "overview.html" if "ov-hero" in body else "other" if body else "")
    return r.status_code, r.headers.get("Location", ""), page


VIEW = {r for r in ROLES if "view" in A.AUTH["roles"].perms(r)}
print(f"== roles that see the platforms: {sorted(VIEW)}; the others: {sorted(set(ROLES) - VIEW)}")
ok("the built-in roles split as measured before the change (admin, analyst, external see the platforms)",
   VIEW == {"admin", "analyst", "external"}, sorted(VIEW))


def table(peace=False):
    for role in ROLES:
        g = lambda p: get(role, p)                                    # noqa: E731
        v = role in VIEW and not (peace and role == "admin")
        if role in VIEW:
            # 2026-12-09: one Overview for every role, its own page with no map under it (check_overview_layout.py)
            ok(f"{role}: / is the Overview (overview.html, no map under it)", g("/") == (200, "", "overview.html"), g("/"))
            ok(f"{role}: /overview goes to /", g("/overview")[:2] == (302, "/"), g("/overview"))
        else:
            ok(f"{role}: / is the Overview (overview.html, never index.html)", g("/") == (200, "", "overview.html"), g("/"))
            ok(f"{role}: /overview is the same Overview", g("/overview") == (200, "", "overview.html"), g("/overview"))
        ok(f"{role}: /?intro=1 (the old address) goes to /", g("/?intro=1")[:2] == (302, "/"), g("/?intro=1"))
        nc, pas = g("/network-communications"), g("/publicly-accessible-services")
        if v:
            ok(f"{role}: /network-communications is the map (index.html, map mode)", nc == (200, "", "index:map"), nc)
            ok(f"{role}: /publicly-accessible-services is the services platform", pas[0] == 200 and pas[2] == "other", pas)
            ok(f"{role}: /services?service=X goes to /publicly-accessible-services?service=X (query kept)",
               g("/services?service=X")[:2] == (302, "/publicly-accessible-services?service=X"), g("/services?service=X"))
        elif role in VIEW:                                            # Peace of mind on
            ok(f"{role} (Peace of mind): /network-communications goes to /, never the map", nc[:2] == (302, "/"), nc)
            ok(f"{role} (Peace of mind): both services addresses go to /",
               pas[:2] == (302, "/") and g("/services")[:2] == (302, "/"), (pas, g("/services")))
        else:
            want = PORTAL[role]
            ok(f"{role}: both platform addresses (and /services) go to its portal {want}, never a platform page",
               nc[:2] == (302, want) and pas[:2] == (302, want) and g("/services")[:2] == (302, want), (nc, pas, g("/services")))
        ok(f"{role}: an old map link /?source=x goes to /network-communications?source=x",
           g("/?source=x")[:2] == (302, "/network-communications?source=x"), g("/?source=x"))
        sent = [p for p in ("/", "/overview", "/?intro=1", "/network-communications", "/publicly-accessible-services", "/services",
                            "/?source=x") if g(p)[2].startswith("index:")]
        if role not in VIEW:
            ok(f"{role}: index.html (the map's script, the Mapbox token) is never sent", not sent, sent)
        else:
            ok(f"{role}: index.html is sent at /network-communications only" + (" (Peace of mind: never)" if not v else ""),
               sent == (["/network-communications"] if v else []), sent)
        if peace and role == "admin":
            ok(f"{role} (Peace of mind): never the map mode", not [p for p in sent if g(p)[2] == "index:map"], sent)


print("== Peace of mind off")
table()
print("== Peace of mind on (admin)")
stepup.harness_off()
r = CL["admin"][0].post("/api/peace", json={"on": True}, headers={**UA, "X-CSRF-Token": CL["admin"][1]})
ok("Peace of mind is on for the admin", r.status_code == 200, r.status_code)
table(peace=True)
print("== the rules name both addresses")
ok("Peace of mind closes the new services address and the old one (prefix-matched)",
   {"/services", "/publicly-accessible-services"} <= set(auth.PEACE_CLOSED))
import external_access  # noqa: E402
ok("the external role's pages: the Overview, both platforms' new addresses and the old /services (so it redirects)",
   {"/", "/network-communications", "/publicly-accessible-services", "/services"} <= external_access.PAGES)

print(f"\n{checks - len(fails)} of {checks} page-route checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
