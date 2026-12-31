#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Overview of every role is one page with one layout (the user, 2026-12-09: "the layout of the researcher it is the
correct layout and it was supposed to be done same for admin and other roles"). For every built-in role, through the
real sign-in check and request guard, in-process on a temporary copy of the platform (tests/lg_inproc.py):

1. "/" (and /overview, which sends 'view' roles to "/") is overview.html: the hero card (.ov-hero) with the drawing logo
   (svg.intro-logo, il-*), the arrival cover's scripts (arrive-fade.js in <head>, loader.js), no map under it: no
   mapbox-gl, no deck.gl, no #map, no Overview dialog (#intro).
2. index.html (the map) is sent only at /network-communications, and only to 'view' roles; its Overview button is a
   link to "/".
3. Each role's cards are the ones it had (measured on the release before, by role): its pages, the two platforms for
   'view' roles, and for them the report day's cards (figures, activity, reports monitored, services reports, special
   reports, Glossary); none of those for the others.
4. Masking unchanged: researchers (and every role without 'view') never get the report day's script or its data
   (/api/overview refused); the external role's Abused or Compromised card says it is masked; the day's data an
   external account gets carries no IP address.
Run: .venv/bin/python tests/check_overview_layout.py"""
import os
import re
import secrets
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
lg_inproc.platform_copy("lg-test-overview-layout")
os.environ.update(LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0", ACCESS_MODE="local", SIGNIN_CHECK="code")
os.environ.pop("VIEWER_NETWORKS", None)
import app as A  # noqa: E402
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-ov-layout-")
A.PEACE.path = os.path.join(tmp, "peace_of_mind.json"); A.PEACE._c = (None, {})
ROLES = lg_inproc.builtin_roles(auth)
CL = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-ov-layout", ROLES)
UA = {"User-Agent": "lg-check-ov-layout"}
VIEW = {r for r in ROLES if "view" in A.AUTH["roles"].perms(r)}

# what each role's Overview offered on the release before (live, 2026-12-09: overview.html for the roles without
# 'view', the map page's Overview for the others; measured by this check's negative run): the destinations of its cards
CARDS = {
    "admin": {"/network-communications", "/publicly-accessible-services", "/management", "/definitions", "/combinations",
              "/unusual", "/intelligence", "/advisory", "/findings", "/settings", "/security", "/admin", "/activity", "/incident", "/audit", "/account"},
    "analyst": {"/network-communications", "/publicly-accessible-services", "/combinations", "/unusual", "/intelligence",
                "/findings", "/account"},
    "external": {"/network-communications", "/publicly-accessible-services", "/intelligence", "/account"},
    "researcher": {"/definitions", "/findings", "/account"},
    "management": {"/management", "/findings", "/account"},
    "advisor": {"/advisory", "/findings", "/account"},
    "auditor": {"/activity", "/audit", "/account"},
}
DAY = ["introStats", "introTimeline", "introReports", "introSvcReports", "introSpecialCard", "introGlossary", "introScope"]
MAP = re.compile(r"mapbox-gl|deck\.gl|id=\"map\"|<section class=\"intro\"")


def get(role, path):
    r = CL[role][0].get(path, headers=UA)
    return r.status_code, r.headers.get("Location", ""), (r.get_data(as_text=True) if r.status_code == 200 else "")


def cards(html):
    """the destinations of the Overview's cards (the map page's Overview drew the map card as a button, btnExplore)"""
    out = set(re.findall(r'<a class="portal-card pc-\w+"(?: id="\w+")? href="([^"]+)"', html))
    if re.search(r'<button type="button" class="portal-card pc-map" id="btnExplore"(?! hidden)', html):
        out.add("/network-communications")
    return out


# the way out of the Overview's loading screen while one of its scripts never comes (arrive-fade.js)
with open(os.path.join(HERE, "..", "static", "js", "arrive-fade.js"), encoding="utf-8") as fh:
    WAY = re.search(r'contains\("ov-page"\) \? \["([^"]+)"', fh.read())

for role in ROLES:
    print(f"== {role}{' (sees the platforms)' if role in VIEW else ''}")
    st, loc, html = get(role, "/")
    ok(f"{role}: / is overview.html (the hero card)", st == 200 and 'class="ov-hero"' in html, (st, loc))
    ok(f"{role}: no map under it (no mapbox-gl, deck.gl, #map or Overview dialog)", html and not MAP.search(html),
       MAP.findall(html)[:4])
    ok(f"{role}: the drawing logo (svg.intro-logo with il-arc), not the still image",
       '<svg class="intro-logo"' in html and 'class="il-arc"' in html and 'class="ov-logo"' not in html)
    head = html.split("</head>")[0]
    ok(f"{role}: the arrival cover applies (arrive-fade.js in <head>, loader.js)", "js/arrive-fade.js" in head and "js/loader.js" in html)
    way = get(role, WAY.group(1)) if WAY else (0, "no other page named", "")
    ok(f"{role}: a loading screen that never ends leads to another page this role may open, not back to the Overview",
       'class="settings-page ov-page"' in html and way[0] == 200 and 'class="ov-hero"' not in way[2] and 'id="pkCard"' in way[2], way[:2])
    waits = [t for t in re.findall(r"(?i)<script\b[^>]*>", way[2].split("</head>")[-1]) if " defer" not in t]
    ok(f"{role}: ...and that page waits for no script, so it opens without the one that hangs", way[2] and not waits, waits[:4])
    ov = get(role, "/overview")
    ok(f"{role}: /overview is the same Overview" + (" (a 302 to /)" if role in VIEW else ""),
       ov[:2] == (302, "/") if role in VIEW else (ov[0] == 200 and 'class="ov-hero"' in ov[2]), ov[:2])
    got = cards(html)
    ok(f"{role}: its cards are the ones it had", got == CARDS.get(role, got), sorted(got ^ CARDS.get(role, got)))
    day = [i for i in DAY if f'id="{i}"' in html]
    if role in VIEW:
        ok(f"{role}: the report day's cards and the Glossary are on it", day == DAY, sorted(set(DAY) - set(day)))
        ok(f"{role}: drawn by overview-platforms.js (with glossary.js)", "js/overview-platforms.js" in html and "js/glossary.js" in html)
        nc = get(role, "/network-communications")
        ok(f"{role}: /network-communications is the map, its Overview button a link to /",
           nc[0] == 200 and "mapbox-gl" in nc[2] and re.search(r'<a class="demo-btn" id="btnOverview" href="/"', nc[2]) is not None, nc[:2])
        ok(f"{role}: the map page has no Overview inside it", '<section class="intro"' not in nc[2] and 'id="introStats"' not in nc[2])
    else:
        ok(f"{role}: none of the report day's cards, no script for them (masking unchanged)",
           not day and "overview-platforms.js" not in html, day)
        api = CL[role][0].get("/api/overview", headers=UA)
        ok(f"{role}: the day's data is refused to it", api.status_code in (302, 403), api.status_code)
        nc = get(role, "/network-communications")
        ok(f"{role}: never the map page", "mapbox-gl" not in nc[2], nc[:2])
    if role == "researcher":
        ok("researcher: no host identity on its Overview (no IP address, no host data script)",
           not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", html) and "app.js" not in html)
    if role == "external":
        ok("external: Abused or Compromised says it is masked", "block lists and leaked accounts (Shadowserver" in html
           and "Intelligence reports), masked. Today against the week." in html)    # the apostrophe is escaped in the page
        api = CL[role][0].get("/api/overview", headers=UA)
        if api.status_code == 200:
            ok("external: the day's data carries no IP address", not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", api.get_data(as_text=True)))
        else:
            print(f"  note: /api/overview answered {api.status_code} here (no reports database); the guard allows it to externals")

print(f"\n{checks - len(fails)} of {checks} overview-layout checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
