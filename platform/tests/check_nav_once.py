#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""RULE (the user, r90): each destination is offered once per page, per role. Static, no database:

1. The Overview screens (overview.html, the platforms' overview over the map in index.html) have no page buttons in
   their header: their "Your pages" cards offer each page; the bell, Tutorial and Log out stay.
2. A page with a labelled Overview button shows the logo as branding only: not a link, not a button, no data-go.
3. Rendered for every built-in role, no screen of the main pages offers one plain destination twice (a deep link with
   a #part or a ?query is another destination); index.html is two screens: its Overview dialog and the map.
4. Findings follow one rule (finding_rules.is_team): its buttons and cards are shown to exactly the roles that work the
   findings, the server refuses every other account, and the external role and the auditor get none.
5. The no-access page goes back to the role's own Overview; Settings has no second way to Definitions; the advisory
   portal's finding numbers open that finding; the map script no longer looks for the removed buttons.
7. Admin → Sign-up conflicts is its own tab, shown only with the 'users' permission, with
   its badge; the Users tab no longer holds the list (n9c, the user 2026-12-08).
8. The parts of Locked sign-ins and of Visitors are templates of their own, whole for the rights that may use them and
   empty for the others on whatever page includes them: the auditor gets no button and no decoy names. They are on LG
   Activity alone, not on Admin or the Audit portal as well, and the old links lead there.
The browser side (visible, uncovered navigation per page and role) is in browser_checks.py (nav_once).
Run from the platform's folder: python3 tests/check_nav_once.py (LG_HELD_DIR: held .new files).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if not os.path.isdir(os.path.join(HERE, "templates")):
    HERE = os.getcwd()
sys.path.insert(0, HERE)
S = os.environ.get("LG_HELD_DIR", "")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print(f"  ok   {name}")
    else:
        fails.append(name)
        print(f"  FAIL {name}  {str(detail)[:400]}")


def held(path):
    n = os.path.basename(path)
    return os.path.join(S, n + ".new") if S and os.path.exists(os.path.join(S, n + ".new")) else path


def read(path):
    p = held(path)
    return open(p, encoding="utf-8").read() if os.path.exists(p) else ""


from jinja2 import ChoiceLoader, Environment, FunctionLoader  # noqa: E402

import auth  # noqa: E402
import external_access  # noqa: E402
import finding_rules  # noqa: E402
import template_names  # noqa: E402

TDIR = os.path.join(HERE, "templates")
JDIR = os.path.join(HERE, "static", "js")
env = Environment(loader=ChoiceLoader([FunctionLoader(lambda name: read(os.path.join(TDIR, name)) or None)]))
env.policies["json.dumps_kwargs"] = {"sort_keys": True, "default": lambda o: None}   # a value the stub context lacks
env.globals.update(url_for=lambda *a, **k: "/static/" + str(k.get("filename", "")),
                   signin_css=lambda: "", signin_js=lambda *n: "", signin_land=lambda: "", sn=lambda n: n,   # signin_assets.py (the sign-in pages)
                   lg_greeting=lambda: ("Good morning, ", "Grace", ". Welcome to Looking Glass."),
                   lg_findings_team=lambda perms: finding_rules.is_team(lambda p: p in (perms or ())),
                   lg_external=external_access.is_external)
template_names.fill(env)      # the others, Flask's own too
ROLES = {k: sorted(v) for k, v in auth.DEFAULT_ROLES.items()}
TEAM = {r: finding_rules.is_team(lambda p, r=r: p in ROLES[r]) for r in ROLES}


def render(name, role, **kw):
    ctx = {"lg_perms": ROLES[role], "lg_role": role, "lg_user": f"lg-nav-{role}", "lg_name": "Grace", "lg_csrf": "t",
           "lg_peace": False, "message": "Not allowed here.", "statuses": []}
    ctx.update(kw)
    return env.get_template(name).render(**ctx)


def header_of(html):
    m = re.search(r'<header class="hud">(.*?)</header>', html, re.S)
    return m.group(1) if m else ""


def intro_of(html):
    """index.html: the Overview dialog (its own screen) and the rest (the map), apart."""
    i, j = html.find('<section class="intro"'), html.find('<div id="map"')
    return (html[i:j], html[:i] + html[j:]) if 0 <= i < j else ("", html)


def targets(html):
    """Every destination the markup offers: links and data-go buttons (no external, no file, no API)."""
    out = re.findall(r'<a\b[^>]*\bhref="(/[^"]*)"', html) + re.findall(r'\bdata-go="(/[^"]*)"', html)
    return [t for t in out if not re.match(r"^/(static|api|logout)(/|$)", t)]


def plain_dups(html):
    ts = [t for t in targets(html) if "#" not in t and "?" not in t]
    return sorted({t for t in ts if ts.count(t) > 1})


print("1. The Overview screens: no page buttons in their header")
nav = read(os.path.join(TDIR, "_page_nav.html"))
ok("_page_nav.html leaves the page items out on the Overview", 'nav_here != "overview"' in nav)
for role in ROLES:
    h = header_of(render("overview.html", role))
    ok(f"overview.html, {role}: the header has Log out and no page button", "nav-ic" not in h.replace('class="demo-btn nav-ic" id="btnGlossary"', "") and 'action="/logout"' in h,
       re.findall(r'aria-label="([^"]+)"', h))
idx = read(os.path.join(TDIR, "index.html"))
ok("index.html: no page group over the map's Overview (.intro-nav, #introSettings)", 'class="intro-nav"' not in idx and 'id="introSettings"' not in idx)
# 2026-12-09: the map page has no Overview inside it any more; overview.html is every role's Overview (checked above)
ok("index.html: no Overview dialog over the map (the Overview is overview.html)", '<section class="intro"' not in idx
   and 'id="btnOverview" href="/"' in idx)

print("2. The logo beside an Overview button is branding only")
for f in sorted(os.listdir(TDIR)):
    if not f.endswith(".html"):
        continue
    src = read(os.path.join(TDIR, f))
    has_overview = 'id="btnOverview"' in src or ('_page_nav.html' in src and "nav_here" in src)
    if not has_overview:
        continue
    bad = re.findall(r'<(?:a|button)\b[^>]*>\s*<img class="brand-mark"', src) + re.findall(r'class="brand-btn"', src) + \
        re.findall(r'<img class="brand-mark"[^>]*(?:data-go|tabindex|href)', src)
    ok(f"{f}: the logo is not a link, a button or focusable", not bad, bad)

print("3. Rendered for every role: no plain destination twice on one screen")
MAIN = ["overview.html", "index.html", "services.html", "settings.html", "admin.html"]
for name in MAIN:
    for role in ROLES:
        try:
            html = render(name, role)
        except Exception as e:  # noqa: BLE001
            ok(f"{name}, {role}: renders with the stub context", False, e)
            continue
        if name == "index.html":
            intro, rest = intro_of(html)
            screens = [("Overview dialog", intro), ("map", rest)]
        else:
            screens = [("page", html)]
        for label, part in screens:
            d = plain_dups(part)
            ok(f"{name} ({label}), {role}: each destination once", not d, d)

print("4. Findings: one rule, for the buttons, the cards and the server")
ok("external and the auditor are not in the findings team", not TEAM["external"] and not TEAM.get("auditor", False))
ok("researchers, management, analysts, advisors and admins are",
   all(TEAM[r] for r in ("researcher", "management", "analyst", "advisor", "admin") if r in TEAM), TEAM)
for role in ROLES:
    for name in ("overview.html", "_page_nav.html") + (("index.html", "services.html") if "view" in ROLES[role] else ()):
        html = render(name, role, nav_here="x", nav_go=False, portal_skip=[]) if name == "_page_nav.html" else render(name, role)
        ok(f"{name}, {role}: Findings {'offered' if TEAM[role] else 'not offered'}", ('href="/findings"' in html) == TEAM[role])
for f in ("_page_nav.html", "_portal_cards.html", "index.html", "services.html"):
    src = read(os.path.join(TDIR, f))
    ok(f"{f}: the Findings button or card follows lg_findings_team(lg_perms)", "lg_findings_team(lg_perms)" in src
       and 'lg_role != "auditor"' not in src)
fsrc = open(os.path.join(HERE, "findings.py"), encoding="utf-8").read()
ok("findings.py: allowed() is the team rule (pages and API refuse anyone else)", "and team()" in fsrc
   and "finding_rules.is_team(hp)" in fsrc and 'jinja_env.globals["lg_findings_team"]' in fsrc)
for mod in ("findings_live.py", "finding_watch.py", "beacon_findings.py"):
    src = open(os.path.join(HERE, mod), encoding="utf-8").read()
    ok(f"{mod}: refuses a non-team account with the plain message", "finding_rules.is_team" in src and "finding_rules.REFUSED" in src)

print("5. The other single ways")
for role in ROLES:
    want = "/"
    ok(f"denied.html, {role}: Back to the overview -> {want}", f'href="{want}"><span>Back to the overview' in render("denied.html", role))
st = render("settings.html", "admin", nav_go=True)
ok("settings.html: no Open Definitions card (the header's Definitions button is the way)", "Open Definitions" not in st
   and targets(st).count("/definitions") == 1, targets(st).count("/definitions"))
ap = read(os.path.join(JDIR, "advisory-portal.js"))
ok("advisory-portal.js: a finding's number opens that finding (/findings#f<id>)", 'link("/findings",' not in ap and "/findings#f${" in ap)
app_js = read(os.path.join(JDIR, "app.js"))
ok("app.js: no handler on the removed logo button or the intro's Settings button", '$("btnIntro")' not in app_js
   and '$("introSettings")' not in app_js, [s for s in ('$("btnIntro")', '$("introSettings")') if s in app_js])

print("6. External accounts: only the two platforms and Abused or Compromised are offered (r90, external_access.py)")
# by page (a ?query or #part is the same page); Your account too: on a public installation an external account
# registers its passkeys like everyone else (external_access.ACCOUNT, 2026-11-24)
EXT_OK = {"/", "/network-communications", "/publicly-accessible-services", "/intelligence", "/overview", "/account"}
for name in ("overview.html", "index.html", "services.html", "intelligence.html"):
    html = render(name, "external")
    offered = sorted({re.split(r"[?#]", t)[0] for t in targets(html)} - EXT_OK - {""})
    ok(f"{name}, external: no button or card to a page refused to externals", not offered, offered)
# the Overview is overview.html for every role (2026-12-09; it was the map page's Overview dialog for these roles)
ov_ext = render("overview.html", "external")
ok("overview.html, external: Your pages offer Abused or Compromised once", targets(ov_ext).count("/intelligence") == 1, targets(ov_ext))
ok("overview.html, analyst: Abused or Compromised offered too (unchanged)", targets(render("overview.html", "analyst")).count("/intelligence") == 1)
for role in ("researcher", "management", "advisor", "auditor"):
    ok(f"index/overview, {role}: no Abused or Compromised", 'href="/intelligence"' not in render("overview.html", role))
for name in ("index.html", "services.html"):
    ok(f"{name}, external: Copy JSON hidden (no copy for externals)", re.search(r'id="mCopy" hidden', render(name, "external"))
       and not re.search(r'id="mCopy" hidden', render(name, "analyst")))
ok("index.html: Look up buttons only with the 'malpedia' permission (data-lookups)", 'data-lookups="1"' not in render("index.html", "external")
   and 'data-lookups="1"' in render("index.html", "analyst"))

print("7. Admin → Sign-up conflicts is its own tab, with the 'users' permission only (n9c, 2026-12-08)")
SC_TAB = 'data-tab="signup-conflicts"'


def users_pane(html):
    m = re.search(r'id="pane-users"(.*?)</section>', html, re.S)
    return m.group(1) if m else ""


cases = [(role, ROLES[role]) for role in ROLES] + [("custom 'users' only", ["users"]), ("custom 'roles' only", ["roles"])]
for label, perms in cases:
    role = label if label in ROLES else "admin"
    html = render("admin.html", role, lg_perms=perms)
    want = "users" in perms
    ok(f"admin.html, {label}: the Sign-up conflicts tab {'shown' if want else 'not shown'}", (SC_TAB in html) == want)
    ok(f"admin.html, {label}: its pane {'there' if want else 'not there'}", ('id="pane-signup-conflicts"' in html) == want)
    ok(f"admin.html, {label}: the tab offered once at most", html.count(SC_TAB) <= 1, html.count(SC_TAB))
    ok(f"admin.html, {label}: the Users tab no longer holds the list", 'id="signup-conflicts"' not in users_pane(html))
adm = render("admin.html", "admin")
tabs = re.findall(r'data-tab="([^"]+)"', adm)
ok("admin.html: Users, Roles & permissions, Sign-up conflicts, and no other tab", tabs == ["users", "roles", "signup-conflicts"], tabs)
ok("admin.html: the tab carries the badge (#scBadge)", re.search(r'data-tab="signup-conflicts"[^>]*>[^<]*<span class="adm-badge" id="scBadge"', adm))
ajs = read(os.path.join(JDIR, "admin.js"))
ok("admin.js: /admin#signup-conflicts opens the tab (no longer mapped to Users)", '"signup-conflicts":' in ajs
   and "LGSignupConflicts" in ajs and '"#signup-conflicts"' not in ajs)
ok("admin.html: the roles table has its first heading before the roles are read, the word admin.js puts there",
   '<table class="hosts adm-table adm-matrix" id="rolesTable"><thead><tr><th>Permission</th></tr></thead>' in adm
   and 'th.append(el("th", null, "Permission"))' in ajs and '$("rolesTable").querySelector("thead").replaceChildren(th)' in ajs)

print("8. The parts of Locked sign-ins and of Visitors")
PARTS = {"_locked_signins.html": ("locksTable", {"users"}), "_decoy_names.html": ("decoyTable", {"users", "audit"}),
         "_locked_visitors.html": ("visLockTable", {"audit"})}
cases = {**ROLES, "custom 'users' only": ["users"], "custom 'audit' and 'settings'": ["audit", "settings"], "custom 'users' and 'audit'": ["users", "audit"]}
act = {role: render("activity.html", role, g={"user": {"key": ""}}) for role in ("admin", "auditor")}
for part, (table, rights) in PARTS.items():
    wrong = [who for who, perms in cases.items() if (f'id="{table}"' in render(part, "admin", lg_perms=perms)) != (rights <= set(perms))
             or not rights <= set(perms) and re.search(r"<(?:button|input|table|h2)\b", render(part, "admin", lg_perms=perms))]
    ok(f"{part}: there with {', '.join(sorted(rights))} together, else empty", not wrong and rights <= set(ROLES["admin"]), wrong)
    ok(f"activity.html takes {part} in, once", act["admin"].count(f'id="{table}"') == 1 and f'id="{table}"' not in read(os.path.join(TDIR, "activity.html")))
ok("_locked_signins.html: the tried names with 'audit' too", 'id="triedTable"' in render("_locked_signins.html", "admin")
   and 'id="triedTable"' not in render("_locked_signins.html", "admin", lg_perms=["users"]))
changing = {who for who, perms in cases.items() if {"users", "audit", "settings"} <= set(perms)}
ok("_locked_visitors.html: who may change nothing gets the list with its search, no tick box, no Unlock, no exceptions", all((who in changing) == all(x in html for x in ('type="checkbox"', 'id="excTable"', 'id="addException"', 'aria-label="Actions"'))
   and (who in changing) == any(x in html for x in ('type="checkbox"', 'id="excTable"', 'id="addException"', 'aria-label="Actions"')) and ("audit" in perms) == ('id="lkFind"' in html)
   for who, perms in cases.items() for html in (render("_locked_visitors.html", "admin", lg_perms=perms),)))
seen = act["auditor"]
ok("activity.html, auditor: Visitors with its four tables, once, and nothing to press in it", all(seen.count(f'id="{t}"') == 1 for t in ("visTable", "visMemTable", "visExcTable", "visAskedTable"))
   and not re.search(r"<(?:button|input)\b", render("_visitors.html", "auditor")))
ok("activity.html, auditor: the locked visitors to read; none of the administrators' parts, nor the bar that unlocks, and none of their scripts", [t for t, _r in PARTS.values() if f'id="{t}"' in seen] == ["visLockTable"]
   and all(f"js/{f}.js" in seen for f in ("visitors-audit", "admin-visitors")) and not re.search(r"js/admin-(?:locks|decoys)\.js", seen) and 'id="lkBar"' not in seen and 'id="lkBar"' in act["admin"])
old = {"admin.html": adm, "audit.html": render("audit.html", "admin", tabs=[], can_end=True)}
twice = [f"{page}: {x}" for page, html in old.items() for x in (*(f'id="{t}"' for t, _r in PARTS.values()), 'id="visTable"', 'data-tab="locks"', 'data-tab="visitors"',
         "js/admin-locks.js", "js/admin-decoys.js", "js/admin-visitors.js", "js/visitors-audit.js") if x in html]
ok("Admin and the Audit portal hold none of the four parts any more: one place", not twice, twice)
ok("the old links, /admin#locks and /audit#visitors, lead to LG Activity, Access locks, without a stop in the browser's history",
   'if (first === "locks") { location.replace("/activity#locked"); return; }' in ajs
   and 'if (location.hash === "#visitors") { location.replace("/activity#locked"); return; }' in read(os.path.join(JDIR, "audit.js"))
   and 'VIEWS = { locked: "locks",' in read(os.path.join(JDIR, "activity-shell.js")))
stale = [f for d in (HERE, os.path.join(HERE, "manage"), JDIR, TDIR) for f in sorted(os.listdir(d)) if f.endswith((".py", ".js", ".html"))
         and re.search(r"/admin#locks|/audit#visitors|Admin(?: >|,| →) Locked|Audit portal(?: ->|,| →) Visitors", read(os.path.join(d, f)))]
ok("no page, script or message names the old place", not stale, stale)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
