#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The header's grouped menus and the Security page (the lead's queue, item 8 phase 1, 2026-12-08). No database.

1. For every built-in role, with and without Peace of mind, the header (_page_nav.html) offers exactly the pages it
   offered before the menus (the table below, taken from the flat list it replaced), plus Security wherever the role
   has Settings. Nothing is added or taken away otherwise.
2. The groups: a group with two pages or more is a menu (<details class="nav-menu">) holding exactly those pages; a
   group with one page left is that page's plain button; the page you are on is never offered; the Overview has no
   page buttons; Settings is the last group, then Log out; each destination once. The gear (n8b) holds Settings,
   Security, Admin and the Audit portal, each only for the roles with its permission, for every role, with and without
   Peace of mind and on each of those pages; no other header button repeats them.
3. On a page that guards unsaved changes (nav_go) every entry, in a menu or not, is a data-go button, never a link.
4. The Security page: GET /security draws security.html for the 'settings' permission and refuses anyone else with the
   Settings refusal page (403); it holds the five cards, and Settings no longer does; older /settings#card… links are
   sent on to /security; the bell's links name /security.
5. The menus' behaviour (header-tips.js): one open at a time, Escape and a click elsewhere close it; nothing fetched.
6. The two platforms (index.html, services.html) have the same gear (_platform_gear.html, n8c): exactly the pages each
   role may open, in the same order, Settings still the #btnSettings their scripts open; no Admin button of their own.
7. n8d (the user, 2026-12-08): Research before Reports, Combinations and Findings after Reports, in the header of every
   page for every role (with and without Peace of mind), on the two platforms too; the tour follows the page's order.
Run from the platform's folder: python3 tests/check_nav_menus.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if not os.path.isdir(os.path.join(HERE, "templates")):
    HERE = os.getcwd()
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print(f"  ok   {name}")
    else:
        fails.append(name)
        print(f"  FAIL {name}  {str(detail)[:400]}")


def read(*p):
    return open(os.path.join(HERE, *p), encoding="utf-8").read()


from jinja2 import Environment, FileSystemLoader  # noqa: E402

import auth  # noqa: E402
import external_access  # noqa: E402
import finding_rules  # noqa: E402
import template_names  # noqa: E402

env = Environment(loader=FileSystemLoader(os.path.join(HERE, "templates")))
env.globals.update(url_for=lambda *a, **k: "/static/" + str(k.get("filename", "")),
                   lg_findings_team=lambda perms: finding_rules.is_team(lambda p: p in (perms or ())),
                   lg_external=external_access.is_external)
template_names.fill(env)      # the others, Flask's own too
ROLES = {k: sorted(v) for k, v in auth.DEFAULT_ROLES.items()}

# what the flat header offered (nav_here elsewhere), measured on the code before the menus (2026-12-08, live), LG Activity and Incident assessment (2026-12-29)
BEFORE = {
    ("admin", False): ["/", "/account", "/activity", "/admin", "/advisory", "/audit", "/combinations", "/definitions", "/findings", "/incident", "/intelligence",
                       "/management", "/network-communications", "/publicly-accessible-services", "/settings", "/unusual"],
    ("admin", True): ["/", "/account", "/activity", "/admin", "/advisory", "/audit", "/combinations", "/incident", "/management", "/settings"],
    ("advisor", False): ["/", "/account", "/advisory", "/findings"],
    ("advisor", True): ["/", "/account", "/advisory"],
    ("analyst", False): ["/", "/account", "/combinations", "/findings", "/intelligence", "/network-communications",
                         "/publicly-accessible-services", "/unusual"],
    ("analyst", True): ["/", "/account", "/combinations"],
    ("auditor", False): ["/", "/account", "/activity", "/audit"],
    ("auditor", True): ["/", "/account", "/activity", "/audit"],
    ("external", False): ["/", "/account", "/intelligence", "/network-communications", "/publicly-accessible-services"],
    ("external", True): ["/", "/account"],
    ("management", False): ["/", "/account", "/findings", "/management"],
    ("management", True): ["/", "/account", "/management"],
    ("researcher", False): ["/", "/account", "/definitions", "/findings"],
    ("researcher", True): ["/", "/account"],
}


def nav(role, peace=False, here="x", go=False):
    return env.get_template("_page_nav.html").render(lg_perms=ROLES[role], lg_role=role, lg_name="Grace", lg_csrf="t",
                                                     lg_role_name=role, lg_peace=peace, nav_here=here, nav_go=go)


def dests(html):
    return re.findall(r'\bhref="(/[^"]*)"', html) + re.findall(r'\bdata-go="(/[^"]*)"', html)


print("1. Every role is offered the pages it was offered before, plus Security with Settings")
ok("the table covers every built-in role", {r for r, _ in BEFORE} == set(ROLES), sorted(set(ROLES) ^ {r for r, _ in BEFORE}))
for (role, peace), was in sorted(BEFORE.items()):
    if role not in ROLES:
        continue
    want = set(was) | ({"/security"} if "settings" in ROLES[role] else set())
    got = dests(nav(role, peace))
    ok(f"{role}{' (Peace of mind)' if peace else ''}: the same pages" + (" plus Security" if "settings" in ROLES[role] else ""),
       set(got) == want, f"missing {sorted(want - set(got))}, extra {sorted(set(got) - want)}")
    ok(f"…{role}{' (Peace)' if peace else ''}: each once", len(got) == len(set(got)), sorted(got))

print("2. The groups")
src = read("templates", "_page_nav.html")
GROUPS = {"monitor": ["/network-communications", "/publicly-accessible-services", "/intelligence", "/unusual"],
          "reports": ["/advisory", "/management"], "settings": ["/settings", "/security", "/admin", "/activity", "/incident", "/audit"]}
# n8b: the gear holds the administration pages, each for the roles with its permission (and nothing else)
GEAR_PERM = {"/settings": "settings", "/security": "settings", "/admin": "users", "/activity": "audit", "/incident": "settings", "/audit": "audit"}
for role in ROLES:
    html = nav(role)
    for g, pages in GROUPS.items():
        have = [p for p in pages if p in dests(html)]
        m = re.search(r'<details class="nav-menu nav-menu-' + g + r'">(.*?)</details>', html, re.S)
        if len(have) >= 2:
            ok(f"{role}: {g} is a menu with exactly its pages", bool(m) and sorted(dests(m.group(1))) == sorted(have),
               (have, dests(m.group(1)) if m else None))
        else:
            ok(f"{role}: {g} with {len(have)} page{'s' if len(have) != 1 else ''} is no menu", not m)
    ok(f"{role}: Log out comes last", html.rstrip().endswith("</form>") and html.count('action="/logout"') == 1)
    for peace in (False, True):
        for here in ("x", "settings", "security", "admin", "activity", "incident", "audit"):
            h = nav(role, peace, here=here)
            want = [p for p in GROUPS["settings"] if GEAR_PERM[p] in ROLES[role] and p != f"/{here}"]
            m = re.search(r'<details class="nav-menu nav-menu-settings">(.*?)</details>', h, re.S)
            outside = dests(h.replace(m.group(0), "")) if m else dests(h)
            if len(want) >= 2:
                good = bool(m) and dests(m.group(1)) == want and not set(want) & set(outside)
            else:               # one page left: its plain button, as every group; none: nothing
                good = not m and [p for p in outside if p in GROUPS["settings"]] == want
            ok(f"{role}{' (Peace)' if peace else ''} on {here}: the gear offers exactly {want or 'nothing'}, in this order, "
               "and no other header button repeats them", good, (want, dests(m.group(1)) if m else None, outside))
admin = nav("admin")
pos = {p: admin.find(f'href="{p}"') for p in ("/", "/network-communications", "/definitions", "/advisory", "/combinations",
                                                 "/findings", "/account", "/settings", "/security", "/admin", "/activity", "/incident", "/audit")}
ok("admin: Today, Monitor, Research, Reports, Investigate, Findings, Your account, then the gear: Settings, Security, Admin, LG Activity, Incident assessment, Audit portal (n8d)",
   all(v >= 0 for v in pos.values()) and list(pos.values()) == sorted(pos.values()), pos)
# n8d (the user, 2026-12-08): "combo and findings should come after reports and research should come before reports",
# for every role, with and without Peace of mind, on every page the header is drawn on: the pages each role has keep
# this order (Overview, the activity menu, Research, Reports, Combinations, Findings, then Your account and the gear)
ORDER = ["/", "/network-communications", "/publicly-accessible-services", "/intelligence", "/unusual", "/definitions",
         "/advisory", "/management", "/combinations", "/findings", "/account", "/settings", "/security", "/admin", "/activity", "/incident", "/audit"]
for role in ROLES:
    for peace in (False, True):
        for here in ("x", "findings", "combinations", "definitions", "advisory", "settings"):
            got = [p for p in dests(nav(role, peace, here=here)) if p in ORDER]
            ok(f"{role}{' (Peace)' if peace else ''} on {here}: the header in the n8d order",
               got == sorted(got, key=ORDER.index), got)
ok("no header button of its own for Security or the Audit portal (only in the gear)",
   not re.search(r'\("(security|audit)", "(Security|Audit portal)", "(Security|Audit portal)", \["(security|audit)"\]\)', src)
   and '["settings", "security", "admin", "activity", "incident", "audit"]' in src)
ok("the gear menu's button is the gear, whichever page is first in it",
   '_gear if gkey == "settings" else _in[0][5]' in src and nav("admin", here="settings").count(src.split('{%- set _gear = "')[1].split('"')[0]) >= 1)
ok("admin: Research is the Definitions page's button, named Research", 'href="/definitions"' in admin
   and re.search(r'href="/definitions"[^>]*aria-label="Research"', admin))
ok("the menus are <details> with a named button (aria-label) and the group's tooltip",
   '<details class="nav-menu nav-menu-{{ gkey }}"><summary class="demo-btn nav-ic nav-menu-btn" title="{{ gtip }}" aria-label="{{ gname }}">' in src)
for here, href in (("settings", "/settings"), ("security", "/security"), ("admin", "/admin"), ("findings", "/findings"),
                   ("map", "/network-communications"), ("audit", "/audit"), ("activity", "/activity"), ("incident", "/incident"), ("account", "/account")):
    h = nav("admin", here=here)
    ok(f"admin on {here}: that page is not offered, the rest are", href not in dests(h)
       and set(dests(h)) == (set(BEFORE[("admin", False)]) | {"/security"}) - {href}, sorted(dests(h)))
h = nav("admin", here="settings")
ok("admin on Settings: the gear holds Security, Admin, LG Activity, Incident assessment and the Audit portal", "nav-menu-settings" in h
   and dests(re.search(r'<details class="nav-menu nav-menu-settings">(.*?)</details>', h, re.S).group(1)) == ["/security", "/admin", "/activity", "/incident", "/audit"])
h = nav("auditor")
ok("auditor: LG Activity and the Audit portal, in the gear menu",
   dests(re.search(r'<details class="nav-menu nav-menu-settings">(.*?)</details>', h, re.S).group(1)) == ["/activity", "/audit"])
for role in ROLES:
    ok(f"{role} on the Overview: no page button (the Glossary's is none)", "nav-ic" not in nav(role, here="overview").replace('class="demo-btn nav-ic" id="btnGlossary"', "") and "nav-menu" not in nav(role, here="overview"))

print("3. Pages that guard unsaved changes: data-go buttons only")
g = nav("admin", go=True)
ok("admin, nav_go: no link, every entry a data-go button (in the menus too)", not re.search(r'<a\b', g)
   and set(re.findall(r'data-go="([^"]+)"', g)) == set(BEFORE[("admin", False)]) | {"/security"}
   and re.search(r'<button type="button" class="nav-menu-item" data-go=', g))

print("4. The Security page")
sec = read("templates", "security.html")
st = read("templates", "settings.html")
CARDS = ("cardSigninName", "cardSigninCheck", "cardPwPolicy", "cardCode", "cardUnits")
ok("security.html holds the five cards, Settings none of them", all(f'id="{c}"' in sec for c in CARDS)
   and not any(f'id="{c}"' in st for c in CARDS), [c for c in CARDS if f'id="{c}"' in st])
ok("…with their scripts (password-policy.js, code-integrity.js), loader.js and the header", "js/password-policy.js" in sec
   and "js/code-integrity.js" in sec and "js/loader.js" in sec and '{% set nav_here = "security" %}' in sec
   and "js/password-policy.js" not in st and "js/code-integrity.js" not in st)
ok("…not hidden until settings.js runs (no st-pending: settings.js is not on this page)", "st-pending" not in sec and "settings.js" not in sec)
from flask import Flask  # noqa: E402

import security_page  # noqa: E402
import signin_assets  # noqa: E402

for allowed in (True, False):
    fa = Flask("security-page-check", template_folder=os.path.join(HERE, "templates"))
    fa.jinja_env.globals.update(env.globals)
    fa.context_processor(lambda allowed=allowed: {"lg_perms": ROLES["admin"] if allowed else ROLES["analyst"], "lg_role": "admin" if allowed else "analyst",
                                                  "lg_name": "Grace", "lg_csrf": "t", "lg_role_name": "x", "lg_peace": False})
    signin_assets.install(fa, {"base_dir": HERE})   # the refusal page (denied.html) draws the sign-in look
    security_page.install(fa, {"has_perm": lambda p, allowed=allowed: allowed and p == "settings"})
    r = fa.test_client().get("/security")
    body = r.get_data(as_text=True)
    if allowed:
        ok("GET /security with 'settings': 200, the Security page", r.status_code == 200 and "Looking Glass · Security" in body
           and 'id="cardCode"' in body, r.status_code)
    else:
        ok("GET /security without it: 403, the Settings refusal words, no card", r.status_code == 403
           and security_page.REFUSED in body and 'id="cardCode"' not in body, r.status_code)
ok("security_page asks for 'settings', as Settings does", security_page.PERM == "settings")
ps = read("static", "js", "pipeline-settings.js")
ok("an older /settings#card… link (a bell notification sent before) is sent on to /security",
   'window.LGLoader.go(`/security#${h}`)' in ps and 'location.replace(`/security#${h}`)' in ps and all(f'"{c}"' in ps for c in CARDS))
for mod in ("code_integrity.py", "unit_check.py", "pipeline_secrets.py"):
    s = read(mod)
    ok(f"{mod}: the bell links name /security, never /settings#card", "/settings#card" not in s and "/security#card" in s)
ok("features.py installs the page", "security_page.install(app" in read("features.py"))
ok("the Overview offers Security beside Settings (the 'settings' permission)",
   '("admin", "security", "settings" in lg_perms, "/security", "Security"' in read("templates", "_portal_cards.html"))

print("5. The menus' behaviour")
ht = read("static", "js", "header-tips.js")
ok("header-tips.js: one menu open at a time, Escape (focus back) and a click elsewhere close it, nothing fetched",
   '"toggle"' in ht and "m !== d" in ht and 'e.key !== "Escape"' in ht and "s.focus()" in ht and "!m.contains(e.target)" in ht
   and "fetch(" not in ht and "innerHTML" not in ht)
css = read("static", "css", "app.css")
ok("app.css: the menu list is above the page, the Settings menu keeps its place before Log out",
   ".nav-menu-list {" in css and "z-index: 60" in css and ".hud-right > details.nav-menu-settings { order: 98; }" in css)
nt = read("static", "js", "notifications.js")
ok("the bell still goes before Settings when Settings is a menu", "details.nav-menu-settings" in nt)

print("6. The two platforms' gear (n8c): Settings, Security, Admin, LG Activity, Incident assessment, the Audit portal, as on the other pages")


def gear(role, hidden):
    return env.get_template("_platform_gear.html").render(lg_perms=ROLES[role], gear_hidden_settings=hidden)


for role in ROLES:
    for hidden in (False, True):
        h = gear(role, hidden)
        perms = ROLES[role]
        want = ["/settings"] * ("settings" in perms) + [p for p in ("/security", "/admin", "/activity", "/incident", "/audit") if GEAR_PERM[p] in perms]
        # in page order: each link, and the visible #btnSettings (it opens /settings?for=... from the page's script)
        got = [mm.group(1) or "/settings" for mm in re.finditer(r'href="(/[^"]*)"|<button[^>]*id="btnSettings"(?![^>]*\bhidden\b)[^>]*>', h)]
        m = re.search(r'<details class="nav-menu nav-menu-settings">(.*?)</details>', h, re.S)
        if len(want) >= 2:
            good = bool(m) and got == want and h.count("<details") == 1 and m.group(1).count('class="nav-menu-item"') == len(want)
        else:
            good = not m and got == want
        ok(f"{role}{' (services)' if hidden else ' (map)'}: the gear offers exactly {want or 'nothing'}, in this order"
           + (", as a menu" if len(want) >= 2 else ""), good, (want, got))
        n_btn = h.count('id="btnSettings"')
        ok(f"…{role}{' (services)' if hidden else ' (map)'}: one #btnSettings for the page's script"
           + (" (hidden: no Settings)" if hidden and "settings" not in perms else ""),
           n_btn == (1 if "settings" in perms or hidden else 0)
           and (("settings" in perms) or not hidden or re.search(r'id="btnSettings" hidden', h)), n_btn)
for page in ("index.html", "services.html"):
    t = read("templates", page)
    ok(f"{page}: the gear is included, no Admin or Settings button of its own (n8c)",
       '{% include "_platform_gear.html" %}' in t and 'href="/admin"' not in t and t.count('id="btnSettings"') == 0, page)
ok("…the map has no hidden Settings button (app.js checks for it), Services has one (services.js needs it)",
   "{% set gear_hidden_settings = false %}" in read("templates", "index.html")
   and "{% set gear_hidden_settings = true %}" in read("templates", "services.html"))

print("7. The platforms' headers in the same order (n8d): Research, Reports (Executive), Combinations, Findings")
P_ORDER = ["/definitions", "/management", "/combinations", "/findings"]
penv = Environment(loader=FileSystemLoader(os.path.join(HERE, "templates")))
penv.globals.update(env.globals)
penv.globals.update(signin_css=lambda: "", signin_js=lambda *n: "", signin_land=lambda: "", sn=lambda n: n,
                    lg_greeting=lambda: ("Good morning, ", "Grace", ". Welcome to Looking Glass."))
penv.policies["json.dumps_kwargs"] = {"sort_keys": True, "default": lambda o: None}


def hud(page, role, peace=False):
    html = penv.get_template(page).render(lg_perms=ROLES[role], lg_role=role, lg_name="Grace", lg_csrf="t", lg_role_name=role,
                                          lg_peace=peace, lg_user="lg-nav", statuses=[], message="")
    m = re.search(r'<header class="hud">(.*?)</header>', html, re.S)
    return m.group(1) if m else html


for page in ("index.html", "services.html"):
    for role in [r for r in ROLES if "view" in ROLES[r]]:
        for peace in (False, True):
            got = [p for p in dests(hud(page, role, peace)) if p in P_ORDER]
            ok(f"{page}, {role}{' (Peace)' if peace else ''}: {got or 'none of the four'} in the n8d order",
               got == sorted(got, key=P_ORDER.index) and len(got) == len(set(got)), got)
    t = read("templates", page)
    ok(f"{page}: all four buttons there, in the n8d order", [t.find(f'href="{p}"') for p in P_ORDER]
       == sorted(t.find(f'href="{p}"') for p in P_ORDER) and all(f'href="{p}"' in t for p in P_ORDER))
tj = read("static", "js", "tour.js")
ok("the tour walks the header buttons in the page's own order (querySelectorAll, never sorted): the new order is its order",
   'document.querySelectorAll(".hud-right .nav-ic, .hud-right .demo-btn' in tj
   and not re.search(r"heads\s*\.sort\(", tj))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
