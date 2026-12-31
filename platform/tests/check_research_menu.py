#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The menu groups and the Research page (patterns_spec.md section 5, :170-196; QUESTIONS.md 2 and 3, "build them all
in this release"). No database, no server: the header and the pages are drawn with Jinja as tests/check_nav_menus.py
draws them, and the address rules are auth.py's own lists.

1. Item 3, the name: the page at /definitions is called "Research" everywhere a person reads its name (the header
   button of every page, the two platforms' headers, the Overview card, the page's own title and sub-title); its
   address stays /definitions (the route in app.py, auth.py's lists), so every older link, bookmark and bell link
   still works; no link goes to a /research address that does not exist.
2. Item 2, the groups (spec :171-186): for every built-in role the header is Today, Monitor, Research, Reports,
   Investigate, Findings, Your account, then the gear (Settings, Security, Admin, Audit portal; the user's n8b), each
   group only with the pages the role opens; no role gets more top-level buttons than the pages it had; admin at most
   9 (spec :186: "admin 14 buttons -> 7 + Audit portal + Your account").
3. Per role, the moved pages still answer as before (spec :195-196): for each role without 'view' (researcher,
   management, advisor, auditor) every page its header offers is in the address list auth.py lets it through
   (DEFINITIONS_PATHS, MANAGEMENT_PATHS, ADVISORY_PATHS, AUDIT_PATHS or the route-checked ones), and every other page
   of the header is NOT in it (so it is refused or sent to its own portal, as before). The routes the P2 features
   added follow the same lists: the pattern panel on a finding (/api/findings/<id>/pattern) for researchers,
   management and advisors (the Today card's /api/mgmt/asks is removed in lgolink3b: no asks for management); the pattern tiles'
   /api/intel/patterns/counts for researchers; none of them for the auditor.
NEGATIVES (prove the checks can fail): the management header checked against the researchers' list must report a
page out of bounds; a copy of the header with the button named "Definitions" again must fail the name check; a
header with an extra /research link must fail the "no unrouted link" check.
Run from the platform's folder: python3 tests/check_research_menu.py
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
PAGES = ["/", "/network-communications", "/publicly-accessible-services", "/intelligence", "/unusual", "/definitions",
         "/advisory", "/management", "/combinations", "/findings", "/account", "/settings", "/security", "/admin", "/activity", "/incident", "/audit"]


def nav(role, peace=False, here="x", src=None):
    t = env.from_string(src) if src is not None else env.get_template("_page_nav.html")
    return t.render(lg_perms=ROLES[role], lg_role=role, lg_name="Grace", lg_csrf="t", lg_role_name=role, lg_peace=peace,
                    nav_here=here, nav_go=False)


def dests(html):
    return re.findall(r'\bhref="(/[^"#?]*)', html) + re.findall(r'\bdata-go="(/[^"#?]*)', html)


def top_level(html):
    """The header's own buttons: plain entries and menu buttons (not the entries inside a menu), Log out and the Glossary apart."""
    outside = re.sub(r"<details\b.*?</details>", "<MENU>", html, flags=re.S)
    return len(re.findall(r'class="demo-btn nav-ic"(?! id="btnGlossary")', outside)) + outside.count("<MENU>")


# ---------------------------------------------------------------- the checks as functions (the negatives call them)
def research_name_problems(html):
    """Every /definitions entry is named Research (its aria-label and its words), never Definitions."""
    out = []
    for m in re.finditer(r'<(?:a|button)\b[^>]*(?:href|data-go)="/definitions"[^>]*>(.*?)</(?:a|button)>', html, re.S):
        tag = m.group(0)
        if 'aria-label="Research"' not in tag and "<span>Research</span>" not in tag:
            out.append("not named Research")
        if re.search(r">\s*Definitions\s*<", tag) or 'aria-label="Definitions"' in tag:
            out.append("named Definitions")
    return out


def unrouted(html):
    """Links to an address the platform does not answer (the rename keeps /definitions; there is no /research)."""
    return [d for d in dests(html) if d == "/research" or d.startswith("/research/")]


def role_list(role):
    """The address list auth.py's gate lets a role without 'view' through (auth.py, the order of its gate), or None
    for a role with 'view' (its pages check their own permission)."""
    perms = set(ROLES[role])
    if "view" in perms:
        return None
    if auth.MANAGEMENT_ONLY in perms and not ({"definitions", "networks"} & perms):
        return auth.MANAGEMENT_PATHS
    if "advisory" in perms and not ({"definitions", "networks"} & perms):
        return auth.ADVISORY_PATHS
    if role == auth.AUDITOR_ROLE:
        return auth.AUDIT_PATHS
    if {"definitions", "networks"} & perms:
        return auth.DEFINITIONS_PATHS
    return ()


def passes(path, paths):
    p = "/overview" if path == "/" else path
    return auth.path_in(p, auth.ROUTE_CHECKS_PATHS) or auth.path_in(p, paths)


def out_of_bounds(html, paths):
    """Pages the header offers that the role's list does not let through."""
    return [d for d in dests(html) if d in PAGES and not passes(d, paths)]


def not_offered_but_open(html, paths, role):
    """Pages the header does NOT offer that the list still lets through (a moved page that stopped refusing).
    /overview's "/" and the route-checked pages (Your account, Admin, Audit: their routes check) are left out."""
    offered = set(dests(html))
    return [p for p in PAGES if p not in offered and p not in ("/", "/account", "/admin", "/activity", "/audit")
            and not auth.path_in(p, auth.ROUTE_CHECKS_PATHS) and auth.path_in(p, paths)
            and not (p == "/findings" and not finding_rules.is_team(lambda q: q in ROLES[role]))]


print("1. Item 3: the page at /definitions is called Research; its address stays")
for role in ROLES:
    for peace in (False, True):
        for here in ("x", "findings", "settings"):
            h = nav(role, peace, here)
            ok(f"{role}{' (Peace)' if peace else ''} on {here}: the /definitions button is named Research, never Definitions",
               not research_name_problems(h), research_name_problems(h))
            ok(f"…{role}{' (Peace)' if peace else ''} on {here}: no link to a /research address", not unrouted(h), unrouted(h))
for page in ("index.html", "services.html"):
    t = read("templates", page)
    m = re.search(r'<a class="demo-btn account-btn" href="/definitions"[^>]*>.*?</a>', t, re.S)
    ok(f"{page}: the header's /definitions button reads Research", bool(m) and "<span>Research</span>" in m.group(0)
       and "<span>Definitions</span>" not in m.group(0), m.group(0)[-200:] if m else None)
cards = read("templates", "_portal_cards.html")
ok("the Overview card of /definitions is named Research", re.search(r'"/definitions", "Research", ', cards) is not None
   and not re.search(r'"/definitions", "Definitions", ', cards))
d = read("templates", "definitions.html")
ok("definitions.html: its title is Looking Glass · Research", "<title>Looking Glass · Research</title>" in d)
ok("definitions.html: its sub-title begins with Research", re.search(r'class="brand-sub"><span>Research: ', d) is not None)
ok("the address stays: app.py answers /definitions", '@app.route("/definitions")' in read("app.py"))
ok("…and auth.py's lists keep it (researchers let through, Peace of mind closes it as before)",
   "/definitions" in auth.DEFINITIONS_PATHS and any(e == "/definitions" for e in auth.PEACE_CLOSED))
ok("no template links to /research", not any(re.search(r'(?:href|data-go)="/research\b', read("templates", f))
                                               for f in os.listdir(os.path.join(HERE, "templates")) if f.endswith(".html")))

print("2. Item 2: the groups, in the order of spec :171-186 and the user's n8b / n8d")
ORDER = ["today", "monitor", "research", "reports", "investigate", "findings", "account", "settings"]
src = read("templates", "_page_nav.html")
groups = re.findall(r'\("(\w+)", "[^"]+", "[^"]*", \[[^\]]*\]\)', src.split("{%- set _groups = [")[1].split("] -%}")[0])
ok("the header's groups are Today, Monitor, Research, Reports, Investigate, Findings, Your account, Settings", groups == ORDER, groups)
ok("Research holds the Research page (/definitions), Investigate the combination search, Reports the two portals",
   '("research", "Research", ' in src and '["definitions"]' in src and '["combinations"]' in src and '["advisory", "executive"]' in src)
BEFORE = {"admin": 14, "advisor": 4, "analyst": 8, "auditor": 3, "external": 5, "management": 4, "researcher": 4}
for role in ROLES:
    h = nav(role)
    n = top_level(h)
    ok(f"{role}: {n} top-level buttons, no more than the {BEFORE.get(role, n)} pages it had", n <= BEFORE.get(role, n), n)
ok("admin: at most 9 top-level buttons (spec :186: 7 + Audit portal + Your account)", top_level(nav("admin")) <= 9, top_level(nav("admin")))

print("3. The moved pages refuse the roles they refused before (spec :195-196)")
for role in ROLES:
    paths = role_list(role)
    if paths is None:
        print(f"  ..   {role}: has 'view' (each page's own route checks its permission; tests/check_page_routes.py)")
        continue
    for peace in (False,):
        h = nav(role, peace)
        ok(f"{role}: every page its header offers passes auth.py's list", not out_of_bounds(h, paths), out_of_bounds(h, paths))
        ok(f"{role}: no page its header leaves out passes auth.py's list", not not_offered_but_open(h, paths, role),
           not_offered_but_open(h, paths, role))
NEW = {"/api/findings/7/pattern": {"researcher", "management", "advisor"}, "/api/findings/patterns": {"researcher", "management", "advisor"},
       "/api/intel/patterns/counts": {"researcher"}, "/api/intel/patterns/asks": {"researcher"}}
for path, who in NEW.items():
    for role in ROLES:
        paths = role_list(role)
        if paths is None:
            continue
        ok(f"{path}: {'reached' if role in who else 'refused'} by {role}'s list", passes(path, paths) == (role in who))

print("4. NEGATIVES: the checks above can fail")
ok("NEGATIVE: the management header checked against the researchers' list reports a page out of bounds",
   bool(out_of_bounds(nav("management"), auth.DEFINITIONS_PATHS)), out_of_bounds(nav("management"), auth.DEFINITIONS_PATHS))
bad = src.replace('"/definitions", "Research", ', '"/definitions", "Definitions", ')
ok("NEGATIVE: a header naming the button Definitions again fails the name check",
   bad != src and bool(research_name_problems(nav("admin", src=bad))))
ok("NEGATIVE: a header with a /research link fails the no-unrouted-link check",
   bool(unrouted(nav("admin") + '<a class="demo-btn nav-ic" href="/research">Research</a>')))
ok("NEGATIVE: a list that lets the researcher into the Executive portal is caught",
   bool(not_offered_but_open(nav("researcher"), auth.DEFINITIONS_PATHS + ("/management",), "researcher")))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
