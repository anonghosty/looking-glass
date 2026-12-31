#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No Looking Glass asks card on the Overview, for any role (lgolink3b; the user, 2026-12-09: "this shouldnt be on
overview", and earlier "looking glass asks is just for research/ti analyst pages"; then "yes": management gets NO
Looking Glass asks at all, so the card, its script and its route /api/mgmt/asks are removed). No database, no server:
templates/overview.html drawn with Jinja for every built-in role, as tests/check_nav_menus.py draws the headers.

1. For every built-in role, with and without Peace of mind: no #cardToday, no asks-today.js and no org-patterns.css on
   the Overview.
2. The Overview's own layout holds for every role: the greeting (ov-hero), then the day's figures (ov-day, where the
   role has them), then Your pages (ov-yours); no map under it; the researcher's page has no app.js and no address.
3. The asks stay where they belong: _patterns_card.html and org-patterns.js are on definitions.html (the research
   page) and unusual.html (the TI analysts' page). The card's own files are gone (_asks_today.html, asks-today.js).
NEGATIVE (proves the checks can fail): live's Overview before lgolink3b (the card included for the roles
/api/mgmt/asks answers) FAILS for analyst, admin and management.
Run from the platform's folder: python3 tests/check_today_card_overview.py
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
                   lg_external=external_access.is_external,
                   lg_greeting=lambda: ("Good morning, ", "Grace", ". Welcome to Looking Glass."))
template_names.fill(env)      # the others, Flask's own too
ROLES = {k: sorted(v) for k, v in auth.DEFAULT_ROLES.items()}
MAP = re.compile(r"mapbox-gl|deck\.gl|id=\"map\"|<section class=\"intro\"")
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def page(role, peace=False, src=None):
    t = env.from_string(src) if src is not None else env.get_template("overview.html")
    return t.render(lg_perms=ROLES[role], lg_role=role, lg_name="Grace", lg_csrf="t", lg_role_name=role, lg_peace=peace)


def card_problems(html):
    out = []
    if 'id="cardToday"' in html:
        out.append("card")
    if "/static/js/asks-today.js" in html:
        out.append("script")
    if "/static/css/org-patterns.css" in html:
        out.append("styles")
    return out


def order_problem(html):
    hero, day, yours = html.find('<section class="ov-hero">'), html.find('<section class="ov-day"'), html.find('<section class="ov-yours">')
    return None if 0 <= hero < yours and (day < 0 or hero < day < yours) else (hero, day, yours)


print(f"1. No asks card on the Overview: {len(ROLES)} roles, with and without Peace of mind")
ok("the built-in roles are the 7 the lead names", len(ROLES) == 7, sorted(ROLES))
for role in ROLES:
    for peace in (False, True):
        h = page(role, peace)
        ok(f"{role}{' (Peace of mind)' if peace else ''}: no card, no asks-today.js, no org-patterns.css", not card_problems(h), card_problems(h))

print("2. The Overview's own layout")
for role in ROLES:
    for peace in (False, True):
        h = page(role, peace)
        ok(f"{role}{' (Peace of mind)' if peace else ''}: greeting, then the day's figures, then Your pages", order_problem(h) is None, order_problem(h))
        ok(f"{role}{' (Peace of mind)' if peace else ''}: no map under the Overview", not MAP.search(h), MAP.findall(h)[:3])
r = page("researcher")
ok("researcher: no app.js and no address on the page", "app.js" not in r and not IPV4.search(r))
ok("the Overview's card list is untouched (_portal_cards.html still included once)", read("templates", "overview.html").count('{% include "_portal_cards.html" %}') == 1)

print("3. The asks stay on the research and TI analyst pages")
for t in ("definitions.html", "unusual.html"):
    src = read("templates", t)
    ok(f"{t}: the patterns card (with its asks tab) and org-patterns.js", "_patterns_card.html" in src and "js/org-patterns.js" in src)
ok("_patterns_card.html keeps its asks tab", 'data-pat="asks"' in read("templates", "_patterns_card.html"))
ok("the card's own files are gone (_asks_today.html, asks-today.js)",
   not os.path.exists(os.path.join(HERE, "templates", "_asks_today.html")) and not os.path.exists(os.path.join(HERE, "static", "js", "asks-today.js")))

print("4. NEGATIVE: live's Overview before lgolink3b fails")
src = read("templates", "overview.html")
LIVE_HEAD = ('  {% if ("unmasked" in lg_perms or "management" in lg_perms) and not lg_peace %}<link href="{{ url_for(\'static\', '
             'filename=\'css/org-patterns.css\') }}" rel="stylesheet">{% endif %}\n</head>')
# live's include of _asks_today.html, whose first element is <section ... id="cardToday" hidden> (the file is
# removed in lgolink3b, so its opening tag stands in for it)
LIVE_CARD_OPEN = '<section class="op-card op-today" id="cardToday" aria-labelledby="todayTitle" hidden></section>\n'
LIVE_CARD = ('{%- if ("unmasked" in lg_perms or "management" in lg_perms) and not lg_peace %}\n' + LIVE_CARD_OPEN +
             '  <script src="{{ url_for(\'static\', filename=\'js/asks-today.js\') }}"></script>\n{%- endif %}\n')
old = src.replace("</head>", LIVE_HEAD, 1)
i = old.find("{%- if ov_platforms %}\n    <section class=\"ov-day\"")
old = old[:i] + LIVE_CARD + old[i:] if i >= 0 else old
ok("the old Overview could be rebuilt from this one", old != src and i >= 0)
for role in ("analyst", "admin", "management"):
    if role in ROLES:
        ok(f"NEGATIVE: live's Overview shows {role} the card, and the check sees it", bool(card_problems(page(role, src=old))))
    else:
        ok(f"NEGATIVE: role {role} exists", False, sorted(ROLES))
ok("NEGATIVE: ...and not a researcher (the old condition)", not card_problems(page("researcher", src=old)))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
