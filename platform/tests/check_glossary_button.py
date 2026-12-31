#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Glossary button of every page with a header (the user, 2026-12-29: "make sure the glossary button access is
everywhere"; templates/_glossary_button.html, static/js/glossary-window.js). No database, no server:
1. every page with a header, rendered for every role, has it exactly once, in the header, right before the gear and Log out;
   the pages are found by a search, so a new page is in the check from its first day, and a page without it is found;
2. with peace of mind too (as the Overview's tab), none on the pages before sign-in, the lock and the refusal pages;
3. only a role with 'view' is offered the reports' own terms and their counts, as before; every other role gets glossary.js
   alone, a file every signed-in person can load: so no term in it says a limit of a lock or of the slowing down, the file is
   fixed text with nothing of the installation in it, and every term of it is a public text already (docs/GLOSSARY.md);
4. one window for all: no page keeps one of its own, and glossary.js is asked for by a press, not by a page that does not need it.
How it opens, on every page for every role at three widths: check_glossary_button_browser.py.
Run from the platform's folder: .venv/bin/python tests/check_glossary_button.py (LG_HELD_DIR: held .new files)."""
import glob
import json
import os
import re
import sys

import page_harness as H
import template_names

HERE = H.PF
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


def read(*parts):
    held = os.path.join(H.HELD, parts[-1] + ".new") if H.HELD else ""
    path = held if held and os.path.isfile(held) else os.path.join(HERE, *parts)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


from jinja2 import Environment, FunctionLoader  # noqa: E402

import auth  # noqa: E402

env = Environment(loader=FunctionLoader(lambda name: read("templates", name)))
env.policies["json.dumps_kwargs"] = {"sort_keys": True, "default": lambda o: None}
env.globals.update(url_for=lambda *a, **k: "/static/" + str(k.get("filename", "")), sn=lambda n: n,
                   lg_greeting=lambda: ("Good morning, ", "Grace", "."))
template_names.fill(env)
ROLES = {k: sorted(v) for k, v in auth.DEFAULT_ROLES.items()}
TEXTS = {n: re.sub(r"\{#.*?#\}", "", read("templates", n), flags=re.S) for n in sorted(os.listdir(os.path.join(HERE, "templates"))) if n.endswith(".html")}
PAGES = [n for n, t in TEXTS.items() if n[0] != "_" and re.search(r"<header\b", t) and 'action="/logout"' in t + TEXTS["_page_nav.html"] * ("_page_nav.html" in t)]
BEFORE = {"denied.html", "login.html", "enrol.html", "enrol_done.html", "forgot.html", "welcome.html", "auth_base.html"}
BUTTON, SCRIPT = 'id="btnGlossary"', "js/glossary-window.js"
UNSEEN = '<button type="button" class="demo-btn" id="btnSettings" hidden></button>'      # _platform_gear.html


def render(name, role, **more):
    return env.get_template(name).render(**{"lg_perms": ROLES[role], "lg_role": role, "lg_role_name": role, "lg_name": "Grace", "lg_user": "made-up-signin", "lg_me": "made-up-code",
                                            "lg_csrf": "t", "lg_peace": False, "statuses": [], "tabs": [], **more})


def problems(page, look, **more):
    """What look() finds wrong on this page, by role. A page that cannot be drawn for a role is said, and the next role follows."""
    bad = {}
    for role in ROLES:
        try:
            said = look(render(page, role, **more))
        except Exception as e:  # noqa: BLE001 - said in the row
            said = [repr(e)]
        if said:
            bad[role] = said
    return bad


def wrong(html):
    """What is wrong with the button of a rendered page; nothing: []."""
    said = [] if (html.count(BUTTON), html.count(SCRIPT)) == (1, 1) else [f"{html.count(BUTTON)} buttons, {html.count(SCRIPT)} scripts"]
    head = re.search(r"<header\b.*?</header>", html, re.S)
    after = head[0].partition(BUTTON)[2].partition("</script>")[2] if head else ""
    # what follows it in the header: the gear, as a menu, a button or a link, then the form with Log out. For a role without Settings the
    # services page has an empty #btnSettings with the hidden attribute, for its script: not seen, no stop for the keyboard, so no gear
    after = after.replace(UNSEEN, "", 1)
    rest = re.sub(r'<details class="nav-menu nav-menu-settings">.*?</details>|<(a|button)\b[^>]*(?:href|data-go)="/(?:settings|security|admin|activity|incident|audit)"[^>]*>.*?</\1>|<button\b[^>]*id="btnSettings".*?</button>', "", after, count=1, flags=re.S)
    if not re.match(r'\s*<form method="post" action="/logout"', rest):
        said.append(f"not right before the gear and Log out: {rest.strip()[:80]}")
    return said


print("1. Every page with a header, every role")
ok(f"the pages with a header are found ({len(PAGES)})", len(PAGES) >= 21 and {"index.html", "services.html", "overview.html", "activity.html", "management.html"} <= set(PAGES), PAGES)
for page in PAGES:
    bad = problems(page, wrong)
    ok(f"{page}: the button once, right before the gear and Log out, for each of the {len(ROLES)} roles", not bad, bad)
two = render("services.html", "auditor")
ok("the services page's #btnSettings for a role without Settings is hidden, and nothing shows it; one that can be seen is found", UNSEEN in two
   and "[hidden] { display: none !important; }" in read("static", "css", "app.css")
   and not [f for f in glob.glob(os.path.join(HERE, "static", "js", "*.js")) if re.search(r'btnSettings"\)\??\.(?:hidden|removeAttribute|toggleAttribute)', read("static", "js", os.path.basename(f)))]
   and wrong(two.replace(UNSEEN, UNSEEN.replace(" hidden", ""))))
one = render("findings.html", "analyst")
ok("a page that forgets it, one with two, and one with it elsewhere are found", wrong(one.replace(BUTTON, "")) and wrong(one + f"<i {BUTTON}></i>")
   and wrong(one.replace('<form method="post" action="/logout"', '<a href="/made-up">Made up</a><form method="post" action="/logout"', 1)))

print("2. With peace of mind, and where it is not")
calm = {p: bad for p in PAGES if (bad := problems(p, wrong, lg_peace=True))}
ok("peace of mind: every page has it, for every role", not calm, calm)
ok("...as the Overview's Glossary tab", 'data-itab="glossary">' in render("overview.html", "admin", lg_peace=True, ov_platforms=True))
ok("...and what it asks for is not closed then", "view" in auth.PEACE_PERMS and not [a for a in ("/api/report_glossary", "/api/svc/glossary") if a.startswith(auth.PEACE_CLOSED)])
ok("...and its card in Admin names it among what stays", re.search(r"You keep Admin, the Audit portal, Settings,\s+the Glossary and the Overview", read("templates", "admin.html")))
HAS = re.compile(r"_(?:page_nav|platform_gear|glossary_button)\.html|btnGlossary|js/glossary")
ok("the pages before sign-in, the lock and the refusal pages: none", BEFORE <= set(TEXTS) and not [n for n in BEFORE if HAS.search(TEXTS[n])], [n for n in BEFORE if HAS.search(TEXTS.get(n, ""))])
others = sorted(n for n in TEXTS if n[0] != "_" and n not in PAGES and n not in BEFORE)
ok("...and every other page is one of these or has the header", not others, others)

print("3. What a role is offered")
offered = {r for r in ROLES if "data-reports" in re.search(r"<button[^>]*btnGlossary[^>]*>", render("account.html", r))[0]}
ok("the reports' own terms, with their counts: the roles with 'view' alone", offered == {r for r, p in ROLES.items() if "view" in p} == {"admin", "analyst", "external"}, offered)
ok("...those two addresses are not in the lists of any other role", not [a for a in ("/api/report_glossary", "/api/svc/glossary")
                                                                    for paths in (auth.MANAGEMENT_PATHS, auth.ADVISORY_PATHS, auth.AUDIT_PATHS, auth.DEFINITIONS_PATHS) if auth.path_in(a, paths)])
JS = {os.path.basename(f): read("static", "js", os.path.basename(f)) for f in glob.glob(os.path.join(HERE, "static", "js", "*.js"))}
WINDOW, WORDS = JS["glossary-window.js"], JS["glossary.js"]
ok("...the window asks for them only where the button says so", "if (btn.dataset.reports == null) { paint(); return; }" in WINDOW
   and WINDOW.index("btn.dataset.reports == null") < WINDOW.index("await page.reports()"))
term = lambda key: (re.search(rf'key: "{key}", term: "[^"]*", def: "((?:[^"\\]|\\.)*)"', WORDS) or [None, None])[1]  # noqa: E731
NEW = ("attack_story", "attack_pattern", "hostile_event", "foreign_probe", "payload", "impact_assessment", "host_assessment", "abuse_score", "baseline", "client_signature",
       "communications_map", "heat_map", "abuse_protection", "access_lock", "desktop_site", "idle_session")
ok("the words of LG Activity and of the sign-in are in the glossary", all(term(k) for k in NEW), [k for k in NEW if not term(k)])
ok("...what slows down, locks or ends a session is told without its numbers", not [k for k in ("abuse_protection", "access_lock", "abuse_score", "hostile_event", "decoy_name", "visitors", "idle_session")
                                                                              if re.search(r"\d", term(k) or "1")])
# the file reaches every role: fixed text alone, nothing of the installation, every term public already
TERM = r'\{ key: "(?:[^"\\\n]|\\.)*", term: "((?:[^"\\\n]|\\.)*)", def: "((?:[^"\\\n]|\\.)*)" \},'
PUBLIC_SITES = {"github.com", "attack.mitre.org", "shadowserver.org"}


def not_fixed(js):
    """What stands in the file beside the groups and their terms as plain texts: code, a fetch, a value put in."""
    rest = re.sub(TERM, "", re.sub(r"/\*.*?\*/", "", js, flags=re.S))
    rest = re.sub(r'\{\s*group: "[^"\\\n]*",\s*items: \[\s*\],\s*\},', "", rest)
    return re.sub(r"\s+", "", rest).replace("window.LG_GLOSSARY=[];", "", 1)


def of_an_installation(js):
    """Template marks, and addresses, AS numbers, mail addresses and sites that are not documentation or public ones."""
    found = re.findall(r"\{\{|\{%|\{#|\$\{|\w+://\S*|[\w.+-]+@[\w-]+\.\w+", js)
    found += [a for a in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", js) if not a.startswith(("192.0.2.", "198.51.100.", "203.0.113."))]
    found += [f"AS{n}" for n in re.findall(r"\bAS ?(\d+)", js) if not 64496 <= int(n) <= 64511]
    return found + [s for s in re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|eu|int|gov)\b", js) if s not in PUBLIC_SITES]


def not_public(js, page):
    return [t for t, d in re.findall(TERM, js) if json.loads(f'"**{t}**  \\n{d}\\n"') not in page]


def with_term(definition):
    return WORDS.replace("    items: [\n", '    items: [\n      { key: "made_up", term: "Made up", def: ' + definition + " },\n", 1)


ok("glossary.js is fixed text: no code, no fetch, nothing filled in", len(re.findall(TERM, WORDS)) > 200 and not not_fixed(WORDS), not_fixed(WORDS))
ok("...a value put in and a fetch would be found", all(not_fixed(t) for t in (with_term('"Kept " + window.LG_DAYS'), with_term("`Kept ${days}`"), WORDS + '\nfetch("/api/settings");')))
ok("...no template mark, and no address, AS number, mail address or site of an installation", not of_an_installation(WORDS), of_an_installation(WORDS))
ok("...each of them would be found", all(of_an_installation(with_term(f'"{v}"')) for v in ("{{ days }}", "{% if days %}", "10.1.2.3", "AS64512", "team@csirt.example", "https://lg.example", "lg.example.org")))
PAGE = next((p for p in (os.path.join(HERE, "..", "docs", "GLOSSARY.md"), os.path.join(HERE, "tools", "release_root", "docs", "GLOSSARY.md")) if os.path.exists(p)), None)
if PAGE:
    with open(PAGE, encoding="utf-8") as fh:
        PAGE_TEXT = fh.read()
    ok("...every term, with its words, stands in docs/GLOSSARY.md, a public text", not not_public(WORDS, PAGE_TEXT), not_public(WORDS, PAGE_TEXT))
    ok("...a term that is not public would be found", not_public(with_term('"A made-up term."'), PAGE_TEXT) == ["Made up"])
else:
    print("  note docs/GLOSSARY.md is not in this copy: whether every term is public was not looked at here")

print("4. One window")
ok("no page and no other script has a window or a drawing of its own", not [n for n, t in {**TEXTS, **JS}.items() if n != "glossary-window.js" and re.search(r"glossaryDlg|btnGlossaryClose|gl-group\"|function drawGlossary", t)])
loads = {n for n, t in TEXTS.items() if "js/glossary.js" in t}
ok("glossary.js with the page only where it explains labels (the map, the Overview's report day); elsewhere by the first press", loads == {"index.html", "overview.html"}
   and WINDOW.count("loaded()") == 2 and "terms: async () => { await loaded();" in WINDOW, loads)

print("5. A report's link")
SITE, HELD_TO = "https://www.shadowserver.org/what-we-do/network-reporting/", ' && it.url.startsWith("https://www.shadowserver.org/")'
ELSEWHERE = ["http://www.shadowserver.org/x", "https://example.org/", "https://www.shadowserver.org.example.org/", "https://www.shadowserver.org@example.org/", "javascript:alert(1)//https://www.shadowserver.org/", "", None]


def linked(js):
    """The links the window draws for one term with each of these addresses."""
    return H.run(H.extract(js, ["el", "httpUrl", "draw"]) + """const box = new N("div"); draw(box, [{ group: "g", items: JSON.parse(process.argv[1]).map((url) => ({ term: "t", def: "d", url })) }], "");
console.log(JSON.stringify(box.querySelectorAll("a").map((a) => [a.href, a.target, a.rel])));""", [SITE, *ELSEWHERE])[0]


NOT_HERE = []
if H.NODE:
    drawn = linked(WINDOW)
    ok("a report's term links to Shadowserver's own site alone, in a new tab without a trace; any other address is no link", drawn == [[SITE, "_blank", "noopener noreferrer"]], drawn)
    ok("...planted: a window that takes any http(s) address is found", HELD_TO in WINDOW and len(linked(WINDOW.replace(HELD_TO, "")) or []) > 1)
else:
    H.no_node(ok, "a report's link runs under Node")
    NOT_HERE.append("a report's link under Node: a maintainer's part")

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
