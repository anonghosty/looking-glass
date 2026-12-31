#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided tour on every platform and portal (tour.js, tour_prefs.py; the user, 2026-11-20: "add the tour to every
platform too ... also add a test to check these").

1. Every signed-in page with a header loads tour.js; the sign-in pages never do (nothing of the product before sign-in).
2. Every page has its own steps, each with a title and words; every part a step points at exists in the pages' templates
   or scripts (a renamed part would leave a step pointing at nothing: caught here, not by a user).
3. tour.js fetches nothing but /api/tour, writes words with textContent only, keeps the focus in its card, and waits for
   the page's loading before it offers itself.
4. /api/tour: signed in only, CSRF on changes, a page key is checked, per person, nothing else kept, owner-only file.
Made-up users only. Run from the platform's folder: .venv/bin/python tests/check_tour.py (LG_HELD_DIR: held .new files).
"""
import atexit
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
        print(f"  FAIL {name}  {str(detail)[:300]}")


def held(path):
    """A held .new copy of a page file when there is one (the release ships it), else the live file."""
    n = os.path.basename(path)
    return os.path.join(S, n + ".new") if S and os.path.exists(os.path.join(S, n + ".new")) else path


def read(path):
    p = held(path)
    return open(p, encoding="utf-8").read() if os.path.exists(p) else ""


TDIR = os.path.join(HERE, "templates")
JDIR = os.path.join(HERE, "static", "js")
tour = read(os.path.join(JDIR, "tour.js"))

print("1. Loaded on every signed-in page with a header, never before sign-in")
ok("tour.js exists", bool(tour))
nav = read(os.path.join(TDIR, "_page_nav.html"))
ok("the shared header (_page_nav.html) loads it", "js/tour.js" in nav)
SIGNED_OUT = {"login.html", "auth_base.html", "forgot.html", "enrol.html", "enrol_done.html", "welcome.html", "denied.html"}
pages = sorted(f for f in os.listdir(TDIR) if f.endswith(".html") and not f.startswith("_"))
with_header = []
for f in pages:
    src = read(os.path.join(TDIR, f))
    if f in SIGNED_OUT:
        ok(f"{f}: no tour (signed out)", "tour.js" not in src)
        continue
    if "hud-right" in src or "mg-top-actions" in src or "_page_nav.html" in src:
        with_header.append(f)
        ok(f"{f}: loads the tour (itself or through the shared header)", "js/tour.js" in src or "_page_nav.html" in src)
ok("…the map, the services platform and the portals are among them",
   {"index.html", "services.html", "overview.html", "management.html", "findings.html", "advisory.html", "audit.html", "admin.html",
    "settings.html", "definitions.html", "combinations.html", "intelligence.html", "review.html", "acode.html",
    "advisory_portal.html"} <= set(with_header), sorted(with_header))

print("2. Every page's own steps")
m = re.search(r"const STEPS = \{(.*?)\n  \};", tour, re.S)
body = m.group(1) if m else ""
keys = re.findall(r'^    "([^"]+)": \[', body, re.M)
WANT = ["/overview", "/", "/services", "/management", "/findings", "/advisory", "/advisory/", "/definitions",
        "/combinations", "/intelligence", "/activity", "/activity/report", "/audit", "/admin", "/settings", "/security", "/incident", "/review/", "/intel/"]
ok("steps for every platform and portal", set(WANT) <= set(keys), sorted(set(WANT) - set(keys)))
steps = re.findall(r'^      \["((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\],$', body, re.M)
n_lines = len(re.findall(r'^      \[', body, re.M))
ok("every step is [part, title, words], all three given", steps and len(steps) == n_lines and all(a and b and c for a, b, c in steps),
   f"{len(steps)} of {n_lines}")
for k in keys:
    blk = re.search(r'^    "' + re.escape(k) + r'": \[(.*?)^    \],', body, re.S | re.M)
    titles = re.findall(r'^      \["(?:[^"\\]|\\.)*", "((?:[^"\\]|\\.)*)"', blk.group(1), re.M) if blk else []
    ok(f"{k}: at least 3 steps, no title twice", len(titles) >= 3 and len(titles) == len(set(titles)), titles)
# every part a step points at: its ids and classes are in the templates or the page scripts (held copies first)
corpus = ""
for d in (TDIR, JDIR):
    for f in os.listdir(d):
        if f.endswith((".html", ".js")) and f != "tour.js":
            corpus += read(os.path.join(d, f))
# a page or script the release adds, still only a held copy (no live file yet)
if S and os.path.isdir(S):
    for f in os.listdir(S):
        base = f[:-4] if f.endswith(".new") else ""
        if base.endswith((".html", ".js")) and base != "tour.js" and not any(os.path.exists(os.path.join(d, base)) for d in (TDIR, JDIR)):
            corpus += open(os.path.join(S, f), encoding="utf-8").read()
missing = []
for sel, _t, _x in steps:
    for alt in sel.split(","):
        toks = re.findall(r"([#.])([A-Za-z][\w-]*)", re.sub(r":not\([^)]*\)", "", alt))
        for kind, name in toks:
            if re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", corpus):
                continue
            # a class a script builds from a key (`ax-sec-${key}` with section("inf", …)): the prefix and the key
            pre, _, key = name.rpartition("-")
            if pre and re.search(re.escape(pre) + r"-\$\{", corpus) and re.search(r'\("' + re.escape(key) + r'", ', corpus):
                continue
            missing.append(f"{kind}{name} ({sel})")
ok("every part a step points at exists in the pages' templates or scripts", not missing, missing)
ok("a step whose part is not on the page is left out (never pointing at nothing)",
   "const n = [...document.querySelectorAll(sel)].find((m) => vis(m) && !underDialog(m));" in tour and "if (n) out.push" in tour)
ok("r90: a header button covered by another layer (the map's header behind its Overview dialog) is left out",
   "document.elementFromPoint(x, y)" in tour and ".filter((n) => shown(n)" in tour and "if (t && shown(t))" in tour
   and """querySelectorAll('[aria-modal="true"]')""" in tour)
ok("the header buttons explained from their own descriptions (a new button is covered)", 'getAttribute("title")' in tour and ".hud-right .nav-ic" in tour)
ok("/advisory/12, /review/…, /intel/… use their page's steps", r"/^\/(advisory|review|intel)\/./" in tour)

print("3. What the script does")
ok("fetches only /api/tour", set(re.findall(r'fetch\("([^"]+)"', tour)) == {"/api/tour"} and "XMLHttpRequest" not in tour
   and "sendBeacon" not in tour, re.findall(r'fetch\("([^"]+)"', tour))
ok("…changes carry the page's CSRF token", '"X-CSRF-Token": csrf' in tour)
inner = re.findall(r"innerHTML\s*=\s*(.{0,30})", tour)
ok("words written with textContent; innerHTML only for the fixed icon", len(inner) == 1 and inner[0].startswith("'<svg"), inner)
ok("a dialog with a label, the focus kept in its card (Tab), Escape and arrow keys",
   'setAttribute("aria-modal", "true")' in tour and 'e.key === "Tab"' in tour and 'e.key === "Escape"' in tour and 'e.key === "ArrowRight"' in tour)
ok("…the focus goes back where it was when the tour ends", "ui.back.focus()" in tour)
ok("the first-visit offer: Take the tour, Skip, Don't show again", all(w in tour for w in ('"Take the tour"', '"Skip"', '"Don\'t show again"')))
ok("…offered only after the page's loading (never over a page still being drawn); a loading line out of sight, in a tab not opened, holds nothing up",
   '!document.querySelector("#lgTransition.on") && ![...document.querySelectorAll(".st-loading")].some(vis)' in tour)
ok("…and only once no window is open", "if (!window.LGDialogs.open().length && (settled() || waited > 15000)) offer();" in tour)
ok("…once per page, per person (the server's memory), and this browser's", 'store.get("seen:" + pageKey())' in tour and "server.pages" in tour)
ok("the Tutorial button before Log out", 'host.insertBefore(tourBtn, before)' in tour and 'aria-label", "Tutorial"' in tour)
# r90: on the map's Overview (/?intro=1) the button sat in the map's header behind the dialog, out of reach: one button,
# in the dialog's own header group (beside its bell and Log out) while it is open, back in the map's header after
ok("…on the map's Overview: in the dialog's own header group while it is open, one button that follows it",
   'introOpen() && document.querySelector(".intro-gear-row")' in tour and "new MutationObserver(placeButton)" in tour
   and tour.count('el("button", "demo-btn nav-ic lg-tour-btn")') == 1)
css = read(os.path.join(HERE, "static", "css", "app.css"))
ok("the offer is out of sight while a window is open", ".pop-held .lg-tour-offer { display: none; }" in css)
ok("...and takes the keyboard only while nothing on the page has it (in a browser: check_glossary_button_browser.py)",
   tour.count("yes.focus(") == 1 and "if (document.activeElement === document.body) yes.focus(" in tour)
ok("...without the keyboard a screen reader is told of it, in a part that is there, empty, from the start",
   'said.setAttribute("role", "status")' in tour and tour.count("said.textContent = \"New here?") == 1
   and tour.find("document.body.append(said)") < tour.find('await fetch("/api/tour"') and "document.body.append(said)" in tour and ".st-sr {" in css)
ok("its styles are in app.css", all(c in css for c in (".lg-tour-card", ".lg-tour-spot", ".lg-tour-offer")))
fsrc = open(os.path.join(HERE, "features.py"), encoding="utf-8").read()
ok("registered in features.py (not app.py)", "import tour_prefs" in fsrc and "tour_prefs.install(app" in fsrc)

print("4. /api/tour")
from flask import Flask, g  # noqa: E402
import tour_prefs as TP  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up people: lg-test-<random>-<who>, once per run
GRACE, DANIEL = f"{RUN}-grace", f"{RUN}-daniel"
_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-tour-"))
app = Flask(__name__)
who = {"user": None, "csrf": True, "automation": False}


@app.before_request
def _u():
    g.user = {"user": who["user"], "automation": who["automation"]} if who["user"] else None


prefs = TP.install(app, {"base_dir": tmp, "csrf_ok": lambda: who["csrf"]})
c = app.test_client()
ok("signed out: refused", c.get("/api/tour").status_code == 401 and c.post("/api/tour", json={"page": "/"}).status_code == 401)
who["user"] = GRACE
ok("a new person: nothing seen", c.get("/api/tour").get_json() == {"pages": [], "never": False})
who["csrf"] = False
ok("a change without the page's CSRF token: refused", c.post("/api/tour", json={"page": "/overview"}).status_code == 403)
who["csrf"] = True
for bad in ("javascript:alert(1)", "/" + "a" * 60, "https://example.org/", 5, "/x y", "/<b>"):
    ok(f"not a page key ({str(bad)[:20]}): 400", c.post("/api/tour", json={"page": bad}).status_code == 400)
ok("a page seen: remembered", c.post("/api/tour", json={"page": "/overview"}).status_code == 200
   and c.get("/api/tour").get_json()["pages"] == ["/overview"])
c.post("/api/tour", json={"page": "/overview"})
ok("…once", c.get("/api/tour").get_json()["pages"] == ["/overview"])
ok("the map's Overview and a portal with an id part are page keys", c.post("/api/tour", json={"page": "/#intro"}).status_code == 200
   and c.post("/api/tour", json={"page": "/advisory/"}).status_code == 200)
ok("Don't show again: remembered", c.post("/api/tour", json={"never": True}).get_json()["never"] is True)
ok("…only true counts", c.post("/api/tour", json={"never": "false"}).status_code == 200 and c.get("/api/tour").get_json()["never"] is True)
who["user"] = DANIEL
ok("another person has their own", c.get("/api/tour").get_json() == {"pages": [], "never": False})
for i in range(TP.MAX_PAGES + 10):
    c.post("/api/tour", json={"page": f"/p{i}"})
ok(f"at most {TP.MAX_PAGES} pages kept per person", len(c.get("/api/tour").get_json()["pages"]) == TP.MAX_PAGES)
who["automation"] = True
ok("an automation account has no tour memory", c.get("/api/tour").status_code == 401)
path = os.path.join(tmp, "data", "tour_seen.json")
d = json.load(open(path))
ok("the file holds only page keys and the never flag, per person", set(d) == {GRACE, DANIEL}
   and all(set(v) == {"pages", "never"} for v in d.values()), d.get(GRACE))
ok("…owner-only (0600)", (os.stat(path).st_mode & 0o777) == 0o600)
# 2026-11-25: researchers, management, advisors and auditors got 403 on /api/tour (their portals' path lists did not
# name it), so the tutorial could not remember their pages. It is each person's own memory: open to every role.
_auth = open(os.path.join(HERE, "auth.py"), encoding="utf-8").read()
_own = re.search(r"^OWN_PATHS = \((.*?)\)\s*(#.*)?$", _auth, re.M | re.S)
ok("every role reaches its own tutorial memory (/api/tour in auth.OWN_PATHS)", bool(_own) and '"/api/tour"' in _own.group(1))
_ext = open(os.path.join(HERE, "external_access.py"), encoding="utf-8").read()
ok("…and the external role too (external_access.COMMON_API)", re.search(r"COMMON_API = frozenset\(\{[^}]*\"/api/tour\"", _ext) is not None)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
