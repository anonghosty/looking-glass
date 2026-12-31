#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity's page (templates/activity.html, static/js/activity-*.js, motion.js, css/activity.css, css/motion.css), read from the
files (the held copies when there are some, LG_HELD_DIR/<name>.new):
1. the page: every script and stylesheet it names exists, every id its scripts ask for is on it, no inline script or style;
2. what it asks: only the routes of activity.py; no address of a host in an address of ours; one question it sends by itself, which waits
   while a window is open, a stretch of time is chosen, another view is shown or the tab is hidden, and stops at 401 and 403;
3. what it draws: text only as text; "and N more" wherever a list is cut; no function of one script takes the place of another's;
4. where the reader is: every drawing goes through LGMotion.keep, nothing scrolls to the top;
5. movement: none with reduced motion or in the Lite display;
6. the map's outline: small, with its sources and licence, exactly what manage/make_world_outline.py makes;
7. where the page is known: menu, cards, back button, loading screen, narrow tables, run list.
What needs a browser is in check_activity_page_browser.py; the routes' rights are in check_activity_profile.py.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_activity_page.py"""
import collections
import glob
import importlib.util
import json
import os
import re
import sys

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = os.environ.get("LG_HELD_DIR", "")
fails, checks = [], 0
MINE = ("base", "windows", "shell", "header", "views", "figures", "names", "drill", "cases", "stories", "impact", "timeline", "geo", "map-draw", "map-flow", "map", "place",
        "charts", "pattern-print", "patterns", "hosts", "log")
ROUTES = {"/api/activity", "/api/activity/live", "/api/activity/payload", "/api/activity/export.csv", "/api/activity/patterns.csv",
          "/api/activity/outside", "/api/admin/lockouts", "/api/admin/activity/case", "/api/admin/activity/place", "/api/admin/sessions/${encodeURIComponent(x.id)}/end"}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def read(rel):
    held = os.path.join(HELD, os.path.basename(rel) + ".new") if HELD else ""
    path = held if held and os.path.isfile(held) else os.path.join(PF, rel)
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def code(text):
    """A script without its comments, line by line (a // inside a string stays: none of these scripts has one)."""
    return re.sub(r"(?m)(^|\s)//.*$", r"\1", re.sub(r"/\*.*?\*/", "", text, flags=re.S))


def body_of(js, name):
    """The lines of one named function, up to the next line at its own depth that closes it."""
    m = re.search(rf"(?m)^ *(?:async )?function {name}\(.*\}}$", js) or re.search(rf"(?ms)^( *)(?:async )?function {name}\(.*?^\1\}}$", js)
    return m.group(0) if m else ""


PAGE = read("templates/activity.html")
MOVE = read("static/js/map-move.js")
JS = {n: read(f"static/js/activity-{n}.js") for n in MINE}
MOTION, CSS, MCSS = read("static/js/motion.js"), read("static/css/activity.css"), read("static/css/motion.css")
CODE = {n: code(t) for n, t in JS.items()}
SHELL = CODE["shell"]

print("1. The page and its files")
ok("the page and its scripts are there", bool(PAGE and MOTION and CSS and MCSS) and all(JS.values()), [n for n, t in JS.items() if not t])
named = set(re.findall(r"filename='([^']+\.(?:js|css|svg))'", PAGE)) | {f"js/activity-{n}.js" for n in re.findall(r'"([a-z-]+)"', PAGE.split("{% for name in [")[-1].split("]")[0])}
missing = sorted(n for n in named if not read(f"static/{n}"))
ok("every file the page names exists", not missing, missing)
order = re.findall(r'"([a-z-]+)"', PAGE.split("{% for name in [")[-1].split("]")[0])
ok("what others stand on is loaded first", order[:3] == ["base", "windows", "shell"] and order.index("map-draw") < order.index("map") and order.index("geo") < order.index("map-draw")
   and order.index("pattern-print") < order.index("patterns") and set(MINE) <= set(order), order)
ids = set(re.findall(r'\bid="([\w-]+)"', PAGE)) | {f"pane-{k}" for k in ("activity", "locked", "abuse", "sources")} | {"logBody", "logCount"}      # the last two: activity-log.js makes them
asked = {i for t in CODE.values() for i in re.findall(r'\$\("([\w-]+)"\)', t)}
ok("every id the scripts ask for is on the page", asked <= ids, sorted(asked - ids))
twice = [i for i, n in collections.Counter(re.findall(r'\bid="([\w-]+)"', PAGE)).items() if n > 1]
ok("no id twice", not twice, twice)
ok("no inline script, style or handler", not re.search(r"<script(?![^>]*\bsrc=)", PAGE) and not re.search(r"<style|\sstyle=|\son\w+=", PAGE))
ok("each section has a name for a screen reader", all('aria-label' in s for s in re.findall(r'<section class="st-card" id="(?!pLocked|pAbuse|pSources)[^>]*>', PAGE)))
ok("the loading screen stays until the first answer is drawn", "data-lg-hold-arrival" in PAGE and "LGLoader.holdArrival(" in SHELL and re.search(r'read\("first"\)\.then\(.*\.finally\(\(\) => \{ begun\(\)', SHELL) is not None)
ok("Access locks opens before the events are read, not after them", re.search(r'atOnce = first === "locked";\s+if \(atOnce\) begun\(PARTS\.get\(VIEWS\[first\]\)\?\.open\?\.\(\)\);\s+window\.LGLoader\.later\(read\("first"\)', SHELL) is not None)
ok("a view is opened with nothing: the window of the external sources, which needs hosts, has a name of its own", 'part("outside", { draw, ask: open })' in read("static/js/outside-sources.js"))
ok("nothing of the mock-up went in", not re.search(r"mock-?up|sample data", PAGE + "".join(CODE.values()), re.I))

print("2. What it asks")
strings = {n: set(re.findall(r'["`](/(?:api|activity)[^"`]*)["`]', t)) for n, t in CODE.items()}
ok("only the routes of LG Activity", set().union(*strings.values()) <= ROUTES, {n: s - ROUTES for n, s in strings.items() if s - ROUTES})
ok("no address of ours is put together from what a host sent", not [n for n, t in CODE.items() if n not in ("geo", "impact") and re.search(r"(?:fetch|K\.ask|csvButton)\(\s*`|\?\$\{|encodeURI", t)])
ok("a country's file is asked for by two letters alone", 'if (!/^[A-Z]{2}$/.test(iso)) return' in CODE["geo"])
ok("no page is left for another by a value of a host", not [n for n, t in CODE.items() if re.search(r"location\.(?:href|assign|replace)|window\.open\(|\.href\s*=", t)])
senders = {n for n, t in CODE.items() if "/api/activity/live" in t}
ok("one script alone sends the live question", senders == {"shell"} and SHELL.count("/api/activity/live") == 1, senders)
timers = {n: re.findall(r"set(?:Interval|Timeout)\(([^,]*),", t) for n, t in CODE.items()}
ok("no timer but the live question's asks anything", not [n for n, t in timers.items() if n != "shell" and any(re.search(r"ask|read|refresh|fetch", x) for x in t)] and timers["shell"] == ["live"], timers)
waits = re.search(r"const waits = .*", SHELL)
ok("it waits: hidden tab, stretch of time, other view, open window", bool(waits) and all(x in waits.group(0) for x in ("document.hidden", "S.zoom", 'S.view !== "activity"', "B.anyWindow()")), waits and waits.group(0))
live = body_of(SHELL, "live")
ok("it waits before it asks, and again before it draws", live.find("waits()") != -1 and live.find("waits()") < live.find("fetch(") and "waits()" in body_of(SHELL, "heardLive"))
ok("401: it stops and says that the session has ended", re.search(r'status === 401\) \{ stop\("Your session has ended', live) is not None)
ok("403: it stops and says so", re.search(r"status === 403\) \{ stop\(", live) is not None)
ok("a stopped page asks nothing any more", "stopped = true; clearTimeout(timer)" in body_of(SHELL, "stop") and "if (!stopped)" in body_of(SHELL, "follow"))
ok("it says when updates are slowed", "updates slowed" in SHELL)
ok("an ended session shows the sign-in, as on every page (loader.js)", "lgStay" not in live and "status === 401 && !leaving) signedOut()" in read("static/js/loader.js"))
ok("a change carries the check against forged requests", all('"X-CSRF-Token": K.csrf()' in t for n, t in CODE.items() if re.search(r'method: "POST"', t)))

ok("ending a session: the id alone stands in the address, and only one of the shape auth.py takes", CODE["impact"].count("K.ask(`") == 1 and "SESSION = /^[0-9a-f]{16}$/" in CODE["impact"] and "!SESSION.test(x.id)) return" in CODE["impact"]
   and "[0-9a-f]{16}" in read("auth.py") and '"/api/admin/sessions/<sid>/end"' in read("auth.py"))
ok("ending a session keeps its own fresh check (stepup.py), asked for by loader.js", re.search(r'\{"POST"\}, r"/api/admin/sessions/\[\^/\]\+/end", None, "accounts", True\)', read("stepup.py")) is not None and "lg-stepup.js" in read("static/js/loader.js"))

print("3. What it draws")
raw = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|DOMParser|setHTML")
ok("text only as text", not [n for n, t in [*CODE.items(), ("motion", code(MOTION))] if raw.search(t)])
ok("no style as text", not [n for n, t in [*CODE.items(), ("motion", code(MOTION))] if re.search(r'setAttribute\("style"|cssText|\bstyle: ', t)])
cut = ("figures", "names", "drill", "stories", "charts", "patterns", "hosts", "log", "timeline", "map")
quiet = sorted(n for n in cut if "K.more(" not in CODE[n] and "more`" not in CODE[n] and "more in the CSV" not in CODE[n])
ok("every list that is cut says how many more there are", not quiet, quiet)
ok("the map says how many hosts are not on it, how old its list is, and that a place is an estimate", all(x in CODE["map"] for x in ("a.more.map", "list_date", "Places are estimates", "A city is often wrong", "the map stops at the country")))
ok("the name of the organisation is cut at 40 characters, the first line never", "LABEL = 40" in CODE["map-flow"] and "B.cut(words[1], LABEL - 1)" in CODE["map-flow"] and "B.cut(words[0]" not in CODE["map-flow"])
ok("an empty method is not made up", "no request made" in "".join(CODE.values()))
ok("an auditor reads only: every button that changes something asks mayChange first", all("mayChange()" in CODE[n] for n in ("cases", "map", "patterns")))
others = {f"profile-side {os.path.basename(p)}": code(read(os.path.relpath(p, PF))) for p in glob.glob(os.path.join(PF, "static", "js", "activity-*.js")) if os.path.basename(p)[9:-3] not in MINE}
SCRIPTS = {**CODE, **others}


def outside(scripts):
    """Scripts with a line outside their own (() => { ... })(): a name there would be the whole page's."""
    return [n for n, t in scripts.items() if re.findall(r"(?m)^\S.*", t) != ["(() => {", "})();"]]


def doubled(scripts):
    """Functions named twice in one script, and names two scripts hand to the page (LGActivityBase, window): the later one would take
    the place of the first. Two scripts may each have a show() of their own: neither sees the other's."""
    found, given = [], collections.Counter()
    for n, t in scripts.items():
        own = collections.Counter(a or b for a, b in re.findall(r"(?m)^  (?:async )?function (\w+)\(|^  const (\w+) = (?:async )?(?:\([^()]*\)|\w+) =>", t))
        found += [f"{n}: {name}" for name, times in own.items() if times > 1]
        for inside in re.findall(r"(?ms)^  (?:Object\.assign\((?:B|window\.LGActivityBase), |window\.LGActivityBase = )\{(.*?)\}\)?;$", t):
            while (flat := re.sub(r"\{[^{}]*\}|\([^()]*\)", "", inside)) != inside:
                inside = flat
            given.update(f"LGActivityBase.{part.split(':')[0].strip()}" for part in inside.split(",") if part.strip())
        given.update(f"window.{name}" for name in re.findall(r"(?m)^  window\.(\w+) = ", t))
    return found + [name for name, times in given.items() if times > 1], given


ok("every script of the page keeps its names to itself", len(SCRIPTS) > 25 and not outside(SCRIPTS), outside(SCRIPTS))
found, given = doubled(SCRIPTS)
ok("no function takes the place of another: none named twice in one script, none handed to the page twice", len(given) > 60 and not found, found or len(given))
ok("...planted: a line outside, a second function of a name, a name handed out again are found", outside({"x": "const show = 1;\n(() => {\n})();"}) == ["x"] and doubled({"x": "  function show(a) {\n  const show = (b) => 1;"})[0] == ["x: show"]
   and doubled({**SCRIPTS, "x": "  Object.assign(B, { mine, show });"})[0] == ["LGActivityBase.show"])
shared = {n for t in CODE.values() for m in re.findall(r"Object\.assign\((?:B|window\.LGActivityBase), \{(.*?)\}\)", t, re.S) for n in re.findall(r"\w+", m)}
shared |= set(re.findall(r"\w+", re.search(r"window\.LGActivityBase = \{(.*?)\}", CODE["base"], re.S).group(1)))
unknown = {n: sorted(set(re.findall(r"\bB\.(\w+)", t)) - shared) for n, t in CODE.items()}
ok("each shared function that is used exists", not [n for n, u in unknown.items() if u], {n: u for n, u in unknown.items() if u})
kit = re.search(r"window\.LGActivityKit = \{(.*?)\}", read("static/js/activity-profile-kit.js"), re.S)
known = set(re.findall(r"\w+", kit.group(1))) if kit else set()
lost = {n: sorted(set(re.findall(r"\bK\.(\w+)", t)) - known) for n, t in CODE.items()}
ok("each part of the kit that is used exists", bool(known) and not [n for n, u in lost.items() if u], {n: u for n, u in lost.items() if u} if known else "no kit: join g3's tree")

ok("the failed sign-ins say which log counts them: metric, ranking, pattern", "a.notes?.[m.id]" in CODE["figures"] and all("notes?.signins_failed" in CODE[n] for n in ("charts", "patterns")))
ok("a report of a pattern carries the pattern's key alone, as the reports' route takes it", "openReport({ ips: p.ips, pattern: p.kind })" in CODE["patterns"])
ok("an export gives the focus back to its button, unless the reader went on", re.search(r"LGLoader\.download\(.*\n\s*if \(document\.activeElement === document\.body\) b\.focus\(\{ preventScroll: true \}\);", CODE["base"]) is not None)
ok("the map says that it counts all events of the hosts that sent hostile ones", "all events of the hosts that sent hostile ones" in CODE["map"])
dead = [n for n, t in [("page", PAGE), *CODE.items(), *others.items()] if re.search(r"preserve evidence", t, re.I) or n != "impact" and re.search(r"end session", t, re.I)]
ok("no button without a route: Preserve evidence nowhere, End session only beside the open sessions", not dead, dead)
ok("End session asks in the platform's own window first, as Unlock does", re.search(r"LGConfirmList\.ask\(.*danger: true.*\) return;", body_of(CODE["impact"], "endSession")) is not None)
ok("no End session for one's own session, for an auditor, or when it is not told whose it is", "if (own && x.id === own) return" in CODE["impact"] and "!SESSION.test(own)" in CODE["impact"] and "if (own && " in body_of(CODE["impact"], "sessionTable")
   and '{% if "users" in lg_perms %} data-session="{{ (g.user.key or \'\')[:16] }}"{% endif %}' in PAGE and 'mine = g.user.get("key", "")[:16]' in read("auth.py"))
ok("Access locks has what Unlock needs: #banner, and confirm-list.js before admin-locks.js", "banner" in ids and -1 < PAGE.find("js/confirm-list.js") < PAGE.find("js/admin-locks.js") and "css/admin-visitors.css" in PAGE)

shape = re.search(r"const namedStory = \(\) => /(.+)/\.exec\(location\.hash\)", SHELL)
good, bad = ("#story=0123456789ab-0", "#story=0123456789ab-12"), ("#story=", "#story=0123456789ab", "#story=0123456789AB-0", "#story=0123456789ab-0x", "#story=0123456789ab-0&x=1", "#story=<img src=x>", "#story=192.0.2.1", "x#story=0123456789ab-0")
ok("a story of the address: only an id of exactly the server's shape", bool(shape) and all(re.fullmatch(shape.group(1), x) for x in good) and not any(re.search(shape.group(1), x) for x in bad), shape and shape.group(1))
ok("a story that became part of another one is said so when the answer says it", 'into ? "This attack story became part of another one."' in SHELL)
ok("a story that is gone is said in words of the page alone, nothing of the address is shown", ': "This attack story is no longer kept.")' in SHELL and sum(t.count("location.hash") for t in CODE.values()) == 2)

ok("the map's numbers are the server's for each place, not counted from the drawn hosts", all(f'placesOf("{n}")' in CODE["map"] for n in ("countries", "places", "cities")) and "p.kinds" in body_of(CODE["map"], "highest"))
ok("a host is drawn at its city's point, and the page says whose point it is", "if (h.city_at) return h.city_at" in body_of(CODE["geo"], "placeOf") and not re.search(r"\bh\.at\b", CODE["geo"]) and "share the city's own point" in CODE["map"])
ok("a region and a city are chosen by country and key, never by the region's name alone", "S.pick.area = [country, key]" in CODE["shell"] and "S.pick.town = [country, key, city]" in CODE["shell"] and not [n for n, t in CODE.items() if "pick.region" in t])
ok("without a file of regions and cities the map stops at the country", 'if (!hasCities() || V.city !== null) return "hosts"' in CODE["map"] and "ui.credit.hidden = !c" in CODE["map"])
ok("the credit's link leads to a secure address only", r"/^https:\/\//.test(c.url)" in body_of(CODE["map"], "drawCredit") and "noopener noreferrer" in CODE["map"])
ok("the map has one view, set in one place", CODE["map-draw"].count("cur = v;") == 1 and CODE["map-draw"].count('g.setAttribute("transform"') == 1)
ok("map-move.js stands alone: it asks nobody and needs nothing of this page", bool(MOVE) and not re.search(r"fetch\(|XMLHttp|import|https?:|LGActivity|LGMotion|innerHTML", code(MOVE)) and "js/map-move.js" in PAGE and PAGE.find("js/map-move.js") < PAGE.find("js/activity-"))
ok("map-move.js: reduced motion and the Lite display are asked before it glides", all("calm()" in x for x in (body_of(MOVE, "by"), body_of(MOVE, "lift"))) and "prefers-reduced-motion" in MOVE and '"lite"' in MOVE)
ok("only our own outlines are read for a closer view", re.findall(r"fetch\(([^)]*)\)", CODE["geo"]) == ["document.body.dataset.world", "`${document.body.dataset.regions}${iso}.json`"] and not re.search(r"fetch\(|K\.ask", CODE["map"] + CODE["map-draw"]))
ok("the cards read their own states at the start and when a person changes the view, never with the live question", CODE["shell"].count("B.states()") == 3 and "B.states()" in body_of(SHELL, "setView") and not re.search(r"states\(", body_of(SHELL, "live") + body_of(SHELL, "take") + body_of(SHELL, "heardLive")))
ok("a state that nobody can say is said so", CODE["views"].count("UNKNOWN") >= 5 and "State not known" in CODE["views"])

# the classification and the linked hosts: how a host behaved, never who it was
SAID = re.compile(r"identif|\bactors?\b|\battribut|\bsame (?:visitor|person)|\b(?:nmap|sqlmap|nuclei|masscan|zmap|zgrab|nikto|wpscan|dirb|gobuster)\b", re.I)
terms = re.findall(r'key: "(?:host_classification|linked_hosts|followed_within_seconds)".*', read("static/js/glossary.js"))
words = {"names": CODE["names"], "print": CODE["pattern-print"], "linked": "\n".join(body_of(CODE["stories"], n) for n in ("linkFacts", "newHosts", "lanesOf", "sameTags", "linkPart")), "glossary": "\n".join(terms), "tour": "".join(re.findall(r'\["#pNames".*', read("static/js/tour.js")))}
ok("the names and links: no tool, no actor, nothing that identifies", all(words.values()) and len(terms) == 3 and not [n for n, t in words.items() if SAID.search(t)], [n for n, t in words.items() if not t or SAID.search(t)])
ok("...planted: such a word is found", all(SAID.search(x) for x in ("This identifies the visitor.", "a means of identification", "unidentified", "the same visitor", "the same persons", "a known actor", "probably nmap")))
ok("...and the glossary has no number, rule or setting of them", not re.search(r"\d|\.env|least|most\b", "".join(x.split("def:")[1] for x in terms)), terms)
ok("the tiles compare with no earlier period: its hosts would have the name of today", not re.search(r"\.(?:usual|trend|low|high|most|periods)\b|spark", CODE["names"]))
ok("footprints only where the server says that one began after the other had ended", CODE["pattern-print"].count("footprints(svg") == 2 and "lane.steps" in body_of(CODE["pattern-print"], "lanes") and "if (led) n = footprints(" in CODE["pattern-print"])
ok("a sign is asked for over the whole log, without the filters of the page", "a.sees_from" in body_of(CODE["names"], "wholeOf") and "undefined]" in body_of(CODE["names"], "wholeOf"))

print("4. Where the reader is")
ok("keep(): the pressed control and its place, its section when it is gone, or the section at the top", all(x in MOTION for x in ("preventScroll: true", "getBoundingClientRect().top - top", "top = spot.top", "top = spot.houseTop", "scroller.scrollTop = was")))
ok("the whole page, single parts and the live answer are drawn through it", all("M.keep(" in body_of(SHELL, n) for n in ("drawAll", "redraw", "drawPart", "note")))
scrolls = {n: re.findall(r"scrollTo\([^)]*\)|scrollIntoView|scrollTop = [^;]+", t) for n, t in CODE.items()}
ok("nothing scrolls to the top; back goes to the place before", not [n for n, s in scrolls.items() if any(re.search(r"scrollTo\(0, 0\)|scrollTo\(\{ top: 0|scrollTop = 0", x) for x in s)] and "scrollTo(0, y)" in scrolls["shell"], scrolls)
ok("a switch, a sort and a card draw their own part alone", all('B.redraw("' in CODE[n] for n in ("charts", "hosts", "patterns", "stories")))
ok("a host opens in a window: the page behind it does not move", "const openHost = (ip) => B.hostWindow(ip)" in SHELL)
ok("a window below another keeps its place and its focus", all(x in CODE["windows"] for x in ("w.y = ", "w.focus = document.activeElement", "scrollTop = w.y")))
unkeyed = {n: len(re.findall(r'btn\("[^"]*", (?:"[^"]*"|null|name|`[^`]*`), [\w.]+\)', t)) for n, t in CODE.items()}
ok("each button has the key it is found again by", not [n for n, c in unkeyed.items() if c], unkeyed)

print("5. Movement")
ok("still(): reduced motion and the Lite display", re.search(r"still.*prefers-reduced-motion|prefers-reduced-motion.*", MOTION) is not None and "lite" in MOTION.lower())
ok("both stylesheets hold still with reduced motion", all("prefers-reduced-motion: reduce" in t for t in (CSS, MCSS)))
ok("the map's flight, its lights and a jump to a section ask still() first", all("still()" in CODE[n] for n in ("map-draw", "map-flow", "shell")))
ok("no light is drawn in a hidden tab", "document.hidden" in CODE["map-flow"])

print("6. The outline of the countries")
WORLD = read("static/data/world-outline.json")
data = json.loads(WORLD or "{}")
ok("at most 360 kB", 100_000 < len(WORLD) <= 360_000, len(WORLD))
ok("it names its sources and where the licences stand", all(x in data.get("about", "") for x in ("geoBoundaries", "Natural Earth", "licence", "adm1/index.json")))
land = data.get("land", {})
ok("every country: a name, a path of numbers alone, a middle on the earth", len(land) > 200 and all(re.fullmatch(r"[A-Z]{2}", k) and v[0] and re.fullmatch(r"[Mlz0-9 -]*", v[1]) and -1800 <= v[2][0] <= 1800 and -900 <= v[2][1] <= 900
                                                                                              for k, v in land.items()), len(land))
spec = importlib.util.spec_from_file_location("make_world_outline", os.path.join(PF, "manage", "make_world_outline.py"))
maker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maker)
ok("it is exactly what manage/make_world_outline.py makes of static/data/adm1", maker.world() == WORLD, "run manage/make_world_outline.py and look at the difference")

print("7. Where the page is known")
ok("in the menu, for those who may read the audit log", re.search(r'"activity": \("activity", "audit" in lg_perms, "/activity", "LG Activity"', read("templates/_page_nav.html")) is not None)
ok("in the cards of the Overview", re.search(r'\("\w+", "activity", "audit" in lg_perms, "/activity", "LG Activity"', read("templates/_portal_cards.html")) is not None)
ok("the page's back button knows it", '"/activity"' in read("static/js/page-back.js"))
ok("the loading screen names it", '"/activity": "Opening LG Activity"' in read("static/js/loader.js"))
ok("its tables are cards on a phone", '[".lgp-table", 700]' in read("static/js/row-cards.js"))
RUN = read("tests/run_all_checks.sh")
ok("both checks are in the run list", "tests/check_activity_page.py" in RUN and "tests/check_activity_page_browser.py" in RUN)
own = {**JS, "motion": MOTION, "page": PAGE, "css": CSS, "motion css": MCSS}
ok("no em dash, no carriage return, a licence line in each file", not [n for n, t in own.items() if "\u2014" in t or "\r" in t or "SPDX-License-Identifier: AGPL-3.0-only" not in t[:200]])

print(f"\n{checks - len(fails)}/{checks} checks of LG Activity's page passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
