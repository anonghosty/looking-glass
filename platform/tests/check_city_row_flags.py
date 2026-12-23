#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Each row of the Intel panel's city list carries its own country's flag, or none (review 2026-12-15, N2: every row
carried the day's top source country's flag). The rule: a city found in exactly one country among the day's source
places gets that country's flag; a city found in two or more countries gets none (never "the bigger one"); a city with
no place gets the flag only when the day has exactly one source country, else none; a masked view takes a flag only
from the exact join with a place the map shows, never for a masked or renamed row, and has no one-country fallback.
The page's own functions (static/js/app.js, the held copy when there is one, taken out with page_harness.extract as
the check_page_cuts_*.py checks do) run in a real Chromium on a made-up page (Playwright's route, as
check_bell_motion_browser.py): no server, no account, no data. Made-up figures: 3 cities in 3 countries.
Needs Playwright with Chromium: without it in .venv the file runs itself again with the test tools' Python
(~/lg-shots/venv), as tests/browser_checks.py does; without either it is skipped (exit 77), which a release run
(LG_NO_SKIP=1) counts as a failure. Run: .venv/bin/python tests/check_city_row_flags.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    _tools = os.path.expanduser("~/lg-shots")
    _shots = os.path.join(_tools, "venv", "bin", "python")
    if os.path.exists(_shots) and not os.environ.get("LG_BROWSER_REEXEC"):
        import glob
        _env = dict(os.environ, LG_BROWSER_REEXEC="1")
        _libs = glob.glob(os.path.join(_tools, "libs", "usr", "lib", "*-linux-gnu"))
        if _libs:
            _env["LD_LIBRARY_PATH"] = os.pathsep.join(_libs + [p for p in [os.environ.get("LD_LIBRARY_PATH", "")] if p])
        os.execve(_shots, [_shots, "-B", os.path.abspath(__file__)] + sys.argv[1:], _env)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the city flags' browser check")
    sys.exit(77)

ORIGIN = "http://flags.test"
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


APP = H.page_src("app.js")
print(f"== app.js ({H.page_path('app.js')})")
DEFS = H.extract(APP, ["$", "el", "fmt", "titleCase", "flagUrl", "flagImg", "pct", "tipLine", "renderIntel",
                       "cityCountry", "drawCities", "TOP_SHOWN", "top", "loadGeo"],
                 optional=("cityCountry", "drawCities", "TOP_SHOWN"))
STUBS = r"""
window.LGShare = { pct: (f) => `${Math.round(f * 100)}%`, cut: (shown, known, noun) => (known > shown ? `Top ${shown} of ${known} ${noun}` : "") };
const state = { facets: {}, demo: false, geo: null, stats: null }; const flagV = "";
const countryName = (c) => String(c || ""), srcLabel = (v) => v, classColor = () => "#0f0", infColor = () => "#00f", sevColor = () => "#f00";
const drawDonut = () => {}, drawHourClass = () => {}, drawSeverity = () => {}, drawTimeline = () => {};
const attachTip = () => {}, openScoped = () => {};
let geoBusy = false; let GEO = null;
const filterParams = () => new URLSearchParams(), replayNow = () => Date.now(), buildGeoLayers = () => {}, fitToGeo = () => {}, sayBack = () => {}, sayLost = () => {};
const getJSON = async () => JSON.parse(JSON.stringify(GEO));
"""
EXPOSE = r"""
window.__t = {
  state,
  setGeo: (g) => { GEO = g; },
  render: (s) => { state.stats = s; renderIntel(s); },
  loadGeo: () => loadGeo(false),
  rows: () => [...document.querySelectorAll("#topCity li")].map((li) => {
    const img = li.querySelector("img.flag");
    return { city: (li.querySelector(".lbl span") || {}).textContent || "", src: img ? img.getAttribute("src") || "" : null,
             hidden: img ? img.style.visibility === "hidden" : null };
  }),
};
"""
SCRIPT = "(() => {\n" + STUBS + DEFS + EXPOSE + "})();\n"
LISTS = ["topSrcNet", "topDstNet", "topSource", "topInfection", "topCity", "topHost", "topDst"]


def page(masked):
    return ("<!doctype html><html><head><meta charset=utf-8></head><body" + (' data-masked="1"' if masked else "") + ">"
            + "".join(f'<section><ol id="{i}"></ol></section>' for i in LISTS)
            + '<script src="/t.js"></script></body></html>').encode()


def stats(cities, countries):
    """cities: [(value, count)]; countries: [(cc, count)]."""
    total = sum(c for _, c in cities)
    return {"total": total, "src_city": [{"value": v, "count": c} for v, c in cities],
            "src_geo": [{"value": v, "count": c} for v, c in countries],
            "totals": {"src_city": len(cities), "src_geo": len(countries)},
            "src_network": [], "dst_network": [], "source": [], "infection": [], "http_host": [], "dst_geo": [],
            "attack_class": [], "severity": [], "timeline": [], "hours_by_class": {}}


def geo(places):
    """places: [(key, cc, count)], the day's source places as /api/geo sends them."""
    return {"day": "2026-01-01", "sources": [{"key": k, "city": k.title(), "cc": cc, "count": n, "pos": [0, i], "class": "Scanning"}
                                             for i, (k, cc, n) in enumerate(places)], "destinations": [], "flows": []}


def flag_of(row):
    s = row["src"] or ""
    return s.rsplit("/", 1)[-1].split(".", 1)[0] if s else ""


def blank(row):
    return row.get("src") == "" and row.get("hidden") is True


THREE = stats([("MADEUP-ONE", 50), ("MADEUP-TWO", 30), ("MADEUP-THREE", 20)], [("GH", 50), ("NG", 30), ("KE", 20)])
THREE_GEO = geo([("MADEUP-ONE", "GH", 50), ("MADEUP-TWO", "NG", 30), ("MADEUP-THREE", "KE", 20)])
WANT = [("Madeup-One", "gh"), ("Madeup-Two", "ng"), ("Madeup-Three", "ke")]
GEO_FIRST = "(g) => { window.__t.setGeo(g); return window.__t.loadGeo(); }"

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1280, "height": 800})
    MODE = {"masked": False}

    def route(r):
        u = r.request.url[len(ORIGIN):]
        if u == "/t.js":
            return r.fulfill(status=200, content_type="application/javascript", body=SCRIPT.encode())
        if u in ("/", "/flags"):
            return r.fulfill(status=200, content_type="text/html", body=page(MODE["masked"]))
        return r.fulfill(status=404, body=b"")

    ctx.route(ORIGIN + "/**", route)
    errs = []

    def fresh(masked=False):
        MODE["masked"] = masked
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(ORIGIN + "/flags")
        pg.wait_for_function("() => !!window.__t")
        return pg

    print("\n== an unmasked view")
    pg = fresh()
    pg.evaluate(GEO_FIRST, THREE_GEO)
    pg.evaluate("(s) => window.__t.render(s)", THREE)
    got = [(r["city"], flag_of(r)) for r in pg.evaluate("() => window.__t.rows()")]
    ok("places loaded first: 3 cities in 3 countries, each row its own country's flag (gh, ng, ke)", got == WANT, got)
    pg.close()

    pg = fresh()
    pg.evaluate("(s) => window.__t.render(s)", THREE)
    pg.evaluate(GEO_FIRST, THREE_GEO)
    got = [(r["city"], flag_of(r)) for r in pg.evaluate("() => window.__t.rows()")]
    ok("figures first, places after: the rows are drawn again, each with its own flag", got == WANT, got)
    pg.close()

    pg = fresh()
    pg.evaluate(GEO_FIRST, geo([("MADEUP-ONE", "GH", 50), ("MADEUP-TWO", "NG", 30)]))
    pg.evaluate("(s) => window.__t.render(s)", THREE)
    rows = pg.evaluate("() => window.__t.rows()")
    ok("a city with no place on a day of 3 countries: no flag (the aligned blank), not the top country's",
       len(rows) == 3 and blank(rows[2]) and [flag_of(r) for r in rows[:2]] == ["gh", "ng"], rows)
    pg.close()

    pg = fresh()
    pg.evaluate("(s) => window.__t.render(s)", stats([("MADEUP-ONE", 5), ("MADEUP-TWO", 3)], [("GH", 8)]))
    rows = pg.evaluate("() => window.__t.rows()")
    ok("no places, a day of exactly one source country (GH): each row that country's flag", [flag_of(r) for r in rows] == ["gh", "gh"], rows)
    pg.close()

    pg = fresh()
    pg.evaluate(GEO_FIRST, geo([("MADEUP-SAME", "GH", 2), ("MADEUP-SAME", "KE", 9), ("MADEUP-OTHER", "NG", 4)]))
    pg.evaluate("(s) => window.__t.render(s)", stats([("MADEUP-SAME", 11), ("MADEUP-OTHER", 4)], [("KE", 9), ("NG", 4), ("GH", 2)]))
    rows = pg.evaluate("() => window.__t.rows()")
    ok("one name in two countries (GH 2, KE 9): that row has NO flag (never the bigger one); the other row NG's",
       len(rows) == 2 and blank(rows[0]) and flag_of(rows[1]) == "ng", rows)
    pg.close()

    # a masked view: a day of one source country (GH); one city with a place on the map, a masked row, a renamed row and
    # a city with no place. Only the joined city gets a flag (the map shows it as "City, Region, Country").
    MASKED_S = stats([("MADEUP-ONE", 5), ("hidden", 3), ("MADEUP <id>", 2), ("MADEUP-NOPLACE", 1)], [("GH", 11)])
    MASKED_G = geo([("MADEUP-ONE", "GH", 5)])
    for how, masked, demo in (("an account without 'unmasked' (body data-masked)", True, False),
                              ("the Demo button (state.demo)", False, True)):
        print(f"\n== a masked view: {how}")
        pg = fresh(masked)
        if demo:
            pg.evaluate("() => { window.__t.state.demo = true; }")
        pg.evaluate(GEO_FIRST, MASKED_G)
        pg.evaluate("(s) => window.__t.render(s)", MASKED_S)
        rows = pg.evaluate("() => window.__t.rows()")
        ok("the city joined to a place the map shows: its own flag (gh)", len(rows) == 4 and flag_of(rows[0]) == "gh", rows)
        ok("the masked row ('hidden') and the renamed row ('<id>'): no flag, even on a one-country day",
           len(rows) == 4 and blank(rows[1]) and blank(rows[2]), rows)
        ok("a city with no place: no flag (no one-country fallback in a masked view)", len(rows) == 4 and blank(rows[3]), rows)
        pg.close()

    ok("no script error", not errs, errs)
    b.close()

print(f"\n{checks - len(fails)}/{checks} city flag checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
