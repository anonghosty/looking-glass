#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The browser check's tour walk (tests/browser_checks.py tour_walk) counts the steps the tour lists AT THE CLICK, the
"1 of <n>" on its first card (tour.js start(): list = steps()), not a list read before the click: the page can change in
between (a test system, 2026-12-16: "the tour showed 22 of its 30 steps" while the tour walked all of its own). In a real
browser, on a made-up page with a made-up tour of the same shape (no account, no data, no server):
- the page loses 3 of its 10 steps at the click (a banner the click closes): the tour lists 7 and walks 7: no problem;
- a tour that lists 7 but ends after 5 is still a problem ("showed 5 of its 7 steps");
- a tour that opens without its "1 of <n>" is a problem.
tour_walk is read from tests/browser_checks.py (ast) and run as it is there. Needs Playwright with Chromium: without it
in .venv the file runs itself again with the test tools' Python (~/lg-shots/venv); without either it is skipped (exit
77), which a release run (LG_NO_SKIP=1) counts as a failure.
Run: .venv/bin/python -B tests/check_tour_walk_moment.py"""
import ast
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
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
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the tour walk's browser check")
    sys.exit(77)

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if not cond and info != "" else ""), flush=True)


_src = open(os.path.join(HERE, "browser_checks.py"), encoding="utf-8").read()
_fn = [n for n in ast.parse(_src).body if isinstance(n, ast.FunctionDef) and n.name == "tour_walk"]
if len(_fn) != 1:
    print("  FAIL tests/browser_checks.py has one tour_walk\n\n0/1 checks passed")
    sys.exit(1)
NS = {"time": time}
exec(compile(ast.Module(body=_fn, type_ignores=[]), "browser_checks.py", "exec"), NS)   # noqa: S102 (this repository's own test)
tour_walk = NS["tour_walk"]

# a made-up page and tour of tour.js's shape: STEPS by page key, steps() = the parts on the page now, start() lists
# steps() at the click and says "1 of <n>"; ArrowRight goes on, the last step ends the tour, focus back to the button
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Made-up</title>
<style>.part{display:block;width:120px;height:24px;margin:6px} .lg-tour-spot{position:fixed} .lg-tour-card{position:fixed;left:20px;top:300px;width:300px}</style>
</head><body><header><div class="hud-right"><button class="lg-tour-btn" type="button">Tutorial</button></div></header>
<main>%s</main><script>
(() => {   // its own scope: each case's page is set into the same tab
const MODE = "%s";
const STEPS = {"/made-up": [%s]};
const vis = (n) => { const r = n.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
function steps() { return STEPS["/made-up"].filter(([s]) => [...document.querySelectorAll(s)].some(vis)).map(([sel, title]) => ({sel, title})); }
let ui = null;
function end() { if (!ui) return; ui.root.remove(); document.removeEventListener("keydown", ui.keys, true); ui.back.focus(); ui = null; }
function start() {
  end();
  for (const b of document.querySelectorAll(".banner")) b.remove();        // the click closes the banners (MODE moment)
  const list = steps(); let i = 0;
  const stopAt = MODE === "short" ? 5 : list.length;
  const root = document.createElement("div"); root.className = "lg-tour";
  root.innerHTML = '<div class="lg-tour-spot"></div><div class="lg-tour-card"><div class="lg-tour-count"></div>'
    + '<h2 class="lg-tour-title"></h2><p class="lg-tour-text"></p><button class="lg-tour-next" type="button">Next</button></div>';
  document.body.append(root);
  const show = () => { const s = list[i], r = document.querySelector(s.sel).getBoundingClientRect();
    Object.assign(root.querySelector(".lg-tour-spot").style, {left: r.left + "px", top: r.top + "px", width: r.width + "px", height: r.height + "px"});
    root.querySelector(".lg-tour-count").textContent = MODE === "nocount" ? "" : (i + 1) + " of " + list.length;
    root.querySelector(".lg-tour-title").textContent = s.title; root.querySelector(".lg-tour-text").textContent = "About " + s.title + ".";
    root.querySelector(".lg-tour-next").focus(); };
  const keys = (e) => { if (e.key === "Escape") { e.preventDefault(); end(); }
    else if (e.key === "ArrowRight") { e.preventDefault(); i += 1; if (i >= stopAt) end(); else show(); } };
  ui = {root, keys, back: document.querySelector(".lg-tour-btn")};
  document.addEventListener("keydown", keys, true); show();
}
document.querySelector(".lg-tour-btn").addEventListener("click", start);
window.LGTour = {start, end, steps, STEPS, pageKey: () => "/made-up"};
})();
</script></body></html>"""


def page_html(mode, banners):
    parts = [f'<div class="part p{k}">Part {k}</div>' for k in range(7)]
    parts += [f'<div class="part banner b{k}">Banner {k}</div>' for k in range(banners)]
    defs = [f'[".p{k}", "Part {k}"]' for k in range(7)] + [f'[".b{k}", "Banner {k}"]' for k in range(banners)]
    return PAGE % ("\n".join(parts), mode, ", ".join(defs))


with sync_playwright() as p:
    br = p.chromium.launch()
    try:
        pg = br.new_page(viewport={"width": 1280, "height": 900})
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        print("1. The page loses 3 of its 10 steps at the click: the tour lists 7, walks 7")
        pg.set_content(page_html("moment", 3))
        before = pg.evaluate("window.LGTour.steps().length")
        probs = tour_walk(pg)
        ok(f"before the click the page offers 10 steps ({before}); the walk finds no problem", before == 10 and probs == [], probs)
        print("2. A tour that lists 7 and ends after 5 is still a problem")
        pg.set_content(page_html("short", 0))
        probs = tour_walk(pg)
        ok("the walk says 'the tour showed 5 of its 7 steps'", "the tour showed 5 of its 7 steps" in probs, probs)
        print("3. A tour that opens without its '1 of <n>' is a problem")
        pg.set_content(page_html("nocount", 0))
        probs = tour_walk(pg)
        ok("the walk says the tour did not open at its first step",
           any(x.startswith("the tour did not open at its first step") for x in probs), probs)
        ok("no script error on the made-up page", not errs, errs)
    finally:
        br.close()

print(f"\n{checks - len(fails)}/{checks} checks passed")
if fails:
    print("FAILED:\n  " + "\n  ".join(fails))
sys.exit(1 if fails else 0)
