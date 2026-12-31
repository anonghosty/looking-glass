#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Executive page's capped lists and shares RUN under node (static/js/management.js, the held copy when there is
one), on a small stand-in for the page, with made-up rows (2026-11-26: every capped card read as complete, and a
share of a part with records read "0%"). Proved by running the page's own functions:

  1. bars(): a card that shows 8 of 23 networks says "Top 8 of 23 networks shown."; one that shows every row says
     nothing; the hover share of 1 of 43,281 reads "<0.1%", never "0.0%";
  2. ranking(): the top list shows 12 and says "Top 12 of 40 infections shown." (the services platform: its issues
     and the hosts' infections together);
  3. regionTree(): a region with 9 cities, 4 listed, says "and 5 more cities";
  4. hero(): a share is text from LGShare ("<1%" for 1 device of 2,000), never a rounded "0";
  5. the "Explain all" names are exactly the rows the list shows (12, never 25 explained and 12 opened).

Skips (77) where node is not installed. Run: .venv/bin/python tests/check_mgmt_lists.py"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {str(detail)[:500]}" if detail else ""))


node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
if not node:
    print("SKIPPED: node is not installed here (CI runs this check)")
    sys.exit(77)
held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name, rel: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                          else os.path.join(PF, rel))
js_path, ld_path = pick("management.js", "static/js/management.js"), pick("loader.js", "static/js/loader.js")
src = open(js_path, encoding="utf-8").read()
ld_src = open(ld_path, encoding="utf-8").read()
# LGShare with the helpers just above it (from the comment that introduces it), in a block of its own
lm = re.search(r"^  // Shares and cut lists.*?^  window\.LGShare = \{.*?^  \};", ld_src, re.M | re.S) \
    or re.search(r"^  window\.LGShare = \{.*?^  \};", ld_src, re.M | re.S)
later = re.search(r"^    later\(step, say\) \{.*?^    \},\n", ld_src, re.M | re.S)      # LGLoader's own, never a stand-in for it


def fn(name):
    m = re.search(r"^  function " + name + r"\(.*?^  \}\n", src, re.M | re.S)
    return m.group(0) if m else f"function {name}() {{ throw new Error('{name} is not on the page'); }}\n"


def const(name):
    """The page's `const name = ...;` whole: up to the first line end where its brackets are balanced."""
    m = re.search(r"^  const " + re.escape(name) + r" = ", src, re.M)
    if not m:
        return ""
    depth, i = 0, m.start()
    while i < len(src):
        ch = src[i]
        depth += ch in "({[" and 1 or ch in ")}]" and -1 or 0
        if ch == "\n" and depth == 0 and src[i - 1] == ";":
            return src[m.start():i + 1]
        i += 1
    return ""


print(f"The Executive page's lists ({os.path.basename(js_path)}, {os.path.basename(ld_path)})")
ok("window.LGShare is found", bool(lm))
ok("window.LGLoader's later() is found", bool(later))
pieces = "".join(const(n) for n in ("pct", "waits", "cutNote", "RANK_N", "rankRows", "rankTotal")) + "".join(fn(n) for n in ("bars", "ranking", "regionTree", "hero"))

HARNESS = r"""
globalThis.window = {};
class E { constructor(tag, cls, text) { this.tag = tag; this.className = cls || ""; this.textContent = text == null ? "" : String(text);
    this.children = []; this.style = {}; this.attrs = {}; this.on = {}; this.disabled = false; this.title = "";
    this.classList = { add: (c) => { this.className += " " + c; }, toggle() {} }; this.dataset = {}; }
  append(...k) { for (const c of k) this.children.push(typeof c === "string" ? new E("#text", "", c) : c); }
  replaceChildren(...k) { this.children = []; this.append(...k); }
  addEventListener(ev, f) { this.on[ev] = f; } setAttribute(k, v) { this.attrs[k] = v; } }
const el = (tag, cls, text) => new E(tag, cls, text);
const fmt = (n) => Number(n || 0).toLocaleString("en-US"), empty = (box) => { box.empty = true; };
const requestAnimationFrame = () => {}, countUp = (b, v) => { b.textContent = fmt(v); };
const state = { plat: "comms", data: { baseline: null }, filters: { comms: {}, services: {} }, open: { comms: new Set(), services: new Set() },
  explained: { comms: {}, services: {} } };
const setFilter = () => {}, card = () => new E("div");
const all = (e) => [e.textContent, ...e.children.flatMap(all)];
{
""" + (lm.group(0) if lm else "") + "\n}\nwindow.LGLoader = {\n" + (later.group(0) if later else "") + "};\n" + pieces + r"""
const out = {};
const nets = Array.from({ length: 12 }, (_, i) => ({ label: `Network ${i}`, value: `n${i}`, hosts: 300 - i, count: 500 - i, share: i === 11 ? 1 / 43281 : 0.01 }));
let box = new E("div"); bars(box, nets, { key: "network", total: 23, noun: "networks" });
out.bars = { cut: box.children.filter((c) => c.className === "mg-cut").map((c) => c.textContent), n: box.children.filter((c) => c.tag === "button").length };
box = new E("div"); bars(box, nets.slice(0, 5), { key: "network", total: 5, noun: "networks" });
out.bars_all = box.children.filter((c) => c.className === "mg-cut").length;
box = new E("div"); bars(box, nets, { key: "network", n: 12, total: 23, noun: "networks" });
out.bars_title = box.children.filter((c) => c.tag === "button").map((b) => b.title)[11];
const infs = Array.from({ length: 15 }, (_, i) => ({ value: `bot${i}`, title: `Bot ${i}`, hosts: 100 - i, count: 200 - i }));
box = new E("div"); ranking(box, infs, "comms", 40);
out.rank = { items: box.children.filter((c) => c.className === "mg-rank-item").length, cut: box.children.filter((c) => c.className === "mg-cut").map((c) => c.textContent) };
const svc = { platform: "services", issues: Array.from({ length: 25 }, (_, i) => ({ value: `CVE-2099-${1000 + i}`, hosts: 50 - i, count: 60, exploited: false })),
  infections_on: [{ value: "examplebot", hosts: 49.5, infection: true }], totals: { issues: 33, infections_on: 1 } };
state.plat = "services";
box = new E("div"); ranking(box, rankRows(svc), "services", rankTotal(svc));
out.rank_svc = box.children.filter((c) => c.className === "mg-cut").map((c) => c.textContent);
out.explain = rankRows(svc).slice(0, RANK_N).filter((r) => !r.infection).map((r) => r.value);
state.plat = "comms";
const d = { platform: "comms", regions: [{ value: "Greater Accra", label: "Greater Accra", hosts: 40, count: 60 }],
  region_details: { "Greater Accra": { city_devices: [["Accra", 30], ["Tema", 8], ["Madina", 5], ["Kasoa", 4], ["Ashaiman", 3], ["Dodowa", 2]], city_devices_total: 9 } } };
box = new E("div"); regionTree(box, d);
out.tree = all(box).filter((t) => /more cit/.test(t));
box = new E("div"); hero(box, [[2000, "devices"], [pct(1 / 2000), "of the devices"]]);
out.hero = box.children.map((c) => c.children[0].textContent);
console.log(JSON.stringify(out));
"""
r = subprocess.run([node, "-e", HARNESS], capture_output=True, text=True, timeout=30)
try:
    out = json.loads(r.stdout)
except ValueError:
    ok("the page's functions run", False, (r.stdout + r.stderr)[:800])
    print(f"\n{passed}/{passed + failed} checks passed; {failed} FAILED")
    sys.exit(1)
ok("1. bars(): 8 of 23 networks drawn, and it says 'Top 8 of 23 networks shown.'", out["bars"] == {"cut": ["Top 8 of 23 networks shown."], "n": 8}, out["bars"])
ok("…a card that shows every row says nothing", out["bars_all"] == 0, out["bars_all"])
ok("…the hover share of 1 of 43,281 reads '<0.1%', never '0.0%'", "(<0.1% of the events)" in (out["bars_title"] or ""), out["bars_title"])
ok("2. ranking(): 12 shown, 'Top 12 of 40 infections shown.'", out["rank"]["items"] == 12 and len(out["rank"]["cut"]) == 1
   and out["rank"]["cut"][0].startswith("Top 12 of 40 infections shown."), out["rank"])
ok("…services: the issues and the hosts' infections together, 'Top 12 of 34 issues and infections shown.'",
   len(out["rank_svc"]) == 1 and out["rank_svc"][0].startswith("Top 12 of 34 issues and infections shown."), out["rank_svc"])
ok("3. regionTree(): 9 cities, 4 listed: 'and 5 more cities'", out["tree"] == ["and 5 more cities"], out["tree"])
ok("4. hero(): a share is LGShare text, 1 device of 2,000 reads '<1%'", out["hero"] == ["2,000", "<1%"], out["hero"])
ok("5. Explain all: exactly the issues the list shows (11 issues; the 12th row, the hosts' infection, explains under its row)",
   len(out["explain"]) == 11 and "examplebot" not in out["explain"], out["explain"])

# 2026-12-23: a card whose title is its badge ("No source knows this name") says it once, here and on the shared name cards
mp_src = open(pick("mp-cards.js", "static/js/mp-cards.js"), encoding="utf-8").read()
CARDS = HARNESS.split("const el = ")[0] + "E.prototype.prepend = function (...k) { this.children.unshift(...k); };\nE.prototype.querySelector = () => null;\n" \
    + "globalThis.document = { createElement: (t) => new E(t), createTextNode: (t) => new E(\"#text\", \"\", t) };\n" + mp_src + r"""
const el = (tag, cls, text) => new E(tag, cls, text), all = (e) => [e.textContent, ...e.children.flatMap(all)];
const state = { plat: "comms" }, fmt = String;
""" + fn("card") + r"""
const NS = "No source knows this name", said = (e) => all(e).filter((t) => t === NS).length;
const plain = { found: false, nosource: true, title: NS, text: "MADE-UP WORDS", advice: "MADE-UP ADVICE" }, bot = { ...plain, title: "Probably malware" };
console.log(JSON.stringify([plain, bot].map((x) => ({ map: said(window.LGMp.mpCard(x, "madeup")), exec: said(card(x, "madeup")),
  advice: [card(x, "madeup"), window.LGMp.mpCard(x, "madeup")].map((c) => all(c).filter((t) => t === "What to do: MADE-UP ADVICE").length).join(),
  csv: window.LGMp.mpCell?.("madeup", x),
  text: all(card(x, "madeup")).includes("MADE-UP WORDS") && all(window.LGMp.mpCard(x, "madeup")).includes("MADE-UP WORDS"),
  title: all(card(x, "madeup")).includes(x.title) && all(window.LGMp.mpCard(x, "madeup")).includes(x.title), short: window.LGMp.mpShort(x) }))));
"""
r = subprocess.run([node, "-e", CARDS], capture_output=True, text=True, timeout=30)
got = json.loads(r.stdout) if r.returncode == 0 else [{}, {}]
ok("8. a name no source knows: said once on each card, with its words, and once in the table",
   got[0] == {"map": 1, "exec": 1, "advice": "1,1", "csv": "madeup = no source knows this name. What to do: MADE-UP ADVICE", "text": True,
              "title": True, "short": "no source knows this name"}, got[0] or r.stderr[-400:])
ok("…a title that says more stays beside the badge", got[1] == {"map": 1, "exec": 1, "advice": "1,1", "text": True, "title": True,
   "csv": "madeup = no source knows this name: Probably malware. What to do: MADE-UP ADVICE",
   "short": "no source knows this name: Probably malware"}, got[1])
# the map's note on a name can already say what to do about it: the card under that note leaves its own advice out
app_src = open(pick("app.js", "static/js/app.js"), encoding="utf-8").read()
render = re.search(r"^  function renderMalpedia\(wrap, r, value\) \{.*?^  \}\n", app_src, re.M | re.S)
BESIDE = CARDS.split("const NS = ")[0] + "const { mpCard } = window.LGMp, kbEntry = (n) => ({ known: { action: 'Clean the device.' } })[n];\n" + (render.group(0) if render else "") + r"""
const wrapIn = (note) => { const w = new E("div"); w.parentElement = { querySelector: () => (note ? { textContent: `Recommended action: ${note}` } : null) }; return w; };
const shown = (note, name) => { const w = wrapIn(note); renderMalpedia(w, { card: { nosource: true, title: "t", text: "WORDS", advice: "ADVICE" } }, name);
  return all(w).includes("WORDS") && all(w).filter((t) => t === "What to do: ADVICE").length; };
console.log(JSON.stringify([shown("Clean the device.", "known"), shown("Clean the device.", "another"), shown("", "known")]));
"""
r = subprocess.run([node, "-e", BESIDE], capture_output=True, text=True, timeout=30)
ok("…the advice is left out only under a note that says what to do about the same name", r.stdout.strip() == "[0,1,1]", r.stdout or r.stderr[-400:])

# 2026-12-11 (the user: "services shouldnt list infections"; a finding's code lost on the switch to the other side)
mgpy = open(pick("management.py", "management.py"), encoding="utf-8").read()     # the held copy too, as rows 1-5
ok("6. Exposure lists its own issues only: management.py asks no infections_of for the services top list",
   'ctx["infections_of"]' not in mgpy and re.search(r"^\s*infections_on = \[\]\s*$", mgpy, re.M) is not None)
mgjs = src                                         # the same file rows 1-5 run (the tree under test, or its held copy)


def carries_code(js):
    """The switch handler and whether it carries the shown code. The handler sits inside the per-button loop since the
    review page's ?alt= (2026-12-11): its own drill-down code per platform, else the shown code carried."""
    sw = re.search(r'b\.addEventListener\("click", \(\) => \{\n\s*if \(state\.plat === b\.dataset\.plat(.*?)\n\s*\}\);', js, re.S)
    return sw, bool(sw) and ": (state.filters[state.plat] || {}).code" in sw.group(1) \
        and "if (code) state.filters[state.plat] = { ...(state.filters[state.plat] || {}), code }" in sw.group(1)


sw, carried = carries_code(mgjs)
ok("7. switching side keeps the finding's code (it goes with the switch, never the whole day under the code)",
   carried, sw.group(1)[:300] if sw else "no switch handler found")
# the planted negative: the old handler (no code carried) must fail the same predicate as row 7
old = 'button[data-plat]")) b.addEventListener("click", () => {\n    if (state.plat === b.dataset.plat) return;\n    state.plat = b.dataset.plat;\n    load(true);\n  });'
sw_old, carried_old = carries_code(old)
ok("…the planted negative (the old handler, no code carried) is caught by row 7's own test", bool(sw_old) and not carried_old)

# 2026-12-22: the page's titles have their words before the figures arrive, the ones the script writes for the side that
# opens first; and the Explain panel nothing opened is gone (its Close button took a Tab step outside the screen)
html = open(pick("management.html", "templates/management.html"), encoding="utf-8").read()
css = open(pick("management.css", "static/css/management.css"), encoding="utf-8").read()
titles = dict(re.findall(r'<h[23][^>]*\bid="(t\w+)"[^>]*>([^<]*)</h[23]>', html))


def first_side(js, name):
    """The words the script gives this title first: those of the communications side."""
    m = re.search(r'\$\("' + name + r'"\)\.textContent = "([^"]+)"', js)
    return m.group(1) if m else None


filled = ("tX1Title", "tX2Title", "tMultiTitle", "tCombos", "tPairs", "tX3Title", "tX4Title")
wrong = [n for n in filled if not titles.get(n) or titles[n] != first_side(mgjs, n)]
ok("8. each title the script fills starts with the script's own words", not wrong, wrong)
ok("…and no heading of the page starts empty", not re.search(r"<h[1-6]\b[^>]*>\s*</h[1-6]>", html))
ok('…the side that opens first is the communications one', 'const state = { plat: "comms"' in mgjs)
ok("9. no panel stays that nothing opens: page, script and styles", not any(re.search(r"mg-?drawer|mg-?scrim|mg-close", t, re.I) for t in (html, mgjs, css)))

print()
print(f"{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
sys.exit(1 if failed else 0)
