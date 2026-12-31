#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Back button of every signed-in page (the user, 2026-12-29: "Yes, on every page"; templates/_page_back.html,
static/js/page-back.js). No database, no server:
1. every page, rendered for every role, has it exactly once, in the header the script moves it out of; a page without it
   is found; sign-in pages and the no-access page have none; no inline code, the script loaded as the others are;
2. where it goes (page-back.js under Node, a made-up history): the page before in this tab, never a sign-in page, a page
   not shown, another account's, one opened with other rights, another site, the page in view; opened directly: no button.
   An address or a referrer that names a place changes nothing;
3. going back is a step in the history: no form, no request of its own; a page the browser kept is loaded anew (loader.js); the log-out
   and an ended session take the notes away;
4. what a page is given back is given once, and only on coming back; what is kept has no search text, no host and no
   network's name; each page takes only what it knows: anything else, null too, leaves it at its normal start;
5. unsaved entries: the page's own question first; staying takes the logo down again.
The look, the widths and a real history: check_page_back_browser.py.
Run from the platform's folder: .venv/bin/python tests/check_page_back.py (LG_HELD_DIR: held .new files)."""
import json
import os
import re
import subprocess
import sys
import types

import page_harness as H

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
import external_access  # noqa: E402
import finding_rules  # noqa: E402
import template_names  # noqa: E402

env = Environment(loader=FunctionLoader(lambda name: read("templates", name)))
env.policies["json.dumps_kwargs"] = {"sort_keys": True, "default": lambda o: None}
env.globals.update(url_for=lambda *a, **k: "/static/" + str(k.get("filename", "")), sn=lambda n: n,
                   lg_greeting=lambda: ("Good morning, ", "Grace", "."), lg_external=external_access.is_external,
                   lg_findings_team=lambda perms: finding_rules.is_team(lambda p: p in (perms or ())))
template_names.fill(env)      # the others, Flask's own too
ROLES = {k: sorted(v) for k, v in auth.DEFAULT_ROLES.items()}
PART = 'id="pageBack"'
NONE = {"denied.html", "login.html", "enrol.html", "enrol_done.html", "forgot.html", "welcome.html", "auth_base.html"}
PAGES = sorted(f for f in os.listdir(os.path.join(HERE, "templates")) if f.endswith(".html") and not f.startswith("_") and f not in NONE)


def render(name, role, **more):
    return env.get_template(name).render(**{"lg_perms": ROLES[role], "lg_role": role, "lg_role_name": role, "lg_name": "Grace", "lg_user": "made-up-signin", "lg_me": "made-up-code",
                                            "lg_csrf": "t", "lg_peace": False, "statuses": [], "tabs": [],
                                            "g": types.SimpleNamespace(user={"key": "0" * 64}), **more})      # Flask gives every template its g


def wrong(html):
    """What is wrong with the button of a rendered page; nothing: []."""
    said = []
    if html.count(PART) != 1 or html.count("js/page-back.js") != 1:
        said.append(f"{html.count(PART)} buttons, {html.count('js/page-back.js')} scripts")
    head = re.search(r'<header class="(?:hud|mg-top)">(.*?)</header>', html, re.S)
    if not head or PART not in head.group(1) or "js/page-back.js" not in head.group(1):
        said.append("not in the page's header")
    return said


print("1. Every page, every role")
ok(f"the signed-in pages are found ({len(PAGES)})", len(PAGES) >= 18, PAGES)
for page in PAGES:
    bad = {}
    for role in ROLES:
        try:
            said = wrong(render(page, role))
        except Exception as e:  # noqa: BLE001
            said = [repr(e)]
        if said:
            bad[role] = said
    ok(f"{page}: the button once, for each of the {len(ROLES)} roles", not bad, bad)
planted = render("findings.html", next(iter(ROLES))).replace(PART, "")
ok("a page without it is found", wrong(planted) != [])
ok("a page with two is found", wrong(render("findings.html", next(iter(ROLES))) + f"<div {PART}></div>") != [])
# the no-access card (denied.html) is one of them: it is an answer, not a page of its own, it has "Back to the overview", and
# it carries no script of the signed-in pages; it is also never a page the button goes back to (part 2, "never shown")
HAS = re.compile(r"""\{%-?\s*(?:include|extends|import|from)\b[^%]*_(?:page_back|page_nav|platform_gear)\.html|id="pageBack"|js/page-back\.js""")
for page in sorted(NONE):
    ok(f"{page}: none", HAS.search(re.sub(r"\{#.*?#\}", "", read("templates", page), flags=re.S)) is None)
ok("...one that includes a part with the button, or has it itself, is found", all(HAS.search(x) for x in (
    '{% include "_page_nav.html" %}', "{%- include '_page_back.html' %}", '{% include "_platform_gear.html" %}', f"<div {PART}>")))
ok("the no-access card has its own way back", 'href="/"><span>Back to the overview</span>' in read("templates", "denied.html"))
part = read("templates", "_page_back.html")
ok("no inline code: the script is a file of ours, no on... attribute, no style",
   re.findall(r"<script\b[^>]*>(.*?)</script>", part, re.S) == [""] and 'filename=\'js/page-back.js\'' in part and not re.search(r"\son\w+=|\bstyle=|nonce", part))
ok("the button's name is Back; the arrow is not read out; it starts hidden", re.search(r'<button type="button" class="pill-btn"[^>]*><span aria-hidden="true">[^<]*</span>Back</button>', part)
   is not None and re.search(r'data-who="[^>]*" hidden>', part) is not None)
ok("a gap between the arrow and the word: the button is a flex box, which does not draw the space", re.search(r"^\.page-back \.pill-btn \{ gap: \d+px; \}", read("static", "css", "app.css"), re.M))
who = re.compile(r'data-who="([^"]*)"')
base = {role: who.search(render("findings.html", role)).group(1) for role in ROLES}
ok("the mark tells roles with other rights apart", len(set(base.values())) == len({tuple(p) for p in ROLES.values()}), base)
one = next(iter(ROLES))
ok("...and Peace of mind, and another account", len({base[one], who.search(render("findings.html", one, lg_peace=True)).group(1),
                                                  who.search(render("findings.html", one, lg_me="another")).group(1)}) == 3)
ok("...and never holds the sign-in name or the person's name, for any role", not re.search("Grace|made-up-signin", "".join(base.values())), base)
ok("the account page: loaded after the page, as every script there", 'js/page-back.js" defer' in render("account.html", one))

js, loader, card = H.page_src("page-back.js"), H.page_src("loader.js"), H.page_src("auth-card.js")
code = re.sub(r"/\*.*?\*/|//[^\n]*", "", js, flags=re.S)
print("3. A step in the history, nothing else")
ok("no referrer, no part of the address that names a page, no request, no form",
   not re.search(r"referrer|URLSearchParams|\bfetch\(|XMLHttpRequest|submit\(|location\.(?:href|assign|replace)|localStorage|cookie", code))
drop = re.search(r"function dropPins\(\) \{.*?\n  \}\n", loader, re.S)
ok("logging out and an ended session take the notes away", drop and 'sessionStorage.removeItem("lg.back")' in drop.group(0))
ok("...the sign-in page too", 'sessionStorage.removeItem("lg.back")' in card)
ok("the leaving logo's words (lg.arrive) go at the same three places", drop and 'sessionStorage.removeItem("lg.arrive")' in drop.group(0) and 'sessionStorage.removeItem("lg.arrive")' in card)
labels = re.search(r"const LABELS = \{(.*?)\};", loader, re.S)
ok("...and are fixed words of ours", labels and all(w.startswith("Opening") for w in re.findall(r':\s*"([^"]*)"', labels.group(1))), labels and labels.group(1))
late = re.findall(r'nav_here == "([\w-]+)" %} defer', read("templates", "_page_back.html"))
ok("only a page that hands nothing over loads its script late: elsewhere LGBack is there before the page's own script asks for it", late == ["account"] and "LGBack" not in read("templates", "account.html")
   and not [s for s in re.findall(r"filename='js/([\w-]+\.js)'", read("templates", "account.html")) if s != "loader.js" and "LGBack" in read("static", "js", s)], late)
ok("a kept page is not seen while it is loaded anew", "html.lg-asking body { visibility: hidden; }" in read("static", "css", "app.css"))
app, mgmt = H.page_src("app.js"), H.page_src("management.js")
kept = re.search(r"const LISTED = \[(.*?)\], NETS", app)
ok("the map keeps no address, host name, request, browser name or beacon", kept and not re.search(r"_ip|http_host|http_agent|request|beacon", kept.group(1)), kept)
ok("the Executive reads its figures again without a filter they do not know", "if (came.delete(state.plat) && dropUnknown(d)) { await load(big, quiet); return; }" in mgmt)
HANDS = {"app.js": "filters", "audit.js": "period", "overview-platforms.js": "tab", "task-monitor.js": "monitor", "net-editor.js": "networks", "kb-settings.js": "names",
         "kb-services.js": "services", "attack-map.js": "attack", "severity-map.js": "severity", "org-patterns.js": "patterns", "findings.js": "list", "review.js": "view",
         "intelligence.js": "report", "management.js": "shown", "incident.js": "kind"}
for name, what in HANDS.items():
    got = re.findall(r'LGBack\?\.keep\("(\w+)", (.*)', H.page_src(name))
    ok(f"{name}: hands over \"{what}\", no search text", [g[0] for g in got] == [what] and not re.search(r"[Ss]earch|fdQ|\bq\b|reveal", got[0][1]), got)

SIM = r"""
const SRC = __SRC__, A = "me|view", O = "https://glass.example";
function open(o) {
  const calls = { to: [], reloads: 0, moved: 0, scrolled: [], cls: [] }, on = {}, navOn = {};
  let press = null;
  const store = { v: o.store === undefined ? null : JSON.stringify(o.store) };
  const box = { dataset: { who: o.who ?? A }, hidden: true, closest: () => ({ after() { calls.moved++; } }), querySelector: () => ({ addEventListener: (_, f) => { press = f; } }) };
  const list = (o.list || []).map(([key, url]) => ({ key, url: url && new URL(url, O).href }));
  const index = o.index ?? list.length - 1, here = new URL(list[index]?.url || O + "/findings");
  const navigation = { currentEntry: { ...list[index], index }, entries: () => list, traverseTo: (k) => { calls.to.push(k); return { committed: Promise.resolve(), finished: Promise.resolve() }; },
    addEventListener: (what, f) => { navOn[what] = f; } };
  const window = { navigation: o.old ? undefined : navigation }; window.top = o.framed ? {} : window;
  const document = { getElementById: () => box, referrer: o.referrer || "", documentElement: { classList: { add: (c) => calls.cls.push(c) }, scrollHeight: 3000 } };
  const location = { origin: here.origin, pathname: here.pathname, search: here.search, href: here.href, reload() { calls.reloads++; } };
  const sessionStorage = { getItem: () => store.v, setItem: (_, v) => { store.v = v; } };
  new Function("window", "document", "location", "sessionStorage", "performance", "addEventListener", "innerHeight", "scrollY", "scrollTo", "setInterval", "clearInterval", SRC)(
    window, document, location, sessionStorage, { getEntriesByType: () => [{ type: o.how || "navigate" }] }, (what, f) => { on[what] = f; }, 800, o.y || 0,
    (p) => calls.scrolled.push(p.top), (f) => { f(); return 1; }, () => {});
  return { shown: !box.hidden, press: () => press?.(), calls, on, navOn, navigation, LGBack: window.LGBack, store: () => JSON.parse(store.v || "{}"), wipe: () => { store.v = null; } };
}
const note = (who = A, more = {}) => ({ who, ...more });
// what the button does on a page opened like this: the key it goes to, or null
const goes = (o) => { const p = open(o); if (!p.shown) return null; p.press(); return p.calls.to; };
const R = {};
const two = [["a", "/overview"], ["b", "/findings"]];
R.before = goes({ list: two, store: { a: note() } });
R.moved = open({ list: two, store: { a: note() } }).calls.moved;
R.direct = goes({ list: [["b", "/findings"]], store: {} });
R.referrer = goes({ list: [["b", "/findings"]], store: {}, referrer: "https://elsewhere.example/overview" });
R.ourReferrer = goes({ list: [["b", "/findings"]], store: {}, referrer: O + "/overview" });
R.address = goes({ list: [["b", "/findings?back=/admin&next=https://elsewhere.example/"]], store: {} });
R.addressToo = goes({ list: [["a", "/overview"], ["b", "/findings?back=/admin"]], store: { a: note() } });
R.forward = goes({ list: [["b", "/findings"], ["c", "/overview"]], index: 0, store: { c: note() } });
R.notShown = goes({ list: [["a", "/overview"], ["x", "/admin"], ["b", "/findings"]], store: { a: note() } });
R.notShownAlone = goes({ list: [["x", "/admin"], ["b", "/findings"]], store: {} });
for (const [k, path] of Object.entries({ login: "/login", register: "/register", forgot: "/forgot", logout: "/logout", welcome: "/welcome", api: "/api/findings", file: "/static/js/app.js", deep: "/advisory/1/pdf", foreign: "https://elsewhere.example/overview" }))
  R["no_" + k] = goes({ list: [["x", path], ["b", "/findings"]], store: { x: note() } });
R.hiddenAddress = goes({ list: [["x", null], ["b", "/findings"]], store: { x: note() } });
R.otherAccount = goes({ list: two, store: { a: note("other|view") } });
R.otherRights = goes({ list: two, store: { a: note("me|admin,view") } });
R.signedOut = goes({ list: two, store: { a: note() }, who: "" });
R.same = goes({ list: [["a", "/findings#f1"], ["b", "/findings#f2"]], store: { a: note() } });
R.overSame = goes({ list: [["o", "/overview"], ["a", "/findings#f1"], ["b", "/findings#f2"]], store: { o: note(), a: note() } });
R.otherOfOneKind = goes({ list: [["a", "/advisory/1"], ["b", "/advisory/2"]], store: { a: note() } });
R.framed = goes({ list: two, store: { a: note() }, framed: true });
R.old = goes({ list: two, store: { a: note() }, old: true });
try { const p = open({ list: two, store: { a: note() }, old: true }); R.oldQuiet = [p.calls.to.length, p.LGBack === undefined, Object.keys(p.on).length]; } catch (e) { R.oldQuiet = String(e); }
R.damaged = goes({ list: two, store: "not notes" });
{ const p = open({ list: two, store: { a: note() } }); p.wipe(); p.press(); R.wiped = p.calls.to; p.on.pagehide(); R.wipedStays = Object.keys(p.store()); }
{ const p = open({ list: two, store: {}, y: 700 }); p.LGBack.keep("tab", () => "all", () => {}); p.on.pagehide(); R.noted = p.store().b; }
const left = { b: note(A, { y: 900, parts: { tab: "all" } }) };
const given = (o) => { const p = open({ list: two, store: left, ...o }), got = []; for (let i = 0; i < 2; i++) p.LGBack.keep("tab", () => "", (v) => got.push(v)); return [got, p.calls.scrolled]; };
R.givenBack = given({ how: "back_forward" });
R.givenAgain = given({ how: "reload", store: { b: { ...left.b, again: true } } });
R.givenAgainOther = given({ how: "reload", store: { b: { ...left.b, again: true, who: "other|view" } } });
R.givenReload = given({ how: "reload" });
{ const p = open({ list: two, store: left }); p.LGBack.again(); R.againNoted = [p.store().b.again, p.store().b.y]; p.wipe(); p.LGBack.again(); R.againWiped = Object.keys(p.store()); }
R.givenOther = given({ how: "back_forward", store: { b: { ...left.b, who: "other|view" } } });
{ const p = open({ list: two, store: {} }), from = p.navigation.currentEntry; p.navigation.currentEntry = { key: "tab2", index: 2 }; p.navOn.currententrychange({ from }); R.tabNoted = p.store().tab2; p.wipe(); p.navOn.currententrychange({ from }); R.tabWiped = Object.keys(p.store()); }
{ const many = {}; for (let i = 0; i < 90; i++) many["k" + i] = note(); R.most = Object.keys(open({ list: two, store: many }).store()).length; }
console.log(JSON.stringify(R));
"""
LEAVE = r"""
const R = {};
(async () => {
  for (const answer of [true, false]) {
    let listener = null, went = 0, stopped = 0;
    const back = { click() { went++; } }, edits = new Set(["made up"]), S = null;
    const document = { addEventListener: (_, f) => { listener ??= f; } };
    const window = { LGConfirmList: { ask: async () => answer }, LGLoader: { later: (p) => p, foot() {} } };
    const e = { button: 0, target: { closest: (s) => (s === "#pageBack button" ? back : null) }, preventDefault() { stopped++; }, stopImmediatePropagation() {} };
    __CONFIG__
    listener(e);
    await new Promise((r) => setTimeout(r));
    R[answer ? "leave" : "stay"] = [stopped, went, edits.size];
  }
  const cls = new Set(), store = {}; let hid = 0;
  const root = { classList: { add: (c) => cls.add(c), remove: (c) => cls.delete(c) } }, document = { documentElement: root };
  const sessionStorage = { setItem: (k, v) => { store[k] = v; }, removeItem: (k) => { delete store[k]; } };
  let anew = false, unsaved = false;
  let heard = {};
  const window = { addEventListener: (what, f) => { heard[what] = f; }, dispatchEvent: (e) => e.type === "beforeunload" && !unsaved, LGLoader: { later: (p, say) => p.catch(say) } }, location = { href: "https://lg.example/settings", origin: "https://lg.example", pathname: "/settings", search: "" };
  const labelFor = () => "Opening", show = () => ({}), hide = () => { hid++; }, afterDrawing = (_, then) => then();
  __LEAVE__
  const L = { __BACK__ __GO__ };
  const localStorage = { "tm.pins:made-up": "x", other: "y" };
  Object.defineProperty(localStorage, "removeItem", { value: (k) => { delete localStorage[k]; } });
  __DROP__
  Object.assign(store, { "lg.back": "x", "lg.arrive": "Opening", other: "y" });
  dropPins();
  R.dropped = [Object.keys(store), Object.keys(localStorage)];
  // a page the browser kept (loader.js), in the order things happen
  const restored = (persisted, framed) => {
    const did = [], on = {};
    ((window, document, location) => {
      window.top = framed ? {} : window;
      let arriving = true, arrived = 1, arriveTimer = 0, arriveMax = 0, declared = true; const held = new Set(["x"]);
      __KEPT__
      did.length = 0; on.beforeunload({ stopImmediatePropagation() { did.push("silent too early"); } });
      on.pageshow({ persisted });
      did.push([arriving, held.size]);
    })({ addEventListener: (what, f) => { on[what] = f; }, LGBack: { again: () => did.push("noted") } },
      { documentElement: { classList: { add: (c) => did.push(c), remove: () => {} } }, getElementById: () => null }, { reload: () => did.push("reload") });
    let stopped = 0; on.beforeunload({ stopImmediatePropagation() { stopped++; } });
    return [...did, stopped];
  };
  R.kept = { yes: restored(true), fresh: restored(false), framed: restored(true, true) };
  L.back(() => ({ committed: Promise.resolve(), finished: Promise.resolve() }), "/overview");
  await new Promise((r) => setTimeout(r));
  R.gone = [[...cls], store["lg.arrive"], hid];
  L.back(() => ({ committed: Promise.reject(new Error("stays")), finished: Promise.reject(new Error("stays")) }), "/overview");
  await new Promise((r) => setTimeout(r));
  R.stayed = [[...cls], store["lg.arrive"] ?? null, hid];
  unsaved = true; R.asked = [];
  for (const way of ["back", "go"]) for (const answer of ["no", "yes", "no window", "it fails"]) {
    let steps = 0; cls.clear(); delete store["lg.arrive"]; anew = false; location.href = "https://lg.example/settings";
    window.LGConfirmList = answer === "no window" ? undefined : { ask: async () => { if (answer === "it fails") throw new Error("made up"); return answer === "yes"; } };
    if (way === "go") L.go("/findings"); else L.back(() => { steps++; return { committed: Promise.resolve(), finished: Promise.resolve() }; }, "/overview");
    await new Promise((r) => setTimeout(r));
    if (answer === "yes") (R.next ??= []).push(...["pointerdown", "click", "keydown", "input"].map((what) => { const was = anew; heard[what]?.(); const now = anew; anew = true; return was && !now; }));
    R.asked.push([way, answer, [...cls].length, store["lg.arrive"] ?? null, steps + (location.href === "/findings" ? 1 : 0), anew]);
  }
  console.log(JSON.stringify(R));
})();
"""


# What each page does with a kept value, run on the page's own lines: (its file, what stands around them, what follows
# before the page is drawn, what is looked at, a value it knows, what that gives)
FEW = 'const $ = (id) => (ID[id] ??= { checked: false, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; } }); const ID = {};'
NAME = "Made Up Networks"


def lines(src, start, end):
    """The page's own lines from the first that matches start to the end of the next that matches end."""
    m = re.search(rf"^[^\n]*{start}.*?{end}[^\n]*\n", src, re.M | re.S)
    if not m:
        raise KeyError(start)
    return m.group(0)


def call(src):
    """The page's own LGBack.keep(...) statement."""
    at = src.index("window.LGBack?.keep(")
    depth, i = 0, src.index("(", at)
    while True:
        depth += {"(": 1, ")": -1}.get(src[i], 0)
        i += 1
        if not depth:
            return src[at:i] + ";\n"


def page_rows():
    src = {n: H.page_src(n) for n in HANDS}
    nets, orgs, rev, svc = src["net-editor.js"], src["org-patterns.js"], src["review.js"], src["kb-services.js"]
    return {
        "overview-platforms.js": ("const $ = (id) => (id === 'btnGlossary' ? {} : null); let shown = 'overview'; const showTab = (t) => { shown = t; };", "", "shown", "glossary", "glossary"),
        "task-monitor.js": ("let TAB = 'overview'; const tmTabs = ['overview', 'processes'].map((tm) => ({ dataset: { tm } })), showTm = (w) => { TAB = w; };", "", "TAB", "processes", "processes"),
        "net-editor.js": ("""let view = "todo", typeWanted = "", typeList = []; const TYPES = {}, el = () => ({}), fmt = String;
          const sel = { i: -1, o: [], replaceChildren(x) { this.o = [x]; this.firstChild = x; }, append(x) { this.o.push(x); }, get selectedIndex() { return this.i; },
            get value() { return this.o[this.i]?.value ?? ""; }, set value(v) { this.i = this.o.findIndex((x) => x.value === String(v)); } };
          const $ = (id) => (id === "netTypeFilter" ? sel : {});""" + H.extract(nets, ["setTypes"]),
                          "setTypes([{ key: 'isp', label: 'Provider', builtin: true }]);", "[view, sel.value]", {"view": "all", "type": "isp"}, ["all", "isp"]),
        "kb-settings.js": ("let infTab = 'unresolved', issTab = 'needs';", "", "[infTab, issTab]", {"inf": "all", "iss": "kev"}, ["all", "kev"]),
        "kb-services.js": ("let tab = ''; const groups = ['one', 'two'], data = { reports: [{ group: 'one', hosts: 1 }, { group: 'two', hosts: 0 }] };",
                           lines(svc, r"if \(!tab \|\| ", r"\"\";"), "tab", "two", "two"),
        "attack-map.js": ("let backTo = '', tab = '';", "", "backTo", "reviewed", "reviewed"),
        "severity-map.js": ("let backTo = '', tab = '';", "", "backTo", "all", "all"),
        "incident.js": ("let kind = 'address'; const choose = (k) => { kind = k; };", "", "kind", "time", "time"),
        "org-patterns.js": ("let tab = 'patterns';" + lines(orgs, "const PANES = ", ";"), "", "tab", "shared", "shared"),
        "findings.js": ("let state = 'open', closedPeriod = 'all';", "", "[state, closedPeriod]", {"state": "all", "closed": "week"}, ["all", "week"]),
        "review.js": ("const rv = {}, views = [['r'], ['a']], show = (k) => { tab = k; };" + lines(rev, "let tab = rv", ";"),
                      lines(rev, r"const has = \(k\)", r"views\[0\]\[0\]\);"), "tab", "a", "a"),
        "intelligence.js": ("const view = { name: '', day: '' }, S = { days: ['2026-12-01'], groups: [{ reports: [{ name: 'made_up' }] }] }; let reads = 0; const showView = () => { reads++; };",
                            "", "[view.name, view.day, reads]", {"name": "made_up", "day": "2026-12-01"}, ["made_up", "2026-12-01", 1]),
        "audit.js": (FEW + """const today = "2026-12-29", daysAgo = (n) => `ago ${n}`, presets = ["7", "30"].map((days) => ({ dataset: { days }, on: String(days === "30"),
          setAttribute(k, v) { this.on = v; }, getAttribute() { return this.on; } })); $("auFrom").value = daysAgo(29); $("auTo").value = today; $("logOdd").setAttribute("aria-pressed", "false");""",
                     "", "[$('auFrom').value, $('auTo').value, presets.map((x) => x.on), $('logAlerts').checked, $('logTests').checked, $('logOdd').attrs]",
                     {"days": "", "from": "2026-12-01", "to": "2026-12-02", "alerts": True, "tests": False, "odd": False},
                     ["2026-12-01", "2026-12-02", ["false", "false"], True, False, {"aria-pressed": "false"}]),
        "app.js": ("""const SET_KEYS = ["source", "severity"], state = { demo: false, facets: { source: [{ value: "scan" }], severity: [{ value: "high" }], dst_port: [{ value: 443 }] },
          filters: { source: new Set(), severity: new Set(), src_city: "", dst_geo: "", tag: "", dst_port: "", src_geo: "", src_asn: "", dst_asn: "" } };
          const filterParams = () => Object.entries(state.filters).flatMap(([k, x]) => (x instanceof Set ? [...x].map((y) => [k, y]) : x ? [[k, x]] : [])), renderFilterBar = () => {}, loadFacets = async () => {};"""
                   + lines(app, "const LISTED = ", ";") + lines(app, r"const keepable = \(\[k, x\]\)", ";") + "let cameBack = false;\n" + H.extract(app, ["keepKnown"]),
                   "await keepKnown();", "[...filterParams()]", {"demo": False, "pairs": [["source", "scan"], ["severity", "high"], ["dst_port", "443"], ["src_asn", "64500"]]},
                   [["source", "scan"], ["severity", "high"], ["dst_port", "443"], ["src_asn", "64500"]]),
        "management.js": (FEW + """const state = { plat: "comms", day: "", demo: false, filters: { comms: {}, services: {} } };
          const D = { facets: { region: ["North"], infection: ["botx"] }, multi: { combos: [{ value: "botx + boty" }] } };"""
                          + lines(mgmt, r"const FILTERS = \{", r"\n  \};") + lines(mgmt, "const came = new Set", ";") + lines(mgmt, "const keepable = ", ";") + H.extract(mgmt, ["dropUnknown"])
                          + lines(mgmt, "const KNOWN = ", ";") + lines(mgmt, r"const kept = \(f\)", ";"),
                          "if (came.delete(state.plat)) dropUnknown(D);", "[state.plat, state.day, state.demo, state.filters]",
                          {"plat": "comms", "day": "2026-12-01", "demo": True, "filters": {"comms": {"region": "North", "icombo": "botx + boty", "code": "LG-C-0123ABCD"}, "services": {}}},
                          ["comms", "2026-12-01", True, {"comms": {"region": "North", "icombo": "botx + boty", "code": "LG-C-0123ABCD"}, "services": {}}]),
    }


NONSENSE = [None, 7, True, "", "zzz", "constructor", [], ["all"], {}, {k: None for k in ("inf", "iss", "view", "type", "state", "closed", "name", "day", "days", "alerts", "plat", "pairs")},
            {k: "zzz" for k in ("inf", "iss", "view", "type", "state", "closed", "name", "day", "days", "from", "to", "alerts", "tests", "odd", "plat", "pairs", "filters")},
            {"days": "", "from": "zzz", "to": None}, {"name": "zzz", "day": "2026-12-01"}, {"name": "made_up", "day": "zzz"},
            {"demo": False, "pairs": [None, 7, ["source"], ["source", "zzz"], ["severity", {}], ["dst_port", "zzz"], ["src_ip", "192.0.2.1"], ["src_asn", NAME]]},
            {"plat": "comms", "day": 7, "demo": "yes", "filters": None},
            {"plat": "comms", "day": "zzz", "demo": 1, "filters": {"comms": {"region": "zzz", "code": "zzz", "network": NAME, "infection": {}, "icombo": "zzz"}, "services": 7}}]
TAKES = r"""
const TABS = __TABS__, KNOWN_SRC = { __KNOWN__ };
const document = { querySelectorAll: (s) => (TABS[/^\[data-(\w+)\]$/.exec(s)?.[1]] || []).map((v) => ({ getAttribute: () => v })) };
const window = { LGBack: { known: KNOWN_SRC.known } };
(async () => {
  const see = async (...given) => {
    let read = null, write = null;
    window.LGBack.keep = (_, get, set) => { read = get; write = set; };
    __AROUND__
    __CALL__
    if (given.length) write(given[0]);
    __THEN__
    const seen = JSON.parse(JSON.stringify(__SEEN__));
    __NAMED__
    return seen;
  };
  const R = { bad: [] };
  try {
    const start = JSON.stringify(await see());
    for (const v of __NONSENSE__) {
      try { const got = JSON.stringify(await see(v)); if (got !== start) R.bad.push([v, got]); } catch (e) { R.bad.push([v, String(e)]); }
    }
    R.good = await see(__GOOD__);
    console.log(JSON.stringify({ ...R, handed: globalThis.handed }));
  } catch (e) { console.log(JSON.stringify({ bad: [String(e)] })); }
})();
"""


def node(text):
    """The text run by Node on its own (page_harness's stand-in page is not needed here): what it printed."""
    r = subprocess.run([H.NODE, "-e", text], capture_output=True, text=True, timeout=60, check=False)
    try:
        return json.loads(r.stdout), r.stderr
    except ValueError:
        return {}, r.stdout[-300:] + r.stderr[-700:]


no_node = not H.NODE
if no_node:
    H.no_node(ok, "node runs page-back.js (the maintainer's suite needs it)")
else:
    got, raw = node(SIM.replace("__SRC__", json.dumps(js)))
    ok("page-back.js runs", bool(got), raw)
    print("2. Where it goes")
    ROWS = [("before", ["a"], "the page before, by the browser's own history"), ("moved", 1, "...the button moved out of the header once"),
            ("direct", None, "a page opened directly: no button"), ("referrer", None, "...also with a referrer from another site"),
            ("ourReferrer", None, "...and with one of ours that is not in this tab's history"), ("address", None, "an address with ?back= and ?next=: no button from it"),
            ("addressToo", ["a"], "...and it does not change where the button goes"), ("forward", None, "a page further on is not offered"),
            ("notShown", ["a"], "a page that was refused (never shown) is passed over"), ("notShownAlone", None, "...alone: no button"),
            *((f"no_{k}", None, f"never: {k}") for k in ("login", "register", "forgot", "logout", "welcome", "api", "file", "deep", "foreign")),
            ("hiddenAddress", None, "a page whose address the browser keeps back: not offered"), ("otherAccount", None, "a page of another account: not offered"),
            ("otherRights", None, "a page opened with other rights: not offered"), ("signedOut", None, "nobody signed in: no button"),
            ("same", None, "another place on the page in view: not offered"), ("overSame", ["o"], "...the page before it is"),
            ("otherOfOneKind", ["a"], "another advisory is another page"), ("framed", None, "inside the review page: no second button"),
            ("old", None, "a browser without the Navigation API: no button"),
            ("oldQuiet", [0, True, 0], "...and no error, nothing listened to, nothing handed to the pages"), ("damaged", None, "damaged notes: no button, no error"),
            ("wiped", [], "logged out in another way meanwhile: the press goes nowhere"), ("wipedStays", [], "...and nothing is written again"), ("tabWiped", [], "...nor by a tab in the address")]
    for key, want, label in ROWS:
        ok(label, key in got and got[key] == want, got.get(key, "missing"))
    print("4. As it was left")
    ok("leaving notes the spot and what the page hands over, nothing else", got.get("noted") == {"again": False, "who": "me|view", "y": 700, "parts": {"tab": "all"}}, got.get("noted"))
    ok("coming back: given once, and the spot", got.get("givenBack") == [["all"], [900]], got.get("givenBack"))
    ok("...also after a kept page was loaded anew", got.get("givenAgain") == [["all"], [900]], got.get("givenAgain"))
    ok("...not for another account or other rights", got.get("givenAgainOther") == [[], []], got.get("givenAgainOther"))
    ok("...the mark stands beside the spot; after a log-out nothing is noted", got.get("againNoted") == [True, 900] and got.get("againWiped") == [], (got.get("againNoted"), got.get("againWiped")))
    ok("a reload by the person: as a fresh visit", got.get("givenReload") == [[], []], got.get("givenReload"))
    ok("another account in the same tab: nothing of it", got.get("givenOther") == [[], []], got.get("givenOther"))
    ok("a tab in the address (#...) is noted as a page of its own", (got.get("tabNoted") or {}).get("who") == "me|view", got.get("tabNoted"))
    ok("40 notes at most", got.get("most") == 40, got.get("most"))
    print("4b. A page takes only what it knows")
    known = re.search(r"^    known: .*?,\n", js, re.M)
    cards = "".join(read("templates", f) for f in ("_kb_cards.html", "_net_card.html", "definitions.html"))
    tabs = {what: sorted(set(re.findall(rf'data-{what}="([^"]+)"', cards))) for what in ("inf", "iss", "net", "am", "sev")}
    tabs["kind"] = sorted(set(re.findall(r'data-kind="([^"]+)"', read("templates", "incident.html"))))
    ok("the tabs are found", known and all(len(v) >= 4 for v in tabs.values()), tabs)
    # a chosen network, by its name: what is handed over then
    named = {"app.js": f"state.filters.src_asn = {json.dumps(NAME)};", "management.js": f"state.filters.comms.network = {json.dumps(NAME)}; state.filters.services.network = {json.dumps(NAME)};"}
    try:
        rows = page_rows()
    except (KeyError, ValueError) as e:
        rows = {}
        ok("each page's own lines are found", False, repr(e))
    ok("every page that hands something over has a row here", set(rows) == set(HANDS), sorted(set(rows) ^ set(HANDS)))
    for name, (around, then, seen, good, want) in rows.items():
        parts = {"TABS": json.dumps(tabs), "KNOWN": known.group(0) if known else "", "AROUND": around, "CALL": call(H.page_src(name)), "THEN": then, "SEEN": seen,
                 "NAMED": named[name] + " globalThis.handed = JSON.stringify(read());" if name in named else "", "NONSENSE": json.dumps(NONSENSE), "GOOD": json.dumps(good)}
        took, raw = node(re.sub(r"__([A-Z]+)__", lambda m, p=parts: p[m.group(1)], TAKES))
        ok(f"{name}: a value it does not know, null too: its normal start, no error; one it knows is taken", took.get("bad") == [] and took.get("good") == want, (took, raw))
        if name == "overview-platforms.js":
            parts["AROUND"] = around.replace("{}", "null", 1)
            took, raw = node(re.sub(r"__([A-Z]+)__", lambda m, p=parts: p[m.group(1)], TAKES))
            ok(f"{name}: no Glossary button on the page: the Overview stays", took.get("bad") == [] and took.get("good") == "overview", (took, raw))
        if name in named:
            ok(f"{name}: a network chosen by its name is not kept", isinstance(took.get("handed"), str) and NAME not in took["handed"], took.get("handed"))
    print("5. Unsaved entries, and a page the browser kept")
    config = re.search(r"^  const constituency = .*?(?=^  document\.addEventListener\(\"submit\")", H.page_src("config-page.js"), re.M | re.S)
    step = re.search(r"^    back\(step, path\) \{.*?^    \},\n", loader, re.M | re.S)
    way = re.search(r"^    go\(url, label\) \{.*?^    \},\n", loader, re.M | re.S)
    asks = re.search(r"^  function leave\(withLogo, plain\) \{.*?^  function unasked\(\) \{.*?^  \}\n", loader, re.M | re.S)
    kept_page = re.search(r'^  let anew = .*?^  window\.addEventListener\("pageshow", .*?^  \}\);\n', loader, re.M | re.S)
    found = all((config, step, way, asks, kept_page, drop))
    ok("the parts are found", found)
    if found:
        got, raw = node(LEAVE.replace("__CONFIG__", config.group(0)).replace("__BACK__", step.group(0)).replace("__GO__", way.group(0)).replace("__LEAVE__", asks.group(0)).replace("__DROP__", drop.group(0)).replace("__KEPT__", kept_page.group(0)))
        again = got.get("kept") or {}
        ok("a page opened as usual: nothing", again.get("fresh") == [[True, 1], 0], again.get("fresh"))
        ok("a page the browser kept: hidden, noted, then loaded anew, once and without a second question; its cover down", again.get("yes")
           == ["lg-asking", "noted", "reload", [False, 0], 1], (again.get("yes"), raw))
        ok("...a part inside a page leaves the load to that page: one page view", again.get("framed") == [[False, 0], 0], again.get("framed"))
        ok("the question first, then back, the entries dropped", got.get("leave") == [1, 1, 0], (got, raw))
        ok("staying: not gone, the entries stand", got.get("stay") == [1, 0, 1], (got, raw))
        ok("going: the leaving logo as with every page button", got.get("gone") == [["lg-leaving"], "Opening", 0], (got, raw))
        ok("the browser says it did not go: the logo goes", got.get("stayed") == [[], None, 1], (got, raw))
        ok("entries not saved, Back and a menu entry alike: No: nothing happens; Yes: the logo, and no second question; no question window: the browser asks, and no logo is raised",
           got.get("asked") == [[w, a, *want] for w in ("back", "go") for a, want in (("no", [0, None, 0, False]), ("yes", [1, "Opening", 1, True]), ("no window", [0, None, 1, False]), ("it fails", [0, None, 1, False]))], (got.get("asked"), raw))
        ok("...the Yes holds for that leaving: a press, a click, a key or words put in on a page that is still here have the browser ask again", got.get("next") == [True] * 8, (got.get("next"), raw))

print(f"\n{checks - len(fails)} of {checks} Back button checks passed" + (f"; FAILED: {fails}" if fails else ""))
if no_node and not fails:
    print("SKIPPED: the parts that run page-back.js need Node")
    sys.exit(77)
sys.exit(1 if fails else 0)
