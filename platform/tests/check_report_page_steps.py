#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What a press does while a step still runs, and what stays when an answer fails, on the pages of an activity report and on a case of LG
Activity. The pages' own functions run under node on page_harness.py's stand-in for a browser; no page is opened, nobody is asked.
1 the advisor: typed words stay until the server has them, also when the save fails; what is typed meanwhile stays, on top of the saved words
2 every step of a report: pressed while another one runs, it says so
3 a case: "Assign to me" and "Reopen case" are sent once, however often they are pressed
4 the analyst: charts that did not load are said, on a decided report too, with a way to try again
5 management: a choice that nothing is left of can be reset
Each part runs once more with the old code in the place of the cure (planted), and the fault is found.
Run from the platform's folder: .venv/bin/python -B tests/check_report_page_steps.py   (exit 77 without node)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


if not H.NODE:
    print("SKIPPED: no node to run the pages' code with")
    sys.exit(77)

HEAD = r"""
window.LGLoader = { busy() {}, ready() {}, errorText: () => "PLAIN WORDS.", later: (p) => { Promise.resolve(p).catch(keep); } };
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const btn = (cls, text, go, key) => { const b = el("button", cls, text); b.disabled = !go; b.dataset.k = key; b.addEventListener("click", () => { if (!b.disabled) go(); }); return b; };
const keyed = (box, k) => box.all().find((x) => x.dataset.k === k);
const fmt = (n) => String(n), when = String, count = (n, one) => `${n} ${one}`;
const pause = () => new Promise((r) => setTimeout(r, 5));
const out = {};
(async () => {
"""
FOOT = r"""
  await pause(); out.errs = ERRS; console.log(JSON.stringify(out));
})().catch((e) => console.log(JSON.stringify({ fatal: String(e && e.stack) })));
"""


def play(what, js):
    o, raw = H.run(HEAD + js + FOOT)
    ok(f"{what}: the page's own code runs, and no error is left", bool(o) and "fatal" not in o and not o["errs"], o or raw[-400:])
    return o or {}


def old(src, new, was):
    """The page's code with the old lines back in the place of the cure."""
    if src.count(new) != 1:
        ok("the lines of the cure are in the page, once", False, new[:120])
    return src.replace(new, was)


def advisor():
    print("1. the advisor's words")
    page = H.page_src("visitor-report-advisor.js")
    parts = {n: H.extract(page, [n]) for n in ("wordsOf", "typed", "bodyOf", "fresh", "settle", "save", "copy")}
    before = r"""
  async function save(p, done) {
    const was = TYPED.get(p.id); TYPED.delete(p.id);
    const d = await R.change("save", bodyOf(was ? { ...p, words: was } : p), { done });
    if (!d && was) { TYPED.set(p.id, was); R.redraw(); }
    return !!d;
  }
"""
    play_it = r"""
  const words = (title) => ({ title, text: "text", actions: "actions", insights: true, look: "designed", brand: "none", reports: ["A report"] });
  const S = { view: { parts: [{ id: "a", rev: 1, words: words("old") }, { id: "b", rev: 1, words: words("old b"), state: "advisor", ref: "R-B" }] } };
  const TYPED = new Map(), main = el("main"), mine = () => S.view.parts, sent = [], said = [];
  let end = null;      // the server's answer to the step that runs: null, it failed
  const R = { redraw() {}, say: (t) => said.push(t), change: (step, body, { got } = {}) => { sent.push(body); return new Promise((done) => { end = (d) => { if (d) { S.view = d.report; got?.(d); } done(d); }; }); } };
  window.LGConfirmList = { ask: async () => true };
""" + "%s" + r"""
  const three = (p) => { const w = wordsOf(p); return [w.title, w.text, w.actions]; }, now = (id) => fresh({ id }), a = now("a");
  const saved = (body) => ({ report: { parts: S.view.parts.map((p) => (p.id === "a" ? { ...p, rev: p.rev + 1, words: { ...p.words, title: body.title, text: body.text, actions: body.actions } } : p)) } });
  typed(a, { title: "new" });
  let run = save(a); out.asks = TYPED.has("a");
  typed(a, { text: "typed meanwhile" }); end(null); await run;
  out.failed = [...three(a), TYPED.has("a")];
  run = save(now("a")); typed(now("a"), { actions: "and later" }); end(saved(sent.at(-1))); await run;
  out.saved = [...three(now("a")), now("a").words.actions, TYPED.has("a")];
  run = save(now("a")); out.second = [sent.at(-1).title, sent.at(-1).text, sent.at(-1).actions]; end(saved(sent.at(-1))); await run;
  out.done = TYPED.has("a");
  if (typeof settle === "function") {
    typed(now("b"), { title: "own", look: "plain" });
    run = copy(now("a")); await pause(); typed(now("b"), { text: "typed meanwhile" });
    const copied = { ...now("b").words, title: "new" };
    end({ copied: ["R-B"], refused: [], report: { parts: [now("a"), { ...now("b"), words: copied }] } }); await run;
    out.copied = [...three(now("b")), wordsOf(now("b")).look, TYPED.has("b")];
    run = copy(now("a")); await pause(); end({ copied: [], refused: [{ ref: "R-B", why: "made up" }], report: S.view }); await run;
    out.refused = [wordsOf(now("b")).text, wordsOf(now("b")).look];
  }
"""
    o = play("the advisor's words", play_it.replace("%s", "".join(parts.values())))
    ok("while a save runs the page still holds what is not saved: it asks before it is left", o.get("asks") is True, o)
    ok("a save that failed takes nothing: the words before it and the ones typed meanwhile", o.get("failed") == ["new", "typed meanwhile", "actions", True], o.get("failed"))
    ok("typed while a save ran: it stays, on top of the saved words, and is not saved yet", o.get("saved") == ["new", "typed meanwhile", "and later", "actions", True], o.get("saved"))
    ok("...the next save writes no old word", o.get("second") == ["new", "typed meanwhile", "and later"] and o.get("done") is False, o)
    ok("words copied to another report: only its three texts are replaced; what was typed meanwhile and its look stay", o.get("copied") == ["new", "typed meanwhile", "actions", "plain", True], o.get("copied"))
    ok("...one that keeps its words keeps what is typed for it", o.get("refused") == ["typed meanwhile", "plain"], o.get("refused"))
    o = play("planted, the old save", play_it.replace("%s", "".join({**parts, "save": before, "settle": "", "copy": ""}.values())))
    ok("planted: with the old save the page forgets the words while it runs, and the next save writes an old one", o.get("asks") is False and o.get("failed", [""] * 2)[1] != "typed meanwhile" and o.get("second", ["new"])[0] == "old", o)


def step_runs():
    print("2. a step while another one runs")
    change = H.extract(H.page_src("visitor-report-kit.js"), ["change"])
    said = 'say("The last step is still running. Try again when it is done.", true); '
    play_it = r"""
  const S = { view: null, busy: false }, told = [], asked = [], say = (t, bad) => told.push([t, !!bad]), redraw = () => {};
  let end = null; const ask = (step) => { asked.push(step); return new Promise((done, no) => { end = { done, no }; }); };
""" + "%s" + r"""
  const first = change("save", {}, { done: "Saved." }); out.second = await change("make", {}); out.told = told.splice(0);
  end.done({ report: { n: 1 } }); out.first = (await first).report.n; out.then = told.splice(0);
  const third = change("make", {}, { got: () => { out.got = S.view.n; } }); end.done({ report: { n: 2 } }); await third; out.asked = asked;
"""
    o = play("two steps at once", play_it.replace("%s", change))
    ok("the second is not sent, and the page says why", o.get("second", 1) is None and o.get("told") == [["The last step is still running. Try again when it is done.", True]], o)
    ok("the first ends as ever, and after it the next one goes", o.get("first") == 1 and o.get("then") == [["Saved.", False]] and o.get("asked") == ["save", "make"] and o.get("got") == 2, o)
    o = play("planted, no words", play_it.replace("%s", old(change, said, "")))
    ok("planted: without the words the press is silent", o.get("told") == [], o)


def cases():
    print("3. a case")
    page = H.page_src("activity-cases.js")
    ok("both buttons are made so", page.count('step("Assign to me", ') == 1 and page.count('step("Reopen case", ') == 1 and "() => change(" not in page)
    play_it = r"""
  const asked = [], said = []; let end = null;
  const K = { ask: (_u, body) => { asked.push(body.do); return new Promise((done, no) => { end = { done, no }; }); }, say: (t) => said.push(t) };
  window.LGActivity = { refresh: async () => {} };
""" + "%s" + r"""
  const b = step("Assign to me", { do: "take" }, "Done.", "case take"); b.focus = (how) => { out.focus = how; };
  b.click(); out.busy = [!!b.disabled, b.getAttribute("aria-busy")]; b.click(); out.once = asked.length;
  document.activeElement = document.body; end.no(new Error("made up")); await pause();
  out.failed = [!!b.disabled, b.getAttribute("aria-busy"), said.at(-1)];
  b.click(); end.done({}); await pause(); out.done = [asked.length, said.at(-1)];
"""
    change = H.extract(page, ["change"])
    o = play("a case taken", play_it.replace("%s", change + H.extract(page, ["step"])))
    ok("pressed twice: sent once, the button is busy until the answer", o.get("once") == 1 and o.get("busy") == [True, "true"], o)
    ok("a failure is said, the button can be pressed again and has the keyboard, without moving the page", o.get("failed") == [False, None, "PLAIN WORDS."] and o.get("focus") == {"preventScroll": True}, o)
    ok("...and then it is done", o.get("done") == [2, "Done."], o)
    o = play("planted, the old button", play_it.replace("%s", change + '  const step = (name, body, done, key) => btn("pill-btn", name, () => change(body, done), key);\n'))
    ok("planted: the old button sends it twice", o.get("once") == 2, o)


def analyst():
    print("4. charts that did not load")
    page = H.page_src("visitor-report-analyst.js")
    cure = '    if (V.wrong) c.append(el("p", "fd-empty", V.wrong), btn("pill-btn", "Try again", () => window.LGLoader.later(load()), "again"));\n'
    attack = H.extract(page, ["attack"])
    play_it = r"""
  const V = { data: null, wrong: "PLAIN WORDS.", at: {} }, card = (title) => el("section", null, title), load = async () => { out.again = true; };
  const S = { view: { comment: "", pattern: null, countries: [], lists: { day: "" }, figures: { hosts: 1, events: 1, first: 1, last: 2, located: [] }, parts: [], can: [] } };      // decided: nothing to confirm
  const R = { facts: () => el("dl"), lines: () => el("div"), regionCard: () => el("div", null, "THE MAP"), redraw() {} };
""" + "%s" + r"""
  const c = attack(); out.words = lines(c); keyed(c, "again")?.click(); await pause();
  V.wrong = ""; V.data = { figures: { regions: [] } }; out.good = lines(attack());
"""
    o = play("a decided report", play_it.replace("%s", attack))
    ok("the page says so, with a way to try again", "PLAIN WORDS." in o.get("words", []) and o.get("again") is True, o)
    ok("...once on the page, and not when they are there", page.count("V.wrong)") == 2 and "THE MAP" in o.get("good", []) and "PLAIN WORDS." not in o["good"], (page.count("V.wrong)"), o))
    o = play("planted, the old card", play_it.replace("%s", old(attack, cure, "")))
    ok("planted: without the line a decided report says nothing", "PLAIN WORDS." not in o.get("words", ["PLAIN WORDS."]), o)


def management():
    print("5. a choice that nothing is left of")
    page = H.page_src("visitor-report-manager.js")
    cure = "    if (V.wrong && Object.keys(V.focus).length) out.push(filters());      // the way out of a choice that nothing is left of\n"
    code = H.extract(page, ["partOf", "load", "focus", "onRegion", "select", "filters", "drawViews"])
    play_it = r"""
  const figures = { filters: { regions: [], networks: [{ asn: "64497", org: "Example Hosting", hosts: 2 }], hosts: ["Host 1"] } };
  const V = { part: "", side: "activity", focus: { net: "64497" }, data: figures, wrong: "", at: {}, host: {}, asked: 0 }, S = { view: { parts: [] } }, views = el("section"), asked = [];
  const R = { nameOf: String, dropdown() {}, keep: (draw) => draw(), ask: async (_step, b) => { asked.push(b.focus); if (Object.keys(b.focus).length) throw new Error("made up"); return figures; } };
  const [tabs, head, kpis, hosts] = ["tabs", "head", "figures", "hosts"].map((x) => () => el("div", null, x)), activity = () => [], exposure = activity;
""" + "%s" + r"""
  await load(); out.words = lines(views); keyed(views, "again").click(); await pause(); out.again = asked.at(-1);
  const reset = keyed(views, "focused none"); reset?.click(); await pause(); out.reset = [!!reset, asked.at(-1), lines(views).includes("PLAIN WORDS.")];
"""
    o = play("figures that cannot be read", play_it.replace("%s", code))
    ok("the words, what is chosen and the way to take it off", all(w in o.get("words", []) for w in ("PLAIN WORDS.", "Reset all", "Network: Example Hosting")), o)
    ok("\"Try again\" asks the same again, \"Reset all\" everything, and the figures are back", o.get("again") == {"net": "64497"} and o.get("reset") == [True, {}, False], o)
    o = play("planted, the old view", play_it.replace("%s", old(code, cure, "")))
    ok("planted: without the line there is no way to reset", o.get("reset", [True])[0] is False, o)


for part in (advisor, step_runs, cases, analyst, management):
    part()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
