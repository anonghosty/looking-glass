# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The bell's two links and the quarantine's keep time on Settings → Workers (Ponytail review, 2026-11-29).

  S1 pipeline-settings.js: "Sender check, last 7 days" says the files are purged after the keep time the server sends
     (keep_days, the pipeline's own reading of QUARANTINE_KEEP_DAYS; missing or not a positive whole number: 10),
     "1 day" / "N days"; never a fixed 10, never the page's own field.
  S2 signup-conflicts-admin.js, its own Admin tab since 2026-12-08 (n9c): the tab's badge counts the last 7 days
     (hidden at none), nothing scrolls, a 403 hides the list, its tab and the badge, and the quiet 30-second refresh
     that gets no answer keeps what is shown.
  S3 reports-not-loaded.js: /settings#not-loaded scrolls only once the pipeline's settings, the sender check's week
     and the held-back reports above are drawn.
  S4 signup-conflicts-admin.js: only a 403 hides the section; any other failure (a restart) says why in place of the
     loading line; rows that are not a list draw "None".

The page scripts run under Node on the stand-in DOM (tests/page_harness.py), the held copies ($LG_HELD_DIR) when
there are. A maintainer's check (Node); exit 0 all passed, 1 a failure.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, *info):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label, flush=True)
    if not cond:
        fails.append(label)
        for x in info:
            print("       " + str(x)[:1500], flush=True)


# the stand-in's getElementById makes any id on demand; these checks need ids that are really gone once removed, a
# MutationObserver that the check fires itself, and window listeners it can fire (the person scrolling)
SETUP = r"""
const HAVE = new Set();
const mk = (id, tag) => { const n = new N(tag || "div"); n.id = id; IDS[id] = n; HAVE.add(id); return n; };
document.getElementById = (id) => (HAVE.has(id) ? IDS[id] : null);
const origRemove = N.prototype.remove;
N.prototype.remove = function () { if (this.id) HAVE.delete(this.id); origRemove.call(this); };
const OBS = [];
globalThis.MutationObserver = class { constructor(f) { this.f = f; this.on = false; OBS.push(this); } observe() { this.on = true; } disconnect() { this.on = false; } };
const mutate = () => { for (const o of OBS) if (o.on) o.f([]); };
const WIN = {};
window.addEventListener = (e, f) => { (WIN[e] = WIN[e] || []).push(f); };
window.removeEventListener = (e, f) => { WIN[e] = (WIN[e] || []).filter((x) => x !== f); };
const userScrolls = () => { for (const f of [...(WIN.wheel || [])]) f({}); };
const tick = () => new Promise((res) => setTimeout(res, 20));
const SRC = JSON.parse(process.argv[1]).src;
"""


def run(body, src):
    if not H.NODE:
        H.no_node(ok, "node is there to run the page scripts")
        return None, ""
    out, raw = H.run(SETUP + body + "\nmain().then((x) => { console.log(JSON.stringify(x)); process.exit(0); }, (e) => { console.log(JSON.stringify({ crash: String(e && e.stack || e) })); process.exit(0); });", {"src": src})
    return out, raw


# ---------------------------------------------------------------- S2 + S4: signup-conflicts-admin.js
SC = H.page_src("signup-conflicts-admin.js")
SC_DOM = r"""
const box = mk("signup-conflicts"); box.hidden = true; let top = 600, scrolls = 0;
box.getBoundingClientRect = () => ({ top, left: 0, width: 100, height: 100 });
box.scrollIntoView = () => { scrolls++; top = 0; };
const pane = mk("pane-users"); pane.append(box);
const ld = mk("adLoading"); pane.prepend(ld);
const scl = mk("scLoading"); box.append(scl);
const wrap = mk("scWrap"); wrap.hidden = true; const tbl = mk("scTable"); tbl.append(new N("tbody")); wrap.append(tbl); box.append(wrap);
location.hash = "#signup-conflicts";
"""


def sc_answer(js_answer):
    # the answer both ways: LGLoader.ask (the new code) and a bare fetch (the old one; each main evals the page with
    # a local `fetch` bound to window.fetch, since the stand-in's own top-level `const fetch` would win otherwise)
    return ("const ANSWER = " + js_answer + ";\n"
            "window.LGLoader.ask = async () => { const a = await ANSWER(); return { r: { ok: a.status < 400, status: a.status }, j: a.body, tries: 0 }; };\n"
            "window.fetch = async () => { const a = await ANSWER(); return { ok: a.status < 400, status: a.status, statusText: 'x', json: async () => a.body }; };\n")


print("S2 Admin → Sign-up conflicts, its own tab (n9c): the badge counts the last 7 days, no scrolling")
out, raw = run(SC_DOM + sc_answer("async () => ({ status: 200, body: { days: 7, rows: [{ at: 1764400000, full_name: 'A B', email: 'a@b.c', username: 'ab', why: 'name in use' }, { at: 1764400100, full_name: 'C D', email: 'c@d.e', username: 'cd', why: 'e-mail in use' }] } })") + r"""
const BADGE = mk("scBadge", "span"); BADGE.hidden = true;
async function main() {
  { const fetch = window.fetch; eval(SRC); }; await tick(); await tick();
  ld.remove(); mutate(); top = 400; mutate();
  return { scrolls, shown: !box.hidden, rows: tbl.querySelector("tbody").children.length, badge: BADGE.textContent,
           badgeShown: !BADGE.hidden, api: typeof (window.LGSignupConflicts || {}).load };
}""", SC)
ok("the list shows its two rows", out is not None and out.get("shown") is True and out.get("rows") == 2, out, raw[-800:])
ok("…the tab's badge says 2", out is not None and out.get("badge") == "2" and out.get("badgeShown") is True, out)
ok("…never scrolls (the list is on its own tab now)", out is not None and out.get("scrolls") == 0, out)
ok("…window.LGSignupConflicts.load is there for admin.js", out is not None and out.get("api") == "function", out)

out, raw = run(SC_DOM + sc_answer("async () => ({ status: 200, body: { days: 7, rows: [] } })") + r"""
const BADGE = mk("scBadge", "span"); BADGE.textContent = "3"; BADGE.hidden = false;
async function main() { { const fetch = window.fetch; eval(SRC); }; await tick(); await tick(); return { badge: BADGE.textContent, badgeShown: !BADGE.hidden }; }""", SC)
ok("none in the last 7 days: the badge is hidden and empty", out is not None and out.get("badgeShown") is False and out.get("badge") == "", out, raw[-800:])

out, raw = run(SC_DOM + sc_answer("async () => ({ status: 403, body: { error: 'forbidden' } })") + r"""
const BADGE = mk("scBadge", "span"); BADGE.textContent = "3"; BADGE.hidden = false;
const TAB = new N("button"); TAB.hidden = false;
const qs0 = document.querySelector; document.querySelector = (s) => (s === '.adm-tabs [data-tab="signup-conflicts"]' ? TAB : qs0.call(document, s));
async function main() { { const fetch = window.fetch; eval(SRC); }; await tick(); await tick(); return { hidden: box.hidden, tab: TAB.hidden, badgeShown: !BADGE.hidden }; }""", SC)
ok("a 403: the list, its tab and the badge are hidden", out is not None and out.get("hidden") is True and out.get("tab") is True
   and out.get("badgeShown") is False, out, raw[-800:])

out, raw = run(SC_DOM + sc_answer("async () => { if (globalThis.FAIL) throw new TypeError('Failed to fetch'); return { status: 200, body: { days: 7, rows: [{ at: 1764400000, full_name: 'A B', why: 'name in use' }] } }; }") + r"""
window.LGLoader.errorText = () => "Looking Glass could not be reached (it may be restarting).";
async function main() {
  { const fetch = window.fetch; eval(SRC); }; await tick(); await tick();
  globalThis.FAIL = true; await window.LGSignupConflicts.load(true); await tick();
  return { rows: tbl.querySelector("tbody").children.length, text: lines(box) };
}""", SC)
ok("the 30-second refresh (quiet) that gets no answer keeps the list shown and says nothing",
   out is not None and out.get("rows") == 1 and not any("could not be reached" in x for x in out.get("text", [])), out, raw[-800:])

print("S4 a failure: hidden only on 403, else said in place of the loading line")
out, raw = run(SC_DOM + sc_answer("async () => { throw new TypeError('Failed to fetch'); }") + r"""
window.LGLoader.errorText = () => "Looking Glass could not be reached (it may be restarting).";
async function main() {
  { const fetch = window.fetch; eval(SRC); }; await tick(); await tick();
  return { hidden: box.hidden, text: lines(box), loading: HAVE.has("scLoading") };
}""", SC)
ok("no answer (a restart): the section stays, with the error text, the loading line gone",
   out is not None and out.get("hidden") is False and any("could not be reached" in x for x in out.get("text", []))
   and out.get("loading") is False, out, raw[-800:])
out, raw = run(SC_DOM + sc_answer("async () => ({ status: 500, body: { error: 'The list could not be read.' } })") + r"""
window.LGLoader.errorText = (e) => e.message;
async function main() { { const fetch = window.fetch; eval(SRC); }; await tick(); await tick(); return { hidden: box.hidden, text: lines(box) }; }""", SC)
ok("a 500 with the server's words: the section stays and says them",
   out is not None and out.get("hidden") is False and "The list could not be read." in out.get("text", []), out, raw[-800:])
out, raw = run(SC_DOM + sc_answer("async () => ({ status: 403, body: { error: 'forbidden' } })") + r"""
async function main() { { const fetch = window.fetch; eval(SRC); }; await tick(); await tick(); return { hidden: box.hidden }; }""", SC)
ok("a 403: the section is hidden", out is not None and out.get("hidden") is True, out, raw[-800:])
out, raw = run(SC_DOM + sc_answer("async () => ({ status: 200, body: { days: 7 } })") + r"""
async function main() { { const fetch = window.fetch; eval(SRC); }; await tick(); await tick(); return { text: lines(tbl), crash: ERRS }; }""", SC)
ok("rows missing from the answer: 'None in the last 7 days.', no error",
   out is not None and "None in the last 7 days." in out.get("text", []) and not out.get("crash"), out, raw[-800:])

# ---------------------------------------------------------------- S3: reports-not-loaded.js
print("S3 /settings#not-loaded: scrolled once the cards above are drawn")
NL = H.page_src("reports-not-loaded.js")
out, raw = run(r"""
const pane = mk("tabWorkers"); const wk = mk("wkBody"); const l0 = new N("div"); l0.className = "st-loading"; wk.append(l0);
const week = mk("wkWeek"), held = mk("wkHeld"); const box = mk("not-loaded"); const nl = mk("nlBody");
pane.append(wk, week, held, box); box.append(nl);
let top = 900, scrolls = 0; box.getBoundingClientRect = () => ({ top, left: 0, width: 100, height: 100 });
box.scrollIntoView = () => { scrolls++; top = 0; };
location.hash = "#not-loaded";
window.LGLoader.ask = async () => ({ r: { ok: true, status: 200 }, j: { found: true, total: 0 }, tries: 0 });
async function main() {
  { const fetch = window.fetch; eval(SRC); }; await tick(); await tick();
  const early = scrolls;                                    // its own list is in, everything above still loading
  const lock = new N("div"); lock.className = "wk-lock"; wk.replaceChildren(lock);
  const w = new N("p"); w.className = "lg-loading"; week.replaceChildren(new N("h3"), w); held.replaceChildren(new N("h3"));
  mutate(); const midway = scrolls;                         // the settings drawn, the week still counting
  week.replaceChildren(new N("h3"), new N("table")); held.replaceChildren(new N("h3"), new N("p")); mutate();
  const drawn = scrolls;
  top = 250; mutate(); const grew = scrolls;
  return { early, midway, drawn, grew, own: lines(nl) };
}""", NL)
ok("no scroll while the settings above are still loading", out is not None and out.get("early") == 0, out, raw[-800:])
ok("…nor while the sender check's week is still counting", out is not None and out.get("midway") == 0, out)
ok("…one scroll once the settings, the week and the held-back reports are drawn", out is not None and out.get("drawn") == 1, out)
ok("…again when what is above grows meanwhile", out is not None and out.get("grew") == 2, out)

# ---------------------------------------------------------------- S1: pipeline-settings.js
# Ponytail 30 Nov: the keep time now comes from the server (/api/pipeline/sender-week keep_days = the pipeline's own
# mail_auth.keep_days, parsed as the pipeline parses it; check_sender_quarantine proves that), not from the page's field
print("S1 Workers → Sender check, last 7 days: the quarantine's keep time as the server sends it")
PS = H.page_src("pipeline-settings.js")
try:
    fns = H.extract(PS, ["$", "el", "fmt", "loadWeek"])
except KeyError as e:
    fns = ""
    ok("the page's loadWeek is there", False, repr(e))
if fns:
    out, raw = run(r"""
let S = null; const say = () => {}; const askPassword = () => {};
let ANSWER = null; const api = async () => ANSWER;
""" + fns + r"""
async function text(v) {
  // the page's own field says 99: the page must show the server's keep_days, never its field
  S = { fields: [{ key: "QUARANTINE_KEEP_DAYS", value: "99" }] };
  ANSWER = { found: true, mode: "check", days: 7, days_passing: 7, ready: false, failed: 0, per_day: [], failures: [],
             not_ours: { count: 2, domains: [{ count: 2, from_domain: "example.org" }] } };
  if (v !== undefined) ANSWER.keep_days = v;
  const c = mk("wkWeek"); await loadWeek();
  return lines(c).find((x) => x.startsWith("Not counted above")) || "";
}
async function main() { return { d7: await text(7), d1: await text(1), bad: await text("abc"), zero: await text(0), none: await text(undefined), big: await text(3650) }; }
""", PS)
    ok("the server says keep_days 7: 'purged after 7 days' (not the page's own field, 99)", out is not None and "purged after 7 days," in out.get("d7", ""), out, raw[-800:])
    ok("…1: 'purged after 1 day'", out is not None and "purged after 1 day," in out.get("d1", ""), out)
    ok("…3650: 'purged after 3650 days'", out is not None and "purged after 3650 days," in out.get("big", ""), out)
    ok("…keep_days missing or not a positive whole number: 10 days",
       out is not None and all("purged after 10 days," in out.get(k, "") for k in ("bad", "zero", "none")), out)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
