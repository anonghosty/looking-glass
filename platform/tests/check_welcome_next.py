#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Right after signing in (/welcome, static/js/welcome.js; the held copy $LG_HELD_DIR/welcome.js.new when there is one):
node runs the page on a stand-in browser. It opens the page the sign-in was for, and only a path on this site: a page
of //host, a full URL, javascript:, a backslash or a space in it opens the Overview instead. With motion it dives in
(the loading screen opens the page after the intro); with "reduce motion" (or no loading screen) it goes straight
there, without the dive. The arriving mark of an earlier page is cleared first.
Where an ended session was (this tab's note, loader.js) opens again for the same person alone, once, and only as the server answers.
Run: .venv/bin/python tests/check_welcome_next.py"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


if not H.NODE:
    print("SKIPPED: no node to run the page with"); sys.exit(77)

SRC = H.page_src("welcome.js")
JS = r"""
const C = JSON.parse(process.argv[1]); const R = { replaced: [], went: [], busy: [], timers: [], removed: [] };
R.marks = []; globalThis.sessionStorage = { getItem: (k) => (k === "lg.place" ? C.note : null), removeItem: (k) => R.removed.push(k), setItem: (k, v) => R.marks.push([k, v]) };
window.matchMedia = (q) => ({ matches: C.reduce && /prefers-reduced-motion: reduce/.test(q), addEventListener() {} });
globalThis.requestAnimationFrame = (f) => f();
globalThis.setTimeout = (f, ms) => { R.timers.push(ms); f(); return 0; };
location.replace = (u) => { if (C.broken) { C.broken = false; throw new Error("the page cannot be opened"); } R.replaced.push(u); };
if (C.loader) window.LGLoader = { busy: (t) => R.busy.push(t), go: (u, t) => R.went.push([u, t]), ready() {} }; else delete window.LGLoader;
if (C.next !== null) document.body.dataset.place = C.next;
document.body.dataset.user = "p-me"; document.querySelector = () => ({ content: "made-up-token" });
R.sent = []; const asked = async (u, o) => { R.sent.push([u, o.method, o.headers["X-CSRF-Token"], JSON.parse(o.body).place]);
  if (C.answer === null) throw new Error("no answer"); return { ok: C.answer !== "refused", json: async () => ({ place: C.answer }) }; };
document.readyState = "complete";
((fetch) => {      // the harness has a fetch of its own, which the page would take
""" + SRC + r"""
})(asked);
(async () => {
  for (let i = 0; i < 50; i++) await null;                       // what the page waits for
  R.diving = document.body.classList.contains("diving");
  console.log(JSON.stringify(R));
})();
"""


def run(next_, reduce=False, loader=True, note=None, answer=None, broken=False):
    out, raw = H.run(JS, {"next": next_, "reduce": reduce, "loader": loader, "note": note, "answer": answer, "broken": broken})
    return out or {"error": raw[-300:]}


print("Only a path on this site")
SAFE = ["/findings?state=open#f12", "/overview", "/combinations/LG-C-0000ABCD", "/%2F%2Fevil.example"]
UNSAFE = ["//evil.example/x", "https://evil.example/", "javascript:alert(1)", "JavaScript:alert(1)", "/\\evil.example", "\\\\evil.example",
          "/ok path", "/\t/evil.example", "/\n/evil.example", " /overview", "evil.example", "", "data:text/html,x", "///evil.example", "/\x01x", "/a\x7fb"]
for n in SAFE:
    r = run(n)
    ok(f"{n!r}: opened after the intro", r.get("went") == [[n, "Opening Looking Glass"]] and r.get("replaced") == [], str(r))
for n in UNSAFE:
    r = run(n)
    # the Overview is "/" and fades in from the dive, no loading screen (2026-12-02)
    ok(f"{n!r}: the Overview instead", r.get("replaced") == ["/"] and r.get("went") == [] and r.get("marks") == [["lg.arrive", "fade"]], str(r))
r = run(None)
ok("no next at all: the Overview (\"/\", faded in)", r.get("replaced") == ["/"] and r.get("went") == [], str(r))

print("Where this person's ended session was")
HERE_ = "/findings?x=1#f7"
MINE = json.dumps(["p-me", HERE_])
r = run("", note=MINE, answer=HERE_)
ok("the same person: asked with the form token, in the body, and opened with its \"#\" part; the note is taken",
   r.get("sent") == [["/welcome", "POST", "made-up-token", HERE_]] and r.get("went") == [[HERE_, "Opening Looking Glass"]] and "lg.place" in r.get("removed", []), str(r))
for what, note, answer in (("the server says no such page", MINE, "/"), ("a hostile answer", MINE, "//evil.example/x"), ("refused", MINE, "refused"), ("no answer", MINE, None)):
    r = run("", note=note, answer=answer)
    ok(f"{what}: the Overview", len(r.get("sent", [])) == 1 and r.get("replaced") == ["/"] and r.get("went") == [], str(r))
for what, note in (("another person", json.dumps(["p-other", HERE_])), ("nobody named", json.dumps(["", HERE_])), ("//host", json.dumps(["p-me", "//evil.example/x"])),
                   ("/\\host", json.dumps(["p-me", "/\\evil.example"])), ("a full address", json.dumps(["p-me", "https://evil.example/"])), ("no list", '"p-me"'),
                   ("damaged", "{"), ("no text", json.dumps(["p-me", 7]))):
    r = run("", note=note, answer=HERE_)
    ok(f"a note of {what}: not sent, the Overview", r.get("sent") == [] and r.get("replaced") == ["/"] and r.get("went") == [], str(r))
r = run("/unusual", note=MINE, answer=HERE_)
ok("a page asked for before the sign-in comes first; the note is taken all the same", r.get("sent") == [] and r.get("went") == [["/unusual", "Opening Looking Glass"]]
   and "lg.place" in r.get("removed", []), str(r))

print("The intro, and without motion")
r = run("/findings")
ok("with motion: it dives in, the logo on the black, then the page opens (about 2 s and 3.3 s)",
   r.get("diving") is True and r.get("busy") == ["Opening Looking Glass"] and 2000 <= min(t for t in r.get("timers", [0]) if t > 1000) < 3300
   and max(r.get("timers") or [0]) <= 4000, str(r))
ok("...an earlier page's arriving mark is cleared first", r.get("removed") == ["lg.arrive", "lg.place"], str(r.get("removed")))
r = run("/findings", reduce=True)
ok("reduce motion: straight there, no dive, no wait", r.get("replaced") == ["/findings"] and r.get("went") == [] and not r.get("diving")
   and r.get("timers") == [], str(r))
r = run("//evil.example", reduce=True)
ok("...and still only a path on this site", r.get("replaced") == ["/"], str(r))
r = run("/findings", loader=False)
ok("no loading screen on the page: straight there", r.get("replaced") == ["/findings"] and not r.get("diving"), str(r))

r = run("/findings", reduce=True, broken=True)
ok("the start itself fails: the Overview, the page does not stand still", r.get("replaced") == ["/"], str(r))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
