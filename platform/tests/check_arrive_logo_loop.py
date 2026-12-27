#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every loading screen's logo keeps moving in a loop until it lifts, also while the page's script is busy (r26b, the
user 2026-12-09: "it works but the logo doesnt continuosly animate its just stuck" ... "in fact all the loading screens
animations"), in a real browser: one rule in app.css (lgl-bob on .lg-logo-wrap, transform only, will-change), so the
compositor runs it while the page's thread is blocked.

Three pages, each opened as a person opens it (from /account with LGLoader.go, no user activation), with its first
answer 20 s late and a planted busy page thread: 250 ms of work at a time from 1.5 s, then one unbroken stretch from
8.0 s to 9.7 s (times are the arriving page's own clock):
- the map (/network-communications, /api/stats late): the r26 cover, held;
- the Executive (/management, /api/mgmt/comms late): the r26 cover, held;
- Unusual activity (/unusual, /api/unusual late): the loading line's logo (#ptList), a card's loader.
The server, account and browser helpers are tests/check_arrive_holds.py's.
Rows per page (NEW = must FAIL with live's files from before r26b, LG_LOGO_SERVE_DIR below; SAME = may pass on both):
 L0 NEW  at ~4.6 s (6.8 s at most) the logo's wrapper runs an endless animation of transform only, marked will-change: transform
 L1 NEW  then: the wrapper's computed transform differs between two reads ~0.6 s apart, the loading screen up at both
         (both reads later, by 6.8 s at most, when the sway began late: 2.6 s after its beginning at the earliest, so a
         logo that sways one round only, 2.4 s, stands still at both. It begins with the page's first picture; the map's
         libraries and their style sheet are stand-ins or refused, as in check_arrive_holds.py)
 L2 NEW  inside the unbroken busy stretch (8.0 to 9.7 s): the browser's own screencast (Page.startScreencast, frames
         from the compositor) sends two or more different pictures: it moves while the page's thread is blocked
 L3 SAME the loading screen still up after the stretch (the rows above mean something)
And: L4 SAME on the map, once the cover has gone nothing runs on its logo; L5 SAME reduced motion: Unusual activity's
loading logo does not move; no script error.
Negatives, a changed app.css served (each must make its row FAIL): the loop made one round -> the map's L1; the loop
taken off the cover (the sway, the records and the ring: the drawn logo still again, as before r26b) -> the map's L2.
A round still going at the first read (it began after 4.2 s) shows nothing about L1: that page is opened again, three times at most.
LG_LOGO_SERVE_DIR=<folder> serves the app.css, loader.js and arrive-fade.js found there instead of this platform's (the
negatives then mean nothing). Needs Playwright with Chromium and the test database, as tests/check_arrive_holds.py
(exit 77 without them). Run: .venv/bin/python tests/check_arrive_logo_loop.py"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, PF)
import check_arrive_holds as H  # noqa: E402
from sees_letters import LETTERS, letters  # noqa: E402

# path, label, late answer, the logo's wrapper, "up" (the loading screen shown)
PAGES = [
    ("/network-communications", "the map", H.STATS, "#lgTransition .lg-logo-wrap", "cover"),
    ("/management", "the Executive", H.MGMT, "#lgTransition .lg-logo-wrap", "cover"),
    ("/unusual", "Unusual activity", ["^/api/unusual(\\?|/|$)"], "#ptList .lg-logo-wrap", "#ptList.st-loading"),
]
BUSY = r"""(() => { if (!['/network-communications', '/management', '/unusual'].includes(location.pathname)) return;
  const spin = (u) => { while (performance.now() < u) { /* busy */ } };
  const chunk = () => { const t = performance.now(); if (t >= 8000) { spin(9700); return; } spin(Math.min(t + 250, 8000)); setTimeout(chunk, 4); };
  setTimeout(chunk, 1500); })();"""
LOOK = """([s, u]) => { const w = document.querySelector(s); const o = document.getElementById('lgTransition');
  const up = u === 'cover' ? (!!o && o.classList.contains('on') && !o.classList.contains('leaving')) : !!document.querySelector(u);
  if (!w) return { now: Math.round(performance.now()), up, wrap: false };
  const cs = getComputedStyle(w); const r = w.getBoundingClientRect();
  const an = (w.getAnimations ? w.getAnimations() : []).map((a) => { const e = a.effect; const t = e && e.getTiming ? e.getTiming() : {};
    const props = new Set(); for (const k of (e && e.getKeyframes ? e.getKeyframes() : [])) for (const p of Object.keys(k)) if (!['offset', 'easing', 'composite', 'computedOffset'].includes(p)) props.add(p);
    return { name: a.animationName || '', state: a.playState, start: a.startTime, iterations: t.iterations === Infinity ? 'Infinity' : t.iterations, props: [...props] }; });
  return { now: Math.round(performance.now()), up, wrap: true, transform: cs.transform, name: cs.animationName, will: cs.willChange,
           shown: cs.display !== 'none' && r.width > 0, an }; }"""
SERVED = ("app.css", "loader.js", "arrive-fade.js")
fails, checks, whys = [], 0, []      # whys: what each failed row measured, said again at the end (a suite keeps the last lines only)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
        whys.append(f"  why: {label[:60]}: {str(info)[:700]}")
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" else ""), flush=True)
    return bool(cond)


def tab(b, tok, ua, files, reduced=False):
    js = {k: v for k, v in files.items() if k.endswith(".js")}
    t = H.new_tab(b, tok, ua, js, H.errors, reduced=reduced)
    t.ctx.add_init_script(BUSY)
    css = files["app.css"]
    t.ctx.route("**/static/css/app.css*", lambda route: route.fulfill(
        status=200, body=css, content_type="text/css; charset=utf-8", headers={"Cache-Control": "no-store"}))
    return t


def page_run(b, tok, ua, origin, files, page, say=True):
    """-> {row: passed}"""
    path, label, late, sel, upq = page
    t = tab(b, tok, ua, files)
    res, frames = {}, []

    def frame(ev):
        frames.append((ev["metadata"]["timestamp"] * 1000, ev["data"]))
        try:
            t.cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]})
        except Exception:                         # noqa: BLE001
            pass
    try:
        H.arrive(t, origin, path, {"delays": H.delays(late, 20000)})
        t.until("([s]) => !!document.querySelector(s)", [sel], timeout=15000)
        # wall ms - page ms: the smallest of three, as an answer that came late only makes it larger
        off = min(time.time() * 1000 - now for now in (t.ev(LOOK, [sel, upq])["now"] for _ in range(3)))

        def wait_to(page_ms):
            d = page_ms + off - time.time() * 1000
            if d > 0:
                t.pg.wait_for_timeout(d)
        # before the reads: one that comes late cannot put its start into the stretch, where the browser answers after it
        t.cdp.on("Page.screencastFrame", frame)
        t.cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 70, "maxWidth": 1400, "maxHeight": 900, "everyNthFrame": 1})
        wait_to(4600)
        a = t.ev(LOOK, [sel, upq])
        begun = [x["start"] if x["start"] is not None else a["now"] for x in a.get("an") or []]
        first = min(max([4600] + [x + 2600 for x in begun]), 6800)
        if first > 4600:
            wait_to(first)
            a = t.ev(LOOK, [sel, upq])
        wait_to(first + 600)
        c = t.ev(LOOK, [sel, upq])
        loop = [x for x in (a.get("an") or []) if x["iterations"] == "Infinity" and x["state"] == "running"
                and x["props"] and set(x["props"]) <= {"transform", "opacity"}]
        res["L0"] = bool(a.get("up") and loop and "transform" in (a.get("will") or ""))
        res["L1"] = bool(a.get("up") and c.get("up") and a.get("transform") != c.get("transform"))
        if any(x["iterations"] != "Infinity" for x in a.get("an") or []):      # one that has ended is not listed
            res["a round still going at"] = a["now"]
        wait_to(10200)
        try:
            t.cdp.send("Page.stopScreencast")
        except Exception:                         # noqa: BLE001
            pass
        inside = [(round(ms - off), d) for ms, d in frames if 8050 < ms - off < 9650]
        distinct = len({d for _, d in inside})
        res["L2"] = distinct >= 2
        e = t.ev(LOOK, [sel, upq])
        st = t.state()
        held = st["off"] is None or st["off"] >= 9600 if upq == "cover" else e.get("up")
        res["L3"] = bool(held)
        if say:
            ok(f"L0. NEW {label}: at ~4.6 s (6.8 s at most) the logo's wrapper runs an endless transform-only animation, will-change: transform", res["L0"],
               {"an": a.get("an"), "will": a.get("will"), "up": a.get("up"), "at": a.get("now")})
            ok(f"L1. NEW {label}: 0.6 s later, the wrapper's transform differs between two reads, the loading screen up at both", res["L1"],
               {"a": [a.get("now"), a.get("transform"), a.get("up")], "c": [c.get("now"), c.get("transform"), c.get("up")]})
            ok(f"L2. NEW {label}: the page's thread blocked 8.0 to 9.7 s: two or more different screencast pictures inside it", res["L2"],
               {"frames inside": len(inside), "distinct": distinct, "at": [x[0] for x in inside][:12], "all frames": len(frames)})
            ok(f"L3. SAME {label}: the loading screen still up after the stretch", res["L3"], {"off": st["off"], "up now": e.get("up"), "now": e.get("now")})
        if path == "/network-communications" and say:
            t.until("() => window.__ah && window.__ah.off != null", timeout=20000)
            t.pg.wait_for_timeout(1200)
            g = t.ev(LOOK, [sel, upq])
            ok("L4. SAME the map: once the cover has gone, nothing runs on its logo",
               not g.get("up") and not any(z["state"] == "running" for z in (g.get("an") or [])), {"up": g.get("up"), "an": g.get("an")})
    finally:
        t.close()
    return res


def driver(origin, ck, ua):
    from playwright.sync_api import sync_playwright
    tok = open(ck, encoding="utf-8").read().strip()
    sd = os.environ.get("LG_LOGO_SERVE_DIR", "")
    files = {}
    for n in SERVED:
        own = os.path.join(PF, "static", "css" if n.endswith(".css") else "js", n)
        p = os.path.join(sd, n) if sd and os.path.isfile(os.path.join(sd, n)) else own
        files[n] = open(p, encoding="utf-8").read()
    print(f"served from {'LG_LOGO_SERVE_DIR' if sd else 'this platform'}: {list(SERVED)}", flush=True)
    with sync_playwright() as p:
        b = p.chromium.launch(args=["--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"])
        blind = letters(b.new_page())
        ok(LETTERS, not blind, blind)
        H.warm(b, origin, tok, ua, H.errors)
        print("\n== the loading screens' logo (r26b)", flush=True)
        for pg in PAGES:
            try:
                page_run(b, tok, ua, origin, files, pg)
            except Exception as e:                # noqa: BLE001
                ok(f"{pg[1]}: ran to its end", False, str(e)[:400])
        t = tab(b, tok, ua, files, reduced=True)
        try:
            H.arrive(t, origin, "/unusual", {"delays": H.delays(PAGES[2][2], 6000)})
            t.until("([s]) => !!document.querySelector(s)", [PAGES[2][3]], timeout=15000)
            t.pg.wait_for_timeout(2000)
            r = t.ev(LOOK, [PAGES[2][3], PAGES[2][4]])
            ok("L5. SAME reduced motion: Unusual activity's loading logo does not move",
               r.get("name") == "none" and not any(z["state"] == "running" for z in (r.get("an") or [])), r)
        except Exception as e:                    # noqa: BLE001
            ok("L5. reduced motion: ran to its end", False, str(e)[:400])
        finally:
            t.close()
        ok("SAME no script error on any page", not H.errors, H.errors[:5])
        print("\n== negatives: a changed app.css must make its row fail", flush=True)
        ok("the negatives' verdict: a run that broke, or a row it never reported, is not a catch", H.negative_verdict_ok())
        css = files["app.css"]
        a1 = "animation: lgl-bob 2.4s ease-in-out var(--logo-phase, 0s) infinite; transform-origin: 50% 50%; will-change: transform; }"
        a2 = ".lg-transition.on .lg-logo-wrap.drawn .lgl-records { animation: lgl-scroll 1.6s linear infinite; }\n"
        a3 = ".lg-transition.on .lg-logo-wrap.drawn .lgl-ring { animation: lgl-ping 1.6s ease-out infinite; }\n"
        negs = [("the loop made one round", "L1", css.replace(a1, a1.replace("infinite", "1"), 1) if a1 in css else None),
                ("the loop taken off the cover (the sway, the records and the ring)", "L2",
                 css.replace(a1, "}", 1).replace(a2, "", 1).replace(a3, "", 1) if all(x in css for x in (a1, a2, a3)) else None)]
        for name, row, src in negs:
            if src is None:
                ok(f"negative: {name}: its anchor is in app.css", False, "anchor not found")
                continue
            try:
                for _ in range(3):
                    r = page_run(b, tok, ua, origin, dict(files, **{"app.css": src}), PAGES[0], say=False)
                    if "a round still going at" not in r:
                        break
            except Exception as e:                # noqa: BLE001 (a run that broke shows nothing about the change: not caught)
                r = {"error": str(e)[:200]}
            ok(f"negative: {name}: the map's {row} fails", H.negative_caught(r, row), r)
        b.close()
    print("\n".join(["", *whys]))
    print(f"\n{checks - len(fails)}/{checks} loading-logo checks passed" + (f"; FAILED: {fails}" if fails else ""), flush=True)
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) > 4 and sys.argv[1] == "--driver":
        sys.exit(driver(sys.argv[2], sys.argv[3], sys.argv[4]))
    H.run_with_server(__file__, 1500, "the loading logo browser check")
