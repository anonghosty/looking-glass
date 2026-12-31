/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the Back button at the top of every signed-in page (templates/_page_back.html), and what a page needs to
   come back as it was left.
   - Where it goes is read from the browser's own history of this tab (the Navigation API: pages of this site only) and from
     nothing else: no part of the address, no referrer. The nearest earlier page that is one of ours by its address (ours:
     never a sign-in page, a file or the API), was really shown to this account with the rights it has now, and is not the
     page in view. None, or a browser without that API: no button.
   - The browser goes there itself, by GET, so nothing is sent twice and the server is asked again. A page the browser kept
     whole for Back or Forward is loaded anew by loader.js, every time: it is refused now if it would be on a fresh visit.
   - Kept in this tab only (sessionStorage, "lg.back"; gone at log-out, loader.js): per page of the history, under the
     browser's random key for it, the scroll position and what the page hands over with LGBack.keep: a tab, a period, a
     chosen filter. Never a search text, an address or name of a host, a network's name, or a person's name.
   - The leaving logo's mark, "lg.arrive" (also this tab's sessionStorage; set by LGLoader.back and go, loader.js): the
     line the next page shows while it opens, fixed words such as "Opening settings", or "fade" right after signing in. The
     next page's arrive-fade.js reads it and loader.js takes it away; gone at log-out, at an ended session and on the
     sign-in page too.
   Runs before the content is drawn, so the button takes its place without moving anything. */
(() => {
  "use strict";
  const STORE = "lg.back", MOST = 40;
  const PAGES = new Set(["/", "/overview", "/network-communications", "/publicly-accessible-services", "/intelligence", "/unusual", "/combinations", "/findings", "/definitions",
    "/management", "/settings", "/security", "/admin", "/audit", "/activity", "/incident", "/account", "/advisory"]);
  const ours = (path) => PAGES.has(path) || /^\/(?:advisory|review|intel)\/[\w-]+$/.test(path);
  const box = document.getElementById("pageBack");
  if (!box) return;
  box.closest("header")?.after(box);
  const nav = window.navigation, who = box.dataset.who;
  if (!who || !nav?.currentEntry || window.top !== window) return;      // inside the review page: that page has the button

  const read = () => { try { return JSON.parse(sessionStorage.getItem(STORE)) || {}; } catch { return {}; } };
  const key = () => nav.currentEntry?.key;
  function note(what) {
    const all = read(), k = key(), was = all[k]?.who === who ? all[k] : {};
    delete all[k];
    const kept = Object.entries(all).slice(1 - MOST);
    try { sessionStorage.setItem(STORE, JSON.stringify(Object.fromEntries([...kept, [k, { ...was, ...what, who }]]))); } catch { /* private mode, or full */ }
  }
  function before() {
    const all = read(), here = location.pathname + location.search, list = nav.entries();
    for (const e of list.slice(0, Math.max(0, nav.currentEntry.index)).reverse()) {
      if (!e.url || all[e.key]?.who !== who) continue;
      const u = new URL(e.url);
      if (u.origin === location.origin && ours(u.pathname) && u.pathname + u.search !== here) return { key: e.key, path: u.pathname };
    }
    return null;
  }

  const mine = read()[key()], how = performance.getEntriesByType("navigation")[0]?.type;
  const back = mine?.who === who && (how === "back_forward" || mine.again === true) ? mine : {};
  note({ again: false });
  // a tab that stands in the address (#...) is a page of the history of its own; the one it comes from is noted, or the person was signed out meanwhile
  nav.addEventListener("currententrychange", (e) => { if (read()[e.from.key]) note({}); });
  box.hidden = !before();
  box.querySelector("button").addEventListener("click", () => {
    const to = before();
    if (!to) { box.hidden = true; return; }
    const step = () => nav.traverseTo(to.key);
    if (window.LGLoader) window.LGLoader.back(step, to.path); else step();
  });

  const parts = new Map(), left = { ...back.parts };
  window.LGBack = {
    /** What the page shows that its address does not say. get(): the value now, small and without personal data. write(v)
        is called at once when the person comes back to this page. v can be anything, null too: a page takes only what it
        knows (a tab: known below), else it stays at its normal start. */
    keep(name, get, write) {
      parts.set(name, get);
      if (!Object.hasOwn(left, name)) return;
      const v = left[name];
      delete left[name];                       // once: a part drawn again later keeps what the person chose since
      write(v);
    },
    /** whether v is one of the page's own tabs or choices: a control here has it as its data-<what> */
    known: (what, v) => [...document.querySelectorAll(`[data-${what}]`)].some((n) => n.getAttribute(`data-${what}`) === v),
    /** loader.js, before it loads a kept page anew: that load is a way back too. After a log-out nothing is noted */
    again() { if (read()[key()]) note({ again: true }); },
  };
  addEventListener("pagehide", () => {
    if (!read()[key()]) return;                // logged out or signed out meanwhile (loader.js): nothing is written again
    note({ y: Math.round(scrollY), parts: Object.fromEntries([...parts].map(([name, get]) => [name, get()])) });
  });

  // the same spot: the cards come in one after the other, so it is set again until the page is long enough and has stood
  // still for a moment. The person's own scroll, touch or key ends it
  if (!(back.y > 0)) return;
  const until = Date.now() + 10000, root = document.documentElement;
  let tall = 0, still = 0, timer = 0;
  const stop = () => clearInterval(timer);
  timer = setInterval(() => {
    const far = root.scrollHeight - innerHeight;
    still = root.scrollHeight === tall && far >= back.y ? still + 1 : 0;
    tall = root.scrollHeight;
    if (Math.abs(scrollY - Math.min(back.y, far)) > 1) scrollTo({ top: back.y, behavior: "instant" });
    if (still >= 8 || Date.now() > until) stop();
  }, 100);
  for (const what of ["wheel", "touchstart", "pointerdown", "keydown"]) addEventListener(what, stop, { once: true, passive: true });
})();
