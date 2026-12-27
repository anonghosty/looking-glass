/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Arriving on a page, decided before its first paint. This file is in the <head> of every page that has loader.js
   (tests/check_arrive_cover.py) and reads the one mark the last page left, lg.arrive:

   - "fade", right after signing in (the maintainer, 2026-12-02: "it shouldnt show a loading screen the overview should
     fade in"): the dive into the globe (welcome.js) ends in black; the page is covered in black from its first frame and
     loader.js (LGLoader.arrive) fades the cover away once the page is ready. Without motion: no cover, no fade.
   - any other text ("Opening settings"), left by LGLoader.go on the way out (n21, the user 2026-12-08: "the loading
     animation breaks and loads again when the page is showing ... it has to be smooth enterprise professional"): the
     same logo the last page showed is on screen from this page's first frame, already drawn, at full strength and with
     no fade-in; loader.js only ever fades it OUT (--motion-out), once the page is drawn. Before, the page was painted
     first and the logo faded in over it again. A page that must not be covered (welcome.html) says data-no-cover.
   - no mark (a reload, a typed address, a link from outside; n21e, the user 2026-12-09: "every page, even on
     refresh, the loading screen happens"): the same cover from the first frame, "Loading", with the logo drawing
     itself there; loader.js fades it out once the page is ready and the drawing has ended.

   It also holds the logo itself (LGLogo.svg) and the cover's markup (LGLogo.cover), so loader.js draws the very same
   logo from one place. The mark decides an animation only. External file: the pages' content policy allows no inline
   script. Built with the DOM; the only text put in is the mark, as textContent. */
(() => {
  "use strict";
  let uid = 0;
  // the logo: lens (with records scrolling inside while searching), arc to the hit, pulsing ring, rim and handle
  function svg(size = 28) {
    const id = `lgl${++uid}`;
    return `<svg class="lg-logo" width="${size}" height="${size}" viewBox="0 0 32 32" aria-hidden="true">
      <defs>
        <linearGradient id="${id}a" x1="8" y1="18" x2="20" y2="11" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#5b8def"/><stop offset="1" stop-color="#e5484d"/></linearGradient>
        <clipPath id="${id}c"><circle cx="14" cy="14" r="8.9"/></clipPath>
      </defs>
      <circle cx="14" cy="14" r="8.9" fill="#141417"/>
      <g clip-path="url(#${id}c)">
        <g class="lgl-records" fill="#5b8def">
          <rect x="7" y="7" width="11" height="1.3" rx=".6" opacity=".55"/><rect x="7" y="10.5" width="14" height="1.3" rx=".6" opacity=".35"/>
          <rect x="7" y="14" width="9" height="1.3" rx=".6" opacity=".55"/><rect x="7" y="17.5" width="13" height="1.3" rx=".6" opacity=".35"/>
          <rect x="7" y="21" width="10" height="1.3" rx=".6" opacity=".55"/><rect x="7" y="24.5" width="12" height="1.3" rx=".6" opacity=".35"/>
          <rect x="7" y="28" width="11" height="1.3" rx=".6" opacity=".55"/><rect x="7" y="31.5" width="14" height="1.3" rx=".6" opacity=".35"/>
        </g>
        <g fill="none" stroke="#ededef" stroke-opacity=".16" stroke-width=".8"><ellipse cx="14" cy="14" rx="9" ry="3.4"/><ellipse cx="14" cy="14" rx="3.6" ry="9"/></g>
      </g>
      <path class="lgl-arc" d="M8.4 18.2 Q12.4 6.6 19.4 11.6" fill="none" stroke="url(#${id}a)" stroke-width="1.7" stroke-linecap="round" pathLength="100"/>
      <circle cx="8.4" cy="18.2" r="1.5" fill="#5b8def"/>
      <circle class="lgl-ring" cx="19.4" cy="11.6" r="2.7" fill="none" stroke="#e5484d" stroke-width=".8"/>
      <circle cx="19.4" cy="11.6" r="1.5" fill="#e5484d"/>
      <circle class="lgl-rim" cx="14" cy="14" r="10" fill="none" stroke="#ededef" stroke-width="2" pathLength="100"/>
      <path class="lgl-handle" d="M21.4 21.4 L27.6 27.6" stroke="#ededef" stroke-width="3" stroke-linecap="round" pathLength="100"/>
    </svg>`;
  }
  // the full-screen cover with the logo (#lgTransition), not yet in the page; loader.js shows and hides it
  function cover() {
    const o = document.createElement("div"); o.id = "lgTransition"; o.className = "lg-transition"; o.setAttribute("role", "status");
    o.innerHTML = `<div class="lg-transition-box"><span class="lg-logo-wrap drawing">${svg(84)}</span><div class="lg-transition-label"></div><div class="lg-transition-sub">Looking Glass</div></div>`;
    phase(o);
    return o;
  }
  // r26b: the logo's sway (app.css, lgl-bob on the wrapper, 2.4 s) taken from the clock, so the page being left and the
  // page arriving show it at the same point and the hand-over does not jump
  function phase(o) {
    const w = o && o.querySelector(".lg-logo-wrap");
    if (w) w.style.setProperty("--logo-phase", `-${Date.now() % 2400}ms`);
  }
  window.LGLogo = { svg, cover };
  window.LGLogo.phase = phase;

  // the map library's style file (index.html), which holds up no paint: switched on once it is in. Heard from here, before
  // the <link> exists, so neither of the two is ever missed; app.js reads data-came
  for (const what of ["load", "error"]) {
    document.addEventListener(what, ({ target }) => {
      if (target.id !== "mapStyle" || target.dataset.came) return;
      target.dataset.came = what;
      if (what === "load") target.media = "all";
    }, true);
  }

  let mark = null;
  try { mark = sessionStorage.getItem("lg.arrive"); } catch { /* private mode: the cover as on a reload */ }
  // a page that is its own animation (welcome.html): no cover of either kind; its script clears the mark
  if (document.currentScript && document.currentScript.dataset.noCover != null) return;
  const root = document.documentElement;
  if (mark === "fade") {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    // the black itself is in app.css (html.lg-fadein), which is in the <head> too: nothing is painted before it
    root.classList.add("lg-fadein");
    return;
  }
  // the logo from the first frame: html.lg-arriving holds it at full strength with no fade-in (app.css); the cover goes
  // in as the first thing in <body>, the moment <body> exists, so nothing of the page is ever painted without it
  root.classList.add("lg-arriving");
  const put = () => {
    if (document.getElementById("lgTransition")) return;
    const o = cover();
    o.querySelector(".lg-transition-label").textContent = mark || "Loading";
    // n21e (the user, 2026-12-09): from another page (a mark), the last page drew the logo: here it is already drawn and
    // still until it fades out. Every other load (a reload, a typed address, a link from outside: "every page, even on
    // refresh, the loading screen happens") draws it here, the original drawing, from the first frame.
    const w = o.querySelector(".lg-logo-wrap");
    if (mark) { w.classList.remove("drawing"); w.classList.add("drawn"); }
    o.classList.add("on");
    document.body.prepend(o);
  };
  if (document.body) put();
  else new MutationObserver((_, mo) => { if (document.body) { mo.disconnect(); put(); } }).observe(root, { childList: true });
  // should loader.js not run on this load, or fail, the cover goes after SAFETY all the same, whatever loader.js did.
  // r26 (the Architect, 2026-12-09): SAFETY = 10000 ms = loader.js's ARRIVE_MAX (8000 ms, the longest a page may
  // hold the cover for its first content) + 2000, so it never cuts that wait short
  const SAFETY = 10000;
  let safety = 0, out = null;
  const arm = () => {
    clearTimeout(safety);
    safety = setTimeout(() => {
      if (!root.classList.contains("lg-arriving")) return;
      // a script of the page is still on its way (the map's libraries on a slow line): the page has nothing to show yet, so
      // the cover stays, for as long as it takes. It lies over the page's own links: a way out stands on it
      if (document.readyState === "loading") {
        const label = document.querySelector("#lgTransition .lg-transition-label");
        if (!label) { arm(); return; }                        // no <body> yet, so no cover: look again
        label.textContent = "Still loading";
        // on the Overview itself: the person's own account, which every role opens and which waits for no script (account.html)
        const [to, words] = document.body.classList.contains("ov-page") ? ["/account", "Go to Your account"] : ["/", "Go to the Overview"];
        out = document.createElement("a"); out.className = "pill-btn"; out.href = to; out.textContent = words;
        label.parentElement.append(out);
        return;
      }
      root.classList.remove("lg-arriving");
      document.getElementById("lgTransition")?.classList.remove("on");
    }, SAFETY);
  };
  arm();
  // loader.js begins its wait of ARRIVE_MAX before this moment at the latest. Later than the 2 s kept above it, the count
  // starts again here, so a page whose scripts came late has its full wait too
  const began = performance.now();
  document.addEventListener("DOMContentLoaded", () => { out?.remove(); if (performance.now() - began > 2000) arm(); });
})();
