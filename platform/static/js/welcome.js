/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · right after signing in (/welcome, signin_welcome.py; the user, 2026-11-19: "it zooms way deep into the
   globe into pitch black and the looking glass animation"). The globe dives in until the screen is black, the Looking
   Glass logo draws itself on the black (LGLoader, loader.js), and the loading screen opens the page the sign-in was for,
   where the same logo carries on until it is ready. Without motion (the person's setting): straight there.
   Loaded BEFORE loader.js: an "arriving" mark left in this tab by an earlier page (lg.arrive) is cleared first, so the
   logo is not shown at once and again after the dive (seen in the preview, 2026-11-19). */
(() => {
  "use strict";
  try { sessionStorage.removeItem("lg.arrive"); } catch { /* private mode */ }
  const { place: known, user } = document.body.dataset;
  // only a path on this site (page_asked.PLACE, the same rule, checked it too)
  const only = (p) => (/^\/(?!\/)[^\s\\\p{Cc}]*$/u.test(p) ? p : "/");
  let left = null;                                 // where this tab's ended session was (loader.js): taken once
  try { left = JSON.parse(sessionStorage.getItem("lg.place")); sessionStorage.removeItem("lg.place"); } catch { /* private mode */ }
  // the page asked for before the sign-in, which the server knows; else where the same person's ended session was, when the
  // server says that it is a page of ours
  async function wanted() {
    if (known) return only(known);
    if (!user || !Array.isArray(left) || left[0] !== user || only(left[1]) !== left[1]) return "/";
    try {
      const r = await fetch("/welcome", { method: "POST", signal: AbortSignal.timeout(4000), body: JSON.stringify({ place: left[1] }),
        headers: { "Content-Type": "application/json", "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content } });
      return r.ok ? only((await r.json()).place) : "/";
    } catch { return "/"; }
  }
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const start = async () => {
    const plain = still || !window.LGLoader, asked = wanted();
    if (!plain) requestAnimationFrame(() => setTimeout(() => document.body.classList.add("diving"), 120));
    const safe = await asked;
    if (plain) { location.replace(safe); return; }
    // the Overview ("/", the maintainer 2026-12-02: "it shouldnt show a loading screen the overview should fade in"):
    // at pitch black (~2 s) it opens and fades in from the black (arrive-fade.js, LGLoader.arrive), the logo only if it
    // is slow. Any other page asked for at sign-in: the logo on the black carries on into it, as before.
    if (new URL(safe, location.href).pathname === "/") {
      setTimeout(() => {
        try { sessionStorage.setItem("lg.arrive", "fade"); } catch { /* private mode: it simply opens */ }
        location.replace(safe);
      }, 2050);
      return;
    }
    setTimeout(() => window.LGLoader.busy("Opening Looking Glass", { always: true }), 2050);   // this page is only the animation (n21)
    setTimeout(() => window.LGLoader.go(safe, "Opening Looking Glass"), 3300);
  };
  // whatever goes wrong on the way: the Overview, never this page standing still
  const begin = () => { start().catch(() => location.replace("/")); };
  if (document.readyState === "complete") begin(); else addEventListener("load", begin, { once: true });
})();
