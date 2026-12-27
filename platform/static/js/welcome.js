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
  const next = document.body.dataset.next || "/";
  // only a path on this site (auth.NEXT, the same rule, checked it too)
  const safe = /^\/(?!\/)[^\s\\\p{Cc}]*$/u.test(next) ? next : "/";
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const start = () => {
    if (still || !window.LGLoader) { location.replace(safe); return; }
    requestAnimationFrame(() => setTimeout(() => document.body.classList.add("diving"), 120));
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
  if (document.readyState === "complete") start(); else addEventListener("load", start, { once: true });
})();
