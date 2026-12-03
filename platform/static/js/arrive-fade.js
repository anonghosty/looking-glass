/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Right after signing in (the maintainer, 2026-12-02: "it shouldnt show a loading screen the overview should fade in"):
   the dive into the globe (welcome.js) ends in black and leaves one mark, lg.arrive = "fade". This file, in the <head>
   of the Overview pages (index.html, overview.html), runs before the first paint: with that mark it covers the page in
   black, so there is no flash between the black of the dive and the fade. loader.js (LGLoader.arrive) reads and clears
   the same mark, fades the cover away once the page is ready, and shows the logo only if that takes longer than ~1.5 s.
   The mark decides an animation only; which page and which mode is the server's (overview.py). External file: the
   pages' content policy allows no inline script. Without motion (the person's setting): no cover, no fade. */
(() => {
  "use strict";
  let mark = null;
  try { mark = sessionStorage.getItem("lg.arrive"); } catch { /* private mode: no fade */ }
  if (mark !== "fade" || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const s = document.createElement("style");
  // the cover also fades away on its own after ~6 s (the architect, 2026-12-02): should loader.js not run on this
  // load, the page never stays black; loader.js normally takes it down long before
  s.textContent = "html.lg-fadein body::before{content:\"\";position:fixed;inset:0;background:#000;z-index:2147483000;"
    + "pointer-events:none;opacity:1;transition:opacity .7s ease;animation:lgFadeinSafety .7s ease 6s forwards}"
    + "html.lg-fadein.lg-fadein-go body::before{opacity:0}@keyframes lgFadeinSafety{to{opacity:0}}";
  document.head.append(s);
  document.documentElement.classList.add("lg-fadein");
})();
