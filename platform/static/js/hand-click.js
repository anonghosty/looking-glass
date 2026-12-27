/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · was the last click made by a script? A hint for high-value actions (stepup.py), never a safeguard.

   The browser says of each click whether it made it itself (isTrusted), and whether the person used the page a moment
   ago (navigator.userActivation: the platform's own pages press a button only right after that). A click that is
   neither marks this tab for 10 seconds; a real click or key takes the mark off. While it is on, loader.js's fetch
   says so and stepup.py refuses a high-value request. A browser without userActivation is never marked, nor is the
   click that saves a finished download (blob:). The mark is kept in this page's memory only. */
(() => {
  "use strict";
  const KEEP = 10000;
  let until = 0;
  const real = (e) => { if (e.isTrusted) until = 0; };
  window.addEventListener("keydown", real, true);
  window.addEventListener("click", (e) => {
    real(e);
    const used = navigator.userActivation;
    if (e.isTrusted || !used || used.isActive || e.target.closest?.('a[href^="blob:"]')) return;
    until = performance.now() + KEEP;
  }, true);
  window.LGHand = { scripted: () => performance.now() < until };
})();
