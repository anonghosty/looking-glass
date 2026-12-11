/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the project's contributors */
/* The sign-in card turns over (2026-11-19), in the page's usual look. Served before sign-in: it names no product
   (anti-fingerprinting, neutral.py).
   * LGTurn.turn(card, swap): the card turns away, swap() changes its side at the half turn, the new side turns in
     (auth-card.js: Sign in, Create an account, Back);
   * a step that sends the form (details -> authenticator -> recovery codes, password -> code, a new password): the next
     page's card turns in when the step changed, not when the same step comes back with an error;
   * the last step's button fades away as it is sent (then /welcome zooms into the globe, welcome.js).
   A real 3D turn (the page gives the depth, .auth-wrap's perspective), never a fade. Without motion (the person's
   setting) every change is at once. Nothing is stored but the step's name, in this tab only (sessionStorage).
   A page reached by a form sent the usual way, with the browser's view transition (auth_base.html): the cross-fade
   is the change, so the arriving card does not turn as well (row 27d). */
(() => {
  "use strict";
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const OUT_MS = 230, IN_MS = 380;
  const sideOf = (card) => `${location.pathname}|${card.dataset.view || ""}|${(card.querySelector("h1") || {}).textContent || ""}`;

  function turn(card, swap) {
    if (still || !card) { swap(); return; }
    card.classList.add("lg-settled");                 // the entrance never plays again once a turn has begun
    card.classList.remove("lg-turn-in"); card.classList.add("lg-turn-out");
    setTimeout(() => {
      card.classList.remove("lg-turn-out"); swap();
      // the new side arrives whole: its own slide-and-fade (auth-in) would read as a fade inside the turn
      for (const v of card.querySelectorAll(".auth-in")) v.classList.remove("auth-in");
      void card.offsetWidth; card.classList.add("lg-turn-in");
      setTimeout(() => card.classList.remove("lg-turn-in"), IN_MS + 40);
    }, OUT_MS);
  }
  // the next step's card in place of this one (auth-step.js, ISSUES row 27): the old card turns away (out(), started
  // at the click), the new one is put in already turned (lg-settled lg-turn-in in its class before it is in the page,
  // so its entrance never plays) and turns in; its one class change is the end of the turn
  function out(card) {
    if (still || !card) return 0;
    card.classList.add("lg-settled"); card.classList.remove("lg-turn-in"); card.classList.add("lg-turn-out");
    return performance.now();
  }
  function back(card) {                                   // nothing arrived: the same card turns back
    if (!card) return;
    card.classList.remove("lg-turn-out");
    if (still) return;
    void card.offsetWidth; card.classList.add("lg-turn-in");
    setTimeout(() => card.classList.remove("lg-turn-in"), IN_MS + 40);
  }
  function swapIn(oldCard, newCard, started, ready) {
    const go = () => {
      if (!still) newCard.classList.add("lg-settled", "lg-turn-in");
      oldCard.replaceWith(newCard);
      if (ready) ready(newCard);
      if (!still) setTimeout(() => newCard.classList.remove("lg-turn-in"), IN_MS + 40);
    };
    const left = still || !started ? 0 : Math.max(0, OUT_MS - (performance.now() - started));
    if (left) setTimeout(go, left); else go();
  }
  window.LGTurn = { turn, out, back, swapIn };

  const card = document.querySelector(".auth-card");
  if (!card) return;
  // arriving: the card turns in when the step is a new one
  let from = null;
  try { from = sessionStorage.getItem("lg.turn"); sessionStorage.removeItem("lg.turn"); } catch { /* private mode */ }
  if (from && from !== sideOf(card) && !still) {         // a new step: it turns in instead of the usual entrance
    card.classList.add("lg-settled", "lg-turn-in");
    setTimeout(() => card.classList.remove("lg-turn-in"), IN_MS + 40);
  } else {
    // the entrance (fade and rise) once; afterwards the card stays put
    card.addEventListener("animationend", (e) => { if (e.target === card) card.classList.add("lg-settled"); }, { once: true });
    setTimeout(() => card.classList.add("lg-settled"), 1200);
  }
  // arriving by a view transition (auth_base.html, ISSUES row 27d): the browser cross-fades the two cards, so this
  // card neither turns in nor plays its entrance, and the name beside it does not rise again (one motion, not two)
  const arrived = () => {
    card.classList.remove("lg-turn-in"); card.classList.add("lg-settled");
    document.body.classList.add("auth-arrived");
  };
  let crossing = false;
  try { crossing = document.documentElement.matches(":active-view-transition"); } catch { /* not supported */ }
  if (crossing) arrived();
  else addEventListener("pagereveal", (e) => { if (e.viewTransition) arrived(); }, { once: true });
  // leaving for a page that takes no view transition (/welcome, its dive as it was): no transition is offered to it
  // (row 27e: offered and dropped there, it showed as two page errors); what is dropped is not reported as an error
  addEventListener("pageswap", (e) => {
    const v = e.viewTransition;
    if (!v) return;
    for (const p of [v.ready, v.finished, v.updateCallbackDone]) if (p && p.catch) p.catch(() => {});
    let to = "";
    try { to = new URL(e.activation.entry.url).pathname; } catch { /* unknown: left as it is */ }
    if (to && !/^\/(?:login|register|forgot)$/.test(to)) v.skipTransition();
  });
  // sending a step: remember which side was sent; the button of a step that can finish signing in fades away
  document.addEventListener("submit", (e) => {
    const f = e.target, now = document.querySelector(".auth-card");      // the card in the page now (it may have been put in place)
    if (e.defaultPrevented || !now || !now.contains(f) && !f.classList.contains("auth-card")) return;
    try { sessionStorage.setItem("lg.turn", sideOf(now)); } catch { /* */ }
    const last = f.matches('[data-v="mfa"], [data-v="expired"]') || (f.matches('[data-v="signin"]') && !f.querySelector('[name="code"]'));
    if (last && !still) {
      const b = e.submitter || f.querySelector('button[type="submit"], .auth-btn');
      if (b) b.classList.add("lg-going");
      // then the card and the name beside it leave together, so only the globe is left when /welcome takes over
      // (it starts from the globe alone); a wrong code brings the page, and the card, back as before
      setTimeout(() => document.body.classList.add("lg-leaving"), 260);
    }
  });
})();
