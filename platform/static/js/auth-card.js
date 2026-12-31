/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the project's contributors */

/* Sign-in and account pages
   * buttons open the matching form in place (sign in, create an account); every Back is a card button that turns the
     card to a view already in it (the choice, or sign-in from the second step): no page load, no request (row 27b)
   * data-go (Create an account, Forgot password?, the reset page's tabs, Back to sign in): the other sign-in page's
     card is fetched and turned in in place of this one, no page load (row 27c); place() also puts in the answer of
     a step that sends a form (auth-step.js, row 27d)
   * the eye shows / hides a password
   * live password strength: the same rules the server enforces (12+ characters, upper and lower case, a number,
     a symbol); the form cannot be sent until they are met and the two passwords match */
(() => {
  "use strict";
  // ---------------- signed out (log out and an expired session both land here): pinned events hold full, unmasked
  // details, so none stay behind in this browser for the next person
  if (location.pathname.startsWith("/login")) {
    try {
      for (const k of Object.keys(localStorage)) if (k === "tm.pins" || k.startsWith("tm.pins:")) localStorage.removeItem(k);
      sessionStorage.removeItem("lg.back");               // where the Back button could go (page-back.js)
      sessionStorage.removeItem("lg.arrive");             // the words of a page that was opening (loader.js)
    } catch { /* private mode: nothing was stored */ }
  }
  // ---------------- views (init runs again on a card put in place by auth-step.js, ISSUES row 27, or by go() below)
  function init(card) {
    if (!card) return;
    bind(card);                                           // the fields' own checks, on a card put in place too
    const views = [...card.querySelectorAll(".auth-view")];
    // the set-up card back after a wrong code (enrol.html): on to its field, which is read with the error it names
    card.querySelector('[aria-invalid="true"]')?.focus();
    if (!views.length) return;                            // a card without views (reset password, recovery codes)
    const show = (v, focus) => {
      if (!views.some((x) => x.dataset.v === v)) v = "choice";
      card.dataset.view = v;
      for (const x of views) {
        const on = x.dataset.v === v;
        x.hidden = !on;
        // a card that is turning in arrives whole: the view's own slide-and-fade would start when the turn ends and
        // dim the card once more (the dimmed frame ~1 s after Continue, ISSUES row 27)
        if (on && !card.classList.contains("lg-turn-in")) { x.classList.remove("auth-in"); void x.offsetWidth; x.classList.add("auth-in"); }
      }
      if (focus) { const f = card.querySelector(`.auth-view[data-v="${v}"] input:not([type=hidden]), .auth-view[data-v="${v}"] button`); if (f) f.focus(); }
      // Back on /register lands on the choice in place: the address is /login's, so a reload shows the same card
      try { history.replaceState(null, "", v === "choice" ? "/login" : `/login?form=${v}`); } catch { /* */ }
    };
    card.addEventListener("click", (e) => {
      const b = e.target.closest("[data-show]");
      if (!b) return;
      e.preventDefault();
      for (const a of card.querySelectorAll(".auth-alert")) a.remove();   // alerts belong to the view they came with
      // the card turns over to its other side (auth-turn.js; the user, 2026-11-19), else changes at once
      if (window.LGTurn && b.dataset.show !== card.dataset.view) window.LGTurn.turn(card, () => show(b.dataset.show, true));
      else show(b.dataset.show, true);
    });
    show(card.dataset.view || "choice", card.dataset.view !== "choice");
  }

  // ---------------- another sign-in page's card in place (ISSUES row 27c; the user: "every button in sign shouldnt
  // break"): Create an account, Forgot password?, the reset page's two tabs, Back to sign in. The card starts its turn
  // at the click (LGTurn.out), the page asked for is fetched as it would load, and its card is put in place inside the
  // turn (LGTurn.swapIn, as auth-step.js): no new page, so the globe and the page stay. Only the sign-in pages; any
  // failure loads the page the usual way.
  // The ONE list of what may be put in place (the Architect's D1, row 27d): an answer whose final address is this site
  // AND one of the sign-in pages. The authenticator set-up and the recovery codes are answered at /register and /login
  // (the forms' own addresses), so they are on it; /welcome and every page after sign-in are not (those steps are
  // sent the usual way, auth-step.js).
  const SIGNED_OUT = /^\/(?:login|register|forgot)(?:\?|$)/;
  const signedOut = (at) => at.origin === location.origin && SIGNED_OUT.test(at.pathname + at.search);
  let going = false;
  // the page the usual way, only as the fallback (the loader when a page has one; the sign-in pages have none)
  const load = (url) => { if (window.LGLoader) window.LGLoader.go(url); else location.assign(url); };
  // the answer page's card in place of this one, inside the turn; scripts inside it are removed. The old card leaves
  // the page with its fields, which are emptied first (the Architect's D3: no copy of a password stays behind).
  function place(card, doc, addr, started, done) {
    const next = doc.querySelector(".auth-card"), T = window.LGTurn;
    if (!next) return false;
    for (const s of next.querySelectorAll("script")) s.remove();
    document.adoptNode(next);
    // a set-up card (a wrong code at Confirm answers with it again): its QR code is drawn before it turns in, here, the
    // one place every card put in place passes (enrol.js; row 27e)
    if (window.LGEnrol) window.LGEnrol(next);
    const ready = (c) => {
      for (const i of card.querySelectorAll("input")) i.value = "";
      try { history.replaceState(null, "", addr); } catch { /* */ }
      if (doc.title) document.title = doc.title;
      init(c);
      if (done) done(c);
    };
    if (T) T.swapIn(card, next, started, ready);
    else { card.replaceWith(next); ready(next); }
    return true;
  }
  function go(url) {
    const card = document.querySelector(".auth-card"), T = window.LGTurn;
    if (going || !card) return;
    if (!SIGNED_OUT.test(url) || !(window.fetch && window.DOMParser)) { load(url); return; }
    going = true;
    const started = T ? T.out(card) : 0;
    fetch(url, { credentials: "same-origin", cache: "no-store" })
      .then(async (r) => {
        const at = new URL(r.url, location.href);
        if (!signedOut(at)) throw new Error("no card");
        const doc = new DOMParser().parseFromString(await r.text(), "text/html");
        if (!place(card, doc, at.pathname + at.search, started, () => { going = false; })) throw new Error("no card");
      })
      .catch(() => { going = false; load(url); });
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".auth-card [data-go]");
    if (!b) return;
    e.preventDefault();
    go(b.dataset.go);
  });
  window.LGCard = { init, place, signedOut };

  // ---------------- show / hide password
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-eye]");
    if (!b) return;
    const inp = document.getElementById(b.dataset.eye);
    if (!inp) return;
    const showing = inp.type === "text";
    inp.type = showing ? "password" : "text";
    b.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    b.classList.toggle("on", !showing);
    if (!e.detail) return;                                // pressed with a key: the focus stays, and the new name is read
    inp.focus({ preventScroll: true });
    try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch { /* */ }
  });

  // ---------------- strength meter and matching
  const RULES = {
    len: (p) => p.length >= 12,
    case: (p) => /[a-z]/.test(p) && /[A-Z]/.test(p),
    num: (p) => /\d/.test(p),
    sym: (p) => /[^A-Za-z0-9]/.test(p),
  };
  const COMMON = ["password", "passw0rd", "welcome", "admin", "qwerty", "letmein", "123456", "changeme"];
  function check(inp) {
    const p = inp.value, meter = document.getElementById(inp.dataset.strength);
    const ok = Object.fromEntries(Object.entries(RULES).map(([k, f]) => [k, f(p)]));
    let score = Object.values(ok).filter(Boolean).length;
    const weak = /(.)\1\1\1/.test(p) || COMMON.some((w) => p.toLowerCase().includes(w));
    if (weak) score = Math.min(score, 1);
    if (score === 4 && p.length >= 16) score = 5;
    if (meter) {
      meter.dataset.score = p ? String(score) : "0";
      for (const li of meter.querySelectorAll("[data-r]")) li.classList.toggle("ok", ok[li.dataset.r]);
    }
    const all = Object.values(ok).every(Boolean) && !weak;
    inp.setCustomValidity(!p || all ? "" : weak ? "Avoid common words and repeated characters." : "Use 12+ characters with upper and lower case letters, a number and a symbol.");
    for (const m of document.querySelectorAll(`[data-match="${inp.id}"]`)) match(m);
  }
  function match(inp) {
    const other = document.getElementById(inp.dataset.match), ok = inp.value && other && inp.value === other.value;
    inp.setCustomValidity(!inp.value || ok ? "" : "The two passwords differ.");
    const mark = document.querySelector(`[data-ok-for="${inp.id}"]`);
    if (mark) mark.classList.toggle("on", !!ok);
  }

  // e-mail and names: the server's own rules (auth.py EMAIL_RE / profile_problem), checked while typing
  const EMAIL = /^(?=.{6,254}$)(?=[^@]{1,64}@)[A-Za-z0-9_%+\-]+(?:\.[A-Za-z0-9_%+\-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9\-]{2,59})$/;
  function note(inp, msg) {
    let n = inp.parentElement.querySelector(".fl-note");
    if (!n) { n = document.createElement("div"); n.className = "fl-note"; n.setAttribute("aria-live", "polite"); inp.parentElement.appendChild(n); }
    n.textContent = msg; inp.setCustomValidity(msg); inp.toggleAttribute("aria-invalid", !!msg);
  }
  function checkEmail(inp, final) {
    const v = inp.value.trim();
    let msg = "";
    if (v && !v.includes("@")) msg = final ? "An email address needs an @, like name@organisation.org." : "";
    else if (v && /\s/.test(v)) msg = "An email address has no spaces.";
    else if (v && /\.\.|^\.|\.@|@\./.test(v)) msg = "Dots cannot be first, last, next to the @ or twice in a row.";
    else if (v && (final || /@.+\.[A-Za-z]{2,}$/.test(v)) && !EMAIL.test(v)) msg = "Enter a valid email address, like name@organisation.org.";
    note(inp, msg);
  }
  // the fields' checks are bound once per element: on the page's card at load and on a card put in place (init)
  const bound = new WeakSet();
  const each = (root, sel, f) => { for (const x of root.querySelectorAll(sel)) if (!bound.has(x)) { bound.add(x); f(x); } };
  function bind(root) {
    each(root, "[data-strength]", (inp) => { inp.addEventListener("input", () => check(inp)); check(inp); });
    each(root, "[data-email]", (inp) => {
      inp.addEventListener("input", () => checkEmail(inp, false));
      inp.addEventListener("blur", () => checkEmail(inp, true));
      if (inp.value) checkEmail(inp, true);
    });
    each(root, "[data-person]", (inp) => {
      const chk = (final) => {
        const v = inp.value.trim(), letters = (v.match(/\p{L}/gu) || []).length;
        note(inp, v && (final || v.length >= 2) && letters < 2 ? `${inp.dataset.person}: use letters (2-100 characters).` : "");
      };
      inp.addEventListener("input", () => chk(false)); inp.addEventListener("blur", () => chk(true));
    });
    // before sending: check every field once more, so the first problem is shown at once
    each(root, 'form[action$="/register"]', (f) => {
      f.addEventListener("submit", (e) => {
        for (const inp of f.querySelectorAll("[data-email]")) checkEmail(inp, true);
        for (const inp of f.querySelectorAll("[data-person]")) inp.dispatchEvent(new Event("blur"));
        if (!f.checkValidity()) { e.preventDefault(); f.reportValidity(); }
      });
    });
    each(root, "[data-match]", (inp) => inp.addEventListener("input", () => match(inp)));
  }
  bind(document);
  init(document.querySelector(".auth-card"));

  // TV remotes and keyboards without a mouse: arrows move through the sign-in card (buttons, fields, links), OK presses.
  // With nothing focused yet, the first arrow goes to the card's main button. Up from the first item reaches the globe.
  const focusables = () => [...document.querySelectorAll(".auth-card .auth-view:not([hidden]) :is(a[href], button, input:not([type=hidden]), select, textarea), .auth-card > :is(a[href], button)")]
    .filter((x) => !x.disabled && x.offsetParent !== null);
  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const k = e.key, act = document.activeElement, list = focusables();
    if (!list.length || !["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight"].includes(k)) return;
    const inCard = act && list.includes(act);
    if (!inCard) {
      if (act && act !== document.body && act.id !== "authBg") return;      // something else has focus: leave it
      if (act && act.id === "authBg") return;                              // the globe handles its own arrows
      e.preventDefault(); (list.find((x) => x.classList.contains("auth-btn")) || list[0]).focus(); return;
    }
    const typing = act.tagName === "TEXTAREA" || (act.tagName === "INPUT" && (k === "ArrowLeft" || k === "ArrowRight"));
    if (typing || act.tagName === "SELECT") return;                        // left/right move the cursor in a field
    const i = list.indexOf(act), down = k === "ArrowDown" || k === "ArrowRight";
    if (!down && i === 0) { const g = document.getElementById("authBg"); if (g) { e.preventDefault(); g.focus(); } return; }
    const next = list[Math.max(0, Math.min(list.length - 1, i + (down ? 1 : -1)))];
    if (next && next !== act) { e.preventDefault(); next.focus(); }
  });
})();
