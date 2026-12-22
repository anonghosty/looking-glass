/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the project's contributors */
/* The sign-in card in place (ISSUES row 27, 2026-12-09). The name-and-password form is sent with fetch(); the answer
   is the next step's card (the same markup the page would carry) and it is put in place of this card inside one turn:
   no new page, so the globe and the page stay as they are. The server keeps every step and check (auth.py, swap_mode):
   this script only shows what it sends. An answer that needs a page of its own ({full: true}) sends the same form the
   usual way. Without this script, or without fetch, the form is sent the usual way: the same steps as full pages.
   Row 27d (the user: "every button in sign shouldnt break"): three more steps go in place the same way, with send():
   the authenticator's Confirm, Set new password and Notify administrators. Each is sent with fetch() to the address it
   posts to today, with exactly its own fields; the answer is the page the form would have shown, and its card is put in
   place (LGCard.place) only when its final address is one of the sign-in pages on this site (LGCard.signedOut).
   An answer that cannot be shown is never sent again (fixed plain words, one button that opens the form again; no status
   number or server detail on the page or in the console, row 27e: the server's own access log keeps the status);
   no answer: the card turns back with "The connection failed. Try again."
   Not in place, sent the usual way (a page of its own): sign-up Continue (the set-up page's own security policy names
   the QR library, neutral.py), and every step whose success opens the session (the code's Verify, the passkey, a new
   password for an expired one): that answer carries the device-bound session offer (dbsc.py), for the browser itself.
   After the server's success answer to a request that carried a password, the browser is offered that name and
   password to save (PasswordCredential), where it can; nothing is read from the browser's store. */
(() => {
  "use strict";
  if (!(window.fetch && window.FormData && window.DOMParser)) return;
  let busy = false;
  const alertIn = (card, text) => {
    for (const a of card.querySelectorAll(".auth-alert")) a.remove();
    const a = document.createElement("div");
    a.className = "auth-alert err"; a.setAttribute("role", "alert"); a.textContent = text;
    card.prepend(a);
  };
  // THE one feature test (the user, row 27d: "yes"): a browser that can be offered a password to save (Chrome, Edge,
  // Brave, Opera) gets Set new password in place with the offer below; one that cannot (Firefox, Safari) sends it the
  // usual way, a page load, so its own "save password?" keeps working. (Sign-up Continue is always the usual way; the
  // sign-in stays as row 27 landed it.)
  const canStore = () => !!(window.PasswordCredential && navigator.credentials && navigator.credentials.store);
  // the browser's own "save password?" for a password the server just accepted; a refusal or no support changes nothing
  const offer = (id, password) => {
    try {
      if (!(id && password && canStore())) return;
      navigator.credentials.store(new PasswordCredential({ id, password })).catch(() => {});
    } catch { /* nothing changes */ }
  };
  const field = (form, name, value) => !!form.querySelector(`:scope > input[name="${name}"][value="${value}"]`);
  const confirmForm = (f) => f.matches("form.auth-card") && field(f, "step", "enrol");
  const resetForm = (f) => f.matches(".auth-card form") && field(f, "mode", "self");
  const askForm = (f) => f.matches(".auth-card form") && field(f, "mode", "ask");

  // ---------------- the sign-in's name and password (row 27; the wait, row 27e)
  // Row 27e (the user: "okay hope you dont create further issues"): the card stays where it is, its button busy, until
  // the answer is in (before, it turned away at the click and the page showed no card while the server answered);
  // then a new step turns in, and a wrong password shows its error on the same card at once, without a turn.
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (e.defaultPrevented || busy || !(form instanceof HTMLFormElement) || !form.matches('.auth-card form[data-v="signin"]')) return;
    if (!form.checkValidity()) return;
    e.preventDefault();                                   // before auth-turn.js's listener: this is not the last step
    busy = true;
    const card = form.closest(".auth-card"), T = window.LGTurn;
    const btn = e.submitter || form.querySelector('button[type="submit"]');
    const idle = () => { if (btn) { btn.disabled = false; btn.removeAttribute("aria-busy"); } };
    if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }          // its label stays as it is
    // the name typed here, put back in the next card's sign-in form (Back from the passkey or code card shows it,
    // ISSUES row 27c); only in this page, never sent anywhere else
    const typed = (form.querySelector('[name="username"]') || {}).value || "";
    let pw = (form.querySelector('[name="password"]') || {}).value || "";     // for the save offer only (row 27d)
    fetch(form.action, { method: "POST", body: new FormData(form), credentials: "same-origin",
                         headers: { "X-Step": "card" }, redirect: "error" })
      .then(async (r) => {
        const o = (r.headers.get("Content-Type") || "").includes("application/json") ? await r.json() : null;
        if (o && o.full === true) { pw = ""; form.submit(); return; }
        if (!o || typeof o.card !== "string") throw new Error("no card");
        const next = new DOMParser().parseFromString(o.card, "text/html").querySelector(".auth-card");
        if (!next) throw new Error("no card");
        // the password was accepted: the next card is the code, the passkey or a new password (by its view; row 27d)
        if (r.ok && ["mfa", "passkey", "expired"].includes(o.view)) offer(typed, pw);
        pw = "";
        for (const s of next.querySelectorAll("script")) s.remove();
        document.adoptNode(next);
        const u = next.querySelector('form[data-v="signin"] [name="username"]');
        if (u && !u.value) u.value = typed;
        const ready = (c) => { if (window.LGCard) window.LGCard.init(c); busy = false; };
        // the same step again (a wrong password): the card with its error, at once; a new step: the turn, from now
        if (T && o.view !== "signin") T.swapIn(card, next, T.out(card), ready);
        else {
          if (T) next.classList.add("lg-settled");          // already in view: its entrance does not play again
          card.replaceWith(next); ready(next);
          // nor its fields' slide-and-fade (auth-in, added as the card shows its view): the walk's frames showed the
          // fields gone for ~100 ms (row 27e); taken off before the card is painted
          for (const v of next.querySelectorAll(".auth-in")) v.classList.remove("auth-in");
        }
      })
      .catch(() => {
        pw = "";
        busy = false;
        idle();                                           // the card never turned away: it stays, with the words
        alertIn(card, "The connection failed. Try again.");
      });
  }, true);

  // ---------------- Confirm, Set new password, Notify administrators (row 27d)
  // the card stays in view while the server answers (a code check or a new password takes a moment: a card turned
  // away all that time read as the page breaking, the walk's frames, row 27d); it turns when the answer is in
  const turn = (card) => (window.LGTurn ? window.LGTurn.out(card) : 0);
  // the form again, by GET (the page its address shows), when an answer could not be shown
  // (each form's own route: sign-up's set-up -> /register, the set-up at sign-in (enrol.html posts to /login) -> the
  // sign-in form, the reset -> its own mode; row 27e)
  const again = (form) => {
    const at = new URL(form.action, location.href).pathname;
    if (at === "/register") return "/register";
    if (at === "/login") return "/login?form=signin";
    return `/forgot?mode=${askForm(form) ? "ask" : "self"}`;
  };
  // Row 27e (the user: "saying 500 is a bad idea it should just say what it is than giving 500 thatll give the hacker
  // motivation"): plain words only, no number; what the server answered stays in its own access log
  function unusable(card, form) {
    const doc = document.implementation.createHTMLDocument("");
    const c = doc.createElement("div"); c.className = "auth-card";
    const h = doc.createElement("h1"); h.textContent = "Something went wrong";
    const a = doc.createElement("div"); a.className = "auth-alert err"; a.setAttribute("role", "alert");
    a.textContent = "Something went wrong on our side. Nothing was sent again. Reload the form to try again.";
    const b = doc.createElement("button"); b.type = "button"; b.className = "auth-btn"; b.dataset.go = again(form);
    const s = doc.createElement("span"); s.textContent = "Reload the form"; b.append(s);
    c.append(h, a, b); doc.body.append(c);
    window.LGCard.place(card, doc, location.pathname + location.search, turn(card), () => { busy = false; });
  }
  function send(form, submitter) {
    const card = form.closest(".auth-card"), C = window.LGCard;
    busy = true;                                          // held until the answer is in or the failure is shown
    const btn = submitter || form.querySelector('button[type="submit"]');
    if (btn) btn.disabled = true;
    const typed = (form.querySelector('[name="username"]') || {}).value || "";
    let pw = resetForm(form) ? (form.querySelector('[name="password"]') || {}).value || "" : "";
    const action = new URL(form.action, location.href);
    fetch(form.action, { method: "POST", body: new FormData(form), credentials: "same-origin", cache: "no-store",
                         redirect: "follow" })
      .then(async (r) => {
        const at = new URL(r.url || form.action, location.href);
        const type = r.headers.get("Content-Type") || "";
        // only a page on the list (D1); anything else that answered is not read and not shown
        if (!C.signedOut(at) || !type.includes("text/html")) {
          if (r.body) r.body.cancel().catch(() => {});   // nothing to do when it cannot be cancelled
          pw = ""; unusable(card, form); return;
        }
        const doc = new DOMParser().parseFromString(await r.text(), "text/html");
        if (!doc.querySelector(".auth-card")) { pw = ""; unusable(card, form); return; }
        // the new password was accepted: the server's redirect ends on the sign-in page (by what the answer is)
        if (r.ok && pw && r.redirected && at.pathname === "/login" && action.pathname === "/forgot") offer(typed, pw);
        pw = "";
        // the address: the redirect's page, else the form's own address (a reload asks for it by GET, never a re-POST)
        C.place(card, doc, r.redirected ? at.pathname + at.search : action.pathname + (askForm(form) ? "?mode=ask" : ""),
                turn(card), () => { busy = false; });
      }, () => {                                          // no answer: as for the sign-in, nothing sent again
        pw = "";
        busy = false;
        if (btn) btn.disabled = false;                    // the card never turned away: it stays, with the words
        alertIn(card, "The connection failed. Try again.");
      })
      .catch(() => { pw = ""; unusable(card, form); });   // an answer that could not be read
  }
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (e.defaultPrevented || !(form instanceof HTMLFormElement) || !window.LGCard) return;
    if (!(confirmForm(form) || askForm(form) || (resetForm(form) && canStore()))) return;   // the usual way
    e.preventDefault();                                   // before auth-turn.js's listener: the answer comes in place
    if (busy) return;                                     // one send at a time, from the click to the answer
    send(form, e.submitter);
  }, true);
  // ---------------- sign-up Continue: sent the usual way (decision A), busy at once (row 27e; the user: "why did it hang
  // for brief second when i was going to the qr code it was a bit brief"). After the form's own checks passed (this
  // listener runs after them, as the event bubbles to the page): the button says it is working and the page stays as it
  // is until the set-up page is there; a second press sends nothing more. Back to this page (kept by the browser): as
  // before.
  const going = new WeakSet();
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (e.defaultPrevented || !(form instanceof HTMLFormElement) || !form.matches('.auth-card form[data-v="register"]')) return;
    if (going.has(form)) { e.preventDefault(); return; }
    going.add(form);
    const btn = e.submitter || form.querySelector('button[type="submit"]');
    const label = btn && btn.querySelector("span");
    if (btn) btn.setAttribute("aria-busy", "true");
    const was = label ? label.textContent : "";
    if (label) label.textContent = "Setting up your account…";
    addEventListener("pageshow", (ev) => {
      if (!ev.persisted) return;
      going.delete(form);
      if (btn) btn.removeAttribute("aria-busy");
      if (label) label.textContent = was;
    }, { once: true });
  });
  window.LGStep = { canStore };
})();
