/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · every dialog: the keyboard focus, and the one window all of them are (LGDialogs, below; its look:
   app.css, "pop-ups"). Focus (review 2026-11-13: focus left dialogs with Tab, was lost to the page
   when they closed, and one Escape closed several layers at once).
   Loaded on every page before the scripts that call it (_page_nav.html; the platforms: before loader.js, which loads it
   where a page has no header). It needs nothing from the pages: any element marked aria-modal="true" counts as a
   dialog while it is shown, however the page shows it (the hidden attribute, a class, a style, added to the page).
   - opening: focus moves into it, unless the page already put it there;
   - Tab and Shift+Tab stay inside the top-most dialog;
   - closing: focus goes back to what had it before the dialog opened (the button that opened it), if it is still there;
   - Escape with two or more dialogs open closes only the top-most (by its own Close button); with one, the page's own
     Escape handling goes first, and only a dialog it leaves open is closed by its Cancel or Close button;
   - while one is open the page behind it does not scroll; the keys that scroll move the window's own middle part. */
(() => {
  "use strict";
  if (window.LGDialogs) return;
  const SEL = '[aria-modal="true"]';
  const FOC = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), '
            + 'textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';
  const open = [];                                 // [{el, opener}], the top-most last
  const history = [];                              // the elements focus was on, newest last (to find a dialog's opener)

  // a window that is closing is still drawn while it fades: it counts as closed
  const shown = (el) => el.isConnected && !el.hidden && (el.tagName !== "DIALOG" || el.open) && el.getAttribute("aria-hidden") !== "true"
    && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  const visible = (n) => n.getClientRects().length > 0 && !n.closest("[hidden]");
  const focusables = (el) => [...el.querySelectorAll(FOC)].filter((n) => visible(n) && !(n.tabIndex < 0));      // the tabs that are not chosen are no stop: as the last one, Tab would leave the window
  const closeButton = (el) => el.querySelector('[aria-label^="Close"], [data-close], button[id$="Close"]')
    || [...el.querySelectorAll("button")].find((b) => /^\s*(cancel|close)\s*$/i.test(b.textContent));
  const focus = (n) => { try { n.focus({ preventScroll: true }); } catch { /* not focusable */ } };

  document.addEventListener("focusin", (e) => {
    history.push(e.target);
    if (history.length > 20) history.shift();
  }, true);

  /* the page behind a window holds still; where it had a scroll bar, its place stays free, so nothing moves aside */
  function hold() {
    const root = document.documentElement, held = open.some((d) => d.el.matches(".pop, .cl-top"));
    if (held === root.classList.contains("pop-held")) return;
    root.classList.toggle("pop-bar", held && window.innerWidth > root.clientWidth); root.classList.toggle("pop-held", held);
  }

  function sync() {
    const now = [...document.querySelectorAll(SEL)].filter(shown);
    for (let i = open.length - 1; i >= 0; i--) {   // closed since the last look
      const d = open[i];
      if (now.includes(d.el)) continue;
      open.splice(i, 1);
      const a = document.activeElement;
      if (!a || a === document.body || !a.isConnected || d.el.contains(a)) {
        const under = open.length ? open[open.length - 1].el : null;
        const back = d.opener && d.opener.isConnected && visible(d.opener) && (!under || under.contains(d.opener))
          ? d.opener : (under ? focusables(under)[0] : null);
        if (back) focus(back);
      }
    }
    for (const el of now) {                        // opened since the last look
      if (open.some((d) => d.el === el)) continue;
      const opener = [...history].reverse().find((n) => n.isConnected && !el.contains(n) && n !== document.body) || null;
      open.push({ el, opener }); dress(el);
      setTimeout(() => {                           // after the page's own focus call, if it makes one
        if (!shown(el) || el.contains(document.activeElement)) return;
        const first = focusables(el)[0];
        if (first) focus(first);
        else { if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1"); focus(el); }
      }, 80);
    }
    hold();
  }

  let queued = false;
  const later = () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; sync(); }); } };
  new MutationObserver(later).observe(document.documentElement, {
    subtree: true, childList: true, attributes: true, attributeFilter: ["hidden", "class", "style", "aria-hidden", "aria-modal", "open"],
  });

  document.addEventListener("keydown", (e) => {
    if (!open.length) return;
    const top = open[open.length - 1].el;
    if (e.key === "Tab") {
      const f = focusables(top);
      if (!f.length) { e.preventDefault(); return; }
      const first = f[0], last = f[f.length - 1], a = document.activeElement;
      if (!top.contains(a)) { e.preventDefault(); focus(e.shiftKey ? last : first); }
      else if (e.shiftKey && a === first) { e.preventDefault(); focus(last); }
      else if (!e.shiftKey && a === last) { e.preventDefault(); focus(first); }
    } else if (e.key === "Escape" && open.length > 1) {
      const btn = closeButton(top);
      if (btn) { e.preventDefault(); e.stopImmediatePropagation(); btn.click(); }
    }
  }, true);

  // one dialog and a page that does not close it on Escape (the password prompts): after the page had its turn, its own
  // Cancel or Close button is pressed. A dialog the page already closed on Escape is gone by then, so nothing happens twice.
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || open.length !== 1) return;
    const top = open[0].el;
    setTimeout(() => { if (!e.defaultPrevented && shown(top) && open.length === 1 && open[0].el === top) closeButton(top)?.click(); }, 60);
  });

  // only pop-body, between the head and the buttons, scrolls: the keys that scroll do it also from the head, the buttons and the window
  document.addEventListener("keydown", (e) => {
    const top = open.at(-1)?.el, a = document.activeElement, part = top?.querySelector(".pop-body");
    if (!part || e.defaultPrevented || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey || !top.contains(a) || part.contains(a) || a.matches("input, select, textarea")) return;
    const page = part.clientHeight * 0.9, end = part.scrollHeight;
    const by = { ArrowUp: -40, ArrowDown: 40, PageUp: -page, PageDown: page, Home: -end, End: end }[e.key];
    if (by) { e.preventDefault(); part.scrollBy({ top: by, behavior: "instant" }); }      // the same in every window, also where a jump inside it glides
  });

  // ---- the window itself. Classes (app.css): "pop" with pop-s (a question), pop-m (guided steps), none (details) or
  // pop-w (a wide table); in it the head, "pop-body" (all that scrolls) and pop-foot or m-foot (the buttons); pop-in: the body has the
  // shared room at its sides; "pop-back": what dims the page.
  // A window that stays in the page opens and closes by its hidden attribute, and its backdrop's; one that is built and
  // thrown away by show() and leave(). Both only show and hide: what a window asks, keeps or empties is its own affair
  const ICONS = {
    ask: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9.5 9.5a2.5 2.5 0 1 1 3.6 2.2c-.8.4-1.1.9-1.1 1.8M12 16.5v.01",
    warn: "M12 4l9 16H3zM12 10v4M12 17v.01", lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2.5",
    shield: "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM9 12l2.2 2.2L15.4 10", activity: "M3 12h4l3-8 4 16 3-8h4",
    search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM16 16l5 5", chart: "M4 20V10M10 20V4M16 20v-7M21 20H3",
    book: "M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3zM5 17a3 3 0 0 1 3-3h11", note: "M5 4h14v11l-5 5H5zM14 20v-5h5M9 9h6M9 13h3",
    code: "M9 7l-5 5 5 5M15 7l5 5-5 5", image: "M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15.5 9v.01", host: "M4 5h16v6H4zM4 13h16v6H4zM8 8v.01M8 16v.01",
    globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18", steps: "M4 6h3v3H4zM4 15h3v3H4zM11 7.5h9M11 16.5h9",
  };
  function drawn(name) {
    const ns = "http://www.w3.org/2000/svg", s = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
    s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true"); p.setAttribute("d", ICONS[name] || ICONS.ask); s.append(p); return s;
  }
  /* the icons of a head that a template or a page script wrote: <span class="pop-ic" data-ic="lock"></span> */
  function dress(box) { for (const t of box.querySelectorAll(".pop-ic[data-ic]")) if (!t.firstElementChild) t.append(drawn(t.dataset.ic)); }
  /* the head: icon, small line, title, round Close. Text is set as text. -> {head, name: the title, x: the Close button} */
  function head({ kind, title, id, icon, tone, close }) {
    const make = (t, c, words) => { const e = document.createElement(t); e.className = c; if (words) e.textContent = words; return e; };
    const h = make("header", "m-head"), ic = make("span", `pop-ic ${tone || ""}`), t = make("div", "m-title"), name = make("h2", "", title), x = make("button", "icon-btn");
    ic.append(drawn(icon)); if (id) name.id = id; t.append(make("div", "m-kicker", kind), name);
    x.type = "button"; x.setAttribute("aria-label", close || "Close"); x.append(window.LGLoader.closeIcon()); h.append(ic, t, x);
    return { head: h, name, x };
  }
  /* puts a window, and its backdrop if it has one, on the page. A <dialog> lies above every other window */
  function show(box, back) {
    if (back) document.body.append(back);
    document.body.append(box); if (box.tagName === "DIALOG") box.showModal();
    window.LGDialogs.sync();
  }
  /* closed at once for the page and the keyboard; what is seen of it fades, then it is taken out */
  function leave(...parts) {
    const wait = window.LGDialogs.wait && !still() ? window.LGDialogs.wait : 0;
    for (const e of parts) {
      if (e.open) e.close(); else if (e.tagName !== "DIALOG") e.hidden = true;
      e.inert = true; if (wait) setTimeout(() => e.remove(), wait); else e.remove();
    }
  }
  const still = () => document.documentElement.classList.contains("lite") || window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const windows = { head, show, leave, wait: 150 };      // wait: --pop-out in app.css

  /* the field for a key, which is no password: the dots are drawn by its style, so that the browser and password managers offer
     no saved password in it and do not ask to save the key. Where they cannot be drawn it stays a password field, never readable */
  function secret(i) {
    const dots = Boolean(window.CSS?.supports?.("-webkit-text-security", "disc"));
    i.type = dots ? "text" : "password"; i.autocomplete = dots ? "off" : "new-password"; i.spellcheck = false; i.autocapitalize = "none";
    if (dots) i.style.setProperty("-webkit-text-security", "disc");
    Object.assign(i.dataset, { secret: "", "1pIgnore": "true", lpignore: "true", bwignore: "true", formType: "other" });
    return i;
  }

  window.LGDialogs = { open: () => open.map((d) => d.el), sync, secret, ...windows };
  sync();
})();
