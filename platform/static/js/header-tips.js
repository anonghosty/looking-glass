/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · hover labels on the header and portal buttons (the user, 2026-11-19: "when you hover in a portal it
   should say what the button is"). The browser's own tooltip (title) comes late and not on every system; this shows
   the button's name at once, under it, on hover and on keyboard focus, on every page. The name is the button's
   aria-label, else its title's first sentence, else its text. Nothing is fetched; the label is plain text. */
(() => {
  const SEL = ".hud-right a, .hud-right button, .intro-gear-row a, .intro-gear-row button, .mg-top-actions a, " +
    ".mg-top-actions button, .lg-nav a, .lg-nav button, .nav-ic, .brand-btn, .icon-btn";
  let tip = null, cur = null;
  const nameOf = (b) => {
    const a = (b.getAttribute("aria-label") || "").trim();
    if (a) return a;
    const t = (b.getAttribute("title") || b.dataset.lgTitle || "").trim();
    if (t) return t.split(/[.:]\s/)[0].replace(/[.:]$/, "");
    return (b.textContent || "").replace(/\s+/g, " ").trim();
  };
  function show(b) {
    const name = nameOf(b);
    if (!name) return;
    if (!tip) { tip = document.createElement("div"); tip.className = "lg-htip"; tip.setAttribute("role", "tooltip"); tip.id = "lgHtip"; }
    (b.closest("dialog[open]") || document.body).append(tip);      // in the question window, which lies above the page (confirm-list.js)
    // the browser's late tooltip would repeat it: kept aside while ours shows, put back after
    if (b.hasAttribute("title")) { b.dataset.lgTitle = b.getAttribute("title"); b.removeAttribute("title"); }
    if (!b.getAttribute("aria-label") && !b.textContent.trim()) b.setAttribute("aria-label", name);
    tip.textContent = name; tip.hidden = false; cur = b;
    const r = b.getBoundingClientRect(), w = tip.offsetWidth;
    tip.style.left = `${Math.max(6, Math.min(innerWidth - w - 6, r.left + r.width / 2 - w / 2))}px`;
    tip.style.top = `${r.bottom + 6}px`;
  }
  function hide() {
    // the browser's tooltip text back, unless the page gave the button a new one meanwhile (the bell's count)
    if (cur && cur.dataset.lgTitle != null) { if (!cur.hasAttribute("title")) cur.setAttribute("title", cur.dataset.lgTitle); delete cur.dataset.lgTitle; }
    cur = null; if (tip) tip.hidden = true;
  }
  const target = (e) => e.target.closest?.(SEL);
  // an Escape that closes a window over a button makes the browser send a mouseover to that button though the mouse did not
  // move: no label then either, or the next Escape would close the label instead of the layer under it
  const spot = (e) => `${e.clientX},${e.clientY}`;
  let mouse = "", rest = "";                       // where the mouse is; where it was at the last Escape or press
  document.addEventListener("mousemove", (e) => { mouse = spot(e); }, { capture: true, passive: true });
  document.addEventListener("click", () => { rest = mouse; }, true);      // nor for what a press puts under the mouse, such as a window's Close
  document.addEventListener("mouseover", (e) => {
    mouse = spot(e);
    if (mouse === rest) return;
    rest = "";
    const b = target(e); if (b && b !== cur) { hide(); show(b); }
  });
  document.addEventListener("mouseout", (e) => { const b = target(e); if (b && b === cur && !b.contains(e.relatedTarget)) hide(); });
  // focus put back on a button by an Escape that closed something (the bell, a menu) shows no label: the next Escape
  // must reach the layer under it, not a label that just appeared (n20d)
  let escAt = -1e9;
  addEventListener("keydown", (e) => { if (e.key === "Escape") { escAt = performance.now(); rest = mouse; } }, true);
  document.addEventListener("focusin", (e) => {
    const b = target(e); if (!b) return;
    hide(); if (b.matches(":focus-visible") && performance.now() - escAt > 100) show(b);
  });
  document.addEventListener("focusout", hide);
  // Escape dismisses a showing label and is used up by it (n20d: one Escape, one layer); first (capture)
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || e.defaultPrevented || !tip || tip.hidden || !tip.isConnected) return;     // gone with its window: nothing showing
    e.preventDefault(); hide();
  }, true);
  addEventListener("scroll", hide, true);
})();

/* The header's grouped menus (_page_nav.html; item 8 phase 1, 2026-12-08). Each is a <details>: it opens and closes
   with a click, Enter or Space without any script. This keeps one open at a time, and closes it on Escape (focus back
   on its button) or a click anywhere else. Nothing is fetched. */
(() => {
  const menus = () => document.querySelectorAll("details.nav-menu");
  document.addEventListener("toggle", (e) => {
    const d = e.target;
    if (!(d instanceof HTMLDetailsElement) || !d.classList.contains("nav-menu") || !d.open) return;
    for (const m of menus()) if (m !== d) m.open = false;
  }, true);
  document.addEventListener("click", (e) => {
    for (const m of menus()) if (m.open && !m.contains(e.target)) m.open = false;
  });
  // first (capture), and used up when it closed a menu (n20d: one Escape, one layer)
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || e.defaultPrevented) return;
    for (const m of menus()) {
      if (!m.open) continue;
      m.open = false; e.preventDefault();
      const s = m.querySelector("summary");
      if (s) s.focus();
    }
  }, true);
})();
