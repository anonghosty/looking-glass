/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the project's contributors */
/* Dropdowns in the platform's own design (instead of the browser's plain lists).
   Any <select class="lg-enhance"> becomes a styled button with a dark list, a search box for long lists, a tick on the
   current choice and full keyboard use (arrows, Home/End, Enter, Escape, typing to search). The real <select> stays in
   the page, hidden, and keeps the value: code that reads it, sets it or listens to "change" works unchanged.
   Options: data-caption="Region" shows a small caption above the value. */
(() => {
  "use strict";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  let open = null;                                   // the list that is open
  let byTouch = false;                               // the last press was a finger or a pen, not the mouse

  function label(sel) {
    const o = sel.options[sel.selectedIndex];
    return o ? o.textContent : "";
  }
  function sync(sel) {
    const ui = sel._lgs; if (!ui) return;
    ui.value.textContent = label(sel);
    ui.btn.classList.toggle("set", !!sel.value);
    ui.btn.disabled = sel.disabled;
    // the select's own tooltip when it has one (a pattern kind explains the chosen kind), else its name and value
    ui.btn.title = sel.title || `${sel.dataset.caption || sel.getAttribute("aria-label") || ""}${sel.dataset.caption || sel.getAttribute("aria-label") ? ": " : ""}${label(sel)}`;
  }

  // n20c (the user: "the same timing everywhere"): the list fades out (app.css .lgs-closing, 120 ms). It is closed in
  // meaning at once (aria-expanded, no focus, no clicks) and always removed: on animationend or by the timer. Each
  // opening makes a new list, so a closing one can never be reused or left half-shown. Reduced motion or Lite display:
  // removed at once.
  const calm = () => !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches)
    || document.documentElement.classList.contains("lite");
  function fadeOut(pop) {
    if (calm()) { pop.remove(); return; }
    pop.inert = true; pop.classList.add("lgs-closing");
    const gone = () => pop.remove();
    pop.addEventListener("animationend", gone, { once: true });
    setTimeout(gone, 200);
  }
  function close(focusBack) {
    if (!open) return;
    const { pop, sel } = open;
    open = null;
    sel._lgs.btn.setAttribute("aria-expanded", "false"); sel._lgs.wrap.classList.remove("open");
    if (focusBack) sel._lgs.btn.focus();
    fadeOut(pop);
  }

  function choose(sel, value) {
    if (sel.value !== value) {
      sel.value = value;
      sel.dispatchEvent(new Event("input", { bubbles: true }));
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    }
    sync(sel); close(true);
  }

  // under the button (or above when there is no room), at least as wide as the button. Opened by touch, the list stays
  // inside what the keyboard leaves in view (visualViewport)
  function place() {
    const { sel, pop, touch } = open, r = sel._lgs.btn.getBoundingClientRect(), vw = document.documentElement.clientWidth;
    const seen = touch ? window.visualViewport : null, top = seen ? seen.offsetTop : 0, vh = seen ? top + seen.height : window.innerHeight;
    pop.style.minWidth = `${Math.max(r.width, 200)}px`;
    if (seen) pop.style.maxHeight = `${Math.min(340, seen.height - 16)}px`;
    const pw = pop.offsetWidth, ph = Math.min(pop.offsetHeight, 340);
    const below = vh - r.bottom > ph + 12 || r.top - top < ph + 12, y = below ? r.bottom + 6 : r.top - ph - 6;
    pop.style.left = `${Math.max(8, Math.min(r.left, vw - pw - 8))}px`;
    pop.style.top = `${seen ? Math.max(top + 8, Math.min(y, vh - ph - 8)) : y}px`;
  }

  function openList(sel, touch = false) {
    if (open && open.sel === sel) { close(true); return; }
    close(false);
    const ui = sel._lgs, opts = [...sel.options];
    const pop = el("div", "lgs-pop"); pop.setAttribute("role", "listbox");
    const search = opts.length > 8 ? el("input", "lgs-search") : null;
    if (search) { search.type = "search"; search.placeholder = "Search…"; search.setAttribute("aria-label", "Search the list"); pop.append(search); }
    const list = el("div", "lgs-list"); pop.append(list);
    let items = [];
    const draw = (q) => {
      list.replaceChildren(); items = [];
      for (const o of opts) {
        if (q && !o.textContent.toLowerCase().includes(q) && o.value !== "") continue;
        const b = el("button", `lgs-opt${o.value === sel.value ? " on" : ""}`); b.type = "button"; b.setAttribute("role", "option");
        b.setAttribute("aria-selected", String(o.value === sel.value)); b.dataset.value = o.value;
        if (o.title) b.title = o.title;                 // an option's explanation stays (2026-11-20)
        b.append(el("span", null, o.textContent), el("i", null, o.value === sel.value ? "✓" : ""));
        b.addEventListener("click", () => choose(sel, o.value));
        list.append(b); items.push(b);
      }
      if (!items.length) list.append(el("p", "lgs-none", "Nothing matches."));
    };
    draw("");
    (sel.closest("dialog[open]") || document.body).append(pop);      // under a window opened with showModal the page takes no click or key
    open = { sel, pop, touch, width: document.documentElement.clientWidth, outside: false };
    place();
    ui.btn.setAttribute("aria-expanded", "true"); ui.wrap.classList.add("open");
    const current = items.find((b) => b.classList.contains("on")) || items[0];
    current?.scrollIntoView({ block: "nearest" });
    (touch ? current : search || current)?.focus();     // a cursor in the search would open the touch keyboard at once
    const move = (d) => {
      const i = items.indexOf(document.activeElement);
      const n = i < 0 ? (d > 0 ? 0 : items.length - 1) : Math.max(0, Math.min(items.length - 1, i + d));
      items[n]?.focus();
    };
    pop.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); if (items.indexOf(document.activeElement) <= 0 && search) search.focus(); else move(-1); }
      else if (e.key === "Home") { e.preventDefault(); items[0]?.focus(); }
      else if (e.key === "End") { e.preventDefault(); items[items.length - 1]?.focus(); }
      else if (e.key === "Escape") { e.preventDefault(); close(true); }
      else if (e.key === "Tab") { close(false); }
      // Enter in the search: the first match. The empty option ("All", "Any") always stays in the list, so it is passed
      // over; a list without one starts with the first match (2026-11-27 audit: "Niger" chose Nigeria, the second)
      else if (e.key === "Enter" && document.activeElement === search && items[0]) {
        e.preventDefault();
        const hit = search.value.trim() ? items.find((b) => b.dataset.value !== "") || items[0] : items[0];
        choose(sel, hit.dataset.value);
      }
    });
    search?.addEventListener("input", () => draw(search.value.trim().toLowerCase()));
  }

  function enhance(sel) {
    if (sel._lgs || sel.multiple) return;
    const wrap = el("span", `lgs${sel.dataset.caption ? " captioned" : ""}`);
    for (const c of sel.classList) if (c !== "lg-enhance") wrap.classList.add(`lgs-${c}`);
    const btn = el("button", "lgs-btn"); btn.type = "button";
    btn.setAttribute("aria-haspopup", "listbox"); btn.setAttribute("aria-expanded", "false");
    const name = sel.getAttribute("aria-label") || sel.dataset.caption || sel.labels?.[0]?.textContent?.trim();
    if (name) btn.setAttribute("aria-label", name);
    const body = el("span", "lgs-body");
    if (sel.dataset.caption) body.append(el("small", null, sel.dataset.caption));
    const value = el("span", "lgs-value");
    body.append(value);
    btn.append(body, el("span", "lgs-chev", ""));
    sel.parentNode.insertBefore(wrap, sel);
    wrap.append(btn, sel);
    sel.classList.add("lgs-native"); sel.tabIndex = -1; sel.setAttribute("aria-hidden", "true");
    sel._lgs = { wrap, btn, value };
    btn.addEventListener("click", () => openList(sel, byTouch));
    btn.addEventListener("keydown", (e) => { if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) { e.preventDefault(); openList(sel); } });
    sel.addEventListener("change", () => sync(sel));
    // code that focuses the select (a picker asking for a choice) reaches the visible button
    sel.addEventListener("focus", () => btn.focus());
    // options, value, disabled or the tooltip replaced by code: follow
    new MutationObserver(() => sync(sel)).observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "title"] });
    for (const prop of ["value", "selectedIndex"]) {
      const desc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, prop);
      Object.defineProperty(sel, prop, { configurable: true, get() { return desc.get.call(this); }, set(v) { desc.set.call(this, v); sync(this); } });
    }
    sync(sel);
  }

  function scan(root) {
    (root.querySelectorAll ? root : document).querySelectorAll("select.lg-enhance").forEach(enhance);
    if (root.matches?.("select.lg-enhance")) enhance(root);
  }
  document.addEventListener("click", (e) => { if (open && !open.pop.contains(e.target) && !open.sel._lgs.wrap.contains(e.target)) close(false); }, true);
  document.addEventListener("pointerdown", (e) => {
    byTouch = e.pointerType === "touch" || e.pointerType === "pen";
    if (open) open.outside = !open.pop.contains(e.target);
  }, true);
  // a touch keyboard that opens or closes makes the window lower or higher and moves the page: the list is placed anew.
  // Anything else closes it: a turned device, the page moved by a finger, every resize or scroll with a mouse
  const moved = () => {
    if (open?.touch && !open.outside && open.width === document.documentElement.clientWidth) place(); else close(false);
  };
  window.addEventListener("resize", moved);
  document.addEventListener("scroll", (e) => { if (open && !open.pop.contains(e.target)) moved(); }, true);
  for (const what of ["resize", "scroll"]) window.visualViewport?.addEventListener(what, () => { if (open?.touch) moved(); });
  const start = () => {
    scan(document);
    new MutationObserver((ms) => { for (const m of ms) for (const n of m.addedNodes) if (n.nodeType === 1) scan(n); })
      .observe(document.body, { childList: true, subtree: true });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
  window.LGSelect = { enhance, sync, close };
})();
