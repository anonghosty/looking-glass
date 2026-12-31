/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · pointing at things, for any page (with css/motion.css).
   A part of the page says what it is: node.lgTip = (event) => ({t, sub, big: [number, word], rows: [[colour, name, value]], act}).
   lgLive = true: asked again while the pointer moves over it; lgOut(): the pointer left it. One small window for all, beside the
   pointer; every text is set as text. A card with the class lg-lit gets a soft light under the pointer.
   LGMotion.whenFree(box, draw): a part the pointer or the keyboard is in is not drawn anew under it; it waits until they leave.
   LGMotion.keep(draw, root): draws a part anew and keeps the scroll position, the keyboard and the caret where they were.
   LGMotion.dropdown(select): the platform's own drop-down (lg-select.js) instead of the browser's list, for a select that is in its place.
   LGMotion.still(): nothing may move (reduced motion, Lite display). Touch and keyboard get none of this: what the window says
   must also stand on the page or in the part's own name. */
(() => {
  "use strict";
  const make = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const still = () => reduced.matches || document.documentElement.classList.contains("lite");

  const tip = make("div", "lg-tip"); tip.setAttribute("aria-hidden", "true");
  let of = null, at = [0, 0], to = [0, 0], running = 0;
  function tipRows(rows) {
    const d = make("dl");
    for (const [colour, name, value] of rows) {
      const t = make("dt");
      if (colour) { const i = make("i"); i.style.background = colour; t.append(i); }
      t.append(name); d.append(t, make("dd", null, value));
    }
    return d;
  }
  function fillTip(o) {
    tip.replaceChildren(make("p", "lg-tip-t", o.t));
    if (o.sub) tip.append(make("p", "sub", o.sub));
    if (o.big) { const p = make("p", "big"); p.append(make("b", null, o.big[0]), o.big[1]); tip.append(p); }
    if (o.rows?.length) tip.append(tipRows(o.rows));
    if (o.act) tip.append(make("p", "act", o.act));
  }
  function moveTip(x, y) {
    const w = tip.offsetWidth, h = tip.offsetHeight;
    const left = x + 14 + w > window.innerWidth - 10 ? x - w - 18 : x + 14, top = y + 14 + h > window.innerHeight - 10 ? y - h - 14 : y + 14;
    to = [Math.max(8, left), Math.max(8, top)];
  }
  function glide() {
    const k = still() ? 1 : 0.3;
    at = at.map((v, i) => v + (to[i] - v) * k);
    tip.style.transform = `translate3d(${at[0].toFixed(1)}px,${at[1].toFixed(1)}px,0)`;
    running = Math.hypot(to[0] - at[0], to[1] - at[1]) > 0.3 ? requestAnimationFrame(glide) : 0;
  }
  function off() { of?.lgOut?.(); of = null; tip.classList.remove("on"); }
  function spotlight(card, ev) {
    if (!card.querySelector(":scope > .lg-spot")) { const i = make("i", "lg-spot"); i.setAttribute("aria-hidden", "true"); card.append(i); }
    const b = card.getBoundingClientRect();
    card.style.setProperty("--mx", `${ev.clientX - b.left}px`); card.style.setProperty("--my", `${ev.clientY - b.top}px`);
  }
  function telling(node) {
    let n = node;
    while (n && !n.lgTip) n = n.parentElement;
    return n;
  }
  function move(ev) {
    if (ev.pointerType === "touch") return;
    const card = ev.target.closest?.(".lg-lit"), n = telling(ev.target);
    if (card && !still()) spotlight(card, ev);
    if (!n) { if (of) off(); return; }
    const first = !of;
    if (n !== of || n.lgLive) {
      if (n !== of) of?.lgOut?.();
      of = n;
      const o = n.lgTip(ev);
      if (!o) { off(); return; }
      if (!tip.isConnected) document.body.append(tip);
      fillTip(o);
    }
    moveTip(ev.clientX, ev.clientY);
    if (first) at = [...to];
    tip.classList.add("on");
    if (!running) running = requestAnimationFrame(glide);
  }
  document.addEventListener("pointermove", move);
  for (const name of ["scroll", "pointerdown", "blur"]) window.addEventListener(name, off, { capture: true, passive: true });
  document.documentElement.addEventListener("pointerleave", off);

  const waiting = new Map();
  // typing, choosing, or going through it with the keys; after a mere press with the mouse the page puts the focus back itself
  const held = (e) => e.matches("input, select, textarea, :focus-visible");
  const busy = (box) => box.matches(":hover") || !!box.querySelector(".lgs.open") || (box.contains(document.activeElement) && held(document.activeElement));
  function release(box) {
    if (busy(box)) return;
    const draw = waiting.get(box); waiting.delete(box);
    box.removeEventListener("pointerleave", box.lgFree); box.removeEventListener("focusout", box.lgFree);
    if (draw) draw();
  }
  function whenFree(box, draw) {
    if (!busy(box)) { waiting.set(box, draw); release(box); return; }
    if (!waiting.has(box)) {
      box.lgFree = () => setTimeout(() => release(box), 0);      // after the leaving itself: the focus stands in its new place then
      box.addEventListener("pointerleave", box.lgFree); box.addEventListener("focusout", box.lgFree);
    }
    waiting.set(box, draw);
  }
  /* A press never throws the reader back to the top: draw() may replace any part of the page, or of the window `root`, and what the
     reader looks at stays where it is on the screen: the pressed control (found again by its data-k), its section when it is gone, or else the
     section at the top of the view; a page at its very top stays there. The keyboard and the place in a text field stay too. */
  const byKey = (root, key) => [...root.querySelectorAll("[data-k]")].find((x) => x.dataset.k === key);
  function inSight(e) { const b = e.getBoundingClientRect(); return b.height > 0 && b.bottom > 0 && b.top < window.innerHeight; }
  function spotOf(root, now, key) {
    if (key && inSight(now)) {      // the section it stands in: for when the control itself is gone afterwards
      const home = now.closest("section[id]"), house = home && home !== root && root.contains(home) ? home : null;
      return { top: now.getBoundingClientRect().top, find: () => (now.isConnected ? now : byKey(root, key)), house, houseTop: house?.getBoundingClientRect().top };
    }
    if ((root === document ? document.scrollingElement : root).scrollTop <= 0) return { top: null, find: () => null };      // the first answer fills the head of the page: nobody is moved down past it
    const s = [...root.querySelectorAll("section[id]")].find((x) => x.getBoundingClientRect().bottom > 90);
    return { top: s?.getBoundingClientRect().top, find: () => s };
  }
  function keep(draw, root) {
    const scroller = root || document.scrollingElement, within = root || document, focused = document.activeElement, now = within.contains(focused) ? focused : null;
    const key = now?.dataset?.k, caret = typeof now?.selectionStart === "number" ? [now.selectionStart, now.selectionEnd] : null, was = scroller.scrollTop, spot = spotOf(within, now, key);
    draw();
    if (!root) document.body.style.minHeight = "";
    const back = () => {      // how far it still is from its place
      let n = spot.find() || (key && byKey(within, key)), top = spot.top;
      if (!n?.isConnected && spot.house) { n = spot.house; top = spot.houseTop; }
      if (!n?.isConnected || top == null) { scroller.scrollTop = was; return 0; }
      scroller.scrollTop += n.getBoundingClientRect().top - top; return n.getBoundingClientRect().top - top;
    };
    if (key && !now.isConnected) {
      const again = byKey(within, key); again?.focus({ preventScroll: true });
      if (caret && again?.setSelectionRange) again.setSelectionRange(...caret);
    }
    const short = back();
    if (!root && short > 1) { document.body.style.minHeight = `${Math.ceil(scroller.scrollHeight + short)}px`; back(); }      // the page became too short to stand where it stood
  }
  /* the button of a drop-down takes the key of its select, so the keyboard comes back to it when the page is drawn anew */
  function dropdown(s) {
    window.LGSelect?.enhance(s);
    const b = s.closest(".lgs")?.querySelector("button");
    if (b && s.dataset.k) { b.dataset.k = s.dataset.k; delete s.dataset.k; }
  }
  window.LGMotion = { whenFree, keep, dropdown, still, off };
})();
