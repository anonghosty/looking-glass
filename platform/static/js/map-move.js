/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · how every map of the platform is moved: the wheel and a pinch zoom at the pointer, a drag moves with a soft run-out, a
   double click zooms in and with Shift out, + and - and the arrow keys do the same. Nothing is fetched for it.

   LGMapMove.on(svg, {W, H, zoom(px, py, factor), pan(dx, dy), press}) -> {by(factor, [px, py]), stop()}: once for each svg, before the
   map's own click listeners. All lengths are in the units of the viewBox 0 0 W H; the map keeps its view and its limits itself. press: what
   a click opens; a double click there is one press and no zoom. A drag or a pinch never arrives as a click.
   LGMapMove.tools({zoomIn, zoomOut, reset}, cls) -> the three buttons. Reduced motion and the Lite display: no gliding. */
(() => {
  "use strict";
  const DRAG = { mouse: 4, touch: 10 }, HALT = 60, SOFT = 170, SLOW = .02, GLIDE = .24, WHEEL = .0032, MOST = 240, KEY = 60, STEP = 1.5;
  const KEYS = { "+": STEP, "=": STEP, "-": 1 / STEP }, ARROWS = { ArrowLeft: [KEY, 0], ArrowRight: [-KEY, 0], ArrowUp: [0, KEY], ArrowDown: [0, -KEY] };
  const LINES = [1, 24, 400];      // a wheel that counts in pixels, lines or pages; DRAG: pixels on the screen, a hand is never quite still
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const calm = () => reduced.matches || document.documentElement.classList.contains("lite");
  const far = ([a, b]) => Math.hypot(a[0] - b[0], a[1] - b[1]);

  function on(svg, { W, H, zoom, pan, press = "[role=button], .go" }) {
    const fingers = new Map();
    let left = 0, at = [W / 2, H / 2], gliding = 0, sliding = 0, dragged = false, speed = [0, 0], last = 0, span = 0, pressed = false;
    const scaleOf = (b) => Math.max(W / b.width, H / b.height);
    /* where the pointer is in the viewBox: the drawing stands in the middle of a box of another form */
    function spot(ev) {
      const b = svg.getBoundingClientRect(), k = scaleOf(b);
      return [(ev.clientX - b.left - (b.width - W / k) / 2) * k, (ev.clientY - b.top - (b.height - H / k) / 2) * k];
    }

    // ---- zooming, gently
    function soften() {
      if (!svg.isConnected || Math.abs(left) < .002) { gliding = 0; left = 0; return; }
      const now = left * GLIDE; left -= now; zoom(...at, Math.exp(now)); gliding = requestAnimationFrame(soften);
    }
    function by(factor, point) {
      cancelAnimationFrame(sliding); at = point || [W / 2, H / 2];
      if (calm()) { zoom(...at, factor); return; }
      left += Math.log(factor); if (!gliding) gliding = requestAnimationFrame(soften);
    }
    function stop() { left = 0; cancelAnimationFrame(gliding); cancelAnimationFrame(sliding); gliding = 0; }
    svg.addEventListener("wheel", (ev) => {
      ev.preventDefault(); const turned = ev.deltaY * (LINES[ev.deltaMode] || 1) * (ev.ctrlKey ? 4 : 1);      // with Ctrl: the pinch of a touch pad
      by(Math.exp(-Math.max(-MOST, Math.min(MOST, turned)) * WHEEL), spot(ev));
    }, { passive: false });

    // ---- one finger or the mouse moves, two fingers zoom
    /* the svg itself hears the finger from here on: what was under it is drawn anew meanwhile */
    function hold(id) { if (!svg.hasPointerCapture(id)) svg.setPointerCapture(id); svg.classList.add("moving"); svg.style.cursor = "grabbing"; }
    svg.addEventListener("pointerdown", (ev) => {
      if (ev.button || fingers.size > 1) return;
      stop(); fingers.set(ev.pointerId, spot(ev)); speed = [0, 0]; last = performance.now(); if (fingers.size === 1) { dragged = false; return; }
      span = far([...fingers.values()]); dragged = true; for (const id of fingers.keys()) hold(id);
    });
    function drag(id, to, dx, dy, kind) {
      if (!dragged && Math.hypot(dx, dy) / scaleOf(svg.getBoundingClientRect()) < (DRAG[kind] || DRAG.mouse)) return;      // its place stays the first one: nothing of the way is lost
      dragged = true; hold(id); pan(dx, dy); const now = performance.now(), took = Math.max(1, now - last); speed = [dx / took, dy / took]; last = now; fingers.set(id, to);
    }
    function pinch(id, to, dx, dy) {
      fingers.set(id, to); const [a, b] = [...fingers.values()], now = far([a, b]);
      if (span > 0 && now > 0) zoom((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, now / span);
      pan(dx / 2, dy / 2); span = now;
    }
    svg.addEventListener("pointermove", (ev) => {
      const from = fingers.get(ev.pointerId); if (!from) return;
      const to = spot(ev); (fingers.size === 1 ? drag : pinch)(ev.pointerId, to, to[0] - from[0], to[1] - from[1], ev.pointerType);
    });
    function slide() {
      let before = performance.now();
      const onward = (now) => {
        const took = Math.max(0, Math.min(40, now - before)); before = now; speed = speed.map((v) => v * Math.exp(-took / SOFT));
        if (!svg.isConnected || Math.hypot(...speed) < SLOW) return;
        pan(speed[0] * took, speed[1] * took); sliding = requestAnimationFrame(onward);
      };
      sliding = requestAnimationFrame(onward);
    }
    function lift(ev) {
      if (!fingers.delete(ev.pointerId) || fingers.size) return;
      svg.classList.remove("moving"); svg.style.cursor = "grab";
      if (dragged && !calm() && performance.now() - last <= HALT) slide();
      setTimeout(() => { if (!fingers.size) dragged = false; }, HALT);      // the click of this drag comes before that
    }
    for (const name of ["pointerup", "pointercancel"]) svg.addEventListener(name, lift);
    svg.addEventListener("pointerleave", (ev) => { if (!svg.hasPointerCapture(ev.pointerId)) lift(ev); });

    // ---- what is a click and what is not
    svg.addEventListener("click", (ev) => {
      if (dragged || ev.detail > 1) { ev.stopImmediatePropagation(); ev.preventDefault(); return; }
      pressed = !!ev.target.closest(press);
    }, true);
    svg.addEventListener("dblclick", (ev) => { ev.preventDefault(); if (!pressed) by(ev.shiftKey ? .5 : 2, spot(ev)); });

    // ---- the keys: + and - everywhere in the map, the arrows where nothing in it uses them itself
    svg.addEventListener("keydown", (ev) => {
      if (ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (KEYS[ev.key]) by(KEYS[ev.key]); else if (ARROWS[ev.key]) { stop(); pan(...ARROWS[ev.key]); } else return;
      ev.preventDefault();
    });
    svg.setAttribute("tabindex", "0"); svg.classList.add("mapmove"); svg.style.cursor = "grab"; svg.style.touchAction = "none"; svg.style.userSelect = "none";
    return { by, stop };
  }

  function tools({ zoomIn, zoomOut, reset }, cls) {
    return [["+", "Zoom in", zoomIn], ["−", "Zoom out", zoomOut], ["⟲", "Reset the view", reset]].map(([sign, name, go]) => {
      const b = document.createElement("button"); b.type = "button"; b.className = cls || ""; b.textContent = sign; b.title = name; b.dataset.k = `map ${name}`;
      b.setAttribute("aria-label", name); b.addEventListener("click", go); return b;
    });
  }
  window.LGMapMove = { on, tools };
})();
