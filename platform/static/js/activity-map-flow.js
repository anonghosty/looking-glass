/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: "Communications": a fine line from each host to this Looking Glass, and lights that run along it, the more the
   busier the host was in the period, in the colour of its most frequent kind of event. A host nobody has seen before is ringed.
   With reduced motion, or in the Lite display, one still picture. Nothing is drawn while the tab is hidden. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, G = B.geo;
  const LAP = 30, FLIGHT = 1.15, TAIL = 9, STEP = .012, MOST = 9, RINGS = 7, LABEL = 40;
  const FONT = "Inter, system-ui, sans-serif";

  function curve(a, b, seed) {
    const dx = b[0] - a[0], dy = b[1] - a[1], far = Math.hypot(dx, dy) || 1, up = Math.min(150, far * .3) * (.75 + (seed % 5) * .12), side = dx > 0 ? 1 : -1;
    return [(a[0] + b[0]) / 2 - (dy / far) * up * side, (a[1] + b[1]) / 2 - Math.abs(dx / far) * up - up * .15];
  }
  const along = (a, q, b, u) => [(1 - u) ** 2 * a[0] + 2 * (1 - u) * u * q[0] + u * u * b[0], (1 - u) ** 2 * a[1] + 2 * (1 - u) * u * q[1] + u * u * b[1]];
  const pulses = (n) => Math.min(MOST, 1 + Math.round(Math.log2(Math.max(1, n))));

  function mapFlow(canvas, view) {
    const c = canvas.getContext("2d"), ringed = new Map(); let hosts = [], home = null, words = ["Looking Glass", ""], on = false, going = false, time = 0, before = 0;
    canvas.width = view.W * 2; canvas.height = view.H * 2; canvas.setAttribute("aria-hidden", "true");

    function dot(at, r, colour, alpha) { c.globalAlpha = alpha; c.fillStyle = colour; c.beginPath(); c.arc(...at, r, 0, 7); c.fill(); }
    function ring(at, r, colour, alpha) { c.globalAlpha = alpha; c.strokeStyle = colour; c.lineWidth = 1; c.beginPath(); c.arc(...at, r, 0, 7); c.stroke(); }
    function light(a, q, b, u, colour) {
      c.strokeStyle = colour;
      for (let j = 0; j < TAIL; j++) {
        const from = u - (j + 1) * STEP, to = u - j * STEP; if (from < 0 || to > 1) continue;
        c.globalAlpha = 1 - j / TAIL; c.lineWidth = 1.1 * (1 - j / TAIL) + .25; c.beginPath(); c.moveTo(...along(a, q, b, from)); c.lineTo(...along(a, q, b, to)); c.stroke();
      }
      dot(along(a, q, b, u), .85, "#fff", 1);
    }
    function hostLine(h, end, moving) {
      const a = view.where(h), colour = K.kindOf(h.kind)[1], seed = G.hashOf(h.ip); dot(a, 1.6, colour, .9);
      const age = ringed.get(h.ip); if (moving && age != null) for (const late of [0, .6]) { const r = ((time - age + late) % 1.2) / 1.2; ring(a, 2 + 12 * r, colour, 1 - r); }
      if (age != null && time - age > RINGS) ringed.delete(h.ip);
      if (!end) return;
      const q = curve(a, end, seed); c.strokeStyle = colour; c.globalAlpha = .2; c.lineWidth = .5; c.beginPath(); c.moveTo(...a); c.quadraticCurveTo(...q, ...end); c.stroke();
      if (!moving) return;
      const n = pulses(h.n); for (let i = 0; i < n; i++) { const late = ((i + (seed % 97) / 97) * LAP) / n, u = ((time + LAP - late) % LAP) / FLIGHT; if (u <= 1) light(a, q, end, u, colour); }
    }
    function place(end) {
      const glow = c.createRadialGradient(...end, 0, ...end, 11), f = canvas.clientWidth && canvas.clientWidth < 560 ? 1.5 : .76, org = B.cut(words[1], LABEL - 1);
      glow.addColorStop(0, "rgba(120,170,255,.75)"); glow.addColorStop(1, "rgba(120,170,255,0)"); dot(end, 11, glow, 1); dot(end, 2.6, "#fff", 1); ring(end, 2.6, "#5b8def", 1);
      c.font = `600 ${12 * f}px ${FONT}`; const one = c.measureText(words[0]).width; c.font = `500 ${10 * f}px ${FONT}`; const wide = Math.max(one, c.measureText(org).width) + 20 * f, high = (org ? 36 : 22) * f;
      c.globalAlpha = .82; c.fillStyle = "rgba(20,38,82,.6)"; c.strokeStyle = "rgba(120,165,255,.4)"; c.lineWidth = .7; c.beginPath(); c.roundRect(end[0] - wide / 2, end[1] + 7, wide, high, 6); c.fill(); c.stroke();
      c.textAlign = "center"; if (org) { c.fillStyle = "#9aa3b8"; c.fillText(org, end[0], end[1] + 7 + 28.5 * f); }
      c.font = `600 ${12 * f}px ${FONT}`; c.fillStyle = "#fff"; c.fillText(words[0], end[0], end[1] + 7 + 15 * f);
    }
    function picture(moving) {
      c.setTransform(2, 0, 0, 2, 0, 0); c.clearRect(0, 0, view.W, view.H); c.lineCap = "round"; if (!on) return;
      const end = home && view.project(home); for (const h of hosts) hostLine(h, end, moving);
      if (end) place(end); c.globalAlpha = 1;
    }
    function frame(now) {
      if (!on || !canvas.isConnected || window.LGMotion.still()) { going = false; picture(false); return; }
      requestAnimationFrame(frame); if (document.hidden) { before = now; return; }
      time += Math.min(.05, (now - before) / 1000); before = now; picture(true);
    }
    function start() { if (going) return; if (!on || window.LGMotion.still()) { picture(false); return; } going = true; before = performance.now(); requestAnimationFrame(frame); }
    return {
      moved() { if (!going) picture(false); },
      show(data) { ({ hosts, home, words, on } = data); for (const ip of data.fresh) ringed.set(ip, time); start(); },
    };
  }
  Object.assign(B, { mapFlow });
})();
