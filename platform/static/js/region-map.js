/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the regions of a country, drawn (moved out of management.js): the Executive page and the
   activity reports (visitor-report-kit.js) use this one drawing. regions.js matches the names and places the labels.
   draw(svg, m), m: { shapes: the country's file, byKey: Map(region of the map → row), tip: the box beside the pointer,
   size(row) → what colours it, on(row) → chosen?, pick(row), word(row) → "5 hosts", none: the words for a region without a row, fill(tip, region, row),
   whole: the whole country and not the regions with records, flip(): asked for the other of the two,
   view: an object the page keeps, {} at first: with it the map zooms and moves (map-move.js) and stays where the reader left it;
   without it the map stands still }
   box(svg) → the map with its three buttons, for a page that builds its map itself; draw() makes it otherwise */
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg", W = 520, H = 420, CLOSEST = 40, STEP = 1.7, SMALL = 7;
  const MAPS = new WeakMap();      // a map that moves → { moves, now: what moves its newest drawing }
  const sv = (t, a = {}) => { const e = document.createElementNS(NS, t); for (const [k, v] of Object.entries(a)) e.setAttribute(k, v); return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");

  function placeTip(tip, wrap, ev) {
    tip.hidden = false;
    const box = wrap.getBoundingClientRect(), tw = tip.offsetWidth, th = tip.offsetHeight;
    let x = ev.clientX - box.left + 16, y = ev.clientY - box.top + 12;
    if (x + tw > box.width) x = ev.clientX - box.left - tw - 16;
    if (y + th > box.height) y = Math.max(0, box.height - th);
    tip.style.left = `${x}px`; tip.style.top = `${y}px`;
  }

  /* a map that moves, with its buttons; it is made once for each svg and stands in the svg's place */
  function box(svg) {
    const it = { now: null }, out = document.createElement("div"), tools = document.createElement("div");
    it.moves = window.LGMapMove.on(svg, { W, H, zoom: (...a) => it.now?.zoom(...a), pan: (...a) => it.now?.pan(...a) });
    MAPS.set(svg, it); out.className = "rm-box"; tools.className = "rm-tools"; svg.replaceWith(out);
    svg.setAttribute("aria-label", `${svg.getAttribute("aria-label") || "Map of the regions"}. Plus and minus zoom, the arrow keys move it.`);
    tools.append(...window.LGMapMove.tools({ zoomIn: () => it.moves.by(STEP), zoomOut: () => it.moves.by(1 / STEP), reset: () => { it.moves.stop(); it.now?.reset(); } }, "rm-btn"));
    out.append(svg, tools); return out;
  }
  /* the view of a map that moves: never farther away than its frame, never pushed out of sight; another frame starts anew */
  function movable(svg, view, frame, paint) {
    if (view.frame !== frame) Object.assign(view, { frame, s: 1, x: 0, y: 0 });
    const within = (v, side) => Math.min(side / 2, Math.max(side / 2 - side * view.s, v));
    const go = (s, x, y) => { view.s = s; view.x = s === 1 ? 0 : within(x, W); view.y = s === 1 ? 0 : within(y, H); paint(); };
    if (!MAPS.has(svg)) box(svg);
    const it = MAPS.get(svg); it.moves.stop();
    it.now = {
      zoom(px, py, factor) { const s = Math.max(1, Math.min(CLOSEST, view.s * factor)), q = s / view.s; go(s, px - (px - view.x) * q, py - (py - view.y) * q); },
      pan: (dx, dy) => go(view.s, view.x + dx, view.y + dy),
      reset: () => go(1, 0, 0),
    };
  }
  /* the names, each where it fits, the busiest first: the closer the reader comes, the more of them have room. The rest on hover */
  function putNames(names, labels, view, corner) {
    const near = labels.map((l) => ({ ...l, x: l.x * view.s + view.x, y: l.y * view.s + view.y, size: Math.min(13, l.size * view.s ** 0.25) }));
    names.replaceChildren();
    for (const it of window.LGRegions.placeLabels ? window.LGRegions.placeLabels(near, { x0: 0, x1: W, y0: 0, y1: H }) : near) {
      const figure = it.lines[1];      // the room a label takes holds its figure too, so no other name lies on it
      if (it.x + it.lines[0].length * it.size * 0.29 > W - corner[0] && it.y - it.size * 1.3 < corner[1]) continue;      // under the buttons
      const t = sv("text", { x: it.x, y: it.y + it.size * (figure == null ? 0.35 : -0.35), class: "rl", "text-anchor": "middle" }); t.style.fontSize = `${it.size}px`; t.textContent = it.lines[0];
      names.append(t);
      if (figure != null) { const c = sv("text", { x: it.x, y: it.y + it.size * 0.85, class: "rn", "text-anchor": "middle" }); c.style.fontSize = `${it.size - 0.5}px`; c.textContent = figure; names.append(c); }
    }
  }

  function draw(svg, m) {
    const { shapes, byKey, tip } = m, wrap = svg.closest(".mg-mapwrap"), labels = [];
    const max = Math.max(1, ...[...byKey.values()].map((r) => m.size(r)));
    // the frame: where the records are when that is clearly smaller than the whole country (islands far apart:
    // Seychelles, Kiribati), as the services map and the PDF do; the note under the map switches to the whole country
    const fb = !m.whole && window.LGRegions.focusBox
      ? window.LGRegions.focusBox(shapes, Object.fromEntries([...byKey].map(([k, r]) => [k, m.size(r)]))) : { bbox: shapes.bbox, zoomed: false };
    const [x0, y0, x1, y1] = fb.bbox;
    const kx = Math.cos((((y0 + y1) / 2) * Math.PI) / 180), s = Math.min((W - 20) / ((x1 - x0) * kx), (H - 20) / (y1 - y0));
    const ox = (W - (x1 - x0) * kx * s) / 2, oy = (H - (y1 - y0) * s) / 2, P = (lo, la) => [ox + (lo - x0) * kx * s, oy + (y1 - la) * s];
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const clip = sv("clipPath", { id: "mgClip" }); clip.append(sv("rect", { x: 0, y: 0, width: W, height: H }));
    const defs = sv("defs", {}), land = sv("g"), sheet = sv("g", { "clip-path": "url(#mgClip)" }), names = sv("g"), dots = []; defs.append(clip); sheet.append(land); svg.append(defs, sheet, names);
    const away = () => { tip.hidden = true; };
    const works = (node, reg, r) => {
      node.addEventListener("mousemove", (ev) => { tip.replaceChildren(); m.fill(tip, reg, r); placeTip(tip, wrap, ev); });
      node.addEventListener("mouseleave", away);
      if (r && m.pick) { node.classList.add("go"); node.addEventListener("click", () => m.pick(r)); }      // go: a press, not a zoom (map-move.js)
    };
    svg.onmouseleave = away;
    for (const [k, reg] of Object.entries(shapes.regions)) {
      let d = "";
      for (const poly of reg.polys) for (const ring of poly) d += ring.map(([a, b], i) => { const [x, y] = P(a, b); return `${i ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)}`; }).join("") + "Z";
      const r = byKey.get(k), v = r ? m.size(r) : 0, t = v / max, chosen = r && m.on(r) ? " on" : "";
      const p = sv("path", { d, class: `rg${r ? "" : " none"}${chosen}` });
      p.style.fill = r ? `rgba(${Math.round(91 + 148 * t)}, ${Math.round(141 - 70 * t)}, ${Math.round(239 - 162 * t)}, ${0.28 + 0.65 * t})` : "";
      works(p, reg, r);
      p.setAttribute("role", "img");
      p.setAttribute("aria-label", `${window.LGRegions.shortName(reg.name)}: ${r ? m.word(r) : m.none || "nothing reported"}`);
      land.append(p);
      const bb = p.getBBox(), lab = reg.label ? P(reg.label[0], reg.label[1]) : [bb.x + bb.width / 2, bb.y + bb.height / 2];
      if (r && bb.width < SMALL && bb.height < SMALL) {    // a region too small to see (small islands): a dot that works like it
        const dot = sv("circle", { cx: (bb.x + bb.width / 2).toFixed(1), cy: (bb.y + bb.height / 2).toFixed(1), r: 5, class: `rg dot${chosen}` });
        dot.style.fill = p.style.fill; works(dot, reg, r);
        dots.push({ dot, side: Math.max(bb.width, bb.height) }); land.append(dot);
      }
      labels.push({ x: lab[0], y: lab[1], lines: [window.LGRegions.shortName(reg.name), ...(r ? [fmt(v)] : [])], size: Object.keys(shapes.regions).length > 12 ? 9 : 10.5,
        prio: (r ? 1e9 + v : 0) + bb.width * bb.height });
    }
    const view = m.view || { s: 1, x: 0, y: 0 };
    const paint = () => {
      const k = W / (svg.clientWidth || W);
      land.setAttribute("transform", `translate(${view.x} ${view.y}) scale(${view.s})`); away();
      for (const { dot, side } of dots) { dot.setAttribute("r", 5 / view.s); dot.style.display = side * view.s < SMALL ? "" : "none"; }      // close enough: the region itself
      putNames(names, labels, view, m.view ? [48 * k, 116 * k] : [0, 0]);
    };
    if (m.view) movable(svg, view, fb.bbox.join(" "), paint);
    paint();
    // which frame: a small link under the map switches between where the records are and the whole country
    if (fb.zoomed || m.whole) {
      const a = sv("text", { x: 8, y: H - 8, class: "rn mg-frame", role: "button", tabindex: "0" }); a.style.fontSize = "10px";
      a.textContent = m.whole ? "Whole country · show where the records are" : "Zoomed to the regions with records · show the whole country";
      a.addEventListener("click", m.flip); a.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); m.flip(); } });
      svg.append(a);
    }
  }
  window.LGRegionMap = { draw, box };
})();
