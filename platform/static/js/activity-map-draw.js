/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the drawing of the map: the world, one country with its regions, one region with its cities, one city with its
   hosts; the way between them; labels that do not lie on each other; the host or city under the pointer. The reader moves it freely too
   (map-move.js): closer, countries become regions and regions cities. One view {x, y, k, z}, set by put(); an answer never changes it. What it shows comes from activity-map.js. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { fmt, sv } = K, G = B.geo;
  const W = 900, H = 470, MOVE = 650, WORLD = { x: 8, y: 18, k: 1, z: W / 345 };
  const NEAR = [8.5, 34], CLOSER = 2.2, MOST = 900, FILLS = .5, REST = 180, EDGES = { x: [-175, 190], y: [-58, 82] };      // when regions and cities come; the limits of the view
  const SOFT = "rgba(120, 24, 36, .16)", CHOSEN = "rgba(150, 24, 38, .34)";      // the regions behind their cities
  const REDS = [[58, 20, 30], [112, 20, 32], [168, 22, 34], [218, 28, 38], [255, 48, 48]];
  let maps = 0;
  function red(t) {
    const x = Math.max(0, Math.min(1, t)) * 4, i = Math.min(3, Math.floor(x));
    return `rgb(${REDS[i].map((v, k) => Math.round(v + (REDS[i + 1][k] - v) * (x - i))).join()})`;
  }
  const warm = (v, max) => red(max ? .06 + .94 * (v / max) ** .55 : 0);
  const middleOf = (b) => [(b[0] + b[2]) / 2, (b[1] + b[3]) / 2];
  function fit(b, pad) {
    const k = Math.cos((((b[1] + b[3]) / 2) * Math.PI) / 180), w = Math.max(.5, (b[2] - b[0]) * k), h = Math.max(.5, b[3] - b[1]), [x, y] = middleOf(b);
    return { x, y, k, z: Math.min((W * pad) / w, (H * pad) / h) };
  }
  const within = (v, [low, high]) => Math.max(low, Math.min(high, v));
  /* how much narrower a degree of longitude is drawn: not at all on the world, as it really is when closer */
  function narrow(z, y) { const t = within(Math.log(z / WORLD.z) / Math.log(8 / WORLD.z), [0, 1]); return 1 + (Math.cos((within(y, [-75, 75]) * Math.PI) / 180) - 1) * t; }
  const ease = (p) => (p < .5 ? 4 * p ** 3 : 1 - (2 - 2 * p) ** 3 / 2);

  /* on: {country(iso), region(iso, key), host(ip), moved(), look(frames): once the view rests}. The view keeps its own place; show(data) paints what it is given:
     {flow, iso, key, city: its point or null, shapes, towns: [{name, at, value, go}], the other cities of the region, hosts: [{ip, at, off, town}],
     unit(value), detail(level)}. at: a place; off: steps on the screen beside it. detail: what is drawn at 0 countries, 1 regions, 2 cities, 3 hosts:
     {spots: [{name, at, off, value, go}], parts: [{iso, shapes or null, whole: the value of the country, or null: values: Map(key → value)}]} */
  function mapView(on) {
    maps += 1;
    const id = `lgaMap${maps}`, svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "hm-svg", role: "group", "data-k": "map itself", "aria-label": "Map of hostile activity by origin. The arrow keys move it, plus and minus zoom." }), g = sv("g", {}), land = sv("g", { class: "hm-world" }), glow = sv("g", { class: "hm-glow" }), marks = sv("g", {}), defs = sv("defs", {});
    const grad = sv("radialGradient", { id }), still = { "vector-effect": "non-scaling-stroke" }; let lands = sv("g", {}), cur = WORLD, run = 0, d = null, moving = false, spots = [], parts = [], drawn = 0, due = 0, rest = 0;
    for (const [at, colour, a] of [[0, "#ff6a5a", .95], [.18, "#ff2e2e", .6], [.5, "#e0121e", .2], [1, "#e0121e", 0]]) grad.append(sv("stop", { offset: at, "stop-color": colour, "stop-opacity": a }));
    let net = ""; for (let x = -210; x <= 210; x += 30) net += `M${x} -90V90`; for (let y = -60; y <= 90; y += 30) net += `M-300 ${y}H300`;
    land.append(sv("path", { d: net, class: "hm-net", ...still }));
    for (const c of G.world.values()) if (c.path) { const p = sv("path", { d: c.path, transform: "scale(.1)", class: "hm-c", "data-iso": c.iso, ...still }); p.lgaName = c.name; land.append(sv("path", { d: c.path, transform: "scale(.1)", class: "hm-edge", ...still }), p); }
    defs.append(grad); g.append(land, lands); svg.append(defs, g, glow, marks);

    const project = ([x, y]) => [(x - cur.x) * cur.k * cur.z + W / 2, H / 2 - (y - cur.y) * cur.z];
    const where = (x) => { const [a, b] = project(x.at), [c, e] = x.off || [0, 0]; return [a + c, b + e]; };
    function put(v) { cur = v; g.setAttribute("transform", `translate(${W / 2} ${H / 2}) scale(${v.z * v.k} ${-v.z}) translate(${-v.x} ${-v.y})`); }
    function cityBox([x, y], b) {
      const w = Math.max(.6, b ? (b[2] - b[0]) * .24 : 0), h = Math.max(.5, b ? (b[3] - b[1]) * .24 : 0); return [x - w, y - h, x + w, y + h];
    }
    function target() {
      const shape = d.key && d.shapes.find((s) => s.key === d.key); let v = WORLD;
      if (d.city) v = fit(cityBox(d.city, shape?.box), .8); else if (shape) v = fit(shape.box, .62); else if (d.iso) v = fit(G.countryBox(d.iso, d.shapes), .88);
      return v;
    }

    /* how fine it is drawn: as far as was chosen, and further where the reader came closer by themself */
    function level(z = cur.z) {
      if (d.city) return 3; if (d.key !== null) return 2;
      if (d.iso) return z > target().z * CLOSER ? 2 : 1;
      return NEAR.filter((from) => z > from).length;
    }
    function refresh() { drawn = level(); ({ spots, parts } = d.detail(drawn)); paint(); }

    // ---- moved by the reader: the place under the pointer stays under it
    function free(px, py, factor, dx, dy) {
      if (!d) return; run += 1; moving = false;
      const z = within(cur.z * factor, [WORLD.z, MOST]), gx = cur.x + (px - W / 2) / (cur.k * cur.z), gy = cur.y - (py - H / 2) / cur.z;
      const y = within(gy + (py + dy - H / 2) / z, EDGES.y), k = narrow(z, y); put({ x: within(gx - (px + dx - W / 2) / (k * z), EDGES.x), y, k, z });
      if (!due) due = requestAnimationFrame(freshen);
    }
    function atRest() { clearTimeout(rest); rest = setTimeout(() => on.look(framesInView()), REST); }
    function freshen() {
      due = 0; if (!svg.isConnected || moving) return;
      if (level() !== drawn) refresh();
      svg.classList.toggle("near", drawn > 0); labels(); on.moved(); atRest();
    }
    /* the countries in the view, once it rests: how large each is, and whether it fills the view */
    function framesInView() {
      if (!svg.isConnected || cur.z <= NEAR[0]) return [];
      return [...G.world.values()].filter((c) => c.frame).map((c) => { const [a, b] = project([c.frame[0], c.frame[3]]), [e, f] = project([c.frame[2], c.frame[1]]); return { iso: c.iso, a, b, e, f }; })
        .filter((c) => c.a < W && c.e > 0 && c.b < H && c.f > 0).map(({ iso, a, b, e, f }) => ({ iso, size: (e - a) * (f - b), fills: a < W / 2 && e > W / 2 && b < H / 2 && f > H / 2 && Math.max((e - a) / W, (f - b) / H) >= FILLS }));
    }
    const moves = window.LGMapMove.on(svg, { W, H, zoom: (px, py, factor) => free(px, py, factor, 0, 0), pan: (dx, dy) => free(0, 0, 1, dx, dy), press: "[role=button], .go, .hm-town" });

    // ---- labels: the first place beside the point that is free
    const size = () => (svg.clientWidth && svg.clientWidth < 560 ? 1.55 : .74);
    function freeSpot(x, y, w, h, used) {
      const clash = (a, b) => used.some((u) => a < u[2] + 3 && a + w > u[0] - 3 && b < u[3] + 3 && b + h > u[1] - 3), k = W / (svg.clientWidth || W), corner = (a, b) => a + w > W - 60 * k && b < (k > 1.6 ? 150 : 124) * k;      // the three buttons
      return [[x + 7, y - h / 2], [x - w - 7, y - h / 2], [x - w / 2, y - h - 7], [x - w / 2, y + 7]].find(([a, b]) => a > 4 && a + w < W - 4 && b > 46 && b + h < H - 4 && !corner(a, b) && !clash(a, b));
    }
    function label(s, x, y, used) {
      const f = size(), num = fmt(s.value), w = (s.name.length * 7.1 + num.length * 7.6 + 28) * f, h = 21 * f, at = freeSpot(x, y, w, h, used); if (!at) return;
      const [a, b] = at, name = sv("text", { x: a + 9 * f, y: b + 14.6 * f, class: "hm-name" }, s.name), n = sv("text", { x: a + w - 9 * f, y: b + 14.6 * f, class: "hm-num" }, num), flag = sv("rect", { x: a, y: b, width: w, height: h, rx: 6 * f, class: "hm-flag go" });
      name.style.fontSize = n.style.fontSize = `${12 * f}px`; flag.addEventListener("click", s.go); used.push([a, b, a + w, b + h], [x - 5, y - 5, x + 5, y + 5]); marks.append(flag, name, n);
    }
    function townMark(s, used) {      // another city of the region: faint, its name only where there is room
      const f = size(), words = `${s.name} · ${fmt(s.value)}`, w = words.length * 6.4 * f, [cx, cy] = where(s), at = freeSpot(cx, cy, w, 15 * f, used); if (cx < 0 || cx > W || cy < 0 || cy > H) return;
      const dot = sv("circle", { cx, cy, r: 3, class: "hm-dot go" }); dot.addEventListener("click", s.go); marks.append(dot); if (!at) return;
      const t = sv("text", { x: at[0], y: at[1] + 11.5 * f, class: "hm-town" }, words); t.style.fontSize = `${11 * f}px`; t.addEventListener("click", s.go); used.push([at[0], at[1], at[0] + w, at[1] + 15 * f]); marks.append(t);
    }
    function homeRoom() { const [x, y] = project(d.home), f = size(); return [x - 58 * f, y - 14, x + 58 * f, y + 16 + 38 * f]; }
    function labels() {
      marks.replaceChildren(); glow.replaceChildren(); const used = d.flow && d.home ? [homeRoom()] : [], max = spots[0]?.value || 1, f = size(), wide = (d.city && .5) || (d.iso && 1.25) || (drawn && .6) || 1;
      if (drawn && d.key === null && !d.flow) for (const h of d.hosts) { const [cx, cy] = where(h); glow.append(sv("circle", { cx, cy, r: 2.4, class: "hm-dot" })); }
      const near = spots.map((s) => [s, ...where(s)]).filter(([, x, y]) => x > -20 && x < W + 20 && y > -20 && y < H + 20);
      (d.flow ? near.slice(0, drawn ? 12 : 6) : near).forEach(([s, cx, cy], i) => {
        if (!d.flow) {
          glow.append(sv("circle", { cx, cy, r: (13 + 34 * Math.sqrt(s.value / max)) * wide, fill: `url(#${id})`, class: "hm-heat" }));
          if (i < 3) glow.append(sv("circle", { cx, cy, r: 5, class: "hm-ring" }));
          glow.append(sv("circle", { cx, cy, r: 2.6 * f, class: "hm-core" }));
        }
        label(s, cx, cy, used);
      });
      for (const s of d.towns) townMark(s, used);
    }

    // ---- the areas
    function area(path, scale, name, value, max, press, cls) {
      const p = sv("path", { d: path, class: `hm-a${value ? " hot" : ""}${cls}`, "data-k": `map ${name}`, ...still }); if (scale) p.setAttribute("transform", scale);
      p.lgaName = name; p.lgaValue = value;
      if (value && d.flow) p.classList.add("src"); else if (value && d.key) p.style.fill = cls ? CHOSEN : SOFT; else if (value) { p.style.fill = warm(value, max); if (scale) p.style.stroke = warm(value, max); }
      if (press) { p.setAttribute("role", "button"); p.setAttribute("aria-label", `${name}: ${d.unit(value)}`); p.addEventListener("click", press); }
      lands.append(p);
    }
    function paint() {
      const held = lands.contains(document.activeElement) ? document.activeElement.dataset.k : null, fine = new Set(parts.filter((p) => p.shapes?.length).map((p) => p.iso));
      const most = Math.max(0, ...parts.map((p) => p.whole || 0)), max = Math.max(0, ...parts.flatMap((p) => [...(p.values?.values() || [])]));
      const fresh = sv("g", {}); lands.replaceWith(fresh); lands = fresh;
      for (const p of land.querySelectorAll(".hm-c")) p.classList.toggle("gone", fine.has(p.dataset.iso));
      for (const { iso, shapes, whole, values } of parts) {
        const c = G.countryOf(iso), open = whole ? () => on.country(iso) : null;
        if (values) for (const s of shapes) { const v = values.get(s.key) || 0; area(s.path, "", s.name, v, max, v ? () => on.region(iso, s.key) : null, iso === d.iso && s.key === d.key ? " on" : ""); }
        else if (shapes) for (const s of shapes) area(s.path, "", c.name, whole, most, open, "");
        else if (c?.path) area(c.path, "scale(.1)", c.name, whole, most, open, " whole");
      }
      B.rove(lands, "[role=button]");
      if (held !== null) ([...lands.children].find((p) => p.dataset.k === held && p.hasAttribute("tabindex")) || svg).focus({ preventScroll: true });      // the keyboard stays in the map
    }
    function go(quick) {
      moves.stop(); const to = target(), from = cur, began = performance.now(), me = ++run; svg.classList.toggle("near", !!d.iso);
      const done = () => { moving = false; put(to); if (level() !== drawn) refresh(); labels(); on.moved(); atRest(); };
      if (quick || window.LGMotion.still()) { done(); return; }
      moving = true; marks.replaceChildren(); glow.replaceChildren();
      const step = (now) => {
        if (me !== run || !svg.isConnected) return;
        const p = Math.min(1, (now - began) / MOVE), e = ease(p); if (p >= 1) { done(); return; }
        put({ x: from.x + (to.x - from.x) * e, y: from.y + (to.y - from.y) * e, k: from.k + (to.k - from.k) * e, z: from.z * (to.z / from.z) ** e }); requestAnimationFrame(step);
      };
      requestAnimationFrame(step); setTimeout(() => { if (me === run && moving) done(); }, MOVE + 150);      // a tab in the background draws no frames
    }

    // ---- the nearest host under the pointer opens; hosts that stand on one city's point are that city
    function nearest(ev) {
      if (!d || (!d.flow && !drawn) || svg.classList.contains("moving") || ev.target.closest(".hm-flag, .hm-town")) return null;
      const b = svg.getBoundingClientRect(), k = W / b.width, x = (ev.clientX - b.left) * k, y = (ev.clientY - b.top) * k; let best = null, reach = (ev.pointerType === "touch" ? 16 : 8) * Math.max(1, k);
      for (const h of d.hosts) { const [px, py] = where(h), q = Math.hypot(px - x, py - y); if (q < reach) { reach = q; best = h; } }
      return best;
    }
    svg.lgLive = true; svg.lgOut = () => svg.parentElement?.classList.remove("aim");
    svg.lgTip = (ev) => {
      const h = nearest(ev); svg.parentElement?.classList.toggle("aim", !!h);
      if (h?.town) return { t: h.town.name, sub: h.town.hosts ? B.plural(h.town.hosts, "host") : "", act: "Select to open the city" };
      if (h) return { t: h.ip, sub: h.net, rows: [[K.kindOf(h.kind)[1], K.kindOf(h.kind)[0], fmt(h.n)]], act: "Select to open the host" };
      const name = ev.target.lgaName; if (!name || svg.classList.contains("moving")) return null;
      return { t: name, sub: ev.target.lgaValue ? d.unit(ev.target.lgaValue) : "No hostile activity", act: ev.target.getAttribute("role") === "button" ? "Select to open" : "" };
    };
    svg.addEventListener("click", (ev) => { const h = nearest(ev); if (h) { ev.stopPropagation(); if (h.town) h.town.go(); else on.host(h.ip); } }, true);

    /* what comes by itself, or by a switch beside the map, never moves the view: only a place that was chosen does */
    function showMap(data, move) {
      const first = !d; d = data; if (first) { cur = target(); refresh(); go(true); return; }
      if (move) { ({ spots, parts } = d.detail(drawn = level(target().z))); paint(); go(false); return; }
      refresh(); if (!moving) { labels(); on.moved(); }
    }
    /* finer outlines have come: what is drawn may be finer now */
    function refine() { if (!d) return; refresh(); if (!moving) labels(); }
    const atHome = () => moving || cur.z <= target().z * 1.02;      // not closer than the chosen place itself is shown
    return { svg, show: showMap, refine, atHome, by: moves.by, reset: () => go(false), project, where, W, H };
  }
  Object.assign(B, { mapView, warm });
})();
