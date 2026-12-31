/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the shapes of the map: the countries (static/data/world-outline.json, tenths of a degree) and the regions of
   the one country that is opened (static/data/adm1). Our own files: nobody outside is asked. Countries come from the server as names. */
(() => {
  "use strict";
  const B = window.LGActivityBase, TENTH = 10;
  const world = new Map(), byName = new Map(), regions = new Map(), loaded = new Map();
  const norm = (s) => String(s).normalize("NFD").replace(/\p{M}/gu, "").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
  const hashOf = (text) => [...String(text)].reduce((n, c) => (n * 31 + c.codePointAt(0)) % 1000003, 7);

  // the frame of a path of ours: M x y, then steps ("l", in pairs), z
  function frameOf(path) {
    const f = [Infinity, Infinity, -Infinity, -Infinity]; let x = 0, y = 0, first = true, at = 0;
    for (const m of path.matchAll(/([MLlz])|(-?\d+)/g)) {
      if (m[1]) { if (m[1] === "M") first = true; at = 0; continue; }
      const v = Number(m[2]);
      if (at % 2 === 0) x = first ? v : x + v;
      else { y = first ? v : y + v; first = false; f[0] = Math.min(f[0], x); f[1] = Math.min(f[1], y); f[2] = Math.max(f[2], x); f[3] = Math.max(f[3], y); }
      at += 1;
    }
    return f.map((v) => v / TENTH);
  }
  async function loadWorld() {
    const r = await fetch(document.body.dataset.world); if (!r.ok) throw new Error("The outline of the countries could not be read.");
    for (const [iso, [name, path, middle]] of Object.entries((await r.json()).land)) {
      world.set(iso, { iso, name, path, middle: middle.map((v) => v / TENTH), frame: path ? frameOf(path) : null }); byName.set(norm(name), iso);
    }
  }
  const isoOf = (name) => byName.get(norm(name)) || null;
  const countryOf = (iso) => world.get(iso) || null;

  function shapeOf(key, name, polys) {
    const box = [Infinity, Infinity, -Infinity, -Infinity]; let path = "";
    for (const ring of polys.flat()) {
      path += `M${ring.map(([x, y]) => `${x} ${y}`).join("L")}Z`;
      for (const [x, y] of ring) { box[0] = Math.min(box[0], x); box[1] = Math.min(box[1], y); box[2] = Math.max(box[2], x); box[3] = Math.max(box[3], y); }
    }
    return { name, key, path, box, area: (box[2] - box[0]) * (box[3] - box[1]) };
  }
  async function readRegions(iso) {
    const r = await fetch(`${document.body.dataset.regions}${iso}.json`); if (!r.ok) throw new Error("The regions of this country could not be read.");
    return Object.entries((await r.json()).regions || {}).map(([key, x]) => shapeOf(key, x.name, x.polys)).sort((a, b) => b.area - a.area);
  }
  function loadRegions(iso) {
    if (!/^[A-Z]{2}$/.test(iso)) return Promise.resolve([]);
    if (!regions.has(iso)) { const p = readRegions(iso); regions.set(iso, p); p.then((shapes) => loaded.set(iso, shapes), () => regions.delete(iso)); }
    return regions.get(iso);
  }
  const shapesOf = (iso) => loaded.get(iso) || null;      // what is here already
  /* the frame a country is shown in: without its tiny parts and what lies an ocean away; the United States without Alaska and Hawaii */
  const FAR = 55, TINY = .004, OWN = { US: [-124.7, 25, -67, 49.4] };
  function countryBox(iso, shapes) {
    if (OWN[iso]) return OWN[iso];
    const c = countryOf(iso), big = shapes[0]?.area || 0, near = shapes.filter((s) => s.area >= big * TINY && Math.hypot(((s.box[0] + s.box[2]) / 2 - c.middle[0]) * .6, (s.box[1] + s.box[3]) / 2 - c.middle[1]) < FAR);
    if (!near.length) return c.frame || [c.middle[0] - 1, c.middle[1] - 1, c.middle[0] + 1, c.middle[1] + 1];
    return near.reduce((a, s) => [Math.min(a[0], s.box[0]), Math.min(a[1], s.box[1]), Math.max(a[2], s.box[2]), Math.max(a[3], s.box[3])], [Infinity, Infinity, -Infinity, -Infinity]);
  }
  /* where a host is drawn: the point of its city, one for all hosts of the city; else a spot around the middle of its region or country,
     always the same one */
  function placeOf(h, shape) {
    if (h.city_at) return h.city_at;
    const c = countryOf(h.iso); if (!c) return null;
    const box = shape?.box || c.frame, mid = shape ? [(box[0] + box[2]) / 2, (box[1] + box[3]) / 2] : c.middle, n = hashOf(h.ip), wide = box ? Math.min(12, box[2] - box[0]) : .4, high = box ? Math.min(8, box[3] - box[1]) : .4;
    return [mid[0] + (((n % 97) / 97 - .5) * wide) / 3, mid[1] + (((n % 89) / 89 - .5) * high) / 3];
  }
  /* the words for a place. The choice holds a region by its key; its name comes with the answers */
  const NO_REGION = "Region not known", NO_CITY = "City not known", NO_COUNTRY = "Unknown", named = new Map();
  function regionName(land, key) {
    if (!key) return NO_REGION;
    for (const p of B.S.answer?.map?.places || []) named.set(`${p.country}|${p.region_key}`, p.region);
    return named.get(`${land}|${key}`) || key;
  }
  const cityName = (city) => city || NO_CITY;
  function whereOf(h) {
    if (!h.country || h.country === NO_COUNTRY) return h.country;
    return [h.city || (h.region && NO_CITY), h.region || NO_REGION, h.country].filter(Boolean).join(", ");
  }
  Object.assign(B, { geo: { loadWorld, world, isoOf, countryOf, loadRegions, shapesOf, countryBox, placeOf, hashOf, regionName, cityName, whereOf } });
})();
