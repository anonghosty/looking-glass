/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: "Origin of hostile activity", over the whole width: Communications and Heat map, world, country, region, city,
   host. A country, a region or a city chosen here is a filter for the whole page. The numbers are the server's own for each place, never
   counted from the hosts that are drawn. The panel is built once and then only painted, so its zoom runs on while the page around it is
   drawn. Moved freely, it shows regions and cities as one comes closer; that alone changes no filter. Every place is an estimate, and
   the page says so. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S } = B, G = B.geo;
  /* key: the region's key in its country's file; key and city: null: none chosen, "": the one that is not known */
  const V = { view: null, measure: "events", iso: null, key: null, city: null, shapes: [], off: new Set(), seen: null, kept: {}, fine: "" };      // fine: the countries that fill the view
  const TURN = 2.4, APART = 26, AROUND = 190, READS = 12, STEP = 1.7;      // the hosts of a city around its point: angle, distance, the farthest
  let ui = null, starting = null;
  const flowing = () => (V.view || (S.answer?.map?.home ? "flow" : "heat")) === "flow";
  const hasCities = () => !!S.answer.map?.city_file;      // the file of regions and cities; without it the map stops at the country

  // ---- the places of the answer
  /* what narrows each list. A choice narrows the answer to itself: its neighbours stay on the map as they were before it, under the same other choices */
  const LEVELS = { countries: ["country", "area", "town"], places: ["area", "town"], cities: ["town"] };
  const idOf = (p) => JSON.stringify([p.country, p.region_key, p.city]);
  function placesOf(name) {
    const narrow = LEVELS[name].map((k) => S.pick[k] !== undefined), fresh = S.answer.map?.[name] || [];
    const others = Object.keys(S.pick).filter((k) => !LEVELS[name].includes(k)).sort((x, y) => x.localeCompare(y)).map((k) => [k, S.pick[k]]), sign = JSON.stringify([others, S.period, S.zoom, S.everybody]);
    if (!narrow.includes(true)) V.kept[name] = { sign, rows: fresh };
    const kept = V.kept[name]; if (kept?.sign !== sign) return fresh;
    if (narrow.slice(1).includes(true)) return kept.rows;      // the answer holds a part of this place only
    const now = new Map(fresh.map((p) => [idOf(p), p])); return kept.rows.map((p) => now.get(idOf(p)) || p);
  }
  const inLand = (iso) => (x) => G.isoOf(x.country) === iso;
  const inCountry = (x) => inLand(V.iso)(x);
  const inRegion = (x) => inCountry(x) && x.region_key === V.key;
  function standing() {      // the place the map stands at, as the server counts it; at the world: every country
    if (!V.iso) return placesOf("countries").filter((p) => G.isoOf(p.country));
    if (V.key === null) return placesOf("countries").filter(inCountry);
    return V.city === null ? placesOf("places").filter(inRegion) : placesOf("cities").filter((p) => inRegion(p) && p.city === V.city);
  }
  /* hosts and events of the hostile kinds that are shown, highest first */
  const shownKind = (k) => !B.HARMLESS.has(k) && !(flowing() && V.off.has(k));
  const valueOf = (p) => (V.measure === "hosts" ? p.hosts : p.events);
  function highest(places) {
    const sum = (p, i) => Object.entries(p.kinds || {}).reduce((n, [k, two]) => n + (shownKind(k) ? two[i] : 0), 0);
    return places.map((p) => ({ ...p, hosts: sum(p, 0), events: sum(p, 1) })).filter((p) => p.hosts).sort((x, y) => valueOf(y) - valueOf(x));
  }
  const unitOf = (v) => B.plural(v, V.measure === "hosts" ? "host" : "event");
  const citiesHere = () => highest(placesOf("cities").filter(inRegion));
  /* what is listed where the map stands. A region that is not known has cities to list only when one of them is known */
  function listed() {
    if (!V.iso) return "countries";
    if (!hasCities() || V.city !== null) return "hosts";
    if (V.key === null) return "regions";
    return V.key || citiesHere().some((c) => c.city) ? "cities" : "hosts";
  }

  // ---- the hosts of the answer
  function hostsOf(a) {
    const shapes = new Map(V.shapes.map((s) => [s.key, s])), count = new Map(highest(placesOf("cities")).map((p) => [idOf(p), p.hosts]));
    const rows = (a.map?.hosts || []).filter((h) => !B.HARMLESS.has(h.kind)).map((h) => {
      const row = { ...h, iso: G.isoOf(h.country), off: [0, 0], town: null }; row.at = G.placeOf(row, row.iso === V.iso ? shapes.get(h.region_key) : null);
      const hosts = count.get(idOf(h)) || 0; if (h.city_at && !(V.city === h.city && inRegion(h)) && !(flowing() && hosts === 1)) row.town = { name: h.city, hosts, go: () => toCity(row.iso, h.region_key, h.city) };
      return row;
    }).filter((h) => h.at);
    if (V.city) spread(rows.filter(isHere));
    return rows;
  }
  const isHere = (h) => !V.iso || (h.iso === V.iso && (V.key === null || h.region_key === V.key) && (V.city === null || h.city === V.city));
  /* all hosts of a city have one point, the city's: opened, they stand around it so that each can be pressed */
  function spread(rows) {
    const step = Math.min(APART, AROUND / Math.sqrt(rows.length || 1)); if (rows.length < 2) return;
    rows.sort((x, y) => G.hashOf(x.ip) - G.hashOf(y.ip)).forEach((h, i) => { const far = step * Math.sqrt(i + .5); h.off = [far * Math.cos(i * TURN), far * Math.sin(i * TURN)]; });
  }

  // ---- what is drawn: only what has a point. "Not known" is a row of the list
  const citySpot = (c) => ({ name: c.city, at: c.city_at, value: valueOf(c), go: () => toCity(G.isoOf(c.country), c.region_key, c.city) });
  const citySpots = (test) => highest(placesOf("cities").filter(test)).filter((c) => c.city_at).map(citySpot);
  function regionSpots(iso, shapes, without = new Set()) {
    return highest(placesOf("places").filter((p) => inLand(iso)(p) && !without.has(p.region_key))).flatMap((p) => { const s = shapes.find((x) => x.key === p.region_key); return s ? [{ name: p.region, at: [(s.box[0] + s.box[2]) / 2, (s.box[1] + s.box[3]) / 2], value: valueOf(p), go: () => toRegion(p.region_key, iso) }] : []; });
  }
  /* close by: the known cities, and each region without one as before */
  function closeSpots(iso, shapes) {
    const known = new Set(placesOf("cities").filter((c) => inLand(iso)(c) && c.city_at).map((c) => c.region_key));
    return [...citySpots(inLand(iso)), ...regionSpots(iso, shapes, known)];
  }
  function countrySpot(p) { const c = G.countryOf(G.isoOf(p.country)); return { name: c.name, at: c.middle, value: valueOf(p), go: () => toCountry(c.iso) }; }
  const hostValue = (h) => (V.measure === "hosts" ? 1 : h.n);
  function spotsHere(rows, level) {      // in the chosen country, region or city
    const what = listed();
    if (what === "regions") return (level === 2 ? closeSpots : regionSpots)(V.iso, V.shapes);
    if (what === "cities") return citySpots(inRegion);
    return V.city ? rows.filter((h) => isHere(h) && h.city_at).map((h) => ({ name: h.ip, at: h.at, off: h.off, value: hostValue(h), go: () => B.openHost(h.ip) })).sort((x, y) => y.value - x.value) : [];
  }
  const regionValues = (iso) => new Map(highest(placesOf("places").filter((p) => inLand(iso)(p) && p.region_key)).map((p) => [p.region_key, valueOf(p)]));
  /* what the map draws at 0 countries, 1 regions, 2 cities, 3 hosts. A country without a known region, or whose outlines are not here yet, stays whole */
  function detail(rows, level) {
    const filled = level ? V.fine.split(" ").filter((iso) => iso && G.shapesOf(iso)) : [], spots = [], parts = [];
    if (V.iso) { spots.push(...spotsHere(rows, level)); parts.push({ iso: V.iso, shapes: V.shapes, whole: null, values: regionValues(V.iso) }); }
    else for (const p of highest(standing())) {
      const iso = G.isoOf(p.country), shapes = level ? G.shapesOf(iso) : null; let inner = [];
      if (shapes && hasCities()) inner = (level === 1 ? regionSpots : closeSpots)(iso, shapes);
      spots.push(...(inner.length ? inner : [countrySpot(p)])); parts.push(inner.length ? { iso, shapes, whole: null, values: regionValues(iso) } : { iso, shapes: filled.includes(iso) ? shapes : null, whole: valueOf(p), values: null });
    }
    for (const iso of filled) if (!parts.some((p) => p.iso === iso)) parts.push({ iso, shapes: G.shapesOf(iso), whole: 0, values: null });
    return { spots: spots.sort((x, y) => y.value - x.value), parts };
  }
  /* the view rests: the exact outlines of what fills it, and of the countries with activity in it, the largest first. Our own files, each read once */
  async function lookAt(frames) {
    const active = new Set(highest(placesOf("countries")).map((p) => G.isoOf(p.country))), before = V.fine; V.fine = frames.filter((c) => c.fills).map((c) => c.iso).join(" ");
    const want = frames.filter((c) => (c.fills || active.has(c.iso)) && !G.shapesOf(c.iso)).sort((x, y) => Number(y.fills) - Number(x.fills) || y.size - x.size).slice(0, READS);
    const got = await Promise.allSettled(want.map((c) => G.loadRegions(c.iso)));      // one that cannot be read stays as it is drawn
    if (V.fine !== before || got.some((r) => r.status === "fulfilled")) window.LGMotion.keep(() => ui.map.refine());
  }

  // ---- from place to place
  async function openShapes(iso) { V.shapes = []; if (!iso) return; try { V.shapes = await G.loadRegions(iso); } catch (e) { K.say(window.LGLoader.errorText(e)); } }
  const standsAt = (iso, key, city) => V.iso === iso && V.key === key && V.city === city;
  async function goTo(iso, key = null, city = null) {
    const other = iso !== V.iso || !V.shapes.length; Object.assign(V, { iso, key, city });
    if (other) { await openShapes(iso); if (!standsAt(iso, key, city)) return; }
    window.LGMotion.keep(() => paintMap(true)); B.choosePlace(iso ? nameHere(iso) : null, key, city);
  }
  /* the server's own name of the country: the filter is its spelling, not the outline's */
  const nameHere = (iso) => placesOf("countries").find((p) => G.isoOf(p.country) === iso)?.country || S.pick.country || G.countryOf(iso).name;
  const toCountry = (iso) => window.LGLoader.later(goTo(iso));
  const toRegion = (key, iso = V.iso) => window.LGLoader.later(goTo(iso, key));
  const toCity = (iso, key, city) => window.LGLoader.later(goTo(iso, key, city));
  const pressRegion = (iso, key) => (V.iso === iso && V.key === key && V.city === null ? toCountry(iso) : toRegion(key, iso));      // the open region again: back to its country
  function out() {      // closer than the chosen place: out a little; else one level back
    if (!ui.map.atHome()) ui.map.by(1 / STEP);
    else if (V.city !== null) toRegion(V.key);
    else if (V.key !== null) toCountry(V.iso);
    else if (V.iso) toCountry(null);
  }

  // ---- beside the map
  function sideRow(name, value, max, all, sub, press) {
    const r = btn("hm-row", null, press, `side ${name}`), bar = el("span", "hm-bar"), i = el("i"); i.style.width = `${Math.max(3, (100 * value) / max)}%`; i.style.background = B.warm(value, max); bar.append(i);
    r.append(el("b", null, name), el("em", null, fmt(value)), bar, el("small", null, sub), el("small", "r", B.share(value, all))); return r;
  }
  function nameOfPlace() {
    if (!V.iso) return "World"; const land = G.countryOf(V.iso).name, region = V.key === null ? "" : G.regionName(nameHere(V.iso), V.key);
    return V.city || [V.key ? region : land, V.key === "" ? "region not known" : "", V.city === "" ? "city not known" : ""].filter(Boolean).join(", ");
  }
  function sideList(rows) {      // [title, [name, value, words under it, press], all of them, how many hosts or places]
    const what = listed(), row = (name, p, press) => [name, valueOf(p), B.plural(p.hosts, "host"), press];
    if (what === "hosts") {
      const place = highest(standing()), list = rows.filter(isHere).map((h) => [h.ip, hostValue(h), h.net, () => B.openHost(h.ip)]).sort((x, y) => y[1] - x[1]);
      return [`Hosts in ${nameOfPlace()}`, list, place.reduce((n, p) => n + valueOf(p), 0), place.reduce((n, p) => n + p.hosts, 0)];
    }
    let title = "Countries", list = [];
    if (what === "countries") list = highest(standing()).map((p) => row(G.countryOf(G.isoOf(p.country)).name, p, () => toCountry(G.isoOf(p.country))));
    else if (what === "regions") { title = `Regions of ${nameOfPlace()}`; list = highest(placesOf("places").filter(inCountry)).map((p) => row(p.region || G.regionName(p.country, ""), p, () => toRegion(p.region_key))); }
    else { title = `Cities of ${nameOfPlace()}`; list = citiesHere().map((c) => row(G.cityName(c.city), c, () => toCity(V.iso, V.key, c.city))); }
    return [title, list, list.reduce((n, x) => n + x[1], 0), list.length];
  }
  function heatSide(rows) {
    const [title, list, all, many] = sideList(rows), max = list[0]?.[1] || 1, shown = list.slice(0, 9), legend = el("div", "hm-legend"); legend.append(el("span", null, "Low"), el("i"), el("span", null, "High"));
    ui.side.replaceChildren(el("h3", null, title), ...shown.map(([name, v, sub, press]) => sideRow(name, v, max, all || 1, sub, press)), K.more(many - shown.length), ...(list.length ? [] : [el("p", "muted", "No hostile activity with a known origin.")]), legend);
  }
  function flowSide(rows) {
    const kinds = new Map(), out2 = [el("h3", null, "Attack types")]; for (const p of standing()) for (const [k, [hosts]] of Object.entries(p.kinds || {})) if (!B.HARMLESS.has(k)) kinds.set(k, (kinds.get(k) || 0) + hosts);
    for (const [k, hosts] of [...kinds].sort((x, y) => y[1] - x[1])) {
      const shown = !V.off.has(k), b = btn(`hm-kind${shown ? "" : " off"}`, null, () => { if (shown) V.off.add(k); else V.off.delete(k); window.LGMotion.keep(() => paintMap(false)); }, `type ${k}`), i = el("i"); i.style.background = K.kindOf(k)[1];
      b.setAttribute("aria-pressed", String(shown)); b.append(i, el("b", null, K.kindOf(k)[0]), el("em", null, B.plural(hosts, "host"))); out2.push(b);
    }
    out2.push(el("h3", null, V.iso && hasCities() ? `Hosts in ${nameOfPlace()}` : "Most active hosts"));
    const busy = rows.filter((h) => isHere(h) && !V.off.has(h.kind)).sort((x, y) => y.n - x.n), shown = busy.slice(0, 5), many = highest(standing()).reduce((n, p) => n + p.hosts, 0);
    for (const h of shown) { const b = btn("hm-kind", null, () => B.openHost(h.ip), `busy ${h.ip}`), i = el("i", "dot"); i.style.background = K.kindOf(h.kind)[1]; b.append(i, el("b", null, h.ip), el("em", null, fmt(h.n)), el("small", null, [h.net, h.city, h.region, h.country].filter(Boolean).join(", "))); out2.push(b); }
    ui.side.replaceChildren(...out2, K.more(many - shown.length), ...(busy.length ? [] : [el("p", "muted", "No hostile activity with a known origin.")]));
  }
  function drawCrumbs() {
    const parts = [["World", V.iso ? () => toCountry(null) : null]]; if (V.iso) parts.push([G.countryOf(V.iso).name, V.key === null ? null : () => toCountry(V.iso)]);
    if (V.key !== null) parts.push([G.regionName(nameHere(V.iso), V.key), V.city === null ? null : () => toRegion(V.key)]); if (V.city !== null) parts.push([G.cityName(V.city), null]);
    ui.crumbs.replaceChildren(...parts.flatMap(([name, go], i) => [...(i ? [el("span", null, "›")] : []), go ? btn("lga-link", name, go, `crumb ${name}`) : el("b", null, name)]));
  }
  function drawDock(a, fresh) {
    const last = a.map?.last, news = fresh.map((ip) => a.map.hosts.find((h) => h.ip === ip)).filter(Boolean), out2 = [el("span", null, last ? `Last event ${B.clock(last.t)} ${B.zone()}` : "No events in this period.")];
    const h = news[0] || (a.map?.hosts || []).find((x) => x.new && !B.HARMLESS.has(x.kind));
    if (h) { const b = btn(`hm-new${news.length ? " in" : ""}`, null, () => B.openHost(h.ip), "new host"); b.style.setProperty("--tone", K.kindOf(h.kind)[1]); b.append(el("b", null, "New host"), ` ${h.ip}, ${K.kindOf(h.kind)[0]}${h.country ? `, ${h.country}` : ""}`); out2.push(b); }
    ui.dock.replaceChildren(...out2);
  }
  function wordsOf(a) {
    const m = a.map || {}, date = m.list_date ? `, from the list of ${m.list_date}` : "", out2 = [flowing() ? "One line for each host, in the colour of its most frequent kind; the busier it was in the period, the more lights run along it. New hosts appear by themselves." : "The more events, the brighter the red."];
    out2.push("The wheel, a pinch or a double click zooms at the pointer, a drag moves the map; the page keeps its choice until you select something."); const steps = m.city_file ? ["a country, a region, a city or a host", "a country, a region or a city"] : ["a country, a region or a host", "a country or a region"];
    out2.push(`Select ${steps[0]}: ${steps[1]} filters the whole page. Places are estimates${date}, not proof of who is behind an address. The numbers are all events of the hosts that sent hostile ones.`);
    if (!m.list_date) out2.push("No country list is installed: no origin is known."); else if (!m.city_file) out2.push("No city list is installed: the map stops at the country."); else out2.push("A city is often wrong. Its hosts share the city's own point, or stand around it: where a host really is, is not known.");
    if (m.city_file && flowing()) out2.push("The line of a host without a known city begins near the middle of its region or country.");
    const beyond = ["map_countries", "places", "map_cities"].reduce((n, k) => n + (a.more?.[k] || 0), 0); if (beyond) out2.push(`${B.plural(beyond, "more place")} with fewer events are not listed.`);
    if (a.more?.map) out2.push(`The map shows ${B.plural((m.hosts || []).length, "host")}, and ${fmt(a.more.map)} more are not on it.`);
    if (flowing() && !m.home) out2.push("The place of this Looking Glass is not set, so no lines are drawn.");
    return out2.join(" ");
  }

  /* whose file the regions and cities come from: its licence asks for the line. Nothing without a file */
  function drawCredit(located) {
    const c = located?.credit; ui.credit.hidden = !c; if (!c) return;
    const link = el("a", null, c.text); if (/^https:\/\//.test(c.url)) { link.setAttribute("href", c.url); link.target = "_blank"; link.rel = "noopener noreferrer"; }
    const said = [`Source: ${located.source} of ${located.date}${located.old ? " (old)" : ""}`, c.licence, c.estimate, located.said].filter(Boolean).map((t) => String(t).replace(/\.$/, ""));
    ui.credit.replaceChildren("Regions and cities: ", link, `. ${said.join(". ")}.`);
  }

  // ---- painting
  function labelOf(a) { const m = /^(Looking Glass)(?: \((.*)\))?$/.exec(a.map?.label || ""); return m ? [m[1], m[2] || ""] : ["Looking Glass", ""]; }
  function freshOf(rows) { const now = new Set(rows.map((h) => h.ip)), fresh = V.seen ? rows.filter((h) => h.new && !V.seen.has(h.ip)).map((h) => h.ip) : []; V.seen = new Set([...(V.seen || []), ...now]); return fresh; }
  function paintMap(move) {
    const inside = $("pMap").contains(document.activeElement);
    const a = S.answer, rows = hostsOf(a), flow = flowing(), shown = flow ? rows.filter((h) => !V.off.has(h.kind)) : rows, home = a.map?.home?.at || null, fresh = freshOf(rows);
    ui.about.textContent = wordsOf(a); ui.canvas.hidden = ui.dock.hidden = !flow; ui.measures.hidden = flow;
    for (const b of ui.head.querySelectorAll("[data-view]")) b.setAttribute("aria-pressed", String((b.dataset.view === "flow") === flow));
    for (const b of ui.measures.children) b.setAttribute("aria-pressed", String(b.dataset.k === `measure ${V.measure}`));
    const pointed = flow || !hasCities() ? shown : shown.filter((h) => h.city_at), city = V.city ? placesOf("cities").find((p) => inRegion(p) && p.city === V.city)?.city_at || null : null;      // on the heat map a host without a city is a row, not a point
    const towns = V.city === null ? [] : citiesHere().filter((c) => c.city_at && c.city !== V.city).map(citySpot);
    ui.map.show({ flow, iso: V.iso, key: V.key, city, shapes: V.shapes, towns, detail: (level) => detail(shown, level), hosts: pointed, home, unit: unitOf }, move);
    ui.flow.show({ hosts: shown, home, words: labelOf(a), on: flow, fresh });
    drawCrumbs(); drawDock(a, fresh); drawCredit(a.map?.located); if (flow) flowSide(rows); else heatSide(rows);
    if (inside && document.activeElement === document.body) ui.zoomOut.focus({ preventScroll: true });      // the pressed row or crumb is gone: the way back has the focus
  }
  function build() {
    const box = $("pMap"), views = el("div", "seg"), about = hint(""), wrap = el("div", "hm"), left = el("div", "hm-map"), side = el("div", "hm-side"), crumbs = el("nav", "hm-crumbs"), tools = el("div", "hm-tools"), dock = el("div", "hm-dock"), canvas = el("canvas", "hm-cv"), credit = el("p", "st-hint hm-credit"), [closer, zoomOut, reset] = window.LGMapMove.tools({ zoomIn: () => ui.map.by(STEP), zoomOut: out, reset: () => ui.map.reset() }, "hm-btn");
    views.setAttribute("role", "group"); views.setAttribute("aria-label", "Kind of map"); crumbs.setAttribute("aria-label", "Place on the map");
    for (const [k, name] of [["flow", "Communications"], ["heat", "Heat map"]]) { const b = btn("", name, () => { V.view = k; window.LGMotion.keep(() => paintMap(false)); }, `map view ${k}`); b.dataset.view = k; views.append(b); }
    const measures = B.choices("Measure", [["events", "Events"], ["hosts", "Hosts"]], V.measure, (k) => { V.measure = k; window.LGMotion.keep(() => paintMap(false)); }, "measure ");
    tools.append(closer, zoomOut, reset);
    const map = B.mapView({ country: toCountry, region: pressRegion, host: B.openHost, moved: () => flow.moved(), look: (frames) => window.LGLoader.later(lookAt(frames)) }), flow = B.mapFlow(canvas, map);
    const head = K.head("Origin of hostile activity", views, measures, ...(K.mayChange() ? [btn("pill-btn", "Set our place", () => B.placeWindow(S.answer.map?.home), "map place")] : []));
    left.append(map.svg, canvas, crumbs, tools, dock); wrap.append(left, side); box.replaceChildren(head, about, wrap, credit); ui = { credit, zoomOut, map, flow, side, crumbs, dock, canvas, about, measures, head };
  }
  /* the page's choice is the map's place: also after "← Back", a chip taken off, or a country chosen in the ranking */
  async function followChoice() {
    const iso = S.pick.country ? G.isoOf(S.pick.country) : null, key = (iso && S.pick.area?.[1]) ?? null, city = (iso && S.pick.town?.[2]) ?? null, moved = !standsAt(iso, key, city);
    if (moved) { Object.assign(V, { key, city }); if (iso !== V.iso) { V.iso = iso; await openShapes(iso); if (V.iso !== iso) return; } }
    window.LGMotion.keep(() => paintMap(moved));
  }
  async function drawMap() {
    if (!ui) {
      starting ||= G.loadWorld(); $("pMap").replaceChildren(K.head("Origin of hostile activity"), el("div", "st-loading", "Reading the map"));
      try { await starting; } catch (e) { starting = null; $("pMap").replaceChildren(K.head("Origin of hostile activity"), el("p", "muted", window.LGLoader.errorText(e))); return; }
      if (!ui) build();
    }
    await followChoice();
  }
  window.LGActivity.part("map", { draw: () => window.LGLoader.later(drawMap()), box: "pMap" });
})();
