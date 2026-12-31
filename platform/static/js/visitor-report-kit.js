/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · what the three pages of an activity report share (activity_report.html; visitor-report-analyst.js,
   -manager.js, -advisor.js): the questions to the server, tables, one host, the charts and the region map, drawn as the
   Executive page draws them (management.css, region-map.js). window.LGReport.
   Much of what stands here was sent by strangers: every text is set as text, never as markup, and is never a link.
   Hosts go by their number in every key, id and question; no address is ever in one. */
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg", M = window.LGMotion;
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const sv = (t, a, x) => { const e = document.createElementNS(NS, t); for (const [k, v] of Object.entries(a)) e.setAttribute(k, v); if (x != null) e.textContent = x; return e; };
  const btn = (cls, text, go, key) => { const b = el("button", cls, text); b.type = "button"; if (go) b.addEventListener("click", go); else b.disabled = true; if (key) b.dataset.k = key; return b; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const count = (n, one, many) => window.LGShare.count(n, one, many);
  const when = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") : "–");
  const dash = (v) => (v == null || v === "" ? "–" : v);
  const SIDE = document.body.dataset.side, CODE = document.body.dataset.code, main = $("rpMain");
  const COLOURS = ["#5b8def", "#8b5cf6", "#22c3a6", "#f5b54a", "#ef6f8a", "#38bdf8", "#a3e635", "#f97316"];
  const MOST = 8;
  const S = { view: null, draw: null, busy: false };

  // ---- the server
  const headers = () => ({ "Content-Type": "application/json", "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]')?.content || "" });
  const path = (step) => `/api/activity/report${step ? `/${step}` : ""}`;
  const bodyOf = (more) => JSON.stringify({ code: CODE, as: SIDE, ...more });
  async function ask(step, more) {
    const r = await fetch(path(step), { method: "POST", credentials: "same-origin", cache: "no-store", headers: headers(), body: bodyOf(more) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `Looking Glass answered ${r.status}`);
    return d;
  }
  let clock = 0;
  function say(text, bad) {
    const b = $("rpSay"); b.textContent = text; b.className = `mg-toast ${bad ? "bad" : "ok"}`; b.hidden = !text;
    clearTimeout(clock); clock = setTimeout(() => { b.hidden = true; }, bad ? 15000 : 6000);
  }
  const redraw = () => M.keep(S.draw);
  /* one step of the report: the server does it, the page shows the record it answers with; the reader stays where they are. got: what the
     page does with a good answer before it is drawn anew. The cover that keeps a second press away goes after a while: then it is said */
  async function change(step, more, { busy, done, got } = {}) {
    if (S.busy) { say("The last step is still running. Try again when it is done.", true); return null; }
    S.busy = true; window.LGLoader.busy(busy || "Saving");
    try {
      const d = await ask(step, more);
      S.view = d.report; got?.(d); window.LGFindingsLive?.mine(); redraw(); say(done || "");
      return d;
    } catch (e) { say(window.LGLoader.errorText(e, true), true); return null; } finally { S.busy = false; window.LGLoader.ready(); }
  }
  async function download(step, more, button) {
    const got = await window.LGLoader.download(path(step), { button, method: "POST", headers: headers(), body: bodyOf(more) });
    if (!got.ok && got.message) say(got.message, true);
  }
  function start(draw) {
    S.draw = draw;
    const over = () => { $("rpLoading")?.remove(); window.LGLoader.ready(); };
    window.LGLoader.later((async () => {
      S.view = (await ask("", {})).report; document.body.dataset.fid = S.view.finding;
      draw(); over(); window.LGFindingsLive?.watch({});
    })(), (words) => { over(); main.append(el("p", "fd-empty", `Could not open the report: ${words}`)); });
  }

  // ---- parts of a page
  const chips = (values, cls) => { const w = el("div", "av-chips"); for (const v of values) w.append(el("span", `av-chip ${cls || ""}`, v)); return w; };
  const lines = (values) => { if (!values.length) return "–"; const d = el("div", "rp-lines"); for (const v of values) d.append(el("span", null, v)); return d; };
  function facts(rows) {
    const d = el("dl", "rp-facts");
    for (const [name, value] of rows) { const dd = el("dd"); dd.append(dash(value)); d.append(el("dt", null, name), dd); }
    return d;
  }
  /* cols: [[title, row => text or part]]. The box scrolls when the table is wider than the screen, never the page */
  function table(name, cols, rows, none) {
    const wrap = el("div", "av-ipwrap rp-wrap"), t = el("table", "hosts av-ips"), th = el("thead"), titles = el("tr"), tb = el("tbody");
    wrap.tabIndex = 0; wrap.setAttribute("role", "region"); wrap.setAttribute("aria-label", name);
    for (const [title] of cols) { const h = el("th", null, title); h.scope = "col"; if (!title) h.setAttribute("aria-label", "Actions"); titles.append(h); }
    for (const r of rows) {
      const tr = el("tr");
      for (const [, f] of cols) { const td = el("td"); td.append(dash(f(r))); tr.append(td); }
      tb.append(tr);
    }
    if (!rows.length) { const tr = el("tr"), td = el("td", "muted", none || "None."); td.colSpan = cols.length; tr.append(td); tb.append(tr); }
    th.append(titles); t.append(th, tb); wrap.append(t); return wrap;
  }
  /* the source of the regions, its day and its credit: beside every region the page shows */
  function estimate(located) {
    const p = el("p", "rp-credit");
    if (!located.length) { p.textContent = "No region is known for these hosts."; return p; }
    p.append(`Regions are an estimate: ${located.map((x) => `${x.source} of ${x.day}`).join(", ")}. `);
    for (const [name, url] of new Map(located.flatMap((x) => x.credit)).entries()) p.append(window.LGMp.extLink(url, name), " ");
    return p;
  }
  function history(view) {
    const ul = el("ul", "av-trail");
    for (const h of view.history) ul.append(el("li", "muted", `${when(h.at)} UTC: ${h.what}, ${h.by}`));
    return ul;
  }
  const constituency = (view) => (view.constituency ? [el("p", "rp-note", view.constituency)] : []);

  // ---- one host, by its number
  const request = (x) => `${x.method} ${x.asked}${x.query ? `?${x.query}` : ""}`.trim();
  function excerpt(d) {
    const t = table("Log excerpt", [["Time (UTC)", (x) => when(x.t)], ["Host", (x) => x.ip], ["Request or reason", request], ["Response", (x) => x.result], ["Client signature", (x) => x.client]], d.lines);
    /* d.unseen is there where the lines come from the log extract; those after a sign-in, before their release, are the first ones */
    const what = d.unseen === undefined ? "The first lines" : 'The first and last lines, and between them each different request with a part after the "?"';
    const left = d.unseen ? ` ${fmt(d.unseen)} more of these requests are in the log extract alone.` : "";
    return [t, ...(d.more > 0 ? [el("p", "mg-cut", `${what}: ${fmt(d.lines.length)} of ${fmt(d.of)}.${left}`)] : [])];
  }
  function exposureOf(d) {
    const x = d.exposure || d.outside.internetdb;
    if (!x) return [];
    return [el("h4", null, "Exposure of the host"), facts([["Open ports", (x.ports || []).join(", ")], ["Software", (x.software || []).join(", ")], ["Known vulnerabilities of the software version the source saw", (x.cves || []).join(", ")], ["Source", `${x.source}${x.at ? `, ${when(x.at)} UTC` : ""}`]])];
  }
  function outsideOf(d) {
    const rows = Object.entries(d.outside).filter(([k]) => k !== "internetdb").map(([, x]) => [x.source, `${x.facts?.length ? x.facts.map(([a, b]) => `${a}: ${b}`).join("; ") : x.said}${x.at ? ` (${when(x.at)} UTC)` : ""}`]);
    return rows.length ? [el("h4", null, "External intelligence"), facts(rows), el("p", "av-sub", "Reported by third parties, not verified by us.")] : [];
  }
  /* what a request that fits a pattern is called, and what it does not show */
  const RESEMBLE = "Requests that resemble known exploits", NOT_SHOWN = "An attempt does not show that the host has this weakness itself, nor that it worked.";
  function assessment(d) {
    const s = d.itself, u = el("ul"), why = [...s.compromised.reasons, ...s.vulnerable.reasons];
    for (const w of why) u.append(el("li", null, w));
    return [el("h4", null, "Is the host itself compromised?"), el("p", null, `${s.compromised.verdict}.${s.said ? ` ${s.said}` : ""}`), ...(why.length ? [u] : []), el("p", "av-sub", s.note)];
  }
  function hostParts(d) {
    const h = d.host;
    return [facts([["Organisation", h.org], ["Country", `${d.country}, an estimate`], ["Events", fmt(h.events)], ["Active (UTC)", `${when(h.first)} to ${when(h.last)}`], ["Most active hour", d.hour], ["Abuse score", h.score == null ? "–" : `${h.score} of 100, from our own data`]]),
      ...assessment(d),
      el("h4", null, "ATT&CK techniques"), table("Techniques", [["Technique", (t) => t.id], ["Events", (t) => fmt(t.n)], ["Observed", (t) => lines(t.what)]], d.techniques, "Nothing here matches a technique."),
      el("h4", null, RESEMBLE), table(RESEMBLE, [["CVE", (t) => t.cve], ["Request", (t) => t.words], ["Evidence", (t) => t.grade], ["Number", (t) => fmt(t.n)], ["Example", (t) => t.example]], d.tried, "No request here resembles a known exploit."),
      ...exposureOf(d), ...outsideOf(d), el("h4", null, "Log excerpt"), ...excerpt(d)];
  }
  /* the details of a host in a card of their own, opened and closed by its name in the table. at: { host, data } */
  async function toggleHost(at, name, part, then) {
    if (at.host === name) { at.host = ""; at.data = null; M.keep(then); return; }
    try { at.data = await ask("look", { host: name, ...(part ? { part } : {}) }); at.host = name; } catch (e) { say(window.LGLoader.errorText(e), true); return; }
    M.keep(then);
  }
  const hostLink = (at, row, part, then) => {
    const b = btn("rp-link", row.address, () => window.LGLoader.later(toggleHost(at, row.host, part, then)), `host ${row.host}`);
    b.setAttribute("aria-expanded", String(at.host === row.host)); return b;
  };

  // ---- charts, as the Executive page's
  function card(title, sub, cls, ...parts) {
    const a = el("article", `mg-card ${cls || ""}`), h = el("header");
    h.append(el("h2", null, title)); if (sub) h.append(el("p", null, sub));
    a.append(h, ...parts); return a;
  }
  const empty = () => el("p", "mg-empty", "Nothing for this selection.");
  const cut = (shown, all, noun) => { const t = window.LGShare.cut(shown, all, noun); return t ? [el("p", "mg-cut", `${t} shown.`)] : []; };
  /* rows: [[name, number, press or nothing, chosen]] */
  function bars(rows, unit, key, noun) {
    const d = el("div", "mg-bars"), max = Math.max(1, ...rows.map((r) => r[1]));
    if (!rows.length) d.append(empty());
    rows.slice(0, MOST).forEach(([name, n, go, on], i) => {
      const b = btn(`mg-bar${on ? " on" : ""}`, null, go, `${key} ${i}`), t = el("span", "t"), f = el("i");
      f.style.width = `${(100 * n) / max}%`; t.append(f); b.append(el("span", "l", name), t, el("b", null, fmt(n)));
      if (go) b.setAttribute("aria-pressed", String(!!on));
      b.lgTip = () => ({ t: name, big: [fmt(n), n === 1 ? unit : `${unit}s`], act: go ? "Select it to focus every chart on it." : "" });
      d.append(b);
    });
    d.append(...cut(Math.min(MOST, rows.length), rows.length, noun)); return d;
  }
  function slice(from, to, colour) {
    const at = (t, r) => `${(80 + r * Math.cos(t)).toFixed(2)} ${(80 + r * Math.sin(t)).toFixed(2)}`, big = to - from > Math.PI ? 1 : 0;
    return sv("path", { d: `M${at(from, 64)}A64 64 0 ${big} 1 ${at(to, 64)}L${at(to, 42)}A42 42 0 ${big} 0 ${at(from, 42)}Z`, fill: colour, class: "slice" });
  }
  function donut(rows, unit) {
    const all = rows.reduce((a, r) => a + r[1], 0);
    if (!all) return empty();
    const d = el("div", "mg-donut"), s = sv("svg", { viewBox: "0 0 160 160", class: "mg-donut-svg", role: "img", "aria-label": rows.map(([n, v]) => `${n} ${window.LGShare.of(v, all)}`).join(", ") }), list = el("ul", "mg-legend");
    let a = -Math.PI / 2;
    rows.forEach(([name, n], i) => {
      const colour = COLOURS[i % COLOURS.length], z = a + (2 * Math.PI * n) / all, p = slice(a, z - 0.0001, colour), li = el("li"), b = btn("", null, null), k = el("i");
      p.lgTip = b.lgTip = () => ({ t: name, big: [fmt(n), n === 1 ? unit : `${unit}s`], sub: `${window.LGShare.of(n, all)} of the selection` });
      k.style.background = colour; b.append(k, el("span", null, name), el("b", null, window.LGShare.of(n, all))); li.append(b); list.append(li); s.append(p); a = z;
    });
    s.append(sv("text", { x: 80, y: 78, class: "dc-big", "text-anchor": "middle" }, fmt(all)), sv("text", { x: 80, y: 95, class: "dc-small", "text-anchor": "middle" }, `${unit}s`));
    d.append(s, list); return d;
  }
  function peakOf(s, time, X, Y, L, W) {
    const most = Math.max(...time.n), i = time.n.indexOf(most), x = X(i), y = Y(most), side = x < L + 90 ? "start" : x > W - 100 ? "end" : "middle", off = { start: 8, end: -8, middle: 0 }[side];
    s.append(sv("line", { x1: x, x2: x, y1: y, y2: Y(0), class: "peakline" }), sv("circle", { cx: x, cy: y, r: 5, class: "peak" }), sv("text", { x: x + off, y: Math.max(y - 10, 12), class: "peaktxt", "text-anchor": side }, `Peak ${when(time.from + i * time.step)} · ${fmt(most)}`));
  }
  function area(time) {
    if (!time) return empty();
    const N = time.n.length, W = 760, H = 210, L = 38, B = 26, T = 30, most = Math.max(1, ...time.n), X = (i) => L + (i * (W - L - 8)) / (N - 1), Y = (v) => T + (H - T - B) * (1 - v / most), ticks = Math.min(4, most);
    const s = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "mg-area", role: "img", "aria-label": `Events over time, from ${when(time.from)} to ${when(time.from + N * time.step)} UTC; at most ${fmt(most)} in one part` });
    const fade = sv("linearGradient", { id: "rpFade", x1: 0, x2: 0, y1: 0, y2: 1 }), defs = sv("defs", {});
    fade.append(sv("stop", { offset: "0%", "stop-color": "#5b8def", "stop-opacity": ".55" }), sv("stop", { offset: "100%", "stop-color": "#5b8def", "stop-opacity": "0" })); defs.append(fade); s.append(defs);
    for (let k = 0; k <= ticks; k++) { const v = (most * k) / ticks; s.append(sv("line", { x1: L, x2: W - 8, y1: Y(v), y2: Y(v), class: "grid" }), sv("text", { x: L - 6, y: Y(v) + 3, class: "ax", "text-anchor": "end" }, fmt(Math.round(v)))); }
    const line = time.n.map((v, i) => `${i ? "L" : "M"}${X(i).toFixed(1)} ${Y(v).toFixed(1)}`).join("");
    s.append(sv("path", { d: `${line}L${X(N - 1)} ${Y(0)}L${X(0)} ${Y(0)}Z`, fill: "url(#rpFade)" }), sv("path", { d: line, class: "stroke" }));
    for (const [i, side] of [[0, "start"], [N / 2, "middle"], [N - 1, "end"]]) s.append(sv("text", { x: X(i), y: H - 8, class: "ax", "text-anchor": side }, when(time.from + (i === N - 1 ? N : i) * time.step)));
    peakOf(s, time, X, Y, L, W);
    time.n.forEach((v, i) => {
      const r = sv("rect", { x: X(i) - (W - L) / N / 2, y: T, width: (W - L) / N, height: H - T - B, class: "hit" });
      r.lgTip = () => ({ t: `${when(time.from + i * time.step)} to ${when(time.from + (i + 1) * time.step)} UTC`, big: [fmt(v), v === 1 ? "event" : "events"] }); s.append(r);
    });
    return s;
  }
  /* a ranked list. rows: [{ id, name, tags: [[text, tone]], n, about: [texts] }]; what is open stays open when the page draws anew */
  const OPEN = new Set();
  function rankRow(r, i, max, unit, key) {
    const it = el("div", "mg-rank-item"), row = el("div", "mg-rank-row"), m = el("div", "m"), name = el("div", "nm"), tags = el("span", "tags"), bar = el("span", "t"), f = el("i"), v = el("div", "v"), acts = el("div", "acts"), inside = el("div", "mg-inline"), id = `${key} ${r.id}`;
    const show = () => {
      const on = OPEN.has(id);
      it.classList.toggle("open", on); more.textContent = on ? "Hide" : "Explain"; more.setAttribute("aria-expanded", String(on));
      inside.replaceChildren(...(on ? r.about.filter(Boolean).map((t) => el("p", null, t)) : []));
    };
    const more = btn("mg-mini mg-explain-btn", "", () => { if (!OPEN.delete(id)) OPEN.add(id); show(); }, `${key} ${i}`);
    name.append(el("b", null, r.id), el("small", null, r.name)); for (const [text, tone] of r.tags) tags.append(el("span", `mg-tag ${tone}`, text));
    f.style.width = `${(100 * r.n) / max}%`; bar.append(f); m.append(name, tags, bar); v.append(el("b", null, fmt(r.n)), el("small", null, r.n === 1 ? unit : `${unit}s`));
    acts.append(more); row.append(el("span", "n", String(i + 1)), m, v, acts); it.append(row, inside); show(); return it;
  }
  function rank(rows, unit, key) {
    const d = el("div", "mg-rank"), max = Math.max(1, ...rows.map((r) => r.n));
    if (!rows.length) d.append(empty());
    rows.slice(0, 10).forEach((r, i) => d.append(rankRow(r, i, max, unit, key)));
    d.append(...cut(Math.min(10, rows.length), rows.length, "")); return d;
  }

  // ---- the regions: the platform's own map (region-map.js) and list, one country at a time
  const FILES = new Map(), HERE = new Map();      // asked for; there
  function fileOf(iso) {
    if (!FILES.has(iso)) {
      FILES.set(iso, fetch(`/static/data/adm1/${encodeURIComponent(iso)}.json`).then((r) => {
        if (r.status === 404) return null;
        if (!r.ok) throw new Error(`Looking Glass answered ${r.status}`);
        return r.json();
      }).then((shapes) => { HERE.set(iso, shapes); return shapes; }, (e) => { FILES.delete(iso); throw e; }));
    }
    return FILES.get(iso);
  }
  function regionTip(tip, reg, r) {
    tip.append(el("b", null, window.LGRegions.shortName(reg.name)));
    tip.append(r ? el("p", "big", `${count(r.hosts, "host")} · ${count(r.events, "event")}`) : el("p", "muted", "No host in this region."));
  }
  const nameOf = (r) => r.region || "Region not known";
  function regionList(rows, m) {
    const box = el("div", "mg-tree"), max = Math.max(1, ...rows.map((r) => r.hosts));
    box.append(el("p", "mg-tree-head", "Hosts per region"));
    rows.forEach((r, i) => {
      const g = el("div", `mg-tree-reg${m.on?.(r) ? " on" : ""}`), b = btn("mg-tree-row", null, m.pick ? () => m.pick(r) : null, `region ${r.iso} ${i}`), t = el("span", "t"), f = el("i");
      f.style.width = `${(100 * r.hosts) / max}%`; t.append(f); b.append(el("b", "l", nameOf(r)), t, el("b", "v", fmt(r.hosts)));
      if (m.pick) b.setAttribute("aria-pressed", String(!!m.on?.(r)));
      g.append(b); box.append(g);
    });
    return box;
  }
  function mapInto(wrap, svg, tip, note, rows, m) {
    const at = m.at, iso = at.iso;
    /* all that takes room beside the drawing itself: whether there is a map, and the words under it. Gives the regions by their place */
    const stand = (shapes) => {
      const known = rows.filter((r) => r.region), byKey = new Map();
      wrap.classList.toggle("nomap", !shapes);
      if (!shapes) { note.textContent = iso ? "No map for this country." : "The country of these hosts is not known."; return byKey; }
      const find = window.LGRegions.index(shapes);
      for (const r of known) { const k = find(r.region); if (k) byKey.set(k, r); }
      const off = known.length - byKey.size;
      note.textContent = off > 0 ? `${count(off, "region")} of the list ${off === 1 ? "has" : "have"} no place of ${off === 1 ? "its" : "their"} own on this map.` : "";
      return byKey;
    };
    const put = (shapes) => {
      if (!wrap.isConnected && wrap.dataset.drawn) return;
      const byKey = stand(shapes); svg.replaceChildren();
      if (!shapes) return;
      const flip = () => { at.whole = !at.whole; put(shapes); svg.querySelector(".mg-frame")?.focus({ preventScroll: true }); };      // the pressed line is drawn anew
      window.LGRegionMap.draw(svg, { shapes, byKey, tip, size: (r) => r.hosts, on: (r) => !!m.on?.(r), pick: m.pick, view: at.view, word: (r) => count(r.hosts, "host"), fill: regionTip, whole: !!at.whole, flip });
    };
    // drawn once it stands on the page: the drawing measures itself. Its room is taken before, while LGMotion.keep still holds the reader's place
    const here = !iso || HERE.has(iso);
    if (here) stand(HERE.get(iso)); else note.textContent = "Loading the map…";
    requestAnimationFrame(() => {
      wrap.dataset.drawn = "1";
      if (here) { put(HERE.get(iso)); return; }
      window.LGLoader.later(fileOf(iso).then((shapes) => M.keep(() => put(shapes))), (words) => { note.textContent = `Could not load the map: ${words}`; });
    });
  }
  /* m: { regions, located, at: { iso, whole, view } (the country in view, null until there is one, "" for hosts whose country is not known; and how close; kept by the page), on(row), pick(row) or none, again() } */
  function regionCard(m, cls) {
    const lands = new Map(m.regions.map((r) => [r.iso, r.country])), at = m.at, box = el("div", "rp-regions");
    if (!lands.has(at.iso)) { at.iso = m.regions[0]?.iso || ""; at.whole = false; }
    if (lands.size > 1) {
      const row = el("div", "rp-lands"); row.setAttribute("role", "group"); row.setAttribute("aria-label", "Country on the map");
      for (const [iso, name] of lands) {
        const n = m.regions.filter((r) => r.iso === iso).reduce((a, r) => a + r.hosts, 0), b = btn("mg-mini", `${name} · ${fmt(n)}`, () => { at.iso = iso; at.whole = false; m.again(); }, `land ${iso || "none"}`);
        b.setAttribute("aria-pressed", String(iso === at.iso)); row.append(b);
      }
      box.append(row);
    }
    const rows = m.regions.filter((r) => r.iso === at.iso), wrap = el("div", "mg-mapwrap"), svg = sv("svg", { class: "mg-map", viewBox: "0 0 520 420", role: "group", "aria-label": `Map of the regions of ${lands.get(at.iso) || "this country"}` }), tip = el("div", "mg-maptip"), note = el("p", "mg-cut");
    at.view ||= {}; svg.dataset.k = "map";      // where the reader left the map: it stays there when the page is drawn anew
    tip.hidden = true; note.setAttribute("role", "status"); wrap.append(window.LGRegionMap.box(svg), regionList(rows, m), tip);
    mapInto(wrap, svg, tip, note, rows, m);
    const none = rows.filter((r) => !r.region).reduce((a, r) => a + r.hosts, 0);
    box.append(wrap, note, ...(none ? [el("p", "mg-cut", `Region not known: ${count(none, "host")}.`)] : []), estimate(m.located));
    return card("Regions", `Source hosts per region, an estimate${m.pick ? " · select one to focus every chart on it" : ""}`, cls || "", box);
  }

  window.LGReport = { RESEMBLE, NOT_SHOWN, $, el, btn, fmt, count, when, dash, main, S, ask, say, change, download, start, redraw, keep: M.keep, chips, lines, facts, table, dropdown: M.dropdown, estimate, history, constituency, excerpt, hostParts, hostLink,
    card, bars, donut, area, rank, regionCard, nameOf };
})();
