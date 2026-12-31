/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the key metrics. Each opens a window: its baseline, its trend, and the way down to networks, hosts and events. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S } = B;
  const KIND_OF = { file: "file", tls: "tls", limited: "limited", page: "page", missing: "missing", refused: "refused" };
  const RARE = new Set(["file", "tls", "signins_failed", "limited", "refused"]);
  const BLUE = "#5b8def", COLOUR = { signins_failed: K.kindOf("signin")[1], locks: "#e5484d" };
  const ABOUT = { hosts: "Distinct addresses. IPv6 addresses are grouped by /64.", gap: "Median time between two events of the same host, across all hosts.", locks: "Hosts locked at this moment. No baseline: it is a state, not a count of the period.",
    firewall: "Addresses the server's firewall turns away at this moment, in total. It keeps no count for each host, and the filters do not apply." };
  const colourOf = (m) => (KIND_OF[m.id] ? K.kindOf(KIND_OF[m.id])[1] : COLOUR[m.id] || BLUE);

  function trendWords(m) {
    if (m.usual == null || m.value == null) return "";
    if (!m.usual) return m.value ? "new" : "normal";
    const q = m.value / m.usual;
    if (q >= 1.5) return `▲ ${q >= 10 ? Math.round(q) : q.toFixed(1)}×`;
    return q < .67 ? "lower" : "normal";
  }
  const above = (m) => m.most != null && m.value != null && m.value > m.most;

  // ---- the window of a metric
  function baselineTiles(m, a) {
    const box = el("div", "lga-facts"), inWords = (v) => B.inUnit(v, m.unit), has = m.usual != null;
    box.append(K.tile("Current", inWords(m.value), B.span(...B.reach(a))), K.tile("Baseline", has ? inWords(m.usual) : "–", has ? `median of ${fmt(m.periods)} earlier periods` : "not enough history"), K.tile("Normal range", has ? `${inWords(m.low)} to ${inWords(m.high)}` : "–", has ? "middle half" : ""));
    return [box, ...[ABOUT[m.id], a.notes?.[m.id]].filter(Boolean).map((words) => hint(words))];
  }
  function tenOf(a, m) {
    const which = { bytes: ["Largest responses", "largest", "Size", (e) => K.bytes(e.size)], ms: ["Slowest responses", "slowest", "Response time", (e) => B.inUnit(e.ms, "ms")] }[m.id]; if (!which) return [];
    const [title, list, name, value] = which;
    return [K.sec(title, K.table([["Resource", (e) => K.link(B.cut(e.path || e.reason || "–", 70), () => B.openLine(e), `ten ${e.i}`)], ["Host", (e) => K.host(e.ip, `ten ${e.i} `)], [name, value]], a.top10?.[list] || []))];
  }
  function ownWindow(m, a, ...parts) { B.openWindow("Key metric", m.name, [], (body) => body.append(...baselineTiles(m, a), ...parts)); }
  function signinWindow(m, a) {
    const failed = (a.attempts || []).filter((x) => !x.ok), rows = failed.slice(0, 50), hosts = a.rankings?.signins || [];
    ownWindow(m, a, K.sec("Hosts", K.table([["Host", (r) => K.host(r[0], "failed ")], ["Failed sign-ins", (r) => fmt(r[1])]], hosts.slice(0, 20)), K.more((a.more?.signins?.different || 0) - Math.min(20, hosts.length))),
      K.sec("Newest attempts", K.table([["Time", (x) => B.at(x.t)], ["Host", (x) => K.host(x.ip, `try ${x.t} `)], ["Account", (x) => x.who]], rows), K.more((m.value || 0) - rows.length)));
  }
  function lockWindow(m, a) {
    const rows = a.rankings?.locks || [];
    ownWindow(m, a, K.sec("Reasons", K.table([["Reason", (r) => r[0]], ["Hosts", (r) => fmt(r[1])]], rows.slice(0, 20)), K.more((a.more?.locks?.different || 0) - Math.min(20, rows.length))), B.acts(btn("lg-btn", "Open access locks", () => B.show("locked"), "metric locks")));
  }
  function openMetric(m) {
    const a = S.answer;
    if (m.id === "signins_failed") { signinWindow(m, a); return; }
    if (m.id === "locks") { lockWindow(m, a); return; }
    if (m.id === "firewall") { ownWindow(m, a); return; }
    const kind = KIND_OF[m.id];
    B.look({ kind: "Key metric", title: m.name, extra: kind ? { kind } : {}, kinds: kind ? [kind] : undefined, filter: kind ? ["kind", kind] : undefined, before: (b) => [...baselineTiles(m, a), ...tenOf(b, m)] });
  }

  // ---- the tiles
  function metricTip(m) {
    const inWords = (v) => B.inUnit(v, m.unit), rows = m.usual == null ? [] : [[null, "Baseline", inWords(m.usual)], [null, "Normal range", `${inWords(m.low)} to ${inWords(m.high)}`], [null, "Highest before", inWords(m.most)]];
    return { t: m.name, big: [inWords(m.value), m.id === "locks" || m.id === "firewall" ? "at this moment" : "in this period"], rows, sub: above(m) ? "Above every earlier period" : "", act: "Select to open" };
  }
  function noteOf(m) {
    if (m.usual != null) return `baseline ${B.inUnit(m.usual, m.unit)}`;
    if (m.id === "locks") return "at this moment";
    if (m.id === "firewall") return m.value == null ? "not set up" : "addresses, total";
    return m.value == null ? "not known" : "no baseline";
  }
  /* a tile: a name, its figure, one line under it. The classification (activity-names.js) has the same */
  function figureTile(m, tone, key, go, note) {
    const t = btn("au-kpi lg-lit", null, go, key); t.style.setProperty("--tone", tone);
    t.append(el("span", "au-kpi-k", m.name), el("b", null, B.inUnit(m.value, m.unit)), el("small", null, note)); return t;
  }
  function metricTile(m, from, to) {
    const kind = KIND_OF[m.id], rare = RARE.has(m.id) && above(m), t = figureTile(m, colourOf(m), `metric ${m.id}`, () => openMetric(m), noteOf(m)), word = trendWords(m);
    t.classList.toggle("warn", rare); if (kind && B.chosen("kind", kind)) t.setAttribute("aria-pressed", "true");
    if (word) t.append(el("span", `lga-trend${rare ? " up" : ""}`, word));
    if (m.trend?.length) t.append(B.spark(m.trend, colourOf(m), { from, to, unit: m.unit }));
    t.lgTip = () => metricTip(m); return t;
  }
  function drawMetrics(a) {
    const list = a.metrics || [], box = el("div", "au-kpis lga-kpis"), [from, to] = B.reach(a), learned = Math.max(0, ...list.map((m) => (m.usual == null ? 0 : m.periods)));
    box.append(...list.map((m) => metricTile(m, from, to)));
    $("pNumbers").replaceChildren(K.head("Key metrics"), hint(learned ? `Baseline: median of ${fmt(learned)} preceding periods of equal length. Filters apply to the baseline.` : "No baseline: fewer than three earlier periods of this length are in the log."), box);
  }
  Object.assign(B, { figureTile });
  window.LGActivity.part("figures", { draw: drawMetrics, box: "pNumbers" });
})();
