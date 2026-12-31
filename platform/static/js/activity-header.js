/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the header in the Overview's form (figures, threat level, two clocks, period), the filters, the chips of
   the choice and the headline. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt } = K, { $, S } = B;
  const LEVEL = ["#30a46c", "#30a46c", "#ffc53d", "#f76b15", "#e5484d"];
  const iso = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ");

  // ---- the strip
  function figure(name, value, go, crit, least) {
    const b = btn(`kpi click${crit ? " crit" : ""}`, null, go, `strip ${name}`);
    b.append(el("span", "kpi-label", name), el("span", "kpi-value", `${least ? "at least " : ""}${fmt(value)}`)); return b;
  }
  function drawStrip(a) {
    const t = a.top || {}, to = (id) => () => B.show("activity", id), least = a.more?.stories_least;
    $("kpis").replaceChildren(figure("Events in period", t.events, to("pTime")), figure("Hostile events", t.hostile, to("pMap")), figure("Source hosts", t.hosts, to("pHosts")),
      figure("Attack stories", t.stories, to("pStory"), false, least), figure("Open cases", t.open_cases, to("pStory"), false, least), figure("Locks active", t.locks, () => B.show("locked"), true));
  }
  function drawLevel(a) {
    const n = a.top?.level, bar = $("levelBar"), words = n == null ? "not known" : a.top.level_word;
    [...bar.children].forEach((i, at) => { i.className = n != null && at < n ? "on" : ""; i.style.setProperty("--lc", LEVEL[n || 0]); });
    bar.setAttribute("aria-label", `Threat level: ${words}`);
    bar.lgTip = () => ({ t: `Threat level: ${words}`, sub: n == null ? "" : `${n} of 4` });
  }
  function drawPeriod() {
    const s = $("lgxPeriod"), option = (name, value, on) => { const o = el("option", null, name); o.value = value; o.selected = on; return o; };
    s.replaceChildren(...(S.zoom ? [option(B.span(...S.zoom), "zoom", true)] : []), ...(!S.zoom && S.period == null ? [option("Whole log", "whole", true)] : []), ...B.PERIODS.map(([name, sec]) => option(name, String(sec), !S.zoom && S.period === sec)));
  }
  $("lgxPeriod").addEventListener("change", (ev) => { const seconds = Number(ev.target.value); if (seconds) B.setPeriod(seconds); });
  const tick = () => { $("clkNow").textContent = iso(Date.now() / 1000); };
  tick(); setInterval(tick, 1000);

  // ---- the filters: the values of the last answer that this filter did not narrow
  const lists = {};
  function valuesOf(a) {
    const r = a.rankings || {}, hosts = [...(a.hosts || [])].sort((x, y) => y.n - x.n).slice(0, 50).map((h) => [h.ip, h.n]);
    return { kind: B.sortedKinds(a.numbers?.kinds), net: r.networks || [], host: hosts, sig: r.clients || [], asked: r.files || [], behaviour: (a.behaviours || []).filter((b) => b.value).map((b) => [b.id, b.value]) };
  }
  const NAMES = { kind: ["Event type", "All types", (v) => K.kindOf(v)[0]], net: ["Network", "All networks", String], host: ["Source host", "All hosts", String],
    sig: ["Client signature", "All signatures", String], asked: ["Resource", "All resources", String], behaviour: ["Classification", "All names", (v) => B.behaviourName(v)] };
  function pickTile(label, value, options, on, key) {
    const t = el("label", "lgx-tile"), s = el("select", "lg-enhance"); s.setAttribute("aria-label", label); s.dataset.k = key;
    for (const [v, name] of options) { const o = el("option", null, name); o.value = v; o.selected = v === value; s.append(o); }
    s.addEventListener("change", () => on(s.value)); t.append(el("small", null, label), s); window.LGMotion.dropdown(s); t.classList.toggle("on", value !== options[0][0]);
    return t;
  }
  function filterTile(kind) {
    const [label, every, name] = NAMES[kind], list = lists[kind] || [], now = S.pick[kind], rows = list.map(([v, n], i) => [String(i), `${B.cut(name(v), 44)} (${fmt(n)})`]);
    let at = now === undefined ? "" : String(list.findIndex(([v]) => v === now));
    if (at === "-1") { rows.push(["now", B.cut(name(now), 44)]); at = "now"; }
    return pickTile(label, at, [["", every], ...rows], (v) => { if (v !== "now") B.choose(kind, v === "" ? null : list[Number(v)][0]); }, `filter ${kind}`);
  }
  const TIMED = ["header", "figures", "stories", "timeline", "charts", "patterns", "hosts", "log"];      // the parts that show a time in the chosen zone
  function drawFilters(a) {
    const values = valuesOf(a);
    for (const kind in NAMES) if (S.pick[kind] === undefined || !lists[kind]) lists[kind] = values[kind];
    $("lgxBar").replaceChildren(...Object.keys(NAMES).map(filterTile), pickTile("Time zone", S.tz, [["utc", "UTC"], ["local", "Local time"]], (v) => { S.tz = v; B.redraw(...TIMED); }, "filter zone"));
  }

  // ---- the chips
  const titleOf = (id) => (S.answer.stories || []).find((s) => s.id === id)?.title || "chosen story";
  const patternName = (id) => (S.answer.patterns?.rows || []).find((p) => p.id === id)?.name || "chosen pattern";
  const CHIP = { kind: ["Event type", (v) => K.kindOf(v)[0]], country: ["Country", String], area: ["Region", (v) => B.geo.regionName(...v)], town: ["City", (v) => B.geo.cityName(v[2])], net: ["Network", String], host: ["Host", String], sig: ["Client signature", String], asked: ["Resource or reason", String],
    hour: ["Hour", (v) => `${B.hourWords(v)} ${B.zone()}`], story: ["Story", titleOf], pattern: ["Pattern", patternName], behaviour: ["Classification", (v) => B.behaviourName(v)] };
  function chip(name, value, off) {
    const b = btn("chip", null, off, `chip ${name}`); b.append(el("i", null, `${name}: `), B.cut(value, 90), el("i", null, "  ×"));
    b.setAttribute("aria-label", `Remove the filter ${name}: ${B.cut(value, 90)}`); return b;
  }
  function leftOut(a) {
    const left = a.left_out || {}, own = left.own || 0, scanners = left.scanners || 0;
    if (S.everybody) return [btn("pill-btn", "Leave out our own monitoring and Shadowserver's scanners", () => B.setEverybody(false), "everybody")];
    if (!own && !scanners) return [];
    return [el("span", "muted", `Left out: ${B.plural(own, "event")} of our own monitoring, ${fmt(scanners)} of Shadowserver's scanners.`), btn("pill-btn", "Count them too", () => B.setEverybody(true), "everybody")];
  }
  function drawChips(a) {
    const out = Object.entries(S.pick).map(([k, v]) => chip(CHIP[k][0], CHIP[k][1](v), () => B.choose(k, null)));
    if (S.zoom) out.unshift(chip("Time", `${B.span(...S.zoom)} ${B.zone()}`, () => B.setPeriod(S.period)));
    if (out.length > 1) out.push(btn("pill-btn", "Clear all filters", B.clearAll, "chips off"));
    out.push(...leftOut(a));
    $("chips").replaceChildren(...out); $("chips").hidden = !out.length || S.view !== "activity";
  }

  // ---- the headline
  const VIEW = { locked: ["Access locks", "Who is locked out, until when and why."], abuse: ["Abuse protection", "How the platform slows down and stops abuse."], sources: ["External sources", "What other services know about an attacking host."] };
  function drawHeadline(a) {
    const other = VIEW[S.view];
    $("lgxEye").textContent = `LG Activity · ${other ? other[0] : `${B.span(...B.reach(a))} ${B.zone()}`}`;
    $("lgaH1").textContent = other ? other[1] : a.headline?.text || a.why || "No events in this choice.";
  }
  function drawHeader(a) {
    $("clkData").textContent = a.asof == null ? "not known" : iso(a.asof);
    drawStrip(a); drawLevel(a); drawPeriod(); drawFilters(a); drawChips(a); drawHeadline(a);
  }
  window.LGActivity.part("header", { draw: drawHeader, pressed: drawChips });
})();
