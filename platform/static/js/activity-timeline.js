/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the time line, and the same graph in every window. Short stretches are drawn from the 24 equal parts of the
   metrics, longer ones from the hours of the answer. A part without a log is striped: nothing there does not mean that nothing came. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, sv, hint } = K, { $, S, HOUR, DAY } = B;
  const STEPS = [HOUR, 3 * HOUR, 6 * HOUR, DAY], SHORT = 12 * HOUR, HIGH = 210, LEFT = 34, GROUND = 20, TOP = 16, LEAST = 60;
  const WHY = { restart: "The service was restarted.", unreadable: "The log could not be read.", clock: "The clock of the server was changed." };

  // ---- the bars
  function fromTrends(a, from, to) {
    const of = new Map((a.metrics || []).map((m) => [m.id, m.trend || []])), n = of.get("events")?.length || 0; if (!n) return null;
    const step = (to - from) / n, bars = [];
    for (let i = 0; i < n; i++) {
      const kinds = {}; let rest = of.get("events")[i] || 0;
      for (const k of B.KINDS) { const v = of.get(k)?.[i] || 0; if (v) { kinds[k] = v; rest -= v; } }
      if (rest > 0) kinds.left = rest;
      bars.push({ from: from + i * step, to: from + (i + 1) * step, kinds });
    }
    return { step, bars, usual: null };
  }
  function fromHours(a, from, to, most) {
    const step = STEPS.find((s) => (to - from) / s <= most) || DAY, start = Math.floor(from / step) * step, n = Math.max(1, Math.ceil((to - start) / step));
    const bars = Array.from({ length: n }, (_, i) => ({ from: start + i * step, to: start + (i + 1) * step, kinds: {} }));
    for (const [t, kinds] of a.hours || []) {
      const b = bars[Math.floor((t - start) / step)]; if (!b) continue;
      for (const k in kinds) b.kinds[k] = (b.kinds[k] || 0) + kinds[k];
    }
    return { step, bars, usual: step === HOUR ? a.usual?.hour?.[0] ?? null : null };
  }
  function barsOf(a, [from, to], wide) { return (to - from <= SHORT && fromTrends(a, from, to)) || fromHours(a, from, to, wide < 520 ? 30 : 60); }
  function axisWords(t, step, long) {
    if (step >= 6 * HOUR) return B.dayOf(t);
    return long ? `${B.dayOf(t)} ${B.two(B.parts(t).h)}h` : B.clock(t);
  }

  // ---- the drawing
  /* o: zoom: the stretch the answer was asked for, kinds: only these, onBin(from, to), act: what a press does */
  function timeChart(box, a, o) {
    const range = B.reach(a, o.zoom), wide = B.widthOf(box) - (box.clientWidth ? 40 : 0), { step, bars, usual } = barsOf(a, range, wide), kinds = o.kinds || B.KINDS, gaps = a.gaps || [];
    const all = bars.map((b) => kinds.reduce((n, k) => n + (b.kinds[k] || 0), 0)), max = Math.max(1, usual || 0, ...all), bw = (wide - LEFT - 4) / bars.length, y = (v) => HIGH - GROUND - ((HIGH - GROUND - TOP) * v) / max, x = (t) => LEFT + ((t - bars[0].from) / step) * bw;
    const s = sv("svg", { viewBox: `0 0 ${wide} ${HIGH}`, class: "au-chart", role: "group", "aria-label": `Events by time, ${B.span(...range)}` }), wrap = el("div"), about = `Point at a bar, or use the arrow keys.${o.act ? ` ${o.act}` : ""}`, read = el("p", "lga-read", about), guide = sv("line", { y1: TOP, y2: HIGH - GROUND, class: "lga-guide" });
    for (let i = 0; i <= 4; i++) {
      const v = (max * i) / 4; s.append(sv("line", { x1: LEFT, x2: wide - 4, y1: y(v), y2: y(v), class: "au-grid" }));
      if (i % 2 === 0) s.append(sv("text", { x: LEFT - 6, y: y(v) + 3, class: "au-ax", "text-anchor": "end" }, fmt(Math.round(v))));
    }
    const end = bars.at(-1).to, holes = gaps.filter(([from, to]) => to > bars[0].from && from < end);
    for (const [from, to] of holes) {
      const x1 = x(Math.max(from, bars[0].from)), x2 = x(Math.min(to, end));
      s.append(sv("rect", { x: x1, y: TOP, width: Math.max(2, x2 - x1), height: HIGH - GROUND - TOP, fill: "url(#lgaHatch)" }), sv("text", { x: (x1 + x2) / 2, y: TOP - 4, class: "au-ax", "text-anchor": "middle" }, "no log"));
    }
    const every = Math.max(1, Math.ceil(bars.length / Math.max(3, Math.floor(wide / 90)))), long = end - bars[0].from > DAY + HOUR;
    bars.forEach((b, i) => {
      const left = LEFT + i * bw, col = sv("g", { class: "lga-col" }), hole = holes.some(([from, to]) => from < b.to && to > b.from), here = kinds.filter((k) => b.kinds[k]); let ground = HIGH - GROUND;
      for (const k of here) { const h = ((HIGH - GROUND - TOP) * b.kinds[k]) / max; ground -= h; col.append(sv("rect", { "data-kind": k, x: left + bw * .16, y: ground, width: Math.max(1, bw * .68), height: Math.max(.5, h - .8), rx: Math.min(2.5, bw * .15), fill: K.kindOf(k)[1] })); }
      if (i % every === 0) s.append(sv("text", { x: left + 1, y: HIGH - 5, class: "au-ax" }, axisWords(b.from, step, long)));
      const words = `${B.span(b.from, b.to)}: ${B.plural(all[i], "event")}${usual == null ? "" : `, usual ${fmt(Math.round(usual))}`}${here.length ? `. ${here.map((k) => `${K.kindOf(k)[0]} ${fmt(b.kinds[k])}`).join(", ")}` : ""}${hole ? ". No log for a part of this time" : ""}`;
      const hit = sv("rect", { x: left, y: TOP, width: bw, height: HIGH - GROUND - TOP, class: "lga-hit", role: o.onBin ? "button" : "img", "aria-label": words, "data-k": `${o.key || "bar"} ${b.from}` });
      hit.lgTip = () => ({ t: B.span(b.from, b.to), big: [fmt(all[i]), all[i] === 1 ? "event" : "events"], rows: [...B.kindRows(Object.fromEntries(here.map((k) => [k, b.kinds[k]]))), ...(usual == null ? [] : [["#ededef", "Usual", fmt(Math.round(usual))]])], sub: hole ? "No log for a part of this time" : "", act: o.act || "" });
      hit.addEventListener("mouseenter", () => { s.classList.add("at"); col.classList.add("on"); guide.setAttribute("x1", left + bw / 2); guide.setAttribute("x2", left + bw / 2); });
      hit.addEventListener("mouseleave", () => { s.classList.remove("at"); col.classList.remove("on"); });
      hit.addEventListener("focus", () => { read.textContent = words; });
      if (o.onBin) hit.addEventListener("click", () => o.onBin(Math.max(b.from, range[0]), Math.min(b.to, Math.max(range[1], b.from + 1))));
      s.append(col, hit);
    });
    if (usual != null) s.append(sv("line", { x1: LEFT, x2: wide - 4, y1: y(usual), y2: y(usual), class: "lga-usual" }));
    s.append(guide); wrap.append(s, read); box.append(wrap); B.rove(wrap, ".lga-hit");
    return { usual };
  }

  // ---- the panel
  function legendOf(a, box, usual) {
    const l = el("div", "lga-leg"), counts = a.numbers?.kinds || {};
    for (const k of B.KINDS) {
      const [name, colour] = K.kindOf(k), b = btn("", null, () => B.choose("kind", k), `legend ${k}`), i = el("i"); i.style.background = colour; b.setAttribute("aria-pressed", String(B.chosen("kind", k))); b.append(i, name, el("b", null, fmt(counts[k] || 0)));
      const only = (on) => () => { const c = box.querySelector(".au-chart"); c?.classList.toggle("only", on); for (const r of c?.querySelectorAll(".lga-col rect") || []) r.classList.toggle("on", r.dataset.kind === k); };
      b.addEventListener("mouseenter", only(true)); b.addEventListener("mouseleave", only(false)); l.append(b);
    }
    if (usual != null) { const u = el("span"); u.append(el("i", "line"), "Baseline of an hour, all types"); l.append(u); }
    return l;
  }
  function drawTime(a) {
    const box = $("pTime"), gaps = a.gaps || [];
    box.replaceChildren(K.head("Activity timeline", B.csvButton("/api/activity/export.csv", "looking-glass-events.csv", B.choiceNow, "time csv")));
    for (const [from, to, why] of gaps.slice(0, 3)) box.append(hint(`No log ${B.span(from, to)}. ${WHY[why] || ""} An empty place there does not mean that nothing came.`));
    box.append(K.more(gaps.length - 3 + (a.more?.gaps || 0)));
    const whole = B.reach(a), { usual } = timeChart(box, a, { zoom: S.zoom, key: "time", act: "Select it to filter the page by that time.", onBin: (from, to) => { if (to - from >= LEAST && (from > whole[0] || to < whole[1])) B.setZoom(from, to); } });
    box.append(legendOf(a, box, usual));
  }
  Object.assign(B, { timeChart });
  window.LGActivity.part("timeline", { draw: drawTime, box: "pTime" });
  let width = 0, clock = 0;
  new ResizeObserver(([e]) => {      // a graph is drawn at its own width: again when that changed
    const now = Math.round(e.contentRect.width); if (!now || now === width) return;
    const first = !width; width = now; if (first) return;
    clearTimeout(clock); clock = setTimeout(() => B.redraw("timeline", "patterns"), 200);
  }).observe($("pTime"));
})();
