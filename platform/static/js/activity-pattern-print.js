/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the print of an attack pattern: one line for each host, each event a mark, every line from its own start, so
   that what is alike lies one below the other. The same for a pattern's profile, and the linked hosts of an attack story, all on one clock. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, fmt, count, hint, sv } = K;
  const ROW = 19, FOOT = 26, NEAR = 9;

  function lines(p, svg, x, high, length, small) {
    const mark = (at, words, anchor) => svg.append(sv("line", { x1: x(at), x2: x(at), y1: 2, y2: high - 20, class: "pt-line" }), sv("text", { x: x(at), y: high - 6, class: "au-ax", "text-anchor": anchor }, words));
    if (p.steps?.length) { p.steps.forEach((_, i) => mark(i, String(i + 1), "middle")); return; }
    for (let i = 0; i <= 4; i += small ? 2 : 1) { const middle = i === 4 ? "end" : "middle"; mark((length * i) / 4, i ? `+${K.dur((length * i) / 4)}` : "first event", i ? middle : "start"); }
  }
  function markTip(p, host, near) {
    const [sec, kind, step] = near[0], [name, colour] = K.kindOf(kind), after = [null, "After its first event", sec ? K.dur(sec) : "first event"];
    if (step != null && p.steps?.[step]) return { t: `Step ${step + 1}: ${B.cut(p.steps[step], 60)}`, sub: host.ip, rows: [[colour, name, ""], after], act: "Select to open the host" };
    if (near.length === 1) return { t: name, sub: host.ip, rows: [after], act: "Select to open the host" };
    const kinds = {}; for (const m of near) kinds[m[1]] = (kinds[m[1]] || 0) + 1;
    return { t: B.plural(near.length, "event"), sub: host.ip, rows: [...B.kindRows(kinds), after], act: "Select to open the host" };
  }
  function hostRow(p, host, i, wide, edge, x, rule, svg) {
    const y = i * ROW + 11, steps = !!p.steps?.length, g = sv("g", { class: "pt-host", role: "button", "aria-label": `Open ${host.ip}, ${B.plural(host.n, "event")}`, "data-k": `print ${host.ip}` }), marks = steps ? host.marks.filter((m) => m[2] != null) : host.marks;
    g.append(sv("rect", { x: 0, y: y - 9.5, width: wide, height: ROW, rx: 6, class: "pt-hit" }), sv("text", { x: 4, y: y + 3.5, class: "pt-ip" }, host.ip), sv("line", { x1: edge.left, x2: wide - edge.right, y1: y, y2: y, class: "pt-base" }));
    const across = (m) => x(steps ? m[2] : m[0]);
    marks.forEach((m, n) => {
      const fill = K.kindOf(m[1])[1], c = steps ? sv("circle", { cx: across(m), cy: y, r: 2.6, fill, class: "pt-dot" }) : sv("rect", { x: across(m) - .75, y: y - 4.5, width: 1.5, height: 9, rx: .75, fill, class: "pt-dot" });
      c.style.setProperty("--d", `${Math.min(700, i * 50 + n * (steps ? 60 : 8))}ms`); g.append(c);
    });
    g.append(sv("text", { x: wide - 4, y: y + 3.5, class: "pt-cn", "text-anchor": "end" }, edge.right > 40 ? B.plural(host.n, "event") : fmt(host.n)));
    g.lgLive = true; g.lgOut = () => { rule.style.opacity = 0; };
    g.lgTip = (ev) => {
      const b = svg.getBoundingClientRect(), px = ((ev.clientX - b.left) * wide) / b.width, near = marks.filter((m) => Math.abs(across(m) - px) < NEAR).sort((q, r) => Math.abs(across(q) - px) - Math.abs(across(r) - px));
      if (!near.length) { rule.style.opacity = 0; return { t: host.ip, big: [fmt(host.n), host.n === 1 ? "event" : "events"], act: "Select to open the host" }; }
      rule.setAttribute("x1", across(near[0])); rule.setAttribute("x2", across(near[0])); rule.style.opacity = 1;
      return markTip(p, host, near.filter((m) => Math.abs(across(m) - across(near[0])) < 3));
    };
    g.addEventListener("click", () => B.openHost(host.ip)); return g;
  }
  function patternPrint(p, room) {
    const small = window.innerWidth <= 640, wide = Math.max(260, Math.round(room)), rows = p.print || [], steps = p.steps?.length || 0, edge = { left: small ? 122 : 136, right: small ? 30 : 74 }, high = rows.length * ROW + FOOT;
    const spans = rows.map((r) => r.marks.at(-1)?.[0] || 0).sort((a, b) => a - b), length = steps ? Math.max(1, steps - 1) : Math.max(60, spans[Math.floor((spans.length - 1) * .75)] || 0), x = (v) => edge.left + ((wide - edge.left - edge.right) * Math.min(v, length)) / length;
    const svg = sv("svg", { viewBox: `0 0 ${wide} ${high}`, class: "pt-print", role: "group", "aria-label": `${p.name}: events of ${B.plural(rows.length, "host")}, each from its first event` }), rule = sv("line", { y1: 2, y2: high - 20, class: "pt-rule" });
    lines(p, svg, x, high, length, small);
    rows.forEach((r, i) => svg.append(hostRow(p, { ...r, marks: steps ? r.marks : r.marks.filter((m) => m[0] <= length) }, i, wide, edge, x, rule, svg)));
    svg.append(rule); B.rove(svg, ".pt-host"); return svg;
  }
  /* one line for each host, every event a mark, each line from its own first event: what is alike lies one below the other */
  function behaviour(p) {
    const rows = p.print || [], out = [el("p", "au-sub", p.rule)]; if (p.detail) out.push(el("p", "au-sub", p.detail));
    if (!rows.length) return [...out, el("p", "muted", "Nothing to draw.")];
    const steps = p.kind === "seq" && p.steps?.length > 1, W = K.wide(), L = W < 520 ? 140 : 210, R = 16, H = 24, high = rows.length * H + 24, most = steps ? p.steps.length - 1 : Math.max(1, ...rows.flatMap((r) => r.marks.map((m) => m[0])));
    const x = (v) => L + (v / most) * (W - L - R), svg = K.sv("svg", { viewBox: `0 0 ${W} ${high}`, class: "au-chart", role: "group", "aria-label": `${p.name}: events of ${count(p.hosts, "host")}, each from its first event` }), read = el("p", "lgp-read"), all = [];
    rows.forEach((r, i) => {
      const y = i * H + 12; svg.append(K.sv("line", { x1: L, x2: W - R, y1: y, y2: y, class: "au-grid" }), K.sv("text", { x: 0, y: y + 4, class: "au-ax" }, r.ip));
      for (const [s, kind, step] of r.marks) {
        if (steps && step == null) continue;
        const [name, colour] = K.kindOf(kind), at = steps ? `step ${step + 1}: ${p.steps[step] ?? ""}` : `${K.dur(s)} after its first event`;
        all.push({ node: K.sv("rect", { x: x(steps ? step : s) - 2.5, y: y - 8, width: 5, height: 16, rx: 1.5, fill: colour, "fill-opacity": .8, class: "lgp-mark" }), words: `${r.ip}, ${name}, ${at}`,
          tip: () => ({ t: r.ip, sub: at, rows: [[colour, name, ""]], act: "Press to open the host", c: colour }), go: () => window.LGActivity.openHost(r.ip) });
      }
    });
    K.marks(svg, all, read);
    svg.append(K.sv("text", { x: L, y: high - 4, class: "au-ax" }, steps ? "first step" : "first event"), K.sv("text", { x: W - R, y: high - 4, class: "au-ax", "text-anchor": "end" }, steps ? `step ${p.steps.length}` : `+${K.dur(most)}`));
    out.push(svg, read, K.legend([...new Set(rows.flatMap((r) => r.marks.map((m) => m[1])))]));
    if (p.hosts > rows.length) out.push(hint(`${rows.length} of ${count(p.hosts, "host")} are drawn.`));
    return out;
  }

  // ---- linked hosts, each on one clock (activity-stories.js)
  const PACE = 22, STAMP = 140, SMALL = { row: 74, line: 42, left: 8, right: 10, top: 20, band: 14, net: 34 }, WIDE = { row: 46, line: 20, left: 270, right: 92, top: 24, band: 0, net: 36 };
  /* what stands in the lane's first column: a host, an earlier story whose case is still there, or a visitor whose address is gone */
  function laneWords(x) {
    if (x.ip) return [x.ip, x.net || "network not known"];
    const day = B.dayWords(x.day), many = x.hosts > 1 ? `${fmt(x.hosts)} visitors` : "a visitor";
    return x.story ? [B.storyName(x.story), `${many} of ${day}`] : [`${many} of ${day}`, "address no longer kept"];
  }
  const ends = (x) => x.first + (x.marks.at(-1)?.[0] || 0);
  /* the times of the clock: at each quarter, each half or only at both ends, as many as have room for a day and a time (STAMP, in pixels) */
  function clockLines(svg, link, x, high) {
    const parts = [4, 2].find((n) => (x(link.to) - x(link.from)) / n >= STAMP) || 1; let before = "";
    for (let i = 0; i <= parts; i++) {
      const f = i / parts, t = link.from + (link.to - link.from) * f, day = B.dayOf(t), at = x(t);
      svg.append(sv("line", { x1: at, x2: at, y1: 18, y2: high - 4, class: "pt-line" }), sv("text", { x: at, y: 12, class: "au-ax", "text-anchor": { 0: "start", 1: "end" }[f] || "middle" }, day === before ? B.clock(t) : B.at(t))); before = day;
    }
  }
  /* where the words of a lane stand: no footprint is set on them */
  function wordBoxes(names, figure, top, wide, g, small) {
    if (!small) return [];
    return [[0, top, Math.max(names[0].length * 8, names[1].length * 6.6) + g.left + 6, top + 31], [wide - figure.length * 6.6 - 12, top, wide, top + 18]];
  }
  /* the footprints from the end of one lane to the start of the next: straight, on a narrow screen along the gap between the lanes and then down */
  function footprints(svg, a, b, band, taken, begin) {
    const legs = band ? [[[a[0], a[1] + band], [b[0], a[1] + band]], [[b[0], a[1] + band], b]] : [[a, b]]; let n = begin;
    for (const [p, q] of legs) {
      const long = Math.hypot(q[0] - p[0], q[1] - p[1]), turn = (Math.atan2(q[1] - p[1], q[0] - p[0]) * 180) / Math.PI;
      for (let d = 8; d < long - 4; d += PACE) {
        const x = p[0] + ((q[0] - p[0]) * d) / long, y = p[1] + ((q[1] - p[1]) * d) / long; if (taken.some((t) => x > t[0] - 8 && x < t[2] + 8 && y > t[1] - 8 && y < t[3] + 8)) continue;
        const foot = sv("g", { class: "ln-foot", transform: `translate(${x.toFixed(1)} ${y.toFixed(1)}) rotate(${turn.toFixed(1)}) translate(0 ${n % 2 ? -4 : 4})` });
        foot.append(sv("ellipse", { cx: 2, cy: 0, rx: 4.2, ry: 2.2 }), sv("ellipse", { cx: -4.5, cy: 0, rx: 2, ry: 1.8 })); foot.style.setProperty("--d", `${n * 60}ms`); svg.append(foot); n += 1;
      }
    }
    return n;
  }
  function pressOf(lane) {
    if (lane.ip) return [() => B.openHost(lane.ip), "Select to open the host"];
    return lane.story ? [() => B.toStory(lane.story), "Select to open the story"] : [null, ""];
  }
  /* what is on the clock of a lane; of a visitor whose address is gone only that there was one */
  function laneMarks(row, lane, o, y) {
    const { g, x, wide, top } = o;
    row.append(sv("line", { x1: g.left, x2: wide - g.right, y1: y, y2: y, class: "pt-base" }));
    if (lane.first == null) { row.append(sv("circle", { cx: g.left + 6, cy: y, r: 6, class: "ln-gone" })); return; }
    for (const m of lane.marks) row.append(sv("rect", { x: x(lane.first + m[0]) - 1.2, y: y - 8, width: 2.4, height: 16, rx: 1, fill: K.kindOf(m[1])[1], class: "ln-mark" }));
    row.append(sv("text", { x: wide - 4, y: g === SMALL ? top + 13 : y + 4, class: "ln-net", "text-anchor": "end" }, B.plural(lane.n, "event")));
  }
  function laneRow(lane, i, o) {
    const { g, wide, top } = o, y = top + g.line, [name, net] = laneWords(lane), [go, act] = pressOf(lane), known = lane.first != null, [first, second, high] = g === SMALL ? [top + 13, top + 28, g.row - 18] : [y, y + 16, g.row - 4];
    const said = [name, net, known ? `${B.plural(lane.n, "event")}, first ${B.at(lane.first)} ${B.zone()}` : "", o.led ? "began after the one above had ended" : ""].filter(Boolean).join(", ");
    const row = sv("g", { class: `ln-host${go ? " pt-host" : ""}`, role: go ? "button" : "img", "aria-label": go ? `Open ${said}` : said, "data-k": `lane ${lane.ip || `${lane.day} ${i}`}` });
    row.append(sv("rect", { x: 0, y: top, width: wide, height: high, rx: 6, class: "pt-hit" }), sv("text", { x: 6, y: first, class: lane.ip ? "ln-ip" : "ln-who" }, name), sv("text", { x: 6, y: second, class: "ln-net" }, B.cut(net, g.net)));
    laneMarks(row, lane, o, y);
    row.lgTip = () => ({ t: name, sub: net, ...(known ? { big: [fmt(lane.n), lane.n === 1 ? "event" : "events"], rows: [[null, "First event", B.at(lane.first, true)]] } : {}), act });
    if (go) row.addEventListener("click", go);
    return row;
  }
  /* link: {from, to, lanes}; fresh: the story just came up, so the footprints appear one after the other; never at a refresh */
  function lanes(link, room, fresh) {
    const wide = Math.max(260, Math.round(room)), small = wide < 620, g = small ? SMALL : WIDE, all = link.lanes, high = g.top + all.length * g.row, long = Math.max(1, link.to - link.from);
    const x = (t) => g.left + ((wide - g.left - g.right) * Math.max(0, Math.min(long, t - link.from))) / long, lineY = (i) => g.top + i * g.row + g.line;
    const svg = sv("svg", { viewBox: `0 0 ${wide} ${high}`, class: `ln-lanes${fresh ? " fresh" : ""}`, role: "group", "aria-label": `Linked hosts on one clock: ${B.plural(all.length, "line")}` }); let n = 0;
    clockLines(svg, link, x, high);
    all.forEach((lane, i) => {
      const top = g.top + i * g.row, above = all[i - 1], led = !!(above && lane.steps && lane.first != null);
      svg.append(laneRow(lane, i, { g, x, wide, top, led }));
      if (led) n = footprints(svg, [above.first == null ? g.left + 16 : x(ends(above)) + 8, lineY(i - 1)], [x(lane.first) - 8, lineY(i)], g.band, wordBoxes(laneWords(lane), B.plural(lane.n, "event"), top, wide, g, small), n);
    });
    B.rove(svg, ".ln-host"); return svg;
  }
  Object.assign(B, { patternPrint, behaviour, lanes });
})();
