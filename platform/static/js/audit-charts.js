/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the charts of the audit pages, once for every page that shows them (styles: audit.css). Each gives an
   element back and asks the server nothing. Text is set as text.
   window.LGAuditCharts: bars(rows, key, words) · dayChart(days) · hourChart(hours, [from, to]). loader.js first (LGShare). */
(() => {
  "use strict";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const svgEl = (t, a) => { const e = document.createElementNS("http://www.w3.org/2000/svg", t); for (const k in a) e.setAttribute(k, a[k]); return e; };
  const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-GB"));
  function bars(rows, key, fmtv) {                 // horizontal bars: [{label, n}]
    const box = el("div", "au-bars"); const max = Math.max(1, ...rows.map((r) => r[key]));
    if (!rows.length) { box.append(el("p", "muted", "None in the period.")); return box; }
    for (const r of rows) {
      const row = el("div", "au-bar"); const b = el("span", "au-bar-f"); b.style.width = `${Math.max(2, (100 * r[key]) / max)}%`;
      const t = el("span", "au-bar-l", r.label); t.title = r.label;
      row.append(t, el("span", "au-bar-t", "")); row.lastChild.append(b); row.append(el("span", "au-bar-n", fmtv ? fmtv(r[key]) : fmt(r[key]))); box.append(row);
    }
    return box;
  }
  function dayChart(days) {                       // sign-ins per day: successful, failed and refused while locked, stacked
    const W = 720, H = 180, P = 24, n = Math.max(1, days.length), bw = (W - P * 2) / n;
    const max = Math.max(1, ...days.map((d) => d.ok + d.failed + d.locked));
    const s = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "au-chart", role: "img", "aria-label": "Sign-ins per day" });
    for (let i = 0; i <= 4; i++) { const y = H - P - ((H - P * 2) * i) / 4; s.append(svgEl("line", { x1: P, x2: W - P, y1: y, y2: y, class: "au-grid" })); }
    days.forEach((d, i) => {
      let y = H - P; const x = P + i * bw + bw * 0.15, w = Math.max(1, bw * 0.7);
      for (const [k, cls] of [["ok", "au-c-ok"], ["failed", "au-c-fail"], ["locked", "au-c-lock"]]) {
        const h = ((H - P * 2) * d[k]) / max; if (!h) continue; y -= h;
        const r = svgEl("rect", { x, y, width: w, height: h, class: cls }); const t = svgEl("title", {}); t.textContent = `${d.day}: ${d.ok} signed in, ${d.failed} failed, ${d.locked} refused while locked`; r.append(t); s.append(r);
      }
    });
    const lab = (x, t, a) => { const e = svgEl("text", { x, y: H - 6, class: "au-ax", "text-anchor": a }); e.textContent = t; s.append(e); };
    lab(P, days[0]?.day || "", "start"); lab(W - P, days[days.length - 1]?.day || "", "end");
    const top = svgEl("text", { x: P, y: P - 8, class: "au-ax" }); top.textContent = `${max} per day`; s.append(top);
    return s;
  }
  function hourChart(hours, work) {
    const W = 720, H = 150, P = 22, bw = (W - P * 2) / 24, max = Math.max(1, ...hours);
    const s = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "au-chart", role: "img", "aria-label": "Sign-ins by hour of the day (UTC)" });
    s.append(svgEl("rect", { x: P + work[0] * bw, y: P - 6, width: (work[1] - work[0]) * bw, height: H - P * 2 + 6, class: "au-work" }));
    hours.forEach((v, h) => {
      const hh = ((H - P * 2) * v) / max, r = svgEl("rect", { x: P + h * bw + bw * 0.15, y: H - P - hh, width: bw * 0.7, height: hh, class: h >= work[0] && h < work[1] ? "au-c-ok" : "au-c-late" });
      const t = svgEl("title", {}); t.textContent = `${String(h).padStart(2, "0")}:00–${String(h + 1).padStart(2, "0")}:00 UTC: ${window.LGShare.count(v, "sign-in")}`; r.append(t); s.append(r);
      if (h % 3 === 0) { const e = svgEl("text", { x: P + h * bw, y: H - 6, class: "au-ax" }); e.textContent = String(h).padStart(2, "0"); s.append(e); }
    });
    return s;
  }
  window.LGAuditCharts = { bars, dayChart, hourChart };
})();
