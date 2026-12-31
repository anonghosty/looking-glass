/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: Attack patterns: behaviour that several hosts share or one host repeats (activity_patterns.py). A card for each,
   the chosen one beside them. Its profile is another part of the page (activity-pattern.js). */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S } = B;
  const HOW = { seq: "One line for each host. The numbers are the steps listed below, in the order they were requested. Point at a step for its time.",
    other: "One line for each host, one mark for each event. The scale is the time since that host's first event, so shared behaviour lines up. Point at a mark for details." };
  let printed = null;

  function scale(p, from, to) {
    const n = p.trend.length, top = p.trend.indexOf(Math.max(...p.trend)), s = el("span", "pt-scale");
    s.append(el("i", null, B.at(from)), el("i", null, `peak ${fmt(p.trend[top])}, ${B.at(from + (top * (to - from)) / n)}`), el("i", null, B.at(to))); return s;
  }
  function patternCard(p, now, [from, to]) {
    const colour = K.kindOf(B.loudest(p.kinds))[1], b = btn("pt-card lg-lit", null, () => { S.pattern = p.id; B.redraw("patterns"); }, `pattern ${p.id}`), n = el("span", "pt-n"), w = el("span", "pt-w");
    b.style.setProperty("--tone", colour); b.setAttribute("aria-pressed", String(p === now)); n.append(el("b", null, fmt(p.events)), el("small", null, p.events === 1 ? "event" : "events"));
    w.append(el("small", null, B.cut(p.steps?.length ? p.steps.slice(0, 3).join(" › ") : p.detail, 120)), el("small", "muted", `${B.plural(p.hosts, "host")} in ${B.plural(p.networks, "network")}`));
    b.append(el("b", "pt-name", p.name), n); if (p.trend?.length) b.append(B.spark(p.trend, colour, { from, to, word: "events" }), scale(p, from, to));
    b.append(w); return b;
  }
  function factsOf(p) {
    const f = el("div", "pt-facts");
    for (const [name, v] of [["Hosts", fmt(p.hosts)], ["Networks", fmt(p.networks)], ["Events", fmt(p.events)], ["Baseline", p.usual == null ? "–" : fmt(Math.round(p.usual))], ["First seen", B.at(p.first)], ["Last seen", B.at(p.last)]]) { const d = el("div"); d.append(el("small", null, name), el("b", null, v)); f.append(d); }
    return f;
  }
  function kindsOf(p) {
    const l = el("div", "lga-leg");
    for (const [k, n] of B.sortedKinds(p.kinds)) { const s = el("span"), i = el("i"); i.style.background = K.kindOf(k)[1]; s.append(i, `${K.kindOf(k)[0]}, ${fmt(n)}`); l.append(s); }
    return l;
  }
  function patternActs(p) {
    const story = (S.answer.stories || []).find((s) => s.ips.some((ip) => p.ips.includes(ip)));
    return B.acts(btn("lg-btn primary", "Open pattern profile", () => B.openPattern(p.id), "pattern profile"),
      ...(K.mayChange() && B.partOf("report") ? [btn("lg-btn", "Report this pattern", () => B.openReport({ ips: p.ips, pattern: p.kind }), "pattern report")] : []),
      btn("lg-btn", B.chosen("pattern", p.id) ? "Clear pattern filter" : "Filter page by pattern", () => B.choose("pattern", p.id), "pattern filter"),
      ...(story ? [btn("lg-btn", "Open attack story", () => { S.story = story.id; B.redraw("stories", "impact"); B.show("activity", "pStory"); }, "pattern story")] : []),
      btn("lg-btn", "All hosts and events", () => B.look({ kind: "Attack pattern", title: p.name, extra: { pattern: p.id } }), "pattern all"));
  }
  function patternSide(p, box) {
    const side = el("div", "pt-side"), wide = box.clientWidth || 1200, room = window.innerWidth <= 1000 ? wide - 76 : ((wide - 66) * 8) / 13 - 40;
    side.append(el("h3", null, p.name), el("p", "au-sub", p.rule), factsOf(p), el("p", "pt-how", p.steps?.length ? HOW.seq : HOW.other), B.patternPrint(p, room), kindsOf(p));
    if (p.hosts > (p.print || []).length) side.append(el("p", "au-sub", `${fmt((p.print || []).length)} of ${B.plural(p.hosts, "host")} are drawn.`));
    if (p.steps?.length) {
      const o = el("ol", "pt-steps");
      for (const q of p.steps) { const li = el("li"); li.append(K.link(B.cut(q, 90), () => B.look({ kind: "Resource", title: q, extra: { pattern: p.id, asked: q }, filter: ["asked", q] }), `pattern step ${q}`, true)); o.append(li); }
      side.append(o);
    } else side.append(el("p", "au-sub", p.detail));
    const t = el("p", "pt-tech"); t.append(el("b", null, p.technique), ` ${p.technique_name}`); side.append(t);
    if (p.kind === "auth" && S.answer.notes?.signins_failed) side.append(hint(S.answer.notes.signins_failed));
    side.append(patternActs(p));
    if (printed !== null && printed !== p.id) side.classList.add("pt-new");      // the marks come in for another pattern, never for a refresh
    printed = p.id; return side;
  }
  function drawPatterns(a) {
    const box = $("pPatterns"), all = a.patterns?.rows || [], p = all.find((x) => x.id === S.pattern) || all[0], reachOf = B.reach(a), y = box.querySelector(".pt-list")?.scrollTop || 0;
    const out = [K.head("Attack patterns", B.csvButton("/api/activity/patterns.csv", "looking-glass-patterns.csv", B.choiceNow, "pattern csv")), hint("Behaviour that several hosts share or one host repeats, in the selected period. A correlation, not proof of a common actor.")];
    if (!p) { box.replaceChildren(...out, el("p", "muted", "No pattern in this choice.")); return; }
    const grid = el("div", "pt-grid"), list = el("div", "pt-list"); list.setAttribute("role", "group"); list.setAttribute("aria-label", "Patterns");
    list.append(...all.map((x) => patternCard(x, p, reachOf))); if (a.patterns.more) list.append(hint(`and ${fmt(a.patterns.more)} more in the CSV`));
    grid.append(list, patternSide(p, box)); box.replaceChildren(...out, grid); list.scrollTop = y;
  }
  window.LGActivity.part("patterns", { draw: drawPatterns, box: "pPatterns" });
})();
