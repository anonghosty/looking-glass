/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the source hosts, ranked. A column's name sorts, a row opens the host in a window: the list stays where it is. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S } = B;
  const WEIGHT = { limited: 1, tls: 1, file: 2, refused: 1 };
  // what a follow-up starts with: signed in after hostile events, then failed probes, then the rest
  const urgency = (h) => (h.signed_in && B.loudest(h.kinds) !== "page" ? 1000 : 0) + Object.entries(h.kinds || {}).reduce((n, [k, v]) => n + v * (WEIGHT[k] || 0), 0);
  const NONE = Number.MAX_SAFE_INTEGER, UP = new Set(["gap", "first"]);
  const SORT = { follow: ["Follow-up", (h) => -urgency(h)], n: ["Highest volume", (h) => -h.n], gap: ["Shortest interval", (h) => h.gap ?? NONE], last: ["Last seen", (h) => -h.last], first: ["First seen", (h) => h.first], bytes: ["Data returned", (h) => -(h.bytes || 0)] };
  const COLUMN = { "Connections": "n", "Median interval (IQR)": "gap", "Data returned": "bytes", "First seen": "first", "Last seen": "last" };
  let turned = false;      // the same column again: the other way round
  function sortBy(key, again) { turned = !!again && S.sort === key && !turned; S.sort = key; B.redraw("hosts"); }

  function hostTip(h) { return { t: h.ip, sub: h.net, big: [fmt(h.n), h.n === 1 ? "event" : "events"], rows: B.kindRows(h.kinds, 5), act: "Select to open the host" }; }
  const columns = [["Host", (h) => { const s = el("span"); s.append(K.host(h.ip, "hosts ")); return s; }], ["Organisation (AS number)", (h) => h.net],
    ["Classification", (h) => B.nameOf(h.behaviour)], ["Confidence", (h) => B.sureOf(h.behaviour)], ["Linked to", (h) => (h.link ? K.link(B.storyName(h.link.story), () => B.toStory(h.link.story), `hosts story ${h.ip}`) : "–")],
    ["Connections", (h) => { const s = el("span", null, fmt(h.n)); s.append(B.mix(h.kinds)); return s; }],
    ["Median interval (IQR)", (h) => (h.gap == null ? "under 3, none shown" : `${K.dur(h.gap)} (${K.dur(h.gap_low)} to ${K.dur(h.gap_high)})`)], ["Traffic pattern", (h) => h.rhythm], ["Median response", (h) => B.inUnit(h.ms, "ms")], ["Data returned", (h) => K.bytes(h.bytes)],
    ["First seen", (h) => B.at(h.first)], ["Last seen", (h) => B.at(h.last)], ["State", (h) => B.statePill(h)]];
  /* the names of the columns that sort are buttons */
  function sorting(wrap) {
    for (const th of wrap.querySelectorAll("th")) {
      const name = th.textContent, key = COLUMN[name]; if (!key) continue;
      const on = S.sort === key, up = UP.has(key) !== turned, sign = up ? " ▴" : " ▾"; th.dataset.label = name; th.setAttribute("aria-sort", !on ? "none" : (up && "ascending") || "descending");
      th.replaceChildren(btn("lgp-sort", `${name}${on ? sign : ""}`, () => sortBy(key, true), `hosts by ${key}`));
    }
    return wrap;
  }
  function drawHosts(a) {
    const box = $("pHosts"), all = [...(a.hosts || [])].sort((x, y) => (turned ? -1 : 1) * (SORT[S.sort][1](x) - SORT[S.sort][1](y)) || x.first - y.first), shown = all.slice(0, S.hostsShown), n = a.numbers?.hosts || 0, order = el("select", "lg-enhance adm-select"), l = el("label", "au-date", "Order ");
    for (const k in SORT) { const o = el("option", null, SORT[k][0]); o.value = k; o.selected = k === S.sort; order.append(o); }
    order.dataset.k = "hosts order"; order.addEventListener("change", () => sortBy(order.value)); l.append(order); window.LGMotion.dropdown(order);
    box.replaceChildren(K.head("Source hosts", l), hint(`${B.plural(n, "host")} in this choice. IPv6 addresses are grouped by /64. Select a row to open the host.`), sorting(K.table(columns, shown, { none: "No host in this choice.", tip: hostTip })));
    if (all.length > shown.length) box.append(btn("pill-btn", `Show more (${fmt(shown.length)} of ${fmt(all.length)})`, () => { S.hostsShown += 25; B.redraw("hosts"); }, "hosts more"));
    box.append(K.more(n - all.length));
  }
  window.LGActivity.part("hosts", { draw: drawHosts, box: "pHosts" });
})();
