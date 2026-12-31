/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the way down: metric, network, host, stretch of time, event. Each window is the server's own answer to the
   choice of the page with something added (POST /api/activity, the moment of the page), so its figures are never guessed here. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint, pill } = K, { S } = B;
  const STATE = { watch: ["Watched", ""], time: ["Locked", "bad"], good: ["Locked until Unlock", "bad"], "": ["Not locked", ""] };
  function stateWords(h) {
    if (h.own) return ["In our reports", "warn"];
    if (h.scanner) return ["Shadowserver scanner", ""];
    if (h.signed_in && !["time", "good"].includes(h.state)) return ["Recent sign-in", "good"];
    return STATE[h.state] || STATE[""];
  }
  const statePill = (h) => pill(...stateWords(h));
  const acts = (...parts) => { const a = el("div", "lga-acts"); a.append(...parts); return a; };
  const andMore = (a, name, shown) => K.more((a.more?.[name]?.different || 0) - shown);

  // ---- the parts of a window
  function ranked(rows, facts, title, press, key) {
    const all = rows.reduce((n, r) => n + r[1], 0), rowsOf = rows.slice(0, 10).map((r, i) => [...r, facts?.[i]]);
    return K.table([[title, (r) => (press ? K.link(B.cut(r[0], 90), () => press(r[0]), `${key}${r[0]}`) : r[0])], ["Events", (r) => `${fmt(r[1])} (${B.share(r[1], all)})`], ...(facts ? [["Hosts", (r) => fmt(r[2]?.[0])], ["Last event", (r) => B.at(r[2]?.[1])]] : [])], rowsOf);
  }
  function hostList(a) {
    const rows = [...(a.hosts || [])].sort((x, y) => y.n - x.n).slice(0, 20), all = a.numbers?.events || 0;
    return [K.table([["Host", (h) => K.host(h.ip, "look ")], ["Organisation (AS number)", (h) => h.net], ["Events", (h) => `${fmt(h.n)} (${B.share(h.n, all)})`], ["Last seen", (h) => B.at(h.last)], ["State", statePill]], rows), K.more((a.numbers?.hosts || 0) - rows.length)];
  }
  function eventList(a, extra) {
    const lines = a.log || [], shown = lines.slice(0, 50), top = el("div", "lga-paneh"), n = a.numbers?.events || 0;
    top.append(el("span", null, n > shown.length ? `Newest ${fmt(shown.length)} of ${fmt(n)}. The CSV has more.` : B.plural(n, "event")), B.csvButton("/api/activity/export.csv", "looking-glass-events.csv", () => extra, "look csv"));
    return [top, B.stream(shown, "look ")];
  }
  function trend(a, extra, kinds) {
    const s = K.sec("Trend");
    B.timeChart(s, a, { zoom: extra.to == null ? null : [extra.from, extra.to], kinds, act: "Select a bar to list its events.", onBin: (from, to) => look({ kind: "Events", title: B.span(from, to), extra: { ...extra, from, to } }) });
    return s;
  }
  const deeper = (extra, kind, field) => (value) => look({ kind, title: value, extra: { ...extra, [field]: value }, filter: [field, value] });

  /* o: kind and title of the window, extra: the whole question, badges, before(answer): parts above the graph, kinds: only these in the
     graph, filter: [field, value] for "Filter the page", also: more buttons */
  function look(o) {
    B.openWindow(o.kind, o.title, o.badges || [], (body, here) => {
      body.append(el("div", "st-loading", "Reading the events"));
      const extra = { ...B.choiceNow(), ...o.extra };
      const fill = (a) => {
        if (!here()) return;
        const r = a.rankings || {}, f = a.ranking_facts || {}, out = o.before ? o.before(a) : [];
        if (!a.numbers?.events) { body.replaceChildren(...out, el("p", "muted", a.why || "No events in this choice.")); return; }
        body.replaceChildren(...out); body.append(trend(a, extra, o.kinds));
        if (r.reasons?.length) body.append(K.sec("Reasons", ranked(r.reasons, f.reasons, "Reason", deeper(extra, "Reason", "asked"), "look reason "), andMore(a, "reasons", Math.min(10, r.reasons.length))));
        if (r.files?.length) body.append(K.sec("Resources", ranked(r.files, f.files, "Resource", deeper(extra, "Resource", "asked"), "look file "), andMore(a, "files", Math.min(10, r.files.length))));
        if (!extra.net && !extra.host) body.append(K.sec("Networks", ranked(r.networks || [], f.networks, "Organisation (AS number)", deeper(extra, "Network", "net"), "look net "), andMore(a, "networks", Math.min(10, (r.networks || []).length))));
        if (!extra.host) body.append(K.sec("Hosts", ...hostList(a)));
        body.append(K.sec("Events", ...eventList(a, extra)));
        const more = [...(o.also || [])];
        if (o.filter) more.push(btn("lg-btn", B.chosen(...o.filter) ? "Remove this filter" : "Filter the page by this", () => B.choose(...o.filter), "look filter"));
        if (more.length) body.append(acts(...more));
      };
      window.LGLoader.later(K.ask("/api/activity", extra).then(fill, (e) => { if (here()) body.replaceChildren(el("p", "muted", window.LGLoader.errorText(e))); }));
    });
  }

  // ---- one host: everything of it in the period, whatever else is chosen
  function hostSummary(a) {
    const h = a.host || a.hosts?.[0]; if (!h) return [];
    const located = a.map?.city_file ? ["Location (estimate)", B.geo.whereOf(h)] : ["Country (estimate)", h.country];
    return [K.sec("Summary", K.facts([["Organisation (AS number)", h.net ? K.link(h.net, () => look({ kind: "Network", title: h.net, extra: { host: undefined, net: h.net }, filter: ["net", h.net] }), "look its net") : null],
      located, ["State", statePill(h)], ["Events", fmt(h.n)], ["Median interval", K.dur(h.gap)], ["Traffic pattern", h.rhythm], ["Active period", `${B.at(h.first)} to ${B.at(h.last)}`], ["Data returned", K.bytes(h.bytes)]]))];
  }
  function hostWindow(ip) {
    const { from, to, asof } = B.choiceNow(), only = { from, asof, host: ip };
    for (const field of Object.keys(S.pick)) only[field] = field === "host" ? ip : undefined;
    if (to != null) only.to = to;
    look({ kind: "Host", title: ip, extra: only, before: (a) => [acts(btn("lg-btn primary", "Open host profile", () => B.openProfile(ip), "look profile")), hint("Access to this host is recorded in the audit log."), ...hostSummary(a), ...B.classified(a.host, a)] });
  }
  Object.assign(B, { look, hostWindow, statePill, acts });
})();
