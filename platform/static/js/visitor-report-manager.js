/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · management's page of an activity report (/review/activity/<code>): the review page (review.js, .rv-*) with
   the Executive page's view (management.js, .mg-*) of the whole attack or of one receiver, then the decision.
   The server sends numbers for hosts here, whoever opens the page: "Host 3", never an address. */
(() => {
  "use strict";
  const R = window.LGReport, { el, btn, fmt, count, when, main, S } = R;
  const SIDES = [["activity", "Attack activity", "What they did and when"], ["exposure", "Exposure & vulnerabilities", "What the hosts themselves show"]];
  // what the reader chose; the form's words stay when the page is drawn anew
  const V = { part: "", side: "activity", focus: {}, data: null, wrong: "", at: { iso: null, whole: false }, host: { host: "", data: null }, asked: 0 };
  const FORM = { comment: "", rows: new Map(), held: { host: "", data: null, reason: "" }, advisor: window.LGPeople.picker("advisor") };
  const views = el("section", "rv-card rp-views mgx");
  const rvCard = (title, cls) => { const s = el("section", `rv-card ${cls || ""}`); if (title) s.append(el("h2", null, title)); return s; };
  const partOf = () => S.view.parts.find((p) => p.id === V.part) || null;
  const can = (what) => S.view.can.includes(what);

  // ---- the figures: asked for each choice; what is on the page stays until the new ones are there
  async function load() {
    const mine = ++V.asked;
    views.classList.add("rp-busy"); views.setAttribute("aria-busy", "true");
    try {
      const d = await R.ask("charts", { part: V.part, focus: V.focus });
      if (mine !== V.asked) return;
      V.data = d; V.wrong = "";
    } catch (e) { if (mine !== V.asked) return; V.wrong = window.LGLoader.errorText(e); }
    views.classList.remove("rp-busy"); views.removeAttribute("aria-busy"); R.keep(drawViews);
  }
  function focus(change) {
    V.focus = { ...V.focus, ...change };
    for (const [k, v] of Object.entries(V.focus)) if (v === undefined) delete V.focus[k];
    V.host = { host: "", data: null };
    return load();
  }
  const onRegion = (r) => V.focus.region === r.region && V.focus.country === r.iso;
  const pickRegion = (r) => focus(onRegion(r) ? { country: undefined, region: undefined, host: undefined } : { country: r.iso, region: r.region, host: undefined });
  const pickNet = (asn) => focus({ net: V.focus.net === asn ? undefined : asn, host: undefined });
  function openPart(id) { V.part = id; V.focus = {}; V.host = { host: "", data: null }; V.at = { iso: null, whole: false }; return load(); }

  // ---- the filters
  function select(caption, options, value, pick) {
    const s = el("select", "lg-enhance mg-dd"); s.setAttribute("aria-label", caption); s.dataset.caption = caption; s.dataset.k = `filter ${caption}`;
    s.append(new Option("All of them", "all")); options.forEach(([v, words]) => s.append(new Option(words, v)));
    s.value = value; s.addEventListener("change", () => window.LGLoader.later(pick(s.value === "all" ? null : s.value)));
    return s;
  }
  function filters() {
    const box = el("section", "mg-filters"), row = el("div", "mg-filter-row"), act = el("div", "mg-active"), f = V.data.filters, regions = f.regions, at = regions.findIndex(onRegion);
    box.setAttribute("aria-label", "Filters");
    row.append(select("Region (estimate)", regions.map((r, i) => [String(i), `${R.nameOf(r)}, ${r.country} (${fmt(r.hosts)})`]), at < 0 ? "all" : String(at), (v) => (v == null ? focus({ country: undefined, region: undefined }) : focus({ country: regions[v].iso, region: regions[v].region, host: undefined }))),
      select("Network", f.networks.map((n) => [n.asn, `${n.org} (${fmt(n.hosts)})`]), V.focus.net ?? "all", (v) => focus({ net: v ?? undefined, host: undefined })),
      select("Host", f.hosts.map((h) => [h, h]), V.focus.host ?? "all", (v) => focus({ host: v ?? undefined })));
    const chip = (words, off) => { const b = btn("mg-chip", null, () => window.LGLoader.later(focus(off)), `focused ${words}`); b.append(el("span", null, words), el("b", null, "×")); b.title = "Remove this filter"; act.append(b); };
    if (Object.keys(V.focus).length) {
      act.append(el("span", "mg-active-lbl", "Focused on"));
      if (V.focus.region !== undefined) chip(`Region: ${V.focus.region || "not known"}${at < 0 ? "" : `, ${regions[at].country}`}`, { country: undefined, region: undefined });
      if (V.focus.net !== undefined) chip(`Network: ${f.networks.find((n) => n.asn === V.focus.net)?.org || "not known"}`, { net: undefined });
      if (V.focus.host) chip(V.focus.host, { host: undefined });
      act.append(btn("mg-reset", "Reset all", () => { V.focus = {}; window.LGLoader.later(focus({})); }, "focused none"));
    }
    box.append(row, act);
    for (const s of [...row.children]) R.dropdown(s);
    return box;
  }

  // ---- the head of the view and its six figures
  function headline(d) {
    const f = d.figures, x = d.exposure;
    if (V.side === "exposure") return `${fmt(x.vulnerable)} of ${count(f.hosts, "host")} ran a software version with known vulnerabilities, as an external source or our own reports saw it.`;
    return `${count(f.hosts, "host")} from ${count(f.networks.length, "network")} sent ${count(f.events, "event")}. ${d.signins ? `Somebody signed in from ${count(d.signins, "host")}.` : "No successful sign-in was seen."}`;
  }
  function head(d) {
    const box = el("section", "mg-hero"), sw = el("div", "mg-switch"), words = el("div", "mg-headline"), out = btn("mg-report", null, () => window.LGLoader.later(R.download("summary", { part: V.part, focus: V.focus }, out)), "executive report"), said = el("span");
    sw.setAttribute("role", "tablist"); sw.setAttribute("aria-label", "View");
    for (const [key, name, sub] of SIDES) {
      const b = btn("", null, () => { V.side = key; R.keep(drawViews); }, `side ${key}`), s = el("span"); s.append(el("b", null, name), el("small", null, sub)); b.append(s);
      b.setAttribute("role", "tab"); b.setAttribute("aria-selected", String(V.side === key)); sw.append(b);
    }
    const p = partOf();
    words.append(el("p", "mg-eyebrow", p ? p.recipient : "The whole attack"), el("h3", null, headline(d)));
    said.append(el("b", null, "Executive report"), el("small", null, "PDF + CSV · as filtered")); out.append(said); out.title = "Counts and hosts by number, no address";
    box.append(sw, words, out); return box;
  }
  function kpis(d) {
    const f = d.figures, x = d.exposure, box = el("section", "mg-kpis"); box.setAttribute("aria-label", "Key figures");
    const rows = V.side === "activity"
      ? [["blue", "Source hosts", fmt(f.hosts), count(f.networks.length, "network")], ["slate", "Events", fmt(f.events), `${when(f.first)} to ${when(f.last)} UTC`], ["violet", "Techniques", fmt(d.techniques.length), "MITRE ATT&CK"],
        ["amber", R.RESEMBLE, fmt(d.tried.length), "each exploit once"], ["red", "Highest abuse score", f.score == null ? "–" : String(f.score), "of 100, from our own data"], ["teal", "Successful sign-ins", fmt(d.signins), "hosts somebody signed in from"]]
      : [["blue", "Hosts with data", fmt(x.hosts), `of ${count(f.hosts, "host")}`], ["red", "Hosts with known vulnerabilities", fmt(x.vulnerable), "of the software version the source saw"], ["amber", "Known vulnerabilities", fmt(x.cves.length), "each CVE once"],
        ["red", "Critical", fmt(x.critical), "CVSS 9 or higher"], ["violet", "Open ports", fmt(x.ports.length), "each port once"], ["slate", "Software", fmt(x.software.length), "each version once"]];
    for (const [tone, label, value, sub] of rows) { const k = el("div", `mg-kpi ${tone}`); k.append(el("span", "mg-kpi-label", label), el("b", "mg-kpi-v", value), el("span", "mg-kpi-sub", sub)); box.append(k); }
    return box;
  }

  // ---- the cards
  const located = () => (partOf() || S.view).figures.located;
  const regions = (d) => R.regionCard({ regions: d.filters.regions, located: located(), at: V.at, on: onRegion, pick: (r) => window.LGLoader.later(pickRegion(r)), again: () => R.keep(drawViews) }, "mg-span2");
  const networks = (d) => R.card("Networks", "Source hosts per network · select one to focus every chart on it", "",
    R.bars(d.filters.networks.map((n) => [n.org, n.hosts, () => window.LGLoader.later(pickNet(n.asn)), V.focus.net === n.asn]), "host", "net", "networks"));
  const weakness = (t) => ({ id: t.cve || t.words, name: t.cve ? t.title || t.words : t.words, n: t.events, tags: [[t.grade, "info"], ...(t.score == null ? [] : [[`CVSS ${t.score}`, t.score >= 9 ? "bad" : "warn"]]), [count(t.hosts, "host"), ""]],
    about: [t.cve ? t.words : "", t.title, R.NOT_SHOWN] });
  function activity(d) {
    const of = d.lines < d.figures.events ? [el("p", "mg-cut", `Drawn from the ${fmt(d.lines)} of ${count(d.figures.events, "event")} whose lines are kept with the report.`)] : [];
    return [R.card("Activity over time", "Events (UTC)", "mg-span2", R.area(d.time), ...of), R.card("Attack types", "Share of the events", "", R.donut(d.kinds, "event"), ...of.map((p) => p.cloneNode(true))),
      regions(d), networks(d), R.card(R.RESEMBLE, "By their number, each with its evidence", "mg-span3", R.rank(d.tried.map(weakness), "request", "tried")),
      R.card("Techniques", "MITRE ATT&CK, by events", "mg-span2", R.bars(d.techniques.map((t) => [`${t.id} ${t.name}`, t.events]), "event", "technique", "techniques")),
      R.card("Shadowserver reports to check", "What the receiver should look into", "", R.bars(d.reports.map((r) => [r.title, r.hosts]), "host", "report", "reports"))];
  }
  function exposure(d) {
    const x = d.exposure, from = x.sources.length ? `As seen by ${x.sources.join(", ")}` : "No source has data on these hosts";
    return [regions(d), R.card("Open ports", "Hosts per port", "", R.bars(x.ports.map(([p, n]) => [`Port ${p}`, n]), "host", "port", "ports")),
      R.card("Known vulnerabilities", "Known vulnerabilities of the software version the source saw. Not confirmed on the host.", "mg-span3",
        R.rank(x.cves.map((c) => ({ id: c.cve, name: c.title, n: c.hosts, tags: c.score == null ? [] : [[`CVSS ${c.score}`, c.score >= 9 ? "bad" : "warn"]], about: [c.title, "The version seen has this vulnerability. Whether the host is affected is not known."] })), "host", "cve")),
      R.card("Software", "Hosts per version", "mg-span2", R.bars(x.software.map(([s, n]) => [s, n]), "host", "software", "versions")), networks(d), el("p", "mg-foot rp-wide", `${from}. Reported by third parties, not verified by us.`)];
  }
  function hosts(d) {
    const names = new Set(d.hosts), rows = S.view.parts.flatMap((p) => p.hosts).filter((h) => names.has(h.host)), box = R.card("Hosts", "By number, no address · select one for its details", "mg-span3");
    box.append(R.table("Hosts", [["Host", (h) => R.hostLink(V.host, h, V.part, drawViews)], ["Organisation", (h) => h.org], ["Events", (h) => fmt(h.events)], ["Last seen (UTC)", (h) => when(h.last)], ["Abuse score", (h) => h.score], ["Compromised", (h) => h.compromised],
      [R.RESEMBLE, (h) => R.lines(h.graded)], ["Open ports", (h) => h.ports.join(", ")], ["Known vulnerabilities", (h) => R.lines(h.cves)]], rows));
    if (V.host.data && names.has(V.host.host)) { const more = el("div", "rp-host"); more.append(el("h3", null, V.host.host), ...R.hostParts(V.host.data)); box.append(more); }
    return box;
  }

  // ---- the view of the whole attack or of one receiver
  function tabs() {
    const t = el("div", "rv-tabs"); t.setAttribute("role", "tablist"); t.setAttribute("aria-label", "Receiver");
    for (const [id, name, sub, cls] of [["", "The whole attack", count(S.view.figures.hosts, "host"), "a"], ...S.view.parts.map((p) => [p.id, p.recipient, `${count(p.figures.hosts, "host")} · ${p.state_words}`, "r"])]) {
      const b = btn(`rv-tab ${cls}`, null, () => window.LGLoader.later(openPart(id)), `tab ${id || "all"}`);
      b.setAttribute("role", "tab"); b.setAttribute("aria-selected", String(V.part === id)); b.append(el("b", null, name), el("small", null, sub)); t.append(b);
    }
    return t;
  }
  function drawViews() {
    if (V.part && !partOf()) V.part = "";
    const d = V.data, out = [el("h2", null, "The attack and each receiver"), tabs()];
    if (V.wrong && Object.keys(V.focus).length) out.push(filters());      // the way out of a choice that nothing is left of
    if (V.wrong) out.push(el("p", "fd-empty", V.wrong), btn("pill-btn", "Try again", () => window.LGLoader.later(load()), "again"));
    else if (!d) out.push(el("div", "st-loading", "Loading the figures…"));
    else {
      const grid = el("section", "mg-grid"); grid.append(...(V.side === "activity" ? activity(d) : exposure(d)), hosts(d));
      out.push(head(d), filters(), kpis(d), grid);
    }
    views.replaceChildren(...out);
  }

  // ---- what was said, and the decision
  function hero() {
    const h = el("section", "rv-hero"), v = S.view, m = el("div", "rv-meta");
    m.append(el("span", null, v.code), el("span", null, `Finding ${v.finding}`), el("span", null, v.state), el("span", null, count(v.figures.hosts, "source host")), el("span", null, count(v.parts.length, "receiver")));
    h.append(el("div", "fd-eyebrow", "Activity report · for your decision"), el("h1", null, "Activity targeting this Looking Glass instance"), m);
    if (v.pattern) h.append(el("p", "rv-what", `Observed pattern: ${v.pattern.name}. ${v.pattern.how}`));
    h.append(...R.constituency(v)); return h;
  }
  function said() {
    const row = el("div", "rv-said"), quote = (cls, who, words) => { const c = rvCard(`What the ${who} says`, cls), q = el("div", `rv-quote ${cls === "rv-researcher" ? "r" : ""}`); q.append(el("p", null, words || "No comment.")); c.append(q); row.append(c); };
    quote("rv-researcher", "administrator", S.view.comment); quote("rv-analyst", "analyst", S.view.said); return row;
  }
  function choice(p) {
    if (!FORM.rows.has(p.id)) FORM.rows.set(p.id, { on: true, recipient: p.recipient, tlp: p.tlp, attach: new Set(p.attach) });
    return FORM.rows.get(p.id);
  }
  const NAMES = { abuseipdb: "AbuseIPDB", greynoise: "GreyNoise", internetdb: "Shodan InternetDB" };
  function attachments(p, c, open) {
    const box = el("div", "rc-ext");
    if (!p.attach.length) box.append(el("small", "muted", "Nothing attached from external sources"));
    for (const k of p.attach) {
      const l = el("label", "check-row"), i = el("input"); i.type = "checkbox"; i.checked = c.attach.has(k); i.disabled = !open; i.dataset.k = `attach ${p.id} ${k}`;
      i.addEventListener("change", () => { if (i.checked) c.attach.add(k); else c.attach.delete(k); }); l.append(i, `Attach ${NAMES[k] || k}`); box.append(l);
    }
    return box;
  }
  function apart(p) {
    const nets = p.figures.networks;
    if (!can("apart") || p.kind !== "country" || nets.length < 2 || !["management", "advisor"].includes(p.state)) return [];
    const box = el("div", "rc-apart"), s = el("select", "lg-enhance av-in"); s.setAttribute("aria-label", `A network of ${p.recipient}`); s.dataset.k = `apart ${p.id}`;
    for (const n of nets) s.append(new Option(`${n.org} · ${count(n.hosts, "host")}`, n.asn));
    box.append(s, btn("pill-btn", "Give this network its own report", () => window.LGLoader.later(R.change("apart", { part: p.id, rev: p.rev, asn: s.value }, { done: "The network has its own report now. Both need your approval." }).then((d) => d && load())), `apart go ${p.id}`));
    R.dropdown(s);
    return [box];
  }
  function row(p, tell) {
    const c = choice(p), open = p.state === "management" && can("decide"), r = el("div", `rc-row${open && !c.on ? " off" : ""}`), who = el("label", "rc-who"), words = el("span"), i = el("input"), to = el("input", "av-in"), level = el("select", "lg-enhance av-in");
    words.append(el("b", null, p.recipient), el("small", null, open ? p.approve : p.approved ? `${p.approved.words} Approved by ${p.approved.by}, ${when(p.approved.at)} UTC.` : p.state_words));
    i.type = "checkbox"; i.checked = open ? c.on : !!p.approved; i.disabled = !open; i.dataset.k = `send ${p.id}`; i.addEventListener("change", () => { c.on = i.checked; r.classList.toggle("off", !c.on); tell(); }); who.append(i, words);
    to.value = open ? c.recipient : p.recipient; to.disabled = !open; to.maxLength = 200; to.setAttribute("aria-label", `Recipient of the report on ${count(p.figures.hosts, "host")}`); to.dataset.k = `to ${p.id}`; to.addEventListener("input", () => { c.recipient = to.value; });
    for (const t of S.view.levels) level.append(new Option(`${t.key} · ${t.short}`, t.key));
    level.value = open ? c.tlp : p.tlp; level.disabled = !open; level.setAttribute("aria-label", `TLP label for ${p.recipient}`); level.dataset.k = `tlp ${p.id}`; level.addEventListener("change", () => { c.tlp = level.value; });
    r.append(who, to, level, attachments(p, c, open), btn("pill-btn", "Show its view", () => { window.LGLoader.later(openPart(p.id)); views.scrollIntoView({ block: "start", behavior: window.LGMotion.still() ? "auto" : "smooth" }); }, `view ${p.id}`), ...apart(p));
    R.dropdown(level);
    return r;
  }
  function held() {
    const wait = S.view.parts.flatMap((p) => p.hosts.filter((h) => h.after && !h.after.released && ["management", "advisor"].includes(p.state))), h = FORM.held;
    if (!can("release") || !wait.length) return [];
    const c = rvCard("Lines after a sign-in"), ul = el("ul", "av-trail");
    c.append(el("p", "rv-what", "Somebody signed in from these addresses. What came after may be the work of a colleague, so those lines are in no report unless you release them. A release ends an approval given before."));
    for (const x of wait) {
      const li = el("li"), look = async () => {
        try { h.data = h.host === x.host ? null : await R.ask("held", { host: x.host }); h.host = h.data ? x.host : ""; h.reason = ""; R.redraw(); } catch (e) { R.say(window.LGLoader.errorText(e), true); }
      };
      li.append(`${x.after.words} `, btn("rp-link", h.host === x.host ? "Close" : "Look at the lines", () => window.LGLoader.later(look()), `held ${x.host}`)); ul.append(li);
    }
    c.append(ul);
    if (h.data && wait.some((x) => x.host === h.host)) {
      const why = el("input", "av-in"), acts = el("div", "av-acts"); why.maxLength = 1000; why.value = h.reason; why.placeholder = "Why the receiver needs them"; why.setAttribute("aria-label", "Reason for the release"); why.dataset.k = "held reason"; why.addEventListener("input", () => { h.reason = why.value; });
      acts.append(btn("lg-btn", `Release the lines of ${h.host}`, () => {
        if (!h.reason.trim()) { R.say("Enter the reason.", true); why.focus({ preventScroll: true }); return; }
        window.LGLoader.later(R.change("release", { host: h.host, rev: S.view.rev, reason: h.reason }, { done: "Released. This receiver's report needs your approval." }).then((d) => { if (d) { FORM.held = { host: "", data: null, reason: "" }; R.redraw(); return load(); } return null; }));
      }, "held release"));
      c.append(...R.excerpt({ lines: h.data.lines, more: h.data.more, of: h.data.more + h.data.lines.length }), why, acts);
    }
    return [c];
  }
  function decide() {
    const c = rvCard("The decision", "rv-decide"), waiting = S.view.parts.filter((p) => p.state === "management"), open = can("decide") && waiting.length > 0, list = el("div", "rc-rows");
    const chosen = () => waiting.filter((p) => choice(p).on);
    const yes = btn("lg-btn primary", "", () => window.LGLoader.later(send(waiting, false)), "decide send"), tell = () => { const n = chosen().length; yes.textContent = `Approve ${count(n, "report")} and send to the advisor`; yes.disabled = !n; };
    for (const p of S.view.parts) list.append(row(p, tell));
    c.append(el("p", "fd-rv-hint", open ? "Approve and it goes to the advisor you choose, who writes the reports; or reject it with the reason, and it is closed. Each receiver gets a report of its own, with its own hosts only. Untick a receiver to leave it out." : S.view.directive ? `Your comment: ${S.view.directive}` : "Nothing waits for your decision."), list);
    if (!open) return c;
    const note = el("textarea", "av-ta"), l = el("label", "av-field"), acts = el("div", "av-acts"); l.append(el("span", null, "Your comment (required)"), note);
    note.rows = 4; note.maxLength = 1000; note.value = FORM.comment; note.dataset.k = "decide comment"; note.addEventListener("input", () => { FORM.comment = note.value; });
    acts.append(btn("lg-btn danger", "Reject and close", () => window.LGLoader.later(send(waiting, true)), "decide reject"), yes);
    tell(); c.append(l, FORM.advisor.el, acts); return c;
  }
  async function send(waiting, reject) {
    if (!FORM.comment.trim()) { R.say("Enter your comment.", true); main.querySelector('[data-k="decide comment"]')?.focus({ preventScroll: true }); return; }
    if (!reject && !FORM.advisor.check()) { R.say("Choose the advisor.", true); return; }
    if (reject && !await window.LGConfirmList.ask({ title: "Reject and close", text: `No report goes out to ${count(waiting.length, "receiver")}. Your comment is kept with the finding.`, yes: "Reject and close", danger: true })) return;
    const rows = waiting.map((p) => { const c = choice(p); return !reject && c.on ? { part: p.id, do: "send", recipient: c.recipient, tlp: c.tlp, attach: [...c.attach] } : { part: p.id, do: "leave" }; });
    const d = await R.change("decide", { rev: S.view.rev, comment: FORM.comment, to: reject ? "" : FORM.advisor.value(), rows }, { done: reject ? "Rejected." : "Approved and sent to the advisor." });
    if (d) { FORM.comment = ""; FORM.rows.clear(); R.redraw(); }
  }
  function past() { const c = rvCard("History"); c.append(R.history(S.view)); return c; }
  function draw() { drawViews(); main.replaceChildren(hero(), said(), views, ...held(), decide(), past()); }
  R.start(() => { const first = !V.data && !V.asked; draw(); if (first) window.LGLoader.later(load()); });
})();
