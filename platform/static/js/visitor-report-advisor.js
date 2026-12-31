/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the advisor's page of an activity report (/advisory/activity/<code>): the four steps of the advisory page
   (advisory.js, .av-*) for each CSIRT or organisation. 1 the organisation, 2 its data, 3 the words, 4 drafted and sent.
   Here the hosts have their addresses: the advisor sends them. No address is in a link or a key. */
(() => {
  "use strict";
  const R = window.LGReport, { el, btn, fmt, count, when, main, S } = R;
  const V = { part: "", data: null, wrong: "", at: { iso: null, whole: false }, host: { host: "", data: null }, asked: 0 };
  const TYPED = new Map();                       // part → its words as they stand in the form, while they are not saved
  const card = (title, sub) => { const s = el("section", "av-card"); s.append(el("h2", null, title)); if (sub) s.append(el("p", "av-sub", sub)); return s; };
  const row = (name, ...parts) => { const r = el("div", "av-row"); r.append(el("b", null, name), ...parts); return r; };
  const over = (p) => p.state === "closed";      // its finding closed before it was sent: to read, nothing goes out
  const mine = () => S.view.parts.filter((p) => p.state === "advisor" || p.state === "sent" || (over(p) && p.approved));
  const partOf = () => mine().find((p) => p.id === V.part) || null;
  const open = (p) => p.state === "advisor" && S.view.can.includes("write");
  const sentAt = (p) => (p.sent ? `sent ${when(p.sent.at).slice(0, 10)}` : over(p) ? "closed" : p.progress);

  // ---- step 1
  function openPart(id) {
    V.part = id; V.data = null; V.wrong = ""; V.host = { host: "", data: null }; V.at = { iso: null, whole: false };
    R.redraw(); return load();
  }
  async function load() {
    const n = ++V.asked;
    try { const d = await R.ask("charts", { part: V.part, focus: {} }); if (n !== V.asked) return; V.data = d; V.wrong = ""; } catch (e) { if (n !== V.asked) return; V.wrong = window.LGLoader.errorText(e); }
    R.redraw();
  }
  function hero() {
    const h = el("section", "av-hero"), logo = el("div", "av-logo"), t = el("div", "av-head"), meta = el("div", "av-meta"), org = S.view.org, i = el("img");
    i.src = org.logo ? "/organisation/logo" : `/static/img/logo-mark.svg${((document.querySelector('script[src*="/static/js/"]')?.src || "").match(/\?v=[^&#]*/) || [""])[0]}`;      // the same ?v= (static_cache.py)
    i.alt = org.logo ? `${org.name} logo` : "Looking Glass"; logo.append(i); if (!org.logo) logo.classList.add("rp-mark");
    meta.append(el("span", null, `${S.view.code}: activity targeting this Looking Glass instance`), el("span", null, S.view.state));
    t.append(el("div", "fd-eyebrow", `Activity reports · finding ${S.view.finding}`), el("h1", null, `${org.name} Activity Report`.trim()), meta);
    if (!org.name) t.append(el("p", "av-warn", "The CSIRT's name is not set yet: an admin sets it (and the logo) in Settings → Organisation."));
    t.append(...R.constituency(S.view)); h.append(logo, t); return h;
  }
  function picker() {
    const c = card("1 · The organisation it goes to", "Pick the CSIRT or organisation the report is for: its data and its report open below. Each one gets a report of its own, with its own hosts only."), L = mine(), top = el("div", "av-netrow"), s = el("select", "av-in av-netsel lg-enhance"), list = el("div", "av-nets");
    if (!L.length) { c.append(el("p", "fd-empty", "No report waits for you here: management has not approved one yet, or left them all out.")); return c; }
    s.setAttribute("aria-label", "Organisation"); s.dataset.k = "organisation"; s.append(new Option("Choose the organisation…", ""));
    for (const p of L) {
      s.append(new Option(`${p.recipient} · ${count(p.figures.hosts, "IP address", "IP addresses")}, ${count(p.figures.events, "event")} · ${sentAt(p)}`, p.id));
      const b = btn(`av-net ${{ sent: "sent", drafted: "drafted", draft: "draft" }[p.progress] || "todo"}${p.id === V.part ? " on" : ""}`, null, () => window.LGLoader.later(openPart(p.id)), `net ${p.id}`);
      if (p.id === V.part) b.setAttribute("aria-current", "true");
      b.append(el("b", null, p.recipient), el("small", null, `${fmt(p.figures.hosts)} IP · ${sentAt(p)}`)); list.append(b);
    }
    s.value = V.part; s.addEventListener("change", () => { if (s.value) window.LGLoader.later(openPart(s.value)); });
    top.append(s, el("span", "muted", `${fmt(L.filter((p) => p.state === "sent").length)} of ${fmt(L.length)} sent`)); c.append(top, list); R.dropdown(s);
    const wait = S.view.parts.filter((p) => ["analyst", "management"].includes(p.state)).length;
    if (wait) c.append(el("p", "av-sub", `${count(wait, "more receiver")} ${wait === 1 ? "waits" : "wait"} for a decision.`));
    return c;
  }

  // ---- step 2
  function impact(title, ...parts) { const d = el("div", "av-impact"); d.append(el("b", null, title), ...parts); return d; }
  function facts(p) {
    const g = el("div", "av-aff"), cves = [...new Set(p.hosts.flatMap((h) => h.cves))];
    /* each once, with the best evidence of these hosts */
    const best = (x) => Number(x[1].endsWith("(Matches published exploit)")), tried = new Map(p.hosts.flatMap((h) => h.tried.map((t, i) => [t, h.graded[i]])).filter(([t]) => p.choices[t] === "confirm").sort((a, b) => best(a) - best(b)));
    if (tried.size) g.append(row(R.RESEMBLE, R.chips([...tried.values()], "cve")));
    if (cves.length) g.append(row("Known vulnerabilities", R.chips(cves, "cve")));
    if (S.view.pattern) g.append(row("Pattern", R.chips([S.view.pattern.name], "cat")));
    g.append(row("Networks", R.chips(p.figures.networks.map((n) => n.org), "lbl")), row("Active (UTC)", el("span", null, `${when(p.figures.first)} to ${when(p.figures.last)}`)));
    return g;
  }
  function techniques(p) {
    const box = impact("MITRE ATT&CK techniques"); box.classList.add("av-attack");
    box.append(el("p", "av-sub", "The analyst confirmed them; they stand in the report."));
    for (const t of V.data.techniques) {
      const a = el("article", "av-tech"), h = el("div", "av-tech-head"); h.append(el("span", "av-tech-id", `${t.id} ${t.name}`), el("span", "av-flag low", "Confirmed by the analyst"));
      a.append(h, el("p", "av-tech-line", `Seen in ${count(t.events, "event")} from ${count(t.hosts, "host")} of ${p.recipient}.`)); box.append(a);
    }
    return V.data.techniques.length ? [box] : [];
  }
  function external(p) {
    const keys = p.attach.filter((k) => S.view.enabled[k]), off = p.attach.filter((k) => !S.view.enabled[k]), names = { abuseipdb: "AbuseIPDB", greynoise: "GreyNoise", internetdb: "Shodan InternetDB" };
    if (!p.attach.length) return [];
    const box = impact("External intelligence attached to the report");
    if (keys.length) box.append(R.table("External intelligence", [["IP address", (h) => h.address], ...keys.map((k) => [names[k] || k, (h) => h.attached[k]])], p.hosts), el("p", "av-sub", "Reported by third parties, not verified by us."));
    if (off.length) box.append(el("p", "av-sub", `Switched off since, so not in the report: ${off.map((k) => names[k] || k).join(", ")}.`));
    return [box];
  }
  function data(p) {
    const c = card(`2 · ${p.recipient}: its data`, `${count(p.figures.hosts, "IP address", "IP addresses")} and ${count(p.figures.events, "event")} in ${S.view.code}. This is what the report and its files carry.`);
    c.append(facts(p), R.table("Hosts", [["IP address", (h) => R.hostLink(V.host, h, p.id, R.redraw)], ["Organisation", (h) => h.org], ["Region (estimate)", (h) => h.region || "Not known"], [R.RESEMBLE, (h) => R.lines(h.graded)], ["Open ports", (h) => h.ports.join(", ")],
      ["Known vulnerabilities", (h) => R.lines(h.cves)], ["Reports to check", (h) => R.lines(h.checks)], ["Abuse score", (h) => h.score], ["Events", (h) => fmt(h.events)], ["Last seen (UTC)", (h) => when(h.last)]], p.hosts), el("p", "av-sub", "Select an address for its details and its log excerpt."));
    if (V.host.data && p.hosts.some((h) => h.host === V.host.host)) { const more = el("div", "av-impact rp-host"); more.append(el("b", null, `${V.host.data.host.address} (${V.host.host})`), ...R.hostParts(V.host.data)); c.append(more); }
    if (V.wrong) { c.append(el("p", "fd-empty", V.wrong), btn("pill-btn", "Try again", () => window.LGLoader.later(load()), "again")); return c; }
    if (!V.data) { c.append(el("div", "st-loading", "Loading the map and the techniques…")); return c; }
    const map = el("div", "mgx"); map.append(R.regionCard({ regions: V.data.figures.regions, located: p.figures.located, at: V.at, again: R.redraw }));
    c.append(map, ...techniques(p), ...external(p)); return c;
  }

  // ---- step 3
  const wordsOf = (p) => TYPED.get(p.id) || { ...p.words, reports: [...p.words.reports] };
  function typed(p, change) { const first = !TYPED.has(p.id), w = { ...wordsOf(p), ...change }; TYPED.set(p.id, w); if (first) main.querySelector(".rp-unsaved")?.removeAttribute("hidden"); }
  function levels(p) {
    const box = el("div", "av-tlp"), pick = el("div", "av-tlp-pick");
    for (const t of S.view.levels) {
      const o = el("button", `av-tlp-opt${t.key === p.tlp ? " on" : ""}`); o.type = "button"; o.disabled = true; o.setAttribute("aria-pressed", String(t.key === p.tlp));
      o.append(el("span", `tlp-badge ${t.cls}`, t.key), el("b", null, t.short), el("small", null, t.text)); pick.append(o);
    }
    box.append(el("span", "av-field-h", "Traffic Light Protocol (TLP)"), el("p", "av-sub rp-low", `Decided by management: ${p.tlp}. Printed at the top and bottom of every page.`), pick); return box;
  }
  const field = (name, x, hint, tools) => { const l = el("div", "av-field"); l.append(el("span", null, name)); if (tools) l.append(tools); l.append(x); if (hint) l.append(el("small", "muted", hint)); x.setAttribute("aria-label", name); return l; };
  function text(p, key, off) {
    const long = key !== "title", n = el(long ? "textarea" : "input", long ? "av-ta" : "av-in av-heading");
    if (long) n.rows = 7;
    n.maxLength = long ? 6000 : 200; n.value = wordsOf(p)[key]; n.disabled = off; n.dataset.k = `${key} ${p.id}`;
    n.addEventListener("input", () => { if (n.value !== wordsOf(p)[key]) typed(p, { [key]: n.value }); });
    return n;
  }
  function area(p, key, name, off) {
    const n = text(p, key, off), view = el("div", "av-preview"), tools = window.LGTextTools.bar(n, view);
    for (const b of tools.children) b.disabled = off;
    return [field(name, n, "", tools), view];
  }
  function choice(p, key, name, options, off) {
    const l = el("label", "av-field av-pdfopt"), s = el("select", "lg-enhance"); s.disabled = off; s.dataset.k = `${key} ${p.id}`; s.setAttribute("aria-label", name);
    for (const [v, words] of options) s.append(new Option(words, v));
    s.value = wordsOf(p)[key]; s.addEventListener("change", () => typed(p, { [key]: s.value })); l.append(el("span", null, name), s); R.dropdown(s); return l;
  }
  function reports(p, off) {
    const box = el("div", "av-field"), list = el("div", "av-reps"), why = new Map(p.checks.map((c) => [c.title, c.why])), now = () => wordsOf(p).reports, all = [...new Set([...p.reports, ...now()])];
    for (const t of all) {
      const it = el("label", "av-rep rp-rep"), i = el("input"), w = el("span"); i.type = "checkbox"; i.checked = now().includes(t); i.disabled = off; i.dataset.k = `report ${t}`;
      i.addEventListener("change", () => typed(p, { reports: i.checked ? [...now(), t] : now().filter((x) => x !== t) }));
      w.append(el("span", "av-rep-t", t), el("small", null, why.get(t) || "Named by you")); it.append(i, w); list.append(it);
    }
    box.append(el("span", null, "Shadowserver reports to check"), el("small", "muted", "What the receiver should look into. Leave one out, or name another one."), all.length ? list : el("small", null, "None named."));
    const rest = (S.view.known_reports || []).filter((t) => !all.includes(t));
    if (!off && rest.length) {
      const s = el("select", "lg-enhance av-in"); s.setAttribute("aria-label", "Name another Shadowserver report"); s.dataset.k = "report add"; s.append(new Option("Name another report…", "")); for (const t of rest) s.append(new Option(t, t));
      s.addEventListener("change", () => { if (s.value) { typed(p, { reports: [...now(), s.value] }); R.redraw(); } }); box.append(s); R.dropdown(s);
    }
    return box;
  }
  const bodyOf = (p) => { const w = wordsOf(p); return { part: p.id, rev: p.rev, title: w.title, text: w.text, actions: w.actions, insights: w.insights, look: w.look, brand: w.brand, reports: w.reports }; };
  const fresh = (p) => S.view.parts.find((x) => x.id === p.id);
  /* after a good answer that took the words `sent`: what was typed since then stays, on top of the words the server has now */
  function settle(id, sent) {
    const later = Object.entries(TYPED.get(id) || {}).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(sent[k]));
    if (later.length) TYPED.set(id, { ...fresh({ id }).words, ...Object.fromEntries(later) }); else TYPED.delete(id);
  }
  async function save(p, done) {
    const sent = wordsOf(p);      // they stay typed until the server has them: an ended session asks before the page is left
    return !!await R.change("save", bodyOf(p), { done, got: () => settle(p.id, sent) });
  }
  async function generate(p) {
    if (await save(p)) await R.change("make", { part: p.id, rev: fresh(p).rev }, { busy: `Generating the report for ${p.recipient}`, done: `Generated ${p.ref}.zip.` });
  }
  async function copy(p) {
    if (TYPED.has(p.id) && !await save(p)) return;
    const others = mine().filter((x) => x.id !== p.id && x.state === "advisor");
    if (!await window.LGConfirmList.ask({ title: "Copy these words to the other reports", text: `The title, the Description and the Recommended Actions of ${count(others.length, "other report")} are replaced. Reports that were generated have to be generated again.`, yes: "Copy the words" })) return;
    /* of what is typed for another report only the three texts are replaced */
    const taken = (x) => { const { title, text: about, actions } = wordsOf(x); return { ...x.words, title, text: about, actions }; }, before = new Map(others.map((x) => [x.id, taken(x)]));
    const d = await R.change("copy", { part: p.id, rev: fresh(p).rev }, { got: (a) => { for (const x of others) if (!a.refused.some((r) => r.ref === x.ref)) settle(x.id, before.get(x.id)); } });
    if (!d) return;
    R.say([d.copied.length ? `Copied to ${d.copied.join(", ")}.` : "Copied to no report.", ...d.refused.map((r) => `${r.ref} keeps its words: ${r.why}`)].join(" "), d.refused.length > 0);
  }
  function words(p) {
    const off = !open(p), org = S.view.org.name || "Looking Glass", c = card("3 · The report", p.state === "sent" ? `As it was sent to ${p.recipient}. A sent report can no longer be changed.` : `Your words for ${p.recipient}: the title, the Description, the Recommended Actions. Bold, bullets and numbering carry into the PDF.`);
    const to = el("input", "av-in"), ins = el("label", "av-insights"), i = el("input"), opts = el("div", "av-pdfopts"), acts = el("div", "av-acts"), un = el("span", "muted rp-unsaved", "Not saved yet."); un.hidden = !TYPED.has(p.id);
    to.value = p.recipient; to.disabled = true;
    i.type = "checkbox"; i.checked = wordsOf(p).insights; i.disabled = off; i.dataset.k = `insights ${p.id}`; i.addEventListener("change", () => typed(p, { insights: i.checked }));
    ins.append(i, el("b", null, "Add insights"), el("small", "muted", "The analysis pages after your words: origin, exposure of the hosts, activity over time. Without them the PDF holds your words, the hosts, the techniques, the requests that resemble known exploits and the References."));
    opts.append(choice(p, "look", "The PDF's look", [["designed", "Designed (dark pages)"], ["plain", "Plain (white pages, prints well)"]], off),
      choice(p, "brand", "The name at the top of its pages", [["organisation", `The organisation's name (${S.view.org.name || "from Settings"})`], ["looking-glass", "Looking Glass"], ["none", "No name"]], off));
    c.append(levels(p), field("Title", text(p, "title", off), `Large at the top of the first page, with "${org} Activity Report" in small letters above it.`), ...area(p, "text", "Description", off), ...area(p, "actions", "Recommended Actions", off),
      field("Recipients", to, "Decided by management."), reports(p, off), ins, opts, el("p", "av-sub av-fname rp-low", `Files: ${p.ref}.zip (to ${p.recipient}: the PDF, the log extract as CSV and as text, and SHA256SUMS)`));
    if (off) return c;
    const look = el("a", "pill-btn", "Preview the PDF"); look.href = `/advisory/activity/${encodeURIComponent(S.view.code)}/preview/${encodeURIComponent(p.id)}`; look.target = "_blank"; look.rel = "noopener"; look.dataset.k = "preview"; look.title = "The PDF as it was saved last, with a preview mark on every page";
    acts.append(btn("lg-btn primary", "Save the report", () => window.LGLoader.later(save(p, `Saved as ${p.ref}.`)), "save"), look, btn("lg-btn", "Generate the report", () => window.LGLoader.later(generate(p)), "generate"));
    if (mine().some((x) => x.id !== p.id && x.state === "advisor")) acts.append(btn("pill-btn", "Copy these words to the other reports", () => window.LGLoader.later(copy(p)), "copy"));
    acts.append(un); c.append(acts); return c;
  }

  // ---- step 4
  function send(p) {
    const c = card("4 · The report, drafted and sent", p.state === "sent" ? "The report that was sent, with its download. It is kept as it was sent." : over(p) ? "The finding was closed before this report was sent: nothing goes out." : "The latest report generated for this organisation, with its download: generating again replaces it."), acts = el("div", "av-acts"), L = mine();
    if (p.file) {
      const ul = el("ul", "av-files"), li = el("li"), b = btn("av-file-link", p.file.name, () => window.LGLoader.later(R.download("file", { part: p.id }, b)), "file");
      li.append(b, el("small", "muted", ` · ${when(p.file.at)} UTC · ${p.file.by}`), el("p", "av-fname", `SHA-256 ${p.file.sha256}`)); ul.append(li); c.append(ul);
      if (!p.file.current) c.append(el("p", "av-state stale", "Out of date: the report was changed after this file was generated. Generate it again before it is marked as drafted or sent."));
    } else if (!over(p)) c.append(el("p", "fd-empty", "No report generated yet for this organisation."));
    const page = el("a", null, "the Findings page"); page.href = `/findings#f${encodeURIComponent(S.view.finding)}`;
    if (p.sent) { const t = el("p", "av-state sent"); t.append(el("b", null, "Sent"), ` to ${p.recipient}, ${when(p.sent.at)} UTC, by ${p.sent.by}.`); acts.append(t); }
    else if (p.drafted) { const t = el("p", "av-state drafted"); t.append(el("b", null, "Drafted"), ": ready to go out by mail. Once it has, mark it as sent on ", page, "."); acts.append(t); }
    else if (open(p)) {
      const b = btn("lg-btn av-send", "Mark as drafted", () => {
        if (TYPED.has(p.id)) { R.say("Your last changes are not saved. Generate the report again first.", true); return; }
        window.LGLoader.later(R.change("drafted", { part: p.id, rev: p.rev }, { done: "Marked as drafted: mark it as sent on the Findings page once it has gone out." }));
      }, "drafted");
      b.disabled = !p.file?.current; b.title = p.file?.current ? "" : "Generate the report first: it is what goes out"; acts.append(b);
    }
    const next = L.find((x) => x.id !== p.id && x.state === "advisor"); if (next) acts.append(btn("pill-btn", `Next organisation: ${next.recipient}`, () => window.LGLoader.later(openPart(next.id)), "next"));
    c.append(acts, R.history(S.view)); return c;
  }
  function draw() {
    const L = mine();
    if (!partOf()) V.part = L.length === 1 ? L[0].id : "";
    const p = partOf(), out = [hero(), picker()];
    if (p) out.push(data(p), words(p), send(p));
    main.replaceChildren(...out);
    if (p && !V.data && !V.asked) window.LGLoader.later(load());
  }
  window.addEventListener("beforeunload", (e) => { if (TYPED.size) e.preventDefault(); });
  R.start(draw);
})();
