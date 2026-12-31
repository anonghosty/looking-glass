/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the analyst's page of an activity report (/combinations/activity/<code>), opened by its code in the
   Combination search: what was seen, each technique and attempt confirmed or removed once for the whole attack, the reports
   to check, and on to management. */
(() => {
  "use strict";
  const R = window.LGReport, { el, btn, fmt, count, when, main, S } = R;
  const V = { data: null, wrong: "", at: { iso: null, whole: false }, host: { host: "", data: null }, asked: 0 };
  const FORM = { choices: {}, reports: null, comment: "", manager: window.LGPeople.picker("management") };
  const card = (title, sub) => { const s = el("section", "av-card"); s.append(el("h2", null, title)); if (sub) s.append(el("p", "av-sub", sub)); return s; };
  const waiting = () => S.view.parts.filter((p) => p.state === "analyst");
  const open = () => S.view.can.includes("confirm");

  async function load() {
    const n = ++V.asked;
    try { const d = await R.ask("charts", { part: "", focus: {} }); if (n !== V.asked) return; V.data = d; V.wrong = ""; } catch (e) { if (n !== V.asked) return; V.wrong = window.LGLoader.errorText(e); }
    R.redraw();
  }
  function hero() {
    const h = el("section", "rv-hero"), m = el("div", "rv-meta"), v = S.view;
    m.append(el("span", null, v.code), el("span", null, `Finding ${v.finding}`), el("span", null, v.state));
    h.append(el("div", "fd-eyebrow", "Activity report · Combination search"), el("h1", null, "Activity targeting this Looking Glass instance"), m, el("p", "rv-what", "One code for the whole attack. You confirm once; each receiver gets a report of its own hosts only."), ...R.constituency(v));
    return h;
  }
  function attack() {
    const v = S.view, f = v.figures, c = card("The attack", "");
    c.append(R.facts([["Administrator's comment", v.comment], ["Observed pattern", v.pattern && `${v.pattern.name}. ${v.pattern.how}`], ["Countries", `${v.countries.map((x) => `${x.name} (${fmt(x.hosts)})`).join(", ")}: estimates, network lists of ${v.lists.day}`], ["Source hosts", fmt(f.hosts)], ["Events", fmt(f.events)], ["Active (UTC)", `${when(f.first)} to ${when(f.last)}`],
      ["Receivers", R.lines(v.parts.map((p) => `${p.recipient}: ${count(p.figures.hosts, "host")}, ${p.state_words}`))]]));
    if (V.data) { const m = el("div", "mgx"); m.append(R.regionCard({ regions: V.data.figures.regions, located: f.located, at: V.at, again: R.redraw })); c.append(m); }
    if (V.wrong) c.append(el("p", "fd-empty", V.wrong), btn("pill-btn", "Try again", () => window.LGLoader.later(load()), "again"));
    return c;
  }
  function hosts() {
    const L = S.view.parts.flatMap((p) => p.hosts), c = card("Hosts", "Select an address for its details and its log excerpt.");
    c.append(R.table("Hosts", [["IP address", (h) => R.hostLink(V.host, h, "", R.redraw)], ["Number for management", (h) => h.host], ["Organisation", (h) => h.org], ["Region (estimate)", (h) => h.region || "Not known"], ["Events", (h) => fmt(h.events)], ["Last seen (UTC)", (h) => when(h.last)], ["Abuse score", (h) => h.score],
      ["Compromised", (h) => h.compromised], [R.RESEMBLE, (h) => R.lines(h.graded)], ["Open ports", (h) => h.ports.join(", ")], ["Known vulnerabilities", (h) => R.lines(h.cves)], ["After a sign-in", (h) => (h.after ? h.after.words : "")]], L));
    if (V.host.data) { const more = el("div", "av-impact rp-host"); more.append(el("b", null, `${V.host.data.host.address} (${V.host.host})`), ...R.hostParts(V.host.data)); c.append(more); }
    return c;
  }
  function decideRow(id) {
    const t = V.data?.techniques.find((x) => x.id === id), x = V.data?.tried.find((y) => (y.cve || y.words) === id), a = el("article", `av-tech${FORM.choices[id] ? "" : " av-tech-pending"}${FORM.choices[id] === "remove" ? " av-tech-removed" : ""}`), h = el("div", "av-tech-head"), acts = el("div", "av-tech-acts");
    h.append(el("span", "av-tech-id", t ? `${t.id} ${t.name}` : id), el("span", "av-flag low", { confirm: "Confirmed", remove: "Removed" }[FORM.choices[id]] || "To decide"));
    a.append(h);
    if (x?.cve) a.append(el("p", "av-tech-line", [x.words, x.title].filter(Boolean).join(". ")));
    if (t || x) a.append(el("p", "av-tech-line", `${count((t || x).events, "event")} from ${count((t || x).hosts, "host")}${x ? `. Evidence: ${x.grade}. ${R.NOT_SHOWN}` : "."}`));
    for (const [what, words] of [["confirm", "Confirm"], ["remove", "Remove"]]) { const b = btn("pill-btn", words, () => { FORM.choices[id] = what; R.redraw(); }, `${what} ${id}`); b.setAttribute("aria-pressed", String(FORM.choices[id] === what)); acts.append(b); }
    a.append(acts); return a;
  }
  const idsNow = () => S.view.suggested.filter((id) => waiting().some((p) => p.suggested.includes(id)));
  function decisions() {
    const c = card("Techniques and requests that resemble known exploits", "Looking Glass suggests them from the events. Confirm what is right and remove what is not: only what you confirm stands in the reports."), ids = idsNow(), left = ids.filter((id) => !FORM.choices[id]).length, acts = el("div", "av-acts");
    if (!ids.length) { c.append(el("p", "fd-empty", "Nothing here matches a technique or resembles a known exploit.")); return c; }
    acts.append(btn("pill-btn", "Confirm all that are left", left ? () => { for (const id of ids) FORM.choices[id] ||= "confirm"; R.redraw(); } : null, "confirm all"), el("span", "muted", left ? `${fmt(left)} of ${fmt(ids.length)} to decide` : "All decided"));
    c.append(acts, ...ids.map(decideRow)); return c;
  }
  function reports() {
    const c = card("Shadowserver reports to check", "What each receiver should look into. Untick what does not fit; a receiver sees only what its own hosts gave rise to."), all = new Map(waiting().flatMap((p) => p.checks).map((x) => [x.title, x])), list = el("div", "av-reps");
    FORM.reports ||= new Set(all.keys());
    for (const [t, x] of all) {
      const it = el("label", "av-rep rp-rep"), i = el("input"), w = el("span"); i.type = "checkbox"; i.checked = FORM.reports.has(t); i.dataset.k = `report ${t}`; i.addEventListener("change", () => { if (i.checked) FORM.reports.add(t); else FORM.reports.delete(t); });
      w.append(el("span", "av-rep-t", t), el("small", null, x.why)); it.append(i, w); list.append(it);
    }
    c.append(all.size ? list : el("p", "fd-empty", "No report matches what was seen.")); return c;
  }
  async function send() {
    const ids = idsNow(), left = ids.filter((id) => !FORM.choices[id]);
    if (left.length) { R.say(`Confirm or remove each one first: ${fmt(left.length)} left.`, true); return; }
    if (!FORM.manager.check()) { R.say("Choose the manager.", true); return; }
    await R.change("confirm", { rev: S.view.rev, to: FORM.manager.value(), comment: FORM.comment, choices: Object.fromEntries(ids.map((id) => [id, FORM.choices[id]])), reports: [...FORM.reports] }, { done: "Confirmed and sent to management." });
  }
  function onward() {
    const c = card("On to management", "Management sees numbers in the place of the addresses, in your comment too."), note = el("textarea", "av-ta"), l = el("label", "av-field"), acts = el("div", "av-acts"), n = waiting().reduce((a, p) => a + p.figures.hosts, 0);
    note.rows = 4; note.maxLength = 1000; note.value = FORM.comment; note.dataset.k = "comment"; note.addEventListener("input", () => { FORM.comment = note.value; }); l.append(el("span", null, "Your final comments"), note);
    acts.append(btn("lg-btn primary", `Confirm ${count(n, "host")} and send to management`, () => window.LGLoader.later(send()), "send")); c.append(l, FORM.manager.el, acts); return c;
  }
  function done() {
    const c = card("Decided", ""), v = S.view;
    c.append(R.facts([["Your comment", v.said], ["Confirmed", R.lines([...new Set(v.parts.flatMap((p) => Object.entries(p.choices).filter(([, x]) => x === "confirm").map(([id]) => id)))])], ["Reports to check", R.lines([...new Set(v.parts.flatMap((p) => p.reports))])], ["Management's comment", v.directive]])); return c;
  }
  function past() { const c = card("History", ""); c.append(R.history(S.view)); return c; }
  function draw() {
    main.replaceChildren(hero(), attack(), hosts(), ...(open() ? [decisions(), reports(), onward()] : [done()]), past());
    if (!V.asked) window.LGLoader.later(load());
  }
  R.start(draw);
})();
