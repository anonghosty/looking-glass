/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · an analyst code seen by the researchers (/intel/LG-A-…, acodes.py): the analyst's finding and note,
   the selection in words (never an address), then one section per category for exactly those hosts:
     Infections · CVEs and issues · Services (their patterns) · Across reports (every name's cross-report patterns,
     the ones that run through every report marked),
   each with its codes (LG-C, LG-X) to tick. Every chip is clickable: it highlights where that value turns up across the
   whole page and dims what does not carry it (a quick analysis). Answer the analyst with a reply on the finding, or
   "No combination of interest found", which closes the request. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const pl = (n, w) => `${fmt(n)} ${w}${n === 1 ? "" : "s"}`;
  // a link only to an http(s) address (a page of this site, e.g. /intel/..., resolves to one): else plain text
  const httpUrl = (u) => { try { return typeof u === "string" && u.trim() !== "" && ["http:", "https:"].includes(new URL(u, location.href).protocol); } catch { return false; } };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const code = document.body.dataset.code, main = $("axMain");
  const picked = new Map();          // code -> what it is
  const ACROSS_SHOWN = 30;           // across-report patterns shown before "Show all"

  // ---------------- quick analysis: click a value, see everywhere it turns up
  let focus = null, focusBar = null;
  function chip(text, cls = "") {
    const b = el("button", `ax-chip ax-f ${cls}`.trim(), text); b.type = "button"; b.dataset.v = text;
    b.title = `${text}: click to highlight everywhere it turns up on this page`;
    return b;
  }
  function chips(items, every) {
    const s = el("div", "ax-set");
    if (!items.length) s.append(el("span", "ax-none", "the name only"));
    items.forEach((x, i) => { if (i) s.append(el("span", "ax-plus", "+")); s.append(chip(x, every?.has(x) ? "every" : "")); });
    return s;
  }
  function applyFocus() {
    for (const c of main.querySelectorAll(".ax-f")) c.classList.toggle("on", !!focus && c.dataset.v === focus);
    let hits = 0;
    // a focus opens the hidden rows, so every row with the value is in view
    if (focus) for (const li of main.querySelectorAll(".ax-list > li[hidden]")) li.hidden = false;
    if (focus) main.querySelectorAll(".ax-more").forEach((b) => b.remove());
    // the rows of the lists (a second selector here named an issues box the page never draws: audit 2026-11-27, 9-15)
    for (const li of main.querySelectorAll(".ax-list > li")) {
      const has = !focus || !!li.querySelector(`.ax-f[data-v="${CSS.escape(focus)}"]`);
      li.classList.toggle("ax-dim", !has);
      if (focus && has) hits++;
    }
    for (const sec of main.querySelectorAll(".ax-sec")) {
      const n = focus ? sec.querySelectorAll(".ax-list > li:not(.ax-dim)").length : null;
      const t = sec.querySelector(".ax-sec-hits"); if (t) t.textContent = n == null ? "" : n ? `${fmt(n)} with it` : "not here";
    }
    focusBar.hidden = !focus;
    if (focus) focusBar.querySelector("code").textContent = focus, focusBar.querySelector(".ax-fb-n").textContent = `in ${pl(hits, "row")} across the sections`;
  }
  main.addEventListener("click", (e) => {
    const c = e.target.closest(".ax-f"); if (!c || !main.contains(c)) return;
    focus = focus === c.dataset.v ? null : c.dataset.v; applyFocus();
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !e.defaultPrevented && focus) { e.preventDefault(); focus = null; applyFocus(); } });

  function pick(cb, c, text) {
    cb.addEventListener("change", () => { if (cb.checked) picked.set(c, text); else picked.delete(c); drawPicked(); });
  }
  let pickedBox, replyBtn;
  function drawPicked() {
    if (!pickedBox) return;
    pickedBox.replaceChildren();
    if (!picked.size) pickedBox.append(el("span", "ax-none", "No code ticked: tick combinations above to send them with the reply."));
    for (const [c, t] of picked) { const s = el("span", "ax-pick"); s.append(el("code", null, c), el("span", null, t)); pickedBox.append(s); }
  }
  // one row with a code to tick
  function codeRow(codeText, pickText, what, fig, cross) {
    const li = el("li");
    if (!codeText) {                // fewer than 5 devices: shown without a lasting code (small_codes.py); nothing to tick
      const held = el("span", "ax-tick ax-held", "No code");
      held.title = "Fewer than 5 devices carry this pattern: no lasting code for this role. The analyst can drill into those devices.";
      li.append(held, what, el("span", "ax-fig", fig)); return li;
    }
    const lab = el("label", "ax-tick"), cb = el("input"); cb.type = "checkbox";
    lab.append(cb, el("code", `ax-code${cross ? " x" : ""}`, codeText)); pick(cb, codeText, pickText);
    li.append(lab, what, el("span", "ax-fig", fig)); return li;
  }
  // a section: one category, with its heading
  function section(key, title, sub, parent) {
    const s = el("section", `ax-sec ax-sec-${key}`);
    const h = el("header", "ax-sec-h"); h.append(el("i"), el("h2", null, title), el("span", "ax-sec-hits"));
    s.append(h); if (sub) s.append(el("p", "ax-hint ax-sec-sub", sub));
    (parent || main).append(s); return s;
  }
  const empty = (t) => el("p", "ax-none ax-xnone", t);

  // the names in exactly the analyst's records (infections, or CVEs and issues), with their combinations
  function nameCards(sec, d) {
    const w = d.section === "issues" ? "host" : "device";
    for (const n of d.names) {
      const c = el("article", "ax-card");
      const hd = el("header", "ax-card-h");
      const t = el("div", "ax-card-t"); t.append(chip(n.name, "ax-name"), el("span", `ax-def${n.defined ? " ok" : ""}`, n.defined ? n.defined : "No definition yet"));
      hd.append(t, el("span", "ax-fig", `${pl(n.records, "record")} · ${pl(n.devices, w)}`));
      c.append(hd, el("div", "ax-reps", n.reports.map((r) => `${r.report} (${fmt(r.records)})`).join(" · ")));
      if (n.combinations.length) {
        c.append(el("h3", null, `Combinations in these records${n.combinations_total > n.combinations.length ? ` (the ${n.combinations.length} most frequent of ${fmt(n.combinations_total)})` : ""}`));
        const ul = el("ul", "ax-list");
        for (const x of n.combinations) {
          const what = el("div", "ax-what"); what.append(el("span", "ax-rep", x.report), chips(x.items));
          ul.append(codeRow(x.code, `${n.name} in ${x.report}: ${x.items.join(" + ") || "the name only"}`, what,
            `${pl(x.records, "record")} · ${pl(x.devices, w)}${x.repeat ? ` · ${fmt(x.repeat)} with several records (one day)` : ""}`));
        }
        c.append(ul);
      }
      sec.append(c);
    }
  }
  // every report that led to a name, as groups that add up to the name's number (across-tally.js)
  const SEEN = { more: "lg-btn sm", fold: 4, list: () => el("div", "ax-seenin"),
    put: (w, x) => { const r = el("div"); r.append(el("b", null, x.label), el("span", null, window.LGTally.say(x))); w.append(r); } };
  const seenIn = (t) => window.LGTally.draw(t, SEEN);
  // where these hosts were seen: a row per group, every report with the group's number
  const GROUPS = { more: "lg-btn sm", list: () => el("div", "ax-what"), put: (w, x) => {
    const r = el("div", "ax-src-r"), l = el("div", "ax-set"); r.append(el("b", null, x.label), l); w.append(r);
    for (const y of x.reports || []) { const c = el("span", "ax-issue"); c.title = window.LGKindName(y.kind); c.append(document.createTextNode(y.title), el("em", null, fmt(x.n))); l.append(c); }
    if (!x.reports) l.append(el(x.sum ? "b" : "span", x.sum ? null : "ax-hint", x.what));
  } };
  // infections from the services side: the hosts calling botnet sinkholes, with the sinkhole code per services report
  function sinkholeRows(sec, x) {
    if (!x.infections.length) { sec.append(empty(window.LGLoader.none(x.awaited, "None of these hosts is in the network communications reports of the report day."))); return; }
    sec.append(el("p", "ax-xsum", `${pl(x.infections_hosts, "host")} of the selection ${x.infections_hosts === 1 ? "is" : "are"} in the network communications reports:`));
    const ul = el("ul", "ax-list");
    // one row and one code per infection, its services reports named (the user, 2026-11-19: not one per report)
    for (const i of x.infections) {
      const what = el("div", "ax-what"); what.append(chips([i.name])); if (i.sets) what.append(seenIn(i.sets));
      ul.append(codeRow(i.code, `Hosts also in the network communications reports as ${i.name}`, what, pl(i.hosts, "host"), true));
    }
    sec.append(ul);
  }
  // CVEs and issues from the services side, on the hosts of a network communications code
  function issueChips(sec, x) {
    if (!x.issues.length) { sec.append(empty(window.LGLoader.none(x.awaited, "No CVE or issue on these hosts in the services reports of the report day."))); return; }
    // each CVE or issue with the services reports it was found in
    const ul = el("ul", "ax-list ax-iss-list");
    for (const i of x.issues) {
      const li = el("li"), b = chip(i.name, `ax-issue${/^CVE-/i.test(i.name) ? " cve" : ""}`); b.append(el("em", null, fmt(i.hosts))); b.dataset.v = i.name;
      const w = i.sets ? seenIn(i.sets) : el("span");
      // tickable like the combinations (2026-11-14): the first tick makes (or finds) the analyst code of exactly this
      // selection's devices that carry it, which then goes with the reply
      const lab = el("label", "ax-tick ax-iss-tick"), cb = el("input"); cb.type = "checkbox";
      cb.setAttribute("aria-label", `Tick ${i.name}: send its devices' code with the reply`);
      const cc = el("code", "ax-code", "tick for a code"); cc.classList.add("ax-code-wait");
      lab.append(cb, cc);
      let got = "";
      cb.addEventListener("change", async () => {
        if (!cb.checked) { if (got) { picked.delete(got); drawPicked(); } return; }
        if (got) { picked.set(got, `${i.name} on ${pl(i.hosts, "host")} of this selection`); drawPicked(); return; }
        cb.disabled = true; cc.textContent = "making the code…";
        try {
          const r = await fetch(`/api/intel/acode/${encodeURIComponent(code)}/issue`, { method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify({ name: i.name }) });
          const y = await r.json().catch(() => ({}));
          if (!r.ok) { cb.checked = false; cc.textContent = y.error || `not made (HTTP ${r.status})`; cc.classList.add("bad"); return; }
          got = y.code; cc.textContent = y.code; cc.classList.remove("ax-code-wait", "bad");
          picked.set(got, `${i.name} on ${pl(y.hosts, "host")} of this selection`); drawPicked();
        } catch { cb.checked = false; cc.textContent = "the connection was interrupted"; cc.classList.add("bad"); }
        finally { cb.disabled = false; }
      });
      li.append(lab, b, w);
      ul.append(li);
    }
    sec.append(ul);
    if (x.issues_total > x.issues.length) sec.append(el("p", "ax-hint", `The ${x.issues.length} on most hosts, of ${fmt(x.issues_total)}.`));
  }
  // the services reports these hosts are in, with their pattern combinations
  function serviceRows(sec, x) {
    if (!x.services.length) { sec.append(empty(window.LGLoader.none(x.awaited, "None of these hosts is in the services reports of the report day."))); return; }
    for (const s of x.services) {
      const c = el("article", "ax-card");
      const hd = el("header", "ax-card-h"); hd.append(el("div", "ax-card-t"), el("span", "ax-fig", x.tally ? `${fmt(s.hosts)} of ${pl(x.tally.devices, "device")}` : pl(s.hosts, "device")));
      hd.firstChild.append(el("b", "ax-catname", s.title)); c.append(hd);
      const ul = el("ul", "ax-list");
      const bare = s.combinations.filter((k) => !k.items.length).reduce((n, k) => n + k.hosts, 0);
      for (const k of s.combinations) {
        if (!k.items.length) continue;          // no value 5+ hosts share: nothing to show or code
        const what = el("div", "ax-what"); what.append(chips(k.items));
        ul.append(codeRow(k.code, `${s.title}: ${k.items.join(" + ")}`, what, `${pl(k.records, "record")} · ${pl(k.hosts, "host")}${k.repeat ? ` · ${fmt(k.repeat)} with several records (one day)` : ""}`));
      }
      if (ul.children.length) c.append(ul);
      if (bare) c.append(empty(`${pl(bare, "host")} carry no pattern value that 5 or more hosts share on the whole report day: counted, not shown.`));
      if (s.combinations_total > s.combinations.length) c.append(el("p", "ax-hint", `The ${s.combinations.length} most frequent of ${fmt(s.combinations_total)} sets.`));
      sec.append(c);
    }
    if (x.services_total > x.services.length) sec.append(el("p", "ax-hint", `The ${x.services.length} reports with most of these hosts, of ${fmt(x.services_total)}.`));
  }
  // every name's cross-report patterns in one list; those that run through every report of the name marked, and the
  // values carried in every report of a pattern outlined
  function acrossRows(sec, d) {
    sec.append(window.lgDeviceNote());                     // devices are matched by IP address (review follow-up)
    const w = d.section === "issues" ? "host" : "device";
    const rows = [];
    for (const n of d.names) {
      const all = new Set([...n.reports.map((r) => r.report), ...(n.other_reports || [])]);
      for (const x of n.across) rows.push({ n, x, everyRep: all.size > 1 && x.parts.length === all.size, all: [...all] });
    }
    const multi = d.across_devices ?? d.names.reduce((s, n) => s + (n.multi_devices || 0), 0);
    const total = d.names.reduce((s, n) => s + (n.across_total || n.across.length), 0);
    const spanning = rows.filter((r) => r.everyRep).length;
    if (!rows.length) {
      sec.append(empty(`None of these ${w}s was seen in another report of its name on ${d.day}: each turns up in ${[...new Set(d.names.flatMap((n) => n.reports.map((r) => r.report)))].join(", ")} only.`));
      return;
    }
    sec.append(el("p", "ax-xsum", `${pl(multi, w)} of the selection ${multi === 1 ? "is" : "are"} also in other reports of their name · ${pl(total, "exact pattern")}` +
      (spanning ? `, ${spanning} of them through every report the name was seen in` : "") + ". Values outlined are carried in every report of that pattern."));
    rows.sort((a, b) => (b.everyRep - a.everyRep) || b.x.devices - a.x.devices);
    const ul = el("ul", "ax-list");
    for (const { n, x, everyRep, all } of rows) {
      const every = new Set(x.parts.length > 1 ? x.parts[0].items.filter((v) => x.parts.every((p) => p.items.includes(v))) : []);
      const what = el("div", "ax-what ax-parts");
      const tag = el("div", "ax-xname"); tag.append(chip(n.name, "ax-name sm"));
      if (everyRep) {                                    // name the reports, not only how many
        const b = el("span", "ax-every", `${all.length === 2 ? "In both reports" : `In all ${all.length} reports`}: ${x.parts.map((p) => p.report).join(" + ")}`);
        b.title = `Every report ${n.name} was seen in on this day: these devices are in all of them`;
        tag.append(b);
      }
      what.append(tag);
      for (const p of x.parts) { const b = el("div", "ax-part"); b.append(el("span", "ax-rep", `${p.report} ${fmt(x.devices)}`), chips(p.items, every)); what.append(b); }
      const li = codeRow(x.code, `${n.name} across ${x.parts.map((p) => p.report).join(" + ")}`, what, pl(x.devices, w), true);
      if (everyRep) li.classList.add("ax-span");
      if (ul.children.length >= ACROSS_SHOWN) li.hidden = true;     // the rest on request, so the page stays readable
      ul.append(li);
    }
    sec.append(ul);
    if (rows.length > ACROSS_SHOWN) {
      const more = el("button", "lg-btn sm ax-more", `Show all ${fmt(rows.length)} patterns`); more.type = "button";
      more.addEventListener("click", () => { for (const li of ul.children) li.hidden = false; more.remove(); applyFocus(); });
      sec.append(more);
    }
    // what the list leaves out, name by name, so the groups of a name add up to its devices in two or more reports
    const left = d.names.map((n) => [n.name, window.LGTally.rest(n.across_smaller)]).filter(([, l]) => l);
    if (left.length) sec.append(el("p", "ax-hint", `${left.map(([name, l]) => `${name}: ${l.label} ${l.what}`).join("; ")}.`));
    if (d.names.filter((n) => n.multi_devices).length > 1) sec.append(el("p", "ax-hint", `A ${w} with two names is in a group of each.`));
    const quiet = d.names.filter((n) => !n.across.length && n.devices);
    if (quiet.length) sec.append(el("p", "ax-hint", `In one report only: ${quiet.map((n) => n.name).join(", ")}.`));
  }

  async function load() {
    let r, d;
    try {
      r = await fetch(`/api/intel/acode/${encodeURIComponent(code)}`, { cache: "no-store" });
      d = await r.json().catch((e) => { if (r.ok) throw e; return {}; });    // cut off on the way: no answer
    } catch (e) {                              // the connection dropped: say so, never a page that loads for ever (review 2026-11-13)
      $("axLoading")?.remove(); window.LGLoader?.ready();
      main.append(el("p", "ax-empty", `Could not open it: ${window.LGLoader.errorText(e)}`)); return;
    }
    $("axLoading")?.remove();
    window.LGLoader?.ready();
    if (!r.ok) { main.append(el("p", "ax-empty", d.error || `Could not open ${code} (HTTP ${r.status})`)); return; }
    // the analyst's side
    const hero = el("section", "ax-hero");
    hero.append(el("div", "ax-eyebrow", `Analyst code · ${d.platform === "services" ? "publicly accessible services" : "network communications"} · ${d.day}`));
    const h = el("h1"); h.append(el("code", null, d.code), document.createTextNode(d.finding ? ` ${d.finding.title}` : "")); hero.append(h);
    hero.append(el("p", "ax-sel", d.label));
    if (d.finding?.text) { const q = el("blockquote", "ax-note"); q.append(el("b", null, "The analyst's note"), el("p", null, d.finding.text)); hero.append(q); }
    // how this selection came about: the earlier codes it was made from, oldest first, each with its own note
    if ((d.chain || []).length) {
      const ch = el("div", "ax-chain"); ch.append(el("b", "ax-chain-h", "How this selection came about"));
      const ol = el("ol", "ax-chain-list");
      for (const s of d.chain) {
        const li = el("li", s.hidden ? "ax-chain-hidden" : null);
        const top = el("div", "ax-chain-top");
        if (s.page && !s.hidden && httpUrl(s.page)) { const a = el("a", null, s.code); a.href = s.page; top.append(a); } else if (s.code) top.append(el("code", null, s.code));
        if (s.held) top.append(el("small", "muted", "Decoded beacons, shown once 5 or more devices carry them"));
        else if (s.hidden) top.append(el("small", "muted", "in a finding you are not part of"));
        else top.append(el("small", "muted", [s.kind === "analyst" ? "analyst code" : "combination code", s.day, s.finding && `finding ${s.finding}`, s.by && `by ${s.by}`, s.at].filter(Boolean).join(" · ")));
        li.append(top);
        if (!s.hidden && s.label) li.append(el("p", "ax-chain-label", s.label));
        if (!s.hidden && s.note) { const n = el("p", "ax-chain-note"); n.append(el("b", null, s.title ? `${s.title}: ` : "Note: "), document.createTextNode(s.note)); li.append(n); }
        ol.append(li);
      }
      const now = el("li", "ax-chain-now"); now.append(el("code", null, d.code), el("small", "muted", " this selection")); ol.append(now);
      ch.append(ol); hero.append(ch);
    }
    const k = el("div", "ax-kpis");
    for (const [v, l] of [[d.records, ["record", "records"]], [d.devices, d.section === "issues" ? ["host", "hosts"] : ["device", "devices"]], [d.reports, ["report", "reports"]], [d.names.length, d.section === "issues" ? ["issue", "issues"] : ["infection / category", "infections / categories"]]]) {
      const t = el("div", "ax-kpi"); t.append(el("b", null, fmt(v)), el("span", null, v === 1 ? l[0] : l[1])); k.append(t);
    }
    hero.append(k, el("p", "ax-hint", "Indicators only: the addresses of the hosts are never shown here. Click any value to see where else it turns up; tick the combinations that answer the analyst and send them with your reply."));
    if (d.finding) { const a = el("a", "lg-btn sm", `Finding ${d.finding.number} on the Findings page`); a.href = `/findings#f${d.finding.id}`; hero.append(a); }
    main.append(hero);
    focusBar = el("div", "ax-focusbar"); focusBar.hidden = true;
    const clr = el("button", "lg-btn sm", "Clear"); clr.type = "button"; clr.addEventListener("click", () => { focus = null; applyFocus(); });
    focusBar.append(el("span", null, "Highlighting"), el("code"), el("span", "ax-fb-n"), clr);
    main.append(focusBar);
    if (!d.records) { main.append(el("p", "ax-empty", `The selection has no records on ${d.day} any more (the day may no longer be in the database).`)); return; }
    const x = d.cross || { infections: [], issues: [], services: [], days: [] };
    // could not be counted (cross: null): the sections that need it say so, never "none"
    const counted = (draw, sec) => { if (d.cross) draw(sec, x); else sec.append(empty("Could not be counted just now: open this page again in a moment.")); };
    // each platform keeps its own days: the infections are named with theirs
    const dayOf = (days) => ((days || []).length ? ` (the report day: ${days.join(", ")})` : "");
    const mem = dayOf(x.days), infMem = dayOf(x.stores?.communications || x.days);
    // where these hosts were seen: one row per exact set of reports, adding up to every device (across-tally.js)
    if (x.tally) {
      const w = el("section", "ax-src");
      w.append(el("h2", null, `Where these hosts were seen: ${pl(x.tally.devices, "device")}`), ...(x.stores?.differ ? [el("p", "ax-hint", window.LGTally.days(x.stores))] : []),
        window.LGTally.draw(x.tally, GROUPS), window.LGTally.byReport(x.sources, x.tally.devices, SEEN));
      main.append(w);
    } else main.append(el("p", "ax-empty", "The other categories could not be counted just now: open this page again in a moment."));
    // the analyst asked about the combinations across reports only: those first, the other categories folded below
    const acrossOnly = d.focus === "across";
    if (acrossOnly) {
      const ab = el("div", "ax-askfocus"); ab.append(el("b", null, "The analyst asks about the combinations across reports"),
        el("span", null, "what these hosts carry in each report they turn up in. The other categories are folded below, for context."));
      hero.append(ab);
      acrossRows(section("x", "Across reports", "Every name's hosts followed into its other reports that day: what each carried in each report. Patterns that run through every report come first."), d);
    }
    const rest = acrossOnly ? el("details", "ax-rest") : null;
    if (rest) { rest.append(el("summary", null, "Other categories: infections, CVEs and issues, services")); main.append(rest); }
    // 1. infections
    const inf = section("inf", "Infections", d.section === "issues" ? `These hosts in the network communications reports${infMem}: the infections they have there.` : "The infections and categories in exactly the analyst's records, with their combinations.", rest);
    if (d.section === "issues") counted(sinkholeRows, inf); else nameCards(inf, d);
    // 2. CVEs and issues
    const cve = section("cve", "CVEs and issues", d.section === "issues" ? "The CVEs and issues in exactly the analyst's records, with their combinations." : `What the services scans found on these hosts${mem}.`, rest);
    if (d.section === "issues") nameCards(cve, d); else counted(issueChips, cve);
    // 3. services
    counted(serviceRows, section("svc", "Services", `The services reports these hosts are in${mem}, with their pattern combinations. A value is shown only when 5 or more hosts share it on the whole report day; the numbers here count this selection.`, rest));
    // 4. across reports
    if (!acrossOnly) acrossRows(section("x", "Across reports", "Every name's hosts followed into its other reports that day: what each carried in each report. Patterns that run through every report come first."), d);
    // the reply to the analyst, on the finding
    if (d.finding) {
      const rp = el("section", "ax-reply");
      rp.append(el("h2", null, `Reply on finding ${d.finding.number}`),
        el("p", "ax-hint", "Your answer goes into the finding's history, with the ticked codes, and the finding goes back to the analyst who asked: they pull exactly those devices on the Combinations page."));
      pickedBox = el("div", "ax-picked"); rp.append(pickedBox); drawPicked();
      const ta = el("textarea", "ax-in"); ta.rows = 4; ta.maxLength = 1000; ta.placeholder = "What did you find? e.g. both infections share one C2 domain; the user agent is new; definition added";
      // "nothing of interest": answers the request and closes it, so open requests do not pile up
      const nf = el("label", "ax-nonefound"), nfc = el("input"); nfc.type = "checkbox";
      nf.append(nfc, el("b", null, "No combination of interest found"),
        el("small", null, "I looked into these records and nothing here needs following up: send this answer and close the request"));
      const row = el("div", "ax-row"), msg = el("span", "ax-msg"); replyBtn = el("button", "lg-btn primary", "Send the reply"); replyBtn.type = "button";
      const closed = d.finding.status === "closed";
      nfc.disabled = closed; if (closed) nf.title = "This request is already closed.";
      nfc.addEventListener("change", () => {
        if (nfc.checked && picked.size) { picked.clear(); for (const cb of main.querySelectorAll(".ax-tick input")) cb.checked = false; drawPicked(); }
        for (const cb of main.querySelectorAll(".ax-tick input")) cb.disabled = nfc.checked;
        replyBtn.textContent = nfc.checked ? "Send and close the request" : "Send the reply";
        ta.placeholder = nfc.checked ? "Optional: what you checked, e.g. only the name in every record; nothing shared with other reports"
          : "What did you find? e.g. both infections share one C2 domain; the user agent is new; definition added";
      });
      row.append(msg, replyBtn); rp.append(ta, nf, row);
      replyBtn.addEventListener("click", async () => {
        if (!nfc.checked && !ta.value.trim() && !picked.size) { msg.textContent = "Write a reply, tick a code, or tick “No combination of interest found”."; msg.className = "ax-msg bad"; return; }
        replyBtn.disabled = true;
        try {
          const r2 = await fetch(`/api/findings/${encodeURIComponent(d.finding.id)}/reply`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
            body: JSON.stringify({ text: ta.value.trim(), codes: nfc.checked ? [] : [...picked.keys()], none_found: nfc.checked }) });
          const x2 = await r2.json().catch(() => ({}));
          if (!r2.ok) { msg.textContent = x2.error || `Not sent (HTTP ${r2.status})`; msg.className = "ax-msg bad"; return; }
          msg.textContent = nfc.checked ? `Answered and closed: finding ${d.finding.number} says no combination of interest was found.`
            : `Reply sent on finding ${d.finding.number}${picked.size ? ` with ${pl(picked.size, "code")}` : ""}.`;
          msg.className = "ax-msg ok";
          if (nfc.checked) { nfc.checked = false; nfc.disabled = true; nfc.dispatchEvent(new Event("change")); }
          ta.value = ""; picked.clear(); for (const cb of main.querySelectorAll(".ax-tick input")) cb.checked = false; drawPicked();
        } catch { msg.textContent = "The connection was interrupted. Try again."; msg.className = "ax-msg bad"; }   // (review 2026-11-13)
        finally { replyBtn.disabled = false; }
      });
      main.append(rp);
    }
  }
  window.LGLoader.later(load(), (words) => { window.LGLoader.ready(); main.append(el("p", "ax-empty", `Could not show it: ${words}`)); });
})();
