/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Services on the researchers' page (services_kb.py): every publicly accessible / vulnerable services
   report, grouped by what the exposure means; what Shadowserver says, what Looking Glass says, what the reports show here
   (counts only: researchers never see a host), the issues on those hosts (linked to the Issues card), notes, and
   "Looking Glass asks" for new or changed report types. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("cardSvc")) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  // a link only to an http(s) address: anything else stays plain text
  const httpUrl = (u) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };
  const pill = (text, kind) => el("span", `dz-pill ${kind || ""}`, text);
  const SEV = { critical: "bad", high: "warn", medium: "info", low: "", info: "" };
  const SHORT = { "Known vulnerability": "Known vulnerability", "Should not be open to the internet (remote access, databases, management)": "Should not be open",
    "Can be abused for attacks (amplification, tunnels)": "Can be abused for attacks", "Inventory: what is visible (informational)": "Inventory" };
  const SUB = { "Known vulnerability": "named flaws, CVEs", "Should not be open to the internet (remote access, databases, management)": "remote access, databases, management",
    "Can be abused for attacks (amplification, tunnels)": "amplification, tunnels", "Inventory: what is visible (informational)": "what is visible" };
  let data = null, tab = "", again = null;
  window.LGBack?.keep("services", () => tab, (v) => { tab = v; });      // load() takes it only if it is one of its groups

  // svcwarm4: while the figures are worked out after a start the server answers 202 {"working": true, "what",
  // "retry_after"} within 2 s (X-LG-Poll: 1) instead of making the page wait; the card says so and asks again after
  // retry_after seconds, until the figures are in (being_worked.py). Every element is looked up before use.
  function working(w) {
    const card = $("cardSvc"), stat = $("svcStatus");
    if (card && !data) card.hidden = false;
    if (stat) {
      stat.className = "dz-status";
      stat.textContent = `${w && w.what ? w.what : "The services definitions are being worked out"}: this fills in on its own in a moment.`;
    }
    clearTimeout(again);
    const s = Math.min(30, Math.max(1, Number(w && w.retry_after) || 3));
    again = setTimeout(() => { load().catch(notLoaded); }, s * 1000);
  }

  async function load() {
    const r = await fetch("/api/kb/services", { cache: "no-store", headers: { "X-LG-Poll": "1" } });
    if (r.status === 202) { working(await r.json().catch(() => null)); return; }
    clearTimeout(again);
    if (r.status === 403) { $("cardSvc").hidden = true; return; }      // not for this role; any other failure is said in the card
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `Looking Glass answered ${r.status}`);
    data = await r.json();
    $("cardSvc").hidden = false;
    const groups = data.groups.filter((g) => data.reports.some((x) => x.group === g));
    if (!tab || !groups.includes(tab)) tab = groups.find((g) => data.reports.some((x) => x.group === g && x.hosts)) || groups[0] || "";
    const tabs = $("svcTabs"); tabs.replaceChildren();
    for (const g of groups) {
      const all = data.reports.filter((x) => x.group === g), seen = all.filter((x) => x.hosts);
      const b = el("button", `dz-stat${g === "Known vulnerability" ? " bad" : g.startsWith("Should") ? " warn" : ""}`); b.type = "button"; b.setAttribute("role", "tab");
      b.append(el("b", null, fmt(seen.length)), el("span", null, SHORT[g] || g), el("em", null, `${SUB[g] || ""} · of ${all.length} reports`));
      b.addEventListener("click", () => { tab = g; render(); });
      b.dataset.g = g; tabs.append(b);
    }
    asks();
    const s = data.status || {};
    const stat = $("svcStatus");
    stat.className = `dz-status ${s.feed_error ? "warn" : "ok"}`;
    stat.textContent = s.feed_error ? `Report feed not read (last good copy in use): ${s.feed_error}`
      : s.feed_info ? `${s.feed_info} (schema ${s.schema_commit})`
      : s.source === "updated here" ? `Report feed read ${String(s.feed_checked).replace("T", " ").replace("Z", " UTC")} · Shadowserver schema ${s.schema_commit}`
      : `Using the report map shipped with Looking Glass (schema ${s.schema_commit}); the daily report feed has not been read yet.`;
    render();
  }

  function asks() {
    const ev = data.events || [], box = $("svcAsks"), ul = $("svcAskList");
    box.hidden = !ev.length; ul.replaceChildren();
    for (const e of ev.slice(0, 8)) {
      const li = el("li", `svc-ask k-${e.kind}`);
      li.append(el("span", "svc-ask-k", e.kind === "new_report" ? "New report type" : e.kind === "description_changed" ? "Description updated" : "Changed"),
        el("span", "svc-ask-t", e.text), el("span", "svc-ask-d", String(e.at || "").slice(0, 10)));
      const r = data.reports.find((x) => x.names.includes(e.report) || (e.url && x.url === e.url));
      if (r) { const b = el("button", "lg-btn sm", "Open"); b.type = "button"; b.addEventListener("click", () => openDetail(r.name)); li.append(b); }
      ul.append(li);
    }
    // the newest 8 are listed: when there are more, the line says so (2026-11-26: cut without a word)
    const total = Math.max(ev.length, data.totals?.events ?? ev.length), shown = Math.min(8, ev.length);
    if (total > shown) ul.append(el("li", "svc-ask svc-ask-more", `The newest ${fmt(shown)} of ${fmt(total)} changes to the services reports.`));
  }

  // sorting and the quick filters (kept per viewer while the page is open)
  const SEVN = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const SORTS = { hosts: ["Most hosts", (a, b) => b.hosts - a.hosts],
    asks: ["Check pattern fields first", (a, b) => (b.pattern_asks?.length && b.hosts ? 1 : 0) - (a.pattern_asks?.length && a.hosts ? 1 : 0) || b.hosts - a.hosts],
    issues: ["Most issues on their hosts", (a, b) => b.issues_total - a.issues_total || (b.exploited || 0) - (a.exploited || 0) || b.hosts - a.hosts],
    kev: ["Actively exploited first", (a, b) => (b.exploited || 0) - (a.exploited || 0) || b.issues_total - a.issues_total],
    sink: ["Most hosts in network communications", (a, b) => sinkN(b) - sinkN(a) || b.hosts - a.hosts],
    severity: ["Severity", (a, b) => (SEVN[b.severity] || 0) - (SEVN[a.severity] || 0) || b.hosts - a.hosts],
    name: ["Name", (a, b) => a.title.localeCompare(b.title)] };
  const FILTERS = { asks: ["Check pattern fields", (x) => x.pattern_asks?.length && x.hosts], issues: ["With issues", (x) => x.issues_total > 0],
    kev: ["Actively exploited", (x) => x.exploited > 0], sink: ["In network communications", (x) => sinkN(x) > 0] };
  const sinkN = (x) => (x.infections || []).reduce((s, i) => s + i.hosts, 0);
  let sortBy = "hosts"; const on = new Set(); const open = new Set();
  function controls() {
    if ($("svcSort")) return;
    const bar = el("div", "svc-ctl");
    const sl = el("label", "svc-sort"); sl.append(el("span", null, "Sort"));
    const sel = el("select", "kbs-sort lg-enhance"); sel.id = "svcSort"; sel.setAttribute("aria-label", "Sort the services reports");
    for (const [k, [l]] of Object.entries(SORTS)) { const o = el("option", null, l); o.value = k; sel.append(o); }
    sel.addEventListener("change", () => { sortBy = sel.value; render(); }); sl.append(sel);
    const chips = el("div", "svc-fchips"); chips.setAttribute("role", "group"); chips.setAttribute("aria-label", "Show only");
    for (const [k, [l]] of Object.entries(FILTERS)) {
      const b = el("button", `svc-fchip f-${k}`); b.type = "button"; b.dataset.f = k; b.setAttribute("aria-pressed", "false");
      b.append(el("span", null, l), el("em", null, ""));
      b.addEventListener("click", () => { on.has(k) ? on.delete(k) : on.add(k); render(); }); chips.append(b);
    }
    bar.append(sl, chips);
    $("svcSearch").parentElement.after(bar);
  }
  function rows() {
    const q = $("svcSearch").value.trim().toLowerCase(), only = $("svcSeen").checked;
    // a quick filter looks across every group (like the search): "which reports ask me to check their pattern fields?"
    const wide = q || on.size;
    const list = data.reports.filter((x) => (wide ? true : x.group === tab) && (!only || x.hosts || q)
      && [...on].every((k) => FILTERS[k][1](x))
      && (!q || [x.title, x.name, x.names.join(" "), x.products.join(" "), x.ports.join(" "), x.issues.map((i) => i.name).join(" "),
                 (x.infections || []).map((i) => i.name).join(" "), x.def].join(" ").toLowerCase().includes(q)));
    return list.sort(SORTS[sortBy][1]);
  }
  function chipCounts() {
    const only = $("svcSeen").checked;
    for (const b of document.querySelectorAll(".svc-fchip")) {
      const k = b.dataset.f; b.setAttribute("aria-pressed", String(on.has(k)));
      b.querySelector("em").textContent = fmt(data.reports.filter((x) => (!only || x.hosts) && FILTERS[k][1](x)).length);
    }
  }
  function render() {
    if (!data) return;                           // not read yet: the status line says why
    controls(); chipCounts();
    for (const b of $("svcTabs").children) b.setAttribute("aria-selected", String(b.dataset.g === tab && !$("svcSearch").value.trim() && !on.size));
    const tb = $("svcTable").querySelector("tbody"); tb.replaceChildren();
    const list = rows();
    if (!list.length) {
      const tr = el("tr", "dz-empty"), td = el("td", null, $("svcSearch").value.trim() || on.size ? "Nothing matches the search and filters." :
        "No report of this group was seen in the days in memory. Untick “Only reports seen here” to see them all.");
      td.colSpan = 6; tr.append(td); tb.append(tr); return;
    }
    for (const x of list) {
      const tr = el("tr"); tr.dataset.report = x.name;
      const name = el("td", "svc-name");
      const t = el("b", null, x.title); name.append(t);
      const meta = window.lgBreak(el("small", "mono", x.names.join(" · ")), /(_)/);      // a long name goes on after an underscore, not inside a word
      name.append(meta);
      if (x.new) name.append(pill("New report type", "warn"));
      if (x.pattern_asks?.length && x.hosts) {          // opens the pattern fields straight away
        const p = el("button", "dz-pill warn svc-askpill", "Check pattern fields"); p.type = "button"; p.title = `${x.pattern_asks.join("\n")}\nClick to open the pattern fields`;
        p.addEventListener("click", () => window.LGIntel?.open(x.name, "services", "*fields*")); name.append(p);
      }
      const seen = el("td", "dz-seen");
      if (x.hosts) {
        // "1 host", "1 record" (the lead's walk 12-10: "1 hosts / 3 records" on SSL/Freak Vulnerable Servers)
        seen.append(el("b", null, `${fmt(x.hosts)} host${x.hosts === 1 ? "" : "s"}`), el("small", null, `${fmt(x.records)} record${x.records === 1 ? "" : "s"}`));
        // the three most common products; "Top 3 of 14 products" when the report has more (2026-11-26)
        const pc = window.LGShare.cut(x.products.length, x.totals?.products ?? x.products.length, "products");
        if (x.products.length) seen.append(el("small", "muted svc-prod", x.products.join(" · ") + (pc ? ` (${pc}; more in Intel gathered)` : "")));
      } else seen.append(el("span", "muted", x.received ? "Received, not in the days in memory" : "Not received here"));
      const sev = el("td"); sev.append(pill(x.severity ? x.severity[0].toUpperCase() + x.severity.slice(1) : "–", SEV[x.severity] ?? ""));
      // the issues (CVEs and named issues) and the infections (hosts also calling botnet sinkholes), each with its hosts;
      // the first four of each, "+N more" opens the rest in place
      const iss = el("td", "dz-pills svc-iss");
      const infs = x.infections || [];
      if (!x.issues.length && !infs.length) iss.append(el("span", "muted", x.hosts ? window.LGLoader.none(data.awaited, "none found", "short") : "–"));
      const all = open.has(x.name);
      const more = (hidden) => {
        const b = el("button", "svc-more", all ? "show fewer" : `+${fmt(hidden)} more`); b.type = "button";
        b.title = all ? "Show the first four only" : "Show them all here";
        // the table is drawn again: the focus goes back to this row's button, not to the top of the page (2026-11-27 audit)
        b.addEventListener("click", () => {
          all ? open.delete(x.name) : open.add(x.name); render();
          $("svcTable").querySelector(`tr[data-report="${CSS.escape(x.name)}"] .svc-more`)?.focus();
        }); return b;
      };
      const iv = all ? x.issues : x.issues.slice(0, 4);
      for (const i of iv) {
        const b = el("button", `dz-pill svc-ip ${i.exploited ? "bad" : i.cve ? "info" : i.defined ? "ok" : "warn"}`, i.name); b.type = "button";
        b.title = `${fmt(i.hosts)} host${i.hosts === 1 ? "" : "s"}${i.exploited ? " · actively exploited (CISA KEV)" : ""}${i.cvss != null ? ` · CVSS ${i.cvss}` : ""}: show it in Issues`;
        if (i.exploited) b.prepend(el("i", "svc-kev", "KEV"), " ");      // the space is for a copy and a screen reader
        b.append(" ", el("em", "svc-n", fmt(i.hosts)));
        b.addEventListener("click", () => toIssue(i.name)); iss.append(b);
      }
      if (all && x.issues_total > x.issues.length) iss.append(el("span", "muted", `the ${x.issues.length} with most hosts of ${fmt(x.issues_total)}: all in Intel gathered › About this report`));
      if (infs.length) {
        const iw = el("div", "svc-infs");
        iw.append(el("span", "svc-infs-h", "Network communications"));
        for (const i of all ? infs : infs.slice(0, 4)) {
          const b = el("button", "dz-pill svc-ip svc-inf", i.name); b.type = "button";
          b.prepend(el("i", "svc-sinkdot", ""));
          b.append(" ", el("em", "svc-n", fmt(i.hosts)));
          b.title = `${fmt(i.hosts)} host${i.hosts === 1 ? "" : "s"} of this report ${i.hosts === 1 ? "is" : "are"} also in the network communications reports as ${i.name}: open Intel gathered for ${i.name}`;
          b.addEventListener("click", () => window.LGIntel?.open(i.name, "infections")); iw.append(b);
        }
        iss.append(iw);
      }
      const hiddenN = Math.max(0, Math.min(x.issues.length, x.issues_total) - 4) + Math.max(0, infs.length - 4);
      if (hiddenN) iss.append(more(hiddenN));
      const what = el("td", "dz-def svc-def");
      what.append(window.lgWhole(el("span", null, x.def || "–")));
      const src = el("small", "svc-src");
      if (httpUrl(x.url)) { const a = el("a", null, "Shadowserver's page ↗"); a.href = x.url; a.target = "_blank"; a.rel = "noopener"; src.append(a); }
      if (x.page?.last_updated) src.append(window.lgWhole(el("span", null, ` · updated ${x.page.last_updated}`)));
      if (x.notes) src.append(document.createTextNode(` · ${x.notes} note${x.notes === 1 ? "" : "s"}`));
      what.append(src);
      const act = el("td", "dz-act");
      const det = el("button", "lg-btn sm primary", "Intel gathered"); det.type = "button"; det.addEventListener("click", () => openDetail(x.name));
      det.title = "The patterns, combinations and codes of this report, and the other reports its hosts are in, the network communications reports too";
      const nb = el("button", "lg-btn sm ghost", "Notes"); nb.type = "button"; nb.hidden = !window.LGNotes;
      nb.addEventListener("click", () => window.LGNotes?.open(x.name, "services", x.title));
      act.append(det, nb);
      tr.append(name, seen, sev, iss, what, act); tb.append(tr);
    }
  }
  // an issue pill: the Issues card, filtered to it
  function toIssue(name) {
    const s = $("issSearch"); if (!s) return;
    const all = document.querySelector('[data-iss="cves"]'), def = document.querySelector('[data-iss="defined"]'), need = document.querySelector('[data-iss="needs"]');
    (/^CVE-/i.test(name) ? all : def || need)?.click();
    s.value = name; s.dispatchEvent(new Event("input"));
    $("cardIss").scrollIntoView({ behavior: "smooth", block: "start" });
  }
  $("svcSearch").addEventListener("input", render);
  $("svcSeen").addEventListener("change", render);

  // ---------------- Intel gathered (intel.js, section services) holds the report's patterns, across reports and sinkholes;
  // "About this report" in that window is drawn here (overview), "Pattern fields" by kb-services-patterns.js
  const openDetail = (name) => window.LGIntel?.open(name, "services");
  const shut = () => document.querySelector(".ig-modal .ig-close")?.click();
  // a top list (the server sends the 12 most common): "Top 12 of 40 versions" under the heading when it holds more
  // (services_kb.py totals; 2026-11-26: cut without a word)
  function bars(title, items, unit, total, noun) {
    const s = el("section", "svc-block"); s.append(el("h4", null, title));
    if (!items?.length) { s.append(el("p", "muted", "Nothing in the reports.")); return s; }
    const cut = window.LGShare.cut(items.length, total ?? items.length, noun || "");
    if (cut) s.append(el("p", "muted svc-cut", `${cut}, the most common first.`));
    const max = Math.max(...items.map(([, n]) => n));
    const ul = el("ul", "svc-bars");
    for (const [k, n] of items) {
      const li = el("li"); const bar = el("i"); bar.style.width = `${Math.max(3, (n / max) * 100)}%`;
      li.append(el("span", "svc-bk", k), el("span", "svc-bar"), el("b", null, `${fmt(n)}${unit ? ` ${unit}` : ""}`)); li.children[1].append(bar); ul.append(li);
    }
    s.append(ul); return s;
  }
  async function overview(box, name) {
    box.replaceChildren(el("p", "svc-loading", "Reading what the reports show for this service…"));
    let r;
    try { r = await fetch(`/api/kb/service?name=${encodeURIComponent(name)}`, { cache: "no-store" }); }
    catch (e) { box.replaceChildren(el("p", "svc-loading", `Could not open: ${window.LGLoader.errorText(e)}`)); return; }   // (review 2026-11-13)
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { box.replaceChildren(el("p", "svc-loading", d.error || `Could not open (HTTP ${r.status})`)); return; }
    box.replaceChildren();
    const t = el("div", "svc-ohead");
    t.append(el("div", "kbn-eyebrow", `Services report · ${SHORT[d.group] || d.group}`), el("div", "mono svc-names", d.names.join(" · ")));
    const pills = el("div", "dz-pills");
    pills.append(pill(`Shadowserver: ${d.severity || "unrated"}`, SEV[d.severity] ?? ""), pill(d.classification, ""));
    t.append(pills);
    const body = el("div", "svc-mbody"), left = el("div", "svc-col"), right = el("div", "svc-col");
    // what Looking Glass says
    const lg = el("section", "svc-block"); lg.append(el("h4", null, "What Looking Glass says"));
    lg.append(el("p", null, d.definition.def || "No definition yet."));
    if (d.definition.why) lg.append(el("p", "svc-why", d.definition.why));
    left.append(lg);
    // what Shadowserver says
    const ss = el("section", "svc-block"); ss.append(el("h4", null, "What Shadowserver says"));
    const p = d.shadowserver || {};
    if (p.blocks?.length) {
      for (const b of p.blocks) ss.append(el(b.kind === "h" ? "h5" : b.kind === "li" ? "li" : "p", null, b.text));
      ss.append(el("p", "svc-attr", "Description: The Shadowserver Foundation."));
    } else {
      ss.append(el("p", "muted", "Shadowserver describes this report on its own page" + (p.last_updated ? ` (last updated ${p.last_updated})` : "") + "."));
    }
    if (httpUrl(d.url)) { const a = el("a", "lg-btn sm", "Read it on shadowserver.org ↗"); a.href = d.url; a.target = "_blank"; a.rel = "noopener"; ss.append(a); }
    if (p.field_names?.length) {
      const f = el("div", "svc-fields"); f.append(el("span", "muted", `Its fields (${p.field_names.length}): `));
      for (const n of p.field_names) { const c = el("code", null, n); if (p.fields?.[n]) c.title = p.fields[n]; f.append(c); }
      ss.append(f);
    }
    left.append(ss);
    // notes
    const nt = el("section", "svc-block"); nt.append(el("h4", null, `Researchers' notes${d.notes.length ? ` (${d.notes.length})` : ""}`));
    for (const n of d.notes.slice(0, 5)) { const q = el("blockquote", "svc-note"); q.append(el("p", null, n.text), el("small", null, `${n.role}: ${n.by} · ${n.date}`)); nt.append(q); }
    if (d.notes.length > 5) nt.append(el("p", "muted svc-cut", `The newest 5 of ${fmt(d.notes.length)} notes: every one is under All notes.`));
    const nb = el("button", "lg-btn sm", d.notes.length ? "All notes / add one" : "Add a note"); nb.type = "button";
    nb.addEventListener("click", () => { shut(); window.LGNotes?.open(d.name, "services", d.title); }); nt.append(nb);
    left.append(nt);
    // what the reports show here
    const fig = el("section", "svc-block svc-figs"); fig.append(el("h4", null, "Seen here (the days in memory)"));
    const nums = el("div", "svc-nums"); nums.append(el("div", null, ""), el("div", null, ""));
    nums.children[0].append(el("b", null, fmt(d.hosts)), el("span", null, d.hosts === 1 ? "host" : "hosts")); nums.children[1].append(el("b", null, fmt(d.records)), el("span", null, d.records === 1 ? "record" : "records"));
    fig.append(nums, el("p", "muted svc-privacy", "Counts only: researchers never see a host's address."));
    right.append(fig);
    const issS = el("section", "svc-block"); issS.append(el("h4", null, `Issues found on these hosts${d.issues_total ? ` (${d.issues_total})` : ""}`));
    if (!d.issues.length) issS.append(el("p", "muted", "None in the reports."));
    else {
      const tbl = el("table", "svc-itab"), tb = el("tbody");
      for (const i of d.issues.slice(0, 25)) {
        const tr = el("tr"), n = el("td"); const b = window.lgWhole(el("button", "svc-ilink mono", i.name)); b.type = "button";
        b.addEventListener("click", () => { shut(); toIssue(i.name); }); n.append(b);
        const fl = el("td", "dz-pills");
        if (i.exploited) fl.append(pill("Actively exploited", "bad"));
        if (i.cvss != null) fl.append(pill(`CVSS ${i.cvss}`, i.cvss >= 9 ? "bad" : i.cvss >= 7 ? "warn" : "info"));
        if (i.epss != null) fl.append(pill(`EPSS ${window.LGShare.pct(i.epss, 1)}`, i.epss >= 0.1 ? "warn" : ""));   // never "0.0%" (LGShare)
        if (!i.cve) fl.append(pill(i.defined ? "Defined" : "Needs a definition", i.defined ? "ok" : "warn"));
        tr.append(n, el("td", "svc-num", `${fmt(i.hosts)} host${i.hosts === 1 ? "" : "s"}`), fl); tb.append(tr);
      }
      tbl.append(tb); issS.append(tbl);
      // the first 25 (actively exploited and the highest CVSS first): "25 of N" when there are more (2026-11-26)
      const iN = Math.max(d.issues.length, d.issues_total || 0), iShown = Math.min(25, d.issues.length);
      if (iN > iShown) issS.append(el("p", "muted svc-cut", `${iShown} of ${fmt(iN)} issues, actively exploited and the highest CVSS first: search the Issues card for any other.`));
    }
    const tt = d.totals || {};
    right.append(issS, bars("Products", d.products, "", tt.products, "products"), bars("Devices (vendor and type)", d.devices, "", tt.devices, "devices"),
      bars("Versions", d.versions, "", tt.versions, "versions"), bars("Ports", d.ports, "", tt.ports, "ports"), bars("Tags (not CVEs)", d.tags, "", tt.tags, "tags"));
    body.append(left, right);
    box.append(t, body);
  }
  const notLoaded = (e) => { $("svcStatus").className = "dz-status warn"; $("svcStatus").textContent = `Could not load the services: ${window.LGLoader.errorText(e)}`; $("cardSvc").hidden = false; };
  window.LGServices = { overview, reload: () => load().catch(notLoaded) };

  // the page's logo stays until this card has its data (LGLoader.wait, 2026-11-15)
  (window.LGLoader?.wait || ((p) => p))(load(), "Opening definitions and intel")
    .catch(notLoaded);
})();
