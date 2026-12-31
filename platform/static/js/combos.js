/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the analyst's combination search (/combinations, combos.py).
   Paste a researcher's combination code, see what it stands for (with the researchers' notes), search the days in memory
   or a date range of the stored history, follow the progress, download the PDF + CSV. */
(() => {
  "use strict";
  const WITHIN = (new URLSearchParams(location.search).get("within") || "").toUpperCase().match(/^LG-A-[0-9A-F]{8}$/)?.[0] || "";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const MAX = +document.body.dataset.maxDays || 31;
  // combinations, analyst codes, and the patterns' own codes (lgsearch: LG-O, LG-XO, A-), each found exactly
  const CODE_RX = /^(?:LG-(?:[CXA]|O|XO)-[0-9A-F]{8}|(?:LG-AB-|A-|LG-KP-)[0-9A-F]{10})$/;   // LG-KP: a Known pattern (2026-12-11)
  // opened from a finding: its devices reported again in the latest report are marked in the lists (finding_watch.py)
  const FINDING = (new URLSearchParams(location.search).get("finding") || "").match(/^\d{1,9}$/)?.[0] || "";
  let againP = null;
  const againOf = () => (againP ||= FINDING ? fetch(`/api/findings/${encodeURIComponent(FINDING)}/again`, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null) : Promise.resolve(null));
  let entry = null, job = null, timer = null, asked = 0, autoDownload = null, lookSeq = 0, drawSeq = 0;

  function say(node, text, kind) { node.textContent = text; node.className = `cb-msg ${kind || ""}`; }
  const iso = (d) => d.toISOString().slice(0, 10);

  // nobody waits for a look-up: what was found but could not be shown is said where its message stands
  const lookUp = (code) => window.LGLoader.later(look(code), (words) => say($("cbCodeMsg"), `Could not show it: ${words}`, "bad"));
  async function look(code) {
    // a new code: a search still running for the previous one is left behind (its results would be drawn under this
    // code), and only the latest look-up's answer is shown (review 2026-11-13)
    const seq = ++lookSeq;
    clearTimeout(timer); job = null; done();
    code = code.trim().toUpperCase(); $("cbCode").value = code;
    if (/^LG-T-[0-9A-F]{8}$/.test(code)) { window.LGLoader.go(`/combinations/activity/${code}`); return; }      // an attack on Looking Glass itself has a page of its own (visitor_reports.py)
    $("cbEntry").hidden = true; $("cbStep2Box").hidden = true; $("cbStep3Box").hidden = true; entry = null;
    if (!CODE_RX.test(code)) { say($("cbCodeMsg"), "A code looks like LG-C-1A2B3C4D (one report), LG-X-1A2B3C4D (across reports), LG-A-1A2B3C4D (an analyst's selection), or a pattern's: LG-O-1A2B3C4D (organisational), LG-XO-1A2B3C4D (cross-organisation), LG-AB-1A2B3C4D5E (abnormal issue count) or LG-KP-1A2B3C4D5E (known pattern).", "bad"); return; }
    say($("cbCodeMsg"), `Looking up ${code}…`); $("cbCodeMsg").classList.add("lg-loading");     // the searching logo meanwhile
    let r, d;
    try {
      r = await fetch(`/api/combo-codes/${encodeURIComponent(code)}`, { cache: "no-store" });
      d = await r.json().catch((e) => { if (r.ok) throw e; return {}; });    // an answer that cannot be read is no code
    } catch {
      if (seq !== lookSeq) return;
      $("cbCodeMsg").classList.remove("lg-loading"); $("cbCodeMsg").querySelector(".lg-logo-wrap")?.remove();
      say($("cbCodeMsg"), "The connection was interrupted. Try again.", "bad"); return;
    }
    if (seq !== lookSeq) return;                  // another code was looked up meanwhile
    $("cbCodeMsg").classList.remove("lg-loading"); $("cbCodeMsg").querySelector(".lg-logo-wrap")?.remove();
    if (!r.ok) { say($("cbCodeMsg"), d.error || `Not found (HTTP ${r.status})`, "bad"); return; }
    say($("cbCodeMsg"), ""); entry = d;
    try { history.replaceState(null, "", `?code=${code}`); } catch { /* */ }
    drawEntry(d);
    $("cbStep2Box").hidden = false;
    // an analyst code is its selection on its own day: no choice of days
    const isA = d.kind === "a";
    document.querySelector('input[name="cbWhere"][value="history"]').closest(".cb-opt").hidden = isA;
    document.querySelector('input[name="cbWhere"][value="report"]').closest(".cb-opt").hidden = isA;
    // the report day first (2026-11-17: the same devices the researcher counted); an analyst code: its own day
    document.querySelector(`input[name="cbWhere"][value="${isA ? "memory" : "report"}"]`).checked = true; $("cbDates").hidden = true;
    const rep = d.memory_days?.length ? d.memory_days[d.memory_days.length - 1] : "";
    const word = d.kind === "p" ? "pattern" : "combination";
    $("cbRepDay").textContent = rep ? `${d.report_day || rep}: exactly the devices ${d.kind === "p" ? "carrying this pattern that day" : "the researcher counted"}; each says whether it carried the same ${word} on the other days in memory, or what changed`
      : "no day in memory yet";
    document.querySelector('input[name="cbWhere"][value="memory"]').nextElementSibling.querySelector("b").textContent = isA ? `The selection on ${d.day}` : "The days in memory";
    $("cbMemDays").textContent = isA ? "exactly the records the analysis window showed, read again from that day"
      : d.memory_days?.length ? `${d.memory_days.join(", ")}: every day held in memory, each day on its own` : "no day in memory yet";
  }

  function chips(items) {
    const s = el("div", "cb-set");
    if (!items.length) s.append(el("span", "cb-none", "the name only"));
    items.forEach((x, i) => { if (i) s.append(el("span", "cb-plus", "+")); s.append(el("span", "cb-chip", x)); });
    return s;
  }
  function drawEntry(d) {
    const box = $("cbEntry"); box.replaceChildren(); box.hidden = false;
    if (d.kind === "a") {                         // an analyst's selection
      const h = el("div", "cb-entry-h");
      h.append(el("code", "cb-code", d.code), el("span", "cb-kind a", "Analyst selection"),
        el("span", "cb-sec", `${d.platform === "services" ? "Publicly accessible services" : "Network communications"} · ${d.day}`));
      box.append(h, el("div", "cb-name cb-name-a", d.label || "Whole day"));
      const facts = [];
      if (d.records != null) facts.push(`${window.LGShare.count(d.records, "record")} on ${fmt(d.hosts)} host${d.hosts === 1 ? "" : "s"} when it was made`);
      if (d.names?.length) facts.push(`names in it: ${d.names.join(", ")}`);
      if (facts.length) box.append(el("p", "cb-hint", facts.join(" · ")));
      return;
    }
    if (d.kind === "p") return drawPattern(d, box);    // a pattern's own code (lgsearch)
    // a code's card, by its section: the platform and kind, and what "Exactly" compares (as the report says it, combos.py)
    const WORDS = {
      infections: ["Network communications · infection / category", "the record carries these indicators and no other C2 domain, DNS lookup, TLS name, user agent or tag."],
      issues: ["Publicly accessible services · issue", "the record carries these associated tags and CVEs and no other."],
      services: ["Publicly accessible services · report", "the record carries these indicators and no other of the report's pattern fields (the values 5 or more hosts share)."],
    };
    const [platform, exactly] = WORDS[d.section] || WORDS.infections, titled = (n) => d.titles?.[n] || n;      // a services report by its title
    const h = el("div", "cb-entry-h");
    h.append(el("code", "cb-code", d.code), el("span", `cb-kind ${d.kind}`, d.kind === "x" ? "Across reports" : "One report"),
      el("span", "cb-sec", platform));
    box.append(h, el("div", "cb-name", titled(d.name)));
    if (d.kind === "r") {
      const p = el("div", "cb-part"); p.append(el("span", "cb-rep", titled(d.report)), chips(d.items)); box.append(p);
    } else for (const [rep, items] of d.parts) { const p = el("div", "cb-part"); p.append(el("span", "cb-rep", titled(rep)), chips(items)); box.append(p); }
    box.append(el("p", "cb-hint", d.set ? "Exactly these reports: the device was in each of them and in no other report of the day, over both platforms."
      : "Exactly: " + exactly
      + (d.kind === "x" ? " Across reports: the device carried, in each of these reports, exactly what is listed." : "")
      + (d.first ? ` First shown to a researcher on ${d.first}.` : "")));
    if (d.notes?.length) box.append(notesBox(d, `Researchers' notes on ${titled(d.name)} (${fmt(d.notes.length)})`, "points at this combination"));
  }
  function notesBox(d, title, tag) {
    // the first 6, then how many more and a button for every one (2026-11-26: the rest went unsaid)
    const n = el("div", "cb-notes"); n.append(el("h3", null, title));
    const note = (x) => {
      const li = el("div", `cb-note${x.codes?.some((c) => c.code === d.code) ? " this" : ""}`);
      li.append(el("b", null, `${x.role}: ${x.by}${x.date ? ` (${x.date})` : ""}${x.name && d.kind === "p" ? ` · on ${x.name}` : ""}`), el("p", null, x.text));
      if (x.codes?.some((c) => c.code === d.code)) li.append(el("span", "cb-tag", tag));
      return li;
    };
    for (const x of d.notes.slice(0, 6)) n.append(note(x));
    if (d.notes.length > 6) {
      const more = el("button", "lg-btn ghost", `Show the other ${fmt(d.notes.length - 6)} note${d.notes.length - 6 === 1 ? "" : "s"}`); more.type = "button";
      const hint = el("p", "cb-hint", `The first 6 of ${fmt(d.notes.length)} notes are shown.`);
      more.addEventListener("click", () => { for (const x of d.notes.slice(6)) hint.before(note(x)); hint.remove(); more.remove(); });
      n.append(hint, more);
    }
    return n;
  }
  // a pattern's own code (lgsearch): its kind, its exact set by group, the organisations it is for, the kept day listing it
  function drawPattern(d, box) {
    const h = el("div", "cb-entry-h");
    // a Known pattern (LG-KP) is named as one, with its own rule (the user, 2026-12-11: it read "organisational")
    const kp = d.pattern_kind === "KP";
    h.append(el("code", "cb-code", d.code), el("span", "cb-kind p", d.kind_label),
      el("span", "cb-sec", "Both platforms · " + (kp ? "known pattern" : d.pattern_kind === "A" ? "abnormal issue count" : d.pattern_kind === "LG-XO" ? "cross-organisation" : "organisational")));
    box.append(h, el("div", "cb-name", d.text));
    for (const [g, names] of [["Infections", d.groups?.infections], ["Services and reports", d.groups?.issues], ["CVEs", d.groups?.cves]]) {
      if (!names?.length) continue;
      const p = el("div", "cb-part"); p.append(el("span", "cb-rep", g), chips(names)); box.append(p);
    }
    if (d.organisations?.length) {
      const p = el("div", "cb-part"); p.append(el("span", "cb-rep", d.organisations.length === 1 ? "Organisation" : "Organisations"),
        chips(d.organisations.map((o) => (o.name ? `${o.name} (AS${o.asn})` : `AS${o.asn}`)))); box.append(p);
    }
    box.append(el("p", "cb-hint", (kp ? "On each day searched, the device carries EVERY item of this set (it may carry others too), in any network."
      : "Exactly: on each day searched, the device's whole set of infections, services issues and CVEs EQUALS this set, no item more and none less"
      + (d.pattern_kind === "A" ? ", on an address with an abnormal issue count that day." : (d.organisations || []).length === 1 ? ", in this organisation." : ", in one of these organisations."))
      + (d.row_day ? (kp ? ` Listed among the Known patterns for ${d.row_day}.` : ` Listed on Unusual activity for ${d.row_day}.`) : "")));
    if (d.notes?.length) box.append(notesBox(d, `Researchers' notes carrying ${d.code} (${fmt(d.notes.length)})`, "carries this code"));
  }

  // ---------------- where to look
  function where() { return document.querySelector('input[name="cbWhere"]:checked').value; }
  function span() {
    const f = $("cbFrom").value, t = $("cbTo").value;
    if (!f || !t) { $("cbSpan").textContent = ""; return 0; }
    const n = Math.round((new Date(t) - new Date(f)) / 864e5) + 1;
    $("cbSpan").textContent = n < 1 ? "The end is before the start." : n > MAX ? `${n} days: at most ${MAX} at a time.` : `${n} day${n === 1 ? "" : "s"}`;
    $("cbSpan").className = `cb-hint${n < 1 || n > MAX ? " bad" : ""}`; return n;
  }
  for (const r of document.querySelectorAll('input[name="cbWhere"]')) r.addEventListener("change", () => { $("cbDates").hidden = where() !== "history"; });
  const today = new Date(); const from = new Date(today - 13 * 864e5);
  $("cbTo").value = iso(today); $("cbFrom").value = iso(from); $("cbTo").max = iso(today); $("cbFrom").max = iso(today);
  $("cbFrom").addEventListener("change", span); $("cbTo").addEventListener("change", span); span();

  // ---------------- the search
  async function start() {
    if (!entry || $("cbSearch").disabled) return;   // never two searches at once (a double click, a re-run on download)
    const body = { code: entry.code };
    if (WITHIN && entry.code !== WITHIN) body.within = WITHIN;     // a researcher's code within the analyst's selection
    if (where() === "history") {
      const n = span(); if (n < 1 || n > MAX) return;
      body.from = $("cbFrom").value; body.to = $("cbTo").value;
    } else body.where = where();                  // "report" (the default) or "memory"
    $("cbSearch").disabled = true; $("cbStop").hidden = false; $("cbStep3Box").hidden = true;
    $("cbProgress").hidden = false; $("cbLog").replaceChildren(); $("cbBar").style.width = "2%";
    // the previous search is let go before the new one starts: its next poll would otherwise still count as the current
    // search while this request is on its way, finish it, and switch Search back on (review 2026-11-13)
    clearTimeout(timer); job = null; asked = 0;
    let r;
    try {
      r = await fetch("/api/combos/search", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    } catch { $("cbLog").append(el("li", "bad", "The connection was interrupted. Try again.")); failed(); return; }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { $("cbLog").append(el("li", "bad", d.error || `Refused (HTTP ${r.status})`)); failed(); return; }
    job = d.id; follow();
  }
  function done() { $("cbSearch").disabled = false; $("cbStop").hidden = true; clearTimeout(timer); }
  // a re-run for an expired download that does not finish leaves no download waiting: a later search would otherwise
  // download a ZIP on its own (external review, 2026-11-12)
  // whether a CSV can be downloaded here now: the download button is on the page, shown and enabled
  const csvHere = () => { const d = $("cbDownload"); return !!d && !d.hidden && !d.disabled && d.offsetParent !== null; };
  // a search that stopped on its own says so, and Search can be pressed again
  const search = () => window.LGLoader.later(start(), (words) => { $("cbLog").append(el("li", "bad", words)); failed(); });
  function failed() { autoDownload = null; $("cbDownload").textContent = "Download PDF + CSV (ZIP)"; done(); }
  // a search that was read but could not be shown ends as a failed one, and Search can be pressed again
  const follow = () => window.LGLoader.later(poll(), (words) => { $("cbLog").append(el("li", "bad", `Could not show the search: ${words}`)); failed(); });
  async function poll() {
    const mine = job;                             // a poll for a search that was left behind stops here
    let r, d;
    try {
      r = await fetch(`/api/combos/search/${encodeURIComponent(mine)}`, { cache: "no-store" });
      d = await r.json().catch((e) => { if (r.ok) throw e; return {}; });    // said below, and Search can be pressed again
    } catch {
      if (mine !== job) return;
      $("cbLog").append(el("li", "bad", "The connection was interrupted. Search again.")); failed(); return;
    }
    if (mine !== job) return;
    if (!r.ok) { $("cbLog").append(el("li", "bad", d.error || "The search was lost.")); failed(); return; }
    $("cbBar").style.width = `${Math.max(2, Math.round((d.done / Math.max(1, d.total)) * 100))}%`;
    const log = $("cbLog"); log.replaceChildren(); for (const l of d.log.slice(-12)) log.append(el("li", null, l));
    if (d.state === "running") { timer = setTimeout(follow, asked++ < 2 ? 150 : 700); return; }     // a short search is shown at once: asked at 150 and 300 ms, then every 700
    done();
    if (d.state === "failed") { log.append(el("li", "bad", d.error)); failed(); return; }
    show(d);
  }
  // ---------------- the filter at the top: the whole search, or one network (organisation) of it; the figures, map,
  // devices and Across reports below follow it (the request to management and the analysis stay on the whole search)
  let full = null;
  function filterBar(s) {
    let bar = $("cbFilter");
    if (!bar) { bar = el("div", "cb-filter"); bar.id = "cbFilter"; $("cbTiles").before(bar); }
    bar.replaceChildren();
    const sel = el("select", "cb-filter-sel lg-enhance"); sel.setAttribute("aria-label", "Show the devices of");
    sel.append(new Option(`All networks · ${fmt(s.devices)} device${s.devices === 1 ? "" : "s"} on ${fmt((s.networks_all || []).length)} network${(s.networks_all || []).length === 1 ? "" : "s"}`, ""));
    for (const n of s.networks_all || []) sel.append(new Option(`${n.label || "Unknown"}${n.asn ? ` (AS${n.asn})` : ""} · ${fmt(n.devices)} device${n.devices === 1 ? "" : "s"}, ${window.LGShare.count(n.records, "record")}`, n.label || "Unknown"));
    const note = el("span", "cb-filter-note", "The whole search.");
    bar.append(el("b", null, "Showing"), sel, note);
    sel.addEventListener("change", async () => {
      const n = sel.value, mine = job;           // figures for a search that was left behind are not drawn over the newer one
      const ns = $("cbNet"); if (ns && [...ns.options].some((o) => o.value === n)) { ns.value = n; ns.onchange && ns.onchange(); }
      if (!n) { figures(full); note.textContent = "The whole search."; bar.classList.remove("on"); return; }
      note.textContent = `Reading ${n}'s devices…`; note.classList.add("lg-loading"); sel.disabled = true;
      try {
        const r = await fetch(`/api/combos/search/${encodeURIComponent(mine)}/summary?network=${encodeURIComponent(n)}`, { cache: "no-store" });
        const x = await r.json().catch((e) => { if (r.ok) throw e; return {}; });    // said below, never "0 devices"
        if (mine !== job) return;
        if (!r.ok) { note.textContent = x.error || `Could not filter (HTTP ${r.status})`; return; }
        const xs = x.summary || {};
        figures(xs); bar.classList.add("on");
        note.textContent = `${fmt(xs.devices)} of ${window.LGShare.count(full.devices, "device")}, ${fmt(xs.records)} of ${window.LGShare.count(full.records, "record")}: the figures, the map and the lists are ${n} only; Across every category stays the whole search.`;
      } catch { note.textContent = "The connection was interrupted. Pick the network again.";
      } finally { sel.disabled = false; note.classList.remove("lg-loading"); note.querySelector(".lg-logo-wrap")?.remove(); }
    });
  }
  // the analysis across every category arrived (combos-enrich.js): the whole search's figures again, with its count
  document.addEventListener("lg:enriched", () => {
    const sel = $("cbFilter")?.querySelector("select");
    if (full && (!sel || !sel.value)) figures(full);
  });
  function show(d) {
    const s = d.summary || {};
    full = s;
    $("cbStep3Box").hidden = false;
    // the devices are of another day than the report day: said first, above every figure and the list
    $("cbNewest")?.remove();
    if (s.newest) { const n = el("p", "cb-again-banner hot", s.newest); n.id = "cbNewest"; $("cbStep3").after(n); }
    filterBar(s);
    figures(s);
    const days = $("cbDays");
    let host = $("cbEnrichHost");
    if (!host) { host = el("div"); host.id = "cbEnrichHost"; days.after(host); }
    host.replaceChildren();
    // the analysis across every category, added to this report, and the request to management (combos-enrich.js)
    if (s.devices && window.LGEnrich) host.append(window.LGEnrich.box(job, s, entry));
    afterShow(s);
  }
  function figures(s) {
    const tiles = $("cbTiles"), across = s.across || {}; tiles.replaceChildren();
    const known = (s.regions || []).filter((r) => r.value !== "Unknown region");
    for (const [v, l, sub] of [[s.devices, "devices", entry?.code?.startsWith("LG-KP-") ? "carry every item of it" : s.code_split ? "carry this" : "carry exactly this"], [s.records, "records", s.devices ? `${(s.records / s.devices).toFixed(1)} per device` : ""],
      [s.repeat, "repeating it", s.devices ? `${window.LGShare.of(s.repeat || 0, s.devices)} of the devices, on more than one day` : ""],
      [s.same_day || 0, "several records, one day", "more ports or reports, the same day: not a repeat"],
      // a pattern code's search has no one name to follow across its reports: the figure comes from the analysis across
      // every category (its devices in two or more services reports), never a 0 that reads as "none" (2026-12-11)
      ...(entry?.kind === "p"
        ? [s !== full ? ["–", "also in other reports", "see Across every category (the whole search)"]
          : !s.devices ? [0, "also in other reports", ""]
          : [s.enrich ? s.enrich.multi_hosts || 0 : "…", "also in other reports", s.enrich ? "see Across every category" : "being worked out below"]]
        : [[across.also === undefined ? across.multi : across.also, "also in other reports", across.also === null ? "not counted: several names" : "see Across reports"]]),
      [s.networks, "networks", ""], [known.length, "regions", window.LGShare.count(s.cities, "city", "cities")],
      [s.peak_hour == null ? "–" : `${String(s.peak_hour).padStart(2, "0")}:00`, "peak hour (UTC)", ""]]) {
      const t = el("div", "cb-tile"); t.append(el("b", null, typeof v === "number" ? fmt(v) : v ?? "–"), el("span", null, l));
      if (sub) t.append(el("small", null, sub)); tiles.append(t);
    }
    window.LGLoader.later(drawGeo(s), (words) => { const tree = $("cbTree"); tree.querySelector(".cb-undrawn")?.remove(); tree.append(el("p", "cb-hint bad cb-undrawn", `Could not draw the map: ${words}`)); });
    drawGrid(s);
    const days = $("cbDays"); days.replaceChildren();
    const per = s.per_day || [], max = Math.max(1, ...per.map(([, n]) => n));
    if (per.length > 1) {
      const ch = el("div", "cb-chart"); ch.setAttribute("aria-label", "Records per day");
      for (const [day, n] of per) { const c = el("div", "cb-col"); c.title = `${day}: ${window.LGShare.count(n, "record")}`; const b = el("i"); b.style.height = `${Math.max(n ? 4 : 1, (n / max) * 100)}%`; c.append(b, el("small", null, day.slice(5))); ch.append(c); }
      days.append(el("h3", null, "Records per day"), ch);
    }
    if (s.code_split) days.append(el("p", "cb-hint", `${s.code_split}.`));      // who carries one more value (across_tally.exactly)
    // across reports: what the devices found carried in the name's other reports, each pattern with its own code
    const x = across;
    if (x.patterns?.length) {
      days.append(el("h3", null, x.own ? `Across reports: ${fmt(x.multi)} of these devices ${x.multi === 1 ? "was" : "were"} seen in two or more reports`
        : `Across reports: ${fmt(x.multi)} of these devices ${x.multi === 1 ? "was" : "were"} also seen in other reports`), window.lgDeviceNote());
      const ul = el("ul", "cb-x");
      for (const p of x.patterns) {
        const li = el("li"); const parts = el("div", "cb-x-parts");
        for (const part of p.parts) { const b = el("div", "cb-part"); b.append(el("span", "cb-rep", `${part.title || part.report} ${fmt(p.devices)}`), chips(part.items)); parts.append(b); }
        if (p.split) parts.append(el("p", "cb-hint", `${p.split}.`));
        const side = el("div", "cb-x-side"); side.append(el("b", null, fmt(p.devices)), el("span", null, p.devices === 1 ? "device" : "devices"));
        const a = el("a", "cb-x-code", p.code); a.href = `/combinations?code=${p.code}`; a.title = "Search exactly this cross-report pattern";
        side.append(a); li.append(parts, side); ul.append(li);
      }
      days.append(ul);
      const left = x.multi - x.patterns.reduce((n, p) => n + p.devices, 0);
      if (x.patterns_total > x.patterns.length) days.append(el("p", "cb-hint", `The ${x.patterns.length} most frequent of ${fmt(x.patterns_total)} patterns; ${window.LGTally.devs(left)} in the others. The devices CSV gives each device's pattern code.`));
    } else if (s.devices && entry?.kind === "r" && !x.elsewhere && !x.unread) days.append(el("p", "cb-hint", "Across reports: none of these devices was seen in another report of this name in this period."));
    if (s.devices && x.elsewhere) days.append(el("p", "cb-hint", "For a searched day that was not in memory for both platforms, the network communications reports looked at are those of the days that were in memory at the search."));
    if (s.not_searched) days.append(el("p", "cb-hint", s.not_searched));
    for (const line of s.days_said || []) days.append(el("p", "cb-hint", line));
    if (!s.devices) days.append(el("p", "cb-hint", `No device carried exactly this ${entry?.kind === "p" ? "pattern" : "combination"} in this period. Try the stored history over a longer range.`));
  }
  function afterShow(s) {
    // the report for one network provider (to attach to the advisory sent to that operator), or for all of them
    // autoDownload: the network ("": the whole search) whose expired download waits for this result; null: none waits
    const ns = $("cbNet"), asked = autoDownload, keep = asked ?? ns.value;
    autoDownload = null;
    ns.replaceChildren(new Option("All networks", ""));
    for (const n of s.networks_all || []) ns.append(new Option(`${n.label}${n.asn ? ` (AS${n.asn})` : ""} · ${fmt(n.devices)} device${n.devices === 1 ? "" : "s"}`, n.label));
    ns.value = [...ns.options].some((o) => o.value === keep) ? keep : "";
    const setHref = () => {
      $("cbDownload").dataset.href = `/api/combos/search/${encodeURIComponent(job)}/download${ns.value ? `?network=${encodeURIComponent(ns.value)}` : ""}`;
      $("cbDownload").textContent = ns.value ? `Download the report for ${ns.value} (PDF + CSV)` : "Download PDF + CSV (ZIP)";
    };
    ns.onchange = () => { $("cbDlNote").hidden = true; setHref(); }; setHref();
    $("cbDlNote").hidden = true;
    $("cbDownload").hidden = !s.devices && !s.records;
    if (asked !== null && asked === ns.value) { void downloadReport(true); return; }
    $("cbStep3Box").scrollIntoView({ behavior: "smooth", block: "start" });
    // the network is not in the new result: said, and no other file is downloaded in its place
    if (asked !== null) {
      window.LGConfirmList.tell({ title: "Nothing was downloaded", text: `The search was run again, and ${asked} has no device in the new result: there is no report for it.` });
    }
  }
  // ---------------- where: the country's regions coloured by devices; hover a region for its devices, cities, networks and
  // the addresses (this page is for analysts); beside it, each region with its cities
  const SVG = "http://www.w3.org/2000/svg";
  const sv = (t, a) => { const n = document.createElementNS(SVG, t); for (const [k, v] of Object.entries(a || {})) n.setAttribute(k, v); return n; };
  let shapesP = null, shapesFor = null;
  async function drawGeo(s) {
    const box = $("cbGeo"), svg = $("cbMap"), tip = $("cbTip"), tree = $("cbTree");
    const rows = (s.regions || []).filter((r) => r.value !== "Unknown region");
    box.hidden = !s.devices; if (!s.devices) return;
    const det = s.region_details || {};
    // the list beside the map
    tree.replaceChildren(el("h3", null, "Devices per region"));
    const mx = Math.max(1, ...(s.regions || []).map((r) => r.devices));
    for (const r of s.regions || []) {
      const g = el("div", "cb-tree-reg"); const head = el("div", "cb-tree-row"); const tr = el("span", "t"), f = el("i"); tr.append(f);
      f.style.width = `${(100 * r.devices) / mx}%`; head.append(el("b", "l", r.label), tr, el("b", "v", fmt(r.devices))); g.append(head);
      const rc = (det[r.value] || {}).cities || [];
      for (const [n, c] of rc.slice(0, 4)) { const li = el("div", "cb-tree-city"); li.append(el("span", null, n), el("small", null, `${fmt(c)} device${c === 1 ? "" : "s"}`)); g.append(li); }
      // the 4 biggest cities of the region; how many more (the server's count of the region's cities, else what it sent)
      const rcAll = Math.max(rc.length, Number(((det[r.value] || {}).totals || {}).cities) || 0);
      if (rcAll > 4) g.append(el("div", "cb-tree-city muted", `and ${fmt(rcAll - 4)} more ${rcAll - 4 === 1 ? "city" : "cities"}`));
      tree.append(g);
    }
    // the map (only the latest draw: one that waited for the shapes while a network was picked stops, or both would
    // add their regions, review 2026-11-13)
    const seq = ++drawSeq;
    svg.replaceChildren();
    const country = s.country;
    if (!country || !window.LGRegions) { box.classList.add("nomap"); return; }
    if (shapesFor !== country) { shapesFor = country; shapesP = fetch(`/static/data/adm1/${country}.json`).then((r) => {
      if (r.status === 404) return null;            // a country without a map: only the list, as always
      if (!r.ok) throw new Error(`Looking Glass answered ${r.status}`);
      return r.json();
    }); }
    // the map's place shows the loading line until its regions are in (2026-11-15: an empty map showed)
    box.querySelector(".cb-map-wait")?.remove();
    const wait = el("p", "lg-loading cb-map-wait", "Loading the map…"); svg.before(wait); svg.style.visibility = "hidden";
    let shapes = null, lostMap = "";
    try { shapes = await shapesP; } catch (e) {     // not kept: the next drawing asks for the map again
      if (shapesFor === country) shapesFor = null;
      lostMap = `Could not load the map: ${window.LGLoader.errorText(e)}`;
    }
    wait.remove(); svg.style.visibility = "";
    if (seq !== drawSeq) return;
    if (!shapes) {
      box.classList.add("nomap");
      if (!lostMap) return;
      const again = el("button", "lg-btn sm ghost", "Retry"); again.type = "button";
      again.addEventListener("click", async () => {
        again.disabled = true; await drawGeo(s);
        window.LGLoader.focusOn(tree.querySelector("button") || tree.querySelector("h3"), again);
      });
      const said = el("p", "cb-hint bad", lostMap); said.setAttribute("role", "status");
      said.append(" ", again); tree.prepend(said);
      return;
    }
    box.classList.remove("nomap");
    const resolve = window.LGRegions.index(shapes), byKey = new Map();
    for (const r of rows) { const k = resolve(r.value); if (k) byKey.set(k, r); }
    const max = Math.max(1, ...[...byKey.values()].map((r) => r.devices));
    const [x0, y0, x1, y1] = shapes.bbox, W = 520, H = 440;
    const kx = Math.cos((((y0 + y1) / 2) * Math.PI) / 180), sc = Math.min((W - 20) / ((x1 - x0) * kx), (H - 20) / (y1 - y0));
    const ox = (W - (x1 - x0) * kx * sc) / 2, oy = (H - (y1 - y0) * sc) / 2, P = (lo, la) => [ox + (lo - x0) * kx * sc, oy + (y1 - la) * sc];
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const wrap = svg.parentElement, labels = [];
    const showTip = (ev, reg, r) => {
      const d = r ? det[r.value] || {} : null;
      tip.replaceChildren(el("b", null, window.LGRegions.shortName(reg.name)));
      if (!r) tip.append(el("p", "muted", "No device with this combination here."));
      else {
        tip.append(el("p", "big", `${fmt(d.devices)} device${d.devices === 1 ? "" : "s"} · ${window.LGShare.count(d.records, "record")} · ${window.LGShare.pct(r.share || 0, 1)}`));
        // each list is the region's top few: "and N more" when the server says there are more (region_details totals)
        const list = (label, items, mono, all) => { if (!items?.length) return; tip.append(el("h5", null, label)); const ul = el("ul"); for (const [n, c] of items) { const li = el("li"); li.append(el(mono ? "code" : "span", null, n), el("b", null, fmt(c))); ul.append(li); }
          const more = (Number(all) || 0) - items.length; if (more > 0) ul.append(el("li", "muted", `and ${fmt(more)} more`)); tip.append(ul); };
        const dt = d.totals || {};
        list("Cities", d.cities, false, dt.cities); list("Networks", d.networks, false, dt.networks);
        list(`IP addresses${d.devices > (d.ips || []).length ? ` (the first ${d.ips.length} of ${fmt(d.devices)})` : ""}`, d.ips, true);
      }
      tip.hidden = false;
      const b = wrap.getBoundingClientRect(), tw = tip.offsetWidth, th = tip.offsetHeight;
      let x = ev.clientX - b.left + 16, y = ev.clientY - b.top + 12;
      if (x + tw > b.width) x = ev.clientX - b.left - tw - 16;
      if (y + th > b.height) y = Math.max(0, b.height - th);
      tip.style.left = `${Math.max(0, x)}px`; tip.style.top = `${y}px`;
    };
    svg.onmouseleave = () => { tip.hidden = true; };
    for (const [k, reg] of Object.entries(shapes.regions)) {
      let dd = "";
      for (const poly of reg.polys) for (const ring of poly) dd += ring.map(([a, b], i) => { const [x, y] = P(a, b); return `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`; }).join("") + "Z";
      const r = byKey.get(k), v = r ? r.devices : 0, t = v / max;
      const p = sv("path", { d: dd, class: `rg${r ? "" : " none"}` });
      if (r) p.style.fill = `rgba(${Math.round(91 + 148 * t)}, ${Math.round(141 - 70 * t)}, ${Math.round(239 - 162 * t)}, ${0.28 + 0.65 * t})`;
      p.addEventListener("mousemove", (ev) => showTip(ev, reg, r)); p.addEventListener("mouseleave", () => { tip.hidden = true; });
      p.setAttribute("aria-label", `${window.LGRegions.shortName(reg.name)}: ${r ? window.LGShare.count(v, "device") : "none"}`);
      svg.append(p);
      const bb = p.getBBox(), lab = reg.label ? P(reg.label[0], reg.label[1]) : [bb.x + bb.width / 2, bb.y + bb.height / 2];
      labels.push({ x: lab[0], y: lab[1], lines: [window.LGRegions.shortName(reg.name)], size: Object.keys(shapes.regions).length > 12 ? 9 : 10.5,
        prio: (r ? 1e9 + v : 0) + bb.width * bb.height, n: r ? v : null });
    }
    const placed = window.LGRegions.placeLabels ? window.LGRegions.placeLabels(labels, { x0: 0, x1: W, y0: 0, y1: H }) : labels;
    for (const it of placed) {
      const tx = sv("text", { x: it.x, y: it.y + it.size * 0.35, class: "rl", "text-anchor": "middle" }); tx.style.fontSize = `${it.size}px`; tx.textContent = it.lines[0]; svg.append(tx);
      if (it.n != null) { const c = sv("text", { x: it.x, y: it.y + it.size * 1.5, class: "rn", "text-anchor": "middle" }); c.style.fontSize = `${it.size - 0.5}px`; c.textContent = fmt(it.n); svg.append(c); }
    }
  }

  // ---------------- the key breakdowns: networks, cities, activity by hour, what the devices are, ports, the busiest devices
  function drawGrid(s) {
    const g = $("cbGrid"); g.replaceChildren();
    if (!s.devices) return;
    const card = (title, sub) => { const c = el("article", "cb-mini"); c.append(el("h3", null, title)); if (sub) c.append(el("p", "cb-hint", sub)); g.append(c); return c; };
    // every card is the top few of the search (combos.py): "Top 8 of 23 networks" when there are more (s.totals; for
    // networks and cities the tiles' own counts when the server does not say)
    const T = s.totals || {};
    const cutLine = (c, shown, all, noun) => { const t = window.LGShare.cut(shown, Math.max(shown, Number(all) || 0), noun); if (t) c.append(el("p", "cb-hint", `${t}.`)); };
    const bars = (c, items, val, lab, extra) => {
      const mx = Math.max(1, ...items.map(val));
      for (const it of items) {
        const r = el("div", "cb-bar-r"); const tr = el("span", "t"), f = el("i"); tr.append(f); f.style.width = `${(100 * val(it)) / mx}%`;
        const name = el("span", "n", lab(it)); name.title = lab(it); r.append(name, tr, el("b", null, fmt(val(it))));
        if (extra) r.title = extra(it); c.append(r);
      }
    };
    if (s.top_networks?.length) {
      const c = card("Networks", "devices per network · click one for its own report");
      bars(c, s.top_networks, (x) => x.devices, (x) => x.label, (x) => `AS${x.asn} · ${window.LGShare.count(x.devices, "device")}, ${window.LGShare.count(x.records, "record")} · click for this network's report`);
      // a network row chooses the report for that provider (the selector by the download button)
      [...c.querySelectorAll(".cb-bar-r")].forEach((row, i) => {
        const n = s.top_networks[i]; row.classList.add("pick"); row.tabIndex = 0; row.setAttribute("role", "button");
        const go = () => { $("cbNet").value = n.label; $("cbNet").dispatchEvent(new Event("change")); $("cbDownload").scrollIntoView({ behavior: "smooth", block: "center" }); $("cbDownload").classList.add("pulse"); setTimeout(() => $("cbDownload").classList.remove("pulse"), 1400); };
        row.addEventListener("click", go); row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
      });
      cutLine(c, s.top_networks.length, T.networks ?? (s.networks_all ? s.networks_all.length : s.networks), "networks");
    }
    if (s.top_cities?.length) {
      const c = card("Cities", "devices per city");
      bars(c, s.top_cities, (x) => x.devices, (x) => `${x.label}${x.region ? ` · ${x.region}` : ""}`);
      cutLine(c, s.top_cities.length, T.cities ?? s.cities, "cities");
    }
    if (s.hours?.some((n) => n)) {
      const c = card("Activity by hour (UTC)", s.peak_hour == null ? "" : `busiest at ${String(s.peak_hour).padStart(2, "0")}:00`);
      const ch = el("div", "cb-hours"), mx = Math.max(1, ...s.hours);
      s.hours.forEach((n, h) => { const col = el("div", `cb-hcol${h === s.peak_hour ? " peak" : ""}`); col.title = `${String(h).padStart(2, "0")}:00 · ${window.LGShare.count(n, "record")}`;
        const b = el("i"); b.style.height = `${Math.max(n ? 4 : 1, (100 * n) / mx)}%`; col.append(b); if (h % 6 === 0) col.append(el("small", null, String(h).padStart(2, "0"))); ch.append(col); });
      c.append(ch);
    }
    if (s.kinds?.length) { const c = card("What the devices are", "as the reports name them, per record"); bars(c, s.kinds, (x) => x.records, (x) => x.label); cutLine(c, s.kinds.length, T.kinds, "kinds"); }
    if (s.ports?.length) { const c = card("Ports", "port / protocol, per record"); bars(c, s.ports, (x) => x.records, (x) => x.label); cutLine(c, s.ports.length, T.ports, "ports"); }
    if (s.top_devices?.length) {
      const c = card("The busiest devices", `the ${s.top_devices.length} with the most records` + (csvHere() ? `; all ${fmt(s.devices)} are in the CSV` : "")); c.classList.add("wide");
      const t = el("table", "cb-table"); const hd = el("tr");
      // the report day (2026-11-17): the other days in memory say whether each device carried the same combination, or
      // what it carried instead; every device names its infections, issues and CVEs, so the analyst sees what it is
      const repDay = !!s.report_day;
      for (const h of ["IP address", "Network", "Region", "City", "Records", ...(repDay ? [] : ["Days"]), "Last seen", "Infections", "Issues", "CVEs", "Also seen in", ...(repDay ? ["Other days"] : [])]) hd.append(el("th", null, h));
      t.append(hd);
      const names = (xs, cls) => { const td = el("td", `cb-also ${cls || ""}`.trim()); if (!(xs || []).length) td.textContent = "–";
        (xs || []).forEach((x, i) => td.append(el("span", "cb-flag", x), ...(i < xs.length - 1 ? [document.createTextNode(", ")] : []))); return td; };
      for (const x of s.top_devices) {
        const tr = el("tr");
        for (const [v, cls] of [[x.ip, "mono"], [x.network], [x.region], [x.city], [fmt(x.records), "num"], ...(repDay ? [] : [[fmt(x.days), "num"]]), [x.last, "mono"]]) tr.append(el("td", cls || null, v));
        tr.append(names(x.infections), names(x.issues), names(x.cves, "mono"), el("td", "cb-also", x.also.join(", ") || "–"));
        if (repDay) {
          const td = el("td", "cb-also cb-other");
          if (!(x.earlier || []).length) td.textContent = "–";
          for (const n of x.earlier || []) td.append(window.lgWhole(el("div", n.same ? "cb-same" : "cb-changed", n.text)));
          tr.append(td);
        }
        t.append(tr);
      }
      const sc = el("div", "cb-table-wrap"); sc.append(t);
      // opened from a finding: the banner's place held with the loading line, so the table never moves down (2026-11-15)
      const hold = FINDING ? el("p", "cb-again-banner lg-loading", "Checking the latest report…") : null;
      if (hold) c.append(hold);
      c.append(sc);
      if (s.facts_day) c.append(el("p", "cb-hint", s.facts_day));
      againOf().then((x) => {
        hold?.remove();
        if (!x || x.state !== "ready" || x.again == null) return;
        const set = new Set(x.again_ips || []);
        let n = 0;
        for (const tr of t.querySelectorAll("tr")) {
          const ipCell = tr.firstElementChild;
          if (ipCell?.tagName === "TD" && set.has(ipCell.textContent)) { n += 1; tr.classList.add("cb-again"); ipCell.append(el("span", "cb-again-tag", "again")); }
        }
        const day = new Date(`${x.latest}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
        // the CSV is named only when it can be downloaded here (a closed finding's search has none: the maintainer, 2026-12-02)
        const b = el("p", `cb-again-banner ${x.again ? "hot" : "calm"}`, x.again
          ? `Finding #${FINDING}: ${fmt(x.again)} of its ${window.LGShare.count(x.devices, "device")} ${x.again === 1 ? "was" : "were"} reported again in the latest report (${day}) for the same combination${n ? `; ${fmt(n)} of them ${n === 1 ? "is" : "are"} in this list, marked "again"` : ""}.${csvHere() ? " The CSV has them all." : ""}`
          : `Finding #${FINDING}: none of its ${window.LGShare.count(x.devices, "device")} was reported again in the latest report (${day}).`);
        c.insertBefore(b, sc);
      });
    }
  }

  // the download goes through the platform's one helper (LGLoader.download): the file keeps its name, an expired search
  // is run again, and a search waiting for management's decision says so instead of a broken file
  $("cbDownload").addEventListener("click", () => downloadReport(false));
  async function downloadReport(again) {
    const a = $("cbDownload"), net = $("cbNet").value;
    if (a.dataset.busy || !a.dataset.href) return;      // a double click: one download (and at most one re-run)
    a.dataset.busy = "1";
    try {
      const res = await window.LGLoader.download(a.dataset.href, { button: a, busy: "Preparing the download…", name: "looking-glass_combination.zip" });
      if (res.ok) { const n = $("cbDlNote"); n.textContent = res.headers?.get("X-Report-Note") || ""; n.hidden = !n.textContent; return; }
      if (!res.message) return;
      if (res.status === 404 && entry && !again) {
        // the search has expired (kept an hour): run it again with the same settings, once, then download
        a.textContent = "Running the search again…";
        autoDownload = net; search(); return;
      }
      if (res.status === 409) {               // across-report data: management decides first (combo_review.py)
        const d = res.data || {};
        const box = document.querySelector(".ce-review");
        if (box) { box.scrollIntoView({ behavior: "smooth", block: "start" }); box.classList.add("pulse"); setTimeout(() => box.classList.remove("pulse"), 1600); }
        const st = box?.querySelector(".ce-state"); if (st && d.error) { st.className = "ce-state todo"; st.textContent = d.error; }
        else await window.LGConfirmList.tell({ title: "Not downloaded yet", text: d.error || "Management decides first." });
        return;
      }
      await window.LGConfirmList.tell({ title: "Nothing was downloaded", text: res.message });
    } finally { delete a.dataset.busy; }
  }
  // ---------------- the analysts' codes: a searchable drop-down list to revisit one and report on it again
  let acodes = [];
  async function loadAcodes() {
    try {
      const r = await fetch("/api/analyst-codes", { cache: "no-store" });
      if (!r.ok) return;
      acodes = (await r.json()).codes || [];
      $("cbAc").hidden = !acodes.length;
    } catch { /* the list is a convenience */ }
    finally { window.LGLoader?.ready(); }
  }
  function acList(show) {
    const ul = $("cbAcList"), q = $("cbAcQ").value.trim().toLowerCase();
    ul.replaceChildren();
    const found = acodes.filter((x) => !q || [x.code, x.day, x.label, x.platform, ...(x.names || []), x.finding?.title, x.finding?.number, x.finding?.by].join(" ").toLowerCase().includes(q));
    const hits = found.slice(0, 40);
    for (const x of hits) {
      const li = el("li", "cb-ac-item"); li.setAttribute("role", "option"); li.tabIndex = -1;
      const top = el("div", "cb-ac-top");
      top.append(el("code", null, x.code), el("b", null, x.finding ? `${x.finding.number} ${x.finding.title}` : "No finding"),
        el("span", `cb-ac-st s-${x.finding?.status || "none"}`, x.finding?.status || ""));
      li.append(top, el("div", "cb-ac-sel", x.label),
        el("div", "cb-ac-meta", `${x.day} · ${x.platform === "services" ? "services" : "network communications"} · ${window.LGShare.count(x.records, "record")} on ${fmt(x.hosts)} host${x.hosts === 1 ? "" : "s"}`
          + (x.names?.length ? ` · ${x.names.join(", ")}` : "") + (x.finding?.by ? ` · by ${x.finding.by}` : "")));
      const pick = () => { $("cbAcQ").value = ""; ul.hidden = true; $("cbAcQ").setAttribute("aria-expanded", "false"); lookUp(x.code); };
      li.addEventListener("mousedown", (e) => { e.preventDefault(); pick(); });
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") pick(); });
      ul.append(li);
    }
    if (!hits.length) ul.append(el("li", "cb-ac-none", "No analyst code matches."));
    // the first 40 are listed: when more match, the list says so (cut lists are never silent)
    else if (found.length > hits.length) ul.append(el("li", "cb-ac-none", `The first ${fmt(hits.length)} of ${fmt(found.length)}: type to narrow the list.`));
    ul.hidden = !show; $("cbAcQ").setAttribute("aria-expanded", String(!!show));
  }
  $("cbAcQ").addEventListener("focus", () => acList(true));
  $("cbAcQ").addEventListener("input", () => acList(true));
  $("cbAcQ").addEventListener("blur", () => setTimeout(() => { $("cbAcList").hidden = true; $("cbAcQ").setAttribute("aria-expanded", "false"); }, 120));
  $("cbAcQ").addEventListener("keydown", (e) => {
    const items = [...$("cbAcList").querySelectorAll(".cb-ac-item")];
    if (e.key === "ArrowDown" && items.length) { e.preventDefault(); items[0].focus(); }
    if (e.key === "Escape" && !$("cbAcList").hidden) { e.preventDefault(); $("cbAcList").hidden = true; }
  });
  $("cbAcList").addEventListener("keydown", (e) => {
    const items = [...$("cbAcList").querySelectorAll(".cb-ac-item")], i = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown" && i < items.length - 1) { e.preventDefault(); items[i + 1].focus(); }
    if (e.key === "ArrowUp") { e.preventDefault(); (i > 0 ? items[i - 1] : $("cbAcQ")).focus(); }
  });
  (window.LGLoader?.wait || ((p) => p))(loadAcodes(), "Opening the combination search");   // the picker is in before the page shows
  // lgsearch: an LG-AB code is 16 characters (LG-AB- and 10 hex). Page scripts are served at once and the template only
  // after the restart, whose box allowed 13: widened here too (guarded: a missing box never stops the page)
  { const ci = $("cbCode"); if (ci && ci.maxLength > 0 && ci.maxLength < 16) ci.maxLength = 16; }
  $("cbCodeForm").addEventListener("submit", (e) => { e.preventDefault(); lookUp($("cbCode").value); });
  $("cbSearch").addEventListener("click", () => { autoDownload = null; search(); });   // a search the analyst starts never downloads on its own
  $("cbStop").addEventListener("click", async () => {
    const b = $("cbStop");
    if (!job || b.disabled) return;
    b.disabled = true;                            // one stop request; the search's own poll then ends it
    try { await fetch(`/api/combos/search/${encodeURIComponent(job)}/stop`, { method: "POST", headers: { "X-CSRF-Token": csrf() } }); }
    catch { $("cbLog").append(el("li", "bad", "The stop request did not reach the server. Try again.")); }
    finally { b.disabled = false; }
  });
  const q = new URLSearchParams(location.search).get("code");
  // opened from a finding (2026-11-14): its own day, so an old finding's records are what is searched
  const qDay = new URLSearchParams(location.search).get("day") || "";
  if (/^\d{4}-\d{2}-\d{2}$/.test(qDay) && qDay <= $("cbTo").max) { $("cbFrom").value = qDay; $("cbTo").value = qDay; span(); }
  if (q) lookUp(q);
  if (WITHIN && $("cbStep2Box")) {                    // say it on the page: only the selection's devices are searched
    const n = el("p", "cb-within"); n.append(el("b", null, `Within the analyst's selection ${WITHIN}`),
      document.createTextNode(": only its devices, on its own days, are searched. The report and the advisory carry exactly these."));
    $("cbStep2Box").prepend(n);
  }
})();
