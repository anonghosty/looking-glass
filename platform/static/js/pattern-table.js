/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · lgolink3d: an organisational pattern in the analysis window, for analysts (the user, 2026-12-09:
   "it should be a table like this ... a card in another place where its sections will be some buttons like how explain
   the names is but a different location on that window it can look like filter buttons so tables and values just like
   the other so simple"). The same window as the map's analysis (app.js renderInsight / renderDrill: the header, the
   figures, the host table "Hosts seen in more than one report" with its buttons), on the pattern's hosts from ONE
   request (GET /api/intel/patterns/<code>/table, or /api/intel/pattern-pairs/table?key= for a Looking Glass asks pair;
   hostpat_table.py). The sections are a row of filter buttons in their own place, between the figures and the table:
   the whole pattern, each infection / issue / CVE, Across reports and each organisation.
   A click switches the table and the figures at once, on the rows already loaded (no request). Download CSV, Download
   report (PDF + CSV), Explain the names (static/js/mp-cards.js, the map's cards) and Make analyst code all take the
   section shown; the server selects the same hosts (hostpat_table.select). No Intel gathered window, no tick boxes,
   no Move to notes. Text from the server is always set as text; no inline style (CSP). */
(() => {
  "use strict";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, w) => `${fmt(n)} ${n === 1 ? w : /(s|x|ch|sh)$/.test(w) ? `${w}es` : /[^aeiou]y$/.test(w) ? `${w.slice(0, -1)}ies` : `${w}s`}`;
  // the pattern card's kind colours (org-patterns.js KIND_PILL): Infections bad, Issues info, CVEs warn
  const PILL = { Infections: "bad", Issues: "info", CVEs: "warn" };
  const ICON_X = "M6.4 5 12 10.6 17.6 5 19 6.4 13.4 12l5.6 5.6-1.4 1.4-5.6-5.6L6.4 19 5 17.6l5.6-5.6L5 6.4z";
  const SOURCES_INTRO = "Each name is looked up once: the researchers' definitions, Malpedia, MISP Galaxy and MITRE ATT&CK. Only the names are looked up.";

  // the window: the map's analysis dialog markup (templates/index.html :270-287), built once
  const scrim = el("div", "modal-scrim"); scrim.hidden = true;
  const win = el("section", "modal insight pt-win"); win.hidden = true; win.id = "ptWin";
  win.setAttribute("role", "dialog"); win.setAttribute("aria-modal", "true"); win.setAttribute("aria-labelledby", "ptTitle");
  const head = el("header", "m-head"), ttl = el("div", "m-title");
  const kicker = el("div", "m-kicker"), h2 = el("h2"), badges = el("div", "m-badges"), range = el("span", "muted");
  h2.id = "ptTitle"; badges.append(range); ttl.append(kicker, h2, badges);
  const acts = el("div", "i-actions"), acSlot = el("span", "pt-acode");
  const xb = el("button", "icon-btn"); xb.type = "button"; xb.setAttribute("aria-label", "Close the pattern's analysis");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "18"); svg.setAttribute("height", "18");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path"); path.setAttribute("fill", "currentColor"); path.setAttribute("d", ICON_X); svg.append(path); xb.append(svg);
  acts.append(acSlot, xb); head.append(ttl, acts);
  const body = el("div", "i-body");
  win.append(head, body);
  document.body.append(scrim, win);
  // mounted: drawn inside the map's All events window, in its drill panel below the tiles (the user: "This is the
  // analyst window ... It's a uniform thing"); host is that panel, hostClose closes it, back goes to the list
  let host = null, hostClose = null, hostBack = null;
  const target = () => host || body;
  const close = () => {
    if (host) { hostClose?.(); return; }
    win.hidden = true; scrim.hidden = true; document.documentElement.classList.remove("pt-open");
  };
  xb.addEventListener("click", close); scrim.addEventListener("click", close);
  win.addEventListener("keydown", (e) => { if (e.key === "Escape" && !e.defaultPrevented) close(); });

  let D = null, sec = { kind: "all" }, gen = 0, mp = null;

  // ---------------------------------------------------------------- one section's rows and figures (no request)
  // the same rule as hostpat_table.section_rows (the server's, for the downloads and the analyst code)
  function sectionRows() {
    const rows = D.rows || [];
    if (sec.kind === "item") return rows.filter((r) => r.per[sec.key]).map((r) => {
      const x = r.per[sec.key];   // the item's own events, first / last seen and reports on that host
      return { ...r, events: x.events, first: x.first, last: x.last, reports: x.reports };
    }).sort((a, b) => b.score - a.score || b.events - a.events || (a.ip < b.ip ? -1 : 1));
    if (sec.kind === "across") return rows.filter((r) => r.reports.length > 1 && (!sec.combo || r.combo_key === sec.combo));
    if (sec.kind === "org") return rows.filter((r) => r.asn === sec.asn);
    return rows;
  }
  // the section as the server writes it (hostpat_table.SECTION_RX); one combination of Across reports: across:<key>
  const sectionKey = () => sec.kind === "item" ? `item:${sec.key}` : sec.kind === "org" ? `org:${sec.asn}`
    : sec.kind === "across" && sec.combo ? `across:${sec.combo}` : sec.kind;
  function sectionTitle() {
    if (sec.kind === "item") return `Hosts with ${sec.label}`;
    if (sec.kind === "across") return sec.combo ? "Hosts with this combination across reports" : "Hosts seen in more than one report";
    if (sec.kind === "org") return `Hosts in ${sec.label}`;
    return "The pattern's hosts";
  }
  const sectionName = () => sec.kind === "item" ? `section ${sec.label}` : sec.kind === "across"
    ? (sec.combo ? `section Across reports, the combination ${sec.label}` : "section Across reports")
    : sec.kind === "org" ? `section ${sec.label}` : "the whole pattern";
  // a combination in words: "Report: item + item | Report: its own activity only" (hostpat_table.combo_text)
  const itemLabel = (k) => (D.items.find((x) => x.key === k) || {}).label || k;
  const comboText = (parts) => parts.map(([r, its]) => `${r}: ${its.length ? its.map(itemLabel).join(" + ") : "its own activity only"}`).join(" | ");

  // Across reports: one row per combination above the host table (which report carries which of the pattern's items,
  // its devices, the LG-X codes of its hosts); a click shows only that combination's hosts, a second click all of them
  function combosBox() {
    const box = el("section", "m-sec pt-combos");
    const hd = el("div", "drill-head"); hd.append(el("h3", null, "Combinations across reports"));
    if (sec.combo) {
      const all = el("button", "pill-btn", "Show every combination"); all.type = "button";
      all.addEventListener("click", () => pick({ kind: "across" }));
      const a = el("div", "drill-actions"); a.append(all); hd.append(a);
    }
    box.append(hd, el("p", "drill-intro", "Each row is one combination: report by report, the pattern's items the hosts carried there. "
      + "Click a row to show only its hosts; Make analyst code then holds exactly those hosts. The LG-X codes are the cross-report "
      + "codes of the hosts' infections, for the Combinations page."));
    const wrap = el("div", "table-wrap"), tbl = el("table", "hosts pt-combo-table"), th = el("thead"), hr = el("tr");
    for (const l of ["Combination (report: what the hosts carried there)", "Devices", "LG-X codes"]) hr.append(el("th", null, l));
    th.append(hr); tbl.append(th);
    const tb = el("tbody");
    for (const c of D.combos || []) {
      const tr = el("tr", `click${sec.combo === c.key ? " on" : ""}`); tr.tabIndex = 0; tr.setAttribute("role", "button");
      tr.setAttribute("aria-pressed", String(sec.combo === c.key));
      const go = () => pick(sec.combo === c.key ? { kind: "across" } : { kind: "across", combo: c.key, label: comboText(c.parts) });
      tr.addEventListener("click", go);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
      tr.append(el("td", null, comboText(c.parts)), el("td", "mono nw", fmt(c.devices)),
        el("td", "mono", c.xcodes.length ? c.xcodes.join(", ") : "None (services reports only)"));
      tb.append(tr);
    }
    tbl.append(tb); wrap.append(tbl); box.append(wrap);
    return box;
  }
  function intro(rows) {
    const mixed = rows.filter((r) => r.kinds.length > 1).length;
    const set = D.items.map((x) => x.label).join(" + ");
    if (sec.kind === "item") return `${plural(rows.length, "host")} of the pattern, with the events, reports and times of ${sec.label} only. Every host here carries the whole set: ${set}.`;
    if (sec.kind === "across" && sec.combo) return `${plural(rows.length, "host")} of the pattern carry exactly this combination on ${D.day}: ${sec.label}.`;
    if (sec.kind === "across") return `${plural(rows.length, "host")} of the pattern appear in several Shadowserver reports on ${D.day}. ${fmt(mixed)} of them show more than one kind of activity and should be followed up first.`;
    if (sec.kind === "org") return `${plural(rows.length, "host")} in ${sec.label} carry exactly ${set} on ${D.day}.`;
    const n = D.kind === "pair" ? `carry ${set}` : `carry exactly ${set}`;
    return `${plural(rows.length, "host")} ${n} on ${D.day}${D.orgs.length > 1 ? `, in ${plural(D.orgs.length, "organisation")}` : ""}. ${fmt(rows.filter((r) => r.score >= 2).length)} of them have stronger signs of compromise and are listed first.`;
  }

  function kpis(rows) {
    const box = el("div", "i-kpis");
    const tile = (v, k, go) => {
      const b = el("div", "i-kpi"); b.append(el("div", "v", v), el("div", "k", k));
      if (go) {
        b.classList.add("click"); b.tabIndex = 0; b.setAttribute("role", "button"); b.append(el("div", "go", "Show ›"));
        b.addEventListener("click", go); b.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
      }
      box.append(b);
    };
    const reps = new Set(rows.flatMap((r) => r.reports)), nets = new Set(rows.map((r) => r.asn));
    tile(fmt(rows.length), "Hosts");
    tile(fmt(rows.reduce((t, r) => t + r.events, 0)), "Events");
    tile(fmt(reps.size), "Reports");
    tile(fmt(nets.size), D.kind === "LG-XO" ? "Organisations" : "Networks");
    const across = rows.filter((r) => r.reports.length > 1).length;
    tile(fmt(across), "Cross-report hosts", sec.kind !== "across" && across ? () => pick({ kind: "across" }) : null);
    tile(fmt(rows.filter((r) => r.kinds.length > 1).length), "Hosts with several kinds of activity");
    return box;
  }

  // ---------------------------------------------------------------- the section buttons: their own row, filter look
  function sectionBar() {
    const bar = el("section", "m-sec pt-secbar"); bar.setAttribute("aria-label", "Sections of the pattern");
    const hd = el("div", "pt-sechead"); hd.append(el("h3", null, "Sections"), el("span", "muted", "Click one: the figures and the table show that part of the pattern"));
    bar.append(hd);
    const row = el("div", "pt-secrow");
    const btn = (label, s, cls, n) => {
      const b = el("button", `pt-sec ${cls || ""}`.trim()); b.type = "button";
      b.append(el("span", null, label)); if (n != null) b.append(el("b", null, fmt(n)));
      const on = s.kind === sec.kind && (s.key || s.asn || "") === (sec.key || sec.asn || "");
      b.setAttribute("aria-pressed", String(on));
      // intellink (the user: "grey them out"): a section with no host is shown with its 0 but greyed: disabled (no
      // click, no Tab, no Enter), aria-disabled for screen readers
      if (n === 0) {
        b.disabled = true; b.setAttribute("aria-disabled", "true"); b.tabIndex = -1; b.classList.add("pt-sec-none");
        b.title = "No host of the pattern in this section";
        return b;
      }
      b.addEventListener("click", () => pick(s));
      return b;
    };
    const grp = (label) => { const g = el("div", "pt-secgrp"); g.append(el("span", "pt-seck", label)); row.append(g); return g; };
    grp("Pattern").append(btn("The whole pattern", { kind: "all" }, "", D.rows.length),
      btn("Across reports", { kind: "across" }, "", D.rows.filter((r) => r.reports.length > 1).length));
    for (const G of ["Infections", "Issues", "CVEs"]) {
      const xs = D.items.filter((x) => x.group === G); if (!xs.length) continue;
      const g = grp(G);
      for (const x of xs) g.append(btn(x.label, { kind: "item", key: x.key, label: x.label }, `dz-pill ${PILL[G]}`, D.rows.filter((r) => r.per[x.key]).length));
    }
    // S9: every matched organisation listed and counted; the group is always there (the user-confirmed filter row:
    // "Pattern: whole / Across reports; Infections / Issues / CVEs; Organisations"), even with one organisation
    const og = grp("Organisations");
    for (const o of D.orgs) og.append(btn(o.name, { kind: "org", asn: o.asn, label: o.name }, "", D.rows.filter((r) => r.asn === o.asn).length));
    bar.append(row);
    return bar;
  }

  // ---------------------------------------------------------------- the table: renderDrill's (app.js)
  const route = (extra) => {
    const q = new URLSearchParams();
    if (D.kind === "pair") q.set("key", D.pair);
    if (D.org) q.set("org", D.org);
    q.set("section", sectionKey());
    for (const [k, v] of Object.entries(extra || {})) q.set(k, v);
    return D.kind === "pair" ? `/api/intel/pattern-pairs/table?${q}` : `/api/intel/patterns/${encodeURIComponent(D.code)}/table?${q}`;
  };
  const reportUrl = () => route().replace("/table?", "/table/report?");
  const namesOf = (rows) => [...new Set(rows.flatMap((r) => r.infections || []).filter(Boolean))];

  function table(rows) {
    const box = el("section", "m-sec i-drill");
    const hd = el("div", "drill-head"); hd.append(el("h3", null, sectionTitle()));
    const a = el("div", "drill-actions");
    if (rows.length && document.body.dataset.export !== "0") {
      const csv = el("button", "pill-btn", "Download CSV"); csv.type = "button"; csv.title = "Save this section's hosts as a spreadsheet file (CSV); the download is logged";
      csv.addEventListener("click", () => download(csv));
      const pdf = el("button", "pill-btn pdf-btn", "Download report (PDF + CSV)"); pdf.type = "button";
      pdf.title = "A ZIP file with a PDF report of this section (key figures, priorities, the infections / categories explained) and its complete list as a CSV file; the download is logged";
      pdf.addEventListener("click", () => window.LGPdf ? window.LGPdf.download(pdf, reportUrl()) : null);
      a.append(csv, pdf);
    }
    if (rows.length && window.LGLookup && window.LGMp && namesOf(rows).length) {
      const names = namesOf(rows), done = mp && names.every((n) => mp[n]);
      const m = el("button", "pill-btn mp-btn", done ? "Explained ✓" : "Explain the names"); m.type = "button";
      m.title = "Look up every infection / category in this list (each name once) in the definitions and the sources, and add what it is and its source to the table";
      m.disabled = !!done;
      m.addEventListener("click", async () => {
        m.disabled = true; m.textContent = "Looking up…";
        try {
          const res = await window.LGLookup.run({ kind: "malpedia", title: "Explaining the names", values: names,
            intro: `${plural(names.length, "infection")} / categories in this list. ${SOURCES_INTRO}` });
          mp = { ...(mp || {}), ...res };
          if (D) draw();
        } catch (err) {
          m.disabled = false;
          m.textContent = err.stopped ? "Explain the names" : `Look-up failed: ${window.LGLoader.errorText(err)} (retry)`;
        }
      });
      a.append(m);
    }
    const x = el("button", "pill-btn", "Close"); x.type = "button"; x.addEventListener("click", close);
    if (host) a.append(acSlot);                    // mounted: Make analyst code beside the list's own buttons
    a.append(x); hd.append(a); box.append(hd);
    box.append(el("p", "drill-intro", intro(rows)));
    const known = mp ? Object.fromEntries(namesOf(rows).filter((n) => mp[n]).map((n) => [n, mp[n]])) : null;
    if (known && Object.keys(known).length) {     // the answer for every name in the list, as the map's window
      const det = el("details", "mp-batch"); det.append(el("summary", null, `${window.LGMp.mpSummary(known)}. Show each name and its sources`));
      window.LGMp.renderMpList(det, known); box.append(det);
    }
    if (!rows.length) { box.append(el("p", "drill-empty", "No host of the pattern in this section.")); return box; }
    const cols = known && Object.keys(known).length ? [...D.columns, ["_malpedia", "What it is"], ["_source", "Source"]] : D.columns;
    const wrap = el("div", "table-wrap drill-wrap"), tbl = el("table", "hosts drill-table"), th = el("thead"), hr = el("tr");
    for (const [, l] of cols) hr.append(el("th", null, l));
    th.append(hr); tbl.append(th);
    const tb = el("tbody");
    for (const r of rows) {
      const tr = el("tr");
      for (const [k] of cols) {
        const v = r[k];
        if (k === "_malpedia" || k === "_source") {
          const td = el("td", k === "_malpedia" ? "mp-cell" : "mp-src-cell");
          for (const n of r.infections || []) {
            const m = known[n]; if (!m) continue;
            if (k === "_source") { td.append(el("div", null, `${n}: ${window.LGMp.mpSources(m)}`)); continue; }
            const det = el("details", `mp-mini ${m.nosource || m.pending ? "no" : "ok"}`);
            const sum = el("summary"); sum.append(el("b", "mono", n), document.createTextNode(` → ${window.LGMp.mpShort(m)}`));
            det.append(sum, window.LGMp.mpCard(m, n)); td.append(det);
          }
          tr.append(td); continue;
        }
        if (k === "followup") {
          const td = el("td", "fu");
          if (!v.length) td.append(el("span", "muted", "Monitor"));
          for (const reason of v) td.append(el("span", `fu-chip${/kinds|reports/i.test(reason) ? " hi" : ""}`, reason));
          tr.append(td); continue;
        }
        const txt = Array.isArray(v) ? v.join(", ") : typeof v === "number" ? fmt(v) : (v ?? "");
        tr.append(el("td", ["ip", "first", "last"].includes(k) || typeof v === "number" ? "mono nw" : null, String(txt)));
      }
      tb.append(tr);
    }
    tbl.append(tb); wrap.append(tbl); box.append(wrap);
    box.append(el("p", "drill-more", `${plural(rows.length, "host")}.${D.cut ? ` The ${fmt(D.cut)} quietest hosts are left out; the download holds the same rows.` : ""}`));
    return box;
  }

  // the map's cell rule (app.js downloadDrill, tests/check_csv_list_separators.py): no formula in any cell or list part
  const q = (s) => { s = String(s); if (/^ *[=+\-@\t\r\n＝＋－＠]/.test(s) && !/^ *([+-]?\d+([.,]\d+)*%?|-+)$/.test(s)) s = "'" + s; s = s.replace(/([,;\t])( *)([=+\-@\r\n＝＋－＠][^,;\t]*)/g, (m, c, sp, p) => (/^([+-]?\d+([.,]\d+)*%?|-+)$/.test(p) ? m : `${c}${sp}'${p}`)); return `"${s.replace(/"/g, '""')}"`; };

  async function download(btn) {
    // the section's rows from the route with download=1 (logged as an export, data_access.DOWNLOADS), as a CSV file
    const L = window.LGLoader;
    const r = L?.fetchForFile ? await L.fetchForFile(route({ download: "1" })) : { ok: false, message: "The download did not finish." };
    if (!r.ok) { btn.title = r.message || "The download did not finish."; return; }
    const j = r.data;
    if (!j || !Array.isArray(j.rows)) return;
    const M = window.LGMp, known = (n) => mp && mp[n];
    const lines = [[...j.columns.map(([, l]) => q(l)), ...(mp && M ? [q("What it is"), q("Source")] : [])].join(",")].concat(j.rows.map((row) => {
      const cells = j.columns.map(([k]) => q(Array.isArray(row[k]) ? row[k].join("; ") : row[k] ?? ""));
      if (mp && M) {
        const ns = (row.infections || []).filter(known);
        cells.push(q(ns.map((n) => `${n} = ${M.mpShort(mp[n])}`).join("; ")), q(ns.map((n) => `${n}: ${M.mpSources(mp[n])}`).join("; ")));
      }
      return cells.join(",");
    }));
    L.saveBlob(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }), `looking-glass_${D.day}_${D.code || "pair"}_${sectionKey().replace(/[^\w.-]+/g, "-")}.csv`);
  }

  // mounted: the pattern's name and a way back to the list, in place of the window's own header
  function headLine() {
    const box = el("div", "pt-mhead");
    if (hostBack) {
      const b = el("button", "pill-btn pt-back", `‹ ${LIST_TITLE[D.kind === "LG-XO" ? "cross" : D.kind === "A" ? "shared" : "patterns"]}`); b.type = "button";
      b.addEventListener("click", () => hostBack());
      box.append(b);
    }
    const t = el("div", "pt-mtitle"); t.append(el("span", "m-kicker", kicker.textContent), el("b", "mono", h2.textContent), el("span", "muted", range.textContent));
    box.append(t);
    return box;
  }
  // the hosts per organisation of the section shown, as the map's breakdown bars (app.js .brk); a bar picks that
  // organisation's section when the pattern has several
  function orgGraph() {
    const rows = sectionRows(), by = new Map();
    for (const r of rows) by.set(r.asn, (by.get(r.asn) || 0) + 1);
    const sec2 = el("section", "m-sec pt-orggraph"); sec2.append(el("h3", null, "Hosts per organisation"));
    const ul = el("ul", "brk"), total = rows.length || 1;
    for (const o of D.orgs.filter((x) => by.get(x.asn)).sort((a, b) => by.get(b.asn) - by.get(a.asn))) {
      const n = by.get(o.asn), li = el("li"), bl = el("span", "bl"), bs = el("span", "bs"), bi = el("i");
      bl.append(el("span", null, o.name)); bi.style.width = `${Math.max(2, (n / total) * 100)}%`; bs.append(bi);
      li.append(bl, bs, el("span", "bv", fmt(n)));
      { li.classList.add("click"); li.title = `Show the hosts in ${o.name}`; li.addEventListener("click", () => pick({ kind: "org", asn: o.asn, label: o.name })); }
      ul.append(li);
    }
    sec2.append(ul);
    return sec2;
  }
  function draw() {
    const rows = sectionRows();
    const parts = [sectionBar(), ...(sec.kind === "across" && (D.combos || []).length ? [combosBox()] : []), table(rows)];
    // mounted: the window's own tiles are above (All events); no second row of figures
    if (host) host.replaceChildren(headLine(), orgGraph(), ...parts);
    else body.replaceChildren(kpis(rows), ...parts);
    acode(rows.length);
  }
  function pick(s) { sec = s; draw(); }

  function acode(total) {
    // Make analyst code beside Close, as in the map's analysis window (acode-make.js): pattern-acode.js puts its button
    // in this slot; the code holds exactly the section shown (the server selects it: hostpat_table.select)
    acSlot.replaceChildren();
    const card = document.getElementById("cardPat") || (host ? document.body : null);   // pattern-acode.js listens there
    if (!card || !D.acode) return;
    card.dispatchEvent(new CustomEvent("lg:pattern-hosts", { detail: { slot: acSlot, code: D.acode.code || "", pair: D.acode.pair || "",
      asn: D.acode.org || "", day: D.acode.day, total, max: D.acode.max,
      section: () => ({ key: sectionKey(), label: sectionName(), total: sectionRows().length }) } }));
    const b = acSlot.querySelector("button"); if (b) b.className = "pill-btn ac-btn";
  }

  // open(code, {org, section, subtitle}) or open("", {pair: key})
  async function open(code, o = {}) {
    const me = ++gen;
    D = null; mp = null; sec = { kind: "all" };
    host = o.into || null; hostClose = o.onClose || null; hostBack = o.back || null;
    const m0 = host ? host.dataset.metric : "";
    kicker.textContent = o.pair ? "Looking Glass asks · issues seen together · analysis" : /^LG-XO-/.test(code) ? "Cross-organisation pattern · analysis"
      : /^(?:LG-AB|A)-/.test(code) ? "Abnormal issue count · analysis" : "Organisational pattern · analysis";
    h2.textContent = o.pair ? (o.title || "A pair from Looking Glass asks") : code; range.textContent = o.subtitle || "";
    acSlot.replaceChildren();
    target().replaceChildren(el("div", "i-loading", "Analysing the pattern's hosts…"));
    if (!host) { win.hidden = false; scrim.hidden = false; document.documentElement.classList.add("pt-open"); xb.focus(); }
    let j;
    try {
      const url = o.pair ? `/api/intel/pattern-pairs/table?key=${encodeURIComponent(o.pair)}`
        : `/api/intel/patterns/${encodeURIComponent(code)}/table${o.org ? `?org=${encodeURIComponent(o.org)}` : ""}`;
      const r = await fetch(url, { cache: "no-store", credentials: "same-origin" });
      j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `The server answered ${r.status}.`);
    } catch (e) { if (me === gen) target().replaceChildren(el("div", "i-loading", `Could not load the pattern: ${window.LGLoader.errorText(e)}`)); return; }
    if (me !== gen || (host && host.dataset.metric !== m0)) return;      // mounted: another figure owns the panel now
    D = { ...j, code: j.code || code, org: o.org || "" };
    if (o.section && o.section.kind) sec = o.section;
    const set = D.items.map((x) => x.label).join(" + ");
    if (o.pair && !o.title) h2.textContent = set;     // a pair: its two issues are its name
    range.textContent = D.kind === "LG-XO"
      ? `Exactly ${set}, matched in ${plural(D.orgs.length, "organisation")} · report day ${D.day}`
      : D.kind === "pair" ? `${set} · report day ${D.day}`
        : `Exactly ${set}${D.orgs.length === 1 ? ` in ${D.orgs[0].name}` : ""} · report day ${D.day}`;
    draw();
  }
  // ---------------------------------------------------------------- the list behind a pattern tile (All events)
  // The tiles Organisational patterns, Abnormal issue counts and Cross-organisation patterns of the map's All events
  // window open this list in the window's drill panel, the same look as "Hosts seen in more than one report"; a row
  // opens its pattern there (sections, combinations, hosts). The rows: GET /api/intel/pattern-lists/<tab>
  // (hostpat_table.py), the same latest day as GET /api/intel/patterns/counts, so the tile's figure is the row count.
  const LIST_TITLE = { patterns: "Organisational patterns", shared: "Abnormal issue counts", cross: "Cross-organisation patterns" };

  async function listDownload(btn, tab, day, sq) {
    // the list from its route with download=1 (logged as an export, data_access.DOWNLOADS), as a CSV file; with the
    // names explained, "What it is" and "Source" as the pattern's CSV
    const L = window.LGLoader;
    const r = L?.fetchForFile ? await L.fetchForFile(`/api/intel/pattern-lists/${encodeURIComponent(tab)}?download=1${sq ? `&${sq}` : ""}`) : { ok: false, message: "The download did not finish." };
    if (!r.ok) { btn.title = r.message || "The download did not finish."; return; }
    const j = r.data;
    if (!j || !Array.isArray(j.rows) || !Array.isArray(j.columns)) return;
    const M = window.LGMp, known = (n) => mp && mp[n];
    const lines = [[...j.columns.map(([, l]) => q(l)), ...(mp && M ? [q("What it is"), q("Source")] : [])].join(",")].concat(j.rows.map((row) => {
      const cells = j.columns.map(([k]) => q(Array.isArray(row[k]) ? row[k].join("; ") : row[k] ?? ""));
      if (mp && M) {
        const ns = (row.infections || []).filter(known);
        cells.push(q(ns.map((n) => `${n} = ${M.mpShort(mp[n])}`).join("; ")), q(ns.map((n) => `${n}: ${M.mpSources(mp[n])}`).join("; ")));
      }
      return cells.join(",");
    }));
    L.saveBlob(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }), `looking-glass_${day}_${LIST_TITLE[tab].replace(/[^\w.-]+/g, "-")}.csv`);
  }

  async function list(box, tab, o = {}) {
    const me = ++gen;
    host = box; hostClose = o.onClose || null; hostBack = null; D = null;
    const m0 = box.dataset.metric;
    // o.scope: another page's data (Services: {scope: "services"}; an Intelligence report: {report: name}), the same
    // rows the tile counted (GET /api/intel/pattern-lists/counts with the same query)
    const sq = new URLSearchParams(o.scope || {}).toString();
    box.replaceChildren(el("div", "i-loading", "Loading the patterns…"));
    let res;
    try {
      const r = await fetch(`/api/intel/pattern-lists/${encodeURIComponent(tab)}${sq ? `?${sq}` : ""}`, { cache: "no-store", credentials: "same-origin" });
      res = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(res.error || `The server answered ${r.status}.`);
    } catch (e) { if (me === gen) box.replaceChildren(el("div", "i-loading", `Could not load the patterns: ${window.LGLoader.errorText(e)}`)); return; }
    if (me !== gen || box.dataset.metric !== m0) return;      // another figure owns the panel now
    const again = () => list(box, tab, o);
    const opener = (code, oo) => () => open(code, { ...oo, into: box, onClose: o.onClose, back: again });
    const orgs = (r) => r.organisations.map((x) => `${x.name} ${fmt(x.hosts)}`).join(", ");
    let columns, rows, introText, empty;
    if (tab === "shared") {
      columns = ["Address", "Infection names", "Organisation", "Combination"];
      rows = (res.rows || []).map((r) => ({ go: r.code ? opener(r.code, {}) : null, cells: [r.ip, r.set, r.organisations.map((x) => x.name).join(", "), r.code || ""] }));
      introText = `${plural(rows.length, "address")} with an abnormal issue count on ${res.day}. Click a row: every address with exactly its combination, its sections and its hosts.`;
      empty = "No address with an abnormal issue count on this report day.";
    } else {
      // the lead's mockup, confirmed by the user: pattern code, exact set, organisations, hosts
      columns = ["Pattern code", "Exact set", "Organisations", "Hosts"];
      rows = (res.rows || []).map((r) => ({ go: opener(r.code, r.org ? { org: r.org } : {}), cells: [r.code, r.set, orgs(r), fmt(r.hosts)] }));
      introText = tab === "cross"
        ? `${plural(rows.length, "exact set")} of issues seen on hosts of two or more organisations on ${res.day}. Click a row for its sections and its hosts.`
        : `${plural(rows.length, "organisational pattern")} (one row per organisation) on ${res.day}. Click a row for its sections and its hosts.`;
      empty = tab === "cross" ? "No cross-organisation pattern on this report day." : "No organisational pattern on this report day.";
    }
    // the list's own buttons, as a pattern's: Download CSV, Download report (PDF + CSV), Explain the names, Close
    const names = [...new Set((res.rows || []).flatMap((r) => r.infections || []).filter(Boolean))];
    const known = mp ? Object.fromEntries(names.filter((n) => mp[n]).map((n) => [n, mp[n]])) : {};
    const hd = el("div", "drill-head"); hd.append(el("h3", null, LIST_TITLE[tab]));
    const a = el("div", "drill-actions");
    if (rows.length && document.body.dataset.export !== "0") {
      const csv = el("button", "pill-btn", "Download CSV"); csv.type = "button"; csv.title = "Save this list as a spreadsheet file (CSV); the download is logged";
      csv.addEventListener("click", () => listDownload(csv, tab, res.day, sq));
      const pdf = el("button", "pill-btn pdf-btn", "Download report (PDF + CSV)"); pdf.type = "button";
      pdf.title = "A ZIP file with a PDF report of this list (key figures, the infections / categories explained) and the list as a CSV file; the download is logged";
      pdf.addEventListener("click", () => window.LGPdf ? window.LGPdf.download(pdf, `/api/intel/pattern-lists/${encodeURIComponent(tab)}/report${sq ? `?${sq}` : ""}`) : null);
      a.append(csv, pdf);
    }
    if (rows.length && window.LGLookup && window.LGMp && names.length) {
      const done = names.every((n) => mp && mp[n]);
      const m = el("button", "pill-btn mp-btn", done ? "Explained ✓" : "Explain the names"); m.type = "button";
      m.title = "Look up every infection / category in this list (each name once) in the definitions and the sources";
      m.disabled = done;
      m.addEventListener("click", async () => {
        m.disabled = true; m.textContent = "Looking up…";
        try {
          const got = await window.LGLookup.run({ kind: "malpedia", title: "Explaining the names", values: names,
            intro: `${plural(names.length, "infection")} / categories in this list. ${SOURCES_INTRO}` });
          mp = { ...(mp || {}), ...got };
          if (me === gen && box.dataset.metric === m0) again();
        } catch (err) {
          m.disabled = false;
          m.textContent = err.stopped ? "Explain the names" : `Look-up failed: ${window.LGLoader.errorText(err)} (retry)`;
        }
      });
      a.append(m);
    }
    const x = el("button", "pill-btn", "Close"); x.type = "button"; x.addEventListener("click", close);
    a.append(x); hd.append(a);
    const parts = [hd, el("p", "drill-intro", introText)];
    if (Object.keys(known).length) {            // every name of the list explained, as a pattern's table shows it
      const det = el("details", "mp-batch"); det.append(el("summary", null, `${window.LGMp.mpSummary(known)}. Show each name and its sources`));
      window.LGMp.renderMpList(det, known); parts.push(det);
    }
    if (!rows.length) { box.replaceChildren(...parts, el("p", "drill-empty", empty)); return; }
    const wrap = el("div", "table-wrap drill-wrap"), tbl = el("table", "hosts drill-table pt-list"), th = el("thead"), hr = el("tr");
    for (const c of columns) hr.append(el("th", null, c));
    th.append(hr); tbl.append(th);
    const tb = el("tbody");
    for (const r of rows) {
      const tr = el("tr");
      r.cells.forEach((v, i) => tr.append(el("td", i === 0 || columns[i] === "Hosts" || columns[i] === "Combination" ? "mono nw" : null, String(v))));
      if (r.go) {
        tr.classList.add("click"); tr.tabIndex = 0; tr.title = "Open this pattern: its sections and its hosts";
        tr.addEventListener("click", r.go);
        tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); r.go(); } });
      }
      tb.append(tr);
    }
    tbl.append(tb); wrap.append(tbl);
    box.replaceChildren(...parts, wrap, el("p", "drill-more", `${plural(rows.length, "entry")}. Click a row to analyse it.`));
  }

  // The three pattern tiles on another page's window (the lead, D1/D2 2026-12-10: Services' whole-day window and each
  // Intelligence report's panel, the same as the map's All events): drawn LAZILY, after the window, from
  // GET /api/intel/pattern-lists/counts with the scope; a click opens that list in the window's own panel (drill),
  // below the tiles, as every figure there. A refusal (another role, demo mode) or an error: no tiles at all.
  const TILES = [["patterns", "Organisational patterns", "Sets of issues seen together on 5 or more hosts of one organisation"],
    ["shared", "Abnormal issue counts", "Addresses with an abnormal count of infection names, kept out of the patterns"],
    ["cross", "Cross-organisation patterns", "The same exact set on hosts of two or more organisations, at any count"]];
  async function tiles(kpis, drill, scope, o = {}) {
    let j;
    try {
      const r = await fetch(`/api/intel/pattern-lists/counts?${new URLSearchParams(scope)}`, { cache: "no-store", credentials: "same-origin" });
      if (!r.ok) return;
      j = await r.json();
    } catch { return; }
    if (!j || !j.ready || !kpis.isConnected) return;
    const shut = () => {
      drill.hidden = true; drill.dataset.metric = "";
      for (const x of kpis.querySelectorAll(".i-kpi")) { x.classList.remove("active"); x.setAttribute("aria-expanded", "false"); }
    };
    for (const [tab, k, tip] of TILES) {
      const v = Number(j[tab] || 0);
      const b = el("div", "i-kpi click i-pat"); b.tabIndex = 0; b.setAttribute("role", "button"); b.title = `${tip} (${j.day})`;
      b.dataset.metric = `pat_${tab}`; b.setAttribute("aria-label", `${k}: ${fmt(v)}. Show the details`);
      b.append(el("div", "v", fmt(v)), el("div", "k", k), el("div", "go", "Details ›"));
      const go = () => {
        const same = drill.dataset.metric === b.dataset.metric && !drill.hidden;
        shut();
        if (same) return;
        b.classList.add("active"); b.setAttribute("aria-expanded", "true");
        drill.dataset.metric = b.dataset.metric; drill.hidden = false;
        list(drill, tab, { onClose: shut, scope });
        drill.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
      };
      b.addEventListener("click", go);
      b.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
      kpis.append(b);
    }
    if (o.onDrawn) o.onDrawn();
  }

  window.LGPatternTable = { open, list, tiles, pick: (s) => { if (D) pick(s); } };
})();
