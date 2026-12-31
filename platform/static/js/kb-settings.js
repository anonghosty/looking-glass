/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the researchers' work (Settings and the Definitions page):
   1. Infections & categories (network communications): Malpedia look-ups; definitions for the names Malpedia does not know.
   2. Issues (publicly accessible / vulnerable services): CVEs looked up (CISA KEV, EPSS, CVE.org, NVD); definitions for the rest.
   Both look-ups run on the server in batches and show the progress window (LGLookup in pdf.js). */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const hdr = (json) => (json ? { "Content-Type": "application/json", "X-CSRF-Token": csrf() } : {});
  const isCve = (n) => /^CVE-\d{4}-\d{4,7}$/i.test(n || "");
  let data = null, infTab = "unresolved", issTab = "needs";
  if (!$("cardInf")) return;

  // ---------------- buttons that show what they are doing
  function busy(btn, on, label) {
    const span = btn.querySelector("span") || btn;
    if (on) { btn.dataset.label = span.textContent; span.textContent = label; btn.classList.add("is-busy"); btn.disabled = true; }
    else { span.textContent = btn.dataset.label || span.textContent; btn.classList.remove("is-busy"); btn.disabled = false; }
  }
  function flash(node, text, kind) { node.className = `dz-status ${kind || ""}`; node.textContent = text; }
  const pill = (text, kind) => el("span", `dz-pill ${kind || ""}`, text);
  // "Intel gathered": the indicators behind a name, per report (static/js/intel.js)
  function intelBtn(name, section) {
    const b = el("button", "lg-btn sm ghost", "Intel gathered"); b.type = "button";
    b.title = "The indicators the reports carry for it: C2 domains, DNS lookups, URLs, user agents, fingerprints…, and matches with other names";
    b.hidden = !window.LGIntel;
    b.addEventListener("click", () => window.LGIntel?.open(name, section));
    return b;
  }
  // "Notes": the researchers' findings on a name and the combinations they point at (static/js/kb-notes.js), apart from Define
  function notesBtn(name, section) {
    const b = el("button", "lg-btn sm ghost", "Notes"); b.type = "button";
    b.title = "Notes: new findings on this name, with the exact combinations they are about (combination codes for the analysts)";
    b.hidden = !window.LGNotes;
    b.addEventListener("click", () => window.LGNotes?.open(name, section));
    return b;
  }

  // ---------------- sorting (click a column heading: ▲ / ▼ shows the order) and the "Across reports" flag
  const sortBy = { inf: { key: "", dir: 1 }, iss: { key: "", dir: 1 } };
  const statusRank = (x, sec) => sec === "iss"
    ? (x.exploited ? 0 : 1) * 1000 - (x.cvss || 0) * 10 + (x.cve ? 0 : 500) + (x.defined ? 0 : -200)
    : x.defined ? 2 : (x.family_found || x.sources?.length) ? 1 : x.unchecked ? 3 : 0;
  function sortRows(rows, sec, section) {
    const s = sortBy[sec]; if (!s.key) return rows;
    const L = window.LGIntel;
    const val = (x) => s.key === "name" ? String(x.name).toLowerCase()
      : s.key === "hosts" ? (x.hosts || 0)
      : s.key === "seen" ? (L ? L.recordsOf(section, x.name) : 0) || (x.reports?.length || 0)
      : s.key === "across" ? (L?.acrossOf(section, x.name)?.devices || 0)
      : statusRank(x, sec);
    return rows.slice().sort((a, b) => { const va = val(a), vb = val(b); return (va < vb ? -1 : va > vb ? 1 : 0) * s.dir || String(a.name).localeCompare(String(b.name)); });
  }
  function sortHeads(table, sec, rerender) {
    for (const th of $(table).querySelectorAll("th[data-sort]")) {
      th.tabIndex = 0; th.classList.add("dz-sortable");
      const go = () => {
        const s = sortBy[sec];
        // numbers start from the largest, names from A
        if (s.key === th.dataset.sort) s.dir = -s.dir; else { s.key = th.dataset.sort; s.dir = th.dataset.sort === "name" || th.dataset.sort === "status" ? 1 : -1; }
        rerender();
      };
      th.addEventListener("click", go); th.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
    }
  }
  function markHeads(table, sec) {
    for (const th of $(table).querySelectorAll("th[data-sort]")) {
      const on = sortBy[sec].key === th.dataset.sort;
      th.setAttribute("aria-sort", on ? (sortBy[sec].dir > 0 ? "ascending" : "descending") : "none");
      th.dataset.ind = on ? (sortBy[sec].dir > 0 ? "▲" : "▼") : "↕";
      th.title = `Sort by ${th.textContent.trim().toLowerCase()}`;
    }
  }
  function acrossCell(section, name) {
    const td = el("td", "dz-across"), a = window.LGIntel?.acrossOf(section, name);
    if (!a) { td.append(el("span", "muted", "–")); td.title = "No device of this name was seen in more than one of its reports"; return td; }
    const b = el("button", "dz-xflag"); b.type = "button";
    b.append(el("b", null, "⇄"), el("span", null, `${fmt(a.devices)} ${section === "issues" ? (a.devices === 1 ? "host" : "hosts") : (a.devices === 1 ? "device" : "devices")}`));
    b.title = `${fmt(a.devices)} seen in more than one of its own reports (${a.reports.join(", ")}). Open the cross-report view.`;
    b.addEventListener("click", () => window.LGIntel?.open(name, section, "*across*"));
    td.append(b); return td;
  }

  async function load() {
    const r = await fetch("/api/kb/unresolved", { cache: "no-store", headers: hdr(false) });
    if (r.status === 403) { $("cardInf").hidden = true; $("cardIss").hidden = true; return; }      // not for this role; any other failure is said in the cards
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `Looking Glass answered ${r.status}`);
    data = await r.json();
    $("cardInf").hidden = false; $("cardIss").hidden = false;
    // the report database could not be read: the names are listed, "seen in" may be missing (review 2026-11-14)
    let dbNote = $("kbDbNote");
    if (!dbNote) {
      dbNote = document.createElement("p"); dbNote.id = "kbDbNote"; dbNote.className = "kb-db-note"; dbNote.setAttribute("role", "status");
      $("cardInf").before(dbNote);
    }
    dbNote.textContent = data.database === false ? (data.database_note || "The report database cannot be read just now.") : "";
    dbNote.hidden = data.database !== false;
    $("infN1").textContent = fmt(data.unresolved.length); $("infN2").textContent = fmt(data.unchecked.length);
    $("infN3").textContent = fmt(data.defined.length); $("infN4").textContent = fmt((data.all || []).length);
    const iss = data.issues || [];
    $("issN1").textContent = fmt(iss.filter((x) => !x.cve && !x.defined).length); $("issN2").textContent = fmt(iss.filter((x) => x.exploited).length);
    $("issN3").textContent = fmt(iss.filter((x) => x.cve).length); $("issN4").textContent = fmt(iss.filter((x) => x.defined).length);
    const c = data.check || {};
    flash($("infStatus"), !data.malpedia ? "Malpedia is not set up (an administrator adds its token in Settings, Keys): the look-up uses your definitions, MISP Galaxy and MITRE ATT&CK."
      : c.running ? `Background check running: ${c.done} done, ${c.left} to go…`
      : data.unchecked.length ? `${data.unchecked.length} new name${data.unchecked.length === 1 ? "" : "s"} from the reports not checked yet.` : "Every name in the loaded reports has been checked.",
      data.unchecked.length ? "warn" : "ok");
    renderInf(); renderIss();
    await sourcesPanel().catch((e) => sourcesLost(window.LGLoader.errorText(e)));      // inside the card: part of its first load, so it never pops in after
  }

  const notLoaded = (e) => {
    for (const id of ["infStatus", "issStatus"]) flash($(id), `Could not load: ${window.LGLoader.errorText(e)}`, "bad");
    $("cardInf").hidden = false; $("cardIss").hidden = false;
  };

  // ---------------- the local copies of MISP Galaxy and MITRE ATT&CK: last refresh, entries; "Refresh sources" for admins
  function sourcesLost(words, note) {
    const line = (x) => el("p", `dz-sources-line ${x.kind || ""}`, x.text), box = $("infSources");
    box.hidden = false; box.replaceChildren(...(note ? [line(note)] : []), line({ kind: "bad", text: `Could not show the offline sources: ${words}` }));
  }
  const showSources = (note) => window.LGLoader.later(sourcesPanel(note), (words) => sourcesLost(words, note));
  async function sourcesPanel(note) {
    const box = $("infSources"); if (!box) return;
    let s;
    // not this person's to see: no panel, but what was just asked for is still answered
    const refused = () => { box.hidden = !note; if (note) box.replaceChildren(el("p", `dz-sources-line ${note.kind || ""}`, note.text)); };
    try { const r = await fetch("/api/name-sources", { cache: "no-store", headers: hdr(false) }); if (r.status === 403) { refused(); return; }
      if (!r.ok) throw new Error(`Looking Glass answered ${r.status}`); s = await r.json(); }
    catch (e) { sourcesLost(window.LGLoader.errorText(e), note); return; }      // no answer: said, so the person knows
    box.replaceChildren();
    const line = el("p", "dz-sources-line");
    line.append(el("b", null, "Offline sources: "));
    line.append(document.createTextNode(s.sources.map((x) => x.installed
      ? `${x.label} ${fmt(x.entries)} entries${x.versions?.enterprise ? ` (ATT&CK ${x.versions.enterprise})` : ""}, downloaded ${String(x.fetched).slice(0, 10)}`
      : `${x.label} not downloaded yet`).join(" · ")));
    box.append(line);
    if (s.last?.at) box.append(el("p", "dz-sources-line muted", `Last refresh ${String(s.last.at).replace("T", " ").slice(0, 16)} UTC by ${s.last.by || "?"}: ${s.last.ok ? "done" : "failed, the old copies are kept"}. ${s.last.message || ""}`));
    if (s.running) box.append(el("p", "dz-sources-line", "A refresh is running…"));
    if (note) box.append(el("p", `dz-sources-line ${note.kind || ""}`, note.text));
    if (s.can_refresh) {
      const b = el("button", "lg-btn sm", "Refresh sources"); b.type = "button"; b.disabled = s.running;
      b.title = "Download MISP Galaxy and MITRE ATT&CK again now (they are also refreshed every week). Only these public files are downloaded; nothing about your constituency is sent.";
      b.addEventListener("click", async () => {
        busy(b, true, "Starting…");
        try {
          const r = await fetch("/api/name-sources/refresh", { method: "POST", headers: hdr(true), body: "{}" });
          const j = await r.json().catch(() => ({}));
          if (!r.ok) { showSources({ text: j.error || `Refused (${r.status})`, kind: "bad" }); return; }
          showSources({ text: "Refresh started: it takes about a minute. Reload this page to see the new counts.", kind: "ok" });
        } catch (e) { showSources({ text: `Not started: ${window.LGLoader.errorText(e, true)}`, kind: "bad" }); }
      });
      box.append(b);
    }
    box.hidden = false;
  }

  // ---------------- 1. infections & categories
  function infRows() {
    const q = $("infSearch").value.trim().toLowerCase();
    const rows = infTab === "all" ? data.all || [] : data[infTab] || [];
    return rows.filter((x) => !q || [x.name, x.title, x.family_found, (x.reports || []).join(" "), x.description, (x.sources || []).join(" ")].join(" ").toLowerCase().includes(q));
  }
  function renderInf() {
    if (!data) return;                           // not read yet: the status line says why (here and in renderIss)
    for (const b of document.querySelectorAll("[data-inf]")) b.setAttribute("aria-selected", String(b.dataset.inf === infTab));
    const tb = $("infTable").querySelector("tbody"); tb.replaceChildren();
    markHeads("infTable", "inf");
    const rows = sortRows(infRows(), "inf", "infections");
    if (!rows.length) {
      const msg = $("infSearch").value.trim() ? "Nothing matches the search." : infTab === "unresolved" ? "Nothing to do: every name that no source knows has a definition."
        : infTab === "unchecked" ? "No new names waiting: they are checked every 30 minutes, or now with Look up names." : "Nothing here yet.";
      const tr = el("tr", "dz-empty"), td = el("td", null, msg); td.colSpan = 6; tr.append(td); tb.append(tr); return;
    }
    for (const x of rows.slice(0, 400)) {
      const tr = el("tr");
      const status = el("td");
      const srcs = x.sources || [];                  // the sources that know the name (name_sources.py)
      if (x.defined) status.append(pill(x.malpedia ? "Malpedia" : "Defined", "ok"));
      else if (x.family_found) status.append(pill(x.family_found.startsWith("actor:") ? "Threat actor" : "Malpedia", "info"));
      else if (srcs.length) status.append(pill(srcs[0].split(" · ")[0], "info"));
      else if (infTab === "unchecked" || x.unchecked) status.append(pill("Not checked yet", ""));
      else status.append(pill("No source knows", "warn"));
      const def = el("td", "dz-def");
      const known = srcs.length ? `Known to: ${srcs.join(", ")}` : "";
      if (x.defined) def.append(window.lgWhole(el("b", null, x.title || x.malpedia || "Defined")), window.lgWhole(el("small", null, `${x.malpedia ? `Malpedia ${x.malpedia} · ` : ""}${x.references.length} reference${x.references.length === 1 ? "" : "s"}${x.by ? ` · ${x.by}` : ""}${x.updated ? `, ${x.updated}` : ""}${known ? ` · also ${known.slice(10)}` : ""}`)));
      else if (x.family_found) def.append(el("b", "mono", x.family_found.replace("actor:", "")), el("small", null, known || "found in Malpedia"));
      else if (srcs.length) def.append(el("b", null, srcs.join(", ")), el("small", null, "describe this name (open Define to see what they say)"));
      else def.append(window.lgWhole(el("span", "muted", x.title ? `${x.title} (no references yet)` : x.kinds?.length ? `Seen as: ${x.kinds.join(", ")}` : "–")));
      const act = el("td", "dz-act"), b = el("button", `lg-btn sm${x.defined || x.family_found || srcs.length ? "" : " primary"}`, x.defined ? "Edit" : "Define"); b.type = "button";
      b.addEventListener("click", () => openEditor(x.name, "infections"));
      act.append(intelBtn(x.name, "infections"), notesBtn(x.name, "infections"), b);
      // seen in the replay day; otherwise where and when it was last seen (seen_index.py); otherwise not recently
      const seen = el("td", "dz-seen");
      // seen in the replay day: intel.js turns this into report cards (intel found there, or the name only)
      if (x.reports?.length) { seen.textContent = x.reports.join(", "); seen.dataset.intelName = x.name; seen.dataset.intelSection = "infections"; }
      else if (x.last_seen?.length) {
        seen.append(el("span", "muted", "Last seen in "), document.createTextNode(x.last_seen[0].report), window.lgWhole(el("span", "muted", ` on ${x.last_seen[0].date}`)));
        if (x.last_seen.length > 1) seen.title = x.last_seen.map((s) => `${s.report}: ${s.date}`).join("\n");
      } else seen.append(el("span", "muted", x.seen_days ? `Not seen in the last ${x.seen_days} day${x.seen_days === 1 ? "" : "s"}` : "–"));
      tr.append(window.lgWhole(el("td", "mono dz-name", x.name)), seen, status, def, acrossCell("infections", x.name), act);
      tb.append(tr);
    }
    // the table draws the first 400: it says so, as the networks editor does (2026-11-26: the All tab stopped at 400
    // without a word)
    if (rows.length > 400) { const tr = el("tr", "dz-empty"), td = el("td", null, `Showing 400 of ${fmt(rows.length)}: search to narrow the list.`); td.colSpan = 6; tr.append(td); tb.append(tr); }
    window.LGIntel?.decorate(tb);
  }
  for (const b of document.querySelectorAll("[data-inf]")) b.addEventListener("click", () => { infTab = b.dataset.inf; renderInf(); });
  $("infSearch").addEventListener("input", renderInf);

  $("infLookup").addEventListener("click", async () => {
    if (!data) { load().catch(notLoaded); return; }     // the names were not read: they are asked for first
    const btn = $("infLookup");
    // the names that need it; when every name is known, all names again (Malpedia answers come from the week-long cache)
    let names = [...data.unchecked, ...data.unresolved].map((x) => x.name);
    const recheck = !names.length;
    if (recheck) names = (data.all || []).map((x) => x.name);
    if (!names.length) { flash($("infStatus"), "No infection names in the loaded reports.", "warn"); return; }
    busy(btn, true, "Looking up…");
    try {
      await window.LGLookup.run({ kind: "malpedia", values: names, title: "Looking up infections and categories",
        intro: `${names.length} name${names.length === 1 ? "" : "s"}${recheck ? " (every name in the reports, to refresh them)" : " not known yet"}. ` +
          (data.malpedia ? "Malpedia's answers are kept a week, so known names come back at once; new names are asked at most 30 a minute. " :
            "Malpedia is not set up: the Looking Glass definitions answer first. ") + "MISP Galaxy and MITRE ATT&CK answer from the copies on this server." });
      flash($("infStatus"), "Look-up finished: the lists below are up to date.", "ok");
      await load();
    } catch (e) { flash($("infStatus"), e.stopped ? "Look-up stopped: you closed its window." : `Look-up failed: ${window.LGLoader.errorText(e)}`, e.stopped ? "warn" : "bad"); }
    finally { busy(btn, false); }
  });

  // ---------------- 2. issues (services)
  function issRows() {
    const q = $("issSearch").value.trim().toLowerCase();
    const all = data.issues || [];
    const rows = issTab === "needs" ? all.filter((x) => !x.cve && !x.defined) : issTab === "kev" ? all.filter((x) => x.exploited)
      : issTab === "cves" ? all.filter((x) => x.cve) : all.filter((x) => x.defined);
    return rows.filter((x) => !q || [x.name, x.title, x.by].join(" ").toLowerCase().includes(q))
      .sort((a, b) => Number(!!b.exploited) - Number(!!a.exploited) || (b.cvss || 0) - (a.cvss || 0) || b.hosts - a.hosts);
  }
  function renderIss() {
    if (!data) return;
    for (const b of document.querySelectorAll("[data-iss]")) b.setAttribute("aria-selected", String(b.dataset.iss === issTab));
    const tb = $("issTable").querySelector("tbody"); tb.replaceChildren();
    markHeads("issTable", "iss");
    const rows = sortRows(issRows(), "iss", "issues");
    if (!rows.length) {
      const msg = $("issSearch").value.trim() ? "Nothing matches the search." : issTab === "needs" ? "Nothing to do: every issue that is not a CVE has a definition."
        : issTab === "kev" ? "None of the CVEs in the data is in CISA's catalog of exploited vulnerabilities." : "Nothing here yet.";
      const tr = el("tr", "dz-empty"), td = el("td", null, msg); td.colSpan = 6; tr.append(td); tb.append(tr); return;
    }
    // the first 400, as the infections table (2026-11-27 audit: every issue was drawn, thousands of rows at once)
    for (const x of rows.slice(0, 400)) {
      const tr = el("tr");
      const status = el("td", "dz-pills");
      if (x.cve) {
        if (x.exploited) status.append(pill("Actively exploited", "bad"));
        if (x.cvss != null) status.append(pill(`CVSS ${x.cvss}${x.severity ? ` ${x.severity.toLowerCase()}` : ""}`, x.cvss >= 9 ? "bad" : x.cvss >= 7 ? "warn" : "info"));
        if (x.epss != null) status.append(pill(`EPSS ${window.LGShare.pct(x.epss, 1)}`, x.epss >= 0.1 ? "warn" : ""));   // never "0.0%" (LGShare)
        if (x.pending) status.append(pill("Not looked up yet", ""));
        else if (!x.found) status.append(pill("No public record", ""));
        if (x.defined) status.append(pill("Note", "ok"));
      } else status.append(pill(x.defined ? "Defined" : "Needs a definition", x.defined ? "ok" : "warn"));
      const what = el("td", "dz-def");
      what.append(window.lgWhole(el("b", null, x.title || (x.cve ? "CVE" : "–"))));
      // what it is, in full: a CVE's public description (NVD / CVE.org / CISA), another issue's definition (2026-11-19)
      if (x.description) what.append(window.lgWhole(el("p", "dz-what-d", x.description)));
      if (x.by) what.append(window.lgWhole(el("small", null, `${x.cve ? "Note" : "Definition"} by ${x.by}${x.updated ? `, ${x.updated}` : ""}`)));
      // a CVE is described by NVD; the organisation adds its context (affected products here…), not a definition
      const act = el("td", "dz-act"), b = el("button", `lg-btn sm${!x.cve && !x.defined ? " primary" : ""}`, x.cve ? (x.defined ? "Edit context" : "Add context") : x.defined ? "Edit" : "Define"); b.type = "button";
      b.addEventListener("click", () => openEditor(x.name, "issues"));
      act.append(intelBtn(x.name, "issues"), notesBtn(x.name, "issues"), b);
      // one of a thing is singular ("1 hosts", docs screenshots 2026-11-27)
      const seenIss = el("td", "dz-seen", `${fmt(x.hosts)} host${x.hosts === 1 ? "" : "s"} · ${fmt(x.records)} record${x.records === 1 ? "" : "s"}`);
      Object.assign(seenIss.dataset, { intelName: x.name, intelSection: "issues", intelMode: "append" });   // + report cards (intel.js)
      tr.append(window.lgWhole(el("td", "mono dz-name", x.name)), seenIss, status, what, acrossCell("issues", x.name), act);
      tb.append(tr);
    }
    if (rows.length > 400) { const tr = el("tr", "dz-empty"), td = el("td", null, `Showing 400 of ${fmt(rows.length)}: search to narrow the list.`); td.colSpan = 6; tr.append(td); tb.append(tr); }
    window.LGIntel?.decorate(tb);
  }
  for (const b of document.querySelectorAll("[data-iss]")) b.addEventListener("click", () => { issTab = b.dataset.iss; renderIss(); });
  window.LGBack?.keep("names", () => ({ inf: infTab, iss: issTab }), (v) => {
    if (window.LGBack.known("inf", v?.inf)) infTab = v.inf;
    if (window.LGBack.known("iss", v?.iss)) issTab = v.iss;
  });
  sortHeads("infTable", "inf", renderInf); sortHeads("issTable", "iss", renderIss);
  // the "Across reports" flags and the "Seen in" figures come with Intel gathered's summary: draw again when it is in
  window.LGIntel?.summaryReady?.then(() => { if (data) { renderInf(); renderIss(); } });
  $("issSearch").addEventListener("input", renderIss);

  $("issLookup").addEventListener("click", async () => {
    if (!data) { load().catch(notLoaded); return; }
    const btn = $("issLookup");
    const names = (data.issues || []).map((x) => x.name);
    if (!names.length) { flash($("issStatus"), "No issues in the services data loaded.", "warn"); return; }
    const n = names.filter(isCve).length;
    busy(btn, true, "Looking up…");
    try {
      await window.LGLookup.run({ kind: "issues", values: names, title: "Looking up the issues",
        intro: `${names.length} issues: ${n} CVEs, looked up in batches (CISA's exploited-vulnerabilities catalog once a day, EPSS 100 at a time, the ` +
          `official CVE.org records four at a time; NVD's own analysis follows in the background at NVD's pace), and ${names.length - n} other issues, explained from their definitions.` });
      flash($("issStatus"), "Look-up finished: the lists below are up to date.", "ok");
      await load();
    } catch (e) { flash($("issStatus"), e.stopped ? "Look-up stopped: you closed its window." : `Look-up failed: ${window.LGLoader.errorText(e)}`, e.stopped ? "warn" : "bad"); }
    finally { busy(btn, false); }
  });

  // ---------------- the editor (one form for both)
  function refRow(v) {
    const d = el("div", "kb-ref"), i = el("input"); i.type = "url"; i.placeholder = "https://…"; i.value = v || ""; i.maxLength = 500;
    const x = el("button", "lg-btn sm ghost", "Remove"); x.type = "button"; x.addEventListener("click", () => d.remove());
    d.append(i, x); $("kbRefs").append(d);
  }
  function show(on) { $("kbModal").hidden = !on; $("kbBack").hidden = !on; if (on) ($("kbName").value ? $("kbTitleIn") : $("kbName")).focus(); }
  let section = "infections";
  // only the latest Define/Edit click fills the form: two quick clicks used to merge both names' reference lists, and
  // a save then wrote the wrong references (external review, 2026-11-12)
  let openSeq = 0;
  async function openEditor(name, sec) {
    const mine = ++openSeq;
    section = sec || "infections";
    const isIssue = section === "issues", cve = isIssue && isCve(name);
    $("kbMpBox").hidden = isIssue; $("kbCveHint").hidden = !cve;
    $("kbDescLbl").textContent = cve ? "Note for your organisation (optional)" : "Description: what it is";
    $("kbName").placeholder = isIssue ? "Exposed admin panel" : "android.midnight-mimosa";
    $("kbForm").reset(); $("kbRefs").replaceChildren(); $("kbMsg").textContent = ""; $("kbMsg").className = "id-msg"; $("kbMpHits").replaceChildren(); $("kbBy").textContent = ""; $("kbSeen").textContent = "";
    $("kbOthers").replaceChildren(); $("kbOthers").hidden = true;
    $("kbName").readOnly = !!name;
    let e = { references: [] };
    if (name) {
      // a failed read must not open an empty form: saving it would wipe the stored definition (review 2026-11-13)
      let err = "";
      window.LGLoader?.busy(`Opening “${name}”`);       // the logo until the form opens (2026-11-15: nothing showed)
      try {
        const r = await fetch(`/api/kb/entry?name=${encodeURIComponent(name)}&section=${section}`, { cache: "no-store", headers: hdr(false) });
        if (r.ok) e = await r.json(); else err = (await r.json().catch(() => ({}))).error || `HTTP ${r.status}`;
      } catch (x) { err = window.LGLoader.errorText(x); }
      finally { window.LGLoader?.ready(); }
      if (mine !== openSeq) return;           // another name was opened meanwhile: its own call fills the form
      if (err) { flash($(isIssue ? "issStatus" : "infStatus"), `Could not open “${name}”: ${err}`, "bad"); return; }
      const row = !isIssue && [...data.unresolved, ...data.unchecked, ...data.defined, ...(data.all || [])].find((x) => x.name === name);
      if (row && row.reports?.length) $("kbSeen").textContent = `Seen in: ${row.reports.join(", ")}${row.kinds?.length ? ` (${row.kinds.join(", ")})` : ""}.`;
      else if (row && row.last_seen?.length) $("kbSeen").textContent = `Last seen in ${row.last_seen.map((s) => `${s.report} on ${s.date}`).join("; ")}.`;
      const iss = isIssue && (data.issues || []).find((x) => x.name === name);
      if (iss) $("kbSeen").textContent = `Seen on ${fmt(iss.hosts)} host${iss.hosts === 1 ? "" : "s"} (${fmt(iss.records)} record${iss.records === 1 ? "" : "s"}) of the publicly accessible / vulnerable services.`
        + (iss.cve && iss.exploited ? " CISA confirms it is being actively exploited." : "");
    }
    $("kbTitle").textContent = name ? (cve ? `Context for ${name}` : `Define “${name}”`) : (isIssue ? "Define an issue" : "Define a name");
    $("kbName").value = name || ""; $("kbMp").value = e.malpedia || ""; $("kbTitleIn").value = e.title || "";
    $("kbType").value = e.type || ""; $("kbDesc").value = e.description || "";
    for (const u of (e.references.length ? e.references : [""])) refRow(u);
    if (e.by || e.updated) $("kbBy").textContent = `Last changed${e.by ? ` by ${e.by}` : ""}${e.updated ? ` on ${e.updated}` : ""}`;
    othersPanel(e.sources || []);
    show(true);                               // the notes have their own window now (Notes button, kb-notes.js)
  }
  // what the other sources say about the name, shown alongside the editor: their text, other names, links and licence.
  // Their links can be added to the references with one click; nothing is copied into the definition by itself.
  const httpUrl = (u) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };
  function othersPanel(list) {
    const box = $("kbOthers"); box.replaceChildren();
    if (!list.length) return;
    box.append(el("p", "st-hint", `${list.length === 1 ? "Another source describes" : `${list.length} other sources describe`} this name. Your definition is shown first; these stay below it as "Also described by".`));
    for (const a of list) {
      const det = el("details", "kb-other"), sum = el("summary");
      sum.append(el("span", "dz-pill info", a.source_label || "Source"), document.createTextNode(` ${a.name || a.title || ""}${a.id ? ` (${a.id})` : a.family ? ` (${a.family})` : ""}`));
      det.append(sum);
      if (a.matched_by) det.append(el("p", "st-hint", `Matched by ${a.matched_by}.`));
      if (a.description) det.append(el("p", "kb-other-desc", a.description));
      if (a.alt_names?.length) det.append(el("p", "st-hint", `Also known as: ${a.alt_names.join(", ")}`));
      // every link the source gives, each in full (2026-11-26: the first 8 only, each cut at 80 characters, without a
      // word); the list is inside its own closed section, so a long one does not crowd the editor
      const links = [a.url, ...(a.references || [])].filter((u, i, arr) => u && httpUrl(u) && arr.indexOf(u) === i);
      if (links.length) {
        const ul = el("ul", "kb-other-refs");
        if (links.length > 8) det.append(el("p", "st-hint", `${fmt(links.length)} links:`));
        for (const u of links) {
          const li = el("li"), ln = el("a", null, u.replace(/^https?:\/\//, "")); ln.href = u; ln.target = "_blank"; ln.rel = "noopener noreferrer";
          ln.style.overflowWrap = "anywhere";
          const add = el("button", "lg-btn sm ghost", "Add as reference"); add.type = "button";
          add.addEventListener("click", () => {
            const have = [...$("kbRefs").querySelectorAll("input")];
            if (have.some((i) => i.value.trim() === u)) return;
            const empty = have.find((i) => !i.value.trim()); if (empty) empty.value = u; else refRow(u);
            add.disabled = true; add.textContent = "Added";
          });
          li.append(ln, document.createTextNode(" "), add); ul.append(li);
        }
        det.append(ul);
      }
      if (a.licence) det.append(el("p", "st-hint", `Source: ${a.licence}`));
      box.append(det);
    }
    box.hidden = false;
  }
  $("infAdd").addEventListener("click", () => openEditor("", "infections"));
  $("issAdd").addEventListener("click", () => openEditor("", "issues"));
  async function mpFind() {
    const q = $("kbMpQ").value.trim() || $("kbTitleIn").value.trim() || $("kbName").value.trim().split(".").pop();
    const box = $("kbMpHits"), btn = $("kbMpFind"); box.replaceChildren(el("span", "muted", `Searching Malpedia for “${q}”…`));
    busy(btn, true, "Searching…");
    try {
      const r = await fetch(`/api/kb/malpedia-search?q=${encodeURIComponent(q)}`, { cache: "no-store", headers: hdr(false) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `Refused (${r.status})`);
      box.replaceChildren();
      if (!j.results.length) { box.append(el("span", "muted", `Malpedia has nothing for “${q}”. Leave the field empty: your definition and references are used instead.`)); return; }
      for (const h of j.results) {
        const b = el("button", "lg-btn sm", h.id); b.type = "button";
        b.title = `${h.matched_by}${h.alt_names.length ? ` · also: ${h.alt_names.join(", ")}` : ""}`;
        b.addEventListener("click", () => { $("kbMp").value = h.id; box.replaceChildren(el("span", "dz-pill ok", `Selected ${h.id}`)); });
        box.append(b);
      }
    } catch (e) { box.replaceChildren(el("span", "muted", window.LGLoader.errorText(e))); }
    finally { busy(btn, false); }
  }
  $("kbMpFind").addEventListener("click", mpFind);
  $("kbMpQ").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); void mpFind(); } });
  $("kbRefAdd").addEventListener("click", () => refRow(""));
  $("kbClose").addEventListener("click", () => show(false));
  $("kbBack").addEventListener("click", () => show(false));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !e.defaultPrevented && !$("kbModal").hidden) { e.preventDefault(); show(false); } });
  $("kbForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const body = { section, name: $("kbName").value.trim(), malpedia: section === "issues" ? "" : $("kbMp").value.trim(), title: $("kbTitleIn").value.trim(), type: $("kbType").value.trim(),
      description: $("kbDesc").value.trim(), references: [...$("kbRefs").querySelectorAll("input")].map((i) => i.value.trim()).filter(Boolean) };
    const btn = $("kbSave"); btn.disabled = true; btn.classList.add("is-busy"); $("kbMsg").className = "id-msg"; $("kbMsg").textContent = "Saving…";
    try {
      const r = await fetch("/api/kb/entry", { method: "POST", headers: hdr(true), body: JSON.stringify(body) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `Refused (${r.status})`);
      $("kbMsg").className = "id-msg good"; $("kbMsg").textContent = "Saved ✓ Every user now sees this definition.";
      if (section === "issues") issTab = isCve(body.name) ? "cves" : "defined"; else infTab = "defined";
      // it is saved: said also when the lists cannot be read again
      try { await load(); } catch (e) { notLoaded(e); }
      setTimeout(() => show(false), 900);
    } catch (e) { $("kbMsg").className = "id-msg bad"; $("kbMsg").textContent = window.LGLoader.errorText(e, true); }
    finally { btn.disabled = false; btn.classList.remove("is-busy"); }
  });
  // the page's first load: the Looking Glass logo (loader.js) until the definitions are in
  window.LGLoader?.busy("Opening definitions and intel");
  const loaded = () => { $("kbLoading")?.remove(); window.LGLoader?.ready(); };
  load().then(loaded).catch((e) => {
    loaded();
    console.error("Definitions could not be loaded:", e);
    notLoaded(e);
  });
})();
