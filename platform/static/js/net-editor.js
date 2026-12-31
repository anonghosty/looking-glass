/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · network names and types (AS-number registry): admins in Settings, researchers on the Definitions page.
   Same design as the definitions cards: stat tabs, search, type filter, pills, buttons that show what they do. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  // the Records column: the network's records on the day the map shows (GET /api/networks' events_day); "not loaded" when that
  // day is not loaded, never a made-up 0
  const recs = (n) => (n == null ? "not loaded" : fmt(n));
  const dayText = (d) => new Date(`${d}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
  let eventsDay = "";
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const hdr = (json) => (json ? { "Content-Type": "application/json", "X-CSRF-Token": csrf() } : {});
  const TYPES = {};
  let rows = [], typeList = [], view = "todo", identifying = false, lastKey = "", isRead = false, typeWanted = "";
  if (!$("cardNets")) return;
  // Settings shows the networks read-only; they are edited on the Definitions page
  const RO = $("cardNets").dataset.readonly === "1";
  if (RO) view = "all";                             // for reference: every network, not the review queue
  const pill = (text, kind) => el("span", `dz-pill ${kind || ""}`, text);
  const flash = (node, text, kind) => { node.className = `dz-status ${kind || ""}`; node.textContent = text; };
  function busy(btn, on, label) {
    const span = btn.querySelector("span") || btn;
    if (on) { btn.dataset.label = span.textContent; span.textContent = label; btn.classList.add("is-busy"); btn.disabled = true; }
    else { span.textContent = btn.dataset.label || span.textContent; btn.classList.remove("is-busy"); btn.disabled = false; }
  }
  function setTypes(list) {
    if (!list?.length) return;
    typeList = list; for (const t of list) TYPES[t.key] = t.label;
    const f = $("netTypeFilter"), cur = f.value;
    f.replaceChildren(el("option", null, "All types")); f.firstChild.value = "";
    for (const t of list) { const o = el("option", null, t.label); o.value = t.key; f.append(o); }
    f.value = cur || typeWanted; typeWanted = "";
    if (f.selectedIndex < 0) f.value = "";              // a type that is no longer there: all of them
    const own = list.filter((t) => !t.builtin).length;
    $("netN4").textContent = fmt(list.length); $("netN4sub").textContent = own ? `${list.length - own} built-in · ${own} your own` : "built-in sectors";
  }
  function counts() {
    $("netN1").textContent = fmt(rows.filter((x) => !x.reviewed).length);
    $("netN3").textContent = fmt(rows.filter((x) => x.reviewed).length);
    $("netN2").textContent = fmt(rows.length);
  }

  async function load() {
    const r = await fetch("/api/networks", { cache: "no-store", headers: hdr(false) });
    if (r.status === 403) { $("cardNets").hidden = true; return; }      // not for this role; any other failure is said in the card
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `Looking Glass answered ${r.status}`);
    const j = await r.json();
    isRead = true; rows = j.networks; identifying = j.identifying; canLookup = !!j.can_lookup; eventsDay = j.events_day || ""; setTypes(j.types);
    $("cardNets").hidden = false; counts();
    // nothing left to review: open on every network, each still editable (a company renames, rebrands, merges…)
    if (view === "todo" && !rows.some((x) => !x.reviewed)) view = "all";
    flash($("netStatus"), identifying ? "Networks are being identified right now (Settings → Identify networks): changes can be saved when it has finished."
      : `${window.LGShare.count(rows.length, "network")} · ${fmt(rows.filter((x) => !x.reviewed).length)} to review`, identifying ? "warn" : "");
    lookAllButton();
    rowInputs.clear();
    render();
    saveAllButton();
  }

  // ---- look-ups (2026-11-13): a network in the reports that has no name yet is looked up here, one row or all of
  // them, on both pages (it was only Settings → Identify networks, out of sight). Only AS numbers are sent, to PeeringDB
  // and RIPEstat; the names found are saved "not reviewed", for a person to check and Save.
  let canLookup = false;
  // one button for all of them (the user's choice, 2026-11-13): every network without a name, and those whose last
  // look-up failed (tried again)
  const unnamed = () => rows.filter((x) => !x.reviewed && ((x.identified === false && !x.name) || x.source === "failed"));
  async function lookup(asns) {
    const r = await fetch("/api/networks/lookup", { method: "POST", headers: hdr(true), body: JSON.stringify({ asns }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `Refused (${r.status})`);
    return j;
  }
  // ---- Save all (2026-11-13, the user's request): after Look up all, accept every named network that is not reviewed
  // yet in one go, as each row shows it (a name corrected by hand included); asked once first. Saved one by one through
  // the same /api/networks/entry as the row's own Save, so each is in the audit log.
  const rowInputs = new Map();
  const toAccept = () => rows.filter((x) => !x.reviewed && (rowInputs.has(x.asn) ? rowInputs.get(x.asn)().name : x.name));
  function saveAllButton() {
    let b = $("netSaveAll");
    const n = toAccept().length;
    if (RO || identifying || !n) { if (b) b.hidden = true; return; }      // Settings is read-only: names are saved on Definitions
    if (!b) {
      b = el("button", "lg-btn sm"); b.type = "button"; b.id = "netSaveAll";
      b.title = "Mark every named network that is not reviewed yet as reviewed, with the name and type its row shows. Check them first.";
      b.addEventListener("click", async () => {
        // read before the question: what is saved is what the rows showed when it was asked
        const list = toAccept().map((x) => ({ asn: x.asn, ...(rowInputs.has(x.asn) ? rowInputs.get(x.asn)() : { name: x.name, type: x.type, note: x.note || "" }) }));
        if (!list.length) return;
        if (!await window.LGConfirmList.ask({ title: "Save all", yes: "Mark as reviewed",
          text: `Mark ${list.length} network${list.length === 1 ? "" : "s"} reviewed, with the name and type each row shows?` })) return;
        let saved = 0; const failed = [];
        busy(b, true, "Saving…");
        for (const x of list) {
          try {
            const r = await fetch("/api/networks/entry", { method: "POST", headers: hdr(true), body: JSON.stringify(x) });
            const j = await r.json().catch(() => ({}));
            if (!r.ok) throw new Error(j.error || `Refused (${r.status})`);
            saved += 1; flash($("netStatus"), `Saving: ${fmt(saved)} of ${fmt(list.length)}`);
          } catch (e) { failed.push(`AS${x.asn}: ${window.LGLoader.errorText(e)}`); }
        }
        busy(b, false);
        let old = "";                                               // what was saved is said also when the list cannot be read again
        try { await load(); } catch (e) { old = ` Could not load the list again: ${window.LGLoader.errorText(e)}`; }
        flash($("netStatus"), `${fmt(saved)} network${saved === 1 ? "" : "s"} marked reviewed` + (failed.length ? `; not saved: ${failed.slice(0, 3).join("; ")}` : ".") + old,
          failed.length || old ? "bad" : "ok");
      });
      ($("netLookAll") || $("netStatus")).after(b);
    }
    b.hidden = false; b.replaceChildren(el("span", null, `Save all (${fmt(n)})`));
  }
  function lookAllButton() {
    let b = $("netLookAll");
    const n = unnamed().length;
    if (!canLookup || identifying || !n) { if (b) b.hidden = true; return; }
    if (!b) {
      b = el("button", "lg-btn sm primary"); b.type = "button"; b.id = "netLookAll";
      b.title = "Look up the company name and type of every network that has none yet (only the AS numbers are sent, to PeeringDB and RIPEstat). The names are saved not reviewed: check them, then Save.";
      b.addEventListener("click", async () => {
        const todo = unnamed().map((x) => x.asn);
        let done = 0, found = 0;
        busy(b, true, "Looking up…");
        try {
          for (let i = 0; i < todo.length; i += 10) {           // ten at a time: each answer stays short
            const j = await lookup(todo.slice(i, i + 10));
            done += j.asked || 0; found += j.found || 0;
            flash($("netStatus"), `Looking up: ${fmt(done)} of ${fmt(todo.length)} · ${fmt(found)} named`);
          }
          await load();
          flash($("netStatus"), `${fmt(found)} of ${fmt(todo.length)} network${todo.length === 1 ? "" : "s"} named: check them, then Save.`, "ok");
        } catch (e) { flash($("netStatus"), `Look-up stopped: ${window.LGLoader.errorText(e)}`, "bad"); }
        finally { busy(b, false); lookAllButton(); }
      });
      $("netStatus").after(b);
    }
    b.hidden = false; b.replaceChildren(el("span", null, `Look up all (${fmt(n)} not identified)`));
  }

  function renderTypes(tb) {
    const thead = $("netEdTable").querySelector("thead tr");
    thead.replaceChildren(...["Type (sector)", "Key", "Word in Demo mode", "Networks", "Origin"].map((h) => el("th", null, h)));
    const q = $("netEdSearch").value.trim().toLowerCase();
    for (const t of typeList.filter((t) => !q || `${t.label} ${t.key} ${t.alias}`.toLowerCase().includes(q))) {
      const tr = el("tr"), n = rows.filter((x) => x.type === t.key).length;
      const origin = el("td"); origin.append(t.builtin ? pill("Built-in", "info") : pill(`Added${t.by ? ` by ${t.by}` : ""}${t.added ? `, ${t.added}` : ""}`, "ok"));
      tr.append(el("td", "dz-name", t.label), el("td", "mono muted", t.key), el("td", null, t.alias), el("td", "num mono", fmt(n)), origin);
      tb.append(tr);
    }
  }
  // ---- Settings: the Constituent column picks the constituency (the user's design, 2026-11-21: one picker). Each
  // network is Not in, The whole network (its AS number is saved) or Some address blocks (its /24 blocks with records
  // are listed in an expansion row under it, the chosen ones first, kept until unticked, plus Add a block; the ticked
  // ones are saved as address ranges). settings.js holds the choice
  // (window.LGConstituency) and saves it with Apply settings; address-blocks.js lists the blocks (window.LGBlocks).
  const CHOICES = [["out", "Not in"], ["whole", "The whole network"], ["some", "Some address blocks"]];
  const openRows = new Set();           // networks whose blocks are shown (kept while the table is drawn again)
  let selfChange = false;               // our own change: this row is already right, the table is not drawn again
  const blocksText = (C, asn) => (window.LGBlocks ? window.LGBlocks.chosenText(C.picked(asn).size, C.blockCount(asn))
    : `${fmt(C.picked(asn).size)} chosen`);
  function grow() {                     // the table's scroll area grows while a network's blocks are open
    $("netEdTable").closest(".net-table")?.classList.toggle("nb-grow", !!$("netEdTable").querySelector("tr.nb-row"));
  }
  function own(fn) { selfChange = true; try { fn(); } finally { selfChange = false; } lastKey = window.LGConstituency.key(); }
  function constituentCell(x, tr, C) {
    const td = el("td", "dz-act nb-cell"), name = x.name || `AS${x.asn}`;
    if (!C.writable()) {                // read only: the choice in words, no controls
      return { td, sync() {
        const s = C.state(x.asn);
        tr.classList.toggle("dz-constituent", s !== "out");
        td.replaceChildren(el("span", s === "out" ? "muted" : null,
          s === "whole" ? "The whole network" : s === "some" ? `Some address blocks: ${blocksText(C, x.asn)}` : "Not in"));
      } };
    }
    const sel = el("select", "nb-pick lg-enhance"); sel.dataset.nbSel = x.asn;
    sel.setAttribute("aria-label", `AS${x.asn} ${name}: in your constituency`);
    sel.title = "Your constituency: all of Looking Glass then shows only these networks and blocks (Apply settings, at the bottom)";
    for (const [v, t] of CHOICES) { const o = el("option", null, t); o.value = v; sel.append(o); }
    const tog = el("button", "lg-btn sm nb-toggle"); tog.type = "button"; tog.setAttribute("aria-controls", `nbPanel${x.asn}`);
    td.append(sel, tog);
    let prow = null;
    const sync = () => {
      const s = C.state(x.asn), open = s === "some" && openRows.has(x.asn);
      sel.value = s;
      tr.classList.toggle("dz-constituent", s !== "out");
      tog.hidden = s !== "some";
      tog.setAttribute("aria-expanded", String(open));
      tog.replaceChildren(el("span", null, blocksText(C, x.asn)), el("span", "nb-caret", open ? "Hide blocks" : "Show blocks"));
      if (open && !prow && window.LGBlocks) {
        const ctl = window.LGBlocks.panel({
          asn: x.asn, name,
          picked: () => C.picked(x.asn), isChosen: (blk) => C.isChosen(blk), info: (blk) => C.info(blk),
          toggle: (blk, on, inf) => { own(() => C.toggleBlock(x.asn, blk, on, inf)); tog.firstChild.textContent = blocksText(C, x.asn); },
          onClose: () => { openRows.delete(x.asn); sync(); tog.focus(); },
        });
        prow = el("tr", "nb-row"); const c = el("td"); c.colSpan = 8; c.append(ctl.node); prow.append(c);
        tr.after(prow);
      } else if (!open && prow) { prow.remove(); prow = null; }
      grow();
    };
    sel.addEventListener("change", () => {
      const v = sel.value, wasSome = C.isSome();
      if (v === "some") openRows.add(x.asn); else openRows.delete(x.asn);
      own(() => C.setState(x.asn, v));
      // switching from the whole country to chosen networks shows every remembered choice: the table is drawn again,
      // and the focus stays on this network's choice
      if (!wasSome && C.isSome()) { render(); $("netEdTable").querySelector(`select[data-nb-sel="${x.asn}"]`)?.focus(); return; }
      sync();
    });
    // the row's toggle (aria-expanded): shows or hides the blocks; the focus stays on it
    tog.addEventListener("click", () => { if (openRows.has(x.asn)) openRows.delete(x.asn); else openRows.add(x.asn); sync(); });
    return { td, sync };
  }

  function render() {
    if (!isRead) return;                         // never "No networks yet." for a list that was not read
    for (const b of document.querySelectorAll("[data-net]")) b.setAttribute("aria-selected", String(b.dataset.net === view));
    const tb = $("netEdTable").querySelector("tbody"); tb.replaceChildren(); grow();
    $("netTypeFilter").hidden = view === "types";
    if (view === "types") { renderTypes(tb); return; }
    const C = RO ? window.LGConstituency : null;      // Settings: this list also picks the constituency (settings.js)
    $("netEdTable").querySelector("thead tr").replaceChildren(...[["AS number"], ["Company name"], ["Type"], ["Note"], ["Registry holder"],
      [eventsDay ? `Records on ${dayText(eventsDay)}` : "Records", "num"], ["Status"],
      [C ? "Constituent" : "", "dz-act"]].map(([h, c]) => el("th", c || null, h)));
    const recTh = $("netEdTable").querySelector("thead th.num");
    if (recTh) recTh.title = eventsDay ? `Records with this network on either side on ${dayText(eventsDay)}, the day the map shows (both platforms, before the constituency)`
      : "That day's reports are not loaded yet: the records are not known";
    lastKey = C ? C.key() : "";
    const q = $("netEdSearch").value.trim().toLowerCase().replace(/^as/, ""), tf = $("netTypeFilter").value;
    // a search looks through every network, whatever the tab: a reviewed one is found and edited the same way
    const shown = rows.filter((x) => (q || view === "all" || (view === "todo" ? !x.reviewed : x.reviewed)) && (!tf || x.type === tf)
      && (!q || x.asn.includes(q) || x.name.toLowerCase().includes(q) || (x.holder || "").toLowerCase().includes(q) || (TYPES[x.type] || x.type).toLowerCase().includes(q)));
    if (!shown.length) {
      const tr = el("tr", "dz-empty"), td = el("td", null, q || tf ? "No network matches." : view === "todo" ? "Nothing to review: every network has been checked. " : "No networks yet.");
      // a fresh install: the list is built by Identify networks (Settings, admins), never by itself, since it sends the AS
      // numbers to PeeringDB and RIPEstat (2026-11-13: the empty card did not say how to fill it)
      if (!q && !tf && !rows.length) {
        const idb = $("btnIdentify");
        td.textContent = idb ? "No networks yet. Identify networks looks up the company name and type of every network in the reports loaded (only AS numbers are sent, to PeeringDB and RIPEstat): "
          : "No networks yet. An administrator fills this list with Settings → Identify networks, once the first reports are in.";
        if (idb) { const b = el("button", "lg-btn sm", "Identify networks"); b.type = "button"; b.addEventListener("click", () => idb.click()); td.append(b); }
      }
      if (!q && !tf && view === "todo" && rows.length) {
        td.append(el("span", "muted", "Every network stays editable (a company renames or rebrands): "));
        const b = el("button", "lg-btn sm", "Show every network"); b.type = "button"; b.addEventListener("click", () => { view = "all"; render(); }); td.append(b);
      }
      td.colSpan = 8; tr.append(td); tb.append(tr); return;
    }
    for (const x of shown.slice(0, 300)) {
      const tr = el("tr");
      if (RO) {                                     // read-only: the values, no inputs or Save
        const st = el("td"); st.append(x.reviewed ? pill("Reviewed", "ok") : pill("Not reviewed", "warn"));
        if (x.reviewed && (x.by || x.updated)) st.append(window.lgWhole(el("small", "dz-by", `${x.by || ""}${x.updated ? ` · ${x.updated}` : ""}`)));
        // the Constituent column: Not in / The whole network / Some address blocks (applied with Apply settings)
        const cell = C ? constituentCell(x, tr, C) : { td: el("td", "dz-act"), sync: () => {} };
        // a network in the reports not looked up yet (Identify networks): listed for review, without a name
        const nm = x.identified === false && !x.name ? el("td", "dz-w-name muted", "not identified yet") : el("td", "dz-w-name", x.name);
        tr.append(el("td", "mono dz-name", `AS${x.asn}`), nm, el("td", null, TYPES[x.type] || x.type), el("td", "muted", x.note || "–"),
          el("td", "dz-seen", `${x.holder || "–"}${x.country ? ` (${x.country})` : ""}`), el("td", "num mono", recs(x.events)), st, cell.td);
        tb.append(tr); cell.sync(); continue;
      }
      const name = el("input", "dz-input"); name.value = x.name; name.maxLength = 80; name.setAttribute("aria-label", `Company name for AS${x.asn}`);
      if (x.identified === false && !x.name) name.placeholder = canLookup ? "not identified yet: Look up all, or type the name" : "not identified yet: type the name";
      const type = el("select", "dz-input lg-enhance"); type.setAttribute("aria-label", `Type of AS${x.asn}`);
      for (const t of typeList) { const o = el("option", null, t.label); o.value = t.key; type.append(o); }
      type.value = TYPES[x.type] ? x.type : "unknown";
      const note = el("input", "dz-input"); note.value = x.note || ""; note.maxLength = 200; note.placeholder = "optional note"; note.setAttribute("aria-label", `Note for AS${x.asn}`);
      const save = el("button", "lg-btn sm", ""); save.type = "button"; save.append(el("span", null, "Save")); save.disabled = true; save.title = "Change the name, type or note to save";
      const status = el("td");
      const showStatus = () => status.replaceChildren(x.reviewed ? pill("Reviewed", "ok") : pill("Not reviewed", "warn"),
        x.reviewed && (x.by || x.updated) ? window.lgWhole(el("small", "dz-by", `${x.by || ""}${x.updated ? ` · ${x.updated}` : ""}`)) : "");
      showStatus();
      const dirty = () => {
        const changed = !(name.value.trim() === x.name && type.value === x.type && note.value.trim() === (x.note || ""));
        // a network not reviewed yet can be saved as it is: Save is how a person accepts a looked-up name and type
        // (2026-11-13: after Look up all, Save stayed greyed out until something was changed)
        const accept = !x.reviewed && !!name.value.trim();
        save.disabled = !(changed || accept); save.classList.toggle("primary", changed || accept); tr.classList.toggle("dz-dirty", changed);
        save.title = changed ? "Save this network (it is then marked reviewed)"
          : accept ? "Accept this name and type: the network is then marked reviewed" : "Change the name, type or note to save";
      };
      for (const i of [name, type, note]) { i.addEventListener("input", dirty); i.addEventListener("change", dirty); }
      dirty();                                      // a network not reviewed yet: Save is ready as soon as the row shows
      // Save all takes each row as it is on screen, a name corrected by hand included
      rowInputs.set(x.asn, () => ({ name: name.value.trim(), type: type.value, note: note.value.trim() }));
      name.addEventListener("keydown", (e) => { if (e.key === "Enter" && !save.disabled) save.click(); });
      note.addEventListener("keydown", (e) => { if (e.key === "Enter" && !save.disabled) save.click(); });
      save.addEventListener("click", async () => {
        busy(save, true, "Saving…");
        try {
          const r = await fetch("/api/networks/entry", { method: "POST", headers: hdr(true), body: JSON.stringify({ asn: x.asn, name: name.value.trim(), type: type.value, note: note.value.trim() }) });
          const j = await r.json().catch(() => ({}));
          if (!r.ok) throw new Error(j.error || `Refused (${r.status})`);
          Object.assign(x, { name: name.value.trim(), type: type.value, note: note.value.trim(), reviewed: true, by: "you", updated: new Date().toISOString().slice(0, 10) });
          busy(save, false); dirty(); showStatus(); status.prepend(pill("Saved ✓", "ok")); counts(); saveAllButton();
          tr.classList.add("dz-saved"); setTimeout(() => tr.classList.remove("dz-saved"), 1500);
        } catch (e) { busy(save, false); save.disabled = false; status.replaceChildren(pill(window.LGLoader.errorText(e, true), "bad")); }
      });
      const td = (node, cls) => { const c = el("td", cls || null); c.append(node); return c; };
      const act = td(save, "dz-act");
      tr.append(el("td", "mono dz-name", `AS${x.asn}`), td(name, "dz-w-name"), td(type, "dz-w-type"), td(note, "dz-w-note"),
        el("td", "dz-seen", `${x.holder || "–"}${x.country ? ` (${x.country})` : ""}`), el("td", "num mono", recs(x.events)), status, act);
      tb.append(tr);
    }
    if (shown.length > 300) { const tr = el("tr", "dz-empty"), td = el("td", null, `Showing 300 of ${fmt(shown.length)}: search or choose a type to narrow the list.`); td.colSpan = 8; tr.append(td); tb.append(tr); }
  }
  for (const b of document.querySelectorAll("[data-net]")) b.addEventListener("click", () => { view = b.dataset.net; render(); });
  $("netEdSearch").addEventListener("input", render);
  $("netTypeFilter").addEventListener("change", render);
  window.LGBack?.keep("networks", () => ({ view, type: $("netTypeFilter").value }), (v) => {
    if (window.LGBack.known("net", v?.view)) view = v.view;
    typeWanted = v?.type || "";                         // setTypes takes it only if it is one of its types
  });

  // a sector the list does not cover: add it (then it can be chosen for any network, here and in Settings)
  if (!RO) $("netTypeOpen").addEventListener("click", () => {
    const p = $("netTypePanel"), open = p.hidden;
    p.hidden = !open; $("netTypeOpen").setAttribute("aria-expanded", String(open)); $("netTypeOpen").classList.toggle("active", open);
    if (open) $("netTypeLabel").focus();
  });
  $("netTypeAdd").addEventListener("click", async () => {
    const btn = $("netTypeAdd"), msg = $("netTypeMsg"), label = $("netTypeLabel").value.trim();
    if (!label) { flash(msg, "Give the type a name first.", "warn"); $("netTypeLabel").focus(); return; }
    busy(btn, true, "Adding…");
    try {
      const r = await fetch("/api/networks/types", { method: "POST", headers: hdr(true), body: JSON.stringify({ label, alias: $("netTypeAlias").value.trim() }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `Refused (${r.status})`);
      setTypes(j.types); render();
      flash(msg, `Added “${label}” ✓ It can now be chosen for any network.`, "ok");
      $("netTypeLabel").value = ""; $("netTypeAlias").value = "";
    } catch (e) { flash(msg, window.LGLoader.errorText(e, true), "bad"); }
    finally { busy(btn, false); }
  });
  $("netTypeLabel").addEventListener("keydown", (e) => { if (e.key === "Enter") $("netTypeAdd").click(); });
  $("netTypeAlias").addEventListener("keydown", (e) => { if (e.key === "Enter") $("netTypeAdd").click(); });
  // the page's logo stays until this card has its data (LGLoader.wait, 2026-11-15)
  (window.LGLoader?.wait || ((p) => p))(load())
    .catch((e) => { console.error("Network names could not be loaded:", e); flash($("netStatus"), `Could not load: ${window.LGLoader.errorText(e)}`, "bad"); $("cardNets").hidden = false; });
  // Settings: redraw the choices when the constituency changes elsewhere (the Constituency card's mode, Undo changes, the
  // blocks' counts arriving), only when it did; a change made in this table updates its own row
  if (RO && window.LGConstituency) window.LGConstituency.onChange(() => {
    if (!selfChange && rows.length && view !== "types" && window.LGConstituency.key() !== lastKey) render();
  });
})();
