/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Settings (both platforms): country and constituency.
   /settings?for=comms      opened from network communications: only the constituency (the map does not use a country)
   /settings?for=services   opened from publicly accessible / vulnerable services: country and constituency
   /settings                from the intro page: both */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Math.round(n || 0).toLocaleString("en-US");
  // texts by character: the order a sort has without a function: AS numbers are texts here, saved and wanted alike
  const byText = (a, b) => { if (a < b) return -1; return a > b ? 1 : 0; };
  const titleCase = (s) => (s || "").toLowerCase().replace(/(^|[\s-])\w/g, (c) => c.toUpperCase());
  const TYPE_NAMES = { isp: "Telco / ISP", bank: "Bank", finance: "Bank", education: "University / research", government: "Government", enterprise: "Enterprise",
    cloud: "Cloud / CDN", hosting: "Hosting", datacentre: "Data centre", ixp: "Exchange", unknown: "Other", private: "Other" };
  const SUFFIXES = [" REGION", " PROVINCE", " STATE", " GOVERNORATE", " COUNTY", " DISTRICT", " PREFECTURE", " DEPARTMENT", " WILAYA", " ATOLL"];
  const norm = (n) => { let s = String(n || "").normalize("NFKD").replace(/[̀-ͯ]/g, "").toUpperCase().trim(); for (const x of SUFFIXES) if (s.endsWith(x)) s = s.slice(0, -x.length).trim(); return s; };
  const FOR = new URLSearchParams(location.search).get("for") || "";
  // the constituency (the user's design, 2026-11-21: one picker, in Network names & types): chosen = whole networks
  // (AS numbers), someNets + picks = networks with some of their address blocks ticked, others = the "Other address
  // ranges" list (#cidrs) with the rest. Saved as before: AS numbers and address ranges (CIDRs), with Apply settings.
  // A chosen block stays in its network's row until it is unticked, with or without records (r90).
  let data = null, chosen = new Set(), someNets = new Set(), picks = new Map(), mode = "all", shapes = null, saved = null;
  let others = [];
  // address_blocks.py: blocks per network; saved range -> its network (yesterday, else any day in memory); per range,
  // what the reports hold (info: {asn, nets: {asn: records yesterday}, part, exact, seen})
  let blockInfo = { counts: null, owners: {}, info: {} };
  const plural = (n, one, many) => `${fmt(n)} ${n === 1 ? one : (many || `${one}s`)}`;
  const uniqSorted = (list) => [...new Set(list.map(String))].sort(byText);
  try { sessionStorage.removeItem("lg.settingsToken"); } catch { /* the settings token is gone (2026-11-11) */ }

  // ---------------- which settings this page shows
  if (FOR === "comms") {
    $("cardCountry").hidden = true;
    $("stScope").textContent = "Settings · network communications (constituency)";
    document.title = "Looking Glass · Settings · network communications";
  } else if (FOR === "services") {
    $("stScope").textContent = "Settings · publicly accessible / vulnerable services (country and constituency)";
  }

  async function load() {
    const r = await fetch("/api/settings", { cache: "no-store" }), d = await r.json();
    if (!r.ok) throw new Error(d.error || `Looking Glass answered ${r.status}`);      // a refusal never takes the place of the settings
    data = d;
    Object.assign(TYPE_NAMES, data.type_labels || {});          // every network type, the ones this site added included
    const s = data.settings;
    saved = { country: s.country, timezone: s.timezone || "", networks: [...s.networks].map(String).sort(byText), cidrs: uniqSorted(s.cidrs),
      ops_start: s.ops_start || "", ops_missing: s.ops_missing || "wait" };
    fillOps(saved);
    // which saved ranges are a network's address blocks, and how many blocks each network has (administrators only)
    if (data.writable && window.LGBlocks) {
      try { const b = await window.LGBlocks.summary(); blockInfo = { counts: b.counts || {}, owners: b.owners || {}, info: b.info || {} }; }
      catch (e) { console.warn("The address blocks could not be read:", e); }
    }
    mode = s.restricted ? "some" : "all";
    applySaved(saved.networks, saved.cidrs);
    // continent first, then its countries (2026-11-15: every country in the world)
    const conts = (data.continents && data.continents.length) ? data.continents : [...new Set(data.countries.map((c) => c.continent).filter(Boolean))];
    const cs = $("continent"); cs.replaceChildren();
    for (const k of conts) { const o = el("option", null, k); o.value = k; cs.append(o); }
    cs.closest("label").hidden = !conts.length;          // an older region-map index without continents: one list
    const mine = data.countries.find((c) => c.iso2 === s.country);
    cs.value = (mine && mine.continent) || conts[0] || "";
    fillCountries(s.country);
    fillZones(s.timezone);
    access();
    if ($("opsHour")) opsEnable();
    setMode(mode); await renderCountry(); refresh(); void opsStatus();
    const unknown = data.networks.filter((n) => /^AS\d+$/.test(n.name)).length;
    $("unknownCount").textContent = unknown ? `· ${unknown} unidentified` : "";
  }

  function countryLabel(c) {
    return `${c.country} · ${c.regions ? window.LGShare.count(c.regions, "region") : c.kind === "whole" ? "the whole country as one area" : "no region map"}`;
  }
  function fillCountries(pick) {
    const cont = $("continent").value, sel = $("country"); sel.replaceChildren();
    const list = data.countries.filter((c) => !cont || !c.continent || c.continent === cont);
    for (const c of list) { const o = el("option", null, countryLabel(c)); o.value = c.iso2; sel.append(o); }
    sel.value = list.some((c) => c.iso2 === pick) ? pick : (list[0] || {}).iso2 || "";
  }

  // ---------------- Identify networks: background look-up with a progress window
  let idTimer = null;
  function idShow(on) { $("idModal").hidden = !on; $("idBack").hidden = !on; if (on) $("idClose").focus(); }
  function idRender(st) {
    const pct = st.total ? Math.round((100 * st.done) / st.total) : (st.state === "done" ? 100 : 0);
    $("idBar").style.width = `${pct}%`; $("idBar").parentElement.setAttribute("aria-valuenow", String(pct));
    for (const [id, k] of [["idDone", "done"], ["idTotal", "total"], ["idAdded", "added"], ["idKnown", "known"], ["idFailed", "failed"]]) $(id).textContent = fmt(st[k]);
    $("idNow").textContent = st.state === "running" ? (st.current ? `Now: ${st.current}` : "Starting…") : "";
    const log = $("idLog"); log.replaceChildren(...(st.log || []).map((l) => el("li", null, l))); log.scrollTop = log.scrollHeight;
    $("idMsg").textContent = st.message || "";
    $("idMsg").className = "id-msg" + (st.state === "failed" ? " bad" : st.state === "done" ? " good" : "");
    $("idTitle").textContent = st.state === "running" ? "Identifying networks…" : st.state === "failed" ? "Identifying networks: stopped" : "Networks identified";
  }
  async function idPoll() {
    clearTimeout(idTimer);
    let st; try { st = await (await fetch("/api/asns/identify", { cache: "no-store" })).json(); } catch { idTimer = setTimeout(idPoll, 2000); $("btnIdentify").disabled = false; return; }
    idRender(st);
    $("btnIdentify").disabled = false;         // polling (a click shows the progress again) or over (a click starts a new job)
    if (st.state === "running") idTimer = setTimeout(idPoll, 1000);
    else {
      idTimer = null;                          // done, failed or stopped: no job to resume (review 2026-11-13)
      if (st.state === "done" || st.state === "stopped") {
        // the choices not applied yet stay as they were
        const keep = { c: new Set(chosen), s: new Set(someNets), p: new Map([...picks].map(([a, v]) => [a, new Set(v)])), o: [...others], m: mode };
        try { await load(); } catch (e) {           // the job is over; only the list on the page is the old one
          $("idMsg").className = "id-msg bad";
          $("idMsg").textContent = `${st.message ? `${st.message} ` : ""}Could not load the new names; reload the page. ${window.LGLoader.errorText(e)}`;
        }
        chosen = keep.c; someNets = keep.s; picks = keep.p; others = keep.o; drawOthers(); setMode(keep.m);
      }
    }
  }
  $("btnIdentify").addEventListener("click", async () => {
    // a job already running: show its progress window again (closing it never stopped the polling), never a second start (review 2026-11-13)
    if (idTimer) { idShow(true); return; }
    const btn = $("btnIdentify"); btn.disabled = true;      // until the job is polled or has failed
    idShow(true); idRender({ state: "running", total: 0, done: 0, added: 0, known: 0, failed: 0, current: "", log: [], message: "" });
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
    try {
      const r = await fetch("/api/asns/identify", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: "{}" });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { btn.disabled = false; idRender({ state: "failed", total: 0, done: 0, added: 0, known: 0, failed: 0, log: [], message: j.error || `Refused (${r.status}).` }); return; }
    } catch (e) { btn.disabled = false; idRender({ state: "failed", total: 0, done: 0, added: 0, known: 0, failed: 0, log: [], message: `Could not start: ${window.LGLoader.errorText(e, true)}` }); return; }
    window.LGLoader.later(idPoll());         // quiet: a lost answer is asked for again in 2 seconds
  });
  $("idClose").addEventListener("click", () => idShow(false));
  $("idBack").addEventListener("click", () => idShow(false));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !e.defaultPrevented && !$("idModal").hidden) { e.preventDefault(); idShow(false); } });
  function access() {
    const box = $("access");
    $("cidrsAdd").hidden = !data.writable;        // read only: the other address ranges are shown, not changed
    drawOthers();
    if (data.writable) { box.hidden = true; return; }
    box.hidden = false; box.replaceChildren();
    box.append(document.createTextNode("Read only: changing settings needs an account with the Settings permission (administrators)."));
  }

  // ---------------- region names as Shadowserver spells them: the administrator's matches (region_matches.py)
  async function setMatch(iso, name, target, btn) {
    if (btn) btn.disabled = true;
    try {
      const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
      const r = await fetch("/api/settings/region-matches", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ country: iso, name, target }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
      await renderCountry();
    } catch (e) {
      const h = $("matchHint"); h.textContent = `Not saved: ${window.LGLoader.errorText(e, true)}`; h.classList.add("bad");
      if (btn) btn.disabled = false;
    }
  }
  function matchCell(x, iso, regionName, rm) {
    const td = el("td", "st-matchcell");
    if (!data.writable || !rm || !x.r) { td.textContent = x.status === "chosen" ? "your choice" : ""; return td; }
    if (x.status === "map") { td.append(el("span", "muted", "the map's own name")); return td; }
    if (x.status === "country") { td.append(el("span", "muted", "the country's name")); return td; }
    if (x.status === "chosen") {
      td.append(el("span", null, "your choice "));
      const undo = el("button", "pill-btn", "Undo"); undo.type = "button";
      undo.title = `Forget that "${x.r}" means ${regionName(x.hit || "__country__")}`;
      undo.addEventListener("click", () => setMatch(iso, x.r, "", undo)); td.append(undo); return td;
    }
    // not matched: the suggestion, or a choice of region, or "the country itself"
    if (x.suggestion) {
      const use = el("button", "lg-btn primary st-use", `Use ${regionName(x.suggestion)}`); use.type = "button";
      use.title = `Count "${x.r}" as ${regionName(x.suggestion)} (similarity ${Math.round((x.score || 0) * 100)}%)`;
      use.addEventListener("click", () => setMatch(iso, x.r, x.suggestion, use)); td.append(use);
    }
    const pick = el("select", "st-pick lg-enhance"); pick.setAttribute("aria-label", `Choose the region for ${x.r}`);
    pick.append(el("option", null, x.suggestion ? "or choose…" : "Choose the region…"));
    const c = el("option", null, "The country itself (region unknown)"); c.value = "__country__"; pick.append(c);
    for (const r of rm.regions || []) { const o = el("option", null, window.LGRegions ? window.LGRegions.shortName(r.name) : r.name); o.value = r.key; pick.append(o); }
    pick.addEventListener("change", () => { if (pick.value) void setMatch(iso, x.r, pick.value, pick); });
    td.append(pick);
    return td;
  }

  // ---------------- country
  // a part of it that could not be read: said, with Retry (which asks for both again)
  function lostLine(node, text) {
    const again = el("button", "pill-btn", "Retry"); again.type = "button";
    again.addEventListener("click", async () => {
      again.disabled = true; await renderCountry();
      window.LGLoader.focusOn($("previewLost")?.querySelector("button") || $("matchHint").querySelector("button") || document.querySelector(".st-match h3"), again);
    });
    node.classList.add("bad"); node.setAttribute("role", "status"); node.replaceChildren(text, " ", again);
  }
  let countrySeq = 0;
  const showCountry = () => window.LGLoader.later(renderCountry(), (words) => lostLine($("matchHint"), `Could not show the country: ${words}`));
  async function renderCountry() {
    const mine = ++countrySeq;
    const iso = $("country").value, info = data.countries.find((c) => c.iso2 === iso) || {};
    const hasMap = !!(info.regions || info.kind);
    $("countryMeta").textContent = info.regions ? `${info.regions} first-level regions · ${info.continent || ""}`.replace(/ · $/, "")
      : info.kind === "whole" ? "Drawn as one area: the open data has no first-level regions for it, so every record counts for the whole country"
      : "No map available for this country: its records are still counted";
    const svg = $("preview"); svg.replaceChildren(); svg.removeAttribute("hidden"); shapes = null;
    // the map's place shows the loading line until its regions are in (2026-11-15: an empty map showed)
    for (const id of ["previewWait", "previewLost"]) document.getElementById(id)?.remove();
    let wait = null;
    if (hasMap) {
      wait = el("p", "lg-loading", `Loading the map of ${info.country || iso}…`); wait.id = "previewWait";
      svg.before(wait); svg.style.visibility = "hidden";
    }
    let got = null, lostMap = "";
    if (hasMap) {
      try {
        const r = await fetch(`/static/data/adm1/${iso}.json`);
        if (!r.ok && r.status !== 404) throw new Error(`Looking Glass answered ${r.status}`);
        if (r.ok) got = await r.json();             // 404: a country without a map
      } catch (e) { lostMap = `Could not load the map: ${window.LGLoader.errorText(e)}`; }
    }
    if (mine !== countrySeq) return;           // another country was picked meanwhile: its own call draws the map (review 2026-11-13)
    wait?.remove(); svg.style.visibility = "";
    if (lostMap) {                             // in the map's place
      const said = el("p", "st-hint"); said.id = "previewLost"; lostLine(said, lostMap);
      svg.before(said); svg.setAttribute("hidden", "");
    }
    shapes = got;
    const keys = shapes ? Object.keys(shapes.regions) : [];
    const country = norm(info.country || "");
    // report region names -> map regions through the map's names, ISO names and aliases (static/js/regions.js)
    const resolve = shapes && window.LGRegions ? window.LGRegions.index(shapes, {}, (data.region_same || {})[iso])
      : (r) => { const k = norm(r); return keys.find((x) => x === k) || keys.find((x) => x.replace(/[^A-Z]/g, "") === k.replace(/[^A-Z]/g, "")) || null; };
    const shortName = (k) => {
      const name = shapes?.regions[k]?.name || titleCase(k);      // no map file: the key
      return window.LGRegions ? window.LGRegions.shortName(name) : name;
    };
    const whole = !!(shapes && shapes.whole);
    // what each report name matched, from the server (region_matches.py): the map's own names, the administrator's
    // choices, the country itself, or nothing yet with the closest region suggested (2026-11-15)
    let rm = null, lostMatch = "";
    try {
      const r = await fetch(`/api/settings/region-matches?country=${encodeURIComponent(iso)}`, { cache: "no-store" });
      if (!r.ok && r.status !== 403) throw new Error(`Looking Glass answered ${r.status}`);
      if (r.ok) rm = await r.json();                // 403: read only, matched here by the map's own names
    } catch (e) { lostMatch = `Could not load the matches: ${window.LGLoader.errorText(e)}`; }
    if (mine !== countrySeq) return;
    const rows = rm && Array.isArray(rm.rows) ? rm.rows.map((x) => ({ r: x.name, n: x.records, status: x.status, suggestion: x.suggestion, score: x.score,
        unknown: !whole && x.target === "__country__", hit: x.target && x.target !== "__country__" ? x.target : (whole && shapes ? Object.keys(shapes.regions)[0] : null) }))
      : data.data_regions.map(([r, n]) => {
        const unknown = !whole && (window.LGRegions ? window.LGRegions.isCountry(r, { ...info, regionNames: window.LGRegions.regionNames(shapes) }) : (!r || norm(r) === country));
        return { r, n, unknown, hit: unknown || !shapes ? null : resolve(r), status: "map" };
      });
    const perRegion = new Map(); for (const x of rows) if (x.hit) perRegion.set(x.hit, (perRegion.get(x.hit) || 0) + x.n);
    const tb = $("matchTable").querySelector("tbody"); tb.replaceChildren();
    const regionName = (k) => (k === "__country__" ? "the country itself (region unknown)" : shapes && shapes.regions[k] ? shortName(k) : k);
    const unread = lostMap && !rm;             // neither the map nor the matches: nothing is known about a name
    for (const x of rows) {
      const tr = el("tr");
      tr.append(el("td", null, x.r ? titleCase(x.r) : "(empty)"), el("td", "mono", fmt(x.n)),
        el("td", x.unknown || unread ? "" : x.hit ? "ok" : "no", x.unknown ? "Region unknown (country only)" : x.hit ? shortName(x.hit) : unread ? "–" : "not on this map"));
      tr.append(matchCell(x, iso, regionName, rm));
      tb.append(tr);
    }
    const known = rows.filter((x) => !x.unknown), matched = known.filter((x) => x.hit).length;
    $("matchHint").classList.remove("bad");
    $("matchHint").textContent = !data.data_regions.length ? "No records loaded yet for yesterday."
      : matched === 0 && known.length && (lostMap || lostMatch) ? ""      // not read: nothing is said about another country
      : matched === 0 && known.length
        ? `${known.length === 1 ? "The one region in yesterday's reports is not" : `None of the ${known.length} regions in yesterday's reports are`} on ${info.country}'s map: the reports seem to be for another country. The map will still be shown, with a note asking to select the right country.`
        : `${matched} of ${known.length === 1 ? "1 region" : `${known.length} regions`} in yesterday's reports ${matched === 1 ? "is" : "are"} drawn on this country's map${known.length - matched ? `; ${known.length - matched} ${known.length - matched === 1 ? "is" : "are"} not (their records still count in the region list)` : ""}.`;
    if (lostMatch) lostLine($("matchHint"), lostMatch);
    if (!shapes) return;
    const [x0, y0, x1, y1] = shapes.bbox, W = svg.clientWidth || 400, H = svg.clientHeight || 340;
    const kx = Math.cos((((y0 + y1) / 2) * Math.PI) / 180), s = Math.min((W - 20) / ((x1 - x0) * kx), (H - 20) / (y1 - y0));
    const ox = (W - (x1 - x0) * kx * s) / 2, oy = (H - (y1 - y0) * s) / 2, P = (lo, la) => [ox + (lo - x0) * kx * s, oy + (y1 - la) * s];
    const NS = "http://www.w3.org/2000/svg", hits = new Set(rows.map((x) => x.hit).filter(Boolean));
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    // every region is named: a label where it fits (regions with records first, then the largest), otherwise on hover
    const n = keys.length, size = n > 30 ? 8.5 : n > 15 ? 9.5 : 10.5, labels = [];
    for (const [k, reg] of Object.entries(shapes.regions)) {
      let d = "";
      for (const poly of reg.polys) for (const ring of poly) d += ring.map(([a, b], i) => { const [x, y] = P(a, b); return `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`; }).join("") + "Z";
      const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); p.setAttribute("class", hits.has(k) ? "hit" : "miss");
      const recs = perRegion.get(k) || 0;
      const t = document.createElementNS(NS, "title");
      t.textContent = `${shortName(k)}${reg.iso && reg.iso.length ? ` (${reg.iso.join(", ")})` : ""}${recs ? ` · ${window.LGShare.count(recs, "record")} yesterday` : ` · ${window.LGLoader.none(data.awaited, "no records yesterday", "short")}`}`;
      p.append(t); svg.append(p);
      const bb = p.getBBox(), lab = reg.label ? P(reg.label[0], reg.label[1]) : [bb.x + bb.width / 2, bb.y + bb.height / 2];
      labels.push({ x: lab[0], y: lab[1], lines: [shortName(k)], size, prio: (recs ? 1e9 + recs : 0) + bb.width * bb.height });
    }
    const L = window.LGRegions ? window.LGRegions.placeLabels(labels, { x0: 0, x1: W, y0: 0, y1: H }) : labels;
    for (const it of L) {
      const tx = document.createElementNS(NS, "text"); tx.setAttribute("x", it.x); tx.setAttribute("y", it.y + it.size * 0.35); tx.setAttribute("text-anchor", "middle");
      tx.style.fontSize = `${it.size}px`; tx.textContent = it.lines[0]; svg.append(tx);
    }
    $("countryMeta").textContent = `${keys.length} first-level regions · geoBoundaries ADM1 · ${L.length} labelled here, hover a region for any name`;
  }
  $("country").addEventListener("change", () => { fillZones(""); showCountry(); refresh(); });
  $("continent").addEventListener("change", () => { fillCountries(""); fillZones(""); showCountry(); refresh(); });
  // ---------------- time zone: the country's own zones (DR Congo has two), then UTC; a new country takes its usual zone
  function fillZones(pick) {
    const zs = (data.zones || {})[$("country").value] || [];
    const sel = $("tzone"); sel.replaceChildren();
    for (const z of zs) { const o = el("option", null, z.label); o.value = z.zone; sel.append(o); }
    sel.value = zs.some((z) => z.zone === pick) ? pick : (zs[0] || {}).zone || "UTC";
    window.LGSelect?.sync(sel);
    zoneMeta();
  }
  function zoneMeta() {
    const z = ((data.zones || {})[$("country").value] || []).find((x) => x.zone === $("tzone").value);
    $("tzoneMeta").textContent = !z ? "" : z.same_as_utc ? "Same as UTC today: times are shown in UTC only"
      : `Today ${z.offset}: 12:00 UTC is shown as ${String((12 + Math.floor(z.offset_minutes / 60) + 24) % 24).padStart(2, "0")}:${String(((z.offset_minutes % 60) + 60) % 60).padStart(2, "0")}, beside the UTC time`;
  }
  $("tzone").addEventListener("change", () => { zoneMeta(); refresh(); });

  // ---------------- constituency
  function setMode(m) {
    mode = m;
    for (const b of document.querySelectorAll(".st-mode button")) b.setAttribute("aria-pressed", String(b.dataset.mode === m));
    refresh();
  }
  for (const b of document.querySelectorAll(".st-mode button")) b.addEventListener("click", () => setMode(b.dataset.mode));
  const pickSet = (asn) => { if (!picks.has(asn)) picks.set(asn, new Set()); return picks.get(asn); };
  /** the saved AS numbers and ranges as the picker shows them: a range whose network is known (yesterday's blocks,
      else any day in memory: blockInfo.owners) is that network's chosen block (Some address blocks), with or without
      records; any other range goes to Other address ranges */
  function applySaved(nets, cidrs) {
    chosen = new Set(nets.map(String)); someNets = new Set(); picks = new Map();
    const other = [];
    for (const c of cidrs) {
      const a = blockInfo.owners[c];
      if (a && !chosen.has(String(a))) { someNets.add(String(a)); pickSet(String(a)).add(c); } else other.push(c);
    }
    others = other; drawOthers();
  }
  const allPicked = () => new Set([...someNets].flatMap((a) => [...(picks.get(a) || [])]));
  /** a network's chosen blocks: its own, and an exact block chosen in another network's row that it has records in
      too (a block two networks share is the same range, ticked in both rows) */
  function pickedOf(asn) {
    const a = String(asn), out = new Set(picks.get(a) || []);
    for (const r of allPicked()) { const i = blockInfo.info[r]; if (i && i.exact && i.nets && i.nets[a]) out.add(r); }
    return out;
  }
  // ---- Other address ranges: one row each with its remove button, and a box to add one (r90: was a text box)
  const NOT_SEEN = "not seen in the reports yet";
  function drawOthers(focusAt) {
    const ul = $("cidrsList"); if (!ul) return;
    const can = !!(data && data.writable);
    ul.replaceChildren();
    others.forEach((r, k) => {
      const li = el("li", "nb-chip"), i = blockInfo.info[r];
      li.append(el("span", "mono", r));
      if (!(i && i.asn)) li.append(el("span", "nb-recs", NOT_SEEN));
      if (can) {
        const x = el("button", "lg-btn sm nb-x", "×"); x.type = "button";
        x.setAttribute("aria-label", `Remove ${r}`); x.title = `Remove ${r}`;
        x.addEventListener("click", () => {
          others.splice(k, 1); drawOthers(k);
          $("cidrsMsg").textContent = `Removed ${r}. Apply settings, at the bottom, saves the change.`;
          refresh();
        });
        li.append(x);
      }
      ul.append(li);
    });
    if (!others.length) ul.append(el("li", "nb-empty muted", "No other address ranges."));
    const unseen = others.filter((r) => !(blockInfo.info[r] && blockInfo.info[r].asn)).length;
    $("cidrsNote").textContent = unseen ? `${plural(unseen, "range")} ${unseen === 1 ? "is" : "are"} ${NOT_SEEN}, so ${unseen === 1 ? "its" : "their"} network is not known: ${unseen === 1 ? "it stays" : "they stay"} here, chosen.` : "";
    if (focusAt != null) {                         // after a removal: the next remove button, else the box to add one
      const xs = ul.querySelectorAll("button.nb-x");
      (xs[Math.min(focusAt, xs.length - 1)] || $("cidrsNew"))?.focus();
    }
  }
  async function addOther() {
    const box = $("cidrsNew"), msg = $("cidrsMsg"), text = box.value.trim();
    if (!data || !data.writable) return;
    if (!window.LGBlocks.looksLikeRange(text)) {
      msg.textContent = text ? `Not an address range: ${text}. Type a range such as 198.51.100.0/22, or a single address.` : "Type an address range or a single address first.";
      box.focus(); return;
    }
    $("cidrsAddBtn").disabled = true;
    try {
      const { range } = await window.LGBlocks.check(text);   // written the standard way, as Apply settings keeps it
      if (others.includes(range) || allPicked().has(range)) { msg.textContent = `${range} is already chosen.`; return; }
      others.push(range); box.value = ""; drawOthers();
      msg.textContent = `Added ${range}. Apply settings, at the bottom, saves it.`;
      if (mode !== "some") setMode("some"); else refresh();
    } catch (e) { msg.textContent = window.LGLoader.errorText(e, true); }
    finally { $("cidrsAddBtn").disabled = false; box.focus(); }
  }
  $("cidrsAddBtn").addEventListener("click", addOther);
  $("cidrsNew").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); void addOther(); } });
  // the network list (Network names & types, net-editor.js) is where the constituency is chosen: its Constituent
  // column (Not in / The whole network / Some address blocks). Choosing there switches this card to "Only selected".
  window.LGConstituency = {
    _l: [],
    state(asn) {
      const a = String(asn);
      if (mode !== "some") return "out";
      return chosen.has(a) ? "whole" : someNets.has(a) ? "some" : "out";
    },
    has: (asn) => mode === "some" && chosen.has(String(asn)),
    isSome: () => mode === "some",
    writable: () => !!(data && data.writable),
    picked: pickedOf,
    isChosen: (blk) => allPicked().has(blk),
    info: (blk) => blockInfo.info[blk] || null,
    /** "3 of 120 blocks chosen": the blocks with records yesterday, and the chosen ones not among them */
    blockCount(asn) {
      if (!blockInfo.counts) return null;
      const a = String(asn), listed = (r) => { const i = blockInfo.info[r]; return !!(i && i.exact && i.nets && i.nets[a]); };
      return (blockInfo.counts[a] || 0) + [...pickedOf(a)].filter((r) => !listed(r)).length;
    },
    count: () => chosen.size,
    key: () => [mode, [...chosen].sort(byText).join(","), [...someNets].sort(byText).map((a) => `${a}:${(picks.get(a) || new Set()).size}`).join(","),
      blockInfo.counts ? "1" : "0", data && data.writable ? "w" : "r"].join("|"),
    setState(asn, s) {
      if (!data) return;
      const a = String(asn);
      chosen.delete(a); someNets.delete(a);
      if (s === "whole") chosen.add(a); else if (s === "some") someNets.add(a);
      if (mode !== "some" && s !== "out") setMode("some"); else refresh();
    },
    set(asn, on) { this.setState(asn, on ? "whole" : "out"); },
    /** tick (on) or untick a block in a network's row; inf: what the reports hold for it (address_blocks.py). Unticking
        removes the range wherever it was chosen (a shared block is one range) */
    toggleBlock(asn, blk, on, inf) {
      if (!data) return;
      const a = String(asn);
      if (on) {
        // the row it is ticked in is the network it is remembered under (Apply settings sends it: blockNetworks)
        if (!allPicked().has(blk)) { pickSet(a).add(blk); blockInfo.owners[blk] = a; }
        const old = blockInfo.info[blk];
        if (inf) blockInfo.info[blk] = { ...inf, nets: { ...((old && old.nets) || {}), ...(inf.nets || {}) } };
        if (others.includes(blk)) { others = others.filter((r) => r !== blk); drawOthers(); }
      } else for (const s of picks.values()) s.delete(blk);
      refresh();
    },
    onChange(fn) { this._l.push(fn); },
  };
  function tell() { for (const f of (window.LGConstituency && window.LGConstituency._l) || []) { try { f(); } catch { /* the other card */ } } }
  // adding an other address range chooses "Only selected networks and address ranges", like a choice in the list
  const cidrList = () => others.slice();
  const blockList = () => [...allPicked()];
  /** {range: AS number}: the row each chosen block was ticked or added in (sent with Apply settings) */
  const blockNetworks = () => Object.fromEntries([...someNets].flatMap((a) => [...(picks.get(a) || [])].map((r) => [r, a])));

  // ---------------- what would be applied, and whether it differs from what is in force
  function wanted() {
    return { country: $("country").value, timezone: $("tzone").value, networks: mode === "some" ? [...chosen].sort(byText) : [],
      cidrs: mode === "some" ? uniqSorted([...blockList(), ...cidrList()]) : [],
      ops_start: opsValue(), ops_missing: ($("opsMissing") && $("opsMissing").value) || "wait" };
  }

  // ---------------- Start of work (Operations start, schedule.py; 2026-12-11)
  // hour (Off, 00-23) and minutes (every 5; a saved time between them, such as 07:32, is added) as the page's own
  // drop-downs, 24-hour
  const pad2 = (n) => String(n).padStart(2, "0");
  function opsValue() {
    const h = $("opsHour"), m = $("opsMin");
    return h && h.value ? `${h.value}:${m.value || "00"}` : "";
  }
  function opsLists(start) {
    const h = $("opsHour"), m = $("opsMin");
    if (!h) return;
    const [sh, sm] = /^\d\d:\d\d$/.test(start || "") ? start.split(":") : ["", "00"];
    h.replaceChildren(Object.assign(el("option", null, "Off"), { value: "" }));
    for (let i = 0; i < 24; i++) h.append(Object.assign(el("option", null, pad2(i)), { value: pad2(i) }));
    const mins = new Set(Array.from({ length: 12 }, (_, i) => pad2(i * 5)));
    mins.add(sm);
    m.replaceChildren(...[...mins].sort(byText).map((v) => Object.assign(el("option", null, v), { value: v })));
    h.value = sh; m.value = sm;
    opsEnable();
    window.LGSelect?.sync(h); window.LGSelect?.sync(m);
  }
  function opsEnable() {
    const on = !!$("opsHour").value, w = !!(data && data.writable);
    $("opsHour").disabled = !w; $("opsMin").disabled = !w || !on; $("opsMissing").disabled = !w || !on;
    window.LGSelect?.sync($("opsMin")); window.LGSelect?.sync($("opsMissing"));
  }
  function fillOps(s) {
    if (!$("opsHour")) return;
    opsLists(s.ops_start || "");
    $("opsMissing").value = s.ops_missing || "wait";
    opsEnable();
  }
  async function opsStatus() {
    const box = $("opsStatus"); if (!box || !data || !data.writable) return;
    try {
      const r = await fetch(`/api/ops/status?c=${Date.now()}`, { cache: "no-store" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.statusText);
      const ck = j.clock || {}, parts = [j.setting.text];
      if (j.awaiting) {
        const m = (j.awaiting.check || {}).what || ((j.awaiting.check || {}).missing || []).join(", ");
        const until = j.awaiting.until ? ` at most until work starts (${String(j.awaiting.until).slice(11, 16)} UTC)` : "";
        parts.push(j.awaiting.switched ? `Report day ${j.awaiting.day} started with ${m ? `still missing: ${m}` : "reports still missing"}.`
          : `Report day ${j.awaiting.day} is due but not complete yet${m ? ` (waiting for ${m})` : ""}: still showing ${j.replay_day}${until}.`);
      }
      const drops = ((j.awaiting && j.awaiting.check) || {}).drops || [];
      if (drops.length) {
        parts.push(`Lower than usual (news, not held back): ${drops.map(([r, n, u]) => `${r} ${n.toLocaleString()} (usually ${u.toLocaleString()})`).join(", ")}.`);
      }
      const sync = ck.synced === true ? "synchronised with network time" : ck.synced === false ? "NOT synchronised with network time" : "network time could not be read here";
      parts.push(ck.ok ? `Server clock: ${sync}; it matches the database server${ck.browser_skew != null ? " and the browsers" : ""} ✓`
        : `Server clock: ${(ck.problems || []).join(" ")}`);
      box.textContent = parts.join(" ");
      box.classList.toggle("bad", !ck.ok || !!(j.awaiting && !j.awaiting.switched));
    } catch (e) { box.textContent = `The start-of-work status could not be read. ${window.LGLoader ? window.LGLoader.errorText(e) : ""}`; }
  }
  if ($("opsHour")) {
    $("opsHour").addEventListener("change", () => { opsEnable(); refresh(); });
    $("opsMin").addEventListener("change", refresh);
    $("opsMissing").addEventListener("change", refresh);
  }
  /** N networks, M address blocks, K other ranges (a range that is a block of a network chosen whole counts as other) */
  function counts(w) {
    const blocks = w.cidrs.filter((c) => blockInfo.owners[c] && !w.networks.includes(String(blockInfo.owners[c]))).length;
    return { nets: w.networks.length, blocks, other: w.cidrs.length - blocks };
  }
  const countsText = (k) => `${plural(k.nets, "network")}, ${plural(k.blocks, "address block")}, ${plural(k.other, "other range")}`;
  function describe(w) {
    const nets = data.networks.filter((n) => n.asns.some((a) => w.networks.includes(String(a))));
    const c = (data.countries.find((x) => x.iso2 === w.country) || {}).country || w.country;
    const names = nets.length ? ` (${nets.slice(0, 3).map((n) => n.name).join(", ")}${nets.length > 3 ? ` and ${nets.length - 3} more` : ""})` : "";
    const scope = w.networks.length || w.cidrs.length ? `constituency of ${countsText(counts(w))}${names}` : "whole country";
    const z = (((data.zones || {})[w.country] || []).find((x) => x.zone === w.timezone) || {}).label || w.timezone || "UTC";
    const ops = w.ops_start ? ` · work starts ${w.ops_start}, the day ready an hour before` : "";
    return FOR === "comms" ? scope + ops : `${c} · times also in ${z}${ops} · ${scope}`;
  }
  let left = false;                               // Leave was answered: not asked again on the way out, until the next change
  function refresh() {
    left = false;
    if (!data) return;
    const w = wanted();
    // the live summary line (the choice itself is made in Network names & types, below)
    const box = $("scopeSummary"), go = el("a", null, "Network names & types"); go.href = "#cardNets";
    if (mode === "all") {
      box.replaceChildren(document.createTextNode(`Whole country: both platforms show everything in the reports (${window.LGLoader.none(data.totals.communications || data.totals.services ? "" : data.awaited, `yesterday: ${window.LGShare.count(data.totals.communications, "communication event")}, ${window.LGShare.count(data.totals.services, "services record")}`, "short")}). ` +
        "To choose networks or address blocks instead, use the Constituent column of "), go, document.createTextNode(", below."));
    } else {
      const k = counts(w);
      box.replaceChildren(el("b", null, countsText(k)), document.createTextNode(k.nets || k.blocks || k.other
        ? ". Change them in the Constituent column of "
        : ". Nothing chosen yet (applying with nothing chosen means the whole country): choose networks or address blocks in the Constituent column of "),
      go, document.createTextNode(", below."));
    }
    $("envLines").textContent = `COUNTRY=${w.country}\nTIMEZONE=${w.timezone}\nCONSTITUENT_ASNS=${w.networks.join(",")}\nCONSTITUENT_CIDRS=${w.cidrs.join(",")}\nOPS_START=${w.ops_start}\nOPS_MISSING=${w.ops_missing}`;
    tell();                                       // the network list further down shows the same ticks
    // apply bar
    const dirty = JSON.stringify(w) !== JSON.stringify(saved);
    const bar = $("applyBar"); bar.classList.toggle("dirty", dirty);
    if (dirty) { bar.classList.remove("done"); $("applyState").textContent = "Unsaved changes"; $("applyDetail").textContent = `Apply to use: ${describe(w)}`; }
    else if (!bar.classList.contains("done")) { $("applyState").textContent = "No changes"; $("applyDetail").textContent = `In force: ${describe(saved)}`; }
    $("save").disabled = !dirty || !data.writable;
    $("revert").hidden = !dirty;
  }
  const revert = () => {
    applySaved(saved.networks, saved.cidrs);
    const sc = data.countries.find((c) => c.iso2 === saved.country);
    if (sc && sc.continent) $("continent").value = sc.continent;
    fillCountries(saved.country); fillZones(saved.timezone); fillOps(saved);
    setMode(saved.networks.length || saved.cidrs.length ? "some" : "all"); showCountry();
  };
  $("revert").addEventListener("click", revert);

  // ---------------- apply, then confirm once both platforms have the new settings
  $("save").addEventListener("click", async () => {
    const w = wanted();
    const bar = $("applyBar"), banner = $("banner");
    $("save").disabled = true; $("applyState").textContent = "Applying…"; $("applyDetail").textContent = describe(w);
    try {
      // the session's CSRF token (from the page) proves the change comes from this page (auth.py)
      const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
      // the settings as before (w), and beside them which network each chosen block was ticked or added under, so it
      // stays in that row even with no records (kept apart from the settings: data/constituency_blocks.json, r90)
      const r = await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ ...w, block_networks: blockNetworks() }) });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.statusText);
      saved = { country: j.settings.country, timezone: j.settings.timezone || "", networks: [...j.settings.networks].map(String).sort(byText), cidrs: uniqSorted(j.settings.cidrs),
        ops_start: j.settings.ops_start || "", ops_missing: j.settings.ops_missing || "wait" };
      fillOps(saved); void opsStatus();
      applySaved(saved.networks, saved.cidrs);   // the ranges as the server keeps them (written the standard way)
      // wait until both platforms have reloaded their data with the new settings
      $("applyState").textContent = "Applied · both platforms are reloading…";
      let ok = false;
      for (let i = 0; i < 40 && !ok; i++) {
        await new Promise((x) => setTimeout(x, 750));
        try {
          const [c, s] = await Promise.all([fetch("/api/clock").then((x) => x.json()), fetch("/api/svc/clock").then((x) => x.json())]);
          ok = c.data_version !== "0" && s.data_version !== "0";
        } catch { /* keep waiting */ }
      }
      const time = new Date().toISOString().slice(11, 16);
      bar.classList.remove("dirty"); bar.classList.add("done");
      $("applyState").textContent = `Settings applied at ${time} UTC`;
      $("applyDetail").textContent = `In force: ${describe(saved)}`;
      banner.className = "st-banner"; banner.hidden = false;
      banner.textContent = `Settings updated (${time} UTC): ${describe(saved)}. ${ok ? "Both platforms have reloaded their data;" : "Both platforms are reloading their data;"} open pages refresh by themselves within about 10 seconds.`;
      banner.scrollIntoView({ behavior: "smooth", block: "start" });
      refresh();
    } catch (err) {
      banner.className = "st-banner err"; banner.hidden = false; banner.textContent = `Settings were not applied: ${window.LGLoader.errorText(err, true)}`;
      $("applyState").textContent = "Not applied"; refresh();
    }
  });
  // changes not applied yet: config-page.js asks for them as for its own (a link, Log out, closing the tab)
  window.LGSettingsPage = { unsaved: () => !left && !$("save").disabled, drop: () => { revert(); left = true; } };
  // the header's page buttons; the Configuration tab's changes count too. The question window did not load, or could
  // not ask: the browser asks (as in config-page.js)
  let canAsk = true;
  const leave = (to) => { if (window.LGLoader) window.LGLoader.go(to); else location.href = to; };
  async function question(to) {
    if (!await window.LGConfirmList.ask({ title: "Leave this page", text: "You have changes that are not applied yet. Leave without applying them?", yes: "Leave", danger: true })) return;
    window.LGConfigPage?.drop();
    leave(to);
  }
  for (const b of document.querySelectorAll("[data-go]")) b.addEventListener("click", () => {
    if (!canAsk || !window.LGConfirmList || ($("save").disabled && !window.LGConfigPage?.unsaved())) { leave(b.dataset.go); return; }
    window.LGLoader.later(question(b.dataset.go), () => {
      canAsk = false;
      window.LGLoader.foot("You are still here: this page could not finish asking you before leaving. Press the button again: the browser asks you first.");
    });
  });
  const loaded = () => { $("stLoading")?.remove(); $("stMain")?.classList.remove("st-pending"); window.LGLoader?.ready(); };
  load().then(loaded, (err) => { loaded(); throw err; }).catch((err) => { const b = $("banner"); b.className = "st-banner err"; b.hidden = false; b.textContent = `Could not load settings: ${window.LGLoader.errorText(err)}`; });
})();
