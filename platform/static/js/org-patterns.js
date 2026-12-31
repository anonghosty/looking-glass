/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Organisational patterns (the maintainer, 2026-12-08; P2 of hostpat.py and hostpat_more.py). One card,
   templates/_patterns_card.html, on the Definitions page (researchers, administrators) and on Unusual activity
   (analysts, administrators). Tabs: Looking Glass asks, Organisational patterns, Known patterns, Abnormal issue counts and,
   for analysts, Cross-organisation patterns. "Open the pattern" opens the Intel gathered window on it (intel.js
   LGIntel.openPattern, lgolink2): its issues, Across reports and Organisational pattern (sent on as one finding).
   Analysts on Unusual activity also have "Hosts": the pattern's own drill-down below the card: a tick box per issue (nothing ticked = the
   whole pattern; ticks = the hosts that carry ALL the ticked issues, over every kept day), its networks and days and,
   for analysts, its host table (the one shared host-table function on the server, grouped by network, with a network
   filter). Every list can be saved as CSV; each download goes through the route with download=1, so it is logged.
   - It reads GET /api/intel/patterns, /api/intel/patterns/<id>, /api/intel/patterns/<id>/hosts (analysts),
     /api/intel/patterns/asks, /api/networks and /api/kb/services; it shows what each role's answer holds. A
     researcher's answers are counts only, already masked by the server: nothing is hidden here in the browser and
     nothing is worked out from two answers.
   - Addresses are drawn only from the analysts' own routes (the host table, the analysts' abnormal issue counts).
   - The asks tab is one list with a kind filter: Indicators (Intel gathered's cross-report leads, counted in records)
     and Organisational patterns (QUESTIONS.md 6). Below an analyst's host table, a slot for "Make analyst code"
     (static/js/pattern-acode.js, event lg:pattern-hosts): this script itself never writes.
   Text from the server is always set as text. No inline style (CSP): classes and the hidden attribute only. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  // lgolink3d (the lead, 2026-12-10, live: an older cached _patterns_card.html without #patN2Words stopped render()):
  // every element the tables write to is read through $g, which hands back a detached stand-in when the page lacks it,
  // so one missing element never stops the tables from drawing; $ stays for the checks that ask whether it is there
  const GHOST_TABLES = new Set(["patTable", "patAsks", "patKnown", "patShared"]), GHOST_INPUTS = new Set(["patSearch", "patSelAll"]);
  const $g = (id) => document.getElementById(id) || (() => {
    const x = document.createElement(GHOST_TABLES.has(id) ? "table" : GHOST_INPUTS.has(id) ? "input" : "div");
    if (GHOST_TABLES.has(id)) x.createTBody();
    return x;
  })();
  const card = $("cardPat");
  // the analysts' host table only on the analysts' page (the user, 2026-12-09: never on Definitions, for any role,
  // administrators included): templates/unusual.html sets data-hosts="1"; on every other page the routes are asked for
  // the researcher's view (?view=researcher, hostpat.py and hostpat_more.py) and the host route is never asked
  const HOSTS_PAGE = !!card && card.dataset.hosts === "1";
  const pv = (u) => (HOSTS_PAGE ? u : `${u}${u.includes("?") ? "&" : "?"}view=researcher`);
  if (!card) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  // texts by character: the order a sort has without a function
  const byText = (a, b) => { if (a < b) return -1; return a > b ? 1 : 0; };
  // a count as the server sent it: a number, or the server's own words ("fewer than 5", "10 or more")
  const count = (v) => (typeof v === "number" ? fmt(v) : String(v == null ? "" : v));
  const num = (v) => (typeof v === "number" ? v : Number.parseInt(String(v), 10) || 0);
  // lgolink3d (svcwarm4's contract): X-LG-Poll: 1; a 202 {working} is asked again after retry_after seconds (onWorking
  // told what), never handed on as data; an older server (no 202) answers as before
  const get = async (u, onWorking) => {
    const until = Date.now() + 180000;
    for (;;) {
      const r = await fetch(u, { cache: "no-store", credentials: "same-origin", headers: { "X-LG-Poll": "1" } });
      const j = await r.json().catch(() => ({}));
      if (r.status === 202 && j && j.working) {
        if (onWorking) { try { onWorking(String(j.what || "")); } catch { /* the display never stops the poll */ } }
        if (Date.now() > until) { const e = new Error("Still being worked out: open the page again in a moment."); e.status = 202; throw e; }
        await new Promise((ok) => setTimeout(ok, Math.min(30, Math.max(1, Number(j.retry_after) || 3)) * 1000));
        continue;
      }
      if (!r.ok) { const e = new Error(j.error || `The server answered ${r.status}.`); e.status = r.status; throw e; }
      return j;
    }
  };
  let firstAnswer = () => {};               // the loading screen waits for the first answer or "being worked out", not more
  const why = (e) => (window.LGLoader?.errorText ? window.LGLoader.errorText(e) : String(e?.message || e));
  const dayText = (d) => { try { return new Date(`${d}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" }); } catch { return d; } };

  // ---------------------------------------------------------------- readable names (display-names rule)
  const netNames = {}, repTitles = {};
  function itemText(key) {
    const k = String(key), i = k.indexOf(":"), kind = k.slice(0, i), name = k.slice(i + 1);
    if (kind === "rep") return `In report ${repTitles[name] || name}`;
    return name;
  }
  // the server's label (hostpat_detect.item_label) shown readably: "In report scan_x" -> its title
  const labelText = (lab) => { const m = /^In report (.+)$/.exec(String(lab)); return m ? `In report ${repTitles[m[1]] || m[1]}` : String(lab); };
  const serverLabel = (key) => { const k = String(key), i = k.indexOf(":"); return k.slice(0, i) === "rep" ? `In report ${k.slice(i + 1)}` : k.slice(i + 1); };
  function netText(asn, serverName) {
    const a = String(asn);
    if (a === "unknown" || a === "") return "Unknown network";
    if (netNames[a]) return `${netNames[a]} (AS${a})`;
    const m = /^AS(\d+) (.+)$/.exec(serverName || "");
    // lgolink3c: an organisation is shown by its NAME, never a bare AS number; a number with no known name says so
    return m ? `${m[2]} (AS${m[1]})` : `Name not known (AS${a})`;
  }
  // one reading of the names; the pattern window waits for it so its rail is never drawn with raw report keys
  // (lgolink3, the lead's point (a): "device_id", "scan_cwmp" in the rail of 360.png)
  let namesP = null;
  function loadNames() { if (!namesP) namesP = readNames(); return namesP; }
  async function readNames() {
    const nets = get("/api/networks").then((j) => { for (const r of j.networks || []) if (r.name) netNames[String(r.asn)] = r.name; }).catch(() => {});
    const reps = get("/api/kb/services").then((j) => {
      for (const x of j.reports || []) {
        if (!x || !x.title) continue;
        for (const n of [x.name, ...(x.names || [])]) if (n) repTitles[n] = x.title;
      }
    }).catch(() => {});
    await Promise.all([nets, reps]);
    render(false);
    if (open) drawDrill();
  }

  // ---------------------------------------------------------------- downloads: through the route (logged), then a file
  // the platform's CSV cell rule (app.js q(), csvsafe.py): a formula sign at the start AND after a list separator
  // (",", ";", tab) is neutralised, every cell quoted (tests/check_csv_list_separators.py, the part rule)
  const q = (s) => { s = String(s); if (/^ *[=+\-@\t\r\n＝＋－＠]/.test(s) && !/^ *([+-]?\d+([.,]\d+)*%?|-+)$/.test(s)) s = "'" + s; s = s.replace(/([,;\t])( *)([=+\-@\r\n＝＋－＠][^,;\t]*)/g, (m, c, sp, p) => (/^([+-]?\d+([.,]\d+)*%?|-+)$/.test(p) ? m : `${c}${sp}'${p}`)); return `"${s.replace(/"/g, '""')}"`; };
  const csvCell = (v) => q(v == null ? "" : v);
  const csvText = (rows) => rows.map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
  async function download(url, file, build, status) {
    const L = window.LGLoader;
    const sep = url.includes("?") ? "&" : "?";
    status.textContent = "Preparing the download…";
    const r = L?.fetchForFile ? await L.fetchForFile(`${url}${sep}download=1`) : { ok: false, message: "The download did not finish. Try again." };
    if (!r.ok) { status.textContent = r.message; return false; }
    const blob = new Blob([csvText(build(r.data))], { type: "text/csv;charset=utf-8" });
    L.saveBlob(blob, file);
    status.textContent = `Saved ${file}.`;
    return true;
  }

  // ---------------------------------------------------------------- state
  let data = null, asks = null, analyst = false, rows = [], crossRows = [], tab = "patterns", open = null, showAll = false;
  // the one asks list's kind filter (patterns_spec.md :187-188): "" every kind, "indicator" (Intel gathered's
  // cross-report leads) or "pattern" (organisational patterns and the always-important entries)
  let kind = "";
  const kindOf = (a) => (a.kind === "indicator" ? "indicator" : "pattern");

  const trendOf = (id) => ((asks && asks.trend) || {})[id] || null;
  function toRows(j) {
    if (j.analyst) {
      const res = j.result || {};
      const fl = j.floor || 5;
      const finds = (j.findings && j.findings.pattern) || [];
      const order = { new: 0, growing: 0, known: 1 };
      return (res.patterns || []).filter((p) => p.n >= fl).map((p) => {
        const keys = (p.core && p.core.length ? p.core : p.items) || [];
        const ids = new Set([p.id, p.core_id, ...(p.set_ids || [])]);
        const f = finds.find((x) => ids.has(x.key));
        const nets = Object.entries(p.networks || {}).map(([a, n]) => ({ asn: a, n, server: (p.network_names || {})[a] }))
          .sort((a, b) => b.n - a.n || String(a.asn).localeCompare(String(b.asn)));
        const trend = trendOf(p.id) || (f && f.days.length === 1 && f.first === res.day ? "new" : null);
        return { id: p.id, code: p.code, keys, total: p.n, sort: p.n, nets, other: 0, thin: !(p.big_networks || []).length,
                 cross: (p.big_networks || []).length >= 2, days: f ? f.days.length : null, trend, rank: trend ? (order[trend] ?? 1) : 1 };
      }).sort((a, b) => (a.rank - b.rank) || (b.sort - a.sort) || a.code.localeCompare(b.code));
    }
    const v = j.view || {};
    return (v.patterns || []).map((p) => ({
      id: p.pattern, code: p.code, keys: p.item_keys || [], total: p.total, sort: num(p.total),
      nets: Object.entries(p.networks || {}).map(([a, n]) => ({ asn: a, n })).sort((a, b) => b.n - a.n || String(a.asn).localeCompare(String(b.asn))),
      other: p.other_networks || 0, thin: !!p.thin, cross: false, days: null, trend: null, rank: 1,
    })).sort((a, b) => (b.sort - a.sort) || a.code.localeCompare(b.code));
  }

  // lgolink3 (the confirmed spec; orgx PAGE_PATCH 1-4): the Organisational tab = single-organisation patterns, one row
  // per organisation (org_rows); the Cross-organisation tab = the same exact set in 2+ organisations with ONE match
  // count (cross_rows, hostpat_detect.cross_tally); both roles, one shape; Organisations affected on every row
  const affectedNets = (list) => (list || []).filter((x) => !x.other).map((x) => ({ asn: String(x.asn), n: x.hosts, server: x.name }));
  const affectedOther = (list) => ((list || []).find((x) => x.other) || {}).hosts || 0;
  // op1217 (the user: "cves that are kev should show and should come first so infections and issues the those cves that
  // are not in kev that is a good sort"): a row's group on the Organisational and Cross-organisation tabs, 0 a KEV CVE in
  // its set, 1 an infection, 2 an issue, 3 another CVE, 4 services reports only (the user: "yes", reports last); today's order inside each group
  function crossGroup(r) {
    const k = kindsOf(r);
    return (k.cves || []).some((c) => kevSet.has(c)) ? 0 : (k.infections || []).length ? 1 : (k.issues || []).length ? 2
      : (k.cves || []).length ? 3 : 4;
  }
  // an older day file's Cross rows (no cross_rows): the same groups, a stable sort keeps their order inside each
  const byGroup = (list) => list.map((r, i) => [crossGroup(r), i, r]).sort((x, y) => x[0] - y[0] || x[1] - y[1]).map((x) => x[2]);
  function specRows(list, cross, j) {
    const finds = (j.findings && j.findings.pattern) || [];
    return (list || []).map((q) => {                     // q.hosts / q.match: counts (orgx rows), never a host list
      const f = analyst ? finds.find((x) => x.key === q.pattern) : null;
      // intellink (the user: "take out the match counts its not needed organiation affected is fine"): a Cross row shows
      // no Match; it sorts by its organisations affected, then their hosts together (sort, orgs below)
      const nets = affectedNets(q.organisations_affected);
      return { id: q.pattern, code: q.code, xo: q.xo_code || "", keys: (q.item_keys || []).map(String), kinds: q.kinds || null, iss: q.issues || [],
        total: cross ? q.match : q.hosts, sort: cross ? nets.reduce((s, x) => s + num(x.n), 0) : num(q.hosts), orgs: cross ? nets.length : 0, nets,
        other: affectedOther(q.organisations_affected), thin: false, cross, org: q.organisation || "",
        days: f ? f.days.length : null, trend: analyst ? trendOf(q.pattern) : null, rowKey: `${q.pattern}|${q.organisation || "x"}` };
    }).map((r) => ({ ...r, rank: r.trend ? ({ new: 0, growing: 0, known: 1 })[r.trend] ?? 1 : 1, group: crossGroup(r) }))
      // the user, 2026-12-10: "cross organisation should sort by infection,issues cve first"; op1217: both tabs, a KEV
      // CVE first (crossGroup), today's order inside each group
      .sort((a, b) => (a.group - b.group) || (a.rank - b.rank) || (b.orgs - a.orgs) || (b.sort - a.sort) || a.code.localeCompare(b.code));
  }
  // items by universal kind, coloured as the platforms colour them (cited, not invented): Infections as compromised
  // hosts (services.js:29 FAMC Compromised #e5484d = .dz-pill.bad, settings.css:169), Issues as exposed services
  // (services.js:29 FAMC "Exposed service" #5b8def = .dz-pill.info, settings.css:170), CVEs as the services KB colours a
  // high severity (kb-services.js:16 high -> warn, .dz-pill.warn settings.css:168)
  // op1217 (the user: "split it properly", "Keep the codes"): four groups. Issues are the row's own list (the server's
  // issue_tags names with their host counts, "iss:" here only for the chips and the filter, never sent back); "rep:" is
  // a services report, shown as "Services and reports". A CVE in the KEV copy (the answer's "kev") is marked and red.
  // ack1217 (the user, 2026-12-17: "red will be fine"): Issues in red, as Infections and a KEV CVE
  const KIND_PILL = [["infections", "Infections", "bad", "inf"], ["issues", "Issues", "bad", "iss"], ["cves", "CVEs", "warn", "cve"],
    ["services", "Services and reports", "info", "rep"]];
  let kevSet = new Set();
  const isKev = (k) => String(k).startsWith("cve:") && kevSet.has(String(k).slice(4));
  const pillOf = (k) => (isKev(k) ? "bad" : (KIND_PILL.find((x) => String(k).startsWith(`${x[3]}:`)) || KIND_PILL[3])[2]);
  const issOf = (r) => (Array.isArray(r.iss) ? r.iss : []).filter((x) => x && typeof x.name === "string");
  const issText = (r) => issOf(r).map((x) => (x.hosts == null ? x.name : `${x.name}: ${count(x.hosts)}`)).join("; ");
  const csvItem = (k) => (isKev(k) ? `${itemText(k)} (KEV)` : itemText(k));
  // the keys a row is narrowed by: its items and its issues ("iss:" + name)
  const fkeysOf = (r) => (r.keys || []).concat(issOf(r).map((x) => `iss:${x.name}`));
  function kindsOf(r) {
    const out = { infections: [], issues: issOf(r).map((x) => x.name), cves: [], services: [] };
    if (r.kinds) for (const g of ["infections", "cves", "services"]) out[g] = Array.isArray(r.kinds[g]) ? r.kinds[g] : [];
    else for (const k of r.keys || []) { const g = KIND_PILL.find((x) => x[3] !== "iss" && String(k).startsWith(`${x[3]}:`)); if (g) out[g[0]].push(String(k).slice(g[3].length + 1)); }
    return out;
  }
  function kindChips(r) {
    const w = el("span", "op-items op-kindrow"), ks = kindsOf(r), n = new Map(issOf(r).map((x) => [x.name, x.hosts]));
    for (const [g, label, cls] of KIND_PILL) {
      const xs = ks[g] || []; if (!xs.length) continue;
      const grp = el("span", "op-kgrp"); grp.append(el("span", "op-klabel", label));
      for (const x of xs) {
        const kev = g === "cves" && kevSet.has(x);
        // the user, 2026-12-17: "possible cve should be a tag on that cve also": Shadowserver's possible-cve-… tag
        // (the flaw needs a non-default setting) is the row's issue "Possible CVE-…" and a tag on the CVE itself
        const maybe = g === "cves" && n.has(`Possible ${x}`);
        const text = g === "services" ? (repTitles[x] || x) : g === "issues" && n.get(x) != null ? `${x} · ${count(n.get(x))}`
          : `${x}${kev ? " · KEV" : ""}${maybe ? " · possible" : ""}`;
        const c = el("span", `dz-pill ${kev ? "bad" : cls} op-kchip`); c.append(window.lgWhole(el("span", null, text)));      // one piece in the pill (a flex box drops the space between pieces)
        if (kev) c.title = "In CISA's Known Exploited Vulnerabilities list";
        if (maybe) c.title = `${kev ? "In CISA's Known Exploited Vulnerabilities list. " : ""}Shadowserver: possibly vulnerable (the flaw needs a setting that is not the default)`;
        if (g === "issues" && n.get(x) != null) c.title = `${x}: on ${count(n.get(x))} of this row's hosts`;
        grp.append(c);
      }
      w.append(grp);
    }
    return w;
  }
  // ticks narrow instantly (the spec 5): the loaded rows only, no request; a row stays when it carries every ticked item
  // keys that read as one title (services_kb.title_of) are ONE chip that matches each of them; an IPv6 report says so in
  // its title and has a chip of its own. filt holds the chips (kind + readable name), chipKeys the keys each stands for
  const filt = new Set(), chipKeys = new Map();
  const chipOf = (k) => `${kindRank(k)}|${shortItem(k)}`;
  const passes = (r) => [...filt].every((c) => fkeysOf(r).some((k) => (chipKeys.get(c) || new Set([c])).has(k)));
  const kindRank = (k) => KIND_PILL.findIndex((x) => String(k).startsWith(`${x[3]}:`));
  function drawFilter() {
    const box = $("patFilter"); if (!box) return;
    // lgolink3d S7: the analysts' Abnormal issue counts tab narrows the same way, at once (its infection names)
    const abnTab = tab === "shared" && analyst;
    const src = abnTab ? abnRows() : tab === "cross" ? crossRows : rows;
    const all = [...new Set(src.flatMap((r) => fkeysOf(r)))].sort((a, b) => kindRank(a) - kindRank(b) || shortItem(a).localeCompare(shortItem(b)));
    chipKeys.clear();
    for (const k of all) { const c = chipOf(k); if (!chipKeys.has(c)) chipKeys.set(c, new Set()); chipKeys.get(c).add(k); }
    for (const c of [...filt]) if (!chipKeys.has(c)) filt.delete(c);
    box.hidden = !(tab === "patterns" || tab === "cross" || abnTab) || !all.length;
    box.replaceChildren(el("span", "op-klabel", "Narrow to the rows with every ticked item:"));
    // lgolink3c (the user's 363.png): grouped under the universal kinds as the platforms show them (Infections, Issues,
    // CVEs: KIND_PILL, the kind chips' own order and colours), each by its readable name (Issues: the report's title from
    // the server's one name map, services_kb.title_of); lgolink3d: the analysts' Abnormal tab too
    for (const [, label, , pre] of KIND_PILL) {
      const ks = all.filter((k) => String(k).startsWith(`${pre}:`)).filter((k, i, xs) => xs.findIndex((y) => chipOf(y) === chipOf(k)) === i);
      if (!ks.length) continue;
      box.append(el("span", "op-klabel op-fgrp", label));
      for (const k of ks) {
        const c = chipOf(k);
        const lb = el("label", "op-fchip"), cb = el("input"); cb.type = "checkbox"; cb.checked = filt.has(c); cb.value = [...chipKeys.get(c)].join(" ");
        cb.addEventListener("change", () => { if (cb.checked) filt.add(c); else filt.delete(c); if (abnTab) drawShared(sharedCounts(data)); else drawList(data.status || {}); syncBar(); });
        lb.append(cb, el("span", `dz-pill ${pillOf(k)}`, shortItem(k))); box.append(lb);
      }
    }
  }

  // lgolink3d: the analysts' Abnormal issue count rows as items, for the chips, the filter and opening; lgolink3c: the
  // address's full set (s.items: infections, services issues, CVEs), else its infection names (an older day file)
  const abnRows = () => ((data && data.result && data.result.shared) || []).map((s, i) => ({ s, i,
    keys: (s.items && s.items.length ? s.items.map(String) : Object.keys(s.names || {}).map((n) => `inf:${n}`)), iss: (s.issues || []).map((n) => ({ name: String(n) })) }));

  // E4: the cut-off of infection names on one address (HOSTPAT_SHARED_NAMES), as the day was counted (its config)
  const sharedNames = (j) => Number(((j.analyst ? j.result : j.view) || {}).shared_names) || "the set number of";
  function sharedCounts(j) {
    if (j.analyst) {
      const by = {};
      for (const s of (j.result && j.result.shared) || []) { const a = String(s.asn || "unknown"); by[a] = by[a] || { asn: a, n: 0, server: s.network }; by[a].n += 1; }
      return { total: Object.values(by).reduce((t, x) => t + x.n, 0), nets: Object.values(by).sort((a, b) => b.n - a.n), other: 0 };
    }
    const s = (j.view && j.view.shared_addresses) || { total: 0, networks: {}, other_networks: 0 };
    return { total: s.total, nets: Object.entries(s.networks || {}).map(([a, n]) => ({ asn: a, n })).sort((a, b) => b.n - a.n), other: s.other_networks || 0 };
  }

  // ---------------------------------------------------------------- the card
  async function load() {
    let j;
    try {
      j = await get(pv("/api/intel/patterns"), (what) => {
        card.hidden = false; firstAnswer();
        $g("patStatus").textContent = `The organisational patterns are being worked out${what ? ` (${what})` : ""}: they show here when the counts arrive.`;
      });
    }
    catch (e) { if (e.status === 403 || e.status === 404) return false; card.hidden = false; $g("patStatus").textContent = `Could not load the patterns: ${why(e)}`; return true; }
    try { asks = await get(pv("/api/intel/patterns/asks")); } catch { asks = null; }
    asksSig = JSON.stringify(asks);
    data = j; analyst = !!j.analyst;
    kevSet = new Set([...(Array.isArray(j.kev) ? j.kev : []), ...((asks && Array.isArray(asks.kev)) ? asks.kev : [])].map(String));   // op1217: the KEV CVEs of both answers
    // lgolink3c: the report titles from the server's one name map (services_kb.title_of), so the chips and the rail are
    // readable at once, whether or not the Definitions list (/api/kb/services) has answered or lists the report
    for (const [k, t] of Object.entries(j.titles || {})) if (t) repTitles[k] = t;
    const v = (j.analyst ? j.result : j.view) || {};
    rows = v.org_rows ? specRows(v.org_rows, false, j) : toRows(j);
    crossRows = v.cross_rows ? specRows(v.cross_rows, true, j) : byGroup(rows.filter((r) => r.cross));
    card.classList.toggle("op-analyst", analyst);
    $g("patDaysH").hidden = !analyst;
    $g("patCrossTab").hidden = false;                      // both roles (the spec; orgx PAGE_PATCH 2)
    render();
    loadNames();
    return true;
  }

  // ---------------------------------------------------------------- every tab acts like the Organisational one
  // (the user, 2026-12-09: "this one is fine", the model for the others): the code opens the pattern, a click on the row
  // opens it, an "Open the pattern" action on each row; for analysts a tick box per row and the selection bar above the
  // tables (Open the pattern, Make analyst code through the existing drill-down and pattern-acode.js, Clear). A row with
  // no pattern behind it (an issue pair without a code, an abnormal issue count, an indicator) is ticked but opens
  // nothing: its buttons stay disabled with the reason in their title (a new route is a later bundle).
  const picked = new Map();                               // key -> { r: a pattern row or null, asn, why }
  const rowByCode = (c) => (c ? rows.find((x) => x.code === c) || null : null);
  const NO_ROUTE = "No pattern behind this row yet: its hosts need a route that is not built (a later bundle)";
  function tickCell(key, what, label) {
    const td = el("td", "op-tick");
    const cb = el("input"); cb.type = "checkbox"; cb.checked = picked.has(key); cb.dataset.key = key;
    cb.setAttribute("aria-label", `Tick ${label}`);
    cb.addEventListener("change", () => { if (cb.checked) picked.set(key, what); else picked.delete(key); syncBar(); });
    td.append(cb); return td;
  }
  function codeBtn(r) {
    const b = el("button", "op-code op-codelink mono", r.xo || r.code); b.type = "button";   // a cross match: its LG-XO
    b.title = r.xo ? "Open the cross-organisation match: the same exact set in the same organisations" : "Open the pattern: the same code on every day and in every report";
    b.setAttribute("aria-label", `Open the pattern ${r.xo || r.code}`);
    b.addEventListener("click", () => showPattern(r));
    return b;
  }
  function openCell(r, label, why) {
    const act = el("td", "dz-act");
    const b = el("button", "lg-btn sm ghost op-openbtn", "Open the pattern"); b.type = "button";
    b.setAttribute("aria-label", r ? `Open the pattern ${r.code || label}` : `Open the pattern (${label}): not available`);
    if (r) b.addEventListener("click", () => showPattern(r)); else { b.disabled = true; b.title = why || NO_ROUTE; }
    act.append(b);
    // "Hosts" beside it: analysts on Unusual activity only (the user, 2026-12-09), never on Definitions for any role
    if (r && analyst && HOSTS_PAGE && !window.LGPatternTable) {   // lgolink3d: the analysis window replaces it
      const h = el("button", "lg-btn sm ghost op-hostsbtn", "Hosts"); h.type = "button";
      h.title = "The pattern's hosts (analysts): tick issues to narrow, pick a network, its host table";
      h.setAttribute("aria-label", `Hosts of the pattern ${r.code}`);
      h.addEventListener("click", () => openHosts(r));
      act.append(h);
    }
    return act;
  }
  function rowOpens(tr, r) {                              // a click on the row, not on one of its controls
    if (!r) return;
    tr.classList.add("op-click");
    tr.addEventListener("click", (e) => { if (!e.target.closest("input, button, a, select, label")) showPattern(r); });
  }
  const shortItem = (k) => itemText(k).replace(/^In report /, "");          // the column says it already (the user)
  const shortLabel = (l) => labelText(l).replace(/^In report /, "");
  function tickBoxes() { const w = $(PANES[tab]); return w ? [...w.querySelectorAll("td.op-tick input")] : []; }
  function syncBar() {
    const bar = $("patSelBar"); if (!bar) return;
    bar.hidden = !analyst;
    if (!analyst) return;
    const list = [...picked.values()], n = list.length, can = list.filter((x) => x.r);
    $g("patSelN").textContent = `${fmt(n)} selected`;
    const op = $g("patSelOpen"), ac = $g("patSelAcode");
    op.disabled = !can.length;
    op.title = can.length ? (can.length > 1 ? "Opens the first ticked pattern" : "Opens the ticked pattern") : n ? (list[0].why || NO_ROUTE) : "Tick a row first";
    const one = n === 1 && !!list[0].r;
    ac.disabled = !one;
    ac.title = one ? "Opens the pattern's window and its Make analyst code (pick the network beside it)" : n > 1 ? "Tick one pattern to make an analyst code"
      : n ? (list[0].why || NO_ROUTE) : "Tick a row first";
    $g("patSelClear").disabled = !n;
    const abn = tab === "shared" && HOSTS_PAGE;           // the abnormal rows' own Make analyst code (pattern-acode.js)
    ac.hidden = abn; $g("patAbnSlot").hidden = !abn;
    const boxes = tickBoxes(), on = boxes.filter((b) => b.checked).length, all = $g("patSelAll");
    all.disabled = !boxes.length; all.checked = on > 0 && on === boxes.length; all.indeterminate = on > 0 && on < boxes.length;
  }

  function netCell(r) {
    const td = el("td", "op-nets");
    if (r.thin && !analyst) { td.append(el("span", "op-muted", "Fewer than 5 in every network")); return td; }
    const SHOW = tab === "cross" ? Infinity : 4;          // the cross tab: every network (the user, 2026-12-09)
    for (const x of r.nets.slice(0, SHOW)) td.append(el("span", "dz-pill op-net", `${netText(x.asn, x.server)} · ${count(x.n)}`));
    if (r.nets.length > SHOW) td.append(el("span", "op-muted", `and ${fmt(r.nets.length - SHOW)} more networks`));
    if (r.other) td.append(el("span", "dz-pill op-net op-other", `Other networks · ${count(r.other)}`));
    return td;
  }
  const TREND = { new: ["New today", "info"], growing: ["Growing", "warn"], known: ["Known", ""] };
  function issuesCell(r) {
    const td = el("td", "op-pat");
    td.append(codeBtn(r), kindChips(r));
    if (r.trend && TREND[r.trend]) td.append(el("span", `dz-pill ${TREND[r.trend][1]}`.trim(), TREND[r.trend][0]));
    if (r.thin && analyst) td.append(el("span", "dz-pill warn", "Under 5 in every network"));
    if (r.cross && tab !== "cross") td.append(el("span", "dz-pill info", "Cross-organisation"));   // the tab says it (orgx PAGE_PATCH 1)
    return td;
  }
  function matches(r, q) {
    if (!q) return true;
    // lgolink3d (the lead on live: "441D1A76" on the Cross tab found nothing): a Cross row is shown by its LG-XO code,
    // so that code is searched too; a part of either code matches (with or without its LG-XO- / LG-O- prefix)
    return [r.code, r.xo || "", ...fkeysOf(r).map(itemText), ...r.nets.map((x) => netText(x.asn, x.server))].join(" ").toLowerCase().includes(q);
  }
  const PANES = { asks: "patAsksWrap", patterns: "patListWrap", cross: "patListWrap", known: "patKnownWrap", shared: "patSharedWrap" };
  const ABN_WHY = "An abnormal issue count has no pattern to open: tick it and use Make analyst code above the table";
  const daysText = (r) => (r.days == null ? "" : r.days >= 3 ? `${fmt(r.days)} days (persistent)` : `${fmt(r.days)} ${r.days === 1 ? "day" : "days"}`);

  function render(resetStatus = true) {
    if (!data) return;
    card.hidden = false;
    const sh = sharedCounts(data);
    $g("patN0").textContent = asks && asks.ready ? fmt((asks.asks || []).length) : "–";
    $g("patN1").textContent = fmt(rows.length);
    // lgolink3c (the user: "but abnormal is not 5 or more im confused"): the tab's count is its rows, exactly: an
    // analyst's addresses, a researcher's combinations
    const combos = !analyst && ((data.view || {}).shared_combinations || {}).rows;
    $g("patN2").textContent = combos ? fmt(combos.length) : count(sh.total);
    $g("patN2Words").textContent = `${sharedNames(data)} or more infection names on one address, with its issues and CVEs`;   // E4
    $g("patN3").textContent = asks && asks.ready ? fmt((asks.known || []).length) : "–";
    $g("patN4").textContent = fmt(crossRows.length);
    for (const b of card.querySelectorAll("[data-pat]")) b.setAttribute("aria-selected", String(b.dataset.pat === tab));
    for (const id of new Set(Object.values(PANES))) $g(id).hidden = id !== PANES[tab];
    $g("patAsksMore").hidden = tab !== "asks";
    $g("patSharedNote").hidden = tab !== "shared";
    $g("patImportantNote").hidden = tab !== "asks";
    $g("patSearch").hidden = !(tab === "patterns" || tab === "cross");
    const st = data.status || {};
    if (resetStatus) {
      // st.setup: the server sets it only for an administrator (the settings permission) while nothing has run; the
      // step is fixed text (hostpat.py status())
      $g("patStatus").textContent = !st.ready ? "No pattern day yet: the detection has not run on this installation."
          + (st.setup === true ? " To set up its hourly timer, run once in the platform's folder: sudo deploy/hostpat_timer.sh install"
            + " (docs/TROUBLESHOOTING.md, 'No pattern day yet')." : "")
        : `Report day ${dayText(data.analyst ? (data.result || {}).day || st.day : (data.view || {}).day || st.day)}`
          // lgolink3c (the user: "i said that 5 or more should be lifted for the two so it can show one host in each
          // organisation that has that category for both"): exact counts on the Cross-organisation and Abnormal tabs
          + (analyst ? "" : tab === "cross" || tab === "shared" ? " · counts only, exact, every organisation named"
            : " · counts only, each 5 or more or \"fewer than 5\"");
    }
    for (const id of ["patTickH", "patAsksTickH", "patKnownTickH"]) $g(id).hidden = !analyst;
    drawFilter();
    drawList(st);
    drawAsks();
    drawShared(sh);
    syncBar();
  }

  function drawList(st) {
    const body = $g("patTable").tBodies[0]; body.replaceChildren();
    const q = $g("patSearch").value.trim().toLowerCase();
    const list = (tab === "cross" ? crossRows : rows).filter((r) => matches(r, q) && passes(r));
    // intellink: the Cross tab has no count column (Organisations affected carries each organisation's own count)
    const counted = tab !== "cross";
    $g("patCountH").textContent = "Hosts"; $g("patCountH").hidden = !counted;
    if (!list.length) {
      const tr = el("tr", "dz-empty"), td = el("td", null, filt.size ? "No row carries every ticked item." : q ? "Nothing matches the search."
        : !st.ready ? "No pattern day yet." : tab === "cross" ? "No exact set in 2 or more organisations on this report day."
          : "No pattern of 5 or more hosts on this report day.");
      td.colSpan = (analyst ? 6 : 5) - (counted ? 0 : 1); tr.append(td); body.append(tr);
    }
    // the Cross-organisation tab is this same table (the Organisational one is the model, the user 2026-12-09): one row
    // per pattern, its organisations as chips (every one on this tab), no code or issue repeated; every role (lgolink3)
    for (const r of list) {
      const tr = el("tr", open && open.row.id === r.id ? "op-open" : null);
      if (analyst) tr.append(tickCell(`p|${r.rowKey || r.id}`, { r, asn: "" }, `the pattern ${r.code}`));
      tr.append(issuesCell(r), ...(counted ? [el("td", "num", count(r.total))] : []), netCell(r));
      const d = el("td", null, daysText(r));
      d.hidden = !analyst; tr.append(d);
      tr.append(openCell(r, r.code));
      rowOpens(tr, r);
      body.append(tr);
    }
  }

  // an asks row or a known pattern (an issue pair, the always-important entries): drawn like a pattern row; its code
  // opens the pattern when the day's patterns have it, else the row is ticked only (NO_ROUTE)
  function askRow(a, i, known) {
    const name = (a.labels || []).map(shortLabel).join(" + ") || (a.kind === "shared" ? "Abnormal issue counts" : "");
    // a pair without a code (pattern, infection_cve, kev; pairroute part 1): its hosts by its own route, analysts on
    // the analysts' page only; elsewhere it stays ticked only (NO_ROUTE)
    const pairKind = !a.code && a.key && ["pattern", "infection_cve", "kev"].includes(a.kind);
    // elsewhere (researchers, Definitions; 2026-12-11, "Open the pattern" was greyed out): the pattern window on its
    // counts (/api/intel/pattern-pairs/counts), never an address
    const r = rowByCode(a.code) || (pairKind && analyst && HOSTS_PAGE
      ? { pair: true, key: a.key, name, id: "", code: "", keys: [] }
      : pairKind ? { pair: true, counts: true, key: a.key, name, id: "", code: "", keys: (a.items || []).map(String) } : null);
    const why = a.kind === "indicator" ? "An indicator: it is opened on Intel gathered, not here"
      : a.kind === "shared" ? ABN_WHY : NO_ROUTE;
    const isOpen = r && open && (r.pair ? open.row.key === r.key : open.row.id === r.id);
    const tr = el("tr", isOpen ? "op-open" : null);
    if (analyst) tr.append(tickCell(`${known ? "k" : "a"}|${a.key || i}`, { r, asn: "", why }, name || "this row"));
    const t = el("td", "op-pat");
    if (r && r.code) t.append(codeBtn(r)); else if (a.code) t.append(el("span", "op-code mono", a.code));
    t.append(a.items ? kindChips({ keys: a.items.map(String) }) : window.lgWhole(el("span", "op-items", name)));
    // op1217 (the user: KEV CVEs "should show"): a row without items (a researcher's) marks its KEV CVEs as its own
    if (!a.items) for (const c of Array.isArray(a.kev) ? a.kev : []) { const p = el("span", "dz-pill bad op-kchip", `${c} · KEV`); p.title = "In CISA's Known Exploited Vulnerabilities list"; t.append(p); }
    if (a.important) t.append(el("span", "dz-pill bad", "Always important"));
    if (a.label && TREND[a.label === "persistent" ? "known" : a.label]) {
      const w = a.label === "persistent" ? ["Persistent", ""] : TREND[a.label];
      t.append(el("span", `dz-pill ${w[1]}`.trim(), w[0]));
    }
    if (a.kind === "indicator") t.append(el("span", "dz-pill info", "Indicator"));
    tr.append(t, window.lgWhole(el("td", null, a.reason || "")), el("td", "num", a.kind === "indicator" ? window.LGShare.count(a.records, "record") : count(a.hosts)));
    tr.append(openCell(r, name, why));
    rowOpens(tr, r);
    return tr;
  }
  function drawKinds() {
    const box = $g("patKinds"), list = (asks && asks.asks) || [];
    box.hidden = tab !== "asks" || !asks || !asks.ready;
    const n = { "": list.length, indicator: list.filter((a) => kindOf(a) === "indicator").length, pattern: list.filter((a) => kindOf(a) === "pattern").length };
    // Intel gathered still counting the day (indicators_ready false): "counting…", not a stuck 0, and the asks are
    // asked again until the count is in (the user, 2026-12-09)
    const counting = !!asks && asks.indicators_ready === false;
    for (const b of box.querySelectorAll("[data-kind]")) {
      b.setAttribute("aria-pressed", String(b.dataset.kind === kind));
      b.querySelector("b").textContent = counting && b.dataset.kind === "indicator" ? "counting…" : fmt(n[b.dataset.kind] || 0);
    }
    if (counting) refetchAsks();
  }
  // lgolink3d (the lead on live, 2026-12-10: the asks asked about every 6 s, 81 KB each, and the table redrawn on
  // EVERY answer, so a click between find and click missed): asked again only while Intel gathered is still counting,
  // backing off (5 s, 10 s, 20 s ... at most 60 s, 10 tries); an answer equal to the last one draws nothing; a changed
  // one redraws only the asks counts and panes, and waits while the pointer is over a table, so no row goes from under it
  let asksTimer = 0, asksTries = 0, asksSig = "";
  const asksDelay = (n) => Math.min(60000, 5000 * 2 ** n);
  function refetchAsks() {
    if (asksTimer || asksTries >= 10) return;
    asksTimer = setTimeout(async () => {
      asksTimer = 0; asksTries += 1;
      let next; try { next = await get(pv("/api/intel/patterns/asks")); } catch { return; }
      const sig = JSON.stringify(next);
      if (sig === asksSig) { if (next && next.indicators_ready === false) refetchAsks(); return; }
      asksSig = sig; asks = next;
      for (const c of (next && Array.isArray(next.kev)) ? next.kev : []) kevSet.add(String(c));   // op1217
      redrawAsks();
    }, asksDelay(asksTries));
  }
  function redrawAsks() {
    const busy = ["patAsks", "patKnown"].map((id) => $(id)).find((t) => t && t.matches(":hover"));
    if (busy) { busy.addEventListener("mouseleave", redrawAsks, { once: true }); return; }
    $g("patN0").textContent = asks && asks.ready ? fmt((asks.asks || []).length) : "–";
    $g("patN3").textContent = asks && asks.ready ? fmt((asks.known || []).length) : "–";
    drawAsks();
    syncBar();
  }
  function drawAsks() {
    const body = $g("patAsks").tBodies[0], kb = $g("patKnown").tBodies[0];
    body.replaceChildren(); kb.replaceChildren(); $g("patAsksMore").replaceChildren();
    const empty = (tb, words, span) => { const tr = el("tr", "dz-empty"), td = el("td", null, words); td.colSpan = span + 1 + (analyst ? 1 : 0); tr.append(td); tb.append(tr); };
    if (!asks || !asks.ready) {
      drawKinds();
      empty(body, "No asks yet: they are worked out with the patterns, once a report day has been read.", 3);
      empty(kb, "No known patterns yet.", 3);
      return;
    }
    drawKinds();
    const list = (asks.asks || []).filter((a) => !kind || kindOf(a) === kind), shown = asks.shown || 10;
    if (!list.length) empty(body, kind === "indicator" ? (asks.indicators_ready === false ? "Intel gathered has not counted the report day yet: its indicators show here once it has."
      : "No indicator seen for two names or in two reports on this report day.")
      : (asks.history_days || 0) < 7 ? `Learning the usual: ${fmt(asks.history_days || 0)} of 7 days counted so far. Asks start when a week is known.`
        : "Nothing well above its usual on this report day.", 3);
    (showAll ? list : list.slice(0, shown)).forEach((a, i) => body.append(askRow(a, i, false)));
    if (list.length > shown) {
      const b = el("button", "lg-btn sm ghost", showAll ? `Show the first ${shown} only` : `Show the other ${fmt(list.length - shown)}`); b.type = "button";
      b.addEventListener("click", () => { showAll = !showAll; drawAsks(); });
      $g("patAsksMore").append(b);
    }
    const imp = asks.important || [];
    $g("patImportantNote").textContent = imp.length ? `Always important today: ${fmt(imp.length)} (an infection and a CVE on the same host, a known-exploited CVE, abnormal issue counts, cross-organisation patterns). Each is asked once when new, and again only when it grows well above its usual.` : "";
    const known = asks.known || [];
    if (!known.length) empty(kb, "No known pattern on this report day.", 3);
    known.forEach((a, i) => kb.append(askRow(a, i, true)));
  }

  function drawShared(sh) {
    const head = $g("patSharedHead"), sb = $g("patShared").tBodies[0];
    sb.replaceChildren(); head.replaceChildren();
    const list = analyst ? ((data.result || {}).shared || []) : null;
    if (list) {
      // analysts (spec section 1): the address, its network, its names, hours, port spread and days seen
      // analysts: a tick box per address and the row's action, like the Organisational tab; nothing opens yet and no
      // analyst code is made from these rows until their own route lands (ABN_WHY, the Architect 2026-12-09 point 3)
      // lgolink3d (the Architect's S5-S7): Organisations affected (S5), the infection names as kind chips (S6), the
      // tick filter above narrows at once (S7); a row opens its infection combination in the analysis window
      const tick = el("th", "op-tick"); tick.dataset.label = "Tick"; head.append(tick);
      for (const h of ["Address", "Infections, issues and CVEs", "Organisations affected", "Hours seen", "Different source ports", "Days seen"]) head.append(el("th", null, h));
      head.append(el("th", "dz-act"));
      const finds = (data.findings && data.findings.shared) || [];
      const shown = abnRows().filter((x) => passes(x));
      for (const { s, i, keys, iss } of shown) {
        const f = finds.find((x) => x.key === `S:${s.ip}`);
        const tr = el("tr");
        const r = s.combination && window.LGPatternTable && HOSTS_PAGE ? { id: s.combination, code: s.combination, keys, nets: [], abn: true } : null;
        const tc = tickCell(`s|${i}`, { r, asn: "", why: ABN_WHY }, `abnormal issue count ${i + 1}`);
        const box = tc.querySelector("input"); box.classList.add("op-abn"); box.value = String(i);   // its place in the list, never the address
        tr.append(tc);
        const ip = el("td", "mono nw", s.ip); ip.append(" ", el("span", "dz-pill warn", "Abnormal issue count"));
        const it = el("td", "op-pat"); it.append(kindChips({ keys, iss }));
        const orgs = el("td", "op-nets"); orgs.append(el("span", "dz-pill op-net", `${netText(s.asn, s.network)} · 1`));
        tr.append(ip, it, orgs, el("td", "num", fmt(s.hours)), el("td", "num", `${Math.round((s.port_share || 0) * 100)}% of its events`), el("td", "num", f ? fmt((f.days || []).length) : "–"));
        tr.append(openCell(r, `abnormal issue count ${i + 1}`, ABN_WHY));
        rowOpens(tr, r);
        sb.append(tr);
      }
      if (!shown.length) { const tr = el("tr", "dz-empty"), td = el("td", null, list.length ? "No row carries every ticked infection." : "No abnormal issue count on this report day."); td.colSpan = 8; tr.append(td); sb.append(tr); }
      // Make analyst code for the ticked rows (pairroute part 2): pattern-acode.js puts its button in the bar's slot; the
      // event carries the rows' places in the list and the list's digest, never an address
      const slot = $g("patAbnSlot");
      if (slot && HOSTS_PAGE) {
        slot.replaceChildren();
        card.dispatchEvent(new CustomEvent("lg:abnormal-rows", { detail: { slot, digest: (data.result || {}).shared_digest || "",
          total: list.length, chosen: () => [...sb.querySelectorAll("input.op-abn:checked")].map((x) => Number(x.value)), max: 5000 } }));
      }
    } else if ((data.view || {}).shared_combinations) {
      // researchers (the spec; orgx PAGE_PATCH 3): one row per infection combination, its address count and
      // Organisations affected; a row opens the Intel gathered window on the combination (LG-AB key, hostpat_intel)
      const sc = data.view.shared_combinations;
      head.append(el("th", null, "Infections, issues and CVEs seen together"), el("th", "num", "Addresses"), el("th", null, "Organisations affected"), el("th", "dz-act"));
      for (const c of sc.rows || []) {
        const r = { combo: true, id: c.key, code: c.key, keys: (c.item_keys || []).map(String), kinds: c.kinds, iss: c.issues || [], total: c.hosts,
                    nets: affectedNets(c.organisations_affected), other: affectedOther(c.organisations_affected), thin: false };
        const tr = el("tr"), t = el("td", "op-pat");
        t.append(el("span", "op-code mono", c.key), kindChips(r));
        tr.append(t, el("td", "num", count(c.hosts)), netCell(r), openCell(r, c.key));
        rowOpens(tr, r);
        sb.append(tr);
      }
      if (!(sc.rows || []).length) { const tr = el("tr", "dz-empty"), td = el("td", null, "No abnormal issue count on this report day."); td.colSpan = 4; tr.append(td); sb.append(tr); }
    } else {
      head.append(el("th", null, "Network"), el("th", "num", "Abnormal issue counts"));
      if (!sh.nets.length && !sh.other) {
        const tr = el("tr", "dz-empty"), td = el("td", null, "No abnormal issue count on this report day.");
        td.colSpan = 2; tr.append(td); sb.append(tr);
      }
      for (const x of sh.nets) { const tr = el("tr"); tr.append(el("td", null, netText(x.asn, x.server)), el("td", "num", count(x.n))); sb.append(tr); }
      if (sh.other) { const tr = el("tr", "op-other"); tr.append(el("td", null, "Other networks"), el("td", "num", count(sh.other))); sb.append(tr); }
    }
    // the Architect's words (S ARCH_abnormal_issue_count_points.md 031b62d9, points 1 and 2), word for word; the figures
    // stand for HOSTPAT_SHARED_NAMES (E4: the day's own value, never fixed text), HOSTPAT_SHARED_HOURS and
    // HOSTPAT_SHARED_PORT_SHARE (tests/check_lgo_tables.py)
    const names = sharedNames(data);
    $g("patSharedNote").textContent = `One address with ${names} or more infection names, seen most of the day from changing source ports. Often many devices `
      + "behind one address (a carrier, a campus); not proven. Kept out of the patterns: listed here on its own. Its row states its issues, CVEs and services reports too."
      + (analyst ? "" : " Exact counts, every organisation named, never an address.");
  }

  // ---------------------------------------------------------------- one pattern: issues to tick, networks, days, hosts
  let seq = 0;
  // "Open the pattern" (lgolink2; the user, 2026-12-09: "it should appear just like this ... when you click open
  // pattern"): the Intel gathered window (intel.js LGIntel.openPattern) on this pattern, from every tab, on Definitions
  // and on Unusual activity, for every role; no host table in it. This card's own reading of the routes goes in as o.
  // start "pattern": the window opens on its Organisational pattern item (the selection bar's Make analyst code).
  // nobody waits for these: what was read but could not be shown is said
  const showPattern = (r) => window.LGLoader.later(openPattern(r), (words) => { $g("patStatus").textContent = `Could not open the pattern: ${words}`; });
  const readDrill = (then) => window.LGLoader.later(fetchDrill(false).then(then), (words) => $g("patDrill").append(el("p", "dz-status bad", `Could not show the pattern: ${words}`)));
  async function openPattern(r, start) {
    // a pair from Looking Glass asks has no pattern code: Open is its host table, as before (pairroute part 1); for an
    // analyst the analysis window (the lead, 2026-12-09: "analysts' asks pair rows open this window too. Only the click
    // target changes, not the asks layout")
    if (r.pair && analyst && HOSTS_PAGE && window.LGPatternTable) {      // (the old host table where the window is not loaded)
      if (namesP) await namesP.catch(() => {});
      return window.LGPatternTable.open("", { pair: r.key, title: r.name || "" });
    }
    if (r.pair && r.counts) return openPairCounts(r);
    if (r.pair) return openHosts(r);
    // lgolink3d: an ANALYST's pattern opens in the analysis window (pattern-table.js): the host table with its sections
    // as filter buttons; no Intel gathered window, no ticks, no Move to notes (the user, 2026-12-09). Researchers: as before
    // The window follows the PAGE (the user via the lead, 2026-12-09): Unusual activity (HOSTS_PAGE, the analysts' page)
    // gives the analysis window to everyone who sees addresses, administrators too; Definitions (researcher work) keeps
    // the Intel gathered window. On the analysts' page the Intel window is never the fallback.
    if (analyst && HOSTS_PAGE && !r.combo) {
      if (!window.LGPatternTable) { $g("patStatus").textContent = "The pattern's analysis window is not shown on this page (demo mode or a masked view)."; return; }
      if (namesP) await namesP.catch(() => {});
      return window.LGPatternTable.open(r.xo || r.code, { org: r.xo ? "" : (r.org || "") });
    }
    if (!window.LGIntel?.openPattern) { $g("patStatus").textContent = "The pattern window could not be loaded: reload the page."; return Promise.resolve(); }
    // a cross-organisation row opens on its own code (LG-XO, the user's "yes" 2026-12-09); drill-downs and the analyst
    // code stay on the pattern (its LG-O), which the analysts' routes take
    const win = r.xo || r.code || r.id;
    // lgolink3c: a row of the Organisational tab names its organisation, so the window's host base is the row's own
    // (that day's pattern hosts in that organisation; hostpat_intel.window_base); a cross row's base is its match
    const orgQ = !r.xo && r.org ? `org=${encodeURIComponent(r.org)}` : "";
    const across = pv(`/api/intel/patterns/${encodeURIComponent(win)}/across${orgQ ? `?${orgQ}` : ""}`);
    if (namesP) await namesP.catch(() => {});
    if (r.combo) {                                        // an infection combination (Abnormal issue counts, researchers)
      const day = (data.view || data.result || {}).day || "";
      return window.LGIntel.openPattern(r.code, {
        start: "pattern", drill: async () => ({ total: r.total, items: Object.fromEntries(r.keys.map((k) => [serverLabel(k), r.total])), item_keys: r.keys }),
        intelUrl: (k) => pv(`/api/intel/patterns/${encodeURIComponent(r.code)}/intel?item=${encodeURIComponent(k)}`),
        // lgolink3c (the user: "carry all of it only the intel window cant also dissect like how it already does?"): the
        // full set, each infection, services issue and CVE its own item under its kind
        acrossUrl: across, keys: () => r.keys, itemText: shortItem, count, openHosts: null,
        groupOf: (k) => ({ inf: "Infections", cve: "CVEs", rep: "Services and reports" })[String(k).slice(0, String(k).indexOf(":"))] || "Services and reports",
        itemCount: () => r.total, nets: () => r.nets.map((x) => ({ asn: x.asn, label: netText(x.asn, x.server), n: x.n })),
        otherNets: () => r.other, perDay: () => (day ? { [day]: r.total } : {}), csv: null, analyst: false, acode: null,
      });
    }
    const base = { row: r, ticks: [] };
    const latest = (j) => Object.keys(j.days || {}).sort(byText).pop() || "";
    // lgolink3c (the user: "the amount that matches in every organisation"): a row of the spec tabs (Organisational,
    // Cross-organisation) opens on the row's own figures, so every figure of the window tallies with the row: its
    // count, its day, its organisation(s); each issue's count is the server's on the same base (intel answer's total).
    // A cross row: every organisation listed is matched, named with its exact count and counted in the Match (S1, S9,
    // the lift); no "Other networks" figure and no whole-pattern figure (no all-hosts count, the lead).
    const own = !!(r.xo || r.org);
    const rowDay = (data.view || data.result || {}).day || "";
    const matched = r.xo ? r.nets.map((x) => ({ asn: x.asn, label: netText(x.asn, x.server), n: x.n })) : [];
    // the row day's hosts: an Organisational row's count; a cross row's every matched organisation's exact hosts summed
    // (the window's host base, window_base), never its Match, which is the smallest per-organisation count (lgolink3c,
    // the lead: "Every figure in the window must equal the hosts behind it")
    const rowHosts = r.xo ? r.nets.reduce((a, x) => a + (Number(x.n) || 0), 0) : r.total;
    const rowDrill = async () => ({ total: r.total, items: {}, item_keys: r.keys, per_day: rowDay ? { [rowDay]: rowHosts } : {} });
    return window.LGIntel.openPattern(win, {
      start,
      lgo: r.code,                                     // the analyst code is made on the pattern's LG-O
      cross: r.xo ? { match: r.total, orgs: matched, other: 0 } : null,
      // a matched organisation opens its own part (2026-12-11): the same window on its hosts only
      orgOpen: r.xo ? (x) => openOrgPart(r.xo, x, r.keys.map(String), `Cross-organisation pattern · ${x.label}`, () => openPattern(r, start)) : null,
      fromParts: own,                                  // each issue's count: the intel answer's total on the row's base
      ...(own ? { drill: rowDrill } : {}),
      drillUrl: drillUrl(base),
      intelUrl: (k) => pv(`/api/intel/patterns/${encodeURIComponent(win)}/intel?item=${encodeURIComponent(k)}${orgQ ? `&${orgQ}` : ""}`),
      acrossUrl: across,
      // the pattern's own issues; a researcher's only those the pattern's answer lists (5 or more hosts carry them)
      keys: (j) => r.keys.map(String).filter((k) => analyst || (j.item_keys || []).includes(k)),
      // grouped by the universal kinds, as the platforms group them (the user, 2026-12-09: "it should be universal like
      // how ifections are how issues are how cves are"): Infections, Issues (a services report, by its title), CVEs
      itemText: shortItem, count,
      groupOf: (k) => ({ inf: "Infections", cve: "CVEs", rep: "Services and reports" })[String(k).slice(0, String(k).indexOf(":"))] || "Services and reports",
      // a network's drill-down (analysts, Unusual activity): the analysts' host view on that network
      openHosts: analyst && HOSTS_PAGE ? (asn) => openHosts(r, asn) : null,
      itemCount: (j, k) => (j.items || {})[analyst ? k : serverLabel(k)],
      nets: own ? () => (r.org ? [{ asn: r.org, label: netText(r.org, (r.nets[0] || {}).server), n: r.total }] : [])
        : (j) => netEntries(j).map((x) => ({ asn: x.asn, label: netText(x.asn, x.server), n: x.n })),
      otherNets: own ? () => 0 : (j) => j.other_networks || 0,
      perDay: own ? (j) => j.per_day || {} : perDay,
      // the counts CSV through the same route with download=1: logged as today (hostpat.py export_logged; data_access);
      // not on a spec row's window (lgolink3c): those counts are over every kept day, not the row's
      csv: own ? null : (status) => download(drillUrl(base), `looking-glass-pattern-${r.code}-counts.csv`, drillCsv, status),
      analyst: analyst && HOSTS_PAGE,
      // Make analyst code (pattern-acode.js listens on this card): the latest kept day and its host count, display only;
      // a spec row's: the row's day and count (the server picks that day's pattern hosts in the organisation)
      // E1: an Organisational row's code is its organisation's hosts with exactly the shown set (asn: the row's own)
      acode: analyst && HOSTS_PAGE ? (own ? () => ({ target: card, day: rowDay, total: r.total, asn: r.org || "" })
        : (j) => ({ target: card, day: latest(j), total: (j.days || {})[latest(j)] || 0 })) : null,
    });
  }
  const groupOfItem = (k) => ({ inf: "Infections", cve: "CVEs", rep: "Services and reports" })[String(k).slice(0, String(k).indexOf(":"))] || "Services and reports";
  // one organisation's part of a Cross-organisation (LG-XO) or Known pattern (LG-KP) window (2026-12-11, the user: "the
  // organisations listed are also useless ... so researcher can do deep drilldowns"): the same window on that
  // organisation's hosts only (?org=, hostpat_intel.window_base), each issue its own Intel gathered analysis with its
  // LG-C codes, its own Across reports with LG-X codes; back to the whole pattern from its path
  function openOrgPart(code, x, keys, kindWord, back) {
    const q = `org=${encodeURIComponent(x.asn)}`;
    return window.LGIntel.openPattern(code, {
      start: "pattern", kind: kindWord, title: `${code} · ${x.label}`, org: { asn: String(x.asn), label: x.label }, backTo: back,
      patternCode: /^LG-KP-/.test(code) ? code : "", fromParts: true,
      drill: async () => ({ total: x.n, items: {}, item_keys: keys, per_day: {} }),
      intelUrl: (k) => pv(`/api/intel/patterns/${encodeURIComponent(code)}/intel?item=${encodeURIComponent(k)}&${q}`),
      acrossUrl: pv(`/api/intel/patterns/${encodeURIComponent(code)}/across?${q}`),
      keys: () => keys, itemText: shortItem, count, openHosts: null, groupOf: groupOfItem,
      itemCount: () => x.n, nets: () => [{ asn: String(x.asn), label: x.label, n: x.n }], otherNets: () => 0,
      perDay: () => ({}), csv: null, analyst: false, acode: null,
    });
  }
  // a Known pattern (an issue pair, no pattern code) opened by a researcher (2026-12-11): the Intel gathered window on
  // the pair's counts, as an Abnormal issue count row opens (r.combo above); its networks at the floor, no address
  async function openPairCounts(r) {
    if (!window.LGIntel?.openPattern) { $g("patStatus").textContent = "The pattern window could not be loaded: reload the page."; return; }
    let j;
    try { j = await get(pv(`/api/intel/pattern-pairs/counts?key=${encodeURIComponent(r.key)}`)); }
    catch (e) { $g("patStatus").textContent = `Could not open the pattern: ${why(e)}`; return; }
    if (namesP) await namesP.catch(() => {});
    const keys = (j.item_keys || r.keys).map(String);
    const nets = Object.entries(j.networks || {}).map(([asn, x]) => ({ asn, label: netText(asn, x.name), n: x.hosts }))
      .sort((a, b) => b.n - a.n);
    // with its code (LG-KP, listed on the report day): each issue answered as Intel gathered answers it on the pattern's
    // hosts, its Across reports, and each organisation its own part (the user, 2026-12-11: "0 records", no drill-down)
    const kp = /^LG-KP-[0-9A-F]{10}$/.test(j.kp_code || "") ? j.kp_code : "";
    const title = r.name || keys.map(shortItem).join(" + ");
    const again = () => openPairCounts(r);
    return window.LGIntel.openPattern(title, {
      start: "pattern", kind: "Known pattern", patternCode: kp,
      itemNote: `Seen together on the report day ${j.day || ""}: every host of this Known pattern carries it.`, drill: async () => ({ total: j.total, items: Object.fromEntries(keys.map((k) => [serverLabel(k), j.total])), item_keys: keys }),
      intelUrl: kp ? (k) => pv(`/api/intel/patterns/${encodeURIComponent(kp)}/intel?item=${encodeURIComponent(k)}`) : null,
      acrossUrl: kp ? pv(`/api/intel/patterns/${encodeURIComponent(kp)}/across`) : null,
      orgList: nets, orgOpen: kp ? (x) => openOrgPart(kp, x, keys, `Known pattern · ${x.label}`, again) : null,
      keys: () => keys, itemText: shortItem, count, openHosts: null,
      groupOf: (k) => ({ inf: "Infections", cve: "CVEs", rep: "Services and reports" })[String(k).slice(0, String(k).indexOf(":"))] || "Services and reports",
      itemCount: () => j.total, nets: () => nets, otherNets: () => j.other_networks || 0,
      perDay: () => (j.day ? { [j.day]: j.total } : {}), csv: null, analyst: false, acode: null,
    });
  }
  // "Hosts" (analysts, Unusual activity only; the user, 2026-12-09: "yes"): the analysts' own host view of the pattern,
  // below the card, as before: tick boxes, networks, days and its host table
  async function openHosts(r, asn) {
    open = { row: r, ticks: [], base: null, cur: null, err: "", hosts: null, hostErr: "", asn: asn ? String(asn) : "" };
    render(false);
    await fetchDrill(true);
    $g("patDrill").scrollIntoView?.({ block: "nearest" });
  }
  const tickQuery = (o) => o.ticks.map((t) => `tick=${encodeURIComponent(t)}`).join("&");
  const drillUrl = (o) => pv(`/api/intel/patterns/${encodeURIComponent(o.row.code || o.row.id)}${tickQuery(o) ? `?${tickQuery(o)}` : ""}`);
  // a pair from Looking Glass asks without a pattern code (pairroute part 1): its own host route, by the row's key
  const hostsUrl = (o) => o.row.code || o.row.id
    ? `/api/intel/patterns/${encodeURIComponent(o.row.code || o.row.id)}/hosts?${[tickQuery(o), o.asn ? `asn=${encodeURIComponent(o.asn)}` : ""].filter(Boolean).join("&")}`
    : `/api/intel/pattern-pairs/hosts?${[`key=${encodeURIComponent(o.row.key)}`, o.asn ? `asn=${encodeURIComponent(o.asn)}` : ""].filter(Boolean).join("&")}`;

  async function fetchDrill(first) {
    const box = $g("patDrill"); box.hidden = false;
    const me = ++seq, o = open;
    const work = async () => {
      if (!o.row.pair) try {                             // a pair has no pattern route: only its host table
        const j = await get(drillUrl(o));
        if (me !== seq) return;
        o.cur = j; o.err = ""; if (first || !o.base) o.base = j;
      } catch (e) { if (me === seq) o.err = why(e); }
      if (analyst && HOSTS_PAGE) {
        try { const h = await get(hostsUrl(o)); if (me === seq) { o.hosts = h; o.hostErr = ""; } }
        catch (e) { if (me === seq) { o.hosts = null; o.hostErr = why(e); } }
      }
    };
    // a tick never shows the loading screen (the user, 2026-12-09: "when i tick it always loads that is annoying"): only
    // the first open does; a tick narrows the host table at once (tickNow) and this quiet fetch updates the counts after
    if (first && window.LGLoader?.pane) await window.LGLoader.pane(box, "Opening the pattern…", work); else await work();
    if (me === seq) drawDrill();
  }

  // a tick: the host table narrowed at once from the rows already loaded (a host carries every ticked issue), then ONE
  // quiet fetch, debounced, for the counts (no loading screen, nothing blanked while it runs)
  let tickT = 0;
  function tickNow() {
    if (!open) return;
    open.narrowed = true; drawDrill();
    clearTimeout(tickT); tickT = setTimeout(() => { if (open) readDrill(() => { if (open) { open.narrowed = false; drawDrill(); } }); }, 350);
  }
  const carriesAll = (row, ticks) => ticks.every((k) => (row.issues || []).includes(k) || (row.issues || []).includes(serverLabel(k)) || (row.own || []).includes(k));
  function section(title) { const s = el("div", "op-sec"); s.append(el("h3", null, title)); return s; }

  function drawDrill() {
    const box = $g("patDrill"), o = open;
    if (!o) { box.hidden = true; box.replaceChildren(); return; }
    box.hidden = false; box.replaceChildren();
    const head = el("div", "op-dhead");
    const t = el("div", "op-dtitle");
    if (o.row.pair) t.append(el("span", "dz-pill info", "Pair from Looking Glass asks"), el("b", null, o.row.name));
    else t.append(el("span", "op-code mono", o.row.code), el("b", null, o.row.keys.map(itemText).join(", ")));
    const acts = el("div", "op-dacts");
    const dl = el("button", "lg-btn sm ghost", "Download the counts (CSV)"); dl.type = "button";
    const close = el("button", "lg-btn sm ghost", "Close the pattern"); close.type = "button";
    close.addEventListener("click", () => { open = null; seq++; drawDrill(); render(false); });
    acts.append(...(o.row.pair ? [] : [dl]), close);
    head.append(t, acts); box.append(head);
    const dst = el("p", "dz-status op-dstatus"); dst.setAttribute("role", "status"); box.append(dst);
    if (o.row.pair) { if (analyst && HOSTS_PAGE) box.append(hostTable(o)); return; }   // nothing to tick for a pair
    if (o.err) { box.append(el("p", "dz-status bad", `Could not open the pattern: ${o.err}`)); return; }
    const j = o.cur, base = o.base;
    if (!j || !base) return;
    dl.addEventListener("click", () => download(drillUrl(o), `looking-glass-pattern-${o.row.code}-counts.csv`, drillCsv, dst));
    const nets = j.networks || {};
    const netN = Object.keys(nets).length;
    const line = analyst ? `${count(j.total)} ${num(j.total) === 1 ? "host" : "hosts"}, ${fmt(netN)} ${netN === 1 ? "network" : "networks"}, over every kept day`
      : `${window.LGShare.count(j.total, "host")} over every kept day`;
    box.append(el("p", "op-count", (o.ticks.length ? "With every ticked issue: " : "The whole pattern: ") + line
      + (o.narrowed ? " (the counts follow in a moment; the host table below is narrowed already)" : "")));
    const under = !analyst && j.per_day == null && j.items == null;
    if (under) box.append(el("p", "op-muted", "Fewer than 5 hosts carry all the ticked issues, so nothing more is shown. Untick an issue to widen it again."));

    // 1) issues, each with a tick box: the list is the unticked pattern's (the only issues that may be ticked)
    const own = new Set(o.row.keys.map(String));
    const keys = analyst ? Object.keys(base.items || {}) : (base.item_keys || []).slice();
    const baseN = (k) => num((base.items || {})[analyst ? k : serverLabel(k)]);
    const n = (k) => { const it = j.items || {}; return analyst ? it[k] : it[serverLabel(k)]; };
    keys.sort((a, b) => (own.has(b) - own.has(a)) || (baseN(b) - baseN(a)) || itemText(a).localeCompare(itemText(b)));
    const s1 = section("Issues: tick to narrow");
    const ul = el("ul", "op-ticks");
    for (const [i, k] of keys.entries()) {
      const li = el("li", own.has(k) ? "op-own" : null);
      const id = `patTick-${i}`;
      const cb = el("input"); cb.type = "checkbox"; cb.id = id; cb.name = id; cb.checked = o.ticks.includes(k);
      cb.addEventListener("change", () => { o.ticks = cb.checked ? [...o.ticks, k] : o.ticks.filter((x) => x !== k); tickNow(); });
      const lb = el("label"); lb.htmlFor = id;
      lb.append(el("span", "op-iname", itemText(k)));
      const c = n(k);
      lb.append(el("span", "op-n", c == null ? "" : window.LGShare.count(c, "host")));
      li.append(cb, lb); ul.append(li);
    }
    if (!keys.length) ul.append(el("li", "op-muted", "No issue that 5 or more of its hosts carry."));
    s1.append(ul);
    if (!analyst) s1.append(el("p", "op-muted", "Only issues 5 or more of the pattern's hosts carry are listed. Every count under 5 reads \"fewer than 5\"."));
    box.append(s1);
    if (under) return;

    // 2) networks
    const s2 = section("Networks");
    const nl = el("ul", "op-list");
    for (const x of netEntries(j)) { const li = el("li"); li.append(el("span", null, netText(x.asn, x.server)), el("span", "op-n", count(x.n))); nl.append(li); }
    if (j.other_networks) { const li = el("li", "op-other"); li.append(el("span", null, "Other networks"), el("span", "op-n", count(j.other_networks))); nl.append(li); }
    if (!nl.children.length) nl.append(el("li", "op-muted", "Fewer than 5 in every network."));
    s2.append(nl); box.append(s2);

    // 3) days seen (of the kept days)
    const s3 = section("Days seen");
    const dl3 = el("ul", "op-list");
    const per = perDay(j);
    for (const d of Object.keys(per).sort((a, b) => (a < b ? -1 : 1))) { const li = el("li"); li.append(el("span", null, dayText(d)), el("span", "op-n", window.LGShare.count(per[d], "host"))); dl3.append(li); }
    if (!dl3.children.length) dl3.append(el("li", "op-muted", "Not in the kept days."));
    s3.append(dl3); box.append(s3);

    // 4) the finding (analysts): its days, open or closed, and the retention words
    if (analyst && j.finding) {
      const f = j.finding, s4 = section("Its finding");
      s4.append(el("p", null, `${f.status === "closed" ? "Closed" : "Open"} · seen on ${fmt((f.days || []).length)} ${(f.days || []).length === 1 ? "day" : "days"}, first ${dayText(f.first)}, last ${dayText(f.last)}`));
      if (f.hosts_note) s4.append(el("p", "op-muted", `${window.LGShare.count(f.hosts_count, "host")}: ${f.hosts_note}.`));
      box.append(s4);
    }
    if (analyst && HOSTS_PAGE) box.append(hostTable(o));
  }
  const netEntries = (j) => Object.entries(j.networks || {}).map(([a, v]) => ({ asn: a, n: typeof v === "object" ? v.hosts : v, server: typeof v === "object" ? v.name : "" }))
    .sort((a, b) => num(b.n) - num(a.n));
  const perDay = (j) => (analyst ? j.days : j.per_day) || {};       // each day's number of hosts
  function drillCsv(j) {
    const out = [["Kind", "Name", "Hosts"]];
    out.push(["Total", "over every kept day", count(j.total)]);
    for (const [k, v] of Object.entries(j.items || {})) out.push(["Issue", analyst ? itemText(k) : labelText(k), count(v)]);
    for (const x of netEntries(j)) out.push(["Network", netText(x.asn, x.server), count(x.n)]);
    if (j.other_networks) out.push(["Network", "Other networks", count(j.other_networks)]);
    for (const [d, v] of Object.entries(perDay(j))) out.push(["Day", d, count(v)]);
    return out;
  }

  // the analysts' host table (spec :37-47): its own route; grouped by network with a header row per network, and a filter
  function hostTable(o) {
    const s = section("Its hosts (analysts)");
    if (o.hostErr) { s.append(el("p", "dz-status bad", `Could not load the hosts: ${o.hostErr}`)); return s; }
    const h = o.hosts;
    if (!h) return s;
    const bar = el("div", "op-hbar");
    const sel = el("select", "dz-input lg-enhance"); sel.id = "patNetFilter"; sel.name = "patNetFilter"; sel.setAttribute("aria-label", "Show one network");
    sel.append(new Option("Every network", ""));
    for (const [a, v] of Object.entries(h.networks || {}).sort((x, y) => y[1].hosts - x[1].hosts)) sel.append(new Option(`${netText(a, v.name)} · ${fmt(v.hosts)}`, a));
    sel.value = o.asn;
    sel.addEventListener("change", () => { o.asn = sel.value; readDrill(); });
    const st = el("span", "dz-status"); st.setAttribute("role", "status");
    const dl = el("button", "lg-btn sm ghost", "Download the hosts (CSV)"); dl.type = "button";
    dl.addEventListener("click", () => download(hostsUrl(o), o.row.pair ? "looking-glass-asks-pair-hosts.csv" : `looking-glass-pattern-${o.row.code}-hosts.csv`, hostsCsv, st));
    bar.append(sel, dl, st); s.append(bar);
    // "Make analyst code" (spec :150): static/js/pattern-acode.js puts its button in this slot. It sends the pattern's
    // code, the ticks and the network to the existing analyst-code route, never an address: the server picks the hosts
    if (h.acode) {
      const slot = el("span", "op-acode"); bar.insertBefore(slot, st);
      card.dispatchEvent(new CustomEvent("lg:pattern-hosts", { detail: { slot, code: h.acode.pattern || "", pair: h.acode.pair || "",
        ticks: [...(h.acode.ticks || [])], asn: h.acode.asn, day: h.acode.day, total: h.acode.hosts, max: h.acode.max } }));
    }
    s.append(el("p", "op-count", `${fmt(h.total)} ${h.total === 1 ? "host" : "hosts"}, ${window.LGShare.count(Object.keys(h.networks || {}).length, "network")} on ${dayText(h.day)}`
      + (o.asn ? ` (this network: ${fmt(h.total)} of ${fmt(h.all_total)})` : "")));
    const wrap = el("div", "table-wrap dz-table"), tbl = el("table", "op-hosts"), thead = el("thead"), hr = el("tr");
    for (const c of ["Host IP", "Events", "Infections / categories", "City", "ASN", "First seen", "Last seen"]) hr.append(el("th", null, c));
    thead.append(hr); tbl.append(thead);
    const tb = el("tbody");
    const groups = {};
    const shownRows = o.narrowed && o.ticks.length ? (h.rows || []).filter((r) => carriesAll(r, o.ticks)) : (h.rows || []);
    for (const r of shownRows) (groups[r.asn] = groups[r.asn] || []).push(r);
    const many = Object.keys(groups).length > 1;
    for (const [a, list] of Object.entries(groups).sort((x, y) => y[1].length - x[1].length)) {
      if (many) { const gr = el("tr", "op-group"), td = el("td", null, `${netText(a, list[0].network)} · ${window.LGShare.count(list.length, "host")}`); td.colSpan = 7; gr.append(td); tb.append(gr); }
      for (const r of list) {
        const tr = el("tr");
        const ipc = el("td", "mono nw", r.ip);
        if (r.label) ipc.append(" ", el("span", "dz-pill warn", r.label));
        const iss = el("td", "mono");
        const ownSet = new Set(r.own || []);
        (r.issues || []).forEach((x, i) => { if (i) iss.append(", "); iss.append(window.lgWhole(el(ownSet.has(x) ? "b" : "span", null, labelText(x)))); });
        tr.append(ipc, el("td", "num", r.in_memory ? fmt(r.events) : "not in memory"), iss, el("td", null, r.city || ""),
          el("td", null, netText(r.asn, r.network)), el("td", "mono nw", r.first || ""), el("td", "mono nw", r.last || ""));
        tb.append(tr);
      }
    }
    if (!(h.rows || []).length) { const tr = el("tr", "dz-empty"), td = el("td", null, "No host carries every ticked issue on this day."); td.colSpan = 7; tr.append(td); tb.append(tr); }
    tbl.append(tb); wrap.append(tbl); s.append(wrap);
    if (h.cut) s.append(el("p", "op-muted", `The ${fmt(h.cut)} quietest hosts are left out of the table; the download holds the same rows.`));
    return s;
  }
  function hostsCsv(h) {
    const out = [["Host IP", "Label", "Events", "Infections / categories", "City", "Network", "First seen", "Last seen"]];
    for (const r of h.rows || []) out.push([r.ip, r.label || "", r.in_memory ? r.events : "", (r.issues || []).map(labelText).join("; "), r.city || "", netText(r.asn, r.network), r.first || "", r.last || ""]);
    return out;
  }

  // ---------------------------------------------------------------- the card's own download (the tab shown)
  function listCsv(j) {
    if (tab === "asks" || tab === "known") {
      const out = [["Kind", "Seen together", "Label", "Why", "Hosts", "Records"]];
      const list = ((tab === "asks" ? j.asks : j.known) || []).filter((a) => tab !== "asks" || !kind || kindOf(a) === kind);
      for (const a of list) {
        out.push([kindOf(a) === "indicator" ? "Indicator" : "Organisational pattern", (a.labels || []).map(labelText).join(" + "), a.label || "", a.reason || "",
          a.kind === "indicator" ? "" : count(a.hosts), a.kind === "indicator" ? count(a.records) : ""]);
      }
      return out;
    }
    const v = (j.analyst ? j.result : j.view) || {};
    if (tab === "shared" && !j.analyst && v.shared_combinations) {   // researchers: the combinations, as the table (lgolink3)
      const out = [["Combination", "Infections", "Issues", "CVEs", "Services and reports", "Addresses", "Organisations affected"]];
      const of = (c, k) => (c.kinds || {})[k] || [];
      for (const c of v.shared_combinations.rows || []) out.push([c.key, (c.names || []).join("; "), issText({ iss: c.issues }),
        of(c, "cves").map((x) => (kevSet.has(x) ? `${x} (KEV)` : x)).join("; "), of(c, "services").map((x) => repTitles[x] || x).join("; "), count(c.hosts),
        (c.organisations_affected || []).map((x) => `${x.other ? "Other networks" : netText(x.asn, x.name)}: ${count(x.hosts)}`).join("; ")]);
      return out;
    }
    if (tab === "shared") {
      const sh = sharedCounts(j), out = [["Network", "Abnormal issue counts"]];
      for (const x of sh.nets) out.push([netText(x.asn, x.server), count(x.n)]);
      if (sh.other) out.push(["Other networks", count(sh.other)]);
      return out;
    }
    if (tab === "cross") {                                // the same rows as the table: one per pattern per network
      // one line per organisation with its own count (orgx PAGE_PATCH 2); no Match column (intellink, the user)
      const out = [["Pattern code", "Seen together", "Issues", "Organisation", "Hosts in this organisation", "Days seen"]];
      for (const r of (v.cross_rows ? specRows(v.cross_rows, true, j) : byGroup(toRows(j).filter((x) => x.cross)))) {
        for (const x of r.nets) out.push([r.xo || r.code, r.keys.map(csvItem).join("; "), issText(r), netText(x.asn, x.server), count(x.n), r.days == null ? "" : r.days]);
        if (r.other) out.push([r.xo || r.code, r.keys.map(csvItem).join("; "), issText(r), "Other networks", count(r.other), r.days == null ? "" : r.days]);
      }
      return out;
    }
    const out = [["Code", "Seen together", "Issues", "Hosts", "Organisations affected", "Days seen", "Trend"]];
    for (const r of (v.org_rows ? specRows(v.org_rows, false, j) : toRows(j))) {
      out.push([r.code, r.keys.map(csvItem).join("; "), issText(r), count(r.total), r.nets.map((x) => `${netText(x.asn, x.server)}: ${count(x.n)}`).concat(r.other ? [`Other networks: ${count(r.other)}`] : []).join("; "),
        r.days == null ? "" : r.days, r.trend || ""]);
    }
    return out;
  }
  $g("patDownload").addEventListener("click", () => {
    const url = pv(tab === "asks" || tab === "known" ? "/api/intel/patterns/asks" : "/api/intel/patterns");
    window.LGLoader.later(download(url, `looking-glass-${tab === "cross" ? "cross-organisation-patterns" : tab === "patterns" ? "organisational-patterns" : tab === "shared" ? "abnormal-issue-counts" : tab === "asks" ? "asks" : "known-patterns"}.csv`, listCsv, $g("patStatus")), (words) => { $g("patStatus").textContent = `The list could not be saved: ${words}`; });
  });

  // ---------------------------------------------------------------- events
  for (const b of card.querySelectorAll("[data-pat]")) b.addEventListener("click", () => { if (tab !== b.dataset.pat) picked.clear(); tab = b.dataset.pat; render(); });
  // the selection bar (analysts): what it opens is the pattern's own drill-down, and Make analyst code is the button
  // pattern-acode.js puts in that drill-down's host table: no other route, no other write
  $g("patSelAll").addEventListener("change", () => {
    const on = $g("patSelAll").checked;
    for (const cb of tickBoxes()) if (cb.checked !== on) { cb.checked = on; cb.dispatchEvent(new Event("change")); }
    syncBar();
  });
  $g("patSelClear").addEventListener("click", () => { picked.clear(); render(false); });
  $g("patSelOpen").addEventListener("click", () => { const x = [...picked.values()].find((y) => y.r); if (x) showPattern(x.r); });
  $g("patSelAcode").addEventListener("click", async () => {
    const x = [...picked.values()][0];
    if (!x || !x.r) return;
    // the pattern's window on its Organisational pattern item, where pattern-acode.js put its button (lgolink2)
    await openPattern(x.r, "pattern");
    // a pair: its host table (openHosts), whose slot pattern-acode.js fills, as before lgolink2
    const b = window.LGPatternTable && analyst && HOSTS_PAGE ? document.querySelector("#ptWin .pt-acode button")
      : x.r.pair ? $g("patDrill").querySelector(".op-acode button") : document.querySelector(".ig-modal .op-acode button");
    if (b && !b.disabled) b.click();
    else $g("patStatus").textContent = b ? `No analyst code for this pattern: ${b.title}` : "This pattern offers no analyst code (see its Organisational pattern item).";
  });
  for (const b of card.querySelectorAll("#patKinds [data-kind]")) b.addEventListener("click", () => { kind = b.dataset.kind; showAll = false; drawAsks(); });
  $g("patSearch").addEventListener("input", () => render(false));
  // a link to one tab (#asks, from the research and TI analyst pages; the map's figures #patterns, #shared, #cross): that tab, and the card
  // in view; #cross falls back to the patterns tab for a role without it (load())
  const hashTab = (location.hash || "").slice(1);
  if (["asks", "patterns", "shared", "cross"].includes(hashTab)) tab = hashTab;
  window.LGBack?.keep("patterns", () => tab, (v) => { if (Object.keys(PANES).includes(v)) tab = v; });
  const label = "Opening the organisational patterns…";
  const first = new Promise((ok) => { firstAnswer = ok; });
  const p = window.LGLoader?.card ? window.LGLoader.card(card, label, load) : load();
  Promise.resolve(p).then(() => firstAnswer(), (e) => { firstAnswer(); throw e; });   // a failure still reported as before
  if (window.LGLoader?.wait) window.LGLoader.wait(first, label);
  // a link to one tab brings the card into view once it is drawn: scrolled while its loading pane still showed, the
  // page was too short, the scroll stopped at the page's end and the tab's table came in below the screen (measured
  // on the test machine 2026-12-09: page 1370 px then 1896 px, the table's top at 899 of 912 px)
  if (["patterns", "shared", "cross"].includes(hashTab)) {
    const t0 = Date.now();
    const bring = () => {
      if (card.querySelector(".lg-pane-loading") && Date.now() - t0 < 15000) { setTimeout(bring, 100); return; }
      requestAnimationFrame(() => card.scrollIntoView?.({ block: "start" }));
    };
    Promise.resolve(p).then(bring, bring);
  }
})();
