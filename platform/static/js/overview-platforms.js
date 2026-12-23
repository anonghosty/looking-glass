/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the Overview's report day, for the roles that see the platforms (overview.html, body[data-platforms]):
   the day's figures, the activity by 15 minutes and by attack type, the reports monitored (network communications and
   services), Shadowserver's special reports, the constituency line and the Glossary tab of both platforms.
   It was the map page's Overview (app.js loadIntro); since 2026-12-09 the Overview is its own page for every role, with
   no map under it (the user: "the layout of the researcher it is the correct layout"). The same requests and the same
   words: /api/overview, /api/svc/facets, /api/svc/glossary, /api/report_glossary and /api/settings/public, counts and
   report names only, never a host. Live: refreshed every minute, and within ~15 s when the services platform's clock
   says its data changed. */
(() => {
  "use strict";
  if (!document.body.dataset.platforms || !document.getElementById("introStats")) return;
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const fmt = (n) => Math.round(n).toLocaleString("en-US");
  const mq = (q) => window.matchMedia(q).matches;
  const reducedMotion = mq("(prefers-reduced-motion: reduce)");
  const LT = () => window.LGTime || { on: () => false, also: () => "", slot: () => "", tag: () => "UTC", place: () => "UTC" };
  const hhmm = (m) => `${String(Math.floor(m / 60) % 24).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
  const httpUrl = (u) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };
  // a share in words that never mislead (loader.js LGShare), as on the platforms
  // every share in words through LGShare (loader.js, loaded before this file by overview.html): never 0% or 100% for a part
  const pct = (n, total) => { const f = n / Math.max(1, total); return window.LGShare.pct(f, f < 0.1 ? 1 : 0); };
  // demo mode is the platforms' own switch (kept in this browser): the same requests as the map page made
  const demo = (() => { try { return JSON.parse(localStorage.getItem("tm.demo")) === true; } catch { return false; } })();
  async function getJSON(url) {
    if (demo) url += (url.includes("?") ? "&" : "?") + "demo=1";
    const r = await fetch(url, { cache: "no-store", credentials: "same-origin" });
    if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
    return r.json();
  }
  const CLASS_COLOR = { "Botnet C2": "#5b8def", "Brute force": "#e2a336", "Scanning": "#12a594", "DDoS": "#d6409f",
    "Initial access": "#8e7cf0", "IP spoofing": "#c98a5e", "Spam": "#a1c45a", "Other": "#b0b4ba" };
  const classColor = (c) => CLASS_COLOR[c] || CLASS_COLOR.Other;
  const CLASS_INFO = {
    "Botnet C2": "Infected devices calling botnet sinkholes", "Brute force": "Password-guessing attempts against honeypots",
    "Scanning": "Hosts probing honeypots for vulnerable services", "DDoS": "Hosts taking part in, or targeted by, denial-of-service attacks",
    "Initial access": "Malware payloads executed on users' machines", "IP spoofing": "Networks that let forged source addresses out",
    "Spam": "Spam campaigns linked to local hosts",
  };

  // ---- the hover explanations (as on the platforms)
  const tipEl = $("tip");
  let lastPointer = "mouse";
  const isTouchLike = () => lastPointer === "touch" || lastPointer === "pen" || mq("(hover: none)");
  function hideTip() { if (tipEl) tipEl.hidden = true; clearTimeout(hideTip._t); }
  function showTip(evt, nodes) {
    if (!tipEl) return;
    tipEl.replaceChildren(...nodes); tipEl.hidden = false;
    const pad = 14, w = tipEl.offsetWidth, h = tipEl.offsetHeight;
    let x = evt.clientX + pad, y = evt.clientY + pad;
    if (x + w > window.innerWidth - 8) x = evt.clientX - w - pad;
    if (y + h > window.innerHeight - 8) y = evt.clientY - h - pad;
    tipEl.style.left = `${Math.max(8, x)}px`; tipEl.style.top = `${Math.max(8, y)}px`;
    clearTimeout(hideTip._t);
    if (isTouchLike()) hideTip._t = setTimeout(hideTip, 3500);
  }
  document.addEventListener("pointerdown", (e) => { lastPointer = e.pointerType || "mouse"; }, true);
  document.addEventListener("touchstart", () => { lastPointer = "touch"; hideTip(); }, { capture: true, passive: true });
  document.addEventListener("scroll", () => { if (lastPointer !== "mouse") hideTip(); }, { capture: true, passive: true });
  window.addEventListener("blur", hideTip);
  const tipLine = (b, rest) => { const d = el("div"); if (b) d.append(el("b", null, b)); if (rest) d.append(document.createTextNode(rest)); return d; };
  function attachTip(node, fn) {
    node.addEventListener("mousemove", (e) => { const c = fn(e); if (c) showTip(e, c); else hideTip(); });
    node.addEventListener("mouseleave", hideTip);
  }
  const GLOSSARY = window.LG_GLOSSARY || [];
  const TERMS = {};
  for (const g of GLOSSARY) for (const it of g.items) TERMS[it.key] = it;
  const LABEL_TERMS = { "reports": "reports_count", "reports with data": "report", "source hosts": "source_host",
    "infections / categories": "infection", "affected cities": "affected_city", "hosts seen in several": "cross_report",
    "events observed": "event", "events": "event", "report": "report" };
  const LABEL_KEYS = Object.keys(LABEL_TERMS).sort((a, b) => b.length - a.length);
  const termFor = (text) => { const t = (text || "").trim().toLowerCase(); if (!t) return null; if (LABEL_TERMS[t]) return LABEL_TERMS[t];
    const k = LABEL_KEYS.find((p) => t.startsWith(p)); return k ? LABEL_TERMS[k] : null; };
  function autoExplain(root) {
    for (const n of root.querySelectorAll("h2, h3, .intro-stat .k")) {
      if (n.dataset.term || n.closest(".intro-reports, #glGroups")) continue;
      const own = [...n.childNodes].filter((c) => c.nodeType === 3).map((c) => c.textContent).join(" ").trim() || n.textContent;
      const key = termFor(own), it = key && TERMS[key];
      if (!it) continue;
      n.dataset.term = key; n.classList.add("term");
      attachTip(n, () => [tipLine(it.term), tipLine(null, it.def), el("div", "tip-more", "Full list: the Glossary tab")]);
    }
  }

  // ---- the activity of the day by 15 minutes (as the platforms draw it)
  let dayStart = 0;
  function barChart(canvas, values) {
    if (!canvas || !canvas.offsetWidth) return 0;
    const dpr = window.devicePixelRatio || 1, w = canvas.offsetWidth, h = canvas.offsetHeight || 64;
    canvas.width = w * dpr; canvas.height = h * dpr;
    const g = canvas.getContext("2d"); g.scale(dpr, dpr); g.clearRect(0, 0, w, h);
    const max = Math.max(1, ...values.map((v) => v ?? 0)), n = values.length, gap = n > 48 ? 1 : 2, bw = w / n;
    g.strokeStyle = "rgba(255,255,255,0.06)"; g.lineWidth = 1;
    for (const f of [0.5, 1]) { const y = Math.round(h - f * (h - 4)) + 0.5; g.beginPath(); g.moveTo(0, y); g.lineTo(w, y); g.stroke(); }
    for (let i = 0; i < n; i++) {
      const x = i * bw + gap / 2, bwid = Math.max(1, bw - gap);
      if (values[i] === null || values[i] === undefined) { g.fillStyle = "rgba(255,255,255,0.04)"; g.fillRect(x, h - 2, bwid, 2); continue; }
      const bh = Math.max(1, (values[i] / max) * (h - 4));
      g.fillStyle = "#5b8def"; g.globalAlpha = 0.85; g.fillRect(x, h - bh, bwid, bh);
    }
    g.globalAlpha = 1;
    return max;
  }
  function quarterHours(canvas, buckets) {
    if (!canvas) return;
    canvas._data = buckets;
    barChart(canvas, buckets);
    if (canvas._tip) return;
    canvas._tip = true;
    attachTip(canvas, (e) => {
      const b = canvas._data; if (!b || !b.length) return null;
      const rect = canvas.getBoundingClientRect();
      const i = Math.min(95, Math.max(0, Math.floor(((e.clientX - rect.left) / rect.width) * 96)));
      const v = b[i], peak = Math.max(...b.map((x) => x ?? 0));
      const q0 = dayStart + i * 900000;
      return [tipLine(`${hhmm(i * 15)} to ${hhmm(i * 15 + 15)} UTC${dayStart ? LT().slot(q0, q0 + 900000) : ""}`),
        tipLine(null, `${window.LGShare.count(v ?? 0, "event")}${v === peak && v ? " · busiest 15 minutes of the day" : ""}`)];
    });
  }
  let resizeT = null;
  addEventListener("resize", () => { clearTimeout(resizeT); resizeT = setTimeout(() => { const c = $("introTimeline"); if (c && c._data && !$("introOverview").hidden) barChart(c, c._data); }, 150); });

  function countUp(node, value) {
    if (reducedMotion) { node.textContent = fmt(value); return; }
    const start = performance.now(), dur = 1100;
    const step = (t) => { const k = Math.min(1, (t - start) / dur); node.textContent = fmt(value * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(step); else node.textContent = fmt(value); };
    requestAnimationFrame(step);
    setTimeout(() => { node.textContent = fmt(value); }, dur + 300);   // in case animation frames are paused
  }
  // what the day's loader kept once or could not place, in the server's words (load_notes.text)
  function showLoadNote(after, notes) {
    const text = String((notes && notes.text) || "").trim();
    let p = after._loadNote;
    if (!p) { p = el("p", "hint load-note"); after.after(p); after._loadNote = p; }
    p.textContent = text; p.hidden = !text;
  }

  // ---- the report day
  // a refresh nobody waits for: what was read but could not be shown is said in the line above the day
  const dayAgain = () => window.LGLoader.later(loadDay(false), (words) => { $("introKicker").textContent = `Could not show the overview: ${words}`; });
  async function loadDay(first) {
    let o;
    try { o = await getJSON("/api/overview"); } catch {   // say so; the minute timer retries
      $("introKicker").textContent = "Could not load the overview (retrying every minute)";
      return;
    }
    window.LGTime?.set(o.tz);
    dayStart = Date.parse(`${o.day}T00:00:00Z`) || 0;
    const dayTxt = new Date(o.day + "T00:00:00Z").toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
    const sst = o.schedule && o.schedule.state;
    $("introKicker").textContent = sst === "waiting" ? `Shadowserver threat intelligence · waiting for the report of ${dayTxt}`
      : sst === "settling" ? `Shadowserver threat intelligence · the report of ${dayTxt} is arriving`
        : `Shadowserver threat intelligence · replaying ${dayTxt}`;
    $("introDayTitle").textContent = `${dayTxt} at a glance`;
    const stats = [
      [o.total, "events observed"],
      [o.reports_active, `reports with data, of ${fmt(o.reports_total)} monitored`],
      [o.source_hosts, "source hosts"],
      [o.infections, "infections / categories"],
      [o.cities, "affected cities"],
      [o.cross_report_hosts, "hosts seen in several reports"],
    ];
    const box = $("introStats");
    if (first || !box.children.length) {
      box.replaceChildren();
      for (const [v, k] of stats) { const s = el("div", "intro-stat"); const vv = el("div", "v", "0"); s.append(vv, el("div", "k", k)); box.append(s); countUp(vv, v || 0); }
    } else {
      [...box.children].forEach((s, i) => { s.querySelector(".v").textContent = fmt(stats[i][0] || 0); s.querySelector(".k").textContent = stats[i][1]; });
    }
    showLoadNote(box, o.load_notes);
    window.__lgIntroData = o;
    setTimeout(() => {
      quarterHours($("introTimeline"), o.timeline || []);
      if (o.peak_quarter !== null && o.peak_quarter !== undefined) $("introPeak").textContent = `busiest: ${hhmm(o.peak_quarter * 15)} UTC`
        + LT().also(dayStart + o.peak_quarter * 900000, false);
    }, 0);
    const bar = $("introClassBar"), leg = $("introClassLegend"); bar.replaceChildren(); leg.replaceChildren();
    for (const c of o.classes || []) {
      const seg = el("i"); seg.style.width = `${(c.count / Math.max(1, o.total)) * 100}%`; seg.style.background = classColor(c.value); seg.style.cursor = "default";
      attachTip(seg, () => [tipLine(c.value), tipLine(null, `${window.LGShare.count(c.count, "event")} · ${pct(c.count, o.total)}`), tipLine(null, CLASS_INFO[c.value] || "")]);
      bar.append(seg);
      const s = el("span"); const d = el("span", "sevdot"); d.style.background = classColor(c.value);
      s.append(d, document.createTextNode(c.value), el("b", null, pct(c.count, o.total))); leg.append(s);
    }
    // the services reports, with Shadowserver's definition on hover
    await getJSON("/api/svc/facets").then(async (f) => {
      const ok = f.total > 0, withData = f.reports.filter((r) => r.rows);
      let defs = new Map();
      try { const g = await getJSON("/api/svc/glossary"); defs = new Map(g.reports.map((r) => [r.label, r])); } catch { /* names only */ }
      $("introSvcTitle").textContent = `${fmt(f.reports.length)} publicly accessible / vulnerable services reports monitored`;
      $("introSvcSub").textContent = ok ? `${fmt(withData.length)} with data for this day` : "waiting for reports from Shadowserver";
      const famColor = { "Exposed service": "#5b8def", "Identified device": "#12a594", "Service population": "#8e7cf0", Compromised: "#e5484d", Blocklisted: "#e2a336" };
      const ul = $("introSvcReports"); ul.replaceChildren();
      for (const r of f.reports) {
        const li = el("li", r.rows ? "on" : "off"); const sw = el("span", "swatch"); sw.style.background = famColor[r.family] || "#8b8d98";
        li.append(sw, el("span", "nm", r.label), el("span", "ct", r.rows ? fmt(r.rows) : "no data"));
        const d = defs.get(r.label) || {};
        attachTip(li, () => [tipLine(r.label), ...(d.def ? [tipLine(null, d.def)] : []), ...(d.why ? [tipLine(null, `Why it matters: ${d.why}`)] : []),
          tipLine(null, `${r.family}${d.rating ? ` · Shadowserver rating: ${d.rating}` : ""} · collection ${r.name}`), tipLine(null, r.rows ? `${window.LGShare.count(r.rows, "record")} on this day` : "No records on this day")]);
        ul.append(li);
      }
      const ub = $("introSvcUnsupported"), bad = f.unsupported || [];
      ub.replaceChildren(); ub.hidden = !bad.length;
      if (bad.length) {
        ub.append(el("h3", null, `${bad.length} more services report type${bad.length > 1 ? "s" : ""} discovered, not supported yet`),
          el("p", "muted", "They have a host address (ip) but lack fields the platform needs. Support will be added in a future update."));
        const list = el("ul");
        for (const r of bad) { const li = el("li"); li.append(el("span", "nm", r.label), el("span", "why", `missing ${r.missing.join(", ")}`)); list.append(li); }
        ub.append(list);
      }
    }).catch((e) => { $("introSvcSub").textContent = `Could not load the reports: ${window.LGLoader.errorText(e)}`; });
    // Shadowserver's one-off Special Reports: apart from the daily ones, counts only (special_reports.py)
    const sp = o.special || [], spCard = $("introSpecialCard");
    if (spCard) spCard.hidden = !sp.length;
    if (spCard && sp.length) {
      $("introSpecialTitle").textContent = `${fmt(sp.length)} special report${sp.length === 1 ? "" : "s"}`;
      $("introSpecialSub").textContent = "not in the replay or the totals";
      const ul = $("introSpecial"); ul.replaceChildren();
      for (const r of sp) {
        const li = el("li", "on"); const sw = el("span", "swatch"); sw.style.background = "#e2a336";
        li.append(sw, el("span", "nm", `${r.title}${r.shared ? ` · shared ${r.shared}` : ""}`), el("span", "ct", `${window.LGShare.count(r.rows, "row")} · ${window.LGShare.count(r.hosts, "host")}`));
        attachTip(li, () => [tipLine(r.title), tipLine(null, `Shared by Shadowserver on ${r.shared || "an unknown date"} · collection ${r.report}`),
          tipLine(null, `${window.LGShare.count(r.rows, "row")}, ${window.LGShare.count(r.hosts, "distinct host")}`),
          tipLine(null, r.first && r.first === r.last ? `Every row carries the same time (${r.first}): a placeholder, not when it happened` : `Times from ${r.first || "?"} to ${r.last || "?"}`),
          tipLine(null, "One-off dataset: kept out of the replay, the day's totals and the 7-day comparison")]);
        ul.append(li);
      }
    }
    // every monitored report, active ones first
    $("introReportsTitle").textContent = `${fmt(o.reports_total)} reports monitored`;
    $("introReportsSub").textContent = `${fmt(o.reports_active)} with data for this day`;
    const ul = $("introReports"); ul.replaceChildren();
    for (const r of o.reports || []) {
      const li = el("li", r.rows ? "on" : "off"); const sw = el("span", "swatch"); sw.style.background = classColor(r.class);
      li.append(sw, el("span", "nm", r.label), el("span", "ct", r.rows ? fmt(r.rows) : "no data"));
      attachTip(li, () => [tipLine(r.title ? `${r.label} · ${r.title}` : r.label), ...(r.def ? [tipLine(null, r.def)] : []),
        ...(r.why ? [tipLine(null, `Why it matters: ${r.why}`)] : []),
        tipLine(null, `${r.class}${r.rating ? ` · Shadowserver rating: ${r.rating}` : ""} · collection ${r.name}`), tipLine(null, r.rows ? `${window.LGShare.count(r.rows, "event")} on this day` : "No events on this day"),
        ...((r.warnings || []).length ? [tipLine(null, `Not in this report: ${r.warnings.join(", ").toLowerCase()}`)] : [])]);
      ul.append(li);
    }
    const un = $("introUnsupported"), bad = o.unsupported || [];
    un.replaceChildren(); un.hidden = !bad.length;
    if (bad.length) {
      un.append(el("h3", null, `${bad.length} more report type${bad.length > 1 ? "s" : ""} discovered, not supported yet`),
        el("p", "muted", "They match the discovery rules (source / destination fields), but lack fields the platform needs to put them on the map. Support will be added in a future update."));
      const list = el("ul");
      for (const r of bad) {
        const li = el("li"); li.append(el("span", "nm", r.label), el("span", "why", `missing ${r.missing.join(", ")}`));
        attachTip(li, () => [tipLine(r.label), tipLine(null, `collection ${r.name} · layout ${r.layout}`),
          tipLine(null, `${r.required_ok} of ${r.required_total} required fields present`),
          tipLine(null, `Missing: ${r.missing.join("; ")}`), tipLine(null, "Will be supported in a future update")]);
        list.append(li);
      }
      un.append(list);
    }
    autoExplain($("introOverview"));
  }

  // ---- the constituency line under the greeting (Settings: both platforms share it)
  async function loadScope() {
    try {
      const st = await getJSON("/api/settings/public");
      $("introScope").textContent = st.restricted
        ? `Showing your constituency: ${st.networks} AS number${st.networks === 1 ? "" : "s"}${st.cidrs ? `, ${st.cidrs} address range${st.cidrs === 1 ? "" : "s"}` : ""} · country ${st.country_name}`
        : `Showing the whole country (${st.country_name})`;
      if (loadScope.version != null && st.version !== loadScope.version) dayAgain();   // a new constituency: the day reloads
      loadScope.version = st.version;
    } catch { /* quiet: the constituency shown stays, and the next turn asks again in a minute */ }
  }

  // ---- the Glossary tab: both platforms, with every report defined from Shadowserver's report pages
  // reportsLost: why the reports' terms are not in the glossary
  let reportGroups = [], reportsLost = "";
  function drawGlossary(box, groups, q) {
    box.replaceChildren();
    let shown = 0;
    for (const g of groups) {
      const items = g.items.filter((it) => !q || it.term.toLowerCase().includes(q) || it.def.toLowerCase().includes(q));
      if (!items.length) continue;
      const sec = el("section", "gl-group"); sec.append(el("h3", null, g.group));
      const dl = el("dl");
      for (const it of items) {
        const dd = el("dd", null, it.def);
        if (httpUrl(it.url)) { const a = el("a", "gl-link", "Shadowserver report page ↗"); a.href = it.url; a.target = "_blank"; a.rel = "noopener"; dd.append(" ", a); }
        dl.append(el("dt", null, it.term), dd); shown++;
      }
      sec.append(dl); box.append(sec);
    }
    if (!shown) box.append(el("p", "muted", "No matching terms."));
    return shown;
  }
  function renderGlossary() {
    const shown = drawGlossary($("glGroups"), [...GLOSSARY, ...reportGroups], $("glSearch").value.trim().toLowerCase());
    $("glCount").textContent = `${shown} term${shown === 1 ? "" : "s"}${reportsLost}`;
  }
  async function loadReportGlossary() {
    try {
      const [a, b] = await Promise.all([getJSON("/api/report_glossary"), getJSON("/api/svc/glossary")]);
      const item = (r) => ({ term: `${r.label}${r.title && r.title !== r.label ? ` (${r.title})` : ""}`, url: r.url,
        def: `${r.def || "No definition yet."}${r.why ? ` Why it matters: ${r.why}` : ""}${r.rating ? ` Shadowserver rating: ${r.rating}.` : ""} ${r.rows ? `${window.LGShare.count(r.rows, "record")} on the replayed day.` : "No records on the replayed day."}` });
      const byRows = (x, y) => (y.rows || 0) - (x.rows || 0) || x.label.localeCompare(y.label);
      reportsLost = "";
      reportGroups = [
        { group: `Network communication reports (${a.communications.length}), defined from Shadowserver's report pages`, items: a.communications.slice().sort(byRows).map(item) },
        { group: `Publicly accessible / vulnerable services reports (${b.reports.length})`, items: b.reports.map(item) },
        { group: "Publicly accessible / vulnerable services: report families", items: b.families.map((f) => ({ term: f.name, def: f.def[0].toUpperCase() + f.def.slice(1) + "." })) },
      ];
    } catch (err) { reportsLost = ` · could not load the reports' terms: ${window.LGLoader.errorText(err)}`; }      // said beside the number of terms
    if (!$("introGlossary").hidden) renderGlossary();
  }
  function showTab(tab) {
    for (const b of document.querySelectorAll(".intro-tabs [role=tab]")) b.setAttribute("aria-selected", String(b.dataset.itab === tab));
    $("introOverview").hidden = tab !== "overview";
    $("introGlossary").hidden = tab !== "glossary";
    if (tab === "glossary") { renderGlossary(); if (!reportGroups.length) window.LGLoader.later(loadReportGlossary()); }
    else { const c = $("introTimeline"); if (c && c._data) setTimeout(() => barChart(c, c._data), 0); }
  }
  for (const b of document.querySelectorAll(".intro-tabs [role=tab]")) b.addEventListener("click", () => showTab(b.dataset.itab));
  $("glSearch").addEventListener("input", renderGlossary);

  // ---- start: the cards register with the loader (after signing in, the black stays until they are in)
  const first = loadDay(true);
  window.LGLoader?.wait?.(first);
  window.LGLoader.later(loadScope());
  setInterval(dayAgain, 60000);
  setInterval(loadScope, 60000);
  // the services card follows the services platform's own clock (new collections, late records) within ~15 s
  let svcVersion = null;
  setInterval(async () => {
    if (document.hidden) return;
    try {
      const c = await getJSON("/api/svc/clock");
      const v = `${c.data_version}|${c.sources_version}|${c.sources}|${c.unsupported}`;
      if (svcVersion != null && v !== svcVersion) dayAgain();
      svcVersion = v;
    } catch { /* next time */ }
  }, 15000);
  // the Overview opens at its top, the keyboard on the first platform (focusing it must not scroll the page there)
  setTimeout(() => { $("btnExplore")?.focus({ preventScroll: true }); }, 50);
})();
