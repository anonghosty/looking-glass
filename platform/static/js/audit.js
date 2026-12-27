/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the Audit portal (/audit, audit_portal.py). Read only: the audit log split into tabs, the dashboard
   with the control checks, the access review, who is signed in, and the log's integrity with the evidence exports.
   Every value is inserted as text. Data: /api/audit/* (permission 'audit', checked on the server). */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const svgEl = (t, a) => { const e = document.createElementNS("http://www.w3.org/2000/svg", t); for (const k in a) e.setAttribute(k, a[k]); return e; };
  const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-GB"));
  const fmtT = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) : "–");
  const shortUA = (ua) => {
    if (!ua) return "–";
    const b = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : ua.split(" ")[0];
    const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
    return os ? `${b} · ${os}` : b;
  };
  const pastIn = (v) => (v.past || []).length > 0;      // the log once did not end where audit.head said: recorded, kept for good
  function banner(msg, bad) { const b = $("banner"); b.className = "st-banner" + (bad ? " err" : ""); b.textContent = msg; b.hidden = false; }
  async function getJSON(url) {
    const r = await fetch(url, { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  const HINTS = {
    auth: "Accepted passwords, sign-ins and sign-outs, failed and refused sign-ins, authenticator set-ups, recovery codes and password resets.",
    accounts: "Registrations, approvals, role changes, revocations, restores, deletions, authenticator resets and changes to what a role may do.",
    sessions: "Sessions ended by an administrator, and session misuse (a session used from another address or browser).",
    config: "Settings (country, constituency), network names and types, definitions, the organisation, and Peace of mind.",
    data: "Report and CSV downloads, combination reports, advisory files, and the audit evidence exported here.",
    copies: "Every copy made with a copy button, recorded before it was copied: who, what, how many lines and addresses, which page, and its seal (never the text itself). Also every leak traced.",
    workflow: "Findings, reviews and decisions, analyst and combination codes, notes, and advisories from saved to sent.",
    system: "The built-in security self-test (temporary lg-selftest accounts, attacks simulated on purpose), the checks on this computer, and integrity checks.",
  };
  const TAB_NAMES = {};
  document.querySelectorAll(".au-tabs [data-tab]").forEach((b) => { TAB_NAMES[b.dataset.tab] = b.firstChild.textContent.trim(); });

  // ---------------- the period, shared by every tab
  const today = new Date().toISOString().slice(0, 10);
  const daysAgo = (n) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
  $("auTo").value = today; $("auFrom").value = daysAgo(29); $("auTo").max = today; $("auFrom").max = today;
  const per = () => `from=${encodeURIComponent($("auFrom").value)}&to=${encodeURIComponent($("auTo").value)}`;
  const presets = [...document.querySelectorAll(".au-presets button")];
  presets.forEach((b) => b.addEventListener("click", () => {
    presets.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    $("auTo").value = today; $("auFrom").value = daysAgo(+b.dataset.days - 1); reloadCurrent();
  }));
  ["auFrom", "auTo"].forEach((id) => $(id).addEventListener("change", () => { presets.forEach((x) => x.setAttribute("aria-pressed", "false")); reloadCurrent(); }));

  // ---------------- small drawing helpers
  function kpi(label, value, note, tone) {
    const k = el("div", `au-kpi${tone ? " " + tone : ""}`); k.append(el("span", "au-kpi-k", label), el("b", null, value));
    if (note) k.append(el("small", null, note)); return k;
  }
  function card(title, sub) { const c = el("div", "au-card"); c.append(el("h3", null, title)); if (sub) c.append(el("p", "au-sub", sub)); return c; }
  function bars(rows, key, fmtv) {                 // horizontal bars: [{label, n}]
    const box = el("div", "au-bars"); const max = Math.max(1, ...rows.map((r) => r[key]));
    if (!rows.length) { box.append(el("p", "muted", "None in the period.")); return box; }
    for (const r of rows) {
      const row = el("div", "au-bar"); const b = el("span", "au-bar-f"); b.style.width = `${Math.max(2, (100 * r[key]) / max)}%`;
      const t = el("span", "au-bar-l", r.label); t.title = r.label;
      row.append(t, el("span", "au-bar-t", "")); row.lastChild.append(b); row.append(el("span", "au-bar-n", fmtv ? fmtv(r[key]) : fmt(r[key]))); box.append(row);
    }
    return box;
  }
  function dayChart(days) {                       // sign-ins per day: successful, failed and refused while locked, stacked
    const W = 720, H = 180, P = 24, n = Math.max(1, days.length), bw = (W - P * 2) / n;
    const max = Math.max(1, ...days.map((d) => d.ok + d.failed + d.locked));
    const s = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "au-chart", role: "img", "aria-label": "Sign-ins per day" });
    for (let i = 0; i <= 4; i++) { const y = H - P - ((H - P * 2) * i) / 4; s.append(svgEl("line", { x1: P, x2: W - P, y1: y, y2: y, class: "au-grid" })); }
    days.forEach((d, i) => {
      let y = H - P; const x = P + i * bw + bw * 0.15, w = Math.max(1, bw * 0.7);
      for (const [k, cls] of [["ok", "au-c-ok"], ["failed", "au-c-fail"], ["locked", "au-c-lock"]]) {
        const h = ((H - P * 2) * d[k]) / max; if (!h) continue; y -= h;
        const r = svgEl("rect", { x, y, width: w, height: h, class: cls }); const t = svgEl("title", {}); t.textContent = `${d.day}: ${d.ok} signed in, ${d.failed} failed, ${d.locked} refused while locked`; r.append(t); s.append(r);
      }
    });
    const lab = (x, t, a) => { const e = svgEl("text", { x, y: H - 6, class: "au-ax", "text-anchor": a }); e.textContent = t; s.append(e); };
    lab(P, days[0]?.day || "", "start"); lab(W - P, days[days.length - 1]?.day || "", "end");
    const top = svgEl("text", { x: P, y: P - 8, class: "au-ax" }); top.textContent = `${max} per day`; s.append(top);
    return s;
  }
  function hourChart(hours, work) {
    const W = 720, H = 150, P = 22, bw = (W - P * 2) / 24, max = Math.max(1, ...hours);
    const s = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "au-chart", role: "img", "aria-label": "Sign-ins by hour of the day (UTC)" });
    s.append(svgEl("rect", { x: P + work[0] * bw, y: P - 6, width: (work[1] - work[0]) * bw, height: H - P * 2 + 6, class: "au-work" }));
    hours.forEach((v, h) => {
      const hh = ((H - P * 2) * v) / max, r = svgEl("rect", { x: P + h * bw + bw * 0.15, y: H - P - hh, width: bw * 0.7, height: hh, class: h >= work[0] && h < work[1] ? "au-c-ok" : "au-c-late" });
      const t = svgEl("title", {}); t.textContent = `${String(h).padStart(2, "0")}:00–${String(h + 1).padStart(2, "0")}:00 UTC: ${window.LGShare.count(v, "sign-in")}`; r.append(t); s.append(r);
      if (h % 3 === 0) { const e = svgEl("text", { x: P + h * bw, y: H - 6, class: "au-ax" }); e.textContent = String(h).padStart(2, "0"); s.append(e); }
    });
    return s;
  }
  function legend(items) { const l = el("div", "au-legend"); for (const [cls, t] of items) { const i = el("span"); i.append(el("i", cls), document.createTextNode(t)); l.append(i); } return l; }
  function eventTable(rows, cols) {
    const t = el("table", "hosts adm-table au-table"); const h = el("tr"); cols.forEach(([n]) => h.append(el("th", null, n)));
    const th = el("thead"); th.append(h); t.append(th); const tb = el("tbody");
    for (const r of rows) { const tr = el("tr", r.alert ? "adm-alert" : ""); cols.forEach(([, f, cls]) => tr.append(window.lgWhole(el("td", (typeof cls === "function" ? cls(r) : cls) || null, f(r))))); tb.append(tr); }
    t.append(tb); const w = el("div", "table-wrap"); w.append(t); return w;
  }

  // ---------------- Overview: the figures, the charts and the control checks
  let ovSeq = 0;      // fast period presets: only the newest overview draws (review 2026-11-13)
  async function loadOverview() {
    const seq = ++ovSeq;
    const d = await getJSON(`/api/audit/overview?${per()}`);
    if (seq !== ovSeq) return;
    const body = $("ovBody"); body.replaceChildren();
    if (d.unread) body.append(el("p", "st-banner err", d.unread));
    const k = d.kpis, nistN = new Set(d.checks.flatMap((c) => (c.nist || []).map((x) => x.id))).size;
    // the count says what it counts: safeguards BACKED by a check (Looking Glass's own, conservative reading in
    // control_map.BACKED), and how many more CIS's mapping only relates. Never "evidence for N CIS safeguards".
    const cisAll = new Set(d.checks.flatMap((c) => (c.cis || []).map((x) => x.id)));
    const cisBacked = new Set(d.checks.flatMap((c) => (c.cis || []).filter((x) => x.lg && x.lg.status === "backed").map((x) => x.id)));
    const top = el("div", "au-kpis");
    // the checks carry evidence, not a verdict: the auditor decides
    top.append(kpi("Control checks", fmt(d.checks.length), `evidence for ${nistN} NIST controls · ${cisBacked.size} CIS safeguards backed by a check (${cisAll.size - cisBacked.size} more related by CIS's mapping)`),
      kpi("Audit log", d.integrity.break ? "Broken" : !d.integrity.ok ? "Damaged" : pastIn(d.integrity) ? "Whole now" : "Unbroken",
        `${window.LGShare.count(d.integrity.entries, "entry", "entries")} kept${pastIn(d.integrity) ? " · with a past event" : ""}`,
        !d.integrity.ok ? "bad" : pastIn(d.integrity) ? "warn" : "good"),
      // the share from the counts (LGShare): 1 failure in 43,281 attempts is "<0.1%", never "0.0 %" (2026-11-26)
      kpi("Sign-ins", fmt(k.signins), window.LGShare.count(k.people, "person", "people")), kpi("Failed sign-ins", fmt(k.failed), `${window.LGShare.of(k.failed || 0, (k.signins || 0) + (k.failed || 0), 1)} of attempts`, k.failed ? "warn" : ""),
      kpi("Refused while locked", fmt(k.lockouts), null, k.lockouts ? "warn" : ""), kpi("Privileged changes", fmt(k.privileged), "roles, accounts, settings"),
      kpi("Exports", fmt(k.exports), "reports, CSV, evidence"), kpi("Outside working hours", fmt(k.after_hours), `sign-ins outside ${String(d.work_hours[0]).padStart(2, "0")}:00–${String(d.work_hours[1]).padStart(2, "0")}:00 UTC`, k.after_hours ? "warn" : ""));
    body.append(el("p", "au-sub", `${d.period.from} to ${d.period.to} (UTC) · ${window.LGShare.count(k.events, "event")}, self-test left out · access mode: ${d.access_mode}`
      + (d.started ? ` · system started ${d.started} (running ${fmt(d.running_days)} day${d.running_days === 1 ? "" : "s"})` : "")), top);

    // the control checks, by area
    const cc = card("Control checks", `Automated checks of Looking Glass's own controls (numbered from LG-01), each mapped to the ${d.nist_release || "NIST SP 800-53 Rev. 5"} controls it supports and, through them, to the ${d.cis_release || "CIS Controls v8.1"} safeguards of CIS's own official mapping (each with the NIST control it comes through and CIS's relationship: equivalent, subset or superset), with its evidence. Next to CIS's safeguards, and kept apart from them, Looking Glass's own reading of each: backed (the check produces evidence for the safeguard as CIS words it), related (CIS's mapping relates it; nothing more is claimed) or not backed (with the reason). ${d.cis_note || "The CIS Controls are used here as a map, to guide Looking Glass's security and make the auditor's work easier. They are voluntary best practice, not a law or a requirement, and CIS issues no certificate for meeting them: organisations measure themselves with CIS's free Self Assessment Tool (CSAT) or with an auditor, and those that need a formal certificate usually go for ISO 27001 or SOC 2, with the CIS Controls as a guide."} They give no pass or fail: the conclusion is the auditor's. Click a check to open the records behind it; the PDF report carries the same, with its scope and limits.`);
    const areas = [...new Set(d.checks.map((c) => c.area))];
    for (const a of areas) {
      const g = el("div", "au-check-g"); g.append(el("h4", null, a));
      for (const c of d.checks.filter((x) => x.area === a)) {
        // a check with evidence behind it opens it: the tab with the events or accounts it is about
        const r = el(c.view ? "button" : "div", `au-check${c.view ? " link" : ""}`);
        r.append(el("code", null, c.id));
        const t = el("div"); t.append(el("b", null, c.control));
        if ((c.nist || []).length) {        // the NIST SP 800-53 Rev. 5 controls this check supports (official titles)
          const n = el("div", "au-nist");
          for (const x of c.nist) { const s = el("span", null, x.id); s.title = `${d.nist_release || "NIST SP 800-53 Rev. 5"}: ${x.id} ${x.title}`; n.append(s); }
          n.append(el("small", null, c.nist.map((x) => x.title).join(" · ")));
          t.append(n);
        }
        if ((c.cis || []).length || (c.cis_unmapped || []).length) {   // CIS's own mapping of those NIST controls (control_map.py)
          const n = el("div", "au-nist au-cis");
          n.append(el("em", null, "CIS v8.1"));
          // CIS's number, title and relationship as CIS publishes them; Looking Glass's reading as a separate badge
          const BADGE = { backed: ["LG: backed", "#3fb37f"], related: ["LG: related", "#8b8d98"], "not backed": ["LG: not backed", "#e5484d"] };
          for (const x of c.cis || []) {
            const s = el("span", null, x.id);
            s.title = `${d.cis_release || "CIS Controls v8.1"} safeguard ${x.id}: ${x.title}\n` + x.via.map((v) => `via NIST ${v.nist}: ${v.relation}`).join("\n")
              + (x.lg ? `\n\nLooking Glass (our reading, not CIS's): ${x.lg.note}` : "");
            n.append(s);
            if (x.lg) {
              const [txt, col] = BADGE[x.lg.status] || [`LG: ${x.lg.status}`, "#8b8d98"];
              const b = el("i", "au-lg", txt);
              Object.assign(b.style, { fontStyle: "normal", fontSize: "10px", margin: "0 8px 0 2px", color: col });
              b.title = `Looking Glass's own reading, not CIS's: ${x.lg.note}`;
              n.append(b);
            }
          }
          const words = (c.cis || []).map((x) => `${x.title} (${x.via.map((v) => `${v.nist} ${v.relation.toLowerCase()}`).join(", ")})`
            + (x.lg && x.lg.status !== "related" ? ` · Looking Glass: ${x.lg.note}` : ""));
          for (const u of c.cis_unmapped || []) words.push(`${u}: no safeguard in CIS's mapping`);
          n.append(el("small", null, words.join(" · ")));
          t.append(n);
        }
        t.append(el("p", null, c.evidence)); r.append(t);
        if (c.view) {
          r.type = "button"; r.title = `Open the evidence: ${TAB_NAMES[c.view.tab] || c.view.tab}`;
          r.append(el("span", "au-check-go", "View →"));
          r.addEventListener("click", () => { $("logAlerts").checked = !!c.view.alerts; $("logOdd").setAttribute("aria-pressed", "false"); show(c.view.tab); window.scrollTo({ top: 0, behavior: "smooth" }); });
        }
        g.append(r);
      }
      cc.append(g);
    }
    if (d.cis_attribution) cc.append(el("p", "au-attrib", d.cis_attribution));   // CC BY-NC-ND 4.0 notice for the CIS content
    const grid = el("div", "au-grid2");
    const c1 = card("Sign-ins per day"); c1.append(dayChart(d.per_day), legend([["au-c-ok", "signed in"], ["au-c-fail", "failed"], ["au-c-lock", "refused while locked"]]));
    const c2 = card("Sign-ins by hour of the day (UTC)", "The shaded band is working hours (AUDIT_WORK_HOURS)."); c2.append(hourChart(d.hours, d.work_hours), legend([["au-c-ok", "within working hours"], ["au-c-late", "outside"]]));
    const c3 = card("Events by kind"); c3.append(bars(d.tabs.map((t) => ({ label: t.label, n: t.n })), "n"));
    // the server sends the top 8 addresses and exporters: their full counts (d.totals, audit_portal.py) say when more
    // are left out, with the log tab that holds every one (insider deterrence; 2026-11-26: no word that it was cut)
    const tot = d.totals || {};
    const cutNote = (shown, total, noun, tab) => {
      const words = window.LGShare.cut(shown, total || shown, noun);
      if (!words) return null;
      const p = el("p", "au-sub au-cut"), b = el("button", "au-cut-go", `every one is in the ${TAB_NAMES[tab] || tab} tab`);
      b.type = "button"; b.addEventListener("click", () => { show(tab); window.scrollTo({ top: 0, behavior: "smooth" }); });
      p.append(`${words}: `, b); return p;
    };
    const withNote = (c, note) => { if (note) c.append(note); return c; };
    const c4 = card("Failed sign-ins by address", "Failed and refused sign-ins."); c4.append(bars(d.fail_sources.map((s) => ({ label: `${s.ip} · ${s.location}`, n: s.n })), "n"));
    withNote(c4, cutNote(d.fail_sources.length, tot.fail_sources ?? d.fail_sources.length, "addresses", "auth"));
    const c5 = card("Exports by person"); c5.classList.add("wide"); c5.append(bars(d.exports_by.map((s) => ({ label: s.who, n: s.n })), "n"));
    withNote(c5, cutNote(d.exports_by.length, tot.exports_by ?? d.exports_by.length, "people", "data"));
    const c6 = card("Recent privileged changes", "Roles, accounts, settings, Peace of mind, sessions ended."); c6.classList.add("wide");
    c6.append(d.privileged_recent.length ? eventTable(d.privileged_recent, [["Time", (r) => r.when, "mono"], ["Change", (r) => r.label], ["By", (r) => r.user_label || r.user], ["Account", (r) => r.target_label || r.target || "–"], ["Detail", (r) => r.detail, "adm-detail"]]) : el("p", "muted", "None in the period."));
    // the newest few of the period's privileged changes (k.privileged counts them all)
    const privN = tot.privileged_recent ?? Math.max(d.privileged_recent.length, k.privileged || 0);
    if (privN > d.privileged_recent.length) {
      const p = el("p", "au-sub au-cut", `The newest ${fmt(d.privileged_recent.length)} of ${fmt(privN)} privileged changes in the period: every one is in the log tabs, marked as privileged.`);
      c6.append(p);
    }
    grid.append(c1, c2, c3, c4, c5, c6);
    body.append(cc, grid);
  }

  // ---------------- one tab of the log
  // only the newest load writes rows and moves logOffset; "Show more" waits while the log loads (review 2026-11-13)
  let logTab = "auth", logOffset = 0, logSeq = 0, headed = 0;
  // "Suspicious" (signin_watch.py): on the Authentication tab only, where every such entry is
  const ODD_TITLE = $("logOdd").title;
  const oddOnly = () => logTab === "auth" && $("logOdd").getAttribute("aria-pressed") === "true";
  // an entry's reasons, in words, under its event (the note Admin puts under a status: seen on a phone without scrolling)
  function oddBox(s) {
    const box = el("div", "adm-flag" + (s.level === "first" ? " warn" : ""));
    box.append(el("b", null, `Suspicious: ${s.level === "first" ? "look at this first" : s.group === "attack" ? "a sign of an attack" : "worth a look"}`));
    const why = el("ul"); for (const w of s.reasons || []) why.append(el("li", null, w)); box.append(why);
    for (const t of s.tried || []) box.append(namesBox(t, s.tried.length > 1));
    return box;
  }
  // the names tried from one address (tried_names.py), whole; what could be a password is only counted
  function namesBox(t, several) {
    const box = el("div", "au-names"), list = el("ul"), line = (head, text) => { const d = el("li"); d.append(el("b", null, head), ` ${text}`); list.append(d); };
    box.append(list);
    line(several ? `Names tried from ${t.ip}:` : "Names tried:", t.names.join(", ") + (t.more ? ` and other names in ${fmt(t.more)} more tries` : ""));
    if (t.hidden) line("Not shown:", `what was typed as a name in ${fmt(t.hidden)} more tries, because it could be a password`);
    if (t.tries) line("Weak passwords:", `${fmt(t.weak)} of ${fmt(t.tries)} tries used a password too weak for the rules here`);
    if (t.shapes) line("Requests:", t.shapes > 1 ? `of ${fmt(t.shapes)} different shapes came from this address` : "all of one shape");
    if (t.agents > 1) line("Browser names:", `one shape came with ${fmt(t.agents)} different ones. A browser gives one; a tool can give any`);
    if (document.body.dataset.canEnd === "1") box.append(el("div", null, "Removing a list is on Admin, Locked sign-ins."));
    return box;
  }
  // a heading of the list while Suspicious is pressed, with how many stand under it
  function groupHead(g) {
    const tr = el("tr", "au-group"), th = el("th", null, `${g.label} (${fmt(g.n)})`); th.colSpan = 8; th.scope = "rowgroup"; th.setAttribute("role", "rowheader"); tr.append(th);
    return tr;
  }
  // from when unfinished sign-ins are judged: said beside the count and in the empty list, so an old period is not read as clean
  const sinceText = (d) => (d.judged_from ? `Unfinished sign-ins are judged from ${d.judged_from} on; earlier ones are not.`
    : "Unfinished sign-ins are not judged in this period.");
  // an empty list says whether the period has none, or the search or a filter hides them
  function noneText(d) {
    if (d.unread) return "Nothing to show in the part of the log that could be read.";
    if (oddOnly() && d.suspicious != null) {
      if (d.suspicious === 1) return "The 1 suspicious sign-in in the period does not match the search.";
      if (d.suspicious) return `None of the ${fmt(d.suspicious)} suspicious sign-ins in the period matches the search.`;
      return `No suspicious sign-ins in the period. An unfinished one is listed after ${fmt(d.wait_minutes)} minutes.`
        + (d.not_judged_before ? ` ${sinceText(d)}` : "");
    }
    return (d.counts || {})[logTab] ? "No event of this kind in the period matches the search or filter." : "No events of this kind in the period.";
  }
  function logLine(cls, text) {
    const tr = el("tr"), td = el("td", cls, text); td.colSpan = 8; tr.append(td);
    $("logTable").querySelector("tbody").replaceChildren(tr);
  }
  async function loadLog(reset) {
    const seq = ++logSeq;
    if (reset) logOffset = 0;
    const q = encodeURIComponent($("logSearch").value.trim());
    const more = $("logMore"); more.disabled = true;
    // a new search or filter: the old rows give way to the searching line at once (2026-11-15: they stayed on screen)
    if (reset) logLine("lg-loading", "Searching the log…");
    let d;
    try {
      d = await getJSON(`/api/audit/events?tab=${logTab}&${per()}&q=${q}&limit=200&offset=${logOffset}&alerts=${$("logAlerts").checked ? 1 : 0}&selftests=${$("logTests").checked ? 1 : 0}&suspicious=${oddOnly() ? 1 : 0}`);
    } catch (e) {
      if (seq !== logSeq) return;                          // a newer load is running: it says how it went
      if (reset) { logLine("muted", "Could not load."); $("logOdd").textContent = "Suspicious"; $("logSince").hidden = true; $("logCount").textContent = ""; more.hidden = true; }
      throw e;
    } finally { if (seq === logSeq) more.disabled = false; }
    if (seq !== logSeq) return;
    $("banner").hidden = true;                             // an earlier failure is over
    for (const [key, n] of Object.entries(d.counts || {})) { const s = document.querySelector(`[data-n="${key}"]`); if (s) s.textContent = fmt(n); }
    document.querySelectorAll("[data-n]").forEach((s) => { if (!(s.dataset.n in (d.counts || {}))) s.textContent = "0"; });
    // null: the server could not work them out. Said in words, never as (0); nor is 0 said of a log not read in full
    $("logOdd").textContent = d.suspicious == null || (d.unread && !d.suspicious) ? "Suspicious" : `Suspicious (${fmt(d.suspicious)})`;
    $("logOdd").title = `${ODD_TITLE}. An unfinished sign-in is listed after ${fmt(d.wait_minutes)} minutes`;
    $("logSince").hidden = !(logTab === "auth" && d.suspicious != null && d.not_judged_before);
    $("logSince").textContent = $("logSince").hidden ? "" : sinceText(d); window.lgWhole($("logSince"));
    const wrong = [d.unread, d.suspicious == null && logTab === "auth" ? "Suspicious could not be worked out. The list shows the entries without it." : ""].filter(Boolean).join(" ");
    if (wrong) banner(wrong, true);
    const tb = $("logTable").querySelector("tbody"); if (reset) tb.replaceChildren();
    if (reset && !d.rows.length) logLine("muted", noneText(d));
    if (reset) headed = 0;
    const heads = (to) => { while (headed < to) tb.append(groupHead(d.groups[headed++])); };      // an empty group's too
    for (const r of d.rows) {
      if (d.groups) heads(d.groups.findIndex((x) => x.key === r.suspicious.group) + 1);
      const tr = el("tr", (r.alert ? "adm-alert" : "") + (r.selftest ? " adm-selftest" : "") + (r.privileged ? " au-priv" : ""));
      if (r.selftest) tr.title = "Made by the built-in security self-test or a check on this computer";
      const br = el("td", null, shortUA(r.ua)); br.title = r.ua || "";
      const what = el("td"); what.append(el("span", null, r.label));      // " · self-test" stands beside the name (app.css)
      const whom = el("td", null, r.target_label || r.target || "–"); if (whom.textContent.startsWith("/")) window.lgBreak(whom, /(\/)/);      // what a confirmation was for: a path goes on after a slash
      tr.append(el("td", "mono", fmtT(r.t)), what, el("td", null, r.user_label || r.user || "–"),
        whom, el("td", "mono", r.ip || "–"), el("td", null, r.location || "–"), br, window.lgWhole(el("td", "adm-detail", r.detail || "–")));
      if (r.suspicious) tr.children[1].append(oddBox(r.suspicious));
      tb.append(tr);
    }
    logOffset += d.rows.length;
    if (d.groups && logOffset && logOffset >= d.total) heads(d.groups.length);
    $("logCount").textContent = `${fmt(logOffset)} of ${window.LGShare.count(d.total, "event")}`;
    $("logMore").hidden = logOffset >= d.total;
  }
  let lst; $("logSearch").addEventListener("input", () => { clearTimeout(lst); lst = setTimeout(() => loadLog(true).catch((e) => banner(window.LGLoader.errorText(e), true)), 300); });
  // "Alerts only" and "Suspicious" release each other: an accepted password is no alert, so both together would hide it
  $("logAlerts").addEventListener("change", () => { if ($("logAlerts").checked) $("logOdd").setAttribute("aria-pressed", "false"); loadLog(true).catch((e) => banner(window.LGLoader.errorText(e), true)); });
  $("logTests").addEventListener("change", () => loadLog(true).catch((e) => banner(window.LGLoader.errorText(e), true)));
  $("logOdd").addEventListener("click", () => {
    const b = $("logOdd"); b.setAttribute("aria-pressed", String(b.getAttribute("aria-pressed") !== "true"));
    if (oddOnly()) $("logAlerts").checked = false;
    loadLog(true).catch((e) => banner(window.LGLoader.errorText(e), true));
  });
  $("logMore").addEventListener("click", () => loadLog(false).catch((e) => banner(window.LGLoader.errorText(e), true)));

  // ---------------- access review
  async function loadAccess() {
    const d = await getJSON("/api/audit/access");
    const body = $("accBody"); body.replaceChildren();
    const a = d.accounts, act = a.filter((x) => x.status === "active");
    const k = el("div", "au-kpis");
    k.append(kpi("Accounts", fmt(a.length), `${fmt(act.length)} active`), kpi("Administrators", fmt(act.filter((x) => x.role === "admin").length), `limit ${d.thresholds.max_admins}`, act.filter((x) => x.role === "admin").length > d.thresholds.max_admins ? "warn" : ""),
      kpi("Without an authenticator", fmt(act.filter((x) => !x.mfa).length), null, act.some((x) => !x.mfa) ? "bad" : "good"),
      kpi("Dormant", fmt(act.filter((x) => x.flags.some((f) => f.startsWith("no sign-in"))).length), `no sign-in for ${d.thresholds.dormant_days}+ days`),
      kpi("Waiting for approval", fmt(a.filter((x) => x.status === "pending").length)), kpi("Revoked", fmt(a.filter((x) => x.status === "disabled").length)));
    body.append(k);
    const c1 = card("Accounts", "Sorted by name. Flags: no authenticator, no approval recorded, dormant, pending too long, every permission (administrators).");
    // the access review is audit evidence, like the audit trail: each account by its exact sign-in name, with the full
    // name when there is one (the owner, 2026-11-27: an auditor checking who may do what needs the exact account)
    const who = (name, full) => (full && full.toLowerCase() !== String(name || "").toLowerCase() ? `${full} (${name})` : name || full || "–");
    c1.append(eventTable(a, [["Account", (x) => who(x.name, x.full_name)], ["Organisation", (x) => x.organisation || "–"], ["Role", (x) => x.role],
      ["Status", (x) => ({ active: "Active", pending: "Pending", disabled: "Revoked" }[x.status] || x.status)], ["Authenticator", (x) => (x.mfa ? `yes · ${x.recovery_left} recovery codes` : "NO")],
      ["Last sign-in", (x) => (x.last_login ? `${x.last_login} · ${x.last_login_location}` : "never"), "mono"], ["Approved", (x) => [x.approved_by, x.approved_at].filter(Boolean).join(" · ") || "–"],
      ["Signed in now", (x) => (x.sessions ? window.LGShare.count(x.sessions, "session") : "–")], ["Flags", (x) => x.flags.join("; ") || "–", (x) => (x.flags.length ? "au-flags" : "muted")]]));
    const c2 = card("Roles and what they may do", "Fixed roles cannot be changed by anyone: admin (every permission), management (the Executive portal only), auditor (this portal only, read only).");
    const perms = Object.keys(d.perms);
    const t = el("table", "hosts adm-table au-roles"); const h = el("tr"); h.append(el("th", null, "Permission"));
    for (const r of d.roles) { const th = el("th"); th.append(el("div", null, r.role), el("small", "muted", `${window.LGShare.count(r.accounts, "account")}${r.fixed ? " · fixed" : ""}`)); h.append(th); }
    const th0 = el("thead"); th0.append(h); t.append(th0); const tb = el("tbody");
    for (const p of perms) {
      const tr = el("tr"); const d0 = el("td"); d0.append(el("b", null, p), el("div", "muted", d.perms[p])); tr.append(d0);
      for (const r of d.roles) tr.append(el("td", "au-dot", r.permissions.includes(p) ? "●" : ""));
      tb.append(tr);
    }
    t.append(tb); const w = el("div", "table-wrap"); w.append(t); c2.append(w);
    body.append(c1, c2);
  }

  // ---------------- signed in now
  const fmtAgo = (s) => (s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago`);
  // Data sent out (connectors.py /api/audit/connectors): the targets as set up, and what went out in the period
  const SENT_WHAT = { sent: "Sent", retry: "Sent again (missing on the platform)", refused: "Refused by the platform",
    failed: "Failed", paused: "Paused", revoked: "Revoked (the purge removed the day)",
    stopped: "Stopped (the target was deleted, switched off, paused or changed during the run)" };
  async function loadSent() {
    const d = await getJSON(`/api/audit/connectors?${per()}`);
    const t = d.totals || {};
    $("snSum").textContent = d.targets.length
      ? `${window.LGShare.count(d.targets.length, "target")}. In the period: ${window.LGShare.count(t.sends, "send")} covering ${window.LGShare.count(t.devices, "device-day")} and ${window.LGShare.count(t.objects, "object")}`
        + `${t.revoked ? `, ${window.LGShare.count(t.revoked, "object")} revoked` : ""}, ${window.LGShare.count(t.failed, "failure or pause", "failures or pauses")}.`
      : "No connector target is set up: nothing is sent out.";
    const row = (cells) => { const tr = el("tr"); for (const c of cells) tr.append(window.lgWhole(el("td", null, c))); return tr; };
    const tb = $("snTargets").querySelector("tbody"); tb.replaceChildren();
    for (const x of d.targets) {
      tb.append(row([x.name, x.kind, x.address, `TLP:${x.tlp}`, x.receives,
        x.paused ? `Paused: ${x.paused}` : x.on ? "On" : "Off", `${x.added_by || "–"}, ${fmtT(x.added)}`]));
    }
    if (!d.targets.length) { const tr = el("tr"); const td = el("td", "muted", "None."); td.colSpan = 7; tr.append(td); tb.append(tr); }
    const eb = $("snEvents").querySelector("tbody"); eb.replaceChildren();
    for (const e of d.events) {
      const what = e.status === "sent" && e.revoked ? `Sent; ${fmt(e.revoked)} revoked (no longer true)` : (SENT_WHAT[e.status] || e.status);
      eb.append(row([fmtT(e.at), e.target_name || "–", e.day || "–", what, e.devices != null ? fmt(e.devices) : "–",
        e.objects != null ? fmt(e.objects) : "–", e.tlp ? `TLP:${String(e.tlp).toUpperCase()}` : "–", e.detail || ""]));
    }
    if (!d.events.length) { const tr = el("tr"); const td = el("td", "muted", "Nothing went out in this period."); td.colSpan = 8; tr.append(td); eb.append(tr); }
    if (d.more) { const tr = el("tr"); const td = el("td", "muted", `${fmt(d.more)} earlier entries in the period: choose a shorter period to see them.`); td.colSpan = 8; tr.append(td); eb.append(tr); }
  }

  async function loadSessions() {
    const d = await getJSON("/api/admin/sessions");
    const tb = $("sessionsTable").querySelector("tbody"); tb.replaceChildren();
    if (!d.sessions.length) { const tr = el("tr"); const td = el("td", "muted", "No active sessions."); td.colSpan = 7; tr.append(td); tb.append(tr); }
    for (const s of d.sessions) {
      // the full name, else the person code (audit 2026-11-27, 9-1): never the sign-in name
      const tr = el("tr"); const who = el("td"); who.append(el("b", null, s.user_label || s.person_code || "–")); if (s.current) who.append(el("span", "adm-you", " (this session)"));
      const br = el("td", null, shortUA(s.browser)); br.title = s.browser || "";
      const type = el("td", "adm-meta"); type.append(el("div", null, s.persist ? "Stay signed in" : "Browser session"), window.lgWhole(el("div", "muted", `until ${fmtT(s.expires)}`)));
      tr.append(who, el("td", "mono", s.ip), el("td", null, s.location), br, type, window.lgWhole(el("td", null, fmtT(s.created))), el("td", null, fmtAgo(s.idle_s)));
      tb.append(tr);
    }
  }

  // ---------------- integrity and evidence
  function showVerify(v) {      // the words beside a whole chain are the verifier's own (audit_verifier.told)
    const b = $("vfBody"); b.replaceChildren(); b.className = "";
    const st = el("p", `au-vf ${!v.ok ? "bad" : pastIn(v) ? "warn" : "ok"}`, v.ok && !pastIn(v) ? "The chain is whole: no entry was changed, inserted or removed." : v.told);
    const dl = el("dl", "au-dl");
    const row = (k, x, mono) => { dl.append(el("dt", null, k), el("dd", mono ? "mono" : null, x)); };
    row("Entries", `${fmt(v.entries)} kept · ${fmt(v.chained)} chained${v.before_chain ? ` · ${fmt(v.before_chain)} written before the chain started` : ""}`);
    row("From – to", `${v.first || "–"} – ${v.last || "–"}`);
    row("Archives", `${window.LGShare.count(v.archives, "file")} · ${v.removed_archives} removed by the retention of ${v.retention_days} days · rotated at ${v.rotate_mb} MB`);
    row("Head", `${v.head}@${v.head_entry ?? v.entries}`, true);
    if (v.checked) row("Checked", v.checked);
    // archives the retention removed: each must have been old enough, and no unexplained jump in time around it
    const early = (v.removals || []).filter((x) => x.early);
    if ((v.removals || []).length) row("Removed by the retention", `${window.LGShare.count(v.removals.length, "archive")}, each recorded in the chain`
      + (early.length ? ` · ${early.length} removed BEFORE their retention ended: ${early.map((x) => x.archive).join(", ")}` : " · all old enough"));
    if ((v.retention_history || []).length) row("Retention setting", v.retention_history.map((h) => `${h.days} days from ${fmtT(h.t)}`).join(" · "));
    // signed checkpoints (audit_checkpoint.py): each one's hash found at its entry; the key that signs them
    const cp = v.checkpoints || {}, sg = v.signing || {};
    if (cp.count || sg.key) {
      const sigs = Object.entries(cp.signatures || {}).map(([k, n]) => `${n} ${k}`).join(", ");
      row("Signed checkpoints", `${fmt(cp.count || 0)} · ${fmt(cp.matched || 0)} found at their entry`
        + (cp.older_than_kept ? ` · ${fmt(cp.older_than_kept)} older than the entries kept` : "") + (sigs ? ` · signatures: ${sigs}` : "")
        + (sg.latest ? ` · latest ${sg.latest.made}, entry ${fmt(sg.latest.entry)}` : "") + ` · every ${sg.every_hours ?? 24} h`);
      row("Copy away from this server", sg.copy_dir ? "a copy folder is set (AUDIT_CHECKPOINT_COPY_DIR)" : "no copy folder set: fetch data/audit_checkpoints/ from another computer, or set AUDIT_CHECKPOINT_COPY_DIR");
      if (sg.key) row("Signing key", sg.key, true);
    }
    b.append(st, dl);
    for (const p of cp.problems || []) b.append(el("p", "au-vf bad", `${p.what}.`));
    for (const x of early) b.append(el("p", "au-vf bad", `${x.archive}: ${x.why}.`));
    // what does not break the chain but should be looked at (an unsigned checkpoint...): the verifier's own words
    for (const w of v.warnings || []) b.append(el("p", "au-vf warn", `Warning: ${typeof w === "string" ? w : (w && w.what) || ""}.`));
    for (const g of v.removal_gaps || []) {
      b.append(el("p", "au-vf bad", `Attention: ${g.days} days without any entry after ${g.after}. Real use writes more often: ask why, or whether entries were removed and the retention note's dates changed.`));
    }
    b.append( el("p", "st-hint", "Note the head (hash@entry) and the signing key with your evidence. At the next audit, compare it (Proof to take away): if it is still at that entry, the log up to it is unchanged. Between audits, the daily signed checkpoints kept away from this server do the same."));
  }
  $("vfRun").addEventListener("click", async () => {
    $("vfRun").disabled = true; window.LGLoader?.busy("Verifying the audit log");
    try { showVerify(await getJSON("/api/audit/verify")); } catch (e) { banner(window.LGLoader.errorText(e), true); }
    finally { $("vfRun").disabled = false; window.LGLoader?.ready(); }
  });
  async function sha256hex(buf) { const h = await crypto.subtle.digest("SHA-256", buf); return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join(""); }
  // through the platform's one download helper (LGLoader.download, r89), which hands back the file and its headers:
  // the page shows the file's SHA-256 and, for the proof package, the head it holds
  async function download(url, label, boxId = "evDone") {
    window.LGLoader.busy(`Preparing ${label}`);
    try {
      const res = await window.LGLoader.download(url, { name: "audit-evidence" });
      if (!res.ok) { if (res.message) banner(`Could not prepare ${label}. ${res.message}`, true); return; }
      const buf = await res.blob.arrayBuffer();
      let hex = ""; try { hex = await sha256hex(buf); } catch { /* an old browser without SubtleCrypto */ }
      const box = $(boxId); box.hidden = false; box.replaceChildren(); box.className = "au-ev-done";
      box.append(el("b", null, `Downloaded ${res.name}`), el("span", "muted", ` · ${fmt(buf.byteLength)} bytes`));
      if (hex) { const p = el("p"); p.append(el("span", null, "SHA-256 "), el("code", "au-hash", hex)); box.append(p); }
      const head = res.headers.get("X-Audit-Head");        // the proof package: the head it holds, to keep for the next audit
      if (head) { const p = el("p"); p.append(el("span", null, "Head "), el("code", "au-hash", head)); box.append(p, el("p", "muted", "Keep both with your working papers.")); }
    } catch { banner(`Could not prepare ${label}. ${window.LGLoader.downloadMessage(null)}`, true); }
    finally { window.LGLoader.ready(); }
  }
  $("pfZip").addEventListener("click", () => download("/api/audit/proof.zip", "the proof package", "ctOut"));
  // compare with an earlier audit's head (hash@entry): the log up to it must be unchanged
  $("ctForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const v = $("ctIn").value.trim(); if (!v) return;
    const out = $("ctOut"); window.LGLoader?.busy("Comparing with the earlier head");
    try {
      const d = await getJSON(`/api/audit/continuity?earlier=${encodeURIComponent(v)}`), e = d.earlier;
      out.hidden = false; out.replaceChildren(); out.className = `au-ct-out ${e.proven ? "ok" : "bad"}`;
      const msg = !e.found ? "Not found: this hash is not in the log. The log was rewritten since, or the hash was noted wrongly."
        : e.where !== "kept" ? `Found as ${e.where} (entry ${fmt(e.entry)}): the entries up to it are no longer kept, so they cannot be compared.`
        : !e.same_entry ? `Found at entry ${fmt(e.entry)}, not at entry ${fmt(e.entry_given)} as noted: entries before it were added or removed.`
        : !d.chain_ok ? `Found at entry ${fmt(e.entry)}, but the chain is broken (verify the log for where).`
        : `Found at entry ${fmt(e.entry)}${e.when ? ` (${e.when})` : ""}: the log up to it is exactly the log of that audit.`;
      out.append(el("b", null, e.proven ? "Unchanged since the earlier audit" : "Not proven"), el("p", null, msg));
      const p = el("p", "muted"); p.append(el("span", null, "Head now "), el("code", "au-hash", `${d.head}@${d.head_entry}`)); out.append(p);
    } catch (e) { banner(window.LGLoader.errorText(e), true); }
    finally { window.LGLoader?.ready(); }
  });
  $("evPdf").addEventListener("click", () => download(`/api/audit/report.pdf?${per()}`, "the evidence report"));
  // the evidence export keeps every entry, self-test ones marked; a tab's export holds what the tab shows, so it follows
  // the "Include self-test events" tick (review 2026-11-29: it ignored it)
  $("evCsv").addEventListener("click", () => download(`/api/audit/export.csv?tab=all&selftests=1&${per()}`, "the events"));
  // this tab's events as the tab shows them: its self-test and "alerts only" ticks and its search (review 2026-11-30)
  $("logCsv").addEventListener("click", () => download(`/api/audit/export.csv?tab=${logTab}&selftests=${$("logTests").checked ? 1 : 0}`
    + `&alerts=${$("logAlerts").checked ? 1 : 0}&suspicious=${oddOnly() ? 1 : 0}&q=${encodeURIComponent($("logSearch").value.trim())}&${per()}`, "this tab's events"));
  const evPeriod = () => { $("evPeriod").textContent = `For ${$("auFrom").value} to ${$("auTo").value} (UTC, both days included), as chosen above.`; };

  // ---------------- tabs
  const tabs = [...document.querySelectorAll(".au-tabs [data-tab]")];
  const LOG_TABS = new Set(Object.keys(HINTS));
  let current = "overview";
  const work = (tab) => tab === "overview" ? loadOverview : tab === "access" ? loadAccess : tab === "live" ? loadSessions
    : tab === "evidence" ? async () => evPeriod()
    : tab === "trace" ? async () => window.LGTrace?.ready()          // leak-trace.js: Trace a leak
    : tab === "sender" ? () => window.LGSender.load(per())          // sender-audit.js: the DKIM sender check
    : tab === "signups" ? () => window.LGSignupConflicts.load()     // signup-conflicts-audit.js: always the last 90 days
    : tab === "visitors" ? () => window.LGVisitors.load()            // visitors-audit.js: from Caddy's own log
    : tab === "sent" ? loadSent                                      // Data sent out: the connectors
    : () => loadLog(true);
  function show(tab, first) {
    current = tab;
    for (const b of tabs) b.setAttribute("aria-selected", String(b.dataset.tab === tab));
    const pane = LOG_TABS.has(tab) ? "log" : tab;
    for (const p of document.querySelectorAll(".au-pane")) p.hidden = p.id !== `pane-${pane}`;
    if (LOG_TABS.has(tab)) {
      logTab = tab; $("logTitle").textContent = TAB_NAMES[tab]; $("logHint").textContent = HINTS[tab];
      $("logTestsBox").hidden = tab === "system"; $("logOdd").hidden = tab !== "auth";
    }
    try { history.replaceState(null, "", tab === "overview" ? location.pathname : `#${tab}`); } catch { /* */ }
    const run = () => work(tab)().catch((e) => banner(`Could not load: ${window.LGLoader.errorText(e)}`, true));
    // the first tab (also one opened straight from a link, whose pane has no loading line of its own): under the page's
    // logo until it has its data (2026-11-15)
    if (first) return (window.LGLoader?.wait || ((p) => p))(run(), "Opening the Audit portal").finally(() => { $("auLoading")?.remove(); window.LGLoader?.ready(); });
    if (window.LGLoader?.pane) window.LGLoader.pane($(`pane-${pane}`), `Opening ${TAB_NAMES[tab] || tab}…`, run); else run();
  }
  function reloadCurrent() { show(current); }
  for (const b of tabs) b.addEventListener("click", () => show(b.dataset.tab));
  const want = (location.hash || "").slice(1), odd = want === "suspicious";      // "#suspicious": the bell's link
  if (odd) { $("logOdd").setAttribute("aria-pressed", "true"); $("logAlerts").checked = false; }      // a reload may bring the tick back
  show(odd ? "auth" : tabs.some((b) => b.dataset.tab === want) ? want : "overview", true);
  // the tab counts appear from the start (the overview does not load the log)
  (window.LGLoader?.wait || ((p) => p))(getJSON(`/api/audit/events?tab=none&${per()}&limit=1`).then((d) => {
    document.querySelectorAll("[data-n]").forEach((s) => { s.textContent = fmt((d.counts || {})[s.dataset.n] || 0); });
  }).catch(() => {}));                                   // the counts are in before the page shows (2026-11-15)
  setInterval(() => { if (current === "live") loadSessions().catch(() => {}); }, 30000);
})();
