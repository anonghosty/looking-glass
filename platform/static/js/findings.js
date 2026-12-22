/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the Findings page (/findings, findings.py): researchers' notes the team follows up.
   One card per finding: its number, title, name, the note, the combination codes (analysts: Search opens them on the
   Combinations page), the status with its history, and "Move it on" (a status and a short comment). */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  let state = "open", data = { findings: [], statuses: [] };

  let loadSeq = 0;      // only the newest load draws: Open then All quickly, the reload after "Mark as sent" (review 2026-11-13)
  async function load(quiet) {
    const seq = ++loadSeq;
    // the searching logo whenever the list is read (first open, Open / All, after an action), not only the first time;
    // quiet: someone else changed a finding (findings-live.js), redrawn in place without the logo
    if (quiet) watchP = null;                 // its "over time" line read again too
    else if (!$("fdList").querySelector(".st-loading")) {
      const w = el("div", "st-loading fd-loading", state === "open" ? "Reading the open findings…" : "Reading every finding…");
      if (data.findings.length) $("fdList").prepend(w); else $("fdList").replaceChildren(w);
    }
    let r, d;
    try {
      r = await fetch(`/api/findings?state=${state}`, { cache: "no-store" });
      d = await r.json().catch((e) => { if (r.ok) throw e; return {}; });    // cut off on the way: no answer, never an empty list
    } catch {
      if (seq !== loadSeq) return;
      if (quiet) return;                      // a lost connection in a background read keeps what is on the page (and a reply being written)
      $("fdList").replaceChildren(el("p", "fd-empty", "The connection was interrupted. Try again.")); window.LGLoader?.ready(); return;
    }
    if (seq !== loadSeq) return;
    if (!r.ok) {
      if (quiet) return;                      // a failed background read keeps what is on the page
      $("fdList").replaceChildren(el("p", "fd-empty", d.error || `Could not load (HTTP ${r.status})`)); window.LGLoader?.ready(); return;
    }
    // quiet: the cards that changed flash, so the person sees what moved
    const before = quiet ? new Map(data.findings.map((f) => [f.id, `${f.status}|${f.history.length}|${(f.advisories || []).map((a) => a.status).join(",")}`])) : null;
    data = d; draw(); window.LGLoader?.ready();
    if (quiet) {
      for (const f of data.findings) {
        if (before.get(f.id) === `${f.status}|${f.history.length}|${(f.advisories || []).map((a) => a.status).join(",")}`) continue;
        $(`f${f.id}`)?.classList.add("flash");
      }
      return;
    }
    const want = location.hash.match(/^#f(\d+)$/);
    if (want) { const c = $(`f${want[1]}`); if (c) { c.classList.add("flash"); c.scrollIntoView({ block: "center" }); } }
  }
  function draw() {
    const q = $("fdQ").value.trim().toLowerCase();
    const items = data.findings.filter((f) => !q || [f.number, f.title, f.name, f.text, ...f.codes.map((c) => `${c.code} ${c.text}`)].join(" ").toLowerCase().includes(q));
    const counts = {}; for (const f of data.findings) if (state !== "open" || f.open) counts[f.status] = (counts[f.status] || 0) + 1;
    const cb = $("fdCounts"); cb.replaceChildren();
    for (const s of data.statuses) if (counts[s.key]) { const p = el("span", `fd-pill s-${s.key}`); p.append(el("b", null, String(counts[s.key])), document.createTextNode(` ${s.label}`)); cb.append(p); }
    const list = $("fdList"); list.replaceChildren();
    if (!items.length) {
      list.append(el("p", "fd-empty", q ? "Nothing matches the search." : state === "open"
        ? "No open finding. A researcher starts one from a name's Notes window on the Definitions page: “Track as a finding”." : "No finding yet."));
      return;
    }
    // a ticket tree: a case on top, its sub-findings (one per organisation) inside it; a sub-finding that matches the
    // search brings its case along
    byId = Object.fromEntries(data.findings.map((f) => [f.id, f]));
    const shown = new Set(items.map((f) => f.id));
    const top = [];
    // case → finding → sub-findings (the user, 2026-11-18): an analyst's request on a researcher's combination goes
    // inside the researcher's finding, its organisations inside the request
    for (const f of items) {
      const p = f.parent && byId[f.parent];
      const t0 = p || f;
      const t = (t0.from_finding && byId[t0.from_finding]) || t0;
      if (!top.includes(t)) top.push(t);
      if (p) shown.add(p.id);
      shown.add(t.id);
    }
    matchIds = q ? new Set(items.map((f) => f.id)) : null;
    // the closed ones fold into one group at the bottom, one line each, with a period filter (the maintainer and the
    // architect, 2026-12-02): nothing is hidden for good, a search that matches a closed one opens the group
    const openTop = top.filter((f) => f.open), closedTop = top.filter((f) => !f.open);
    for (const f of openTop) list.append(card(f));
    if (closedTop.length) list.append(closedGroup(closedTop, !!q));
  }
  // the closed step of a finding: when and how it closed (advisory sent, rejected, continued in #N, closed)
  function closedStep(f) {
    const hs = f.history || [];
    const h = [...hs].reverse().find((x) => x.status === "closed") || hs[hs.length - 1] || {};
    const how = h.kind === "continued_closed" ? (h.comment.match(/finding #\d+/) ? `continued in ${h.comment.match(/#\d+/)[0]}` : "continued")
      : hs.some((x) => x.kind === "advisory_sent") ? "advisory sent" : h.kind === "decision" && h.decision === "rejected" ? "rejected" : "closed";
    const at = h.at ? new Date(String(h.at).replace(" UTC", "Z").replace(" ", "T")) : null;
    return { how, at, when: (h.at || "").slice(0, 10) };
  }
  let closedPeriod = "all";
  function inPeriod(at) {
    if (closedPeriod === "all" || !at || Number.isNaN(at.getTime())) return true;
    const now = new Date(), day = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const start = closedPeriod === "week" ? day - ((now.getUTCDay() + 6) % 7) * 864e5          // Monday of this week
      : closedPeriod === "month" ? Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)
        : Date.UTC(now.getUTCFullYear(), Math.floor(now.getUTCMonth() / 3) * 3, 1);          // the quarter's first day
    return at.getTime() >= start;
  }
  function closedGroup(fs, searching) {
    const shown = fs.filter((f) => inPeriod(closedStep(f).at))
      .sort((a, b) => (closedStep(b).at || 0) - (closedStep(a).at || 0));                     // newest closed first
    const g = fold("closedAll", "fd-closed-group", [el("b", null, `Closed (${fs.length})`),
      el("span", "fd-subs-n", closedPeriod === "all" ? "every closed finding" : `${shown.length} closed ${{ week: "this week", month: "this month", quarter: "this quarter" }[closedPeriod]}`)], searching);
    if (searching) g.open = true;
    const bar = el("div", "fd-closed-bar");
    const lab = el("label", null, "Closed ");
    const sel = el("select", "fd-in lg-enhance"); sel.setAttribute("aria-label", "Closed in");
    for (const [v, t] of [["all", "at any time"], ["week", "this week"], ["month", "this month"], ["quarter", "this quarter"]]) {
      const o = el("option", null, t); o.value = v; o.selected = v === closedPeriod; sel.append(o);
    }
    sel.addEventListener("change", () => { closedPeriod = sel.value; folds.set("closedAll", true); draw(); });
    lab.append(sel); bar.append(lab); g.append(bar);
    if (!shown.length) g.append(el("p", "fd-empty", "No finding closed in this period."));
    for (const f of shown) {
      const st = closedStep(f);
      const line = fold(`closed-f${f.id}`, "fd-closed-one", [el("span", "fd-no", f.kind === "case" ? `Case ${f.number}` : f.number),
        el("b", "fd-closed-title", f.title), el("span", "fd-pill s-closed", st.how), el("span", "fd-closed-when", st.when)], false);
      line.id = `fc${f.id}`;
      if (location.hash === `#f${f.id}`) { line.open = true; g.open = true; }      // a link to it (the bell, a history line)
      line.append(card(f));                         // the full card, shown when the line is opened
      g.append(line);
    }
    return g;
  }
  let byId = {}, matchIds = null;
  // what is being written in a card (a reply, its codes, a comment), kept by finding and field: a redraw (typing in the
  // search, someone else's change) rebuilds the cards and puts it back (2026-11-27 audit: a half-written reply was lost)
  const drafts = new Map();
  const keep = (f, key, node) => {
    node.dataset.draft = `${f.id}|${key}`;
    const v = drafts.get(node.dataset.draft);
    if (v != null) node.value = v;
    return !!(v && v.trim());
  };
  const forget = (f) => { for (const k of [...drafts.keys()]) if (k.startsWith(`${f.id}|`)) drafts.delete(k); };
  // this person's own action went through: what they wrote is sent, and the change is theirs, so the live watch takes
  // it as known (2026-11-27 audit: their own reply came back as "A finding here has changed")
  const done = (f) => { forget(f); window.LGFindingsLive?.mine(); };
  // a finding's advisories (advisory.py): written and drafted on the advisory page, marked as sent here by the advisor;
  // once none waits, the finding closes, and its case once all its sub-findings have
  const TLPC = (k) => (k === "TLP:RED" ? "tlp-red" : String(k).startsWith("TLP:AMBER") ? "tlp-amber" : k === "TLP:GREEN" ? "tlp-green" : "tlp-clear");
  function advBox(f) {
    const box = el("div", "fd-advs");
    for (const a of f.advisories || []) {
      const r = el("div", `fd-adv ${a.status}`);
      const head = el("div", "fd-adv-h");
      head.append(el("code", null, a.ref || "(not saved)"), el("span", `tlp-badge ${TLPC(a.tlp)}`, a.tlp), el("b", null, a.network || "All networks"),
        el("span", `fd-adv-st ${a.status}`, a.status === "sent" ? `Sent ${a.sent}${(a.recipients || []).length ? ` to ${a.recipients.join(", ")}` : ""}` : a.status_label));
      if (data.can_advise && a.report) {
        // the report file through the platform's one download helper (LGLoader.download, r89), never a plain link
        const dl = el("button", "lg-btn sm ghost", "Report"); dl.type = "button"; dl.title = a.report.name;
        const dm = el("span", "fd-msg bad"); dm.setAttribute("role", "status");
        dl.addEventListener("click", async () => {
          dm.textContent = "";
          const res = await window.LGLoader.download(`/advisory/${f.id}/file/${a.ref}/${a.report.n}`, { button: dl, name: a.report.name });
          if (!res.ok && res.message) dm.textContent = res.message;
        });
        head.append(dl, dm);
      }
      if (data.can_advise) { const op = el("a", "lg-btn sm ghost", "Open"); op.href = `/advisory/${f.id}#${encodeURIComponent(a.network || "")}`; head.append(op); }
      r.append(head);
      if (a.status === "drafted" && data.can_advise) {
        const row = el("div", "fd-adv-send");
        const rec = el("input", "fd-in"); rec.value = a.recipients.join(", "); rec.placeholder = "Sent to: the organisation, teams or people";
        keep(f, `sent:${a.network || ""}`, rec);
        const go = el("button", "lg-btn sm primary", "Mark as sent"); go.type = "button";
        const m = el("span", "fd-msg");
        go.title = "Record that the advisory went out: this finding closes when none of its advisories waits, and its case when all its sub-findings are closed";
        go.addEventListener("click", async () => {
          if (!rec.value.trim()) { m.textContent = "Name whom it went to."; m.className = "fd-msg bad"; return; }
          go.disabled = true;
          try {
            const rr = await fetch(`/api/advisory/${encodeURIComponent(f.id)}/send`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
              body: JSON.stringify({ network: a.network, recipients: rec.value }) });
            const d = await rr.json().catch(() => ({}));
            if (!rr.ok) { m.textContent = d.error || `Not saved (HTTP ${rr.status})`; m.className = "fd-msg bad"; return; }
            drafts.delete(rec.dataset.draft); window.LGFindingsLive?.mine(); load();
          } catch { m.textContent = "The connection was interrupted. Try again."; m.className = "fd-msg bad"; }
          finally { go.disabled = false; }
        });
        row.append(rec, go, m); r.append(row);
      }
      box.append(r);
    }
    return box;
  }
  // the case's sub-findings, one per organisation, inside the case's card
  // everything folds into the case: the list of organisations, each organisation's sub-finding (its one-line summary:
  // number, organisation, state and who holds it), and the closed ones in a group of their own. What is folded or
  // unfolded stays so when the page redraws (after an action, a search).
  const folds = new Map();
  function fold(key, cls, summary, open) {
    const d = el("details", cls);
    d.open = folds.has(key) ? folds.get(key) : open;
    d.addEventListener("toggle", () => folds.set(key, d.open));
    const s = el("summary"); s.append(...summary); d.append(s);
    return d;
  }
  function subLine(k) {
    const holder = k.open && k.assignee ? ` · ${k.assignee}` : "";
    return [el("span", "fd-no", k.number), el("b", "fd-sub-org", k.network || "All networks"), el("span", `fd-pill s-${k.status}`, `${k.status_label}${holder}`),
      ...(k.advisories || []).map((a) => el("span", `fd-adv-st ${a.status}`, `${a.ref} ${a.status_label.toLowerCase()}`))];
  }
  function subsBlock(f) {
    const kids = (f.children || []).map((id) => byId[id]).filter(Boolean);
    const counts = {};
    for (const k of kids) counts[k.status_label] = (counts[k.status_label] || 0) + 1;
    const b = fold(`case${f.id}`, "fd-subs", [el("b", null, `Organisations · ${pl(f.children.length, "sub-finding", "sub-findings")}`),
      el("span", "fd-subs-n", Object.entries(counts).map(([l, n]) => `${n} ${l.toLowerCase()}`).join(" · "))], true);
    const sub = (k) => {
      const d = fold(`sub${k.id}`, "fd-subd", subLine(k), !!k.open && !matchIds);
      const sc = card(k); sc.classList.add("fd-sub"); d.append(sc);
      if (matchIds && !matchIds.has(k.id) && !matchIds.has(f.id)) d.hidden = true;
      return d;
    };
    for (const k of kids.filter((k) => k.open)) b.append(sub(k));
    const closed = kids.filter((k) => !k.open);
    if (closed.length) {
      const g = fold(`closed${f.id}`, "fd-subs-closed", [el("b", null, `${pl(closed.length, "closed sub-finding", "closed sub-findings")}`),
        el("span", "fd-subs-n", closed.map((k) => `${k.network}: ${(k.advisories || []).some((a) => a.status === "sent") ? "advisory sent" : "rejected"}`).join(" · "))], false);
      for (const k of closed) g.append(sub(k));
      b.append(g);
    }
    const missing = f.children.length - kids.length;
    // sub-findings of other channels (another organisation's advisor, say) stay out of sight: findings are channels
    if (missing > 0) b.append(el("p", "fd-empty", `${pl(missing, "other sub-finding", "other sub-findings")} of this case ${missing === 1 ? "is" : "are"} not in your channel, so ${missing === 1 ? "it is" : "they are"} not shown here.`));
    return b;
  }
  // the analysts' requests to management on this researcher's finding (findings.request_links): each its own card,
  // a case of organisations with its sub-findings inside it. Folded like the sub-findings; open ones unfolded.
  function requestsBlock(f) {
    const reqs = (f.requests || []).map((id) => byId[id]).filter(Boolean);
    const b = fold(`req${f.id}`, "fd-subs fd-reqs", [el("b", null, `Analysts' requests to management · ${reqs.length}`),
      el("span", "fd-subs-n", reqs.map((r) => `${r.number} ${r.status_label.toLowerCase()}`).join(" · "))], true);
    for (const r of reqs) {
      const d = fold(`reqc${r.id}`, "fd-subd", [el("span", "fd-no", r.kind === "case" ? `Case ${r.number}` : r.number), el("b", "fd-sub-org", r.title),
        el("span", `fd-pill s-${r.status}`, r.open && r.assignee && r.kind !== "case" ? `${r.status_label} · ${r.assignee}` : r.status_label)],
        !!r.open && !matchIds);
      const rc = card(r); rc.classList.add("fd-sub", "fd-req"); d.append(rc);
      if (matchIds && !matchIds.has(r.id) && !matchIds.has(f.id) && !(r.children || []).some((k) => matchIds.has(k))) d.hidden = true;
      b.append(d);
    }
    return b;
  }
  const acodeOf = (f) => (f.codes || []).map((c) => c.code || c).find((c) => /^LG-A-/.test(c)) || "";
  const pl = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  // what a review is about in words: a pattern code's kind (lgsearch; findings.py pattern_kind), else "combination"
  const kindWord = (f) => (f?.pattern_kind ? f.pattern_kind.charAt(0).toLowerCase() + f.pattern_kind.slice(1) : "combination");
  // a code and what each role can do with it: researchers open an analyst's selection, management filters the
  // Executive portal (counts only), analysts search or report on it (with the addresses)
  // within: the analyst code a researcher's reply codes answer (2026-11-14): searched only among its devices, so the
  // report and the advisory carry exactly what was drilled down to
  // how many of an analyst code's devices each code stands for (/api/intel/acode/<code>/devices), fetched once per code
  const devCounts = new Map();
  const countsOf = (acode) => {
    if (!devCounts.has(acode)) devCounts.set(acode, fetch(`/api/intel/acode/${encodeURIComponent(acode)}/devices`, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : {})).then((d) => d.devices || {}).catch(() => ({})));
    return devCounts.get(acode);
  };
  // ---------------- over time (2026-11-14): when its records were reported, how many of its devices the latest report
  // shows again, and the day its time to act runs out (finding_watch.py; counts only, never an address)
  let watchP = null, watchT = null;
  const watchOf = () => (watchP ||= fetch("/api/findings/watch", { cache: "no-store" }).then((r) => (r.ok ? r.json() : {}))
    .then((d) => d.findings || {}).catch(() => ({})));
  const dayTxt = (iso) => (iso ? new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "");
  const n0 = (n) => Number(n || 0).toLocaleString("en-US");
  function watchLine(f) {
    const w = el("div", "fd-watch");
    const draw = () => watchOf().then((all) => {
      const x = all[f.id] || {}, rep = x.reported_last || f.reported?.last || "", first = x.reported_first || f.reported?.first || "";
      const parts = [];
      parts.push(el("span", "fd-w-rep", rep ? (first && first !== rep ? `Reported ${dayTxt(first)} to ${dayTxt(rep)}` : `Reported ${dayTxt(rep)}`)
        : `Found ${dayTxt(String(f.created || "").slice(0, 10))}`));
      if (x.state === "ready" && x.again != null) {
        const s = el("span", `fd-w-again${x.again ? " hot" : " calm"}`,
          `${n0(x.again)} of ${n0(x.devices)} device${x.devices === 1 ? "" : "s"} in the latest report again (${dayTxt(x.latest)})`);
        s.title = x.again ? "Still there: these devices were reported again for the same combination" : "None of its devices was reported again for the same combination";
        parts.push(s);
      } else if (x.state === "ready" && x.devices) {
        parts.push(el("span", "fd-w-again", `${n0(x.devices)} device${x.devices === 1 ? "" : "s"}, reported in the latest report (${dayTxt(x.latest)})`));
      } else if (x.state === "counting") {
        parts.push(el("span", "fd-w-again lg-loading", "Comparing with the latest report…"));
        clearTimeout(watchT);                           // one refresh for every card still counting
        watchT = setTimeout(() => { watchP = null; document.querySelectorAll(".fd-watch").forEach((n) => n.dispatchEvent(new Event("lg-refresh"))); }, 15000);
      }
      if (f.expired) parts.push(el("span", "fd-w-exp", "Time to act expired"));
      else if (f.open && x.act_until) { const a = el("span", "fd-w-act", `Act by ${dayTxt(x.act_until)}`); a.title = `Closed on its own after that day: ${x.act_days} days from the report`; parts.push(a); }
      w.replaceChildren(...parts);
    });
    w.addEventListener("lg-refresh", draw);
    // its place held with the loading line until the figures come (2026-11-15: the line used to appear empty, then fill)
    w.append(el("span", "fd-w-again lg-loading", "Checking the latest report…"));
    draw();
    return w;
  }
  // the finding's own day in a link: the Executive portal and the search open on the day its records were reported
  const dayQ = (f) => (f?.reported?.last ? `&day=${f.reported.last}` : "") + (f ? `&finding=${encodeURIComponent(f.id)}` : "");
  function codesBox(codes, within, f) {
    const cs = el("div", "fd-codes");
    for (const x of codes) {
      const isA = x.code.startsWith("LG-A-");
      // a beacon finding's selection: shown as its beacon code (LG-B) and what it means; the LG-A behind it only does the
      // work (device count, Show in Executive, the analyst's report)
      const asBeacon = !!(f && f.beacon_code && f.beacon_selection && x.code === f.beacon_selection);
      const row = el("div", `fd-code${isA && !asBeacon ? " a" : ""}${asBeacon ? " b" : ""}`);
      const what = el("span", null, asBeacon ? (f.beacon_text || x.text || "") : (x.text || ""));
      // the number of devices: within the analyst's selection for a researcher's answer, all of it for the analyst code
      const acode = isA ? x.code : within;
      if (acode) {
        const n = el("span", "fd-code-n lg-loading", "…"); n.title = isA ? "The devices of this selection" : `The devices of ${acode} that carry it`;
        what.prepend(n);
        countsOf(acode).then((m) => {
          n.classList.remove("lg-loading");
          const k = m[x.code];
          if (k == null) { n.remove(); return; }
          n.textContent = isA ? `${Number(k).toLocaleString("en-US")} device${k === 1 ? "" : "s"}` : `${Number(k).toLocaleString("en-US")} device${k === 1 ? "" : "s"} in the selection`;
        });
      }
      if (x.asked && !asBeacon) {         // what the analyst asked for when making the code (acodes.py)
        const [head, ...rest] = x.asked.split(": ");
        const ask = el("span", "fd-asked"); ask.append(el("b", null, "Asked for: "), document.createTextNode(head));
        ask.title = rest.join(": ") || head; what.append(ask);
      }
      row.append(el("code", null, asBeacon ? f.beacon_code : x.code), what);
      const acts = el("div", "fd-code-acts");
      const link = (label, href, title) => { const a = el("a", "lg-btn sm", label); a.href = href; a.title = title; acts.append(a); };
      if (isA && !asBeacon && data.can_research) link("Open as Researcher/TI", `/intel/${x.code}`, "The names, definitions and intel of exactly these records, never an address; pick codes for your reply");
      if (data.can_portal) link("Show in Executive", `/management?code=${x.code}${dayQ(f)}`, "Filter the Executive portal to exactly this, on the day it was reported (aggregated figures, no addresses)");
      const inA = !isA && within ? `&within=${encodeURIComponent(within)}` : "";
      if (data.can_search) link(isA ? "Report (PDF + CSV)" : inA ? "Search within the selection" : "Search", `/combinations?code=${x.code}${inA}${dayQ(f)}`,
        inA ? `Only the devices of ${within} that carry it, with their addresses, as PDF + CSV (Combinations page)` : "The devices behind it with their addresses, as PDF + CSV (Combinations page)");
      if (acts.children.length) row.append(acts);
      cs.append(row);
    }
    return cs;
  }
  // ---------------- an analyst's across-report views: the researcher's view and the analyst's, side by side, with the
  // figures management weighs (counts only), and management's decision; then the analyst generates the report
  function bars(items, key) {
    const w = el("div", "fd-bars"), mx = Math.max(1, ...items.map((x) => x[key]));
    for (const x of items) {
      const r = el("div", "fd-hbar"), t = el("span", "t"), i = el("i"); i.style.width = `${(100 * x[key]) / mx}%`; t.append(i);
      r.append(el("span", "l", x.label), t, el("b", null, Number(x[key]).toLocaleString("en-US"))); w.append(r);
    }
    return w;
  }
  function reviewPanel(f, c) {
    const rv = f.review, R = rv.researcher || {}, A = rv.analyst || {};
    const p = el("section", "fd-review");
    p.append(el("h3", null, "Which views does the report carry?"));
    // "Devices per network / region" are the top 8 (combo_review.py): a heading with "Top 8 of 23 networks" when there are
    // more (the view's totals; for networks the view's own network count when the server does not say)
    const perList = (box, title, rows, all, noun) => {
      box.append(el("h4", null, title));
      const t = window.LGShare.cut(rows.length, Math.max(rows.length, Number(all) || 0), noun);
      if (t) box.append(el("p", "hint", `${t}.`));
      box.append(bars(rows, "devices"));
    };
    const cols = el("div", "fd-views");
    // the drill-down first (2026-11-14): the figures of exactly the devices the analyst selected, which the report covers
    const ticked = [A.patterns, A.infections, A.issues].some((x) => (x || []).length);
    if (rv.drill && (ticked || !f.network || !R.regions)) {            // one organisation, nothing ticked: the same devices as beside it
      const D = rv.drill, dc = el("article", "fd-view d");
      dc.append(el("div", "fd-view-k", `${ticked || !f.network ? "What the analyst drilled down to" : "This organisation's devices"} (what the report covers)`));
      const kd = el("div", "fd-kpis");
      for (const [v, l] of [[D.devices, "devices"], [D.records, "records"], [D.networks, "networks"]]) {
        const t = el("div"); t.append(el("b", null, Number(v || 0).toLocaleString("en-US")), el("span", null, l)); kd.append(t);
      }
      dc.append(kd);
      if ((D.top_networks || []).length) perList(dc, "Devices per network", D.top_networks, (D.totals || {}).top_networks ?? (D.totals || {}).networks ?? D.networks, "networks");
      if ((D.regions || []).length) perList(dc, "Devices per region", D.regions, (D.totals || {}).regions, "regions");
      if ((D.per_day || []).length) dc.append(el("h4", null, "Records per day"), bars(D.per_day.map(([d, n]) => ({ label: d, n })), "n"));
      p.append(dc);
    }
    // the researcher's view (with a drill-down: the whole combination, as context; one organisation's finding: its own)
    const rc = el("article", "fd-view r"), whole = f.network ? "All of this organisation's devices" : `The whole ${kindWord(f)}`;
    rc.append(el("div", "fd-view-k", rv.drill && (ticked || !f.network) ? `${whole} (context)` : "The researcher's view"), el("code", "fd-view-code", R.code || rv.source), el("p", "fd-view-what", R.what || ""));
    const k = el("div", "fd-kpis");
    for (const [v, l] of [[R.devices, "devices"], [R.records, "records"], [R.networks, "networks"], [R.repeat, "repeating (more than one day)"], [R.same_day, "several records, one day"]]) {
      if (v == null) continue;                           // not known for this organisation alone: left out, never 0
      const t = el("div"); t.append(el("b", null, Number(v || 0).toLocaleString("en-US")), el("span", null, l)); k.append(t);
    }
    rc.append(k);
    if (f.network && R.repeat == null) rc.append(el("p", "hint", "Repeats, regions and records per day are not shown: this finding was sent before they were counted for one organisation."));
    if ((R.top_networks || []).length) perList(rc, "Devices per network", R.top_networks, (R.totals || {}).top_networks ?? (R.totals || {}).networks ?? R.networks, "networks");
    if ((R.regions || []).length) perList(rc, "Devices per region", R.regions, (R.totals || {}).regions, "regions");
    if ((R.per_day || []).length) rc.append(el("h4", null, "Records per day"), bars(R.per_day.map(([d, n]) => ({ label: d, n })), "n"));
    // the analyst's view
    const ac = el("article", "fd-view a");
    ac.append(el("div", "fd-view-k", "The analyst's view: the same devices across reports"));
    const k2 = el("div", "fd-kpis");
    for (const [v, l] of [[A.multi_hosts, "devices in 2+ reports"], [(A.patterns || []).length, "patterns sent"],
      ...(f.network || A.patterns_total == null ? [] : [[A.patterns_total, "patterns in all"]])]) {       // the whole search's: not one organisation's
      const t = el("div"); t.append(el("b", null, Number(v || 0).toLocaleString("en-US")), el("span", null, l)); k2.append(t);
    }
    ac.append(k2);
    for (const x of A.patterns || []) {
      const b = el("div", "fd-pat");
      b.append(el("div", "fd-pat-h", `${x.split || `${Number(x.hosts).toLocaleString("en-US")} host${x.hosts === 1 ? " shares" : "s share"} this exact infrastructure`} · across ${x.parts.length} reports`));
      for (const pt of x.parts) { const r = el("div", "fd-pat-r"); r.append(el("b", null, `${pt.title} ${Number(x.hosts).toLocaleString("en-US")}`), el("span", null, pt.items.join(" + ") || "the report only")); b.append(r); }
      b.append(el("code", "fd-view-code", x.code)); ac.append(b);
    }
    if (A.tally) {                                       // one row per exact set of reports, adding up to every device
      const o = { more: "lg-btn sm", list: () => el("div"), put: (w, l) => { const r = el("div", "fd-pat-r"); r.append(el("b", null, l.label), el("span", null, window.LGTally.say(l))); w.append(r); } };
      ac.append(el("h4", null, `Where these devices were seen${(A.any_of || []).length ? `, on any of these days (${A.any_of.join(", ")})` : ""}`), window.LGTally.draw(A.tally, o), window.LGTally.byReport(A.sources, A.tally.devices, o));
    } else if ((A.sources || []).length && !f.network) { // sent before the groups were kept: the whole search's totals
      ac.append(el("h4", null, "Where these devices were seen"));
      for (const s of A.sources) ac.append(el("p", "fd-src", `${s.kind} ${s.reports.length}: ${s.reports.map((y) => `${y.title} (${y.hosts})`).join(" · ")}`));
    }
    cols.append(rc, ac); p.append(cols);
    // the decision
    if (rv.decision) {
      p.append(el("p", `fd-rv-done ${rv.decision}`, `${rv.decision === "both" ? "Added the analyst's views" : rv.decision === "analyst" ? "The analyst's view (drilled down)" : rv.drilled ? "The researcher's view (drilled down)" : "The researcher's view"} · ${rv.by}${rv.comment ? `: ${rv.comment}` : ""}`));
      if (data.can_search) { const a = el("a", "lg-btn sm primary", "Generate the report"); a.href = `/combinations?code=${encodeURIComponent(rv.source)}${dayQ(f)}`; a.title = "Open the code again, on the day it was reported: the report follows management's decision"; p.append(a); }
    } else if (data.can_decide && f.open) {
      const ta = el("textarea", "fd-in"); ta.rows = 2; ta.maxLength = 1000; ta.placeholder = "Your comment: the directive for the report";
      keep(f, "review", ta);
      const both = el("button", "lg-btn sm primary", "Add the analyst's views"); both.type = "button";
      const only = el("button", "lg-btn sm", "Use the researcher's view only"); only.type = "button";
      const m = el("span", "fd-msg");
      const go = async (choice) => {
        if (!ta.value.trim()) { m.textContent = "Write your comment (the directive) first."; m.className = "fd-msg bad"; ta.focus(); return; }
        both.disabled = only.disabled = true;
        try {
          const r = await fetch(`/api/findings/${encodeURIComponent(f.id)}/review-decision`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
            body: JSON.stringify({ choice, text: ta.value.trim() }) });
          const d = await r.json().catch(() => ({}));
          if (!r.ok) { m.textContent = d.error || `Not saved (HTTP ${r.status})`; m.className = "fd-msg bad"; return; }
          done(f); Object.assign(f, d.finding); const n = card(f); c.replaceWith(n); n.classList.add("flash");
        } catch { m.textContent = "The connection was interrupted. Try again."; m.className = "fd-msg bad"; }
        finally { both.disabled = only.disabled = false; }
      };
      both.addEventListener("click", () => go("both")); only.addEventListener("click", () => go("researcher"));
      const row = el("div", "fd-decide-row"); row.append(m, only, both);
      p.append(el("small", "fd-rv-hint", "Your decision goes back to the analyst who asked; they then generate the report with the views you chose."), ta, row);
    } else p.append(el("p", "fd-rv-done wait", "Waiting for management's decision."));
    return p;
  }
  function card(f) {
    const c = el("article", `fd-card s-${f.status}`); c.id = `f${f.id}`;
    const h = el("header", "fd-h");
    const t = el("div", "fd-t");
    // a sub-finding is named by its organisation: the rest (title, name, who sent it, the text) is the case's, said once
    t.append(el("span", "fd-no", f.kind === "case" ? `Case ${f.number}` : f.number), el("h2", null, f.parent ? f.network : f.title));
    // the top of a case: the researcher's finding, with the analysts' requests on it inside
    if ((f.requests || []).length) { const k = el("span", "fd-org case", "Case: the researcher's finding"); k.title = "The analysts' requests to management on this combination are inside it, and their organisations inside each request"; t.append(k); }
    if (f.network && !f.parent) t.append(el("span", "fd-org", f.network));
    else if (f.review && !f.parent) t.append(el("span", "fd-org all", "Overview: every organisation"));
    // the state names who holds it: "With management · <the manager>", not only the role
    const holder = f.open && f.assignee && f.kind !== "case" ? f.assignee : "";     // a case: each sub-finding names its own
    const pill = el("span", `fd-pill s-${f.status}`, holder ? `${f.status_label} · ${holder}` : f.status_label);
    if (holder) pill.title = `${f.status_label}: ${holder} holds it now`;
    h.append(t, pill);
    const meta = el("div", "fd-meta");
    if (!f.parent) {
      meta.append(el(f.section === "services" ? "b" : "code", "fd-name", f.display_name || f.name),
        // a pattern's finding names the pattern's kind (lgsearch, the lead's 11), not "infection / category";
        // finding-pattern.js sets it too for a finding made from a pattern's analyst code
        el("span", "fd-kind", f.pattern_kind ? f.pattern_kind : f.section === "issues" ? "issue" : f.section === "services" ? "services report" : "infection / category"),
        el("span", null, `${f.role}: ${f.by} · ${f.created}`));
    }
    meta.append(el("span", null, `updated ${f.updated}`));
    // the channel: who holds it now, and everyone in it (only they see this finding)
    if (f.assignee && !f.open) meta.append(el("span", "fd-with", `Last with ${f.assignee}`));    // open: the state says who
    if (f.channel?.length && !f.parent) { const ch = el("span", "fd-channel", `Channel: ${f.channel.join(", ")}`); ch.title = "Only these people see this finding and its trail"; meta.append(ch); }
    c.append(h, meta);
    if (f.kind !== "case") c.append(watchLine(f));
    if (!f.parent) c.append(el("p", "fd-text", f.text));       // a sub-finding carries its case's text: said once, on the case
    // decoded beacons handed over: at this viewer's level (records for analysts, counts for the rest; beacon-handover.js)
    if (f.beacon && window.LGBeaconHandover) c.append(window.LGBeaconHandover.block(f));
    if (f.origin === "analyst" && !f.parent) meta.prepend(el("span", "fd-origin", "From an analyst"));
    if (f.kind === "case") {
      c.classList.add("fd-case");
      c.append(subsBlock(f));
    } else if (f.review) {
      // a review: one global look, not a list of codes (the patterns are summed up in the panel below)
      const rv = f.review, g = el("div", "fd-global");
      const nc = (rv.codes || []).length;
      // a pattern code's review (lgsearch): its kind, not "combination" (the lead: "Yes: the pattern kind instead of
      // "combination" on the finding and review pages.")
      const word = kindWord(f);
      g.append(el("span", null, f.parent ? (nc ? `${nc} across-report pattern${nc === 1 ? "" : "s"} on this organisation's devices.` : `The ${word} on this organisation's devices.`)
        : nc ? `The researcher's ${word} ${rv.source} and ${nc} across-report pattern${nc === 1 ? "" : "s"} the analyst ticked.` : `The researcher's ${word} ${rv.source}, as it is.`));
      g.append(el("b", `fd-rv-state ${rv.decision || "wait"}`, rv.decision ? (rv.decision === "both" ? "Decided: the analyst's views added" : rv.decision === "analyst" ? "Decided: the analyst's view (drilled down)" : rv.decision === "rejected" ? "Rejected and closed"
        : (rv.codes || []).length ? "Decided: the researcher's view only" : "Approved for the advisory") : "Waiting for management's decision"));
      if (rv.decision && data.can_advise && f.open) {
        // the advisor writes the advisory and generates the report on a page of its own
        const p = el("a", "lg-btn sm primary", "Write the advisory"); p.href = `/advisory/${f.id}`;
        p.title = "The advisory (title, affected items, impact, recommended actions) over the full report from exactly what was sent"; g.append(p);
      }
      if (data.can_decide) { const a = el("a", "lg-btn sm primary", "Open the review"); a.href = `/review/${f.id}`;    // management only
        a.title = "The final look: what the researcher is saying, and the researcher's and the analyst's views as the Executive portal shows them"; g.append(a); }
      c.append(g);
      if ((f.advisories || []).length) c.append(advBox(f));
    } else if (f.codes.length) c.append(el("h3", null, f.origin === "analyst" ? "The analyst's code" : "Combinations"), codesBox(f.codes, acodeOf(f), f));
    // the reply box: text and codes (researchers answer an analyst's code with combination codes, and the other way round)
    // "Reply to the analyst" only for the researchers an analyst's code is for; everyone else just replies
    const rp = el("details", "fd-replybox"); rp.append(el("summary", null, f.origin === "analyst" && data.can_research ? "Reply to the analyst" : "Reply"));
    const rta = el("textarea", "fd-in"); rta.rows = 3; rta.maxLength = 1000; rta.placeholder = "Your reply";
    const rcodes = el("input", "fd-in"); rcodes.placeholder = "Codes to send with it (LG-C-…, LG-X-…, LG-A-…), separated by commas"; rcodes.spellcheck = false;
    const kept = [keep(f, "reply", rta), keep(f, "codes", rcodes)];
    if (kept.some(Boolean)) rp.open = true;      // a reply being written stays open
    const rgo = el("button", "lg-btn sm primary", "Send the reply"); rgo.type = "button"; const rmsg = el("span", "fd-msg");
    // intellink: the analyst-code page takes only LG-A; a review finding's first code is its combination, so the link
    // goes to the finding's first LG-A (its drill code) and is not drawn when the finding has none
    const ia = acodeOf(f);
    if (f.origin === "analyst" && data.can_research && ia) {
      const a = el("a", "lg-btn sm", "Open the selection's intel to pick codes"); a.href = `/intel/${encodeURIComponent(ia)}`; rp.append(a);
    }
    rp.append(rta, rcodes, rgo, rmsg);
    rgo.addEventListener("click", async () => {
      const codes = rcodes.value.split(/[\s,]+/).map((x) => x.trim().toUpperCase()).filter(Boolean);
      rgo.disabled = true;
      try {
        const r = await fetch(`/api/findings/${encodeURIComponent(f.id)}/reply`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
          body: JSON.stringify({ text: rta.value.trim(), codes }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) { rmsg.textContent = d.error || `Not sent (HTTP ${r.status})`; rmsg.className = "fd-msg bad"; return; }
        done(f); Object.assign(f, d.finding); const n = card(f); c.replaceWith(n); n.classList.add("flash"); n.querySelector(".fd-more").open = true;
      } catch { rmsg.textContent = "The connection was interrupted. Try again."; rmsg.className = "fd-msg bad"; }
      finally { rgo.disabled = false; }
    });
    // the history: who moved it, when, with what comment
    const tl = el("ol", "fd-hist");
    for (const x of f.history) {
      const li = el("li", `s-${x.status}${x.kind === "reply" ? " reply" : ""}`);
      if (x.kind === "decision") li.classList.add("decision", x.decision);
      li.append(el("b", null, x.kind === "reply" ? "Reply" : x.kind === "decision" ? (x.decision === "accepted" ? "Accepted by management · directive" : "Rejected by management")
        : x.kind === "continued" ? "Continued in another finding" : x.kind === "continued_closed" ? "Closed: continued finding's advisory sent" : x.status_label),
        el("span", null, `${x.role}: ${x.by} · ${x.at}${x.to ? ` → ${x.to}` : ""}`));
      if (x.comment) li.append(el("p", null, x.comment));
      if (x.codes?.length) li.append(codesBox(x.codes, acodeOf(f), f));
      tl.append(li);
    }
    const det = el("details", "fd-more"); det.append(el("summary", null, `History (${f.history.length})${f.replies ? ` · ${pl(f.replies, "reply", "replies")}` : ""}`), tl);
    if (f.replies) det.open = true;
    c.append(det);
    if (!f.parent && f.open) c.append(rp);          // replies go on the case, not on each sub-finding; a closed one takes none
    if (f.kind === "case") c.append(c.querySelector(".fd-subs"));     // the case's trail first, its organisations below it
    // management decides first: approve with a comment (the directive) → "Approved"; reject with the reason → closed.
    // Who it goes to next is asked when it is moved on.
    // a review: the views and the decision are on the review page (/review/<id>); the card says where it stands
    // only while it is with management and not decided yet: once it is with an analyst, a researcher or an advisor, the
    // decision was made (or it was never management's to make), so there is nothing to decide
    const deciding = data.can_decide && f.open && !f.review && f.kind !== "case" && (f.status === "management" || f.status === "new")
      && !(f.history || []).some((h) => h.kind === "decision");
    if (deciding) {
      const dec = el("div", "fd-decide");
      dec.append(el("b", null, "Decide"),
        el("small", null, "Approve with your comment (the directive) and it goes straight to the analyst you name; or reject with the reason (it is closed)."));
      const dta = el("textarea", "fd-in"); dta.rows = 2; dta.maxLength = 1000;
      dta.placeholder = "Comment: the directive (e.g. generate the advisory for the three operators), or the reason for rejecting";
      keep(f, "decide", dta);
      const acc = el("button", "lg-btn sm primary", "Approve with this comment"); acc.type = "button";
      const rej = el("button", "lg-btn sm fd-reject", "Reject and close"); rej.type = "button";
      const dmsg = el("span", "fd-msg");
      const toBox = el("div", "fd-to"); toBox.hidden = true;
      const send = async (decision, to, ok) => {      // ok: the picker's button, held while it sends (review 2026-11-13)
        acc.disabled = rej.disabled = true;
        try {
          const r = await fetch(`/api/findings/${encodeURIComponent(f.id)}/decision`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
            body: JSON.stringify({ decision, text: dta.value.trim(), to: to || "" }) });
          const d = await r.json().catch(() => ({}));
          if (!r.ok) { dmsg.textContent = d.error || `Not saved (HTTP ${r.status})`; dmsg.className = "fd-msg bad"; return; }
          done(f); Object.assign(f, d.finding); const n = card(f); c.replaceWith(n); n.classList.add("flash");
        } catch { dmsg.textContent = "The connection was interrupted. Try again."; dmsg.className = "fd-msg bad"; }
        finally { acc.disabled = rej.disabled = false; if (ok) ok.disabled = false; }
      };
      const need = (accept) => {
        if (dta.value.trim()) return true;
        dmsg.textContent = accept ? "Write your comment (the directive) first." : "Write the reason first."; dmsg.className = "fd-msg bad"; dta.focus(); return false;
      };
      // approving: Looking Glass asks which analyst it goes to, and it is sent to them straight away
      acc.addEventListener("click", () => {
        dmsg.textContent = "";
        if (!need(true)) return;
        const p = window.LGPeople.picker("analyst");
        const h = el("div", "fd-ask"); h.append(el("b", null, "Looking Glass asks:"), document.createTextNode(` to whom does it go? (${window.LGPeople.label("analyst")})`));
        const ok = el("button", "lg-btn sm primary", "Approve and send"); ok.type = "button";
        const cancel = el("button", "lg-btn sm ghost", "Cancel"); cancel.type = "button";
        ok.addEventListener("click", () => {
          if (!p.check()) { dmsg.textContent = `Choose ${window.LGPeople.label("analyst")}.`; dmsg.className = "fd-msg bad"; return; }
          ok.disabled = true; send("accept", p.value(), ok);
        });
        cancel.addEventListener("click", () => { toBox.hidden = true; toBox.replaceChildren(); });
        const r2 = el("div", "fd-decide-row"); r2.append(cancel, ok);
        toBox.replaceChildren(h, p.el, r2); toBox.hidden = false; p.el.querySelector("select")?.focus();
      });
      rej.addEventListener("click", () => { dmsg.textContent = ""; if (need(false)) send("reject"); });
      const row = el("div", "fd-decide-row"); row.append(dmsg, rej, acc);
      dec.append(dta, row, toBox);
      c.append(dec);
    }
    // move it on
    const mv = el("div", "fd-move");
    const sel = el("select", "fd-sel lg-enhance"); sel.setAttribute("aria-label", "New status");
    for (const s of data.statuses) { const o = el("option", null, s.label); o.value = s.key; if (s.key === f.status) o.selected = true; sel.append(o); }
    const com = el("input", "fd-in"); com.maxLength = 1000; com.placeholder = "Comment (for example: look at the rising trend in the Northern region)"; com.setAttribute("aria-label", "Comment");
    keep(f, "move", com);
    const go = el("button", "lg-btn sm primary", "Move it on"); go.type = "button";
    const msg = el("span", "fd-msg");
    // a hand-over (to management, a researcher, an analyst) names the person it goes to (people-pick.js)
    const KIND = { management: "management", researcher: "researcher", analyst: "analyst", advisor: "advisor" };
    // "Move it on" to a person (management, a researcher, an analyst): Looking Glass asks to whom, then it is sent
    const toBox = el("div", "fd-to"); toBox.hidden = true; let toP = null;
    const send = async (to, ok) => {      // ok: the picker's button, held while it sends (review 2026-11-13)
      go.disabled = true;
      try {
        const r = await fetch(`/api/findings/${encodeURIComponent(f.id)}/status`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
          body: JSON.stringify({ status: sel.value, comment: com.value.trim(), to: to || "" }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) { msg.textContent = d.error || `Not saved (HTTP ${r.status})`; msg.className = "fd-msg bad"; return; }
        done(f); Object.assign(f, d.finding); const n = card(f); c.replaceWith(n); n.classList.add("flash");
      } catch { msg.textContent = "The connection was interrupted. Try again."; msg.className = "fd-msg bad"; }
      finally { go.disabled = false; if (ok) ok.disabled = false; }
    };
    const ask = () => {
      const k = KIND[sel.value];
      toBox.replaceChildren(); toP = window.LGPeople.picker(k);
      const h = el("div", "fd-ask"); h.append(el("b", null, "Looking Glass asks:"), document.createTextNode(` to whom does it go? (${window.LGPeople.label(k)})`));
      const ok = el("button", "lg-btn sm primary", "Send it"); ok.type = "button";
      const cancel = el("button", "lg-btn sm ghost", "Cancel"); cancel.type = "button";
      ok.addEventListener("click", () => { if (!toP.check()) { msg.textContent = `Choose ${window.LGPeople.label(k)}.`; msg.className = "fd-msg bad"; return; } ok.disabled = true; send(toP.value(), ok); });
      cancel.addEventListener("click", () => { toBox.hidden = true; toP = null; });
      const row = el("div", "fd-decide-row"); row.append(cancel, ok);
      toBox.append(h, toP.el, row); toBox.hidden = false; toP.el.querySelector("select")?.focus();
    };
    sel.addEventListener("change", () => { toBox.hidden = true; toP = null; });
    go.addEventListener("click", () => {
      msg.textContent = "";
      if (KIND[sel.value] && window.LGPeople) ask();       // a hand-over: ask first
      else send("");
    });
    mv.append(sel, com, go, msg);
    // no free "Move it on": the flow moves a finding by its own steps (sent to a manager, management's decision to the
    // analyst named, the analyst's request, management's decision to the advisor, the advisory sent). Only a finding
    // approved before that rule, which still waits for its analyst, keeps the bar
    if (!deciding && f.status === "approved" && data.can_decide) c.append(mv, toBox);
    // the analysts' requests last: the researcher's finding's own trail, reply and decision stay together above them
    if ((f.requests || []).length) c.append(requestsBlock(f));
    return c;
  }
  for (const b of document.querySelectorAll(".fd-tabs button")) b.addEventListener("click", () => {
    state = b.dataset.state; for (const x of document.querySelectorAll(".fd-tabs button")) x.setAttribute("aria-selected", String(x === b)); load();
  });
  $("fdQ").addEventListener("input", draw);
  // someone else moves a finding on (sends it to this person, decides, replies): the list keeps up on its own
  // (findings-live.js). Never under someone's hands: while they type a comment or choose a person, a notice waits.
  const typed = new Set();
  $("fdList").addEventListener("input", (e) => {
    if (e.target.matches("textarea, input")) typed.add(e.target);
    if (e.target.dataset?.draft) drafts.set(e.target.dataset.draft, e.target.value);
  });
  const busy = () => {
    const a = document.activeElement;
    if (a && $("fdList").contains(a) && a.matches("textarea, input, select")) return true;
    for (const t of typed) { if (!document.body.contains(t)) typed.delete(t); else if (t.value.trim()) return true; }
    return [...document.querySelectorAll("#fdList .fd-to")].some((t) => !t.hidden);
  };
  window.LGFindingsLive?.watch({ refresh: () => load(true), busy });
  load();
})();
