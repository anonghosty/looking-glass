/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the review page (/review/<id>, combo_review.py): management's final look at an analyst's request.
   What the Researcher/TI is saying (their notes and finding on the combination), then the views, each the Executive portal
   itself (embedded, counts only): the researcher's view (the combination), the analyst's view (the across-report
   patterns they ticked), and both together when they lie on one platform; then the decision, which goes back to the
   analyst who asked. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const fid = document.body.dataset.fid, main = $("rvMain");

  function portal(codes, plat, day, alt) {
    // day: the view's own last reported day (2026-11-14: a drill-down seen only on 9 Nov opened on the latest day and
    // showed 0 everywhere)
    // alt: a drill-down's own code on each platform ("comms:LG-A-…,services:LG-A-…"): the portal's switch shows that
    // platform's code, not this one's (the user's screenshot 2026-12-11: the services LG-A on Infections read 0)
    const u = `/management?embed=1&plat=${encodeURIComponent(plat)}&code=${encodeURIComponent(codes.join(","))}` + (/^\d{4}-\d{2}-\d{2}$/.test(day || "") ? `&day=${encodeURIComponent(day)}` : "")
      + (alt ? `&alt=${encodeURIComponent(alt)}` : "");
    const f = el("iframe", "rv-frame"); f.src = u; f.title = "The Executive portal for this view"; f.setAttribute("scrolling", "no");
    // the portal at its full height, so the page scrolls as one (no scroll bar inside, nothing cut off)
    f.addEventListener("load", () => {
      const fit = () => {
        try {
          const h = Math.min(9000, f.contentDocument.documentElement.scrollHeight);        // capped: never runs away
          if (h > 200 && Math.abs(h - f.offsetHeight) > 4) f.style.height = `${h}px`;
        } catch { /* not readable: keep the set height */ }
      };
      fit();
      try { new ResizeObserver(fit).observe(f.contentDocument.body); } catch { /* */ }
      const t = setInterval(() => { if (!document.body.contains(f)) clearInterval(t); else fit(); }, 1500);
    });
    return f;
  }

  async function load() {
    let r;
    try { r = await fetch(`/api/review/${encodeURIComponent(fid)}`, { cache: "no-store" }); }
    catch (e) {                                // the connection dropped: say so, never a page that loads for ever (review 2026-11-13)
      $("rvLoading")?.remove(); window.LGLoader?.ready();
      main.append(el("p", "fd-empty", `Could not open it: ${window.LGLoader.errorText(e)}`)); return;
    }
    const d = await r.json().catch(() => ({}));
    $("rvLoading")?.remove();
    window.LGLoader?.ready();
    if (!r.ok) { main.append(el("p", "fd-empty", d.error || `Could not open the review (HTTP ${r.status})`)); return; }
    const f = d.finding, rv = f.review, A = rv.analyst || {};
    // sent with nothing ticked (no across-report pattern, infection or CVE/issue): the researcher's view only
    const plain = !rv.codes.length && !(A.infections || []).length && !(A.issues || []).length;
    // a pattern code's review (lgsearch): its kind in words, not "combination" (the lead: "Yes: the pattern kind instead
    // of "combination" on the finding and review pages.")
    const word = f.pattern_kind ? f.pattern_kind.charAt(0).toLowerCase() + f.pattern_kind.slice(1) : "combination";
    // the request
    const hero = el("section", "rv-hero");
    hero.append(el("div", "fd-eyebrow", `Review · finding ${f.number} · ${f.status_label}`), el("h1", null, f.title));
    const meta = el("div", "rv-meta");
    meta.append(el("span", null, f.created));            // the date and the channel only
    // the day its records were reported (finding_watch.py): every view below opens on it, not on today's report
    const repDay = f.reported?.last || "";
    if (repDay) meta.append(el("span", "rv-rep", `Reported ${new Date(`${repDay}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" })}`));
    if (f.network) meta.append(el("b", "rv-org", `Organisation: ${f.network}`));
    if (f.parent) { const a = el("a", null, `Sub-finding of case #${f.parent}`); a.href = `/findings#f${f.parent}`; meta.append(a); }
    if (f.channel?.length) meta.append(el("span", "fd-channel", `Channel: ${f.channel.join(", ")}`));
    // drilled down within an analyst's selection: only its devices were searched (combos.py within)
    if (rv.within) meta.append(el("b", "rv-org", `Within the analyst's selection ${rv.within}`));
    hero.append(meta);
    main.append(hero);
    // what each side is saying, side by side (the user, 2026-11-18): the researcher's notes and finding on the
    // combination, and the analyst's comments on this request. An administrator who did either job is named by the
    // role played ("Administrator acting as researcher"), so management knows whose view each one is.
    const said = el("div", "rv-said");
    const researcherSays = (d) => {
      const rs = el("section", "rv-card rv-researcher");
      rs.append(el("h2", null, "What the Researcher/TI is saying"), el("p", "rv-what", d.researcher.what || rv.source));
      if (d.researcher.finding) {
        const x = d.researcher.finding, q = el("blockquote", "rv-quote r");
        q.append(el("b", null, `Their finding ${x.number}: ${x.title}`), el("p", null, x.text || ""), el("small", null, `${x.role || "Researcher/TI"}: ${x.by}`));
        rs.append(q);
      }
      // the first 12 notes, never cut without a word (audit 2026-11-27, 11-7): "12 of N", with a button for the rest
      // when the server sent them (it sends 12 today: combo_review.py)
      const notes = d.researcher.notes || [];
      const notesTotal = Math.max(notes.length, Number(d.researcher.notes_total ?? d.researcher.totals?.notes) || 0);
      const quote = (x) => {
        const q = el("blockquote", "rv-quote r");
        q.append(el("b", null, `${x.role}: ${x.by}${x.date ? ` · ${x.date}` : ""}`), el("p", null, x.text));
        return q;
      };
      for (const x of notes.slice(0, 12)) rs.append(quote(x));
      if (notesTotal > Math.min(12, notes.length)) {
        const more = el("p", "rv-what rv-notes-more", `The first ${Math.min(12, notes.length)} of ${notesTotal} notes on this ${word}. `);
        if (notes.length > 12) {
          const b = el("button", "pill-btn", `Show all ${notes.length}`); b.type = "button";
          b.addEventListener("click", () => { more.before(...notes.slice(12).map(quote)); more.remove(); });
          more.append(b);
        }
        rs.append(more);
      }
      if (!d.researcher.finding && !notes.length) rs.append(el("p", "fd-empty", d.researcher.looking ? "The researchers' notes show here once it is worked out." : `No note from the researchers on this ${word} yet.`));
      return rs;
    };
    let rs = researcherSays(d);
    // what the combination stands for is still being worked out behind the page: this card is read again until it is in, and
    // the views are drawn anew only when a code turns out to lie on the other platform
    const again = async () => {
      const n = await fetch(`/api/review/${encodeURIComponent(fid)}`, { cache: "no-store" }).then((x) => (x.ok ? x.json() : null)).catch(() => null);
      if (n?.researcher.looking || n?.views_looking) { setTimeout(again, 4000); return; }
      const now = researcherSays(n || d); rs.replaceWith(now); rs = now;
      if (n && (n.plat_analyst !== d.plat_analyst || n.plat_researcher !== d.plat_researcher)) { const other = viewsOf(n); vs.replaceWith(other); vs = other; }
      if (!n) rs.append(el("p", "fd-empty", "It could not be read again. Open the page again."));      // signed out, refused, no answer
    };
    if (d.researcher.looking || d.views_looking) setTimeout(again, 4000);
    const as = el("section", "rv-card rv-analyst");
    as.append(el("h2", null, "What the analyst is saying"), el("p", "rv-what", rv.drill_code && !plain ? `The devices drilled down to (${rv.drill_code}), from ${rv.source}` : `The request on ${rv.source}`));
    if (f.text) {
      const q = el("blockquote", "rv-quote");
      q.append(el("b", null, "Final comments"), el("p", null, f.text), el("small", null, `${f.role || "Analyst"}: ${f.by} · ${f.created}`));
      as.append(q);
    }
    // the analyst's replies on this request (an administrator's only when it was analyst's work)
    for (const h of (f.history || []).filter((h) => h.kind === "reply" && h.acted === "analyst" && h.comment)) {
      const q = el("blockquote", "rv-quote");
      q.append(el("b", null, `${h.role}: ${h.by} · ${h.at}`), el("p", null, h.comment));
      as.append(q);
    }
    if (!as.querySelector(".rv-quote")) as.append(el("p", "fd-empty", "The analyst sent it without a comment."));
    said.append(rs, as);
    main.append(said);
    // the views: the Executive portal itself, filtered to each
    let tab = rv.drill_code ? "d" : "r", kept = "";      // the view that is open; the one it was left on (page-back.js)
    window.LGBack?.keep("view", () => tab, (v) => { kept = v; });
    const viewsOf = (d) => {
      const vs = el("section", "rv-card rv-views");
      vs.append(el("h2", null, "The views, as the Executive portal shows them"));
      const both = d.plat_researcher === d.plat_analyst;
      // the drill-down first (2026-11-14): exactly the devices the analyst selected, which is what the report and the
      // advisory cover; the whole combination is the context they came from
      const D = rv.drill || null;
      // the drill-down's own last day with records: its devices may not be in the latest day's reports
      const drillDay = ((D?.per_day || []).filter((p) => Number(p[1]) > 0).map((p) => p[0]).sort().pop()) || "";
      // a pattern's drill-down can lie on both platforms (combo_review.pattern_selection: one analyst code each): one tab
      // per platform, display only (the lead: "Yes: show both platforms' LG-A on the review page's Executive tab")
      const PLAT = { comms: "network communications", services: "services" };
      const byPlat = (D?.by_platform || []).filter((x) => x && /^LG-A-/.test(x.code || "") && PLAT[x.platform]);
      const alt = byPlat.map((x) => `${x.platform}:${x.code}`).join(",");   // each platform's own drill-down code
      const drillTabs = !rv.drill_code ? []
        : byPlat.length > 1 ? byPlat.map((x, i) => [i ? `d${i}` : "d", `The drill-down: ${PLAT[x.platform]}`,
          `${fmt(x.devices)} device${x.devices === 1 ? "" : "s"} of the ${fmt(D?.devices)} sent, on ${PLAT[x.platform]}${drillDay ? ` (last seen ${drillDay})` : ""}`,
          [x.code], x.platform, drillDay, alt])
        : [["d", plain && f.network ? "This organisation's devices" : "The drill-down", `${fmt(D?.devices)} device${D?.devices === 1 ? "" : "s"}${plain && f.network ? "" : " the analyst selected"}: what the report covers${drillDay ? ` (last seen ${drillDay})` : ""}`, [rv.drill_code], d.plat_researcher, drillDay, alt]];
      const everyone = f.network ? ", at every organisation" : "";
      const views = [
        ...drillTabs,
        // these open the portal on every device of a code; for one organisation's finding each says that it is context
        ["r", rv.drill_code || f.network ? `The whole ${word} (context)` : "The researcher's view", `the ${word} ${rv.source}${everyone}`, [rv.source], d.plat_researcher],
        ...(!rv.codes.length ? [] : [
          ["a", f.network ? "The patterns ticked (context)" : "The analyst's view", `${rv.codes.length} across-report pattern${rv.codes.length === 1 ? "" : "s"}${everyone || `: ${window.LGShare.count((A.patterns || []).reduce((s, x) => s + x.hosts, 0), "device")}`}`, rv.codes, d.plat_analyst],
          ...(both ? [["b", f.network ? "Both together (context)" : "Both together", `the combination and the patterns${everyone}`, [rv.source, ...rv.codes], d.plat_researcher]] : [])]),
      ];
      // nothing ticked is not "in no other report" (walkthrough 2026-12-11: said of LG-XO-45BE00C7, 4 of whose devices
      // are in two reports): it says what the analyst did
      if (plain) vs.append(el("p", "rv-what", `The analyst ticked nothing more (no across-report pattern, infection or CVE/issue): the ${word} is sent as it is, for the advisory.`));
      // the infections and CVEs/issues the analyst ticked for the report: in words and counts (no address)
      if ((A.infections || []).length || (A.issues || []).length) {
        const box = el("div", "rv-names"); box.append(el("b", null, "The analyst also ticked, for the report"));
        const ul = el("ul");
        for (const x of A.infections || []) ul.append(el("li", null, `Infection ${x.name}: ${fmt(x.hosts)} device${x.hosts === 1 ? "" : "s"} in the network communications reports${(x.reports || []).length ? ` (in ${x.reports.join(", ")})` : ""}`));
        for (const x of A.issues || []) ul.append(el("li", null, `${/^CVE-/i.test(x.name) ? "" : "Issue "}${x.name}: ${fmt(x.hosts)} device${x.hosts === 1 ? "" : "s"}${(x.reports || []).length ? ` (in ${x.reports.join(", ")})` : ""}`));
        box.append(ul); vs.append(box);
      }
      const tabs = el("div", "rv-tabs"); tabs.setAttribute("role", "tablist");
      const pane = el("div", "rv-pane");
      const frames = {};
      const show = (k) => {
        tab = k;
        for (const b of tabs.children) b.setAttribute("aria-selected", String(b.dataset.k === k));
        for (const [kk, fr] of Object.entries(frames)) fr.hidden = kk !== k;
        if (!frames[k]) { const v = views.find((x) => x[0] === k); frames[k] = portal(v[3], v[4], v[5] || repDay, v[6] || ""); pane.append(frames[k]); }
      };
      for (const [k, l, sub] of views) {
        const b = el("button", `rv-tab ${k}`); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.k = k;
        b.append(el("b", null, l), el("small", null, sub)); b.addEventListener("click", () => show(k)); tabs.append(b);
      }
      vs.append(tabs);
      // the analyst's patterns, in words: how many hosts share each exact infrastructure, across which reports
      const pats = el("div", "rv-pats");
      for (const x of A.patterns || []) {
        const p = el("div", "rv-pat");
        p.append(el("b", null, `${fmt(x.hosts)} host${x.hosts === 1 ? " shares" : "s share"} this exact infrastructure`),
          el("span", null, x.parts.map((y) => y.title).join(" + ")), el("code", null, x.code));
        pats.append(p);
      }
      vs.append(pats, pane);
      const has = (k) => views.some((v) => v[0] === k);
      if (has(kept)) tab = kept;
      kept = "";
      show(has(tab) ? tab : views[0][0]);
      return vs;
    };
    let vs = viewsOf(d);
    main.append(vs);
    // the decision
    const dc = el("section", "rv-card rv-decide");
    dc.append(el("h2", null, "The decision"));
    if (rv.decision) {
      const said = { both: "Added the analyst's views", researcher: plain ? "Approved" : rv.drilled ? "The researcher's view, of the devices drilled down to" : "The researcher's view", analyst: "The analyst's view, of the devices drilled down to",
        rejected: "Rejected and closed" }[rv.decision] || rv.decision;
      dc.append(el("p", `fd-rv-done ${rv.decision}`, `${said} · ${rv.by}${rv.comment ? `: ${rv.comment}` : ""}`));
    } else if (d.can_decide && f.open) {
      const ta = el("textarea", "fd-in"); ta.rows = 3; ta.maxLength = 1000; ta.placeholder = "Your comment: the directive for the report, or the reason for rejecting";
      const toV = window.LGPeople ? window.LGPeople.picker("advisor") : null;      // the advisor who writes the advisory
      // two outcomes (user, 2026-11-14): the whole combination, or exactly what the analyst drilled down to (the devices
      // behind the ticked patterns, infections and CVEs/issues, with the combination kept as how they were found)
      const add = el("button", "lg-btn primary", "Use the analyst's view"); add.type = "button";
      add.title = "The devices the analyst drilled down to, with what the analyst ticked (patterns, infections, CVEs/issues) added to the report";
      const only = el("button", plain ? "lg-btn primary" : "lg-btn", plain ? "Approve and send to the advisor" : "Use the researcher's view"); only.type = "button";
      only.title = plain ? "" : "The devices the analyst drilled down to, with the combination's own analysis only (nothing added)";
      const rej = el("button", "lg-btn fd-reject", "Reject and close"); rej.type = "button";
      const aonly = add;                                 // one button now: kept as a name for the code below
      const m = el("span", "fd-msg");
      const go = async (choice) => {
        if (!ta.value.trim()) { m.textContent = choice === "reject" ? "Write the reason first." : "Write your comment (the directive) first."; m.className = "fd-msg bad"; ta.focus(); return; }
        if (choice !== "reject" && toV && !toV.check()) { m.textContent = "Choose the advisor who writes the advisory."; m.className = "fd-msg bad"; return; }
        add.disabled = only.disabled = aonly.disabled = rej.disabled = true;
        try {
          const rr = await fetch(`/api/findings/${encodeURIComponent(f.id)}/review-decision`, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
            body: JSON.stringify({ choice, text: ta.value.trim(), to: choice !== "reject" && toV ? toV.value() : "" }) });
          const x = await rr.json().catch(() => ({}));
          if (!rr.ok) { m.textContent = x.error || `Not saved (HTTP ${rr.status})`; m.className = "fd-msg bad"; return; }
          main.replaceChildren(el("p", "fd-empty", choice === "reject" ? "Rejected: the finding is closed." : "Saved: it goes to the advisor.")); setTimeout(() => location.reload(), 900);
        } catch { m.textContent = "The connection was interrupted. Try again."; m.className = "fd-msg bad"; }   // (review 2026-11-13)
        finally { add.disabled = only.disabled = aonly.disabled = rej.disabled = false; }
      };
      add.addEventListener("click", () => go("analyst")); only.addEventListener("click", () => go("researcher")); rej.addEventListener("click", () => go("reject"));
      const row = el("div", "fd-decide-row"); row.append(m, rej, only, ...(plain ? [] : [add]));
      dc.append(el("p", "fd-rv-hint", plain ? "Approve and it goes to the advisor you choose, who writes the advisory and generates the report; or reject it with the reason (it is closed)."
                                            : "It goes to the advisor you choose, who writes the advisory and generates the report for exactly the devices the analyst drilled down to: the researcher's view gives the combination's own analysis of them; the analyst's view adds what the analyst ticked. Or reject it with the reason (it is closed)."),
        ta, ...(toV ? [toV.el] : []), row);
    } else dc.append(el("p", "fd-rv-done wait", "Waiting for management's decision."));
    const back = el("a", `lg-btn ${rv.decision ? "primary" : "sm"}`, "Back to the Findings page"); back.href = `/findings#f${f.id}`; dc.append(back);
    main.append(dc);
  }
  // another manager decides, or the finding moves on, while this page is open: a notice offers the changes (a reload:
  // the embedded portal views are too heavy to redraw under someone's eyes; findings-live.js)
  window.LGFindingsLive?.watch({});
  window.LGLoader.later(load(), (words) => { window.LGLoader.ready(); main.append(el("p", "fd-empty", `Could not show it: ${words}`)); });
})();
