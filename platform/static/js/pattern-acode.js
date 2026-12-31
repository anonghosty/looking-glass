/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · "Make analyst code" from an organisational pattern's ticked hosts (patterns_spec.md :150; QUESTIONS.md
   9, taken). Unusual activity (analysts and administrators) only. org-patterns.js draws a pattern's host table and puts
   a slot beside its download (event lg:pattern-hosts with the pattern's code, the ticks and the network); this script
   puts the button there. The code is made by the EXISTING route, POST /api/analyst-codes (acodes.py): its own checks
   (analysts only, refused in demo mode, the CSRF token, a recent sign-in, the researcher it goes to, the audit line)
   stay as they are. The page sends the pattern's code, the ticks and the network, never an address: the server picks
   exactly the hosts the table shows. The finding then takes the normal path (review, report, advisory). Text as text,
   no inline style. */
(() => {
  "use strict";
  // the Unusual activity card, or the map's All events window (its pattern tiles open the patterns in its drill panel)
  // Unusual activity's card; the analysis windows of the map and Services (#insight); Abused or Compromised (D2)
  const card = document.getElementById("cardPat") || (document.getElementById("insight") || document.getElementById("itMain") ? document.body : null);
  // analysts only: a masked page has no host table, and no code is made from it
  if (!card || document.body.dataset.masked === "1") return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");

  const back = el("div", "pop-back ac-back"); back.hidden = true;
  const box = el("section", "pop pop-m pop-in ac-modal"); box.hidden = true; box.setAttribute("role", "dialog"); box.setAttribute("aria-modal", "true"); box.setAttribute("aria-labelledby", "pacTitle");
  const sel = el("p", "ac-sel");
  const AFTER = " It becomes a finding on the Findings page, as any analyst code: the researchers open it "
    + "without any address, management decides, and the advisory carries only these hosts.";
  const LEAD = "The code stands for exactly the hosts the table shows now: the pattern's hosts that carry every ticked issue, "
    + "in the network you picked, on its latest kept day." + AFTER;
  // the analysis window (pattern-table.js, lgolink3d): the section shown
  const LEAD_SECTION = "The code stands for exactly the hosts of the section the window shows now, on its latest kept day." + AFTER;
  const lead = el("p", "ac-lead", LEAD);
  const t = el("input", "ac-in"); t.maxLength = 140; t.placeholder = "Title, e.g. the same five issues on many hosts of one network"; t.setAttribute("aria-label", "Finding title");
  const n = el("textarea", "ac-in"); n.rows = 4; n.maxLength = 2000; n.placeholder = "What should the researchers look at?"; n.setAttribute("aria-label", "Note for the researchers");
  const msg = el("div", "ac-msg"), parts = el("div", "pop-body"); msg.setAttribute("role", "status");
  const row = el("div", "pop-foot"); const cancel = el("button", "pill-btn", "Cancel"); cancel.type = "button";
  const go = el("button", "pill-btn ac-go", "Make the code and the finding"); go.type = "button";
  row.append(cancel, go);
  const toR = window.LGPeople ? window.LGPeople.picker("researcher") : null;
  parts.append(sel, lead, ...(toR ? [toR.el] : []), t, n); box.append(parts, msg, row);
  document.body.append(back, box);
  let chosen = null, opener = null;
  const close = () => { box.hidden = true; back.hidden = true; opener?.focus(); };
  // the shared head (dialog-focus.js), when the window is first opened
  function open() {
    if (!box.querySelector(".m-head")) {
      const { head, x } = window.LGDialogs.head({ kind: "Analyst code", title: "Make an analyst code from this pattern", id: "pacTitle", icon: "code" });
      x.addEventListener("click", close); box.prepend(head);
    }
    box.hidden = false; back.hidden = false; setTimeout(() => t.focus(), 30);
  }
  cancel.addEventListener("click", close); back.addEventListener("click", close);
  box.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } });

  card.addEventListener("lg:pattern-hosts", (ev) => {
    const d = ev.detail || {};
    if (!d.slot || !(d.code || d.pair)) return;
    const b = el("button", "lg-btn sm ghost", "Make analyst code"); b.type = "button";
    b.title = "Pass these hosts to the researchers as an analyst code (LG-A-…) and a finding: they see it without any address";
    if (!d.total) { b.disabled = true; b.title = "No host carries every ticked issue"; }
    else if (d.max && d.total > d.max) { b.disabled = true; b.title = `More than ${fmt(d.max)} hosts: tick an issue or pick one network first`; }
    b.addEventListener("click", () => {
      // the analysis window (pattern-table.js, lgolink3d): d.section() gives the section shown when the button is
      // clicked ({key, label, total}); the server selects exactly that section's hosts (hostpat_table.select)
      if (typeof d.section === "function") {
        const s = d.section();
        if (!s || !s.total) return;
        chosen = d.pair ? { pair: d.pair, asn: "", section: s.key } : { pattern: d.code, ticks: [], asn: d.asn || "", section: s.key };
        opener = b;
        sel.textContent = `Selection: ${d.pair ? "a pair from Looking Glass asks" : `pattern ${d.code}`} · ${s.label} · ${fmt(s.total)} host${s.total === 1 ? "" : "s"} on ${d.day}`
          + (d.asn ? ` · network AS${d.asn}` : "");
        lead.textContent = LEAD_SECTION;
        t.value = ""; n.value = ""; msg.replaceChildren(); msg.className = "ac-msg"; go.disabled = false; go.hidden = false;
        toR?.reset(); open();
        return;
      }
      // the selection is fixed when the window opens: the code, the ticks and the network, as the table was drawn
      chosen = d.pair ? { pair: d.pair, asn: d.asn || "" } : { pattern: d.code, ticks: [...(d.ticks || [])], asn: d.asn || "" };
      opener = b; lead.textContent = LEAD;
      sel.textContent = (d.pair ? `Selection: a pair from Looking Glass asks · ${fmt(d.total)} host${d.total === 1 ? "" : "s"} on ${d.day}`
        : `Selection: pattern ${d.code} · ${fmt(d.total)} host${d.total === 1 ? "" : "s"} on ${d.day}`
          + (chosen.ticks.length ? ` · ${chosen.ticks.length} issue${chosen.ticks.length === 1 ? "" : "s"} ticked` : " · nothing ticked (the whole pattern)"))
        + (chosen.asn ? ` · network AS${chosen.asn}` : "");
      t.value = ""; n.value = ""; msg.replaceChildren(); msg.className = "ac-msg"; go.disabled = false; go.hidden = false;
      toR?.reset(); open();
    });
    d.slot.replaceChildren(b);
  });
  // the Abnormal issue counts tab (pairroute part 2): the ticked rows by their place in the list, never an address
  card.addEventListener("lg:abnormal-rows", (ev) => {
    const d = ev.detail || {};
    if (!d.slot || typeof d.chosen !== "function") return;
    const b = el("button", "lg-btn sm ghost", "Make analyst code"); b.type = "button";
    const sync = () => {
      const n = d.chosen().length;
      b.disabled = !n || (d.max && n > d.max);
      b.title = !n ? "Tick one or more rows first" : d.max && n > d.max ? `More than ${fmt(d.max)} addresses: tick fewer rows`
        : "Pass these addresses to the researchers as an analyst code (LG-A-…) and a finding: they see it without any address";
    };
    sync(); d.slot.closest(".op-card")?.addEventListener("change", sync);
    b.addEventListener("click", () => {
      const rows = d.chosen();
      if (!rows.length) return;
      chosen = { abnormal: rows.length === d.total ? "all" : rows, digest: d.digest };
      opener = b;
      sel.textContent = `Selection: ${rows.length === d.total ? "the whole tab" : window.LGShare.count(rows.length, "row")} of Abnormal issue counts`;
      t.value = ""; n.value = ""; msg.replaceChildren(); msg.className = "ac-msg"; go.disabled = false; go.hidden = false;
      toR?.reset(); open();
    });
    d.slot.replaceChildren(b);
  });

  go.addEventListener("click", async () => {
    const a = chosen; if (!a) return;
    if (toR && !toR.check()) { msg.textContent = "Choose the researcher it goes to."; msg.className = "ac-msg bad"; return; }
    if (!t.value.trim()) { msg.textContent = "Give the finding a short title."; msg.className = "ac-msg bad"; return; }
    go.disabled = true; msg.textContent = "Making the code…"; msg.className = "ac-msg";
    try {
      const said = { title: t.value.trim(), text: n.value.trim(), to: toR ? toR.value() : "" };
      const body = a.pair ? { pair: a.pair, asn: a.asn, ...said }
        : a.abnormal ? { abnormal: a.abnormal, digest: a.digest, ...said }
          : { pattern: a.pattern, ticks: a.ticks, asn: a.asn, ...said };
      if (a.section) body.section = a.section;      // the analysis window's section (lgolink3d)
      const r = await fetch("/api/analyst-codes", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify(body) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { msg.textContent = j.error || `Refused (the server answered ${r.status}).`; msg.className = "ac-msg bad"; go.disabled = false; return; }
      msg.className = "ac-msg ok"; msg.replaceChildren();
      const code = el("code", "ac-code", j.code);
      const copy = el("button", "pill-btn", "Copy the code"); copy.type = "button";
      // recorded before it is copied, under the person's name (lg-copy.js); not recorded = not copied
      copy.addEventListener("click", async () => {
        const c = await window.LGCopy.copy({ text: j.code, kind: "code", what: "an analyst code" });
        copy.textContent = c.ok ? "Copied" : "Not copied"; if (!c.ok) window.LGCopy.tell(c.message);
      });
      const link = el("a", "pill-btn", `Open finding ${j.finding}`); link.href = `/findings#f${String(j.finding).slice(1)}`;
      msg.append(el("div", null, `Finding ${j.finding} sent to ${j.to || "the researcher"}: ${window.LGShare.count(j.records, "record")} on ${fmt(j.hosts)} host${j.hosts === 1 ? "" : "s"}.`), code,
        el("div", "ac-sub", `Researchers and management see it as: ${j.label}`), copy, link);
      go.hidden = true;
    } catch { msg.textContent = "The connection was interrupted. Try again."; msg.className = "ac-msg bad"; go.disabled = false; }
  });
})();
