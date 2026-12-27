/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the pattern panel on a finding made from an organisational pattern (patterns_spec.md :143-147, :165;
   QUESTIONS.md 1, taken: "counts panel, no ticks"). Findings page. GET /api/findings/patterns says which findings this
   person sees were made from a pattern; under each such card a closed "Organisational pattern LG-O-…" panel, opened on
   demand from GET /api/findings/<id>/pattern: the researchers' counts (5 or more, else "fewer than 5"), the issues,
   the days and the networks by AS number. The same for every role of the finding; no tick, no host table, no address.
   Text as text, no inline style. */
(() => {
  "use strict";
  const list = document.getElementById("fdList");
  if (!list) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const count = (v) => (typeof v === "number" ? v.toLocaleString("en-US") : String(v == null ? "" : v));
  let map = {};
  const panels = {};      // one per finding, moved into the card drawn anew: what was opened stays open

  function panel(fid, code) {
    const d = el("details", "fp-pat"); d.dataset.fid = fid;
    // LG-O, LG-XO (across organisations) and LG-AB (an Abnormal issue count row) codes: the same panel (lgolink3d; the
    // lead: "Name it "Abnormal issue count" everywhere")
    const what = /^(?:LG-AB|A)-/.test(code) ? "Abnormal issue count: its counts"
      : code.startsWith("LG-XO-") ? "Cross-organisation pattern: its counts" : "Organisational pattern: its counts";
    const s = el("summary"); s.append(el("span", "fp-code mono", code), document.createTextNode(what));
    const body = el("div", "fp-body", "Opening…");
    d.append(s, body);
    let done = false;
    d.addEventListener("toggle", async () => {
      if (!d.open || done) return;
      done = true;
      try {
        const r = await fetch(`/api/findings/${encodeURIComponent(fid)}/pattern`, { cache: "no-store", credentials: "same-origin" });
        const j = await r.json().catch(() => ({}));
        body.replaceChildren();
        if (!r.ok) { body.append(el("p", "fp-muted", j.error || `Not opened (the server answered ${r.status}).`)); done = false; return; }
        if (!j.kept) { body.append(el("p", "fp-muted", j.note || "The pattern is no longer in the kept days.")); return; }
        body.append(el("p", null, `${window.LGShare.count(j.total, "host")} over the kept days ${j.total === 1 ? "carries" : "carry"} this set of issues`
          + (j.ticked ? ` (the analyst ticked ${j.ticked} of them for the code)` : "") + (j.lifted ? ". Every count is exact, every network named." : `. Counts under ${j.floor} read "fewer than ${j.floor}".`)));
        const section = (title, obj, fmtKey) => {
          const keys = Object.keys(obj || {});
          if (!keys.length) return;
          body.append(el("h4", null, title));
          const ul = el("ul", "fp-list");
          for (const k of keys) { const li = el("li"); li.append(el("span", null, fmtKey(k)), el("span", "fp-n", count(obj[k]))); ul.append(li); }
          body.append(ul);
        };
        section("Issues", j.items, (k) => k);
        section("Days", j.per_day, (k) => k);
        section("Networks", j.networks, (k) => `AS${k}`);
        if (j.other_networks) body.append(el("p", "fp-muted", `Other networks together: ${count(j.other_networks)}.`));
      } catch { body.replaceChildren(el("p", "fp-muted", "The connection was interrupted. Close and open the panel again.")); done = false; }
    });
    return d;
  }

  // the card's kind (lgsearch, the lead's 11): the pattern's kind, not "infection / category"
  const kindOf = (code) => (code.startsWith("A-") || code.startsWith("LG-AB-") ? "Abnormal issue count" : code.startsWith("LG-XO-") ? "Cross-organisation pattern" : "Organisational pattern");

  function attach() {
    for (const [fid, code] of Object.entries(map)) {
      const card = document.getElementById(`f${fid}`);
      if (!card) continue;
      const k = card.querySelector(".fd-kind");
      if (k && k.textContent !== kindOf(code)) k.textContent = kindOf(code);
      if (!card.querySelector(":scope > .fp-pat")) card.append(panels[fid] ||= panel(fid, code));
    }
  }

  fetch("/api/findings/patterns", { cache: "no-store", credentials: "same-origin" })
    .then((r) => (r.ok ? r.json() : null))
    .then((j) => {
      map = (j && j.patterns) || {};
      if (!Object.keys(map).length) return;
      attach();
      // the list is drawn again on a filter, a refresh or a live update (findings.js): the panels follow it
      new MutationObserver(attach).observe(list, { childList: true, subtree: true });      // a sub-finding's card too, deep in its case
    })
    .catch(() => {});
})();
