/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Audit portal → Sign-up conflicts (signup_conflicts_audit.py): sign-ups that made no account because
   the name or e-mail address already had one, from the audit log, the last SIGNUP_CONFLICT_KEEP_DAYS days (90 by
   default), each with what was typed (kept as long). Read only. Text from the server is set as text (textContent), never as markup.
   audit.js calls LGSignupConflicts.load() when the tab opens. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const NS = "http://www.w3.org/2000/svg";
  const sv = (t, a) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); return e; };

  function kpi(label, value, note, tone) {
    const k = el("div", `au-kpi${tone ? " " + tone : ""}`); k.append(el("span", "au-kpi-k", label), el("b", null, value));
    if (note) k.append(el("small", "muted", note));
    return k;
  }

  function chart(days) {
    // one bar per day; every figure is also in the list below
    const W = 760, H = 120, P = 28, n = days.length || 1, step = (W - P - 8) / n, bw = Math.max(2, step - 1);
    const max = Math.max(1, ...days.map((d) => d.n));
    const svg = sv("svg", { viewBox: `0 0 ${W} ${H + 22}`, class: "sn-chart", role: "img",
      "aria-label": `Sign-up conflicts per day, ${days[0]?.day || ""} to ${days[days.length - 1]?.day || ""}` });
    for (const f of [0, 1]) {
      const y = H - f * (H - 10);
      svg.append(sv("line", { x1: P, x2: W, y1: y, y2: y, stroke: "currentColor", "stroke-opacity": f ? 0.12 : 0.3 }));
      const t = sv("text", { x: P - 4, y: y + 4, "text-anchor": "end", "font-size": 10, fill: "currentColor", opacity: 0.6 });
      t.textContent = fmt(Math.round(max * f)); svg.append(t);
    }
    days.forEach((d, i) => {
      if (!d.n) return;
      const h = (d.n / max) * (H - 10);
      const r = sv("rect", { x: P + 4 + i * step, y: H - h, width: bw, height: h, fill: "#e8b04b" });
      const tip = sv("title", {}); tip.textContent = `${d.day}: ${d.n}`; r.append(tip); svg.append(r);
    });
    for (const i of [0, days.length - 1]) {
      if (!days[i]) continue;
      const t = sv("text", { x: P + 4 + i * step, y: H + 16, "font-size": 10, fill: "currentColor", opacity: 0.6,
        "text-anchor": i ? "end" : "start" });
      t.textContent = days[i].day; svg.append(t);
    }
    return svg;
  }

  function draw(box, j) {
    box.replaceChildren();
    if (j.log_unread) box.append(el("p", "st-banner err", j.log_unread));
    const k = el("div", "au-kpis");
    k.append(kpi("Sign-ups that made no account", fmt(j.total), `the last ${j.period_days} days`),
      kpi("Name already in use", fmt(j.by_reason.name)), kpi("E-mail address already in use", fmt(j.by_reason.email)),
      kpi("With a one-time sign-up link", fmt(j.with_link)),
      kpi("Most in one hour", fmt(j.burst.most_in_an_hour), j.burst.from ? `from ${j.burst.from}` : "", j.burst.flag ? "warn" : ""));
    box.append(k);
    // the state of the account each one matched (item 9): counts only; entries from before have none
    const bs = j.by_state || {};
    const ks = el("div", "au-kpis");
    ks.append(kpi("Matched an active account", fmt(bs.active)), kpi("Matched an account waiting for approval", fmt(bs.pending)),
      kpi("Matched a disabled account", fmt(bs.disabled)),
      kpi("Matched a deleted account", fmt(bs.deleted)), kpi("State not recorded", fmt(bs.not_recorded), "entries from before the state was kept"));
    box.append(ks);
    if (j.burst.flag) {
      box.append(el("p", "st-hint", `${fmt(j.burst.most_in_an_hour)} in one hour (from ${j.burst.from}): ${j.burst.threshold} or more ` +
        "in a short time can mean someone is testing which names or e-mail addresses have accounts."));
    }
    box.append(chart(j.days));
    // what was typed (AUDIT_TAB_AMENDMENT_1): typed by strangers, so every value is set as text (el() uses
    // textContent), never as markup and never in a link
    const keep = Number(j.keep_days || 90);
    box.append(el("p", "muted", `What was typed is kept for ${fmt(keep)} days (SIGNUP_CONFLICT_KEEP_DAYS) and then removed; ` +
      "backups made earlier still hold older entries until those backups are removed. Your view of this list is in the audit log " +
      "(how many rows, never what was typed)."));
    const unmatched = j.unmatched || [];
    if (!j.rows.length && !unmatched.length) { box.append(el("p", "muted", `No sign-up made no account in the last ${j.period_days} days.`)); return; }
    const typedCells = (tr, x) => {
      const ty = x.typed;
      if (!ty) { tr.append(el("td", "muted", "not kept"), el("td", "muted", "not kept"), el("td", "muted", "not kept")); return; }
      tr.append(el("td", null, ty.full_name || "(none typed)"), el("td", null, ty.email || "(none typed)"),
        el("td", null, ty.username || "(none typed)"));
    };
    if (j.rows.length) {
      const wrap = el("div", "table-wrap"), t = el("table", "hosts"), th = el("thead"), hr = el("tr");
      for (const h of ["When", "Why no account was made", "Account whose name was used", "Sign-up link",
        "Full name typed", "E-mail address typed", "Sign-in name typed"]) hr.append(el("th", null, h));
      th.append(hr); t.append(th);
      const tb = el("tbody");
      for (const r of j.rows) {
        const tr = el("tr");
        tr.append(window.lgWhole(el("td", null, r.when)), el("td", null, r.why), el("td", null, r.account || "(an e-mail address)"), el("td", null, r.link ? "yes" : "no"));
        typedCells(tr, r);
        tb.append(tr);
      }
      t.append(tb); wrap.append(t); box.append(wrap);
      box.append(el("p", "muted", "\"not kept\": older than the keeping time, beyond the newest 200 kept, or not tied to one kept entry for certain."));
      if (j.cut) box.append(el("p", "muted", "The newest 1,000 are listed; the figures above count all of them."));
    }
    if (unmatched.length) {
      box.append(el("h3", null, "No matching audit entry"));
      box.append(el("p", "muted", "Kept sign-ups that made no account that could not be tied to one audit entry for certain " +
        "(no entry with the same key; for entries from before the key, not exactly one within 5 seconds). " +
        "They are not in the figures above."));
      if (j.time_unknown) box.append(el("p", "muted", `${fmt(j.time_unknown)} kept ${j.time_unknown === 1 ? "entry has" : "entries have"} ` +
        "no usable time: listed as \"time unknown\" and kept (never removed as old)."));
      const wrap = el("div", "table-wrap"), t = el("table", "hosts"), th = el("thead"), hr = el("tr");
      for (const h of ["When", "Why no account was made", "Audit entry", "Full name typed", "E-mail address typed", "Sign-in name typed"]) hr.append(el("th", null, h));
      th.append(hr); t.append(th);
      const tb = el("tbody");
      for (const r of unmatched) {
        const tr = el("tr");
        tr.append(window.lgWhole(el("td", null, r.when)), el("td", null, r.why), el("td", null, "no matching audit entry"));
        typedCells(tr, r);
        tb.append(tr);
      }
      t.append(tb); wrap.append(t); box.append(wrap);
      if (j.unmatched_cut) box.append(el("p", "muted", "The newest 1,000 are listed."));
    }
  }

  async function load() {
    const box = $("scaBody");
    if (!box) return;
    box.replaceChildren(el("div", "st-loading", "Reading the audit log…"));
    try {
      const r = await fetch("/api/audit/signup-conflicts", { cache: "no-store", credentials: "same-origin" });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { box.replaceChildren(el("p", "muted", j.error || `The list could not be read (HTTP ${r.status}).`)); return; }
      draw(box, j);
    } catch {
      box.replaceChildren(el("p", "muted", "The list could not be read: the platform did not answer. Try again in a moment."));
    }
  }

  window.LGSignupConflicts = { load };
})();
