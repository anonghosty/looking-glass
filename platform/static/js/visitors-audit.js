/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Access locks → Visitors (visitors.py): who asked the front door for what, from Caddy's log, and what is
   remembered about them (visitor_memory.py). Read only: Unlock and the exceptions stand above it (admin-visitors.js).
   All of it is what strangers sent: set as text (textContent), never as markup and never as a link. An address is a button
   that shows its newest requests below the list. activity-locks.js calls LGVisitors.load(). */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");

  function kpi(label, value, note, tone) {
    const k = el("div", `au-kpi${tone ? " " + tone : ""}`); k.append(el("span", "au-kpi-k", label), el("b", null, value));
    if (note) k.append(el("small", "muted", note));
    return k;
  }

  /** body: what stays out of the web address, which ends in logs; it goes with the form's token */
  async function ask(url, body) {
    const token = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
    const how = body ? { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": token() }, body: JSON.stringify(body) } : {};
    const r = await fetch(url, { cache: "no-store", credentials: "same-origin", ...how });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `The visitors could not be read (HTTP ${r.status}).`);
    return j;
  }

  let newest = 0;                                   // the last address pressed: an answer to an earlier press is not shown
  async function open(ip) {
    const mine = ++newest;
    const box = $("visAsked"), body = $("visAskedTable").tBodies[0], said = $("visAskedSaid");
    box.hidden = false; body.replaceChildren(); $("visAskedTitle").textContent = `What ${ip} asked for`; said.textContent = "Reading…";
    if (ip.includes(":")) window.lgBreak($("visAskedTitle"), /(:)/);
    box.scrollIntoView({ block: "nearest" });
    try {
      const j = await ask("/api/audit/visitors/requests", { ip });
      if (mine !== newest) return;
      said.textContent = j.total > j.rows.length ? `The newest ${fmt(j.rows.length)} of ${fmt(j.total)}.` : `${fmt(j.total)} in all.`;
      for (const r of j.rows) {
        const tr = el("tr");
        tr.append(window.lgWhole(el("td", null, r.when)), el("td", null, r.method || "–"), window.lgBreak(el("td", null, r.path || "–"), /(\/)/), el("td", null, r.result));      // a path goes on after a "/"
        body.append(tr);
      }
    } catch (e) { if (mine === newest) said.textContent = window.LGLoader.errorText(e); }
  }

  function draw(j) {
    const top = $("visTop"), body = $("visTable").tBodies[0];
    top.replaceChildren(); body.replaceChildren(); $("visAsked").hidden = true;
    $("visList").hidden = j.state !== "ok";
    if (j.state !== "ok") { top.append(el("p", "muted", j.why)); return; }
    const k = el("div", "au-kpis");
    k.append(kpi("Addresses", fmt(j.addresses), `since ${j.from}`), kpi("Worth a look", fmt(j.with_signs), "", j.with_signs ? "warn" : ""),
      kpi("Requests", fmt(j.requests)), kpi("Connections without a request", fmt(j.unsaid)));
    top.append(k, el("p", "muted", `Read at ${j.read}; made again after a minute.${j.older ? " Older lines are in Caddy's files on the server." : ""}` +
      `${j.passed_over ? ` ${fmt(j.passed_over)} lines could not be read and were left out.` : ""}` +
      `${j.cut ? ` ${fmt(j.rows.length)} addresses are listed, those worth a look first; the figures count all.` : ""}`));
    for (const r of j.rows) {
      const tr = el("tr", r.signs.length ? "adm-alert" : ""), who = el("td", "mono"), b = el("button", "au-cut-go", r.ip), why = el("td");
      if (r.ip.includes(":")) window.lgBreak(b, /(:)/);      // IPv6: a line ends after a colon
      b.type = "button"; b.title = "Show what this address asked for"; b.addEventListener("click", () => open(r.ip)); who.append(b);
      if (r.signs.length) {
        const box = el("div", "adm-flag"), ul = el("ul");
        for (const s of r.signs) ul.append(el("li", null, s));
        box.append(ul); why.append(box);
      } else why.textContent = "–";
      tr.append(who, why, el("td", null, fmt(r.requests)), el("td", null, fmt(r.refused)), el("td", null, fmt(r.others)), el("td", null, fmt(r.missing)), el("td", null, fmt(r.unsaid)),
        el("td", null, r.signed_in ? "yes" : "no"), window.lgWhole(el("td", null, r.first)), window.lgWhole(el("td", null, r.last)));
      body.append(tr);
    }
  }

  const STATE = { good: "locked for good", time: "locked until", watch: "watched" };
  function address(text) { const td = el("td", "mono", text); if (text.includes(":")) window.lgBreak(td, /(:)/); return td; }
  async function memory() {
    const j = await ask("/api/audit/visitors/memory"), body = $("visMemTable").tBodies[0], exc = $("visExcTable").tBodies[0];
    body.replaceChildren(); exc.replaceChildren(); $("visMemory").hidden = false; $("visExc").hidden = !j.exceptions.length;
    $("visMemSaid").textContent = `${fmt(j.addresses)} remembered, ${fmt(j.locked)} on the list of locks.${j.addresses > j.rows.length ? ` ${fmt(j.rows.length)} are listed, locks first.` : ""}${j.full ? ` The list of locks is full (${fmt(j.full)}).` : ""}${j.early ? ` ${fmt(j.early.n)} locks ended early to make room, those quiet longest first, the last at ${j.early.at}.` : ""}`;
    for (const r of j.rows) {
      const tr = el("tr", r.state === "watch" ? "" : "adm-alert");
      tr.append(address(r.key), el("td", null, STATE[r.state] + (r.state === "time" ? ` ${r.until}` : "") + (r.spared ? `; not locked: ${r.spared}` : "")),
        el("td", null, r.why.join("; ") || "–"), window.lgWhole(el("td", null, r.last)));
      body.append(tr);
    }
    for (const x of j.exceptions) {
      const tr = el("tr");
      tr.append(address(x.net), el("td", null, x.note || "–"), window.lgWhole(el("td", null, x.at)));
      exc.append(tr);
    }
  }

  function unread(e) {      // the list above stays
    for (const id of ["visMemTable", "visExcTable"]) $(id).tBodies[0].replaceChildren();
    $("visMemory").hidden = false; $("visExc").hidden = true; $("visMemSaid").textContent = window.LGLoader.errorText(e);
  }

  async function load() {
    $("visList").hidden = $("visAsked").hidden = $("visMemory").hidden = true;
    $("visTop").replaceChildren(el("div", "st-loading", "Reading Caddy's log…"));
    try { const j = await ask("/api/audit/visitors"); draw(j); if (j.state === "ok") await memory().catch(unread); } catch (e) { $("visTop").replaceChildren(el("p", "muted", window.LGLoader.errorText(e))); }
  }

  window.LGVisitors = { load };
})();
