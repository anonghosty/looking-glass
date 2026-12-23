/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Settings -> Constituency, AS numbers only (asn_prefixes.py): per listed AS number the address ranges it announces,
   read only, and the ranges an administrator adds ("a range we use that isn't announced"). Numbers and status codes in
   report text are masked when they fall in any of these or in an address seen in your reports. Built as text, never
   as HTML. */
(() => {
  "use strict";
  const box = document.getElementById("asnRanges");
  if (!box) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  async function api(body) {
    const r = await fetch("/api/settings/asn-ranges", body === undefined ? { cache: "no-store" } : { method: "POST",
      credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }
  const list = el("div", "asn-ranges-list"), msg = el("p", "st-hint"), input = el("input"), add = el("button", "btn", "Add range");
  input.type = "text"; input.id = "asnRangeAdd"; input.placeholder = "192.0.2.0/24 or 2001:db8::/48"; input.autocomplete = "off";
  const label = el("label", null, "Add a range we use that isn't announced"); label.htmlFor = "asnRangeAdd";
  add.type = "button";
  const say = (t, bad) => { msg.textContent = t || ""; msg.classList.toggle("bad", !!bad); };

  function draw(d) {
    list.replaceChildren();
    if (d.mode !== "asn") { box.hidden = true; return; }
    box.hidden = false;
    const t = d.table || {};
    list.append(el("p", "st-hint", t.used ? `Ranges your AS numbers announce (table of ${t.generated}), read only:`
      : "The ranges your AS numbers announce are not available now, so every number that converts to an address is masked."));
    for (const a of d.asns || []) {
      const row = el("div", "asn-ranges-row");
      row.append(el("strong", null, `AS${a.asn}: `));
      row.append(el("span", null, a.derived ? (a.derived.length ? a.derived.join(", ") : "none") : "not in the table"));
      list.append(row);
    }
    const mine = d.added || [];
    list.append(el("p", "st-hint", mine.length ? "Ranges you added:" : "No ranges added."));
    for (const r of mine) {
      const row = el("div", "asn-ranges-row"), rm = el("button", "btn", "Remove");
      rm.type = "button";
      rm.addEventListener("click", () => send({ remove: r.cidr }, `Removed ${r.cidr}.`));
      row.append(el("span", null, `${r.cidr} (added by ${r.by || "an administrator"}, ${r.at}; audit fingerprint ${r.fp})`),
        document.createTextNode(" "), rm);
      list.append(row);
    }
  }
  async function send(body, done) {
    say("");
    try { draw(await api(body)); say(done); return true; } catch (e) { say(window.LGLoader.errorText(e, true), true); return false; }
  }
  add.addEventListener("click", () => { const v = input.value.trim(); if (v) void send({ add: v }, `Added ${v}.`).then((added) => { if (added) input.value = ""; }); });
  box.append(list, label, document.createTextNode(" "), input, document.createTextNode(" "), add, msg);
  api().then(draw).catch((e) => say(window.LGLoader.errorText(e), true));
})();
