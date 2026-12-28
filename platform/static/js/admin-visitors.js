/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Admin → Locked sign-ins → Locked visitors (visitor_memory.py): who is on the list of locks and why, Unlock,
   and the exceptions that may scan. Administrators only (checked on the server). Text from the server is set as text.
   window.LGVisitorLocks.load(quiet, refresh): admin.js calls it with the locks; refresh is the 30-second one. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("visLocks")) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const say = (words) => { $("visLockNote").textContent = words; $("visLockNote").hidden = !words; };
  async function api(url, body) {
    const r = await fetch(url, body ? { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify(body) }
      : { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  async function change(what, body, button, done) {
    button.disabled = true;
    try {
      await api(`/api/admin/visitors/${encodeURIComponent(what)}`, body);
      say(done); if (body.add) $("newException").value = $("newExceptionNote").value = "";
      await load(true);
    } catch (e) { say(window.LGLoader.errorText(e, true)); }
    button.disabled = false;
  }
  function act(label, about, go) {
    const td = el("td"), b = el("button", "pill-btn", label);
    b.type = "button"; b.setAttribute("aria-label", `${label}: ${about}`); b.addEventListener("click", () => go(b));
    td.append(b); return td;
  }
  function address(text) { const td = el("td", "mono", text); if (text.includes(":")) window.lgBreak(td, /(:)/); return td; }
  function locked(r) {
    const tr = el("tr");
    tr.append(address(r.key), el("td", null, r.why.join("; ") || "–"), window.lgWhole(el("td", null, r.until || "for good")), window.lgWhole(el("td", null, r.last)),
      act("Unlock", r.key, (b) => change("unlock", { key: r.key }, b, `Unlocked: ${r.key}. What was seen before no longer counts.`)));
    return tr;
  }
  function exception(x) {
    const tr = el("tr");
    tr.append(address(x.net), el("td", null, x.note || "–"), window.lgWhole(el("td", null, x.at)),
      act("Remove", x.net, (b) => change("exceptions", { remove: x.net }, b, `Removed: ${x.net} is judged like any other again.`)));
    return tr;
  }
  function fill(table, rows, cols, none) {
    const tr = el("tr"), td = el("td", "muted", none); td.colSpan = cols; tr.append(td);
    table.querySelector("tbody").replaceChildren(...(rows.length ? rows : [tr]));
  }
  async function load(quiet, refresh) {
    const box = $("visLocks");
    // not redrawn under the administrator, as the tables beside it (admin.js inUse)
    if (refresh && (document.hidden || box.contains(document.activeElement) || box.matches(":hover") || box.querySelector("button:disabled"))) return;
    let d;
    try { d = await api("/api/audit/visitors/memory"); } catch (e) { if (!quiet) say(`Could not load the locked visitors: ${window.LGLoader.errorText(e)}`); return; }
    const locks = d.rows.filter((r) => r.state !== "watch");
    fill($("visLockTable"), locks.map(locked), 5, "No visitor is locked.");
    fill($("excTable"), d.exceptions.map(exception), 4, "No exceptions.");
    $("visLockCount").textContent = d.full ? `The list is full (${d.full}): nobody new is locked until some end or are unlocked.` : "";
  }
  $("addException").addEventListener("click", () => {
    const add = $("newException").value.trim();
    if (add) void change("exceptions", { add, note: $("newExceptionNote").value.trim() }, $("addException"), `Added: ${add} may scan.`);
  });
  window.LGVisitorLocks = { load };
})();
