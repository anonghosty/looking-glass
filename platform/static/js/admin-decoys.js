/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Access locks → Decoy names (decoy_names.py): the sign-in names that belong to nobody, adding
   one and removing one. Administrators only (checked on the server). Text from the server is set as text.
   window.LGDecoys.load(quiet): activity-locks.js calls it with the locks. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("decoys")) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const when = (t) => t ? new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") : "–";
  const say = (words) => { $("decoyNote").textContent = words; $("decoyNote").hidden = !words; };
  async function api(url, body) {
    const r = await fetch(url, body ? { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify(body) }
      : { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  async function change(what, name, button, done) {
    button.disabled = true;
    try {
      await api(`/api/admin/decoys/${encodeURIComponent(what)}`, { name });
      say(done); if (what === "add") $("newDecoy").value = "";
      button.disabled = false;                 // before load(), which switches Add off when the list is full
      await load(true);
    } catch (e) { button.disabled = false; say(window.LGLoader.errorText(e, true)); }
  }
  function row(x) {
    const tr = el("tr"), name = el("td", "mono", x.name), act = el("td"), b = el("button", "pill-btn", "Remove");
    b.type = "button"; b.setAttribute("aria-label", `Remove the decoy name ${x.name}`);
    b.addEventListener("click", async () => {
      if (await window.LGConfirmList.ask({ title: "Remove this decoy name?", yes: "Remove", danger: true, change: { name: x.name, from: "Decoy", to: "No decoy" },
        text: `A try at ${x.name} is then a wrong name like any other.\n\nIt is written to the audit log, without the name.` })) await change("remove", x.name, b, `Removed: ${x.name} is no decoy any more.`);
    });
    if (x.account) name.append(el("div", "muted", "An account has this name now, so it is no decoy."));
    act.append(b); tr.append(name, el("td", null, String(x.tries)), el("td", "mono", when(x.last)), act);
    return tr;
  }
  async function load(quiet) {
    let d;
    try { d = await api("/api/admin/decoys"); } catch (e) { if (!quiet) say(`Could not load the decoy names: ${window.LGLoader.errorText(e)}`); return; }
    const none = el("tr"), td = el("td", "muted", "No decoy names."); td.colSpan = 4; none.append(td);
    $("decoyTable").querySelector("tbody").replaceChildren(...(d.names.length ? d.names.map(row) : [none]));
    $("addDecoy").disabled = d.names.length >= d.most;
    if (d.damaged) say("The file with the decoy names is damaged, so no name counts as a decoy now. Add the names again, or put the file back from the backup.");
  }
  $("addDecoy").addEventListener("click", async () => {
    const name = $("newDecoy").value.trim();
    if (name && await window.LGConfirmList.ask({ title: "Add this decoy name?", yes: "Add decoy", change: { name, from: "No decoy", to: "Decoy" },
      text: "Nobody can sign in with it, and one try at it is enough to tell that somebody is guessing.\n\nIt is written to the audit log, without the name." })) await change("add", name, $("addDecoy"), `Added: ${name.toLowerCase()} is a decoy name now.`);
  });
  window.LGDecoys = { load };
})();
