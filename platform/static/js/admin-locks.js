/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Access locks → Locked sign-ins (lockouts.py): what is locked now, and lifting a lock; and the names an attack tried
   (tried_names.py). Administrators only (checked on the server, each change audited, a fresh sign-in). Text from the server is
   set as text. The parts are in templates/_locked_signins.html; #banner says what was done.
   window.LGLocks.load(quiet): activity-locks.js calls it. It gives false when the locks could not be read. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("locksTable")) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  // the page's own banner: one clock for both scripts, kept on the banner
  function banner(msg, bad) { const b = $("banner"); b.className = "st-banner" + (bad ? " err" : ""); b.textContent = msg; b.hidden = false; clearTimeout(b.clock); b.clock = setTimeout(() => { b.hidden = true; }, 6000); }
  async function api(url, body) {
    const r = await fetch(url, body ? { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify(body) }
      : { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  async function load(quiet) {
    let d; try { d = await api("/api/admin/lockouts"); } catch (e) { if (!quiet) banner(`Could not load the locks: ${window.LGLoader.errorText(e)}`, true); return false; }
    finally { if (!quiet) window.LGLoader?.ready(); }
    drawLocks(d.locked || [], d.limits || {});
    window.LGLoader.later(loadTried(quiet));      // the locks and what comes after them never wait for the names
    return true;
  }
  // the names an attack tried (tried_names.py), whole: the Audit portal shows them and changes nothing, a list is removed here
  async function loadTried(quiet) {
    if (!$("tried")) return;
    let rows; try { rows = (await api("/api/admin/tried-names")).lists; } catch (e) { if (!quiet) banner(`Could not load the tried names: ${window.LGLoader.errorText(e)}`, true); return; }
    $("tried").hidden = !rows.length;
    $("triedTable").querySelector("tbody").replaceChildren(...rows.map((t) => {
      const tr = el("tr"), td = el("td"), b = el("button", "pill-btn", "Remove"); b.type = "button";
      b.setAttribute("aria-label", `Remove the names tried from ${t.ip}`);
      b.addEventListener("click", async () => {
        if (!await window.LGConfirmList.ask({ title: "Remove these names?", danger: true, yes: "Remove",
          text: `The names tried from ${t.ip} are deleted for good. The tries themselves stay in the audit log, without the names.` })) return;
        b.disabled = true;
        try { await api("/api/admin/tried-names/remove", { id: t.id }); banner(`Removed: the names tried from ${t.ip}.`); await loadTried(true); }
        catch (e) { b.disabled = false; banner(window.LGLoader.errorText(e, true), true); }
      });
      td.append(b);
      tr.append(el("td", "mono", t.ip), el("td", "mono", new Date(t.last * 1000).toISOString().slice(0, 16).replace("T", " ")),
        el("td", null, t.names.join(", ") + (t.more ? ` and other names in ${t.more} more tries` : "")), td);
      return tr;
    }));
  }
  function drawLocks(rows, lim) {
    if (lim.account_fails) {
      $("locksRule").textContent = `An account is locked after ${lim.account_fails} wrong tries from one address, for ${lim.account_minutes} minutes; `
        + `an address after ${lim.address_fails} failures within ${lim.address_minutes} minutes, tries at a locked account included`
        + (lim.address_max_hours ? ` (locked again within 30 days: longer each time, up to ${lim.address_max_hours} hour${lim.address_max_hours === 1 ? "" : "s"}; 100 tries while locked: 24 hours at once, within that limit)` : "")
        + (lim.code_fails ? `; an account's authenticator codes after ${lim.code_fails} wrong codes from any address within ${lim.code_minutes} minutes (sign-in and reset page each)` : "")
        + ". Lift a lock only when you know who was trying.";
    }
    const tb = $("locksTable").querySelector("tbody"); tb.replaceChildren();
    if (!rows.length) { const tr = el("tr"); const td = el("td", "muted", "Nothing is locked."); td.colSpan = 6; tr.append(td); tb.append(tr); return; }
    // what each kind of lock holds (auth.Throttle.lockouts): "code" and "code-reset" count one account's wrong
    // authenticator codes from every address, on the sign-in page and on the reset page
    const KIND = { address: "The whole address", account: "One account from one address",
      code: "One account: wrong codes from any address", "code-reset": "One account: wrong codes from any address, on the reset page" };
    for (const r of rows) {
      const tr = el("tr");
      const codes = r.kind === "code" || r.kind === "code-reset";
      tr.append(el("td", null, KIND[r.kind] || r.kind),
        el("td", "mono", r.range || r.ip), el("td", null, r.name || "every account"), el("td", null, String(r.failures)),
        el("td", null, r.minutes_left < 120 ? `${r.minutes_left} min` : r.minutes_left < 2880 ? `${Math.ceil(r.minutes_left / 60)} hours` : `${Math.ceil(r.minutes_left / 1440)} days`));
      const td = el("td"); const b = el("button", "pill-btn", "Unlock"); b.type = "button";
      b.addEventListener("click", async () => {
        const what = r.kind === "address" ? `every sign-in from ${r.range || r.ip}` : codes ? `the codes of ${r.name} from every address` : `${r.name} from ${r.range || r.ip}`;
        if (!await window.LGConfirmList.ask({ title: "Unlock this sign-in?", text: `This lifts the lock on ${what}: a try is possible again at once.\n\nIt is written to the audit log.`, yes: "Unlock",
          change: { name: what, from: "Locked", to: "Unlocked" } })) return;
        b.disabled = true;
        try { const x = await api("/api/admin/lockouts/unlock", r.kind === "address" ? { ip: r.ip } : { ip: r.ip, name: r.key || r.name });   // an unknown name: its key
          banner(`Unlocked: ${what}.` + (x.address_locked ? " The whole address is locked too, so they still wait: unlock the address as well." : "")); drawLocks(x.locked || [], lim); }
        catch (e) { b.disabled = false; banner(window.LGLoader.errorText(e, true), true); window.LGLoader.later(load(true)); }
      });
      td.append(b); tr.append(td); tb.append(tr);
    }
  }
  window.LGLocks = { load };
})();
