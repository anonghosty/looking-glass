/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Admin → Sign-up conflicts (signup_conflicts_admin.py; the user 2026-11-29; its own tab since
   2026-12-08: "a tab of its own"): the sign-ups of the last 7 days that used a name or e-mail address already in use,
   newest first, and the tab's badge with their count (as Locked sign-ins has). Administrators only (checked on the
   server). Text from the server is set as text. The bell links to /admin#signup-conflicts, which opens this tab
   (admin.js). window.LGSignupConflicts.load(quiet): admin.js calls it when the tab is opened and every 30 seconds. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const box = $("signup-conflicts");
  if (!box) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const when = (t) => new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16);
  const tab = () => document.querySelector('.adm-tabs [data-tab="signup-conflicts"]');
  function badge(n) {
    const b = $("scBadge"); if (!b) return;
    b.hidden = !n; b.textContent = n ? String(n) : "";
  }
  async function load(quiet) {
    let d;
    try {
      const { r, j } = await window.LGLoader.ask("/api/admin/signup-conflicts", { cache: "no-store" });
      d = j;
      // not an administrator: neither the list nor its tab is theirs
      if (r.status === 403) { box.hidden = true; const t = tab(); if (t) t.hidden = true; badge(0); return; }
      if (!r.ok) throw new Error(d.error || `Looking Glass answered ${r.status}`);
    } catch (e) {                                                   // a restart, no answer: said in place of the loading line
      if (quiet) return;                                            // the 30-second refresh keeps what is shown
      box.querySelector(".fd-empty")?.remove();
      const msg = el("p", "fd-empty", window.LGLoader.errorText(e)); msg.setAttribute("role", "status");
      const ld = $("scLoading"); if (ld) ld.before(msg); else box.append(msg);
      return;
    } finally { $("scLoading")?.remove(); if (!quiet) window.LGLoader?.ready(); }
    box.querySelector(".fd-empty")?.remove();
    const rows = Array.isArray(d.rows) ? d.rows : [];
    badge(rows.length);
    const tb = $("scTable").querySelector("tbody"); tb.replaceChildren();
    if (!rows.length) {
      const tr = el("tr"), td = el("td", "muted", `None in the last ${d.days} days.`); td.colSpan = 6; tr.append(td); tb.append(tr);
    }
    for (const x of rows) {
      const tr = el("tr");
      // x.state: the matched account's state (Active, Waiting for approval, Disabled, Deleted; item 9), "Not recorded" for older entries
      tr.append(el("td", "mono", when(x.at)), el("td", null, x.full_name || "(not given)"), el("td", null, x.email || "(not given)"),
        el("td", "mono", x.username || "(not recorded)"), el("td", null, x.why), el("td", null, x.state || "Not recorded"));
      tb.append(tr);
    }
    $("scWrap").hidden = false;
  }
  window.LGSignupConflicts = { load };
  box.hidden = false;
  window.LGLoader.later(load(), (words) => box.append(el("p", "fd-empty", `Could not show the conflicts: ${words}`)));                                                           // the list and the badge, whichever tab is open
})();
