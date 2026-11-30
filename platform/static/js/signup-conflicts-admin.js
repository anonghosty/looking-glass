/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Admin → Users → Sign-ups that made no account (signup_conflicts_admin.py; the user 2026-11-29): the
   sign-ups of the last 7 days that used a name or e-mail address already in use, newest first. Administrators only
   (checked on the server). Text from the server is set as text. The bell links to /admin#signup-conflicts. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const box = $("signup-conflicts");
  if (!box) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const when = (t) => new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16);
  // the bell's link (Ponytail 2026-11-29): scrolled here once the Users table above is drawn (its loading line gone),
  // and kept in view while the invites above still arrive; stops at the person's own scrolling, at most 10 s
  function scrollWhenDrawn(root, drawn, limit = 10000) {
    const USER = ["wheel", "touchstart", "keydown", "mousedown"];
    let stop = false, settle = null, mo = null, cap = null;
    const end = () => { stop = true; mo?.disconnect(); clearTimeout(cap); clearTimeout(settle); for (const e of USER) window.removeEventListener(e, end, true); };
    const go = () => { if (Math.abs(box.getBoundingClientRect().top) <= 2) return false; box.scrollIntoView({ block: "start" }); return true; };
    const check = () => { if (stop || !drawn()) return; if (go() || !settle) { clearTimeout(settle); settle = setTimeout(end, 1500); } };
    for (const e of USER) window.addEventListener(e, end, { capture: true, passive: true });
    if (typeof MutationObserver === "function") { mo = new MutationObserver(check); mo.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"] }); }
    cap = setTimeout(() => { if (!stop) { go(); end(); } }, limit);
    check();
  }
  async function load() {
    let d;
    try {
      const { r, j } = await window.LGLoader.ask("/api/admin/signup-conflicts", { cache: "no-store" });
      d = j;
      if (r.status === 403) { box.hidden = true; return; }           // not an administrator: the section is not theirs
      if (!r.ok) throw new Error(d.error || `Looking Glass answered ${r.status}`);
    } catch (e) {                                                   // a restart, no answer: said in place of the loading line
      const msg = el("p", "fd-empty", window.LGLoader.errorText(e)); msg.setAttribute("role", "status");
      const ld = $("scLoading"); if (ld) ld.before(msg); else box.append(msg);
      return;
    } finally { $("scLoading")?.remove(); window.LGLoader?.ready(); }
    const rows = Array.isArray(d.rows) ? d.rows : [];
    const tb = $("scTable").querySelector("tbody"); tb.replaceChildren();
    if (!rows.length) {
      const tr = el("tr"), td = el("td", "muted", `None in the last ${d.days} days.`); td.colSpan = 5; tr.append(td); tb.append(tr);
    }
    for (const x of rows) {
      const tr = el("tr");
      tr.append(el("td", "mono", when(x.at)), el("td", null, x.full_name || "(not given)"), el("td", null, x.email || "(not given)"),
        el("td", "mono", x.username || "(not recorded)"), el("td", null, x.why));
      tb.append(tr);
    }
    $("scWrap").hidden = false;
    if (location.hash === "#signup-conflicts") scrollWhenDrawn($("pane-users") || box.parentElement || document.body, () => !$("adLoading"));
  }
  box.hidden = false;
  load();
})();
