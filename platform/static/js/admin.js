/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · admin: users (approve, role, disable, enable, reset authenticator, kick, delete), live sessions
   and roles & permissions (the audit log and the live sessions: /audit, audit.js). Every change is a JSON POST with the session's CSRF
   token; the server checks the permission again (auth.py). Data is inserted as text only. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const PERMS = new Set((document.body.dataset.perms || "").split(",").filter(Boolean));
  const fmtT = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) : "–");
  const ago = (s) => (s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago`);
  const shortUA = (ua) => {
    if (!ua) return "–";
    const b = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : ua.split(" ")[0];
    const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
    return os ? `${b} · ${os}` : b;
  };
  function banner(msg, bad) { const b = $("banner"); b.className = "st-banner" + (bad ? " err" : ""); b.textContent = msg; b.hidden = false; clearTimeout(banner.t); banner.t = setTimeout(() => { b.hidden = true; }, 6000); }
  async function getJSON(u) { const r = await fetch(u, { cache: "no-store" }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.statusText); return j; }
  async function post(u, body) {
    const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify(body || {}) });
    const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.statusText); return j;
  }

  // ---------------- tabs
  const tabs = [...document.querySelectorAll(".adm-tabs [data-tab]")];
  function show(tab) {
    for (const b of tabs) b.setAttribute("aria-selected", String(b.dataset.tab === tab));
    for (const p of document.querySelectorAll(".adm-pane")) p.hidden = p.id !== `pane-${tab}`;
    // each tab shows its loading animation while its data comes (the users pane has its own line on the first visit)
    // Sign-up conflicts: its own tab (the user, 2026-12-08), drawn by signup-conflicts-admin.js, which loads it at the start
    const fn = ({ users: loadUsers, roles: loadRoles, locks: loadLocks,
      "signup-conflicts": window.LGSignupConflicts ? () => window.LGSignupConflicts.load() : null })[tab];
    const label = { users: "Opening the accounts and their roles…", roles: "Opening the roles and their permissions…",
      locks: "Looking for locked sign-ins…", "signup-conflicts": "Opening the sign-ups that made no account…" }[tab];
    if (fn) { if ((tab === "users" && $("adLoading")) || !window.LGLoader?.pane) fn(); else window.LGLoader.pane($(`pane-${tab}`), label, fn); }
    try { history.replaceState(null, "", `#${tab}`); } catch { /* */ }
  }
  for (const b of tabs) b.addEventListener("click", () => show(b.dataset.tab));

  // ---------------- users
  let roleNames = [], ROLE_INFO = {}, ROLE_SHOWN = {};   // ROLE_SHOWN: a role's display name (Researcher/TI); the key is what is saved
  const shown = (r) => ROLE_SHOWN[r] || r;
  // the role picked for an account waiting for approval, kept across the 30-second refresh (external review,
  // 2026-11-12: the refresh put the box back to the stored role, so Approve could use a role nobody picked)
  const CHOSEN = {};
  // the account statuses as shown (item 9: "Disabled", the word on the Disable / Enable buttons), and the filter above the
  // table: All / Active / Pending approval / Disabled with counts, kept across the refresh
  const STATUS = { active: "Active", pending: "Pending approval", disabled: "Disabled" };
  let FILTER = "all";
  function drawFilter(users) {
    const box = $("usersFilter");
    if (!box) return;
    const n = (s) => users.filter((u) => s === "all" || u.status === s).length;
    box.replaceChildren();
    for (const [k, label] of [["all", "All"], ["active", STATUS.active], ["pending", STATUS.pending], ["disabled", STATUS.disabled]]) {
      const b = el("button", "pill-btn adm-filter-btn", `${label} (${n(k)})`); b.type = "button";
      b.setAttribute("aria-pressed", String(FILTER === k));
      b.addEventListener("click", () => { FILTER = k; drawFilter(users); applyFilter(); });
      box.append(b);
    }
    box.hidden = false;
  }
  function applyFilter() {
    const rows = [...$("usersTable").querySelectorAll("tbody tr[data-status]")];
    for (const tr of rows) tr.hidden = FILTER !== "all" && tr.dataset.status !== FILTER;
    let none = $("usersNone");
    const empty = rows.length && rows.every((tr) => tr.hidden);
    if (empty && !none) { none = el("tr"); none.id = "usersNone"; const td = el("td", "muted", "No account with this status."); td.colSpan = 8; none.append(td); $("usersTable").querySelector("tbody").append(none); }
    if (none) none.hidden = !empty;
  }
  // the accounts table stays out of sight under the loading line until the accounts are in (2026-11-15: its empty header
  // showed under the line)
  const usersWrap = $("usersTable")?.closest(".table-wrap") || $("usersTable");
  if ($("adLoading") && usersWrap) usersWrap.hidden = true;
  const showUsers = () => window.LGLoader.later(loadUsers(), (words) => banner(`Could not show the users: ${words}`, true));
  async function loadUsers() {
    let d; try { d = await getJSON("/api/admin/users"); } catch (e) { banner(`Could not load users: ${window.LGLoader.errorText(e)}`, true); return; }
    finally { $("adLoading")?.remove(); if (usersWrap) usersWrap.hidden = false; window.LGLoader?.ready(); }
    roleNames = d.roles; ROLE_INFO = d.info || {}; ROLE_SHOWN = d.names || {};
    $("noFirst").textContent = d.no_first; $("noFirst").hidden = !d.no_first;
    drawRoleLegend();
    const pend = d.users.filter((u) => u.status === "pending").length;
    $("pendingBadge").hidden = !pend; $("pendingBadge").textContent = pend;
    const tb = $("usersTable").querySelector("tbody"); tb.replaceChildren();
    if (!d.users.length) { const tr = el("tr"); const td = el("td", "muted", "No accounts."); td.colSpan = 8; tr.append(td); tb.append(tr); }
    for (const u of d.users) {
      const tr = el("tr", `st-${u.status}`); tr.dataset.status = u.status;
      const name = el("td", "adm-meta adm-name"); name.append(el("b", null, u.name)); if (u.you) name.append(el("span", "adm-you", " (you)"));
      const pf = u.profile || {};
      if (pf.full_name) name.append(el("div", null, pf.full_name));
      if (pf.organisation || pf.country) name.append(el("div", "muted", [pf.organisation, pf.country].filter(Boolean).join(" · ")));
      if (pf.email) name.append(window.lgBreak(el("div", "muted mono", pf.email), /([@.])/));
      const st = el("td", "adm-state"); st.append(el("span", `adm-status ${u.status}`, STATUS[u.status] || u.status));
      if (u.reset_requested) {
        const r = el("div", "adm-flag"); r.append(el("span", null, "Password reset requested"), el("span", "adm-flag-when mono", fmtT(u.reset_requested.at)));
        r.title = `${u.reset_requested.ip} · ${u.reset_requested.location} · ${u.reset_requested.ua}`; st.append(r);
      }
      if (u.reset_allowed) st.append(el("div", "adm-flag ok", "Reset allowed (24 h)"));
      if (u.reset_cancelled) st.append(el("div", "adm-flag warn", "Allowed reset cancelled: " + u.reset_cancelled.why));
      // the server refuses every change to this account (first_administrator.py); the buttons it refuses are not offered
      if (u.first) {
        const f = el("div", "adm-flag ok"); f.append(el("span", "adm-status active", "First administrator"), el("div", null, "Can only be removed on the server"));
        if (u.reset_requested) f.append(el("div", null, "New password, on the server. " + d.first_way));
        st.append(f);
      }
      const roleTd = el("td", "adm-role"); const sel = el("select", "adm-select lg-enhance"); for (const r of roleNames) { const o = el("option", null, shown(r)); o.value = r; sel.append(o); }
      sel.value = u.status === "pending" && roleNames.includes(CHOSEN[u.name]) ? CHOSEN[u.name] : u.role;
      // active accounts: the new role applies at once; pending accounts: it is kept (CHOSEN) and applied by Approve
      sel.addEventListener("change", () => {
        if (u.status === "pending") CHOSEN[u.name] = sel.value;
        else void act(u.name, "role", { role: sel.value }, `Role of ${u.name} changed to ${sel.value}.`);
      });
      sel.title = ROLE_INFO[u.role] || "";
      sel.disabled = u.first;
      roleTd.append(sel);
      const mfa = el("td", null, u.mfa ? `On · ${u.recovery_left} recovery` : "Not set up");
      const reg = el("td", "adm-meta"); reg.append(el("div", null, fmtT(u.registered.at || u.created)), el("div", "muted", [u.registered.ip, u.registered.location].filter(Boolean).join(" · ") || "–"), el("div", "muted", shortUA(u.registered.ua)));
      if (u.registered.ua) reg.title = u.registered.ua;
      const last = el("td", "adm-meta"); last.append(el("div", null, fmtT(u.last_login.at)), el("div", "muted", [u.last_login.ip, u.last_login.location].filter(Boolean).join(" · ") || "–"), el("div", "muted", shortUA(u.last_login.ua)));
      if (u.last_login.ua) last.title = u.last_login.ua;
      const ses = el("td", null, String(u.sessions));
      // the buttons sit in a flex box INSIDE the cell: a flex <td> stops being a table cell and breaks the row
      const actTd = el("td", "adm-act-cell"), acts = el("div", "adm-actions"); actTd.append(acts);
      // disabled while its request runs; back on if it was cancelled or failed (on success the list redraws) (review 2026-11-13)
      const btn = (label, cls, fn) => {
        const b = el("button", `pill-btn ${cls || ""}`, label); b.type = "button";
        b.addEventListener("click", async () => { b.disabled = true; let ok = false; try { ok = await fn(); } finally { if (!ok) b.disabled = false; } });
        acts.append(b);
      };
      // u.matches (item 9): the e-mail address of a pending account is a disabled or a deleted account's; Approve says so
      // and asks first (the server refuses it without "anyway")
      if (u.status === "pending" && u.matches) {
        st.append(el("div", "adm-flag warn", `E-mail address of a ${u.matches} account`));
      }
      if (u.status === "pending" && !u.first) btn("Approve", "primary", async () => (!u.matches || await window.LGConfirmList.ask({ title: `Approve ${u.name}?`,
        text: `${u.name}'s e-mail address belongs to a ${u.matches} account. It may be the same person signing up again. Approve anyway?`, yes: "Approve anyway" })) &&
        act(u.name, "approve", { role: sel.value, ...(u.matches ? { anyway: true } : {}) }, `${u.name} approved as ${sel.value}.`));
      // Enable (item 9; "restore" on the server): back to the status it had before Disable (a pending account to pending)
      if (u.status === "disabled") btn("Enable", "", async () => await window.LGConfirmList.ask({ title: `Enable ${u.name}?`, yes: "Enable",
        text: "The account gets back the status it had before it was disabled (an account that was waiting for approval waits again)." }) && act(u.name, "restore", {}, `${u.name} enabled.`));
      if (!u.you && !u.first) {
        if (u.sessions) btn("Kick", "", () => act(u.name, "kick", {}, `${u.name} logged out everywhere.`));
        if (u.mfa && u.status === "active" && !u.reset_allowed) btn(u.reset_requested ? "Allow password reset" : "Allow password reset (24 h)", u.reset_requested ? "primary" : "",
          async () => await window.LGConfirmList.ask({ title: "Allow a password reset", yes: "Allow the reset",
            text: `Let ${u.name} set a new password with their authenticator code during the next 24 hours?` }) && act(u.name, "allow_reset", {}, `${u.name} may reset their password for 24 hours.`));
        // Disable (item 9; "revoke" on the server): signed out now, no sign-in; data and history stay; Enable undoes it
        if (u.status !== "disabled") btn("Disable", "warn", async () => await window.LGConfirmList.ask({ title: `Disable ${u.name}?`, yes: "Disable", danger: true,
          text: "They are signed out now and cannot sign in. Their data and history stay. Enable gives the account back the status it had." }) && act(u.name, "revoke", {}, `${u.name} disabled.`));
        if (u.mfa) btn("Reset authenticator", "", async () => await window.LGConfirmList.ask({ title: `Remove ${u.name}'s authenticator?`, yes: "Remove the authenticator", danger: true,
          text: "They set it up again at next login and need approval again." }) && act(u.name, "reset_mfa", {}, `${u.name}'s authenticator reset.`));
        // a person who lost every passkey (stepup.py): they sign in with the authenticator code and register new ones
        btn("Reset passkeys", "", async () => {
          if (!await window.LGConfirmList.ask({ title: `Remove every passkey of ${u.name}?`, yes: "Remove the passkeys", danger: true,
            text: "They are signed out, sign in with their authenticator code and register new passkeys." })) return false;
          try { const j = await post(`/api/admin/users/${encodeURIComponent(u.name)}/passkeys/reset`, {}); banner(`${u.name}'s passkeys reset (${j.removed || 0} removed).`); showUsers(); return true; }
          catch (e) { banner(window.LGLoader.errorText(e, true), true); return false; }
        });
        btn("Delete", "danger", async () => await window.LGConfirmList.ask({ title: `Delete the account ${u.name}?`, text: "This cannot be undone.", yes: "Delete", danger: true }) && act(u.name, "delete", {}, `${u.name} deleted.`));
      }
      tr.append(name, st, roleTd, mfa, reg, last, ses, actTd); tb.append(tr);
    }
    drawFilter(d.users); applyFilter();
  }
  function drawRoleLegend() {
    let box = document.getElementById("roleLegend");
    if (!box) { box = el("dl", "adm-roles-legend"); box.id = "roleLegend"; document.getElementById("usersTable").closest(".table-wrap").after(box); }
    box.replaceChildren();
    for (const r of roleNames) { box.append(el("dt", null, shown(r)), el("dd", null, ROLE_INFO[r] || "")); }
  }
  async function act(name, action, extra, ok) {
    if (!action) { showUsers(); return; }           // pending: the role is applied on approval
    let done = false;
    try { await post(`/api/admin/users/${encodeURIComponent(name)}`, { action, ...extra }); banner(ok); done = true; } catch (e) { banner(window.LGLoader.errorText(e, true), true); }
    showUsers();
    return done;                                     // the button that asked stays disabled only when it worked
  }

  // the audit log and the live sessions are a page of their own (/audit, audit.js)

  // ---------------- roles & permissions
  let rolesState = null;
  async function loadRoles() {
    try { rolesState = await getJSON("/api/admin/roles"); } catch (e) { banner(`Could not load roles: ${window.LGLoader.errorText(e)}`, true); return; }
    drawRoles();
  }
  function drawRoles() {
    const { roles, perms, in_use: used } = rolesState;
    const names = Object.keys(roles).sort((a, b) => (a === "admin") - (b === "admin") || a.localeCompare(b));
    const th = el("tr"); th.append(el("th", null, "Permission"));
    for (const r of names) {
      const h = el("th", "adm-rolehead"); h.append(el("div", null, (rolesState.names || {})[r] || r), el("div", "muted", window.LGShare.count(used[r], "account"))); h.title = (rolesState.info || {})[r] || "";
      // permanent roles (auth.FIXED_ROLES and admin): no Remove, permissions locked; the server enforces both
      const fixedRoles = new Set(rolesState.fixed || ["admin", "management", "auditor", "advisor", "researcher", "external"]);
      if (fixedRoles.has(r)) h.title = `${h.title} · A permanent role: no one can remove it or change its permissions.`;
      if (!fixedRoles.has(r) && !(used[r] > 0) && !["external", "analyst"].includes(r)) { const x = el("button", "pill-btn danger", "Remove"); x.type = "button";
        x.addEventListener("click", () => { delete rolesState.roles[r]; drawRoles(); }); h.append(x); }
      th.append(h);
    }
    $("rolesTable").querySelector("thead").replaceChildren(th);
    const tb = $("rolesTable").querySelector("tbody"); tb.replaceChildren();
    for (const [p, desc] of Object.entries(perms)) {
      const tr = el("tr"); const d = el("td"); d.append(el("b", null, p), el("div", "muted", desc)); tr.append(d);
      for (const r of names) {
        const td = el("td", "adm-check"); const cb = el("input"); cb.type = "checkbox"; cb.checked = (roles[r] || []).includes(p);
        // the management portal belongs to the management role only (the server enforces it too)
        // fixed roles keep exactly their permissions; an exclusive permission belongs to one role only (and admin)
        const fixedRoles = new Set(rolesState.fixed || ["admin", "management", "auditor", "advisor", "researcher", "external"]);
        const owner = (rolesState.exclusive || { management: "management", definitions: "researcher", advisory: "advisor", users: "admin", settings: "admin", audit: "auditor" })[p];
        const locked = fixedRoles.has(r) || (owner && owner !== r);
        cb.disabled = locked;
        cb.title = r === "admin" ? "Admins always have every permission"
          : fixedRoles.has(r) ? `The ${r} role is permanent: its permissions are fixed and cannot be changed`
          : owner ? `Only the ${owner} role has '${p}'; it cannot be given to another role` : `${p} for ${r}`;
        cb.addEventListener("change", () => { const s = new Set(rolesState.roles[r]); cb.checked ? s.add(p) : s.delete(p); rolesState.roles[r] = [...s]; });
        td.append(cb); tr.append(td);
      }
      tb.append(tr);
    }
  }
  $("addRole").addEventListener("click", () => {
    const n = $("newRole").value.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_-]{1,30}$/.test(n)) { banner("Role names: lower-case letters, digits, - and _ (2-31 characters).", true); return; }
    if (rolesState.roles[n]) { banner("That role exists.", true); return; }
    rolesState.roles[n] = ["view"]; rolesState.in_use[n] = 0; $("newRole").value = ""; drawRoles();
  });
  $("saveRoles").addEventListener("click", async () => {
    try { const d = await post("/api/admin/roles", { roles: rolesState.roles }); rolesState.roles = d.roles; banner("Roles saved. Users with a changed role get the new permissions straight away."); drawRoles(); }
    catch (e) { banner(window.LGLoader.errorText(e, true), true); }
  });

  // ---------------- locked sign-ins (lockouts.py): what is locked now, and lifting a lock (audited, fresh sign-in)
  // refresh: the page's own, every 30 seconds: a table in use is not drawn again (inUse, below)
  async function loadLocks(quiet, refresh) {
    let d; try { d = await getJSON("/api/admin/lockouts"); } catch (e) { if (!quiet) banner(`Could not load the locks: ${window.LGLoader.errorText(e)}`, true); return; }
    finally { if (!quiet) window.LGLoader?.ready(); }
    drawLocks(d.locked || [], d.limits || {}, refresh);
    await loadTried(quiet, refresh);
    await window.LGDecoys?.load(quiet, refresh);
    await window.LGVisitorLocks?.load(quiet, refresh);
  }
  // the names an attack tried (tried_names.py), whole: the Audit portal shows them and changes nothing, a list is removed here
  async function loadTried(quiet, refresh) {
    if (!$("tried")) return;
    let rows; try { rows = (await getJSON("/api/admin/tried-names")).lists; } catch (e) { if (!quiet) banner(`Could not load the tried names: ${window.LGLoader.errorText(e)}`, true); return; }
    if (refresh && inUse("triedTable")) return;
    $("tried").hidden = !rows.length;
    $("triedTable").querySelector("tbody").replaceChildren(...rows.map((t) => {
      const tr = el("tr"), td = el("td"), b = el("button", "pill-btn", "Remove"); b.type = "button";
      b.setAttribute("aria-label", `Remove the names tried from ${t.ip}`);
      b.addEventListener("click", async () => {
        if (!await window.LGConfirmList.ask({ title: "Remove these names?", danger: true, yes: "Remove",
          text: `The names tried from ${t.ip} are deleted for good. The tries themselves stay in the audit log, without the names.` })) return;
        b.disabled = true;
        try { await post("/api/admin/tried-names/remove", { id: t.id }); banner(`Removed: the names tried from ${t.ip}.`); await loadTried(true); }
        catch (e) { b.disabled = false; banner(window.LGLoader.errorText(e, true), true); }
      });
      td.append(b);
      tr.append(el("td", "mono", t.ip), el("td", "mono", new Date(t.last * 1000).toISOString().slice(0, 16).replace("T", " ")),
        el("td", null, t.names.join(", ") + (t.more ? ` and other names in ${t.more} more tries` : "")), td);
      return tr;
    }));
  }
  function drawLocks(rows, lim, refresh) {
    $("locksBadge").hidden = !rows.length; $("locksBadge").textContent = rows.length;
    if (refresh && inUse("locksTable")) return;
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
        if (!await window.LGConfirmList.ask({ title: "Lift the lock", text: `Lift the lock on ${what}? It is written to the audit log.`, yes: "Unlock" })) return;
        b.disabled = true;
        try { const x = await post("/api/admin/lockouts/unlock", r.kind === "address" ? { ip: r.ip } : { ip: r.ip, name: r.key || r.name });   // an unknown name: its key
          banner(`Unlocked: ${what}.` + (x.address_locked ? " The whole address is locked too, so they still wait: unlock the address as well." : "")); drawLocks(x.locked || [], lim); }
        catch (e) { b.disabled = false; banner(window.LGLoader.errorText(e, true), true); window.LGLoader.later(loadLocks(true)); }
      });
      td.append(b); tr.append(td); tb.append(tr);
    }
  }

  // ---------------- start
  // #signup-conflicts (the bell's link, 2026-11-29) opens the Sign-up conflicts tab, as any tab's name does
  const first = (location.hash || "").slice(1);
  if (first === "audit" || first === "sessions") { location.replace(first === "sessions" ? "/audit#sessions" : "/audit"); return; }   // moved to the audit page
  const avail = tabs.map((b) => b.dataset.tab);
  show(avail.includes(first) ? first : avail[0]);
  if ($("locksBadge")) window.LGLoader.later(loadLocks(true));   // the badge shows locks from any tab; quiet: the tab itself says when they cannot be read
  // the 30-second refresh never redraws a table under the admin (audit 2026-11-27, 9-6: a role box, a button or
  // the table's place was replaced while they used it): not while the keyboard focus or the pointer is in the table, a
  // request of theirs runs (its action button is disabled meanwhile; the first administrator's role box always is, and is
  // no request), or the page is out of sight; it follows at the next refresh
  const inUse = (id) => {
    const t = $(id); if (!t) return false;
    return document.hidden || t.contains(document.activeElement) || t.matches(":hover") || [...t.querySelectorAll("button:disabled")].some((b) => !b.closest(".lgs"))
      || !!document.querySelector(".lgs-pop");          // a role list open (lg-select.js puts it under the page's body)
  };
  setInterval(() => {
    if (document.querySelector("dialog[open]")) return;   // a question is open (confirm-list.js, lg-stepup.js): nothing is redrawn under it
    const t = tabs.find((b) => b.getAttribute("aria-selected") === "true")?.dataset.tab; if (t === "users" && !inUse("usersTable")) window.LGLoader.later(loadUsers());
    if ($("locksBadge")) window.LGLoader.later(loadLocks(true, true));
    if ($("scBadge")) window.LGSignupConflicts?.load(true); }, 30000);   // its badge (and list) kept current, as the locks'
  void PERMS;
})();
