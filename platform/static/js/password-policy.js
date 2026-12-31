/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Security → Password policy (password_policy.py): passwords expire after N days, and a button that makes
   every account choose a new password at its next sign-in. Both ask for the administrator's own password. */
(() => {
  "use strict";
  const body = document.getElementById("ppBody");
  if (!body) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  async function api(url, payload) {
    const r = await fetch(url, payload === undefined ? { cache: "no-store" } : { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(payload) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }

  // the administrator's own password, asked in a small window; resolves to the password or null
  function askPassword(title, text) {
    return new Promise((resolve) => {
      const back = el("div", "pop-back"), m = el("section", "pop pop-s pop-in wk-modal"), { head, x } = window.LGDialogs.head({ kind: "Security", title, id: "ppPwT", icon: "lock" });
      m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true"); m.setAttribute("aria-labelledby", "ppPwT");
      const f = el("form", "wk-pw"); const inp = el("input", "wk-in"); inp.type = "password"; inp.autocomplete = "current-password"; inp.required = true;
      inp.placeholder = "Your password";
      const go = el("button", "lg-btn primary", "Confirm"); go.type = "submit";
      const no = el("button", "pill-btn", "Cancel"); no.type = "button";
      const foot = el("div", "pop-foot"), parts = el("div", "pop-body"), field = el("div", "wk-ask");
      foot.append(no, go); field.append(inp); parts.append(el("p", "st-hint", text), field); f.append(parts, foot); m.append(head, f);
      const close = (v) => { inp.value = ""; window.LGDialogs.leave(m, back); resolve(v); };
      for (const b of [no, x]) b.addEventListener("click", () => close(null)); back.addEventListener("click", () => close(null));
      f.addEventListener("submit", (ev) => { ev.preventDefault(); close(inp.value); });
      window.LGDialogs.show(m, back); inp.focus();
    });
  }

  let P = null;
  const msg = el("p", "wk-msg muted"); msg.setAttribute("role", "status");
  const say = (t, bad) => { msg.textContent = t || ""; msg.classList.toggle("bad", !!bad); };

  function draw() {
    body.replaceChildren();
    const state = el("p", "pp-state");
    state.textContent = P.enabled
      ? `On since ${P.since}: passwords last ${P.days} days.`
      : "Off: passwords do not expire.";
    if (P.forced) state.textContent += ` Every account was last asked to choose a new password on ${P.forced}${P.by ? ` (by ${P.by})` : ""}.`;
    const due = el("p", "st-hint", `${P.due} of ${P.accounts} active account${P.accounts === 1 ? "" : "s"} must choose a new password at their next sign-in.`);
    const row = el("div", "pp-row");
    const onL = el("label", "check-row wk-check"); const on = el("input"); on.type = "checkbox"; on.checked = P.enabled;
    onL.append(on, el("span", null, "Make passwords expire"));
    const daysL = el("label", "st-field pp-days"); daysL.append(el("span", null, `Days a password lasts (${P.min}-${P.max.toLocaleString("en-US")})`));
    const days = el("input", "wk-in mono"); days.type = "number"; days.min = P.min; days.max = P.max; days.step = 1; days.value = P.days;
    daysL.append(days);
    const save = el("button", "lg-btn primary", "Save the policy"); save.type = "button";
    row.append(onL, daysL, save);
    save.addEventListener("click", async () => {
      const turningOn = on.checked && !P.enabled;
      if (turningOn && !await window.LGConfirmList.ask({ title: "Switch the password policy on?", yes: "Switch it on", careful: true,
        text: `Every account will have to choose a new password at its next sign-in, then every ${days.value} days.` })) return;
      const pw = await askPassword("Your password", "Confirm the password policy change with the password you sign in with.");
      if (pw == null) return;
      save.disabled = true; say("");
      try { P = await api("/api/password-policy", { enabled: on.checked, days: Number(days.value), password: pw }); draw(); say(turningOn ? "Saved: every account chooses a new password at its next sign-in." : "Saved."); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); save.disabled = false; }
    });
    const force = el("button", "lg-btn pp-force", "Require every account to change its password at next sign-in"); force.type = "button";
    force.addEventListener("click", async () => {
      if (!await window.LGConfirmList.ask({ title: "Require new passwords", yes: "Require new passwords", careful: true,
        text: "Make EVERY account (yours too) choose a new password at its next sign-in?\n\nUse it for example after a suspected leak. People keep working until they next sign in." })) return;
      const pw = await askPassword("Your password", "Confirm with the password you sign in with.");
      if (pw == null) return;
      force.disabled = true; say("");
      try { P = await api("/api/password-policy/force", { password: pw }); draw(); say("Done: every account chooses a new password at its next sign-in."); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); force.disabled = false; }
    });
    body.append(state, due, row, el("div", "wk-acts"), msg);
    body.lastChild.previousSibling.append(force);
  }

  api("/api/password-policy").then((d) => { P = d; draw(); }).catch((e) => body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e))));
})();

/* Security → Sign-in check (signin_check.py, the user 2026-11-25): a passkey or the authenticator code, for sign-in and
   for high-value actions. The server refuses passkeys unless this administrator is on the host name over HTTPS with their
   own passkeys, and asks every time for a confirmation (loader.js and lg-stepup.js show it). */
(() => {
  "use strict";
  const body = document.getElementById("scBody");
  if (!body) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  async function api(payload) {
    const r = await fetch("/api/admin/signin-check", payload === undefined ? { cache: "no-store" } : { method: "POST",
      credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(payload) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }
  const FROM = { env: "set on the server (SIGNIN_CHECK in the platform's .env), which wins over this page",
                 settings: "chosen here", default: "the default for this installation's access setting" };
  let C = null;
  const msg = el("p", "wk-msg muted"); msg.setAttribute("role", "status");
  const say = (t, bad) => { msg.textContent = t || ""; msg.classList.toggle("bad", !!bad); };

  function draw() {
    body.replaceChildren();
    const state = el("p", "pp-state", `In use: ${C.words[C.mode]} (${FROM[C.source] || C.source}).`);
    const row = el("div", "sc-row");
    row.setAttribute("role", "radiogroup"); row.setAttribute("aria-label", "Sign-in check");
    const pick = {};
    for (const m of ["passkey", "code"]) {
      const lab = el("label", "check-row sc-opt"); const r = el("input"); r.type = "radio"; r.name = "scMode"; r.value = m;
      r.checked = C.mode === m; r.disabled = C.source === "env";
      lab.append(r, el("span", null, C.words[m] + (m === "passkey" ? " (for a site on the internet)" : " (for an internal network)")));
      row.append(lab); pick[m] = r;
    }
    const save = el("button", "lg-btn primary", "Save the sign-in check"); save.type = "button"; save.disabled = C.source === "env";
    const acts = el("div", "wk-acts"); acts.append(save);
    const notes = [];
    if (!C.may_passkey && C.mode !== "passkey") notes.push(el("p", "st-hint", `Passkeys cannot be chosen from here yet: ${C.why_not}`));
    save.addEventListener("click", async () => {
      const want = pick.passkey.checked ? "passkey" : "code";
      if (want === C.mode) { say("Nothing to change."); return; }
      const sure = want === "passkey"
        ? { title: "Ask everyone for a passkey?", yes: "Ask for passkeys", careful: true,
          text: `Each person registers ${C.minimum} passkeys at their next sign-in and cannot use Looking Glass until they have. Passkeys work only on the site's host name over HTTPS.` }
        : { title: "Go back to the authenticator code?", yes: "Use the authenticator code", careful: true,
          text: "People sign in with the code from their authenticator app; passkeys they registered still work for high-value actions." };
      if (!await window.LGConfirmList.ask(sure)) return;
      save.disabled = true; say("");
      try { C = await api({ mode: want }); draw(); say(`Saved: ${C.words[C.mode]}.`); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); save.disabled = false; }
    });
    body.append(state, row, ...notes, acts, msg);
  }

  api().then((d) => { C = d; draw(); }).catch((e) => body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e))));
})();

/* Security → Sign-in page name (signin_name.py, the user 2026-12-08): the one name the sign-in pages show, empty for
   none. The server checks the fresh sign-in and asks for a confirmation when needed (loader.js and lg-stepup.js). */
(() => {
  "use strict";
  const body = document.getElementById("snBody");
  if (!body) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  async function api(payload) {
    const r = await fetch("/api/admin/signin-name", payload === undefined ? { cache: "no-store" } : { method: "POST",
      credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(payload) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }
  let N = null;
  const msg = el("p", "wk-msg muted"); msg.setAttribute("role", "status");
  const say = (t, bad) => { msg.textContent = t || ""; msg.classList.toggle("bad", !!bad); };

  function draw() {
    body.replaceChildren();
    const state = el("p", "pp-state", N.name ? `In use: "${N.name}".` : "In use: no name (the sign-in pages show only \"Sign in\").");
    const lab = el("label", "st-field"); lab.append(el("span", null, `Sign-in page name (at most ${N.max} characters; empty for none)`));
    const inp = el("input", "wk-in"); inp.type = "text"; inp.maxLength = N.max; inp.value = N.name; inp.autocomplete = "off";
    lab.append(inp);
    const save = el("button", "lg-btn primary", "Save the sign-in page name"); save.type = "button";
    const acts = el("div", "wk-acts"); acts.append(save);
    save.addEventListener("click", async () => {
      const want = inp.value.replace(/\s+/g, " ").trim();
      if (want === N.name) { say("Nothing to change."); return; }
      if (/[<>]/.test(want)) { say("The name cannot contain < or >.", true); return; }
      const sure = want
        ? { title: `Show "${want}" on the sign-in pages?`, yes: "Show the name",
          text: "Everyone who opens the sign-in page sees it, including internet scanners if the site is on the internet." }
        : { title: "Show no name on the sign-in pages?", yes: "Show no name", text: "They will show only \"Sign in\"." };
      if (!await window.LGConfirmList.ask(sure)) return;
      save.disabled = true; say("");
      try { N = await api({ name: want }); draw(); say(N.name ? `Saved: the sign-in pages show "${N.name}".` : "Saved: the sign-in pages show no name."); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); save.disabled = false; }
    });
    body.append(state, lab, acts, msg);
  }

  api().then((d) => { N = d; draw(); }).catch((e) => body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e))));
})();

/* The Security page (security_page.py; item 8 phase 1, 2026-12-08): an address naming one of its cards (a bell link,
   /security#cardCode) brings that card into view once the cards have drawn their first lines */
(() => {
  "use strict";
  const h = (location.hash || "").slice(1);
  if (location.pathname !== "/security" || !/^card[A-Za-z]+$/.test(h)) return;
  const go = () => { const c = document.getElementById(h); if (c) c.scrollIntoView({ block: "start" }); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => setTimeout(go, 400));
  else setTimeout(go, 400);
})();
