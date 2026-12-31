/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Settings → Workers (pipeline_settings.py): the database pipeline's settings, locked until the
   administrator enters their own password; the Shadowserver report API key (write-only, checked with Shadowserver
   before it is kept); the reports held back by the sender check, released after the password. Passwords of the
   mailbox and the database are never shown or edited here. */
(() => {
  "use strict";
  const pane = document.getElementById("tabWorkers");
  if (!pane) return;
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  async function api(url, body) {
    const r = await fetch(url, body === undefined ? { cache: "no-store" } : { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(d.error || `HTTP ${r.status}`); e.locked = d.locked; throw e; }
    return d;
  }

  // ---------------- the tabs: General (the cards that were there), Workers, and Task monitor (task-monitor.js); each
  // tab other than General is one pane; the page is told which tab shows (lg:settings-tab) so a pane can start or stop
  const tabs = [...document.querySelectorAll(".st-tabs [data-st-tab]")];
  const PANES = { workers: pane, quarterly: document.getElementById("tabQuarterly"),     // Quarterly: quarterly.js (r85)
    config: document.getElementById("tabConfig"), monitor: document.getElementById("tabMonitor"),
    connectors: document.getElementById("tabConnectors"),                                // Connectors: connectors-admin.js
    keys: document.getElementById("tabKeys"),                                            // Keys: source-keys.js
    update: document.getElementById("tabUpdate") };                                      // Update: platform-update.js
  const panes = () => Object.values(PANES).filter(Boolean);
  const general = () => [...document.querySelectorAll("#stMain > .st-card, #stMain > .st-access")].filter((x) => !panes().some((p) => p === x || p.contains(x)));
  let loaded = false;
  function show(which) {
    // only a pane this page has (its own key, and the element is on the page); anything else shows General
    if (!(typeof which === "string" && Object.prototype.hasOwnProperty.call(PANES, which) && PANES[which])) which = "general";
    for (const b of tabs) b.setAttribute("aria-selected", String(b.dataset.stTab === which));
    for (const c of general()) c.classList.toggle("st-tab-off", which !== "general");
    for (const [k, p] of Object.entries(PANES)) if (p) p.hidden = which !== k;
    const bar = $("applyBar"); if (bar) bar.classList.toggle("st-tab-off", which !== "general");
    try { history.replaceState(null, "", which === "general" ? location.pathname : `#${which}`); } catch { /* */ }
    if (which === "workers" && !loaded) { loaded = true; showPane(); }
    document.dispatchEvent(new CustomEvent("lg:settings-tab", { detail: which }));
  }
  for (const b of tabs) b.addEventListener("click", () => show(b.dataset.stTab));

  // ---------------- state
  let S = null, timer = null;
  const body = $("wkBody"), msg = $("wkMsg");
  const say = (t, bad) => { msg.textContent = t || ""; msg.classList.toggle("bad", !!bad); };

  // steps nobody waits for: what was read but could not be shown is said, for a card in the card
  const showPane = (keepMsg) => window.LGLoader.later(load(keepMsg), (words) => say(words, true));
  const notShown = (id) => (words) => $(id)?.append(el("p", "fd-empty", `Could not show it: ${words}`));
  const showWeek = () => window.LGLoader.later(loadWeek(), notShown("wkWeek")), showHeld = () => window.LGLoader.later(loadHeld(), notShown("wkHeld"));
  async function load(keepMsg) {
    try { S = await api("/api/pipeline/settings"); } catch (e) { body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e))); return; }
    if (!keepMsg) say("");
    draw();
    showWeek();
    showHeld();
  }

  function field(f, locked) {
    const w = el("label", "st-field wk-field");
    let inp;
    if (f.kind === "choice") {          // one of a few: radio buttons, the value read back by values()
      const box = el("div", "wk-field wk-choice"); box.append(el("span", null, f.label));
      const grp = el("div", "wk-radios"); grp.dataset.key = f.key; grp.dataset.kind = "choice"; grp.setAttribute("role", "radiogroup");
      for (const c of f.choices) {
        const l = el("label", "check-row wk-check"); const r = el("input"); r.type = "radio"; r.name = `wk-${f.key}`; r.value = c.value;
        r.checked = String(f.value) === c.value; r.disabled = locked; l.append(r, el("span", null, c.label)); grp.append(l);
      }
      box.append(grp);
      if (f.help) box.append(el("small", "muted", f.help));
      return box;
    }
    w.append(el("span", null, f.label));
    if (f.kind === "int") {
      inp = el("input", "wk-in mono"); inp.type = "number"; inp.min = f.min; inp.max = f.max; inp.step = 1; inp.value = f.value;
    } else {
      inp = el("input", "wk-in mono"); inp.type = "text"; inp.value = f.value; inp.maxLength = 253; inp.spellcheck = false;
    }
    inp.dataset.key = f.key; inp.dataset.kind = f.kind; inp.disabled = locked;
    w.append(inp);
    if (f.help) w.append(el("small", "muted", f.help + (f.kind === "int" ? ` (${fmt(f.min)}-${fmt(f.max)})` : "")));
    return w;
  }

  function senderFields(f, locked) {
    // MAIL_AUTH as two checkboxes: check the sender; block what does not pass (needs the first)
    const w = el("div", "wk-sender");
    const mk = (id, text, hint) => { const l = el("label", "check-row wk-check"); const c = el("input"); c.type = "checkbox"; c.id = id; c.disabled = locked;
      l.append(c, el("span", null, text)); const box = el("div"); box.append(l, el("small", "muted", hint)); w.append(box); return c; };
    const on = mk("wkAuthOn", "Check the sender of every report (DKIM)",
      "Each report e-mail's signature is verified with the sender's key from DNS and the result recorded (Audit portal → Sender check).");
    const blk = mk("wkAuthBlock", "Block reports that do not pass",
      "A report that is not validly signed by the expected domain is held back (quarantine) and not loaded, until an administrator releases it below.");
    on.checked = f.value !== "off"; blk.checked = f.value === "enforce";
    const sync = () => { if (!on.checked) blk.checked = false; blk.disabled = locked || !on.checked; };
    on.addEventListener("change", sync); sync();
    return w;
  }

  function draw() {
    // the unlock countdown belongs to the drawing it counts on: stopped at every redraw, and once it reaches zero it
    // asks again only once (audit 2026-11-27, 11-10: drawn locked, the old countdown went on calling load() every second)
    clearInterval(timer); timer = null;
    drawCert();
    body.replaceChildren();
    if (!S.found) { body.append(el("p", "fd-empty", S.message)); return; }
    const locked = !S.unlocked;
    // the lock bar
    const lockBar = el("div", `wk-lock ${locked ? "is-locked" : "is-open"}`);
    if (locked) {
      lockBar.append(el("span", null, "Locked. Changing these settings needs your password."));
      const ed = el("button", "lg-btn primary", "Edit"); ed.type = "button"; ed.addEventListener("click", askPassword); lockBar.append(ed);
    } else {
      const left = el("span", null, ""); lockBar.append(left);
      const tick = () => { const s = Math.max(0, S._until - Date.now() / 1000); left.textContent = `Unlocked for ${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}. Saving locks it again.`;
        if (s <= 0) { clearInterval(timer); timer = null; setTimeout(() => load(), 1500); } };
      S._until = S._until || Date.now() / 1000 + S.unlocked_for; clearInterval(timer); timer = setInterval(tick, 1000); tick();
      const lk = el("button", "pill-btn", "Lock now"); lk.type = "button";
      lk.addEventListener("click", async () => {
        lk.disabled = true;
        // never taken for locked when it is not: the bar keeps its clock, and the line says so
        try { await api("/api/pipeline/lock", {}); }
        catch (e) {
          if (!lk.isConnected) return;               // the bar was drawn again meanwhile, from the server: it says how it is
          lk.disabled = false; say(`These settings may still be unlocked. ${window.LGLoader.errorText(e, true)}`, true); return;
        }
        say(""); S._until = 0; clearInterval(timer); window.LGLoader.later(load(), (words) => say(words, true));
      });
      lockBar.append(lk);
    }
    body.append(lockBar);
    body.append(el("p", "st-hint", `Mailbox: ${({ imap: "IMAP", gmail_api: "Gmail API", microsoft_graph: "Microsoft Graph" })[S.provider] || S.provider}. `
      + "Mailbox and database passwords are not shown or changed here: they stay in the pipeline's .env, set by the installer. The pipeline uses these settings from its next run."));
    const grid = el("div", "wk-groups");
    for (const g of S.groups) {
      const fs = S.fields.filter((f) => f.group === g.key);
      if (!fs.length) continue;
      const box = el("fieldset", "wk-group"); box.append(el("legend", null, g.label));
      for (const f of fs) box.append(f.key === "MAIL_AUTH" ? senderFields(f, locked) : field(f, locked));
      grid.append(box);
    }
    body.append(grid);
    // changes go to the pipeline as requests: what waits for its next run, and what it did with the last ones
    const pend = S.pending || [], res = S.results || [];
    if (pend.length || res.length) {
      const box = el("div", "wk-requests");
      if (pend.length) {
        box.append(el("h4", null, `Waiting for the pipeline's next run (${pend.length})`));
        const ul = el("ul");
        pend.forEach((r) => {
          const li = el("li", null, `${r.at.replace("T", " ").slice(0, 16)} UTC · ${r.by_name || "an administrator"} · ${r.kind === "settings" ? Object.entries(r.values || {}).map(([k, v]) => `${k} → ${v}`).join(", ") : r.kind === "release" ? `release ${r.qid}` : r.kind === "mailcert" ? certAsked(r) : r.values}`);
          // a change that makes the pipeline less strict waits for someone on the server (worker_settings.weakens)
          if ((r.weakens || []).length) {
            const w = el("div", "wk-confirm");
            if (r.confirmed) w.append(el("span", null, "Confirmed on the server: applied at the next run."));
            else {
              w.append(el("span", null, `Waits for confirmation on the server (${r.weakens.join("; ")}). On the pipeline's account, in ${S.pipeline_dir || "the pipeline's folder"}, run:`));
              // the command with a Copy button: selecting text is blocked on every page, and a copy through the button is
              // recorded like every other (lg-copy.js; the user, 2026-11-19)
              const row = el("div", "wk-confirm-cmd"), cmd = el("code", null, r.confirm);
              const cp = el("button", "pill-btn wk-copy", "Copy"); cp.type = "button";
              cp.title = "Copy this command (recorded under your name)"; cp.setAttribute("aria-label", `Copy the command ${r.confirm}`);
              cp.addEventListener("click", async () => {
                const res = window.LGCopy ? await window.LGCopy.copy({ text: r.confirm, kind: "text", what: "the pipeline's confirmation command", page: "Settings · Workers" })
                  : { ok: false, message: "Copying is not available on this page." };
                cp.textContent = res.ok ? "Copied" : "Not copied"; cp.title = res.message;
                if (!res.ok && window.LGCopy) window.LGCopy.tell(res.message);
                setTimeout(() => { cp.textContent = "Copy"; }, 2500);
              });
              row.append(cmd, cp); w.append(row);
            }
            li.append(w);
          }
          ul.append(li);
        });
        box.append(ul);
      }
      if (res.length) {
        // the newest 5, and when there are more, "5 of N" with a button for the rest the server sent (2026-11-26: the
        // list stopped at 5 without a word)
        const total = Math.max(res.length, S.totals?.results ?? res.length);
        box.append(el("h4", null, `Done by the pipeline${total > 5 ? ` (${total.toLocaleString()})` : ""}`));
        const ul = el("ul"), note = el("p", "st-hint wk-more");
        const draw = (n) => {
          ul.replaceChildren(...res.slice(0, n).map((r) => el("li", r.status === "applied" ? null : "bad",
            `${(r.applied_at || "").replace("T", " ").slice(0, 16)} UTC · ${r.status === "applied" ? "applied" : "REFUSED"} · ${r.by_name || "an administrator"} · ${(r.changed || []).join("; ") || r.reason || "nothing changed"}`)));
          const shown = Math.min(n, res.length);
          note.replaceChildren();
          if (total > shown) {
            note.append(`The newest ${shown.toLocaleString()} of ${total.toLocaleString()}.`);
            if (res.length > shown) {
              const b = el("button", "pill-btn", res.length < total ? `Show the newest ${res.length.toLocaleString()}` : `Show all ${total.toLocaleString()}`);
              b.type = "button"; b.addEventListener("click", () => draw(res.length)); note.append(" ", b);
            }
          }
          note.hidden = !note.childNodes.length;
        };
        draw(5);
        box.append(ul, note);
      }
      body.append(box);
    }
    if (!locked) {
      const acts = el("div", "wk-acts");
      const sv = el("button", "lg-btn primary", "Save the settings"); sv.type = "button"; sv.addEventListener("click", () => save(sv));
      acts.append(sv); body.append(acts);
    }
    drawApi(locked);
  }

  function values() {
    const out = {};
    for (const inp of body.querySelectorAll(".wk-groups [data-key]")) {
      out[inp.dataset.key] = inp.dataset.kind === "choice" ? (inp.querySelector("input:checked")?.value ?? "") : inp.value;
    }
    const on = $("wkAuthOn"), blk = $("wkAuthBlock");
    if (on) out.MAIL_AUTH = !on.checked ? "off" : blk.checked ? "enforce" : "log";
    return out;
  }

  async function save(btn) {
    const v = values();
    const was = Object.fromEntries(S.fields.map((f) => [f.key, String(f.value)]));
    if (v.MAIL_AUTH === "enforce" && was.MAIL_AUTH !== "enforce"
        && !await window.LGConfirmList.ask({ title: "Block reports that do not pass the sender check?", yes: "Block them", careful: true,
          text: "A report that is not validly signed is then held back and NOT loaded until an administrator releases it. A footer or forwarding rule added on the way also breaks a genuine signature: check the Audit portal's Sender check first." })) return;
    btn.disabled = true; say("Saving…");
    try {
      const d = await api("/api/pipeline/settings", { values: v });
      S._until = 0; clearInterval(timer);
      await load(true);
      say(d.changed.length ? `${d.changed.join(", ")}: ${d.note}` : d.note);
    } catch (e) { say(window.LGLoader.errorText(e, true), true); btn.disabled = false; if (e.locked) showPane(true); }
  }

  // ---------------- the password, to unlock
  function askPassword() {
    const back = el("div", "pop-back"), m = el("section", "pop pop-s pop-in wk-modal"), { head, x } = window.LGDialogs.head({ kind: "Pipeline settings", title: "Your password", id: "wkPwT", icon: "lock" });
    m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true"); m.setAttribute("aria-labelledby", "wkPwT");
    const parts = el("div", "pop-body"), field = el("div", "wk-ask");
    parts.append(el("p", "st-hint", "Enter the password you sign in with. The settings stay unlocked for 10 minutes, for this session only, and the unlock is written to the audit log."));
    const f = el("form", "wk-pw"); const inp = el("input", "wk-in"); inp.type = "password"; inp.autocomplete = "current-password"; inp.required = true;
    const go = el("button", "lg-btn primary", "Unlock"); go.type = "submit";
    const no = el("button", "pill-btn", "Cancel"); no.type = "button";
    const out = el("p", "wk-err"); out.setAttribute("role", "alert");
    const foot = el("div", "pop-foot"); foot.append(no, go); field.append(inp, out); parts.append(field); f.append(parts, foot); m.append(head, f);
    const close = () => { inp.value = ""; window.LGDialogs.leave(m, back); };
    let busy = false;      // while its request runs the window stays, so that a refusal is read in it
    const hold = (on) => { busy = on; no.disabled = on; x.disabled = on; }, shut = () => { if (!busy) close(); };
    for (const b of [no, x]) b.addEventListener("click", shut); back.addEventListener("click", shut);
    f.addEventListener("submit", async (ev) => {
      ev.preventDefault(); go.disabled = true; hold(true); out.textContent = "";
      try { const d = await api("/api/pipeline/unlock", { password: inp.value }); inp.value = ""; close(); S._until = Date.now() / 1000 + d.unlocked_for; await load(true); say("Unlocked."); }
      catch (e) { out.textContent = window.LGLoader.errorText(e, true); hold(false); go.disabled = false; inp.select(); }
    });
    window.LGDialogs.show(m, back); inp.focus();
  }

  // ---------------- the mail server's expired certificate, accepted for now: outside the lock, a fresh check instead
  const CERT_GREY = {
    unused: "Not used: the reports are not fetched over IMAP.",
    old: "It expired more than 90 days ago. It must be renewed.",
    other: "The mail server shows another expired certificate than the one the pipeline knew while it was good. Ask whoever runs the mail server.",
    record: "What the pipeline knew of the certificate cannot be used, so no expired one is accepted. The bell says what to do on the server.",
    unsaved: "The pipeline could not keep what it knows of the certificate. The bell says what to do on the server.",
    own_file: "The mail server has a certificate file of its own: put the new certificate in the file that IMAP_TLS_CA_FILE names.",
  };
  const CERT_LAST = {
    serial: "the serial number is not this certificate's", changed: "the mail server showed another certificate",
    other: "it is not the one the pipeline knew while it was good", old: "it expired more than 90 days ago",
    stale: "the request was older than 6 hours", unsaved: "the pipeline could not keep it",
  };
  const CERT_KNOWN = "Serial number not compared; Looking Glass knows this certificate.";
  const CERT_NEVER = "Looking Glass never saw this certificate while it was good.";
  const certTime = (t) => `${t.replace("T", " ").slice(0, 16)} UTC`;
  const certAsked = (r) => `the mail server's expired certificate: ${r.on ? `accept ${r.certificate} for now, serial number ${r.serial}` : "no longer accepted"}`;
  let certForm = "";                       // the certificate whose form is open: a redraw keeps what is being typed

  /** what the serial number showed, once it is accepted */
  function certSerial(m) {
    if (m.serial === "confirmed") return "Serial number confirmed.";
    return m.known_since ? CERT_KNOWN : "The serial number was not compared: confirmed by nobody outside.";
  }

  function certWords(m) {
    if (m.waiting) {
      if (!m.waiting.on) return "Sent: off from the next run.";
      const none = m.known_since ? CERT_KNOWN : "Serial number not compared.";
      return `Sent, checked at the next run (within about 30 minutes), or run the pipeline now. ${m.waiting.serial ? "Serial number given." : none}`;
    }
    if (m.state === "on") {
      return `On${m.on_since ? ` since ${certTime(m.on_since)}` : ""}. E-mail is read, but this is not recommended: still have the certificate renewed. It turns itself off once it is good. ${certSerial(m)}${m.known_since ? "" : ` ${CERT_NEVER}`}`;
    }
    if (m.state === "expired") {
      const last = Object.hasOwn(CERT_LAST, m.last.word) ? `Not accepted${m.last.at ? ` (${certTime(m.last.at)})` : ""}: ${CERT_LAST[m.last.word]}. ` : "";
      return `${last}It expired${m.expires ? ` on ${m.expires}` : ""}. No e-mail is read; the reports wait in the mailbox. Ask whoever runs the mail server to renew it.`;
    }
    if (m.state === "good") {
      if (m.off_on) return `Good again when last checked, ${certTime(m.seen)}. This turned itself off on ${m.off_on}.`;
      return `Good when last checked, ${certTime(m.seen)}.${m.expires ? ` Its last day is ${m.expires}.` : ""} There is nothing to accept.`;
    }
    if (m.state === "unchecked") {
      if (!m.seen) return "Not known yet: the pipeline says more after its next run.";
      return `Not checked since ${certTime(m.seen)}.${m.expires ? ` Its last day was then given as ${m.expires}.` : ""} Whether it is good now is not known.`;
    }
    return CERT_GREY[m.state] || "";
  }

  /** when a certificate was last seen, for the states whose words do not say it */
  function certSeen(m) {
    if (m.waiting || !m.seen || m.state === "good" || m.state === "unchecked") return "";
    return ` Last seen ${certTime(m.seen)}${m.state === "unused" && m.expires ? `; its last day is ${m.expires}` : ""}.`;
  }

  function drawCert() {
    const c = $("wkMailCert"); if (!c) return;
    const m = S.mail_cert;
    if (!S.found || !m) { c.replaceChildren(); certForm = ""; return; }
    if (certForm && !m.armed && m.state === "expired" && !m.waiting && m.sha256 === certForm) return;
    certForm = "";
    const w = el("div", "wk-sender"), line = el("div"), l = el("label", "check-row wk-check"), box = el("input");
    const words = el("small", "muted", m.ready ? certWords(m) + certSeen(m) : "The pipeline says more after its next run.");
    const on = m.waiting ? m.waiting.on : m.armed || m.state === "on";
    box.type = "checkbox"; box.checked = on;
    // it can always be switched off, whatever the state; on only while there is an expired certificate that may be accepted
    box.disabled = !(on || (m.ready && m.state === "expired" && m.sha256 && !m.waiting));
    l.append(box, el("span", null, "Accept the expired certificate for now")); line.append(l, words); w.append(line);
    const err = el("p", "wk-err"); err.setAttribute("role", "alert");
    c.replaceChildren(el("h3", null, "The mail server's certificate"), w, err);
    let form = null;
    box.addEventListener("change", async () => {
      err.textContent = "";
      if (on) {
        box.disabled = true;
        try { const d = await api("/api/pipeline/mail-certificate/off", {}); await load(true); say(d.note); }
        catch (e) { box.checked = true; box.disabled = false; err.textContent = window.LGLoader.errorText(e, true); }
      } else if (box.checked) {
        certForm = m.sha256; form = certAsk(m, box, err); w.append(form);
      } else {
        certForm = ""; form.remove();
      }
    });
  }

  /** the certificate's fingerprint to compare, the serial number if they gave one, and Verify */
  function certAsk(m, box, err) {
    const f = el("form", "wk-confirm"); f.autocomplete = "off";
    f.append(el("span", null, "Ask whoever runs the mail server for the certificate's SHA-256 fingerprint and compare it with this one:"),
      el("code", null, m.sha256.toUpperCase().match(/../g).join(":")),
      el("p", null, m.known_since ? `Looking Glass has known this certificate since ${m.known_since}, while it was good.` : CERT_NEVER));
    const l = el("label", "wk-field"), serial = el("input", "wk-in mono");
    serial.type = "text"; serial.maxLength = 130; serial.autocomplete = "off"; serial.spellcheck = false;
    l.append(el("span", null, "Serial number, as they gave it to you (optional)"), serial,
      el("small", "muted", m.known_since ? "Not needed: Looking Glass has compared it with the one it knew while it was good."
        : "The pipeline compares it at its next run. It only shows that somebody asked them, no more. Left empty, it is not compared: the certificate is then confirmed by nobody outside."));
    const acts = el("div", "wk-acts"), go = el("button", "lg-btn primary", "Verify"), no = el("button", "pill-btn", "Cancel");
    go.type = "submit"; no.type = "button"; acts.append(go, no);
    f.append(l, el("p", null, "Not recommended: whoever holds this certificate's key and sits between the two servers can read the mailbox's sign-in."), acts);
    no.addEventListener("click", () => { certForm = ""; box.checked = false; err.textContent = ""; f.remove(); box.focus(); });
    f.addEventListener("submit", async (ev) => {
      ev.preventDefault(); go.disabled = true; err.textContent = "";
      try {
        const d = await api("/api/pipeline/mail-certificate", { sha256: m.sha256, serial: serial.value });
        certForm = ""; await load(true); say(d.note);
      } catch (e) { err.textContent = window.LGLoader.errorText(e, true); go.disabled = false; }
    });
    return f;
  }

  // ---------------- the Shadowserver report API key
  function drawApi(locked) {
    const c = $("wkApi"); c.replaceChildren();
    c.append(el("h3", null, "Shadowserver report API"));
    const a = S.api || {};
    const st = el("p", "st-hint");
    st.textContent = a.key_waiting
      ? `A new key and secret, accepted by Shadowserver ${a.checked_at || ""}, wait for the pipeline's next run to be saved (never shown again).`
      : a.key_set
      ? `Key and secret saved (never shown again). Last checked ${a.checked_at || "not yet"}${a.checked_at ? `: ${a.ok ? "accepted" : "NOT accepted"}${a.message ? ` (${a.message})` : ""}` : ""}.`
      : "No key saved. Shadowserver gives each organisation an API key and a secret for its report API.";
    c.append(st);
    // the saved key stays with the pipeline (the web app does not hold it), so there is no check from here
    if (a.key_set) c.append(el("p", "muted", "The pipeline checks the saved key each time it uses it."));
    if (locked) { c.append(el("p", "muted", "Edit (with your password) to enter or replace the key.")); return; }
    const f = el("form", "wk-api"); f.autocomplete = "off";
    const k = el("input", "wk-in mono"); k.placeholder = "API key"; k.autocomplete = "off"; k.spellcheck = false;
    const s = el("input", "wk-in mono"); s.type = "password"; s.placeholder = "Secret"; s.autocomplete = "new-password";
    const go = el("button", "lg-btn", "Check with Shadowserver and save"); go.type = "submit";
    f.append(k, s, go);
    f.addEventListener("submit", async (ev) => {
      ev.preventDefault(); go.disabled = true; say("Asking Shadowserver…");
      try { const d = await api("/api/pipeline/apikey", { key: k.value, secret: s.value }); k.value = s.value = ""; S._until = 0; clearInterval(timer); await load(true); say(`${d.message}. ${d.note} Locked again.`); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); go.disabled = false; }
    });
    c.append(f, el("small", "muted", "Kept only if Shadowserver accepts it; the pipeline then saves it at its next run. Only the key and a signature made with the secret are sent to Shadowserver."));
  }

  // an answer without its mode comes from a pipeline that was not read: nothing about its reports is known then, and "none" is not said
  const notKnown = (d) => el("p", "fd-empty", `Not known: ${S?.found ? d.message || "the pipeline's sender check could not be read." : "the reason is at the top of this page."}`);

  // ---------------- the sender check, last 7 days: is it safe to block? (2026-11-15)
  // Day by day, how many report e-mails passed, failed or could not be checked; each kind of failure with what it
  // usually means; and, once every day passed with none failing while blocking is off, a prompt to switch it on.
  async function loadWeek() {
    const c = $("wkWeek"); if (!c) return;
    c.replaceChildren(el("h3", null, "Sender check, last 7 days"));
    const wait = el("p", "lg-loading", "Counting the report e-mails of the last 7 days…"); c.append(wait);
    let d; try { d = await api("/api/pipeline/sender-week"); } catch (e) { wait.remove(); c.append(el("p", "fd-empty", window.LGLoader.errorText(e))); return; }
    wait.remove();
    if (!d.mode) { c.append(notKnown(d)); return; }
    if (!d.found) { c.append(el("p", "muted", "No report e-mail has been checked yet (the sender check starts with the pipeline's next run).")); return; }
    if (d.mode === "off") { c.append(el("p", "muted", "The sender check is off, so nothing is counted. Switch on “Check the sender of every report” above.")); return; }
    // the state first, in words
    const state = el("div", "wk-week-state");
    if (d.not_checking) {
      state.classList.add("is-bad");
      state.append(el("b", null, "The check is not working: the latest report e-mails could not be checked."),
        el("span", null, " Neither this server's DNS nor the resolvers asked over HTTPS (Cloudflare and Google, MAIL_AUTH_DNS_SERVERS) answered the look-up of Shadowserver's signing key (a TXT record). "
          + (d.mode === "enforce" ? "With blocking on, these reports are held for the next run, again and again, and not loaded. "
                                  : "Reports are still loaded, but none is verified. ")
          + "Ask your network team to let this server reach those resolvers over HTTPS, or its DNS answer TXT look-ups. "
          + "(Before 2026-11-15 the check asked this server's DNS only: e-mails of earlier days stay “not checked”.)"));
    } else if (d.mode === "enforce") {
      state.classList.add("is-on");
      state.append(el("b", null, "Blocking is on."), el("span", null, " Reports that do not pass are held back below until an administrator releases them."));
    } else if (d.ready) {
      state.classList.add("is-ready");
      state.append(el("b", null, `Every report e-mail passed on each of the last ${d.days} days.`),
        el("span", null, " Nothing on the way changes Shadowserver's mail, so blocking can be switched on safely: unsigned or changed reports are then held back instead of loaded."));
      const go = el("button", "lg-btn primary", "Switch blocking on"); go.type = "button";
      go.addEventListener("click", () => {
        if (!S.unlocked) { say("Edit (with your password) first, then switch blocking on.", true); askPassword(); return; }
        const b = $("wkAuthBlock"); if (b && !b.disabled) { b.checked = true; b.focus(); b.scrollIntoView({ block: "center", behavior: "smooth" }); say("“Block reports that do not pass” is ticked: save to apply."); }
      });
      state.append(go);
    } else {
      state.append(el("b", null, `${d.days_passing} of ${d.days} days with every checked e-mail passing.`),
        el("span", null, d.failed ? ` ${window.LGShare.count(d.failed, "e-mail")} did not pass: see why below. Keep blocking off until every day passes.`
          : ` Blocking can be suggested once all ${d.days} days pass (days without mail, or with nothing checked, do not count).`));
    }
    c.append(state);
    // the days
    const t = el("table", "hosts adm-table wk-week"); const th = el("thead"); const hr = el("tr");
    ["Day (UTC)", "E-mails", "Passed", "Did not pass", "Not checked"].forEach((x, i) => hr.append(el("th", i ? "wk-num" : null, x))); th.append(hr); t.append(th);
    const tb = el("tbody");
    for (const day of d.per_day) {
      const tr = el("tr");
      [day.day, fmt(day.total), fmt(day.passed), fmt(day.failed), fmt(day.unchecked)].forEach((x, i) => {
        const td = el("td", i && i > 2 && Number(String(x).replace(/,/g, "")) ? "wk-num is-warn" : i ? "wk-num" : null, x); tr.append(window.lgWhole(td)); });
      tb.append(tr);
    }
    t.append(tb); const wrap = el("div", "table-wrap"); wrap.append(t); c.append(wrap);
    // why they did not pass, and what it usually means
    if (d.failures.length) {
      c.append(el("h4", null, "Why e-mails did not pass"));
      const ul = el("ul", "wk-why");
      for (const f of d.failures) {
        const li = el("li"); li.append(el("b", null, `${fmt(f.count)} × ${f.reason || f.result}`));
        if (f.hint) li.append(el("p", "muted", f.hint));
        ul.append(li);
      }
      c.append(ul);
    }
    // mail not signed by Shadowserver at all (the user, 2026-11-29): not in the days above, shown apart with each
    // sending domain (Audit portal → Sender check has each one, with its attachments' SHA-256, as a PDF and a CSV)
    const no = d.not_ours;
    if (no && no.count) {
      // how many were quarantined (the server's count; the rest were recorded before the sender check quarantined them)
      const nq = Number.isInteger(no.quarantined) ? Math.min(no.quarantined, no.count) : no.count;
      c.append(el("h4", null, nq === no.count ? `Not from Shadowserver: ${fmt(no.count)} (quarantined; no report taken from them)`
        : `Not from Shadowserver: ${fmt(no.count)} (${fmt(nq)} quarantined, no report taken from them; ${fmt(no.count - nq)} recorded before the sender check quarantined such mail (kept like any other e-mail then))`));
      const ul = el("ul", "wk-why");
      for (const x of no.domains || []) {
        const li = el("li");
        li.append(el("b", null, `${fmt(x.count)} × ${x.from_domain || "?"}`),
          el("span", "muted", x.signer && x.signer !== x.from_domain ? ` (signed by ${x.signer})` : ""));
        ul.append(li);
      }
      // the quarantine's keep time as the pipeline reads it (mail_auth.keep_days, sent by the server), else 10
      const keep = Number.isInteger(d.keep_days) && d.keep_days > 0 ? d.keep_days : 10;
      c.append(ul, el("p", "muted", `Not counted above: they are not Shadowserver reports. Their attachments are recorded by name, size and SHA-256 (Audit portal → Sender check: Quarantined e-mail, PDF or CSV); the files are purged after ${keep} ${keep === 1 ? "day" : "days"}, the record stays.`
        + (no.weak ? ` ${fmt(no.weak)} used a weak algorithm or key (rsa-sha1, or a key under 1024 bits).` : "")));
    }
    // reports from the expected domain that a gateway or forwarder signed again (the user, 2026-11-29: kept and
    // flagged): the server's own words (/api/pipeline/sender-week resigned_text), as text
    if (d.resigned_text) c.append(el("p", "muted", `${String(d.resigned_text)}.`));
  }

  // ---------------- held-back reports
  async function loadHeld() {
    const c = $("wkHeld"); c.replaceChildren(el("h3", null, "Reports held back by the sender check"));
    const wait = el("p", "lg-loading", "Loading the reports held back…"); c.append(wait);   // never an empty card (2026-11-15)
    let d; try { d = await api("/api/pipeline/held"); } catch (e) { wait.remove(); c.append(el("p", "fd-empty", window.LGLoader.errorText(e))); return; }
    wait.remove();
    if (!d.mode) { c.append(notKnown(d)); return; }
    if (!d.held.length) { c.append(el("p", "muted", d.mode === "enforce" ? "None held back." : `None held back (${d.mode === "off" ? "the sender check is off" : "blocking is off: reports that do not pass are recorded, not held back"}).`)); return; }
    // the user (2026-11-15): list them by their Shadowserver file names, ask before processing, one by one or all
    c.append(el("p", "muted", "Each held-back e-mail with its report files, by Shadowserver's names. Tick the ones to process, or all of them: they are loaded like any other at the pipeline's next run. Process only reports you know are genuine."));
    // attachments named like the quarantine's own files, or none of its files left (cannot_release names why): never
    // released, so never offered (the server refuses it too)
    const unsafe = (h) => Boolean(h.cannot_release) || (Array.isArray(h.unsafe) && h.unsafe.length > 0);
    const open = d.held.filter((h) => !h.release_asked && !unsafe(h));
    const bar = el("div", "wk-held-bar");
    const all = el("input"); all.type = "checkbox"; all.id = "wkHeldAll"; all.setAttribute("aria-label", "Select every held-back report");
    const allL = el("label", "check-row"); allL.append(all, el("span", null, "Select all"));
    const count = el("span", "muted", "");
    const go = el("button", "lg-btn primary", "Process selected"); go.type = "button"; go.disabled = true;
    bar.append(allL, count, go);
    if (open.length) c.append(bar);
    const t = el("table", "hosts adm-table wk-held"); const th = el("thead"); const hr = el("tr");
    ["", "Report files (Shadowserver names)", "Held since", "Why", "From", "Subject"].forEach((x) => hr.append(el("th", null, x))); th.append(hr); t.append(th);
    const tb = el("tbody"); const boxes = [];
    const names = (h) => (h.names || []).map((n) => n.file).join(", ") || window.LGShare.count(h.files, "file");
    const sync = () => {
      const n = boxes.filter((b) => b.checked).length;
      go.disabled = !n; go.textContent = n ? `Process selected (${n})` : "Process selected";
      count.textContent = n ? `${n} of ${boxes.length} chosen` : "";
      all.checked = n > 0 && n === boxes.length; all.indeterminate = n > 0 && n < boxes.length;
    };
    for (const h of d.held) {
      const tr = el("tr");
      const pick = el("td");
      if (unsafe(h)) pick.append(el("span", "muted", String(h.cannot_release || "cannot be released: its attachments use a name the quarantine reserves")));
      else if (h.release_asked) pick.append(el("span", "muted", "Asked: next run"));
      else {
        const b = el("input"); b.type = "checkbox"; b.value = h.id; b.setAttribute("aria-label", `Choose ${names(h)}`);
        b.addEventListener("change", sync); boxes.push(b); pick.append(b);
      }
      tr.append(pick);
      // the report files, each in full: the Shadowserver name, the day and the report it is; a name that is not
      // Shadowserver's is flagged
      const files = el("td", "wk-held-files");
      for (const n of h.names || []) {
        const row = el("div", `wk-file${n.shadowserver ? "" : " is-odd"}`);
        row.append(el("code", null, n.file));
        row.append(window.lgWhole(el("small", "muted", n.shadowserver ? `${n.label} · ${n.date}` : "Not a Shadowserver report name: check this e-mail before processing it")));
        files.append(row);
      }
      if (!(h.names || []).length) files.append(el("span", "muted", h.links ? `${window.LGShare.count(h.links, "download link")}, no attached file` : "No report file"));
      tr.append(files);
      tr.append(window.lgWhole(el("td", null, `${String(h.at || "").replace("T", " ").slice(0, 16)} UTC`)));
      const why = el("td", null, `${h.result}: ${h.reason}`); if (h.hint) why.append(el("small", "muted wk-hint", h.hint)); tr.append(why);   // what it usually means
      [h.from_domain || "?", h.subject].forEach((x) => tr.append(window.lgWhole(el("td", null, x))));
      tb.append(tr);
    }
    all.addEventListener("change", () => { boxes.forEach((b) => { b.checked = all.checked; }); sync(); });
    go.addEventListener("click", async () => {
      const chosen = d.held.filter((h) => boxes.some((b) => b.checked && b.value === h.id));
      if (!chosen.length) return;
      if (!S.unlocked) { say("Edit (with your password) first, then process.", true); askPassword(); return; }
      const odd = chosen.some((h) => (h.names || []).some((n) => !n.shadowserver));
      // the page's own dialog (confirm-list.js): the warning first, then one row per file name, each cut to
      // NAME_MAX characters (saying how many more), and the count
      const NAME_MAX = 120;
      const cut = (s) => { s = String(s ?? ""); return s.length > NAME_MAX ? `${s.slice(0, NAME_MAX)} [${s.length - NAME_MAX} more characters]` : s; };
      const rows = [];
      for (const h of chosen) {
        const why = cut(`${h.result}: ${h.reason}`);
        const files = (h.names || []).length ? h.names : [{ file: window.LGShare.count(h.files, "file"), shadowserver: true }];
        for (const n of files) rows.push({ title: cut(n.file), sub: n.shadowserver ? why : `NOT a Shadowserver report name · ${why}` });
      }
      const yes = await window.LGConfirmList.open({
        title: `Process ${chosen.length === 1 ? "this held-back report" : `these ${chosen.length} held-back reports`}?`,
        intro: (odd ? "Some files do NOT have Shadowserver report names: check those e-mails first. " : "")
          + "They are loaded like any other at the pipeline's next run. Process only reports you know are genuine.",
        rows, confirm: "Process",
      });
      if (!yes) return;
      go.disabled = true;
      try { const r = await api("/api/pipeline/release", { ids: chosen.map((h) => h.id) }); say(r.note); showHeld(); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); sync(); }
    });
    t.append(tb); const wrap = el("div", "table-wrap"); wrap.append(t); c.append(wrap);
  }

  // #workers, #monitor (the bell's alerts link here) or General. Once the whole page has loaded (2026-12-02, found on
  // live): the panes' scripts come after this one (settings.html), and shown earlier they missed lg:settings-tab, so a
  // reload on #update, #monitor, #config or #connectors stayed at "Loading" for ever
  // a hash that names a card on General (#cardCode: the bell's pipeline-secret alerts) shows General and scrolls to it
  // the security cards moved to the Security page (item 8 phase 1, 2026-12-08): an older link to one of them (a bell
  // notification sent before the move) opens it there
  const MOVED = ["cardSigninName", "cardSigninCheck", "cardPwPolicy", "cardCode", "cardUnits"];
  const first = () => {
    const h = (location.hash || "").slice(1);
    if (MOVED.includes(h)) {
      if (window.LGLoader) window.LGLoader.go(`/security#${h}`); else location.replace(`/security#${h}`);
      return;
    }
    show(h || "general");
    const card = h && !Object.prototype.hasOwnProperty.call(PANES, h) ? document.getElementById(h) : null;
    if (card) setTimeout(() => card.scrollIntoView({ block: "start" }), 50);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", first); else setTimeout(first, 0);
  // a link on this page to one of its tabs (#keys), and Back. Only a tab: LGLoader.go() sets another place, then reloads
  window.addEventListener("hashchange", () => { const h = location.hash.slice(1); if (Object.prototype.hasOwnProperty.call(PANES, h)) show(h); });
})();
