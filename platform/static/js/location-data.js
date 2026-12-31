/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Settings -> General -> Location data (location_data.py): one switch for DB-IP City Lite and the two network lists. The words on
   what is downloaded, how often and the makers' terms come from the server, as does the state; it is asked again while a download
   runs. The question before a change is the platform's own (confirm-list.js). Built as text, never as HTML. */
(() => {
  "use strict";
  const box = document.getElementById("locationData");
  if (!box) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const ASK_AGAIN = 3000;
  const PILL = { off: ["Off", "warn"], waiting: ["Waiting", "info"], downloading: ["Downloading", "info"], ready: ["On", "ok"], failed: ["Failed", "bad"] };
  let D = null, shown = "", busy = false, said = "", timer = null;

  async function api(body) {
    const r = await fetch("/api/admin/location-data", body === undefined ? { cache: "no-store", credentials: "same-origin" } : { method: "POST",
      credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (d.rows) D = d;                         // a refusal may bring the state with it
    if (!r.ok) throw new Error(d.error || `Looking Glass answered ${r.status}`);
  }

  function value(row) {
    if (row.on && D.state === "downloading") return "Downloading…";
    if (!row.there) return "Not downloaded";
    return `${row.source}, ${row.date}${row.on ? "" : ", not used"}`;
  }
  function next() {
    if (D.state === "off") return "Off";
    return D.next ? `By ${D.next} at the latest` : "Within a day, by itself";
  }
  function pill() {
    const [word, kind] = PILL[D.state], p = el("p", "ld-state");
    p.append(el("span", `dz-pill ${kind}`, D.state === "ready" && D.rows.some((r) => !r.on) ? "Partly on" : word)); return p;
  }
  function line(name, text, good) {
    const p = el("div", "ld-row");
    p.append(el("span", null, name), el("b", good ? "ok" : null, text)); return p;
  }
  function term(t) {
    const p = el("p", "st-hint", `${t.text} `), a = el("a", null, "Read the terms");
    if (!window.LGMp.httpUrl(t.url)) return p;
    a.href = t.url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.setAttribute("aria-label", `Read the terms at ${t.url}, new tab`);
    p.append(a); return p;
  }
  function button(label, kind, to) {
    const b = el("button", `lg-btn ${kind}`, label);
    b.type = "button"; b.dataset.k = label; b.disabled = busy || D.state === "downloading";
    b.addEventListener("click", () => { void change(to); }); return b;
  }
  function buttons() {
    const acts = el("div", "org-save"), msg = el("span", "muted", said);
    msg.setAttribute("role", "status");
    if (!D.locked) acts.append(D.on ? button("Disable", "ghost", false) : button("Enable and download", "primary", true));
    if (!D.locked && D.on && (D.state === "failed" || D.state === "waiting")) acts.append(button("Download now", "primary", true));
    acts.append(msg); return acts;
  }

  function draw() {
    const now = JSON.stringify([D, busy, said]);
    if (now === shown) return;                 // what is being read stays where it is
    shown = now;
    const held = document.activeElement?.dataset?.k, parts = [pill()];
    if (D.said) parts.push(el("p", "st-hint bad", D.said));
    for (const r of D.rows) {
      parts.push(line(r.name, value(r), r.on && r.there));
      if (r.on && r.said && r.there) parts.push(el("p", "st-hint", `Not renewed: ${r.said}. The file from before stays in use.`));
    }
    parts.push(line("Next check", next()), el("p", "st-hint", "A new file is used only when it passes a test. Otherwise the old one stays."));
    if (D.on) parts.push(el("p", "st-hint", "Disabling it stops the use and the weekly check. The files stay on this server, unused: they are not deleted."));
    else parts.push(el("p", "st-hint", D.about.join(" ")), el("p", "st-hint", "Enabling it means you agree to the makers' terms:"), ...D.terms.map(term));
    if (D.fixed.length) parts.push(el("p", "st-hint", `Set in platform/.env, which wins over this switch: ${D.fixed.join(", ")}. Change it there, then restart the service.`));
    parts.push(buttons());
    box.replaceChildren(...parts);
    if (held) [...box.querySelectorAll("[data-k]")].find((b) => b.dataset.k === held)?.focus({ preventScroll: true });
  }

  function question(to) {
    const change = { name: "Location data", from: D.on ? "On" : "Off", to: to ? "On" : "Off" }, logged = "It is written to the audit log.";
    if (!to) return { title: "Disable location data?", yes: "Disable", danger: true, change,
      text: `Pages and reports then show no network, country or region from these files. The weekly check stops; the files stay on this server, unused.\n\n${logged}` };
    const agree = ["You agree to the makers' terms:", ...D.terms.map((t) => t.text), logged].join("\n\n");
    if (D.on) return { title: "Download location data now?", yes: "Agree and download", careful: true, points: D.about, text: agree };
    return { title: "Enable location data?", yes: "Agree and enable", careful: true, change, points: D.about, text: agree };
  }
  async function change(to) {
    if (busy) return;
    busy = true;                               // one answer, one request, however often it is pressed
    try {
      if (!await window.LGConfirmList.ask(question(to))) return;
      said = ""; draw();
      await api(to ? { on: true, agreed: true } : { on: false });
      if (!to) said = D.state === "off" ? "Location data is disabled." : "Disabled, but for what platform/.env switches on.";
    } catch (e) { said = window.LGLoader.errorText(e, true); }
    finally { busy = false; draw(); again(); }
  }

  function again() {
    clearTimeout(timer);
    if (D?.state === "downloading") timer = setTimeout(load, ASK_AGAIN);
  }
  async function load() {
    const ran = D?.state === "downloading";
    try {
      await api();
      if (ran && D.state === "ready") said = D.rows.some((r) => r.on && r.said) ? "" : "Location data is ready.";
    } catch (e) {
      if (!D) { box.textContent = window.LGLoader.errorText(e); return; }
      said = window.LGLoader.errorText(e);
    }
    draw(); again();
  }
  void load();
})();
